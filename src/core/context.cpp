#include "core/context.hpp"
#include "common/util.hpp"

#include <climits>
#include <future>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace dara {

namespace {

// DARA-17: Verify repository ownership and reject .git/config files containing executable
// drivers/hooks (filter.*.clean/smudge/process, diff.*.textconv, fsmonitor, sshCommand, include, etc.)
bool is_git_repo_safe_for_subprocess(const std::string& repo_root, const std::string& git_dir) {
    struct stat st_root {};
    struct stat st_git {};
    if (stat(repo_root.c_str(), &st_root) != 0 || stat(git_dir.c_str(), &st_git) != 0) {
        return false;
    }
    uid_t me = getuid();
    if (st_root.st_uid != me || st_git.st_uid != me) {
        return false;
    }

    auto cfg_txt = read_file_text(git_dir + "/config");
    if (!cfg_txt) return true; // no config file -> safe

    std::istringstream iss(*cfg_txt);
    std::string line;
    while (std::getline(iss, line)) {
        std::string low = to_lower(trim(line));
        if (low.empty() || low[0] == '#' || low[0] == ';') continue;
        if (starts_with(low, "[filter ") || starts_with(low, "[filter\"") ||
            starts_with(low, "[diff ") || starts_with(low, "[diff\"") ||
            starts_with(low, "[include") || starts_with(low, "[alias") ||
            starts_with(low, "[credential")) {
            return false;
        }
        auto eq = low.find('=');
        if (eq != std::string::npos) {
            std::string key = trim(low.substr(0, eq));
            if (key == "clean" || key == "smudge" || key == "process" ||
                key == "textconv" || key == "external" || key == "fsmonitor" ||
                key == "hookspath" || key == "sshcommand" || key == "pager" ||
                key == "editor" || key == "askpass" || key == "helper" ||
                key == "command") {
                return false;
            }
        }
    }
    return true;
}

std::string find_git_dir(const std::string& start_dir, std::string& out_root) {
    std::string cur = start_dir;
    while (!cur.empty()) {
        std::string dotgit = cur + "/.git";
        if (dir_exists(dotgit)) {
            out_root = cur;
            return dotgit;
        }
        if (file_exists(dotgit)) {
            // Submodule or worktree gitdir pointer (DARA-03: validate path & reject control chars)
            auto content = read_file_text(dotgit);
            if (content && starts_with(*content, "gitdir:")) {
                std::string gd = trim(content->substr(7));
                if (gd != sanitize_terminal_text(gd) || gd.empty()) return "";
                if (gd[0] != '/') gd = cur + "/" + gd;
                if (!dir_exists(gd) || !file_exists(gd + "/HEAD")) return "";
                out_root = cur;
                return gd;
            }
        }
        if (cur == "/") break;
        auto pos = cur.find_last_of('/');
        cur = (pos == 0) ? "/" : (pos == std::string::npos ? "" : cur.substr(0, pos));
    }
    return "";
}

// Ultra-fast Git collector: reads .git/HEAD directly (< 0.1ms) and runs bounded git status only when within timeout budget
GitInfo collect_git(const std::string& cwd, int timeout_ms, bool include_status) {
    GitInfo g;
    std::string git_dir = find_git_dir(cwd, g.root);
    if (git_dir.empty()) return g;
    g.is_repo = true;

    // Fast path: read HEAD directly (zero subprocess cost)
    auto head = read_file_text(git_dir + "/HEAD");
    if (head) {
        std::string h = trim(*head);
        const std::string ref_prefix = "ref: refs/heads/";
        if (starts_with(h, ref_prefix)) {
            g.branch = h.substr(ref_prefix.size());
            auto ref_sha = read_file_text(git_dir + "/refs/heads/" + g.branch);
            if (ref_sha) {
                std::string s = trim(*ref_sha);
                if (s.size() >= 7) g.sha_short = s.substr(0, 7);
            }
        } else if (h.size() >= 7) {
            g.sha_short = h.substr(0, 7);
            g.branch = "@" + g.sha_short;
        }
    }

    if (include_status && timeout_ms > 0 && is_git_repo_safe_for_subprocess(g.root, git_dir)) {
        // DARA-03 / DARA-17: Only run git status in owner-verified repos with zero executable
        // .git/config hooks/filters, and scrub external git config files.
        std::vector<std::string> git_env = {
            "PATH=" + get_env_str("PATH", "/usr/bin:/bin:/usr/local/bin"),
            "HOME=" + home_dir(),
            "GIT_CONFIG_NOSYSTEM=1",
            "GIT_CONFIG_GLOBAL=/dev/null",
            "GIT_OPTIONAL_LOCKS=0"
        };
        auto r = exec_capture(
            {"git",
             "-c", "core.fsmonitor=false",
             "-c", "core.hooksPath=/dev/null",
             "-c", "core.untrackedCache=false",
             "-c", "core.autocrlf=false",
             "-C", g.root, "--no-optional-locks", "status", "--porcelain=v2", "--branch", "-uno"},
            timeout_ms,
            "",
            git_env
        );
        if (r.exit_code == 0 && !r.timed_out) {
            std::istringstream iss(r.stdout_str);
            std::string line;
            while (std::getline(iss, line)) {
                if (starts_with(line, "# branch.head ")) {
                    std::string b = trim(line.substr(14));
                    if (!b.empty() && b != "(detached)") g.branch = b;
                } else if (starts_with(line, "# branch.oid ")) {
                    std::string oid = trim(line.substr(13));
                    if (oid.size() >= 7 && oid != "(initial)") g.sha_short = oid.substr(0, 7);
                } else if (starts_with(line, "# branch.ab ")) {
                    int a = 0, b = 0;
                    if (std::sscanf(line.c_str() + 12, "+%d -%d", &a, &b) == 2) {
                        g.ahead = a;
                        g.behind = b;
                    }
                } else if (starts_with(line, "1 ") || starts_with(line, "2 ") || starts_with(line, "u ")) {
                    g.dirty = true;
                    if (line.size() >= 4) {
                        if (line[2] != '.') g.staged++;
                        if (line[3] != '.') g.modified++;
                    }
                } else if (starts_with(line, "? ")) {
                    g.dirty = true;
                    g.untracked++;
                }
            }
        }
    }

    g.branch = sanitize_terminal_text(g.branch);
    g.sha_short = sanitize_terminal_text(g.sha_short);
    return g;
}

std::vector<RuntimeInfo> collect_runtimes(const std::string& cwd) {
    std::vector<RuntimeInfo> out;
    if (file_exists(cwd + "/Cargo.toml")) {
        out.push_back({"rust", ""});
    }
    if (file_exists(cwd + "/package.json")) {
        out.push_back({"node", ""});
    }
    if (file_exists(cwd + "/pyproject.toml") || file_exists(cwd + "/requirements.txt") ||
        file_exists(cwd + "/setup.py")) {
        out.push_back({"python", get_env_str("VIRTUAL_ENV").empty() ? "" : "venv"});
    }
    if (file_exists(cwd + "/go.mod")) {
        out.push_back({"go", ""});
    }
    if (file_exists(cwd + "/Makefile") || file_exists(cwd + "/CMakeLists.txt")) {
        out.push_back({"cpp", ""});
    }
    if (file_exists(cwd + "/Dockerfile") || file_exists(cwd + "/docker-compose.yml")) {
        out.push_back({"docker", ""});
    }
    return out;
}

bool looks_like_prod(const std::string& s, const std::vector<std::string>& extra_patterns) {
    std::string l = to_lower(s);
    if (l.find("prod") != std::string::npos || l.find("prd") != std::string::npos ||
        l.find("live") != std::string::npos) {
        return true;
    }
    for (const auto& pat : extra_patterns) {
        if (!pat.empty() && l.find(to_lower(pat)) != std::string::npos) return true;
    }
    return false;
}

CloudInfo collect_cloud(const Config& cfg) {
    CloudInfo c;
    c.aws_profile = get_env_str("AWS_PROFILE");
    if (c.aws_profile.empty()) c.aws_profile = get_env_str("AWS_DEFAULT_PROFILE");
    c.gcp_project = get_env_str("GOOGLE_CLOUD_PROJECT");
    if (c.gcp_project.empty()) c.gcp_project = get_env_str("GCLOUD_PROJECT");
    c.k8s_context = get_env_str("DARA_K8S_CONTEXT");

    // Fast read of kubeconfig current-context without spawning kubectl (< 0.1ms)
    if (c.k8s_context.empty()) {
        std::string kc = get_env_str("KUBECONFIG", home_dir() + "/.kube/config");
        auto colon = kc.find(':');
        if (colon != std::string::npos) kc = kc.substr(0, colon);
        if (file_exists(kc)) {
            auto txt = read_file_text(kc);
            if (txt) {
                std::istringstream iss(*txt);
                std::string line;
                while (std::getline(iss, line)) {
                    std::string t = trim(line);
                    if (starts_with(t, "current-context:")) {
                        c.k8s_context = trim(t.substr(16));
                        c.k8s_context = replace_all(c.k8s_context, "\"", "");
                        c.k8s_context = replace_all(c.k8s_context, "'", "");
                        break;
                    }
                }
            }
        }
    }

    c.aws_profile = sanitize_terminal_text(c.aws_profile);
    c.gcp_project = sanitize_terminal_text(c.gcp_project);
    c.k8s_context = sanitize_terminal_text(c.k8s_context);

    if (looks_like_prod(c.aws_profile, cfg.policy.extra_prod_patterns)) {
        c.is_prod = true;
        c.prod_reason = "AWS_PROFILE=" + c.aws_profile;
    } else if (looks_like_prod(c.k8s_context, cfg.policy.extra_prod_patterns)) {
        c.is_prod = true;
        c.prod_reason = "k8s:" + c.k8s_context;
    } else if (looks_like_prod(c.gcp_project, cfg.policy.extra_prod_patterns)) {
        c.is_prod = true;
        c.prod_reason = "gcp:" + c.gcp_project;
    }
    return c;
}

} // namespace

ContextSnapshot collect_context(const Config& cfg, const std::string& cli_mode_override, bool fast_prompt_mode) {
    int64_t t0 = now_ms();
    ContextSnapshot ctx;

    char cwdbuf[PATH_MAX];
    if (getcwd(cwdbuf, sizeof(cwdbuf))) {
        ctx.cwd = cwdbuf;
    } else {
        ctx.cwd = get_env_str("PWD", ".");
    }
    ctx.cwd_short = contract_home(ctx.cwd);
    ctx.mode = detect_mode(cfg.mode, cli_mode_override, &ctx.mode_reason);

    int budget = std::max(10, cfg.segment_timeout_ms);
    if (!fast_prompt_mode) budget = std::max(budget, 150);

    // Run git + runtimes + cloud in parallel so total latency stays sub-5ms
    auto git_fut = std::async(std::launch::async, [&]() {
        return collect_git(ctx.cwd, budget, true);
    });
    ctx.runtimes = collect_runtimes(ctx.cwd);
    ctx.cloud = collect_cloud(cfg);
    ctx.git = git_fut.get();

    ctx.collect_ms = now_ms() - t0;
    return ctx;
}

std::string context_to_json(const ContextSnapshot& ctx, const Config& cfg) {
    std::ostringstream o;
    o << "{";
    o << "\"cwd\":\"" << json_escape(ctx.cwd) << "\",";
    o << "\"cwd_short\":\"" << json_escape(ctx.cwd_short) << "\",";
    o << "\"mode\":\"" << mode_to_string(ctx.mode) << "\",";
    o << "\"mode_reason\":\"" << json_escape(ctx.mode_reason) << "\",";
    o << "\"theme\":\"" << json_escape(cfg.theme) << "\",";
    o << "\"policy\":\"" << json_escape(cfg.agent_policy_profile) << "\",";
    o << "\"collect_ms\":" << ctx.collect_ms << ",";

    o << "\"git\":{";
    o << "\"is_repo\":" << (ctx.git.is_repo ? "true" : "false") << ",";
    o << "\"branch\":\"" << json_escape(ctx.git.branch) << "\",";
    o << "\"sha\":\"" << json_escape(ctx.git.sha_short) << "\",";
    o << "\"dirty\":" << (ctx.git.dirty ? "true" : "false") << ",";
    o << "\"staged\":" << ctx.git.staged << ",";
    o << "\"modified\":" << ctx.git.modified << ",";
    o << "\"ahead\":" << ctx.git.ahead << ",";
    o << "\"behind\":" << ctx.git.behind;
    o << "},";

    o << "\"runtimes\":[";
    for (size_t i = 0; i < ctx.runtimes.size(); ++i) {
        if (i > 0) o << ",";
        o << "\"" << json_escape(ctx.runtimes[i].name);
        if (!ctx.runtimes[i].version.empty()) o << ":" << json_escape(ctx.runtimes[i].version);
        o << "\"";
    }
    o << "],";

    o << "\"cloud\":{";
    o << "\"aws_profile\":\"" << json_escape(ctx.cloud.aws_profile) << "\",";
    o << "\"k8s_context\":\"" << json_escape(ctx.cloud.k8s_context) << "\",";
    o << "\"gcp_project\":\"" << json_escape(ctx.cloud.gcp_project) << "\",";
    o << "\"prod_warning\":" << (ctx.cloud.is_prod ? "true" : "false") << ",";
    o << "\"prod_reason\":\"" << json_escape(ctx.cloud.prod_reason) << "\"";
    o << "}";

    o << "}";
    return o.str();
}

} // namespace dara
