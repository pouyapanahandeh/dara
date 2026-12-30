#include "modules/modules.hpp"
#include "common/toml.hpp"
#include "common/util.hpp"
#include "security/audit.hpp"
#include "security/sandbox.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <sys/stat.h>

namespace dara {

namespace {

bool is_reserved_builtin_name(const std::string& name) {
    return name == "git-smart" || name == "runtime-detect" || name == "cloud-guard";
}

// DARA-04: Ensure relative module path resolves strictly inside module directory (no ../ or symlink escape)
bool resolve_contained_path(const std::string& base_dir, const std::string& rel_path, std::string& out_resolved) {
    if (rel_path.empty() || rel_path[0] == '/' || rel_path.find("..") != std::string::npos) {
        return false;
    }
    try {
        auto canon_base = std::filesystem::weakly_canonical(base_dir);
        auto canon_target = std::filesystem::weakly_canonical(canon_base / rel_path);
        std::string base_str = canon_base.string();
        std::string targ_str = canon_target.string();
        if (!base_str.empty() && base_str.back() != '/') base_str.push_back('/');
        if (!starts_with(targ_str, base_str)) return false;
        out_resolved = targ_str;
        return true;
    } catch (...) {
        return false;
    }
}

bool has_unsafe_permissions(const ModuleManifest& m) {
    for (const auto& p : m.permissions.fs_read) {
        if (p == "*" || p == "/" || p == "/*" || p == "~" || p == "~/" || p == "~/*" ||
            p.find("..") != std::string::npos || p.find(".ssh") != std::string::npos ||
            p.find(".aws") != std::string::npos || p.find(".gnupg") != std::string::npos ||
            p.find(".netrc") != std::string::npos) {
            return true;
        }
    }
    return false;
}

std::string compute_module_hash(const ModuleManifest& m) {
    std::string payload;
    if (auto txt = read_file_text(m.manifest_path)) payload += *txt;
    if (!m.entry.empty()) {
        std::string ep;
        if (resolve_contained_path(m.dir_path, m.entry, ep)) {
            if (auto etxt = read_file_text(ep)) payload += "\n---\n" + *etxt;
        }
    }
    return sha256_hex(payload);
}

bool load_manifest_from_dir(const std::string& dir, bool builtin, const Config& cfg, ModuleManifest& out) {
    std::string mp = dir + "/module.toml";
    if (!file_exists(mp)) return false;
    TomlDoc doc;
    if (!doc.load_file(mp)) return false;

    out.dir_path = dir;
    out.manifest_path = mp;
    out.builtin = builtin;
    out.name = doc.get_string("module.name");
    if (out.name.empty()) {
        auto slash = dir.find_last_of('/');
        out.name = (slash == std::string::npos) ? dir : dir.substr(slash + 1);
    }
    // DARA-04: Enforce strict identifier rules on module names
    if (!is_safe_identifier(out.name)) return false;

    out.version = doc.get_string("module.version", "0.1.0");
    out.kind = doc.get_string("module.kind", "segment");
    out.runtime = to_lower(doc.get_string("module.runtime", "toml"));
    out.entry = doc.get_string("module.entry", "");
    out.description = sanitize_terminal_text(doc.get_string("module.description", ""));
    out.timeout_ms = doc.get_int("performance.timeout_ms", cfg.segment_timeout_ms);

    out.permissions.env_read = doc.get_array("permissions.env_read");
    out.permissions.fs_read = doc.get_array("permissions.fs_read");
    out.permissions.exec = doc.get_array("permissions.exec");
    out.permissions.network = doc.get_bool("permissions.network", false);

    out.seg_text = doc.get_string("segment.text", "");
    out.seg_color = doc.get_string("segment.color", "cyan");
    out.seg_when_file = doc.get_string("segment.when_file", "");
    out.seg_when_env = doc.get_string("segment.when_env", "");

    out.enabled = std::find(cfg.enabled_modules.begin(), cfg.enabled_modules.end(), out.name) != cfg.enabled_modules.end();
    out.sha256 = compute_module_hash(out);
    return true;
}

// DARA-13: Validated structural parser for flat JSON objects (`{"text":"...","color":"..."}`)
bool parse_flat_json_object(const std::string& raw, std::map<std::string, std::string>& out) {
    out.clear();
    std::string s = trim(raw);
    if (s.size() < 2 || s.front() != '{' || s.back() != '}') return false;

    size_t i = 1;
    const size_t n = s.size() - 1;

    auto skip_ws = [&]() {
        while (i < n && std::isspace(static_cast<unsigned char>(s[i]))) i++;
    };

    auto parse_str = [&](std::string& dst) -> bool {
        dst.clear();
        if (i >= n || s[i] != '"') return false;
        i++; // skip opening quote
        while (i < n) {
            char c = s[i++];
            if (c == '"') return true;
            if (c == '\\') {
                if (i >= n) return false;
                char esc = s[i++];
                switch (esc) {
                    case '"': dst.push_back('"'); break;
                    case '\\': dst.push_back('\\'); break;
                    case '/': dst.push_back('/'); break;
                    case 'b': case 'f': case 'n': case 'r': case 't':
                        dst.push_back(' '); // Replace control escapes with safe space
                        break;
                    case 'u': {
                        if (i + 4 > n) return false;
                        unsigned int cp = 0;
                        for (int k = 0; k < 4; ++k) {
                            char hc = s[i++];
                            cp <<= 4;
                            if (hc >= '0' && hc <= '9') cp |= static_cast<unsigned int>(hc - '0');
                            else if (hc >= 'a' && hc <= 'f') cp |= static_cast<unsigned int>(10 + hc - 'a');
                            else if (hc >= 'A' && hc <= 'F') cp |= static_cast<unsigned int>(10 + hc - 'A');
                            else return false;
                        }
                        if (cp >= 0x20 && cp < 0x7F) dst.push_back(static_cast<char>(cp));
                        break;
                    }
                    default: return false;
                }
            } else {
                dst.push_back(c);
            }
        }
        return false;
    };

    skip_ws();
    if (i == n) return true;

    while (i < n) {
        skip_ws();
        std::string key;
        if (!parse_str(key)) return false;
        skip_ws();
        if (i >= n || s[i] != ':') return false;
        i++; // ':'
        skip_ws();
        std::string val;
        if (i < n && s[i] == '"') {
            if (!parse_str(val)) return false;
        } else {
            // Non-string scalar (number/bool/null): consume until comma or end
            size_t start = i;
            while (i < n && s[i] != ',') i++;
            val = trim(s.substr(start, i - start));
        }
        out[key] = sanitize_terminal_text(val);
        skip_ws();
        if (i == n) break;
        if (s[i] != ',') return false;
        i++; // ','
    }
    return true;
}

} // namespace

std::vector<ModuleManifest> discover_modules(const Config& cfg) {
    std::map<std::string, ModuleManifest> by_name;

    std::vector<std::pair<std::string, bool>> roots = {
        {binary_dir() + "/builtins/modules", true},
        {binary_dir() + "/../builtins/modules", true},
        {binary_dir() + "/../share/dara/builtins/modules", true},
        {data_dir() + "/builtins/modules", true},
        {config_dir() + "/modules", false}
    };

    for (const auto& [root, is_builtin] : roots) {
        if (!dir_exists(root)) continue;
        for (const auto& entry : list_dir_entries(root)) {
            std::string full = root + "/" + entry;
            if (!dir_exists(full)) continue;
            ModuleManifest m;
            if (load_manifest_from_dir(full, is_builtin, cfg, m)) {
                // DARA-04: Never allow user modules to shadow reserved built-in modules
                if (!is_builtin && is_reserved_builtin_name(m.name)) {
                    continue;
                }
                by_name[m.name] = std::move(m);
            }
        }
    }

    std::vector<ModuleManifest> out;
    for (auto& [_, m] : by_name) out.push_back(std::move(m));
    return out;
}

std::vector<ExtraSegment> evaluate_module_segments(
    const std::vector<ModuleManifest>& mods,
    const ContextSnapshot& ctx,
    const Config& cfg,
    bool enforce_lockfile
) {
    std::vector<ExtraSegment> segs;
    std::string ctx_json = context_to_json(ctx, cfg);

    TomlDoc lock_doc;
    bool has_lock = enforce_lockfile && lock_doc.load_file(config_dir() + "/dara.lock");

    for (const auto& m : mods) {
        if (!m.enabled || m.kind != "segment") continue;
        if (m.builtin && is_reserved_builtin_name(m.name)) {
            continue;
        }
        // Corporate Managed Policy: restrict third-party modules to IT allowlist
        if (cfg.policy.loaded && !m.builtin && !cfg.policy.allow_third_party_modules) {
            bool allowed = std::find(cfg.policy.allowed_modules.begin(), cfg.policy.allowed_modules.end(), m.name)
                           != cfg.policy.allowed_modules.end();
            if (!allowed) {
                append_audit_event(cfg, mode_to_string(ctx.mode), "module_blocked", "org-module-allowlist", ctx.cwd, m.name);
                continue;
            }
        }
        // DARA-04: Block execution if module declares unsafe permissions
        if (has_unsafe_permissions(m)) {
            append_audit_event(cfg, mode_to_string(ctx.mode), "module_blocked", "unsafe-permissions", ctx.cwd, m.name);
            continue;
        }
        // DARA-04: Verify SHA-256 against dara.lock at runtime before executing modules
        if (enforce_lockfile && !m.builtin) {
            if (cfg.policy.loaded && cfg.policy.require_lockfile && !has_lock) {
                append_audit_event(cfg, mode_to_string(ctx.mode), "module_blocked", "missing-lockfile", ctx.cwd, m.name);
                continue;
            }
            if (has_lock) {
                std::string pinned = lock_doc.get_string(m.name + ".sha256");
                if (pinned.empty() || pinned != m.sha256) {
                    append_audit_event(cfg, mode_to_string(ctx.mode), "module_blocked", "lockfile-sha256-mismatch", ctx.cwd, m.name);
                    continue;
                }
            }
        }

        int64_t t0 = now_ms();
        if (m.runtime == "toml") {
            bool active = true;
            if (!m.seg_when_file.empty()) {
                if (m.seg_when_file.find("..") != std::string::npos || m.seg_when_file[0] == '/') {
                    active = false;
                } else if (!file_exists(ctx.cwd + "/" + m.seg_when_file)) {
                    active = false;
                }
            }
            if (!m.seg_when_env.empty() && !has_env(m.seg_when_env)) active = false;
            if (active && !m.seg_text.empty()) {
                std::string txt = m.seg_text;
                if (!m.seg_when_env.empty()) {
                    txt = replace_all(txt, "{env}", get_env_str(m.seg_when_env));
                }
                segs.push_back({m.name, sanitize_terminal_text(txt), sanitize_terminal_text(m.seg_color), now_ms() - t0});
            }
        } else if (m.runtime == "script" || m.runtime == "compiled") {
            std::string ep;
            if (!resolve_contained_path(m.dir_path, m.entry, ep) || !file_exists(ep)) {
                continue;
            }

            // DARA-04: Scrub environment strictly; do not leak real HOME unless explicitly declared in env_read
            std::vector<std::string> env = {
                "PATH=/usr/bin:/bin:/usr/local/bin",
                "DARA_CWD=" + ctx.cwd,
                "DARA_MODE=" + mode_to_string(ctx.mode)
            };
            bool declared_home = false;
            for (const auto& k : m.permissions.env_read) {
                if (k == "HOME") declared_home = true;
                if (has_env(k)) env.push_back(k + "=" + get_env_str(k));
            }
            if (!declared_home) {
                env.push_back("HOME=/tmp");
            }
            if (!m.permissions.network) {
                env.push_back("NO_PROXY=");
                env.push_back("http_proxy=http://127.0.0.1:0");
                env.push_back("https_proxy=http://127.0.0.1:0");
            }

            std::vector<std::string> argv;
            if (ends_with(ep, ".py")) {
                std::string py = "python3";
#if defined(__APPLE__)
                // Avoid slow /usr/bin/python3 xcrun shim writing cache files under Seatbelt
                if (file_exists("/Library/Developer/CommandLineTools/usr/bin/python3")) {
                    py = "/Library/Developer/CommandLineTools/usr/bin/python3";
                }
#endif
                argv = {py, "-I", ep};
            } else if (ends_with(ep, ".sh")) {
                argv = {"/bin/sh", ep};
            } else {
                argv = {ep};
            }

            // Enforce OS-level kernel sandbox (Landlock+seccomp on Linux, Seatbelt SBPL on macOS) + RLIMIT_FSIZE=0
            SandboxPolicy sp;
            sp.enabled = true;
            sp.fail_closed = cfg.policy.loaded && cfg.policy.require_os_sandbox;
            sp.allow_network = m.permissions.network;
            sp.forbid_file_writes = true;
            sp.module_dir = m.dir_path;
            sp.cwd = ctx.cwd;
            sp.fs_read = m.permissions.fs_read;
            sp.exec_allow = m.permissions.exec;

            auto res = exec_capture(argv, std::max(10, m.timeout_ms), ctx_json, env, /*forbid_file_writes=*/true, &sp);
            if (!res.timed_out && res.exit_code == 0) {
                std::string raw = trim(res.stdout_str);
                if (!raw.empty()) {
                    if (starts_with(raw, "{")) {
                        std::map<std::string, std::string> fields;
                        if (parse_flat_json_object(raw, fields) && !fields["text"].empty()) {
                            std::string col = fields["color"].empty() ? "cyan" : fields["color"];
                            segs.push_back({m.name, fields["text"], col, res.duration_ms});
                        }
                    } else {
                        auto nl = raw.find('\n');
                        std::string line = sanitize_terminal_text(nl == std::string::npos ? raw : raw.substr(0, nl));
                        if (!line.empty()) segs.push_back({m.name, line, "cyan", res.duration_ms});
                    }
                }
            }
        }
    }
    return segs;
}

bool sync_lockfile(const std::vector<ModuleManifest>& mods, std::string& out_path) {
    out_path = config_dir() + "/dara.lock";
    std::ostringstream o;
    o << "# Dara Module Integrity Lockfile (SHA-256)\n";
    o << "# Generated automatically by `dara module lock`\n\n";
    for (const auto& m : mods) {
        o << "[" << m.name << "]\n";
        o << "version = \"" << m.version << "\"\n";
        o << "runtime = \"" << m.runtime << "\"\n";
        o << "sha256 = \"" << m.sha256 << "\"\n\n";
    }
    return write_file_text(out_path, o.str());
}

std::vector<AuditIssue> audit_modules(const std::vector<ModuleManifest>& mods) {
    std::vector<AuditIssue> issues;
    std::string lock_path = config_dir() + "/dara.lock";
    TomlDoc lock;
    bool has_lock = lock.load_file(lock_path);

    if (!has_lock) {
        issues.push_back({"<lockfile>", "warn", "No dara.lock found at " + lock_path + ". Run `dara module lock` to pin SHA-256 checksums."});
    }

    for (const auto& m : mods) {
        if (!m.entry.empty()) {
            std::string ep;
            if (!resolve_contained_path(m.dir_path, m.entry, ep)) {
                issues.push_back({m.name, "error", "Module entry escapes module directory: " + m.entry});
            }
        }
        if (has_lock) {
            std::string pinned = lock.get_string(m.name + ".sha256");
            if (pinned.empty()) {
                issues.push_back({m.name, "warn", "Module is not pinned in dara.lock."});
            } else if (pinned != m.sha256) {
                issues.push_back({m.name, "error", "SHA-256 MISMATCH! Expected " + pinned.substr(0, 12) + "..., got " + m.sha256.substr(0, 12) + "..."});
            }
        }
        if (m.permissions.network) {
            issues.push_back({m.name, "warn", "Requests elevated `network = true` capability."});
        }
        if (has_unsafe_permissions(m)) {
            issues.push_back({m.name, "error", "Requests overly broad or sensitive fs_read permission."});
        }
        if (m.timeout_ms > 200) {
            issues.push_back({m.name, "warn", "Configured timeout (" + std::to_string(m.timeout_ms) + "ms) exceeds recommended 50ms prompt budget."});
        }
    }
    return issues;
}

bool scaffold_new_module(const std::string& name, const std::string& tier, const std::string& base_dir, std::string& out_msg) {
    if (!is_safe_identifier(name) || is_reserved_builtin_name(name)) {
        out_msg = "Invalid or reserved module name '" + name + "'. Use [A-Za-z0-9_-] only.";
        return false;
    }
    std::string t = to_lower(tier);
    if (t != "toml" && t != "script" && t != "compiled") {
        out_msg = "Unsupported tier '" + tier + "'. Use: toml, script, or compiled.";
        return false;
    }
    std::string dir = base_dir + "/" + name;
    if (!ensure_dir(dir + "/tests")) {
        out_msg = "Failed to create module directory: " + dir;
        return false;
    }

    if (t == "toml") {
        std::string manifest =
            "[module]\n"
            "name = \"" + name + "\"\n"
            "version = \"0.1.0\"\n"
            "kind = \"segment\"\n"
            "runtime = \"toml\"\n"
            "description = \"Declarative Dara prompt segment\"\n\n"
            "[performance]\n"
            "timeout_ms = 20\n\n"
            "[permissions]\n"
            "env_read = [\"DARA_DEMO_BADGE\"]\n"
            "fs_read = []\n"
            "exec = []\n"
            "network = false\n\n"
            "[segment]\n"
            "text = \"[badge:{env}]\"\n"
            "color = \"cyan\"\n"
            "when_env = \"DARA_DEMO_BADGE\"\n";
        write_file_text(dir + "/module.toml", manifest);
    } else if (t == "script") {
        std::string manifest =
            "[module]\n"
            "name = \"" + name + "\"\n"
            "version = \"0.1.0\"\n"
            "kind = \"segment\"\n"
            "runtime = \"script\"\n"
            "entry = \"run.py\"\n"
            "description = \"Scripted Dara prompt segment (JSON stdin/stdout contract)\"\n\n"
            "[performance]\n"
            "timeout_ms = 50\n\n"
            "[permissions]\n"
            "env_read = [\"USER\"]\n"
            "fs_read = [\".\"]\n"
            "exec = []\n"
            "network = false\n";
        std::string script =
            "#!/usr/bin/env python3\n"
            "import json, sys\n\n"
            "ctx = json.loads(sys.stdin.read() or '{}')\n"
            "mode = ctx.get('mode', 'human')\n"
            "if mode == 'agent':\n"
            "    print(json.dumps({'text': 'mod:" + name + "', 'color': 'gray'}))\n"
            "else:\n"
            "    print(json.dumps({'text': '✦ " + name + "', 'color': 'cyan'}))\n";
        write_file_text(dir + "/module.toml", manifest);
        write_file_text(dir + "/run.py", script);
        chmod((dir + "/run.py").c_str(), 0755);
    } else {
        std::string manifest =
            "[module]\n"
            "name = \"" + name + "\"\n"
            "version = \"0.1.0\"\n"
            "kind = \"segment\"\n"
            "runtime = \"compiled\"\n"
            "entry = \"bin/" + name + "\"\n"
            "description = \"Compiled native Dara segment (< 2ms)\"\n\n"
            "[performance]\n"
            "timeout_ms = 25\n\n"
            "[permissions]\n"
            "env_read = []\n"
            "fs_read = []\n"
            "exec = []\n"
            "network = false\n";
        std::string src =
            "#include <iostream>\n"
            "int main() {\n"
            "    std::cout << \"{\\\"text\\\":\\\"fast:" + name + "\\\",\\\"color\\\":\\\"green\\\"}\\n\";\n"
            "    return 0;\n"
            "}\n";
        write_file_text(dir + "/module.toml", manifest);
        write_file_text(dir + "/src/main.cpp", src);
    }

    write_file_text(dir + "/tests/fixtures.toml",
        "[test]\nexpect_exit = 0\nmax_latency_ms = 50\n");

    out_msg = "Scaffolded Tier-" + std::string(t == "toml" ? "1 (TOML)" : t == "script" ? "2 (Script)" : "3 (Compiled)") +
              " module at " + dir;
    return true;
}

bool scaffold_new_theme(const std::string& name, const std::string& base_dir, std::string& out_msg) {
    if (!is_safe_identifier(name)) {
        out_msg = "Invalid theme name '" + name + "'. Use [A-Za-z0-9_-] only.";
        return false;
    }
    ensure_dir(base_dir);
    std::string path = base_dir + "/" + name + ".toml";
    std::string content =
        "[theme]\n"
        "name = \"" + name + "\"\n"
        "layout = \"two-line\"   # two-line | single-line | powerline\n"
        "use_color = true\n\n"
        "[glyphs]\n"
        "prompt = \"❯\"\n"
        "prompt_ascii = \">\"\n"
        "top = \"╭─\"\n"
        "bottom = \"╰─\"\n\n"
        "[colors]\n"
        "dir = \"blue\"\n"
        "git = \"purple\"\n"
        "dirty = \"yellow\"\n"
        "runtime = \"orange\"\n"
        "cloud = \"cyan\"\n"
        "ok = \"green\"\n"
        "err = \"red\"\n"
        "muted = \"gray\"\n";
    if (!write_file_text(path, content)) {
        out_msg = "Failed to write theme file: " + path;
        return false;
    }
    out_msg = "Scaffolded custom theme at " + path;
    return true;
}

int run_module_tests(const std::string& module_dir, const Config& cfg) {
    ModuleManifest m;
    if (!load_manifest_from_dir(module_dir, false, cfg, m)) {
        std::cerr << "[FAIL] No valid module.toml found in " << module_dir << "\n";
        return 1;
    }
    m.enabled = true;
    std::cout << "Testing module `" << m.name << "` (runtime=" << m.runtime << ", timeout=" << m.timeout_ms << "ms)...\n";

    auto issues = audit_modules({m});
    for (const auto& iss : issues) {
        // Ignore unpinned-in-lockfile warning during `dara test` before locking, fail on hard errors
        if (iss.severity == "error" && iss.message.find("SHA-256 MISMATCH") == std::string::npos) {
            std::cerr << "  [FAIL] Security audit error: " << iss.message << "\n";
            return 1;
        }
    }

    auto ctx_human = collect_context(cfg, "human", true);
    auto segs_h = evaluate_module_segments({m}, ctx_human, cfg, /*enforce_lockfile=*/false);

    auto ctx_agent = collect_context(cfg, "agent", true);
    auto segs_a = evaluate_module_segments({m}, ctx_agent, cfg, /*enforce_lockfile=*/false);

    std::cout << "  [OK] Manifest parsed · SHA-256: " << m.sha256.substr(0, 16) << "...\n";
    if (!segs_h.empty()) {
        std::cout << "  [OK] Human segment: \"" << segs_h[0].text << "\" (" << segs_h[0].duration_ms << "ms)\n";
        if (segs_h[0].duration_ms > m.timeout_ms) {
            std::cerr << "  [FAIL] Exceeded latency budget (" << m.timeout_ms << "ms)\n";
            return 1;
        }
    } else {
        std::cout << "  [OK] Human segment: (inactive in current dir/env)\n";
    }
    if (!segs_a.empty()) {
        std::cout << "  [OK] Agent segment: \"" << segs_a[0].text << "\" (" << segs_a[0].duration_ms << "ms)\n";
    }
    std::cout << "  [PASS] All module checks passed.\n";
    return 0;
}

} // namespace dara
