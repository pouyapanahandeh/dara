#include "security/security.hpp"
#include "common/util.hpp"

#include <algorithm>
#include <regex>
#include <set>
#include <sstream>

namespace dara {

namespace {

struct SimpleCmd {
    std::vector<std::string> tokens;
    bool piped_to_shell = false;
};

// Structured command splitter that respects single/double quotes and operators (|, &&, ||, ;)
std::vector<SimpleCmd> parse_pipeline_segments(const std::string& cmd) {
    std::vector<SimpleCmd> cmds;
    SimpleCmd cur;
    std::string tok;
    bool in_s = false, in_d = false, esc = false;

    auto flush_tok = [&]() {
        if (!tok.empty()) {
            cur.tokens.push_back(tok);
            tok.clear();
        }
    };
    auto flush_cmd = [&](bool is_pipe) {
        flush_tok();
        if (!cur.tokens.empty()) {
            cmds.push_back(cur);
            cur = SimpleCmd{};
        }
        if (is_pipe && !cmds.empty()) {
            // Mark pipe link; checked after all segments collected
        }
    };

    std::vector<char> separators;
    for (size_t i = 0; i < cmd.size(); ++i) {
        char c = cmd[i];
        if (esc) { tok.push_back(c); esc = false; continue; }
        if (c == '\\' && !in_s) { esc = true; continue; }
        if (c == '\'' && !in_d) { in_s = !in_s; continue; }
        if (c == '"' && !in_s) { in_d = !in_d; continue; }
        if (!in_s && !in_d) {
            if (std::isspace(static_cast<unsigned char>(c))) {
                flush_tok();
                continue;
            }
            if (c == ';') {
                flush_cmd(false);
                separators.push_back(';');
                continue;
            }
            if (c == '&' && i + 1 < cmd.size() && cmd[i + 1] == '&') {
                flush_cmd(false);
                separators.push_back('&');
                i++;
                continue;
            }
            if (c == '|' && i + 1 < cmd.size() && cmd[i + 1] == '|') {
                flush_cmd(false);
                separators.push_back('O');
                i++;
                continue;
            }
            if (c == '|') {
                flush_cmd(true);
                separators.push_back('|');
                continue;
            }
        }
        tok.push_back(c);
    }
    flush_cmd(false);

    // Annotate pipe-to-shell patterns (e.g. curl ... | bash)
    for (size_t i = 0; i + 1 < cmds.size() && i < separators.size(); ++i) {
        if (separators[i] == '|') {
            std::string next_bin = to_lower(cmds[i + 1].tokens[0]);
            if (next_bin == "sh" || next_bin == "bash" || next_bin == "zsh" ||
                next_bin == "/bin/sh" || next_bin == "/bin/bash" || next_bin == "sudo") {
                cmds[i].piped_to_shell = true;
            }
        }
    }
    return cmds;
}

std::vector<std::string> strip_prefixes(const std::vector<std::string>& toks) {
    size_t i = 0;
    while (i < toks.size()) {
        // Skip env assignments like FOO=bar
        if (toks[i].find('=') != std::string::npos && !starts_with(toks[i], "-")) {
            i++;
            continue;
        }
        if (toks[i] == "sudo" || toks[i] == "env" || toks[i] == "command") {
            i++;
            continue;
        }
        break;
    }
    return std::vector<std::string>(toks.begin() + static_cast<std::ptrdiff_t>(i), toks.end());
}

} // namespace

GuardResult evaluate_command_guard(const std::string& command, const ContextSnapshot& ctx, const Config& cfg) {
    GuardResult res;
    if (!cfg.security_confirm_destructive && ctx.mode == SessionMode::Human) return res;
    if (cfg.agent_policy_profile == "permissive" && ctx.mode == SessionMode::Agent) return res;

    auto segments = parse_pipeline_segments(command);
    bool is_agent = (ctx.mode == SessionMode::Agent || ctx.mode == SessionMode::Ci);

    for (const auto& seg : segments) {
        auto toks = strip_prefixes(seg.tokens);
        if (toks.empty()) continue;
        std::string bin = to_lower(toks[0]);

        // 1. Remote pipe to shell: curl/wget ... | sh/bash
        if ((bin == "curl" || bin == "wget") && seg.piped_to_shell) {
            res.rule_id = "remote-pipe-exec";
            res.severity = "high";
            res.reason = "Piping remote download (" + bin + ") directly into a shell bypasses checksum verification.";
            res.confirm_token = "run-remote";
            res.action = is_agent ? GuardAction::Deny : GuardAction::Confirm;
            return res;
        }

        // 2. Catastrophic rm -rf / or ~ or *
        if (bin == "rm") {
            bool has_r = false, has_f = false;
            bool dangerous_target = false;
            std::string bad_arg;
            for (size_t i = 1; i < toks.size(); ++i) {
                const auto& a = toks[i];
                if (starts_with(a, "--")) {
                    if (a == "--recursive") has_r = true;
                    if (a == "--force") has_f = true;
                    if (a == "--no-preserve-root") dangerous_target = true;
                } else if (starts_with(a, "-") && a.size() > 1) {
                    if (a.find('r') != std::string::npos || a.find('R') != std::string::npos) has_r = true;
                    if (a.find('f') != std::string::npos) has_f = true;
                } else {
                    if (a == "/" || a == "/*" || a == "~" || a == "~/" || a == "$HOME" ||
                        a == "." || a == ".." || a == "*" || a == "/etc" || a == "/usr") {
                        dangerous_target = true;
                        bad_arg = a;
                    }
                }
            }
            if (has_r && (has_f || dangerous_target) && dangerous_target) {
                res.rule_id = "catastrophic-delete";
                res.severity = "critical";
                res.reason = "Recursive deletion targets critical path '" + (bad_arg.empty() ? "/" : bad_arg) + "'.";
                res.confirm_token = "delete-critical";
                res.action = GuardAction::Deny; // Always deny catastrophic root/home wipe
                return res;
            }
        }

        // 3. Raw disk overwrite: dd of=/dev/... or mkfs*
        if (starts_with(bin, "mkfs") || bin == "dd") {
            bool raw_dev = starts_with(bin, "mkfs");
            for (size_t i = 1; i < toks.size(); ++i) {
                if (starts_with(toks[i], "of=/dev/")) raw_dev = true;
            }
            if (raw_dev) {
                res.rule_id = "raw-disk-write";
                res.severity = "critical";
                res.reason = "Direct raw block-device write or filesystem format detected.";
                res.confirm_token = "write-disk";
                res.action = is_agent ? GuardAction::Deny : GuardAction::Confirm;
                return res;
            }
        }

        // 4. git push --force to protected branch (main/master/prod)
        if (bin == "git" && toks.size() >= 2 && to_lower(toks[1]) == "push") {
            bool is_force = false;
            bool mentions_protected = false;
            for (size_t i = 2; i < toks.size(); ++i) {
                std::string a = to_lower(toks[i]);
                if (a == "-f" || a == "--force" || a == "--force-with-lease") is_force = true;
                if (a == "main" || a == "master" || a == "prod" || a == "production" ||
                    ends_with(a, ":main") || ends_with(a, ":master")) {
                    mentions_protected = true;
                }
            }
            if (is_force && (mentions_protected || ctx.git.branch == "main" || ctx.git.branch == "master")) {
                res.rule_id = "protect-main";
                res.severity = "high";
                res.reason = "Force-push detected targeting protected branch (main/master).";
                res.confirm_token = "force-main";
                res.action = is_agent ? GuardAction::Deny : GuardAction::Confirm;
                return res;
            }
        }

        // 5. chmod -R 777
        if (bin == "chmod") {
            bool rec = false, world = false;
            for (size_t i = 1; i < toks.size(); ++i) {
                if (toks[i] == "-R" || toks[i] == "--recursive") rec = true;
                if (toks[i] == "777" || toks[i] == "0777" || toks[i] == "a+rwx") world = true;
            }
            if (rec && world) {
                res.rule_id = "world-writable";
                res.severity = "medium";
                res.reason = "Recursive chmod 777 grants world-writable permissions.";
                res.confirm_token = "chmod-777";
                res.action = is_agent ? GuardAction::Deny : GuardAction::Confirm;
                return res;
            }
        }

        // 6. Prod context mutation (kubectl delete / terraform destroy in prod)
        if ((bin == "kubectl" && toks.size() >= 2 && to_lower(toks[1]) == "delete") ||
            (bin == "terraform" && toks.size() >= 2 && to_lower(toks[1]) == "destroy")) {
            if (ctx.cloud.is_prod) {
                res.rule_id = "protect-prod";
                res.severity = "high";
                res.reason = "Destructive infrastructure command in production context (" + ctx.cloud.prod_reason + ").";
                res.confirm_token = "destroy-prod";
                res.action = is_agent ? GuardAction::Deny : GuardAction::Confirm;
                return res;
            }
        }

        // 7. Strict Agent Policy: prevent reading private SSH keys directly
        if (is_agent && cfg.agent_policy_profile == "strict") {
            for (size_t i = 1; i < toks.size(); ++i) {
                if (toks[i].find(".ssh/id_") != std::string::npos ||
                    toks[i].find(".aws/credentials") != std::string::npos) {
                    res.rule_id = "agent-credential-read";
                    res.severity = "high";
                    res.reason = "Strict agent policy blocks reading private credential file '" + toks[i] + "'.";
                    res.action = GuardAction::Deny;
                    return res;
                }
            }
        }
    }

    return res;
}

std::string guard_result_to_json(const GuardResult& r) {
    std::string act = (r.action == GuardAction::Allow) ? "allow"
                    : (r.action == GuardAction::Confirm) ? "confirm" : "deny";
    std::ostringstream o;
    o << "{"
      << "\"action\":\"" << act << "\","
      << "\"rule_id\":\"" << json_escape(r.rule_id) << "\","
      << "\"severity\":\"" << json_escape(r.severity) << "\","
      << "\"reason\":\"" << json_escape(r.reason) << "\","
      << "\"confirm_token\":\"" << json_escape(r.confirm_token) << "\""
      << "}";
    return o.str();
}

SecretScanResult scan_and_redact_secrets(const std::string& text) {
    SecretScanResult out;
    out.redacted = text;
    if (text.empty()) return out;

    struct Rule {
        const char* label;
        const char* pattern;
        bool keep_key_prefix;
    };

    static const std::vector<Rule> rules = {
        {"AWS_ACCESS_KEY", R"(AKIA[0-9A-Z]{16})", false},
        {"GITHUB_TOKEN", R"((ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,})", false},
        {"GITHUB_PAT", R"(github_pat_[A-Za-z0-9_]{20,})", false},
        {"OPENAI_KEY", R"(sk-(proj-|live-|test-)?[A-Za-z0-9_-]{20,})", false},
        {"GOOGLE_API_KEY", R"(AIza[0-9A-Za-z_-]{35})", false},
        {"STRIPE_KEY", R"((sk|rk)_live_[0-9A-Za-z]{16,})", false},
        {"PRIVATE_KEY", R"(-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)", false},
        {"ENV_SECRET", R"(\b([A-Z0-9_]*(SECRET|API_KEY|ACCESS_KEY|AUTH_TOKEN|PRIVATE_KEY|PASSWORD)[A-Z0-9_]*)=([^\s"'`]{8,}))", true}
    };

    std::set<std::string> found_labels;
    for (const auto& r : rules) {
        try {
            std::regex re(r.pattern);
            std::smatch m;
            if (std::regex_search(out.redacted, m, re)) {
                if (r.keep_key_prefix) {
                    // Replace only the value side while keeping VAR=[REDACTED:ENV_SECRET]
                    std::string next;
                    std::sregex_iterator it(out.redacted.begin(), out.redacted.end(), re);
                    std::sregex_iterator end;
                    size_t last = 0;
                    bool any_replaced = false;
                    for (; it != end; ++it) {
                        std::string val = (*it)[3].str();
                        if (starts_with(val, "[REDACTED:") || val == "changeme" || val == "example" || starts_with(val, "$")) {
                            continue;
                        }
                        any_replaced = true;
                        next.append(out.redacted, last, static_cast<size_t>(it->position()) - last);
                        next += (*it)[1].str() + "=[REDACTED:" + r.label + "]";
                        last = static_cast<size_t>(it->position() + it->length());
                    }
                    if (any_replaced) {
                        next.append(out.redacted, last, out.redacted.size() - last);
                        out.redacted = next;
                        found_labels.insert(r.label);
                    }
                } else {
                    out.redacted = std::regex_replace(out.redacted, re, std::string("[REDACTED:") + r.label + "]");
                    found_labels.insert(r.label);
                }
            }
        } catch (...) {
            // Regex engine safety fallback
        }
    }

    if (!found_labels.empty()) {
        out.found = true;
        out.labels.assign(found_labels.begin(), found_labels.end());
    }
    return out;
}

} // namespace dara
