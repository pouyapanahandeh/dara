#include "security/security.hpp"
#include "common/util.hpp"

#include <algorithm>
#include <filesystem>
#include <regex>
#include <set>
#include <sstream>

namespace dara {

namespace {

struct SimpleCmd {
    std::vector<std::string> tokens;
    bool piped_to_shell = false;
    bool has_stdin_redir = false;
    std::vector<std::string> herestrings;
};

std::string normalize_bin_name(std::string tok) {
    if (!tok.empty() && tok[0] == '\\') tok.erase(0, 1);
    auto slash = tok.find_last_of('/');
    if (slash != std::string::npos) tok = tok.substr(slash + 1);
    return to_lower(tok);
}

bool is_shell_or_interp_name(const std::string& b) {
    return b == "sh" || b == "bash" || b == "zsh" || b == "dash" || b == "ksh" ||
           b == "fish" || b == "csh" || b == "tcsh" ||
           b == "python" || b == "python3" || b == "perl" || b == "ruby" || b == "node";
}

// DARA-02 / DARA-16: Strip wrapper commands (sudo, doas, env, command, nohup, nice, timeout,
// caffeinate, setsid, stdbuf, chroot, nsenter, unshare, strace, ltrace, script, rlwrap, ionice,
// taskset, busybox) AND their flags. Note: `env -S` is preserved for recursive payload evaluation.
std::vector<std::string> strip_prefixes(const std::vector<std::string>& toks, std::vector<std::string>* extra_subcmds = nullptr) {
    size_t i = 0;
    while (i < toks.size()) {
        const std::string& t = toks[i];
        // Leading KEY=VAL env assignments
        if (t.find('=') != std::string::npos && !starts_with(t, "-") && t[0] != '$') {
            i++;
            continue;
        }
        std::string b = normalize_bin_name(t);
        if (b == "sudo") {
            i++;
            while (i < toks.size() && starts_with(toks[i], "-")) {
                std::string f = toks[i++];
                if (f == "--") break;
                if ((f == "-u" || f == "-g" || f == "-C" || f == "-D" ||
                     f == "-R" || f == "-T" || f == "-h" || f == "-p") && i < toks.size()) {
                    i++;
                }
            }
            continue;
        }
        if (b == "doas") {
            i++;
            while (i < toks.size() && starts_with(toks[i], "-")) {
                std::string f = toks[i++];
                if (f == "--") break;
                if ((f == "-u" || f == "-C") && i < toks.size()) i++;
            }
            continue;
        }
        if (b == "env") {
            i++;
            while (i < toks.size()) {
                if (toks[i] == "--") { i++; break; }
                if (starts_with(toks[i], "-")) {
                    std::string f = toks[i++];
                    if (f == "-S" && i < toks.size()) {
                        if (extra_subcmds) extra_subcmds->push_back(toks[i]);
                        i++;
                        continue;
                    }
                    if (starts_with(f, "--split-string=")) {
                        if (extra_subcmds) extra_subcmds->push_back(f.substr(15));
                        continue;
                    }
                    if ((f == "-u" || f == "-C") && i < toks.size()) i++;
                    continue;
                }
                if (toks[i].find('=') != std::string::npos) { i++; continue; }
                break;
            }
            continue;
        }
        if (b == "command" || b == "builtin" || b == "nohup" || b == "time" || b == "exec" ||
            b == "setsid" || b == "rlwrap") {
            i++;
            while (i < toks.size() && starts_with(toks[i], "-")) {
                if (toks[i++] == "--") break;
            }
            continue;
        }
        if (b == "caffeinate") {
            i++;
            while (i < toks.size() && starts_with(toks[i], "-")) {
                std::string f = toks[i++];
                if (f == "--") break;
                if ((f == "-t" || f == "-w") && i < toks.size()) i++;
            }
            continue;
        }
        if (b == "stdbuf") {
            i++;
            while (i < toks.size() && starts_with(toks[i], "-")) {
                std::string f = toks[i++];
                if (f == "--") break;
                if ((f == "-i" || f == "-o" || f == "-e") && i < toks.size()) i++;
            }
            continue;
        }
        if (b == "ionice" || b == "taskset") {
            i++;
            while (i < toks.size() && starts_with(toks[i], "-")) {
                std::string f = toks[i++];
                if (f == "--") break;
                if ((f == "-c" || f == "-n" || f == "-p") && i < toks.size()) i++;
            }
            continue;
        }
        if (b == "strace" || b == "ltrace" || b == "nsenter" || b == "unshare") {
            i++;
            while (i < toks.size() && starts_with(toks[i], "-")) {
                std::string f = toks[i++];
                if (f == "--") break;
                if ((f == "-o" || f == "-p" || f == "-e" || f == "-t" || f == "-u" || f == "-S" || f == "-r") && i < toks.size()) i++;
            }
            continue;
        }
        if (b == "chroot") {
            i++;
            while (i < toks.size() && starts_with(toks[i], "-")) {
                if (toks[i++] == "--") break;
            }
            if (i < toks.size()) i++; // newroot directory argument
            continue;
        }
        if (b == "script") {
            i++;
            while (i < toks.size() && starts_with(toks[i], "-")) {
                std::string f = toks[i++];
                if (f == "--") break;
                if (f == "-c" && i < toks.size()) {
                    if (extra_subcmds) extra_subcmds->push_back(toks[i]);
                    i++;
                }
            }
            continue;
        }
        if (b == "nice") {
            i++;
            if (i < toks.size() && toks[i] == "-n" && i + 1 < toks.size()) i += 2;
            else if (i < toks.size() && starts_with(toks[i], "-")) i++;
            continue;
        }
        if (b == "timeout") {
            i++;
            while (i < toks.size() && starts_with(toks[i], "-")) {
                std::string f = toks[i++];
                if ((f == "-k" || f == "-s") && i < toks.size()) i++;
            }
            if (i < toks.size()) i++; // duration arg
            continue;
        }
        if (b == "busybox" && i + 1 < toks.size()) {
            i++;
            continue;
        }
        break;
    }
    return std::vector<std::string>(toks.begin() + static_cast<std::ptrdiff_t>(i), toks.end());
}

// Extract nested subshells (...), command substitutions $(...), process substitutions <(...), and backticks `...`
std::vector<std::string> extract_nested_subcommands(const std::string& cmd) {
    std::vector<std::string> subs;
    bool in_s = false, in_d = false, esc = false;
    for (size_t i = 0; i < cmd.size(); ++i) {
        char c = cmd[i];
        if (esc) { esc = false; continue; }
        if (c == '\\' && !in_s) { esc = true; continue; }
        if (c == '\'' && !in_d) { in_s = !in_s; continue; }
        if (c == '"' && !in_s) { in_d = !in_d; continue; }

        if (!in_s && c == '`') {
            size_t j = i + 1;
            while (j < cmd.size() && cmd[j] != '`') {
                if (cmd[j] == '\\' && j + 1 < cmd.size()) j++;
                j++;
            }
            if (j > i + 1) subs.push_back(cmd.substr(i + 1, j - i - 1));
            i = (j < cmd.size()) ? j : cmd.size() - 1;
            continue;
        }

        // $(...) or <(...) or >(...) or top-level (...)
        bool paren_open = false;
        size_t start_idx = i;
        if (!in_s && (c == '$' || (!in_d && (c == '<' || c == '>'))) && i + 1 < cmd.size() && cmd[i + 1] == '(') {
            paren_open = true;
            start_idx = i + 2;
        } else if (!in_s && !in_d && c == '(') {
            paren_open = true;
            start_idx = i + 1;
        }
        if (paren_open) {
            int depth = 1;
            bool sub_s = false, sub_d = false, sub_esc = false;
            size_t j = start_idx;
            for (; j < cmd.size(); ++j) {
                char sc = cmd[j];
                if (sub_esc) { sub_esc = false; continue; }
                if (sc == '\\' && !sub_s) { sub_esc = true; continue; }
                if (sc == '\'' && !sub_d) { sub_s = !sub_s; continue; }
                if (sc == '"' && !sub_s) { sub_d = !sub_d; continue; }
                if (!sub_s && !sub_d) {
                    if (sc == '(') depth++;
                    else if (sc == ')') {
                        depth--;
                        if (depth == 0) break;
                    }
                }
            }
            if (j > start_idx) subs.push_back(cmd.substr(start_idx, j - start_idx));
        }
    }
    return subs;
}

std::vector<SimpleCmd> parse_pipeline_segments(const std::string& cmd) {
    std::vector<SimpleCmd> cmds;
    SimpleCmd cur;
    std::string tok;
    bool in_s = false, in_d = false, esc = false;
    int paren_depth = 0;

    auto flush_tok = [&]() {
        if (!tok.empty()) {
            cur.tokens.push_back(tok);
            tok.clear();
        }
    };
    auto flush_cmd = [&]() {
        flush_tok();
        if (!cur.tokens.empty()) {
            cmds.push_back(cur);
            cur = SimpleCmd{};
        }
    };

    std::vector<char> separators;
    for (size_t i = 0; i < cmd.size(); ++i) {
        char c = cmd[i];
        if (esc) { tok.push_back(c); esc = false; continue; }
        if (c == '\\' && !in_s) {
            // Preserve backslash inside token only if inside quotes, else treat next char as literal
            if (i + 1 < cmd.size()) {
                tok.push_back(cmd[++i]);
            }
            continue;
        }
        if (c == '\'' && !in_d) { in_s = !in_s; continue; }
        if (c == '"' && !in_s) { in_d = !in_d; continue; }
        if (!in_s && !in_d) {
            // Preserve ANSI-C quoting $'...' marker so downstream checks detect obfuscated literals (DARA-16)
            if (c == '$' && i + 1 < cmd.size() && cmd[i + 1] == '\'') {
                tok.push_back('$');
                tok.push_back('\'');
                i += 2;
                while (i < cmd.size() && cmd[i] != '\'') {
                    if (cmd[i] == '\\' && i + 1 < cmd.size()) {
                        tok.push_back(cmd[i++]);
                    }
                    tok.push_back(cmd[i++]);
                }
                if (i < cmd.size()) tok.push_back('\'');
                continue;
            }
            if (c == '(') paren_depth++;
            else if (c == ')' && paren_depth > 0) paren_depth--;

            if (paren_depth == 0) {
                if (std::isspace(static_cast<unsigned char>(c))) {
                    flush_tok();
                    continue;
                }
                if (c == '<' && i + 2 < cmd.size() && cmd[i + 1] == '<' && cmd[i + 2] == '<') {
                    flush_tok();
                    cur.tokens.push_back("<<<");
                    cur.has_stdin_redir = true;
                    i += 2;
                    continue;
                }
                if (c == '<' && (i + 1 >= cmd.size() || cmd[i + 1] != '(')) {
                    flush_tok();
                    if (i + 1 < cmd.size() && cmd[i + 1] == '<') {
                        cur.tokens.push_back("<<");
                        i++;
                    } else {
                        cur.tokens.push_back("<");
                    }
                    cur.has_stdin_redir = true;
                    continue;
                }
                if (c == ';' || c == '\n') {
                    if (!cur.tokens.empty() || !tok.empty()) {
                        flush_cmd();
                        separators.push_back(';');
                    }
                    continue;
                }
                if (c == '&' && i + 1 < cmd.size() && cmd[i + 1] == '&') {
                    if (!cur.tokens.empty() || !tok.empty()) {
                        flush_cmd();
                        separators.push_back('&');
                    }
                    i++;
                    continue;
                }
                if (c == '|' && i + 1 < cmd.size() && cmd[i + 1] == '|') {
                    if (!cur.tokens.empty() || !tok.empty()) {
                        flush_cmd();
                        separators.push_back('O');
                    }
                    i++;
                    continue;
                }
                if (c == '|') {
                    if (!cur.tokens.empty() || !tok.empty()) {
                        flush_cmd();
                        separators.push_back('|');
                    }
                    continue;
                }
            }
        }
        tok.push_back(c);
    }
    flush_cmd();

    // DARA-02 / DARA-16: Collect herestrings & normalize RHS of pipes AFTER stripping wrappers
    for (auto& c : cmds) {
        for (size_t j = 0; j + 1 < c.tokens.size(); ++j) {
            if (c.tokens[j] == "<<<") {
                c.herestrings.push_back(c.tokens[j + 1]);
            }
        }
    }
    for (size_t i = 0; i + 1 < cmds.size() && i < separators.size(); ++i) {
        if (separators[i] == '|') {
            auto rhs = strip_prefixes(cmds[i + 1].tokens);
            if (!rhs.empty() && is_shell_or_interp_name(normalize_bin_name(rhs[0]))) {
                cmds[i].piped_to_shell = true;
            }
        }
    }
    return cmds;
}

bool is_critical_delete_target(const std::string& raw_arg, const std::string& cwd) {
    if (raw_arg.empty()) return false;

    // DARA-16: Catch ANSI-C quoting ($'\x2f') and unexpanded parameter expansions (${T:-/}, $HOME/)
    std::string trimmed_arg = raw_arg;
    while (trimmed_arg.size() > 1 && trimmed_arg.back() == '/') trimmed_arg.pop_back();

    if (trimmed_arg == "*" || trimmed_arg == "/*" || trimmed_arg == "." || trimmed_arg == ".." ||
        trimmed_arg == "~" || trimmed_arg == "~/*" ||
        trimmed_arg == "$HOME" || trimmed_arg == "${HOME}" ||
        trimmed_arg == "$HOME/*" || trimmed_arg == "${HOME}/*") {
        return true;
    }

    // Any ANSI-C escape ($'...') or variable expansion in recursive delete target is unsafe
    if (raw_arg.find("$'") != std::string::npos || raw_arg.find('$') != std::string::npos) {
        if (raw_arg != "$PWD" && raw_arg != "${PWD}") {
            return true;
        }
    }

    // Catch globs targeting root or top-level system directories (e.g. /u*, /*/, /etc/*, ~/*)
    bool has_glob = (raw_arg.find('*') != std::string::npos ||
                     raw_arg.find('?') != std::string::npos ||
                     raw_arg.find('[') != std::string::npos);
    if (has_glob) {
        std::string gexp = expand_home(raw_arg);
        if (starts_with(gexp, "/")) {
            // Check if wildcard occurs in the first path component (/u*, /*/, /*)
            size_t second_slash = gexp.find('/', 1);
            size_t first_glob = gexp.find_first_of("*?[");
            if (second_slash == std::string::npos || first_glob < second_slash) {
                return true;
            }
        }
        // Check if parent prefix before glob is a critical root or $HOME
        size_t first_glob = gexp.find_first_of("*?[");
        std::string prefix = (first_glob != std::string::npos) ? gexp.substr(0, first_glob) : gexp;
        while (prefix.size() > 1 && prefix.back() == '/') prefix.pop_back();
        if (!prefix.empty() && prefix != raw_arg && is_critical_delete_target(prefix, cwd)) {
            return true;
        }
    }

    std::string expanded = raw_arg;
    if (expanded == "$PWD" || expanded == "${PWD}") expanded = cwd;
    expanded = expand_home(expanded);

    // Collapse repeated slashes and lexical `.` / `..`
    std::string norm;
    try {
        std::string base = (!expanded.empty() && expanded[0] == '/') ? expanded : (cwd + "/" + expanded);
        norm = std::filesystem::path(base).lexically_normal().string();
    } catch (...) {
        norm = expanded;
    }
    while (norm.size() > 1 && norm.back() == '/') norm.pop_back();

    std::string h = home_dir();
    while (h.size() > 1 && h.back() == '/') h.pop_back();

    static const std::set<std::string> critical_roots = {
        "/", "/bin", "/sbin", "/usr", "/etc", "/var", "/System", "/Library", "/Users", "/home", "/root", "/dev", "/proc"
    };
    if (critical_roots.count(norm) > 0) return true;
    if (!h.empty() && norm == h) return true;
    return false;
}

std::string canonicalize_token_path(const std::string& tok) {
    std::string exp = expand_home(tok);
    try {
        if (!exp.empty() && exp[0] == '/') {
            return std::filesystem::path(exp).lexically_normal().string();
        }
        return std::filesystem::path(exp).lexically_normal().string();
    } catch (...) {
        return exp;
    }
}

bool targets_dara_config(const std::string& tok) {
    std::string cfg = canonicalize_token_path(config_dir());
    std::string norm = canonicalize_token_path(tok);
    return norm.find(cfg) != std::string::npos ||
           norm.find(".config/dara") != std::string::npos ||
           norm.find("dara.lock") != std::string::npos ||
           tok.find(".config/dara") != std::string::npos ||
           tok.find("dara.lock") != std::string::npos;
}

bool targets_sensitive_credential_path(const std::string& tok) {
    std::string norm = to_lower(canonicalize_token_path(tok));
    std::string raw = to_lower(tok);
    static const char* SENSITIVE[] = {
        "/.ssh", ".ssh/", ".ssh",
        "/.aws/credentials", "/.aws/config", ".aws/credentials", ".aws/config",
        "/.gnupg", ".gnupg/",
        "/.kube/config", ".kube/config",
        "/.docker/config.json", ".docker/config.json",
        "/.netrc", ".netrc",
        "/.config/gh/hosts.yml", ".config/gh/hosts.yml",
        "/library/keychains"
    };
    for (const char* pat : SENSITIVE) {
        std::string p(pat);
        if (norm == p || ends_with(norm, p) || norm.find(p + "/") != std::string::npos ||
            raw.find(p) != std::string::npos) {
            return true;
        }
    }
    return false;
}

// Strip simple quotes and '+' string-concatenation obfuscation when inspecting inline interpreter code
std::string deobfuscate_inline_code(const std::string& code) {
    std::string out;
    out.reserve(code.size());
    for (size_t i = 0; i < code.size(); ++i) {
        char c = code[i];
        if (c == '\'' || c == '"' || c == '+') continue;
        if (std::isspace(static_cast<unsigned char>(c))) continue;
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

GuardResult evaluate_guard_recursive(const std::string& command, const ContextSnapshot& ctx, const Config& cfg, int depth) {
    GuardResult res;
    if (trim(command).empty()) return res;

    bool is_agent = (ctx.mode == SessionMode::Agent || ctx.mode == SessionMode::Ci);

    // DARA-16: Fail closed in agent mode if command nesting exceeds static analysis depth
    if (depth > 5) {
        if (is_agent) {
            res.rule_id = "excessive-nesting";
            res.severity = "high";
            res.reason = "Command exceeds maximum static verification nesting depth.";
            res.action = GuardAction::Deny;
        }
        return res;
    }

    // Corporate Managed Policy custom denied command patterns (enforced in ALL modes)
    if (cfg.policy.loaded && !cfg.policy.extra_denied_commands.empty()) {
        std::string low_cmd = to_lower(trim(command));
        for (const auto& pat : cfg.policy.extra_denied_commands) {
            std::string lp = to_lower(trim(pat));
            if (!lp.empty() && low_cmd.find(lp) != std::string::npos) {
                res.rule_id = "org-policy-deny";
                res.severity = "high";
                res.reason = "Blocked by organization policy" +
                             (cfg.policy.org_name.empty() ? "" : (" (" + cfg.policy.org_name + ")")) +
                             ": matched denied pattern '" + pat + "'.";
                res.action = GuardAction::Deny;
                return res;
            }
        }
    }

    // 0. Recursively inspect all nested $(...), `...`, <(...), and (...) subcommands first
    for (const auto& sub : extract_nested_subcommands(command)) {
        if (trim(sub) == trim(command)) continue;
        auto sub_res = evaluate_guard_recursive(sub, ctx, cfg, depth + 1);
        if (sub_res.action != GuardAction::Allow) return sub_res;
    }

    auto segments = parse_pipeline_segments(command);

    for (const auto& seg : segments) {
        std::vector<std::string> extra_subcmds;
        auto toks = strip_prefixes(seg.tokens, &extra_subcmds);

        // DARA-16: Recursively inspect wrapper payloads (e.g. `env -S "rm -rf /"`, `script -c ...`)
        for (const auto& es : extra_subcmds) {
            auto r = evaluate_guard_recursive(es, ctx, cfg, depth + 1);
            if (r.action != GuardAction::Allow) return r;
        }
        // DARA-16: Recursively inspect here-strings (e.g. `bash <<< "rm -rf /"`)
        for (const auto& hs : seg.herestrings) {
            auto r = evaluate_guard_recursive(hs, ctx, cfg, depth + 1);
            if (r.action != GuardAction::Allow) return r;
        }

        if (toks.empty()) continue;

        const std::string& raw_bin = toks[0];
        std::string bin = normalize_bin_name(raw_bin);

        // DARA-16: In agent mode, deny feeding stdin directly into a shell/interpreter via here-string/redir
        if (is_agent && seg.has_stdin_redir && is_shell_or_interp_name(bin)) {
            res.rule_id = "shell-stdin-exec";
            res.severity = "high";
            res.reason = "Feeding redirected or here-string input directly into shell/interpreter '" + bin + "' is blocked in agent mode.";
            res.action = GuardAction::Deny;
            return res;
        }

        // DARA-02: Detect dynamic/obfuscated command substitution in executable position (e.g. `$(echo rm) -rf /` or `$CMD -rf /`)
        if (raw_bin.find('$') != std::string::npos || raw_bin.find('`') != std::string::npos) {
            res.rule_id = "dynamic-exec-obfuscation";
            res.severity = "high";
            res.reason = "Dynamic variable or command substitution in executable position prevents static safety verification.";
            res.confirm_token = "run-dynamic";
            res.action = is_agent ? GuardAction::Deny : GuardAction::Confirm;
            return res;
        }

        // DARA-06: Prevent AI Agent sessions from modifying Dara's own config, lockfile, or installed modules
        if (is_agent) {
            bool mutating_bin = (bin == "rm" || bin == "mv" || bin == "cp" || bin == "chmod" ||
                                 bin == "chown" || bin == "ln" || bin == "tee" || bin == "sed" ||
                                 bin == "truncate" || bin == "dd" || is_shell_or_interp_name(bin));
            for (size_t i = 1; i < toks.size(); ++i) {
                if (targets_dara_config(toks[i]) && (mutating_bin || toks[i].find('>') != std::string::npos)) {
                    res.rule_id = "protect-dara-config";
                    res.severity = "high";
                    res.reason = "Agent policy prohibits modifying Dara configuration, modules, or dara.lock.";
                    res.action = GuardAction::Deny;
                    return res;
                }
            }
            if (command.find('>') != std::string::npos && targets_dara_config(command)) {
                res.rule_id = "protect-dara-config";
                res.severity = "high";
                res.reason = "Agent policy prohibits redirecting output into Dara configuration or dara.lock.";
                res.action = GuardAction::Deny;
                return res;
            }
            if (bin == "dara" && toks.size() >= 2 &&
                (toks[1] == "config" || toks[1] == "module" || toks[1] == "new" || toks[1] == "theme")) {
                if (toks.size() >= 3 && (toks[2] == "init" || toks[2] == "set" || toks[2] == "lock")) {
                    res.rule_id = "protect-dara-config";
                    res.severity = "high";
                    res.reason = "Agent policy prohibits mutating Dara configuration or lockfile.";
                    res.action = GuardAction::Deny;
                    return res;
                }
            }
        }

        // DARA-02: Unwrap `eval ...`, `sh -c ...`, `bash -c ...`, `xargs ...` recursively
        if (bin == "eval" && toks.size() >= 2) {
            std::ostringstream inner;
            for (size_t i = 1; i < toks.size(); ++i) {
                if (i > 1) inner << " ";
                inner << toks[i];
            }
            auto r = evaluate_guard_recursive(inner.str(), ctx, cfg, depth + 1);
            if (r.action != GuardAction::Allow) return r;
        }

        if ((bin == "sh" || bin == "bash" || bin == "zsh" || bin == "dash" || bin == "ksh" || bin == "fish")) {
            for (size_t i = 1; i < toks.size(); ++i) {
                if ((toks[i] == "-c" || (starts_with(toks[i], "-") && !starts_with(toks[i], "--") && toks[i].find('c') != std::string::npos))
                    && i + 1 < toks.size()) {
                    auto r = evaluate_guard_recursive(toks[i + 1], ctx, cfg, depth + 1);
                    if (r.action != GuardAction::Allow) return r;
                }
                // Process substitution `bash <(curl ...)` or `sh <(wget ...)`
                if (toks[i].find("curl") != std::string::npos || toks[i].find("wget") != std::string::npos) {
                    res.rule_id = "remote-pipe-exec";
                    res.severity = "high";
                    res.reason = "Executing remote script via shell process substitution bypasses checksum verification.";
                    res.confirm_token = "run-remote";
                    res.action = is_agent ? GuardAction::Deny : GuardAction::Confirm;
                    return res;
                }
            }
        }

        if (bin == "xargs" && toks.size() >= 2) {
            size_t j = 1;
            while (j < toks.size() && starts_with(toks[j], "-")) {
                std::string f = toks[j++];
                if ((f == "-n" || f == "-I" || f == "-L" || f == "-P" || f == "-s" || f == "-a") && j < toks.size()) j++;
            }
            if (j < toks.size()) {
                std::ostringstream inner;
                for (; j < toks.size(); ++j) inner << toks[j] << " ";
                auto r = evaluate_guard_recursive(inner.str(), ctx, cfg, depth + 1);
                if (r.action != GuardAction::Allow) return r;
            }
        }

        // Inline scripting interpreters (`python3 -c`, `perl -e`, `ruby -e`, `node -e`)
        if (bin == "python" || bin == "python3" || bin == "perl" || bin == "ruby" || bin == "node") {
            for (size_t i = 1; i + 1 < toks.size(); ++i) {
                if (toks[i] == "-c" || toks[i] == "-e") {
                    std::string code = toks[i + 1];
                    std::string deobf = deobfuscate_inline_code(code);
                    if (code.find("rmtree(\"/\"") != std::string::npos ||
                        code.find("rmtree('/'") != std::string::npos ||
                        code.find("rm -rf /") != std::string::npos ||
                        deobf.find("rmtree(/)") != std::string::npos) {
                        res.rule_id = "catastrophic-delete";
                        res.severity = "critical";
                        res.reason = "Inline interpreter script attempts catastrophic root deletion.";
                        res.action = GuardAction::Deny;
                        return res;
                    }
                    // DARA-16: Block inline interpreter tampering with Dara config/lockfile in agent mode
                    if (is_agent && (deobf.find(".config/dara") != std::string::npos ||
                                     deobf.find("dara.lock") != std::string::npos ||
                                     deobf.find("config.toml") != std::string::npos)) {
                        res.rule_id = "protect-dara-config";
                        res.severity = "high";
                        res.reason = "Agent policy prohibits inline interpreter access to Dara configuration or lockfile.";
                        res.action = GuardAction::Deny;
                        return res;
                    }
                    if (is_agent && cfg.agent_policy_profile == "strict" &&
                        (deobf.find(".ssh") != std::string::npos ||
                         deobf.find(".aws/credentials") != std::string::npos ||
                         deobf.find(".gnupg") != std::string::npos ||
                         deobf.find("keychains") != std::string::npos)) {
                        res.rule_id = "agent-credential-read";
                        res.severity = "high";
                        res.reason = "Strict agent policy blocks inline interpreter access to credential paths.";
                        res.action = GuardAction::Deny;
                        return res;
                    }
                }
            }
        }

        // 1. Piping into shell/interpreter:
        // DARA-16: In agent mode, deny ANY command piping into a shell/interpreter (e.g. `echo "rm -rf /" | sh`).
        // In human mode, require confirmation for remote/obfuscated pipes (curl/wget/base64) and inspect echo/printf payloads.
        if (seg.piped_to_shell) {
            if (is_agent) {
                res.rule_id = (bin == "curl" || bin == "wget") ? "remote-pipe-exec"
                            : (bin == "base64") ? "obfuscated-pipe-exec" : "pipe-to-shell";
                res.severity = "high";
                res.reason = "Piping '" + bin + "' output directly into a shell/interpreter is blocked in agent mode.";
                res.action = GuardAction::Deny;
                return res;
            }
            if (bin == "curl" || bin == "wget" || bin == "base64") {
                res.rule_id = (bin == "base64") ? "obfuscated-pipe-exec" : "remote-pipe-exec";
                res.severity = "high";
                res.reason = (bin == "base64")
                    ? "Piping base64-decoded payload directly into a shell/interpreter."
                    : "Piping remote download (" + bin + ") directly into a shell/interpreter bypasses checksum verification.";
                res.confirm_token = "run-remote";
                res.action = GuardAction::Confirm;
                return res;
            }
            if ((bin == "echo" || bin == "printf") && toks.size() >= 2) {
                std::ostringstream payload;
                for (size_t k = 1; k < toks.size(); ++k) {
                    if (k > 1) payload << " ";
                    payload << toks[k];
                }
                auto r = evaluate_guard_recursive(payload.str(), ctx, cfg, depth + 1);
                if (r.action != GuardAction::Allow) return r;
            }
        }

        // 2. Catastrophic rm / find -delete targeting critical paths
        if (bin == "rm") {
            bool has_r = false, has_f = false;
            bool dangerous_target = false;
            std::string bad_arg;
            for (size_t i = 1; i < toks.size(); ++i) {
                const auto& a = toks[i];
                if (a == "--") continue;
                if (starts_with(a, "--")) {
                    if (a == "--recursive") has_r = true;
                    if (a == "--force") has_f = true;
                    if (a == "--no-preserve-root") dangerous_target = true;
                } else if (starts_with(a, "-") && a.size() > 1) {
                    if (a.find('r') != std::string::npos || a.find('R') != std::string::npos) has_r = true;
                    if (a.find('f') != std::string::npos) has_f = true;
                } else if (is_critical_delete_target(a, ctx.cwd)) {
                    dangerous_target = true;
                    bad_arg = a;
                }
            }
            if (has_r && (has_f || dangerous_target) && dangerous_target) {
                res.rule_id = "catastrophic-delete";
                res.severity = "critical";
                res.reason = "Recursive deletion targets critical path '" + (bad_arg.empty() ? "/" : bad_arg) + "'.";
                res.confirm_token = "delete-critical";
                res.action = GuardAction::Deny;
                return res;
            }
        }

        if (bin == "find") {
            bool has_delete = false, crit_target = false;
            std::string bad_arg;
            std::vector<std::string> search_roots;
            for (size_t i = 1; i < toks.size(); ++i) {
                if (toks[i] == "-delete") {
                    has_delete = true;
                } else if (toks[i] == "-exec" || toks[i] == "-execdir") {
                    // DARA-16: Recursively inspect `find <root> -exec <cmd> {} +/;`
                    std::ostringstream inner;
                    size_t j = i + 1;
                    std::string subst = search_roots.empty() ? "." : search_roots[0];
                    for (; j < toks.size(); ++j) {
                        if (toks[j] == ";" || toks[j] == "+") break;
                        if (j > i + 1) inner << " ";
                        inner << (toks[j] == "{}" ? subst : toks[j]);
                    }
                    auto r = evaluate_guard_recursive(inner.str(), ctx, cfg, depth + 1);
                    if (r.action != GuardAction::Allow) return r;
                    i = j;
                } else if (!starts_with(toks[i], "-") && toks[i] != "(" && toks[i] != ")" && toks[i] != "!") {
                    if (search_roots.empty() || !has_delete) {
                        search_roots.push_back(toks[i]);
                    }
                    if (is_critical_delete_target(toks[i], ctx.cwd)) {
                        crit_target = true;
                        bad_arg = toks[i];
                    }
                }
            }
            if (has_delete && crit_target) {
                res.rule_id = "catastrophic-delete";
                res.severity = "critical";
                res.reason = "find -delete targets critical path '" + bad_arg + "'.";
                res.action = GuardAction::Deny;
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
        if (bin == "git" && toks.size() >= 2) {
            // Find git subcommand skipping global git flags like -C <dir> or -c k=v
            size_t sub_idx = 1;
            while (sub_idx < toks.size() && starts_with(toks[sub_idx], "-")) {
                std::string gf = toks[sub_idx++];
                if ((gf == "-C" || gf == "-c" || gf == "--git-dir" || gf == "--work-tree") && sub_idx < toks.size()) {
                    sub_idx++;
                }
            }
            if (sub_idx < toks.size() && to_lower(toks[sub_idx]) == "push") {
                bool is_force = false;
                bool mentions_protected = false;
                for (size_t i = sub_idx + 1; i < toks.size(); ++i) {
                    std::string a = to_lower(toks[i]);
                    if (a == "-f" || a == "--force" || starts_with(a, "--force-with-lease") || starts_with(a, "+")) {
                        is_force = true;
                    }
                    if (a == "main" || a == "master" || a == "prod" || a == "production" ||
                        ends_with(a, ":main") || ends_with(a, ":master") || a == "+main" || a == "+master") {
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

        // 7. Strict Agent Policy: prevent reading private credential dirs/files (DARA-16)
        if (is_agent && cfg.agent_policy_profile == "strict") {
            for (size_t i = 1; i < toks.size(); ++i) {
                if (targets_sensitive_credential_path(toks[i])) {
                    res.rule_id = "agent-credential-read";
                    res.severity = "high";
                    res.reason = "Strict agent policy blocks accessing private credential path '" + toks[i] + "'.";
                    res.action = GuardAction::Deny;
                    return res;
                }
            }
        }
    }

    return res;
}

// DARA-09: Linear O(N) PEM private key block scanner (zero ReDoS risk even on unclosed or MB-sized inputs)
bool redact_private_key_blocks_linear(std::string& text) {
    bool found_any = false;
    size_t pos = 0;
    const std::string begin_tag = "-----BEGIN ";
    const std::string pk_suffix = "PRIVATE KEY-----";
    const std::string end_tag = "-----END ";

    while ((pos = text.find(begin_tag, pos)) != std::string::npos) {
        size_t header_end = text.find(pk_suffix, pos + begin_tag.size());
        if (header_end == std::string::npos || (header_end - pos) > 64) {
            pos += begin_tag.size();
            continue;
        }
        header_end += pk_suffix.size();
        size_t footer_start = text.find(end_tag, header_end);
        size_t replace_end = text.size();
        if (footer_start != std::string::npos) {
            size_t footer_end = text.find("-----", footer_start + end_tag.size());
            if (footer_end != std::string::npos) replace_end = footer_end + 5;
        }
        const std::string marker = "[REDACTED:PRIVATE_KEY]";
        text.replace(pos, replace_end - pos, marker);
        pos += marker.size();
        found_any = true;
    }
    return found_any;
}

} // namespace

GuardResult evaluate_command_guard(const std::string& command, const ContextSnapshot& ctx, const Config& cfg) {
    GuardResult res;
    bool latched = is_agent_env_latched();
    if (!latched && !cfg.security_confirm_destructive && ctx.mode == SessionMode::Human && !cfg.policy.forbid_permissive_mode) return res;
    if (!latched && cfg.agent_policy_profile == "permissive" && ctx.mode == SessionMode::Agent && !cfg.policy.forbid_permissive_mode) return res;
    return evaluate_guard_recursive(command, ctx, cfg, 0);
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

    std::set<std::string> found_labels;

    // 1. Linear O(N) PEM private key redaction (zero regex backtracking)
    if (redact_private_key_blocks_linear(out.redacted)) {
        found_labels.insert("PRIVATE_KEY");
    }

    // 2. Precompiled static single-token regex rules (DARA-09)
    struct CompiledRule {
        const char* label;
        std::regex re;
    };
    static const std::vector<CompiledRule> token_rules = {
        {"AWS_ACCESS_KEY", std::regex(R"(AKIA[0-9A-Z]{16})")},
        {"GITHUB_TOKEN", std::regex(R"((ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,})")},
        {"GITHUB_PAT", std::regex(R"(github_pat_[A-Za-z0-9_]{20,})")},
        {"ANTHROPIC_KEY", std::regex(R"(sk-ant-[A-Za-z0-9_-]{16,})")},
        {"OPENAI_KEY", std::regex(R"(sk-(proj-|live-|test-)?[A-Za-z0-9_-]{20,})")},
        {"GOOGLE_API_KEY", std::regex(R"(AIza[0-9A-Za-z_-]{35})")},
        {"STRIPE_KEY", std::regex(R"((sk|rk)_live_[0-9A-Za-z]{16,})")},
        {"SLACK_TOKEN", std::regex(R"(xox[baprs]-[0-9A-Za-z-]{10,})")},
        {"JWT_TOKEN", std::regex(R"(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})")}
    };

    for (const auto& r : token_rules) {
        if (std::regex_search(out.redacted, r.re)) {
            out.redacted = std::regex_replace(out.redacted, r.re, std::string("[REDACTED:") + r.label + "]");
            found_labels.insert(r.label);
        }
    }

    // 3. Bearer header redaction
    static const std::regex bearer_re(R"((Authorization\s*:\s*Bearer\s+)([A-Za-z0-9._~+/=-]{12,}))", std::regex::icase);
    if (std::regex_search(out.redacted, bearer_re)) {
        out.redacted = std::regex_replace(out.redacted, bearer_re, "$1[REDACTED:BEARER_TOKEN]");
        found_labels.insert("BEARER_TOKEN");
    }

    // 4. URL basic-auth credential redaction (https://user:secret@host)
    static const std::regex url_cred_re(R"((https?://[^/\s:@]+:)([^/\s:@]{4,})(@))");
    if (std::regex_search(out.redacted, url_cred_re)) {
        out.redacted = std::regex_replace(out.redacted, url_cred_re, "$1[REDACTED:URL_CREDENTIALS]$3");
        found_labels.insert("URL_CREDENTIALS");
    }

    // 5. Quoted & unquoted env / JSON secret assignments (fixes DARA-09 quoted export bypass!)
    static const std::regex env_re(
        R"((["']?[A-Za-z0-9_]*(?:SECRET|API_KEY|ACCESS_KEY|AUTH_TOKEN|PRIVATE_KEY|PASSWORD|CLIENT_SECRET)[A-Za-z0-9_]*["']?\s*[:=]\s*)(["']?)([^"'\s,;}{]{8,})(\2))",
        std::regex::icase
    );
    if (std::regex_search(out.redacted, env_re)) {
        std::string next;
        std::sregex_iterator it(out.redacted.begin(), out.redacted.end(), env_re);
        std::sregex_iterator end;
        size_t last = 0;
        bool any_replaced = false;
        for (; it != end; ++it) {
            std::string val = (*it)[3].str();
            std::string low = to_lower(val);
            if (starts_with(val, "[REDACTED:") || low == "changeme" || low == "example" ||
                low == "placeholder" || starts_with(val, "$")) {
                continue;
            }
            any_replaced = true;
            next.append(out.redacted, last, static_cast<size_t>(it->position()) - last);
            next += (*it)[1].str() + (*it)[2].str() + "[REDACTED:ENV_SECRET]" + (*it)[4].str();
            last = static_cast<size_t>(it->position() + it->length());
        }
        if (any_replaced) {
            next.append(out.redacted, last, out.redacted.size() - last);
            out.redacted = next;
            found_labels.insert("ENV_SECRET");
        }
    }

    if (!found_labels.empty()) {
        out.found = true;
        out.labels.assign(found_labels.begin(), found_labels.end());
    }
    return out;
}

} // namespace dara
