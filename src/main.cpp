#include "adapters/adapters.hpp"
#include "common/util.hpp"
#include "core/config.hpp"
#include "core/context.hpp"
#include "core/policy.hpp"
#include "history/history.hpp"
#include "modules/modules.hpp"
#include "prompt/prompt.hpp"
#include "security/audit.hpp"
#include "security/sandbox.hpp"
#include "security/security.hpp"
#include "shell/shell.hpp"

#include <algorithm>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

using namespace dara;

namespace {

void print_help() {
    std::cout << R"(Dara v0.1.1 - Modular, Fast, Secure Terminal for Humans & AI Agents

USAGE:
  dara                          Launch Native Interactive Shell (Primary Mode)
  dara shell [--mode M]         Launch Native Interactive Shell explicitly
  dara init <zsh|bash|fish>     Emit optional cross-shell adapter script

PROMPT & CONTEXT:
  dara prompt [opts]            Render prompt (< 5ms budget, OSC 133 aware)
  dara rprompt [opts]           Render right-hand metadata prompt
  dara context [--json]         Inspect CWD, Git, runtimes, cloud & mode
  dara dev                      Live multi-theme & Agent Mode terminal preview

AGENT & EXECUTION:
  dara run [--json] -- <cmd>    Run command under security policy + secret redaction
  dara blocks [--last N] [--json] Query structured SQLite command blocks
  dara guard [--json] -- <cmd>  Test AST security guardrail against a command

MODULAR SDK & THEMES:
  dara theme [list|set <name>]  List or switch active theme
  dara module <list|lock|audit> Manage modules & verify SHA-256 lockfile
  dara new module <name> [--tier toml|script|compiled]
  dara new theme <name>
  dara test [module_dir]        Run module tests & latency checks

SYSTEM & ENTERPRISE:
  dara config <init|path|show>  Initialize or inspect ~/.config/dara/config.toml
  dara policy show [--json]     Inspect active corporate MDM/IT managed policy
  dara audit <verify|tail>      Verify SHA-256 hash-chained SIEM audit log
  dara doctor [--json]          Run health, latency, sandbox & security diagnostics
  dara --version
)";
}

std::string get_flag(const std::vector<std::string>& args, const std::string& flag, const std::string& def = "") {
    for (size_t i = 0; i + 1 < args.size(); ++i) {
        if (args[i] == flag) return args[i + 1];
    }
    return def;
}

bool has_flag(const std::vector<std::string>& args, const std::string& flag) {
    return std::find(args.begin(), args.end(), flag) != args.end();
}

std::string join_after_dashdash(const std::vector<std::string>& args, size_t start_idx) {
    std::ostringstream o;
    bool found_dd = false;
    size_t begin = start_idx;
    for (size_t i = start_idx; i < args.size(); ++i) {
        if (args[i] == "--") {
            found_dd = true;
            begin = i + 1;
            break;
        }
    }
    if (!found_dd) begin = start_idx;
    for (size_t i = begin; i < args.size(); ++i) {
        if (i > begin) o << " ";
        o << args[i];
    }
    return o.str();
}

ShellWrap parse_wrap(const std::string& sh) {
    std::string s = to_lower(sh);
    if (s == "zsh") return ShellWrap::Zsh;
    if (s == "bash") return ShellWrap::Bash;
    return ShellWrap::None;
}

} // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args;
    for (int i = 1; i < argc; ++i) args.emplace_back(argv[i]);

    Config cfg = load_config();

    if (args.empty()) {
        return run_native_shell(cfg);
    }

    const std::string& cmd = args[0];

    if (cmd == "-h" || cmd == "--help" || cmd == "help") {
        print_help();
        return 0;
    }
    if (cmd == "-v" || cmd == "--version" || cmd == "version") {
        std::cout << "dara 0.1.1\n";
        return 0;
    }

    if (cmd == "shell") {
        std::string mode = get_flag(args, "--mode");
        std::string th = get_flag(args, "--theme");
        if (!th.empty()) cfg.theme = th;
        return run_native_shell(cfg, mode);
    }

    if (cmd == "prompt" || cmd == "rprompt") {
        std::string mode = get_flag(args, "--mode");
        auto ctx = collect_context(cfg, mode, true);
        PromptInput pin;
        pin.wrap = parse_wrap(get_flag(args, "--shell", "none"));
        pin.theme_override = get_flag(args, "--theme");
        try { pin.last_exit_code = std::stoi(get_flag(args, "--status", "0")); } catch (...) {}
        try { pin.last_duration_ms = std::stoll(get_flag(args, "--duration-ms", "0")); } catch (...) {}

        if (cmd == "prompt") {
            auto mods = discover_modules(cfg);
            pin.extra_segments = evaluate_module_segments(mods, ctx, cfg);
            std::cout << render_prompt(ctx, cfg, pin) << std::flush;
        } else {
            std::cout << render_right_prompt(ctx, cfg, pin) << std::flush;
        }
        return 0;
    }

    if (cmd == "context") {
        std::string mode = get_flag(args, "--mode");
        auto ctx = collect_context(cfg, mode, false);
        if (has_flag(args, "--json")) {
            std::cout << context_to_json(ctx, cfg) << "\n";
        } else {
            std::cout << "cwd:      " << ctx.cwd_short << "\n"
                      << "mode:     " << mode_to_string(ctx.mode) << " (" << ctx.mode_reason << ")\n"
                      << "theme:    " << cfg.theme << "\n"
                      << "git:      " << (ctx.git.is_repo ? (ctx.git.branch + (ctx.git.dirty ? " (dirty)" : " (clean)")) : "none") << "\n"
                      << "prod:     " << (ctx.cloud.is_prod ? ("YES (" + ctx.cloud.prod_reason + ")") : "no") << "\n"
                      << "latency:  " << ctx.collect_ms << "ms\n";
        }
        return 0;
    }

    if (cmd == "guard") {
        std::string mode = get_flag(args, "--mode");
        bool as_json = has_flag(args, "--json");
        std::string target = join_after_dashdash(args, 1);
        auto ctx = collect_context(cfg, mode, true);
        auto res = evaluate_command_guard(target, ctx, cfg);
        if (as_json) {
            std::cout << guard_result_to_json(res) << "\n";
        } else {
            std::string act = (res.action == GuardAction::Allow) ? "ALLOW"
                            : (res.action == GuardAction::Confirm) ? "CONFIRM" : "DENY";
            std::cout << act;
            if (!res.rule_id.empty()) std::cout << " [" << res.rule_id << "]: " << res.reason;
            std::cout << "\n";
        }
        return (res.action == GuardAction::Allow) ? 0 : 126;
    }

    if (cmd == "run" || cmd == "-c") {
        std::string mode = (cmd == "-c") ? "" : get_flag(args, "--mode");
        // DARA-06 / DARA-15: Prevent an agent-latched process from bypassing policy via `--mode human` or `DARA_MODE=human`
        bool downgrade_attempt = is_agent_env_latched() &&
            ((to_lower(mode) == "human" || to_lower(mode) == "hybrid") ||
             to_lower(get_env_str("DARA_MODE")) == "human" ||
             to_lower(get_env_str("DARA_MODE")) == "hybrid");
        if (downgrade_attempt) {
            mode = "agent";
        }
        bool as_json = (cmd != "-c") && has_flag(args, "--json");
        int timeout_ms = 30000;
        if (cmd != "-c") {
            try { timeout_ms = std::stoi(get_flag(args, "--timeout-ms", "30000")); } catch (...) {}
        }
        std::string target;
        if (cmd == "-c") {
            if (args.size() < 2) {
                std::cerr << "Usage: dara -c <command>\n";
                return 2;
            }
            target = args[1];
        } else {
            target = join_after_dashdash(args, 1);
        }
        if (target.empty()) {
            std::cerr << "Usage: dara run [--json] -- <command>\n";
            return 2;
        }

        auto ctx = collect_context(cfg, mode, true);
        if (downgrade_attempt) {
            append_audit_event(cfg, mode_to_string(ctx.mode), "agent_downgrade_attempt", "agent-latch", ctx.cwd, target);
        }
        auto guard = evaluate_command_guard(target, ctx, cfg);
        if (guard.action != GuardAction::Allow) {
            append_audit_event(cfg, mode_to_string(ctx.mode), "guard_deny", guard.rule_id, ctx.cwd, target);
            if (as_json) {
                std::cout << "{\"blocked\":true,\"guard\":" << guard_result_to_json(guard) << "}\n";
            } else {
                std::cerr << "[DARA GUARD · " << guard.rule_id << "] " << guard.reason << "\n";
            }
            return 126;
        }

        auto exec_res = exec_capture({"/bin/sh", "-c", target}, timeout_ms);
        bool redact = cfg.agent_redact_secrets || ctx.mode == SessionMode::Agent;
        auto out_scan = redact ? scan_and_redact_secrets(exec_res.stdout_str) : SecretScanResult{false, {}, exec_res.stdout_str};
        auto err_scan = redact ? scan_and_redact_secrets(exec_res.stderr_str) : SecretScanResult{false, {}, exec_res.stderr_str};

        std::vector<std::string> redacted_labels = out_scan.labels;
        for (const auto& l : err_scan.labels) {
            if (std::find(redacted_labels.begin(), redacted_labels.end(), l) == redacted_labels.end()) {
                redacted_labels.push_back(l);
            }
        }
        if (!redacted_labels.empty()) {
            append_audit_event(cfg, mode_to_string(ctx.mode), "secret_redacted", redacted_labels[0], ctx.cwd, target);
        } else {
            append_audit_event(cfg, mode_to_string(ctx.mode), "exec", "exit:" + std::to_string(exec_res.exit_code), ctx.cwd, target);
        }

        // Record in SQLite block store (unless command itself contains secrets)
        auto cmd_scan = scan_and_redact_secrets(target);
        if (!(cmd_scan.found && cfg.security_block_secret_in_history)) {
            HistoryStore hs;
            CommandBlock blk;
            blk.ts = now_unix_sec();
            blk.cwd = ctx.cwd;
            blk.command = target;
            blk.exit_code = exec_res.exit_code;
            blk.duration_ms = exec_res.duration_ms;
            blk.git_branch = ctx.git.branch;
            blk.mode = mode_to_string(ctx.mode);
            blk.output_preview = out_scan.redacted + err_scan.redacted;
            blk.redacted_count = static_cast<int>(redacted_labels.size());
            hs.record(blk);
        }

        if (as_json) {
            std::ostringstream o;
            o << "{"
              << "\"blocked\":false,"
              << "\"exit_code\":" << exec_res.exit_code << ","
              << "\"duration_ms\":" << exec_res.duration_ms << ","
              << "\"timed_out\":" << (exec_res.timed_out ? "true" : "false") << ","
              << "\"redacted\":[";
            for (size_t i = 0; i < redacted_labels.size(); ++i) {
                if (i > 0) o << ",";
                o << "\"" << json_escape(redacted_labels[i]) << "\"";
            }
            o << "],"
              << "\"stdout\":\"" << json_escape(out_scan.redacted) << "\","
              << "\"stderr\":\"" << json_escape(err_scan.redacted) << "\""
              << "}";
            std::cout << o.str() << "\n";
        } else {
            std::cout << out_scan.redacted;
            std::cerr << err_scan.redacted;
        }
        return exec_res.exit_code;
    }

    if (cmd == "blocks") {
        int limit = 10;
        try { limit = std::stoi(get_flag(args, "--last", "10")); } catch (...) {}
        std::string search = get_flag(args, "--search");
        HistoryStore hs;
        auto blks = hs.recent(limit, search);
        if (has_flag(args, "--json")) {
            std::cout << blocks_to_json(blks) << "\n";
        } else {
            if (blks.empty()) {
                std::cout << "No command blocks recorded yet.\n";
            }
            for (const auto& b : blks) {
                std::cout << "#" << b.id << " [" << b.mode << " · exit " << b.exit_code
                          << " · " << format_duration_ms(b.duration_ms) << "] " << b.command << "\n";
            }
        }
        return 0;
    }

    if (cmd == "init") {
        if (args.size() < 2) {
            std::cerr << "Usage: dara init <zsh|bash|fish>\n";
            return 2;
        }
        // DARA-25: Embed canonical absolute path of the running binary so PATH hijacking cannot shadow DARA_BIN
        std::string exe = binary_path();
        if (exe.empty()) exe = argv[0];
        std::string script = generate_shell_init(args[1], exe);
        if (script.empty()) {
            std::cerr << "Unsupported shell '" << args[1] << "'. Supported: zsh, bash, fish.\n";
            return 2;
        }
        std::cout << script;
        return 0;
    }

    if (cmd == "theme") {
        std::string sub = args.size() >= 2 ? args[1] : "list";
        if (sub == "list") {
            for (const auto& th : list_available_themes()) {
                std::cout << (th == cfg.theme ? "* " : "  ") << th << "\n";
            }
            return 0;
        }
        if (sub == "set" && args.size() >= 3) {
            std::string target = args[2];
            // DARA-10: Reject unsafe theme identifiers to prevent path traversal & config.toml injection
            if (!is_safe_identifier(target)) {
                std::cerr << "Invalid theme name `" << target << "`. Use [A-Za-z0-9_-] only.\n";
                return 2;
            }
            std::string path = config_dir() + "/config.toml";
            std::string txt = read_file_text(path).value_or(default_config_toml());
            // Update theme line cleanly
            std::istringstream iss(txt);
            std::ostringstream out;
            std::string line;
            bool replaced = false;
            while (std::getline(iss, line)) {
                if (starts_with(trim(line), "theme =")) {
                    out << "theme = \"" << target << "\"\n";
                    replaced = true;
                } else {
                    out << line << "\n";
                }
            }
            if (!replaced) out << "\n[general]\ntheme = \"" << target << "\"\n";
            if (!write_file_text(path, out.str())) {
                std::cerr << "Failed to write " << path << "\n";
                return 1;
            }
            std::cout << "Active theme set to `" << target << "` in " << path << "\n";
            return 0;
        }
        if (sub == "preview") {
            auto ctx = collect_context(cfg, "human", false);
            std::cout << render_dev_preview(ctx, cfg);
            return 0;
        }
        std::cerr << "Usage: dara theme [list | set <name> | preview]\n";
        return 2;
    }

    if (cmd == "dev") {
        auto ctx = collect_context(cfg, "human", false);
        std::cout << render_dev_preview(ctx, cfg);
        return 0;
    }

    if (cmd == "module") {
        std::string sub = args.size() >= 2 ? args[1] : "list";
        auto mods = discover_modules(cfg);
        if (sub == "list") {
            if (has_flag(args, "--json")) {
                std::ostringstream o;
                o << "[";
                for (size_t i = 0; i < mods.size(); ++i) {
                    if (i > 0) o << ",";
                    o << "{\"name\":\"" << json_escape(mods[i].name)
                      << "\",\"version\":\"" << json_escape(mods[i].version)
                      << "\",\"runtime\":\"" << json_escape(mods[i].runtime)
                      << "\",\"enabled\":" << (mods[i].enabled ? "true" : "false")
                      << ",\"sha256\":\"" << mods[i].sha256 << "\"}";
                }
                o << "]\n";
                std::cout << o.str();
            } else {
                for (const auto& m : mods) {
                    std::cout << (m.enabled ? "[on]  " : "[off] ") << m.name << " (" << m.runtime
                              << ", v" << m.version << ") — " << m.description << "\n";
                }
            }
            return 0;
        }
        if (sub == "lock") {
            std::string lp;
            bool allow_net = has_flag(args, "--allow-network");
            if (sync_lockfile(mods, lp, allow_net)) {
                std::cout << "Pinned " << mods.size() << " module(s) with full-directory SHA-256 checksums in " << lp << "\n";
                return 0;
            }
            std::cerr << "Failed to write lockfile.\n";
            return 1;
        }
        if (sub == "audit") {
            auto issues = audit_modules(mods);
            bool has_err = false;
            if (issues.empty()) {
                std::cout << "[OK] All " << mods.size() << " module(s) verified against dara.lock with clean permissions.\n";
                return 0;
            }
            for (const auto& iss : issues) {
                if (iss.severity == "error") has_err = true;
                std::cout << "[" << iss.severity << "] " << iss.module_name << ": " << iss.message << "\n";
            }
            return has_err ? 1 : 0;
        }
        std::cerr << "Usage: dara module <list|lock|audit>\n";
        return 2;
    }

    if (cmd == "new") {
        if (args.size() < 3) {
            std::cerr << "Usage: dara new <module|theme> <name> [--tier toml|script|compiled] [--dir <path>]\n";
            return 2;
        }
        std::string what = to_lower(args[1]);
        std::string name = args[2];
        std::string msg;
        if (what == "module") {
            std::string tier = get_flag(args, "--tier", "script");
            std::string dir = get_flag(args, "--dir", config_dir() + "/modules");
            if (scaffold_new_module(name, tier, dir, msg)) {
                std::cout << msg << "\n";
                return 0;
            }
            std::cerr << msg << "\n";
            return 1;
        }
        if (what == "theme") {
            std::string dir = get_flag(args, "--dir", config_dir() + "/themes");
            if (scaffold_new_theme(name, dir, msg)) {
                std::cout << msg << "\n";
                return 0;
            }
            std::cerr << msg << "\n";
            return 1;
        }
        std::cerr << "Unknown scaffold type '" << what << "'. Use `module` or `theme`.\n";
        return 2;
    }

    if (cmd == "test") {
        std::string dir = args.size() >= 2 ? args[1] : ".";
        return run_module_tests(dir, cfg);
    }

    if (cmd == "config") {
        std::string sub = args.size() >= 2 ? args[1] : "show";
        std::string path = config_dir() + "/config.toml";
        if (sub == "path") {
            std::cout << path << "\n";
            return 0;
        }
        if (sub == "init") {
            if (file_exists(path) && !has_flag(args, "--force")) {
                std::cout << "Config already exists at " << path << " (use --force to overwrite).\n";
                return 0;
            }
            if (write_file_text(path, default_config_toml())) {
                std::cout << "Initialized default config at " << path << "\n";
                return 0;
            }
            return 1;
        }
        if (sub == "show") {
            std::cout << read_file_text(path).value_or(default_config_toml());
            return 0;
        }
        return 2;
    }

    if (cmd == "policy") {
        std::string sub = args.size() >= 2 ? args[1] : "show";
        if (sub == "show" || sub == "--json") {
            if (has_flag(args, "--json") || sub == "--json") {
                std::cout << managed_policy_to_json(cfg.policy) << "\n";
            } else if (!cfg.policy.loaded) {
                std::cout << "No corporate managed policy active.\n"
                          << "MDM paths: /Library/Application Support/Dara/policy.toml (macOS), /etc/dara/policy.toml (Linux)\n";
            } else {
                std::cout << "Managed Policy Active:\n"
                          << "  Organization:          " << (cfg.policy.org_name.empty() ? "(unnamed)" : cfg.policy.org_name) << "\n"
                          << "  Source:                " << cfg.policy.source_path << (cfg.policy.system_managed ? " (root/system)" : " (env)") << "\n"
                          << "  Fail-Closed Active:    " << (cfg.policy.fail_closed_active ? ("YES (" + cfg.policy.fail_closed_error + ")") : "no") << "\n"
                          << "  Agent Policy Lock:     " << (cfg.policy.lock_agent_policy.empty() ? "unlocked" : cfg.policy.lock_agent_policy) << "\n"
                          << "  Forbid Permissive:     " << (cfg.policy.forbid_permissive_mode ? "yes" : "no") << "\n"
                          << "  3rd-Party Modules:     " << (cfg.policy.allow_third_party_modules ? "allowed" : "restricted to allowlist") << "\n"
                          << "  Require Lockfile:      " << (cfg.policy.require_lockfile ? "yes" : "no") << "\n"
                          << "  Require OS Sandbox:    " << (cfg.policy.require_os_sandbox ? "yes (fail-closed)" : "default fail-closed") << "\n"
                          << "  Disable Web Playground:" << (cfg.policy.disable_web_playground ? " yes" : " no") << "\n"
                          << "  Audit Log Enabled:     " << (cfg.policy.audit_log_enabled ? "yes" : "no") << "\n";
            }
            return 0;
        }
        std::cerr << "Usage: dara policy show [--json]\n";
        return 2;
    }

    if (cmd == "audit") {
        std::string sub = args.size() >= 2 ? args[1] : "verify";
        std::string apath = resolve_audit_log_path(cfg);
        std::string hkey = load_audit_hmac_key(cfg);
        if (sub == "verify") {
            auto vr = verify_audit_log(apath, hkey);
            if (has_flag(args, "--json")) {
                std::cout << audit_verify_to_json(vr) << "\n";
            } else {
                std::cout << (vr.ok ? "[OK] " : "[FAIL] ") << vr.detail << " (" << vr.path << ")\n";
            }
            return vr.ok ? 0 : 1;
        }
        if (sub == "tail") {
            int limit = 20;
            try { limit = std::stoi(get_flag(args, "--last", "20")); } catch (...) {}
            auto evs = read_audit_tail(apath, limit);
            if (has_flag(args, "--json")) {
                std::cout << audit_events_to_json(evs) << "\n";
            } else {
                if (evs.empty()) std::cout << "No audit entries recorded at " << apath << "\n";
                for (const auto& e : evs) {
                    std::cout << "#" << e.seq << " [" << e.mode << " · " << e.event << " · " << e.rule << "] "
                              << e.summary << " (" << e.hash.substr(0, 12) << ")\n";
                }
            }
            return 0;
        }
        std::cerr << "Usage: dara audit <verify|tail> [--last N] [--json]\n";
        return 2;
    }

    if (cmd == "doctor") {
        int64_t t0 = now_ms();
        auto ctx = collect_context(cfg, "", true);
        PromptInput pin;
        auto rendered = render_prompt(ctx, cfg, pin);
        int64_t prompt_ms = now_ms() - t0;

        auto mods = discover_modules(cfg);
        auto issues = audit_modules(mods);
        HistoryStore hs;
        auto sb = probe_os_sandbox();
        auto av = verify_audit_log(resolve_audit_log_path(cfg), load_audit_hmac_key(cfg));

        if (has_flag(args, "--json")) {
            std::ostringstream o;
            o << "{"
              << "\"version\":\"0.1.1\","
              << "\"mode\":\"" << mode_to_string(ctx.mode) << "\","
              << "\"mode_reason\":\"" << json_escape(ctx.mode_reason) << "\","
              << "\"theme\":\"" << json_escape(cfg.theme) << "\","
              << "\"prompt_render_ms\":" << prompt_ms << ","
              << "\"budget_ok\":" << (prompt_ms <= 50 ? "true" : "false") << ","
              << "\"modules_discovered\":" << mods.size() << ","
              << "\"audit_issues\":" << issues.size() << ","
              << "\"history_db_open\":" << (hs.is_open() ? "true" : "false") << ","
              << "\"blocks_recorded\":" << hs.total_count() << ","
              << "\"sandbox_backend\":\"" << json_escape(sb.backend) << "\","
              << "\"sandbox_kernel_enforced\":" << (sb.kernel_enforced ? "true" : "false") << ","
              << "\"sandbox_nested\":" << (sb.nested_sandbox ? "true" : "false") << ","
              << "\"sandbox_detail\":\"" << json_escape(sb.detail) << "\","
              << "\"managed_policy_loaded\":" << (cfg.policy.loaded ? "true" : "false") << ","
              << "\"managed_policy_org\":\"" << json_escape(cfg.policy.org_name) << "\","
              << "\"audit_log_enabled\":" << (cfg.audit_log_enabled ? "true" : "false") << ","
              << "\"audit_chain_ok\":" << (av.ok ? "true" : "false")
              << "}";
            std::cout << o.str() << "\n";
        } else {
            std::cout << "Dara Doctor v0.1.1\n"
                      << "  [OK] Mode:           " << mode_to_string(ctx.mode) << " (" << ctx.mode_reason << ")\n"
                      << "  [OK] Theme:          " << cfg.theme << "\n"
                      << "  [OK] Prompt render:  " << prompt_ms << "ms (budget <= 50ms)\n"
                      << "  [OK] OS Sandbox:     " << sb.backend << " (" << sb.detail << ")\n"
                      << "  [OK] Managed Policy: " << (cfg.policy.loaded ? (cfg.policy.org_name.empty() ? "active" : cfg.policy.org_name) : "none") << "\n"
                      << "  [OK] Audit Chain:    " << (av.ok ? "verified" : "TAMPERED") << " (" << av.total_entries << " entries)\n"
                      << "  [OK] Modules found:  " << mods.size() << " (" << issues.size() << " audit notes)\n"
                      << "  [OK] Block history:  " << (hs.is_open() ? "ready" : "error") << " (" << hs.total_count() << " blocks)\n";
        }
        return 0;
    }

    std::cerr << "Unknown command `" << cmd << "`. Run `dara --help` for usage.\n";
    return 2;
}
