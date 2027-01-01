#include "shell/shell.hpp"
#include "common/util.hpp"
#include "core/context.hpp"
#include "history/history.hpp"
#include "modules/modules.hpp"
#include "prompt/prompt.hpp"
#include "security/audit.hpp"
#include "security/security.hpp"

#include <algorithm>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <poll.h>
#include <sstream>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#ifdef __APPLE__
#include <util.h>
#else
#include <pty.h>
#endif

namespace dara {

namespace {

volatile sig_atomic_t g_child_pid = 0;

void handle_sigint(int) {
    pid_t pid = static_cast<pid_t>(g_child_pid);
    if (pid > 0) {
        kill(-pid, SIGINT);
    }
}

bool is_protected_agent_env_key(const std::string& key) {
    std::string u = to_lower(trim(key));
    return starts_with(u, "antigravity") || starts_with(u, "claude") ||
           starts_with(u, "cursor") || starts_with(u, "codex") ||
           starts_with(u, "windsurf") || starts_with(u, "dara_") ||
           starts_with(u, "xdg_") || u == "home" ||
           u == "aider" || u == "openhands" || u == "agent_mode" ||
           u == "ai_agent" || u == "ci" || u == "github_actions" ||
           u == "gitlab_ci" || u == "buildkite" || u == "jenkins_url" ||
           u == "circleci";
}

class RawTerminalGuard {
public:
    RawTerminalGuard() {
        if (isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &orig_) == 0) {
            struct termios raw = orig_;
            raw.c_lflag &= static_cast<tcflag_t>(~(ECHO | ICANON | IEXTEN));
            raw.c_iflag &= static_cast<tcflag_t>(~(IXON | ICRNL));
            raw.c_cc[VMIN] = 1;
            raw.c_cc[VTIME] = 0;
            if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) == 0) active_ = true;
        }
    }
    ~RawTerminalGuard() { restore(); }
    void restore() {
        if (active_) {
            tcsetattr(STDIN_FILENO, TCSAFLUSH, &orig_);
            active_ = false;
        }
    }
    bool active() const { return active_; }

private:
    struct termios orig_ {};
    bool active_ = false;
};

bool is_builtin_cmd(const std::string& w) {
    static const std::vector<std::string> builtins = {
        "cd", "export", "unset", "alias", "theme", "mode", "blocks", "history", "help", "exit", "clear"
    };
    return std::find(builtins.begin(), builtins.end(), w) != builtins.end();
}

std::string syntax_highlight_line(const std::string& buf, bool use_color) {
    if (!use_color || buf.empty()) return buf;
    std::ostringstream out;
    bool first_word = true;
    size_t i = 0;
    while (i < buf.size()) {
        if (std::isspace(static_cast<unsigned char>(buf[i]))) {
            out << buf[i++];
            continue;
        }
        if (buf[i] == '"' || buf[i] == '\'') {
            char q = buf[i];
            size_t start = i++;
            while (i < buf.size() && buf[i] != q) {
                if (buf[i] == '\\' && q == '"' && i + 1 < buf.size()) i++;
                i++;
            }
            if (i < buf.size()) i++;
            out << "\033[38;5;221m" << buf.substr(start, i - start) << "\033[0m";
            first_word = false;
            continue;
        }
        if (buf[i] == '|' || buf[i] == ';' || buf[i] == '&') {
            out << "\033[1;38;5;207m" << buf[i++] << "\033[0m";
            first_word = true;
            continue;
        }
        size_t start = i;
        while (i < buf.size() && !std::isspace(static_cast<unsigned char>(buf[i])) &&
               buf[i] != '|' && buf[i] != ';' && buf[i] != '&') {
            i++;
        }
        std::string tok = buf.substr(start, i - start);
        if (first_word) {
            if (is_builtin_cmd(tok) || tok == "dara" || tok == "git" || tok == "cargo" || tok == "npm" ||
                tok == "python3" || tok == "ls" || tok == "cat" || tok == "echo" || tok == "make") {
                out << "\033[1;38;5;78m" << tok << "\033[0m";
            } else {
                out << "\033[38;5;252m" << tok << "\033[0m";
            }
            first_word = false;
        } else if (starts_with(tok, "-")) {
            out << "\033[38;5;81m" << tok << "\033[0m";
        } else {
            out << tok;
        }
    }
    return out.str();
}

std::string complete_token(const std::string& line) {
    auto sp = line.find_last_of(' ');
    std::string prefix = (sp == std::string::npos) ? line : line.substr(sp + 1);
    std::string before = (sp == std::string::npos) ? "" : line.substr(0, sp + 1);

    if (sp == std::string::npos) {
        static const std::vector<std::string> cmds = {
            "dara", "alias", "blocks", "cd", "clear", "exit", "export", "git", "help", "history", "mode", "theme", "unset"
        };
        for (const auto& c : cmds) {
            if (starts_with(c, prefix)) return c;
        }
    }

    std::string dir = ".";
    std::string file_pref = prefix;
    auto slash = prefix.find_last_of('/');
    if (slash != std::string::npos) {
        dir = prefix.substr(0, slash == 0 ? 1 : slash);
        file_pref = prefix.substr(slash + 1);
    }
    for (const auto& entry : list_dir_entries(expand_home(dir))) {
        if (starts_with(entry, file_pref)) {
            std::string completed = (slash == std::string::npos) ? entry : (prefix.substr(0, slash + 1) + entry);
            if (dir_exists(expand_home(completed))) completed += "/";
            return before + completed;
        }
    }
    return line;
}

// Raw interactive line editor with syntax highlighting, history browsing, Tab completion & ghost suggestions
bool read_interactive_line(
    const std::string& rendered_prompt,
    const HistoryStore& history,
    bool use_color,
    std::string& out_line
) {
    out_line.clear();
    std::cout << rendered_prompt << std::flush;

    // Non-TTY / piped fallback (essential for AI agents & scripted tests!)
    if (!isatty(STDIN_FILENO)) {
        if (!std::getline(std::cin, out_line)) return false;
        return true;
    }

    // Extract only the last line of prompt for clean single-line redraws
    std::string prompt_last_line = rendered_prompt;
    auto nl = rendered_prompt.find_last_of('\n');
    if (nl != std::string::npos) prompt_last_line = rendered_prompt.substr(nl + 1);

    auto recent_blocks = history.recent(100);
    int hist_idx = -1;
    std::string saved_draft;

    RawTerminalGuard raw;
    size_t cursor = 0;

    auto redraw = [&]() {
        std::string ghost;
        if (!out_line.empty() && cursor == out_line.size()) {
            if (auto sug = history.suggest_prefix(out_line)) {
                if (sug->size() > out_line.size()) ghost = sug->substr(out_line.size());
            }
        }
        std::cout << "\r" << prompt_last_line << syntax_highlight_line(out_line, use_color);
        if (!ghost.empty() && use_color) {
            std::cout << "\033[38;5;240m" << ghost << "\033[0m";
        }
        std::cout << "\033[K";
        size_t back = (out_line.size() - cursor) + ghost.size();
        if (back > 0) std::cout << "\033[" << back << "D";
        std::cout << std::flush;
    };

    while (true) {
        char ch = 0;
        ssize_t n = read(STDIN_FILENO, &ch, 1);
        if (n <= 0) {
            raw.restore();
            return false;
        }
        if (ch == '\r' || ch == '\n') {
            // Clear ghost text before newline
            std::cout << "\r" << prompt_last_line << syntax_highlight_line(out_line, use_color) << "\033[K\n" << std::flush;
            raw.restore();
            return true;
        }
        if (ch == 4) { // Ctrl-D
            if (out_line.empty()) {
                std::cout << "\n" << std::flush;
                raw.restore();
                return false;
            }
        } else if (ch == 3) { // Ctrl-C
            out_line.clear();
            cursor = 0;
            std::cout << "^C\n" << std::flush;
            raw.restore();
            return true;
        } else if (ch == 12) { // Ctrl-L
            std::cout << "\033[2J\033[H" << rendered_prompt << std::flush;
            redraw();
        } else if (ch == 1) { // Ctrl-A
            cursor = 0;
            redraw();
        } else if (ch == 5) { // Ctrl-E
            cursor = out_line.size();
            redraw();
        } else if (ch == 21) { // Ctrl-U
            out_line.clear();
            cursor = 0;
            redraw();
        } else if (ch == 6) { // Ctrl-F: accept ghost suggestion
            if (auto sug = history.suggest_prefix(out_line)) {
                out_line = *sug;
                cursor = out_line.size();
                redraw();
            }
        } else if (ch == '\t') {
            out_line = complete_token(out_line);
            cursor = out_line.size();
            redraw();
        } else if (ch == 127 || ch == 8) { // Backspace
            if (cursor > 0) {
                out_line.erase(cursor - 1, 1);
                cursor--;
                redraw();
            }
        } else if (ch == '\033') {
            char seq[2] = {0, 0};
            if (read(STDIN_FILENO, &seq[0], 1) == 1 && seq[0] == '[' &&
                read(STDIN_FILENO, &seq[1], 1) == 1) {
                if (seq[1] == 'A') { // Up
                    if (!recent_blocks.empty() && hist_idx + 1 < static_cast<int>(recent_blocks.size())) {
                        if (hist_idx == -1) saved_draft = out_line;
                        hist_idx++;
                        out_line = recent_blocks[static_cast<size_t>(hist_idx)].command;
                        cursor = out_line.size();
                        redraw();
                    }
                } else if (seq[1] == 'B') { // Down
                    if (hist_idx >= 0) {
                        hist_idx--;
                        out_line = (hist_idx == -1) ? saved_draft : recent_blocks[static_cast<size_t>(hist_idx)].command;
                        cursor = out_line.size();
                        redraw();
                    }
                } else if (seq[1] == 'C') { // Right
                    if (cursor < out_line.size()) {
                        cursor++;
                    } else if (auto sug = history.suggest_prefix(out_line)) {
                        out_line = *sug;
                        cursor = out_line.size();
                    }
                    redraw();
                } else if (seq[1] == 'D') { // Left
                    if (cursor > 0) cursor--;
                    redraw();
                }
            }
        } else if (static_cast<unsigned char>(ch) >= 32) {
            out_line.insert(cursor, 1, ch);
            cursor++;
            redraw();
        }
    }
}

struct PtyExecResult {
    int exit_code = 0;
    int64_t duration_ms = 0;
    std::string captured_output;
};

PtyExecResult execute_in_pty_or_subshell(const std::string& command) {
    PtyExecResult res;
    int64_t t0 = now_ms();

    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
        auto r = exec_capture({"/bin/sh", "-c", command}, 0);
        if (!r.stdout_str.empty()) { std::cout << r.stdout_str << std::flush; }
        if (!r.stderr_str.empty()) { std::cerr << r.stderr_str << std::flush; }
        res.exit_code = r.exit_code;
        res.duration_ms = r.duration_ms;
        res.captured_output = r.stdout_str + r.stderr_str;
        return res;
    }

    struct winsize ws {};
    ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws);

    int master_fd = -1;
    pid_t pid = forkpty(&master_fd, nullptr, nullptr, &ws);
    if (pid < 0) {
        res.exit_code = 1;
        return res;
    }
    if (pid == 0) {
        setpgid(0, 0);
        execl("/bin/sh", "sh", "-c", command.c_str(), nullptr);
        _exit(127);
    }

    g_child_pid = pid;
    char buf[4096];
    constexpr size_t MAX_BLOCK = 16384;

    while (true) {
        struct pollfd pfds[2];
        pfds[0] = {master_fd, POLLIN, 0};
        pfds[1] = {STDIN_FILENO, POLLIN, 0};
        int pr = poll(pfds, 2, 100);
        if (pr > 0) {
            if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
                ssize_t n = read(master_fd, buf, sizeof(buf));
                if (n > 0) {
                    ssize_t wr = write(STDOUT_FILENO, buf, static_cast<size_t>(n));
                    (void)wr;
                    if (res.captured_output.size() < MAX_BLOCK) {
                        res.captured_output.append(buf, static_cast<size_t>(n));
                    }
                } else {
                    break;
                }
            }
            if (pfds[1].revents & POLLIN) {
                ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
                if (n > 0) {
                    ssize_t wr = write(master_fd, buf, static_cast<size_t>(n));
                    (void)wr;
                }
            }
        } else {
            int st = 0;
            if (waitpid(pid, &st, WNOHANG) == pid) {
                if (WIFEXITED(st)) res.exit_code = WEXITSTATUS(st);
                else if (WIFSIGNALED(st)) res.exit_code = 128 + WTERMSIG(st);
                break;
            }
        }
    }

    close(master_fd);

    // DARA-11: Mask SIGINT while clearing g_child_pid and reaping child to eliminate PID-recycling race
    sigset_t block_set, prev_set;
    sigemptyset(&block_set);
    sigaddset(&block_set, SIGINT);
    sigprocmask(SIG_BLOCK, &block_set, &prev_set);
    g_child_pid = 0;
    int st = 0;
    if (waitpid(pid, &st, 0) == pid) {
        if (WIFEXITED(st)) res.exit_code = WEXITSTATUS(st);
        else if (WIFSIGNALED(st)) res.exit_code = 128 + WTERMSIG(st);
    }
    sigprocmask(SIG_SETMASK, &prev_set, nullptr);
    res.duration_ms = now_ms() - t0;
    res.captured_output = strip_ansi(res.captured_output);
    return res;
}

} // namespace

int run_native_shell(Config cfg, const std::string& cli_mode_override) {
    // DARA-11: Use sigaction with SA_RESTART instead of legacy signal()
    struct sigaction sa {};
    sa.sa_handler = handle_sigint;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    sigaction(SIGINT, &sa, nullptr);

    std::string mode_override = cli_mode_override;
    HistoryStore history;
    std::map<std::string, std::string> aliases = {
        {"ll", "ls -la"},
        {"gs", "git status -s"}
    };

    auto init_ctx = collect_context(cfg, mode_override, true);
    // DARA-06: Latch agent/CI mode if session begins in Agent/CI mode (or switches into it)
    bool agent_session_latched = (init_ctx.mode == SessionMode::Agent || init_ctx.mode == SessionMode::Ci);
    if ((init_ctx.mode == SessionMode::Agent || init_ctx.mode == SessionMode::Ci) && cfg.agent_disable_pagers) {
        setenv("PAGER", "cat", 1);
        setenv("GIT_PAGER", "cat", 1);
        setenv("NO_COLOR", "1", 1);
        setenv("DEBIAN_FRONTEND", "noninteractive", 1);
    }

    if (init_ctx.mode == SessionMode::Human && isatty(STDOUT_FILENO)) {
        std::cout << "\033[1;38;5;75mDara Native Shell\033[0m \033[38;5;244mv0.1.1 · theme: "
                  << cfg.theme << " · mode: " << mode_to_string(init_ctx.mode)
                  << " · type `help` for native commands\033[0m\n";
    }

    int last_exit = 0;
    int64_t last_dur = 0;

    while (true) {
        auto ctx = collect_context(cfg, mode_override, true);
        auto mods = discover_modules(cfg);
        PromptInput pin;
        pin.last_exit_code = last_exit;
        pin.last_duration_ms = last_dur;
        pin.wrap = ShellWrap::None;
        pin.extra_segments = evaluate_module_segments(mods, ctx, cfg);

        std::string prompt = render_prompt(ctx, cfg, pin);
        bool use_color = (ctx.mode == SessionMode::Human || ctx.mode == SessionMode::Hybrid) && !has_env("NO_COLOR");

        std::string line;
        if (!read_interactive_line(prompt, history, use_color, line)) {
            break;
        }
        std::string cmd = trim(line);
        if (cmd.empty()) continue;

        // Transient prompt collapse on interactive TTY
        if (cfg.transient_prompt && ctx.mode == SessionMode::Human && isatty(STDOUT_FILENO)) {
            auto lines = std::count(prompt.begin(), prompt.end(), '\n');
            if (lines > 0) {
                std::cout << "\033[" << (lines + 1) << "A\r\033[J"
                          << render_transient_prompt(ctx, cfg, last_exit, cmd) << "\n" << std::flush;
            }
        }

        // Expand simple alias on first token
        auto sp = cmd.find(' ');
        std::string first = (sp == std::string::npos) ? cmd : cmd.substr(0, sp);
        if (aliases.count(first)) {
            cmd = aliases[first] + (sp == std::string::npos ? "" : cmd.substr(sp));
            sp = cmd.find(' ');
            first = (sp == std::string::npos) ? cmd : cmd.substr(0, sp);
        }

        // Built-in commands
        if (first == "exit" || first == "quit") {
            int code = 0;
            if (sp != std::string::npos) {
                try { code = std::stoi(trim(cmd.substr(sp + 1))); } catch (...) {}
            }
            return code;
        }
        if (first == "help") {
            std::cout << "Dara Native Shell Built-ins:\n"
                      << "  cd [dir]            Change directory\n"
                      << "  export K=V          Set environment variable\n"
                      << "  unset K             Unset environment variable\n"
                      << "  alias [k=v]         List or define aliases\n"
                      << "  theme [name]        List or hot-switch theme (obsidian, minimal, cyber, paper)\n"
                      << "  mode [mode]         Switch mode (auto, human, agent, hybrid)\n"
                      << "  blocks [N]          Show last N captured native command blocks\n"
                      << "  history [query]     Search SQLite command history\n"
                      << "  clear / exit        Clear screen or exit shell\n";
            last_exit = 0; last_dur = 0;
            continue;
        }
        if (first == "clear") {
            std::cout << "\033[2J\033[H" << std::flush;
            last_exit = 0; last_dur = 0;
            continue;
        }
        if (first == "cd") {
            std::string target = (sp == std::string::npos) ? home_dir() : expand_home(trim(cmd.substr(sp + 1)));
            if (target == "-") target = get_env_str("OLDPWD", home_dir());
            std::string old = ctx.cwd;
            if (chdir(target.c_str()) == 0) {
                setenv("OLDPWD", old.c_str(), 1);
                char nb[4096];
                if (getcwd(nb, sizeof(nb))) setenv("PWD", nb, 1);
                last_exit = 0;
            } else {
                std::cerr << "cd: no such directory: " << target << "\n";
                last_exit = 1;
            }
            last_dur = 0;
            continue;
        }
        if (first == "export") {
            if (sp != std::string::npos) {
                std::string arg = trim(cmd.substr(sp + 1));
                auto sec = scan_and_redact_secrets(cmd);
                if (sec.found && cfg.security_block_secret_in_history) {
                    std::cerr << "\033[38;5;220m[dara-guard] Secret detected in export — excluded from persistent history.\033[0m\n";
                }
                auto eq = arg.find('=');
                if (eq != std::string::npos) {
                    std::string k = trim(arg.substr(0, eq));
                    if (agent_session_latched && is_protected_agent_env_key(k)) {
                        std::cerr << "[dara-guard] Agent policy blocks overriding protected variable `" << k << "`.\n";
                        last_exit = 126; last_dur = 0;
                        continue;
                    }
                    std::string v = trim(arg.substr(eq + 1));
                    if (v.size() >= 2 && ((v.front() == '"' && v.back() == '"') || (v.front() == '\'' && v.back() == '\''))) {
                        v = v.substr(1, v.size() - 2);
                    }
                    setenv(k.c_str(), v.c_str(), 1);
                }
            }
            last_exit = 0; last_dur = 0;
            continue;
        }
        if (first == "unset") {
            if (sp != std::string::npos) {
                std::string k = trim(cmd.substr(sp + 1));
                if (agent_session_latched && is_protected_agent_env_key(k)) {
                    std::cerr << "[dara-guard] Agent policy blocks unsetting protected variable `" << k << "`.\n";
                    last_exit = 126; last_dur = 0;
                    continue;
                }
                unsetenv(k.c_str());
            }
            last_exit = 0; last_dur = 0;
            continue;
        }
        if (first == "alias") {
            if (sp == std::string::npos) {
                for (const auto& [k, v] : aliases) std::cout << "alias " << k << "='" << v << "'\n";
            } else {
                std::string arg = trim(cmd.substr(sp + 1));
                auto eq = arg.find('=');
                if (eq != std::string::npos) {
                    std::string k = trim(arg.substr(0, eq));
                    std::string v = trim(arg.substr(eq + 1));
                    if (v.size() >= 2 && (v.front() == '\'' || v.front() == '"')) v = v.substr(1, v.size() - 2);
                    aliases[k] = v;
                }
            }
            last_exit = 0; last_dur = 0;
            continue;
        }
        if (first == "theme") {
            if (sp == std::string::npos) {
                std::cout << "Active theme: " << cfg.theme << "\nAvailable: ";
                auto ths = list_available_themes();
                for (size_t i = 0; i < ths.size(); ++i) std::cout << (i ? ", " : "") << ths[i];
                std::cout << "\n";
            } else {
                std::string next_th = trim(cmd.substr(sp + 1));
                if (!is_safe_identifier(next_th)) {
                    std::cerr << "Invalid theme name `" << next_th << "`.\n";
                    last_exit = 2; last_dur = 0;
                    continue;
                }
                cfg.theme = next_th;
                std::cout << "Switched theme to `" << cfg.theme << "`.\n";
            }
            last_exit = 0; last_dur = 0;
            continue;
        }
        if (first == "mode") {
            if (sp == std::string::npos) {
                std::cout << "Current mode: " << mode_to_string(ctx.mode) << " (" << ctx.mode_reason << ")\n";
            } else {
                std::string req = to_lower(trim(cmd.substr(sp + 1)));
                // DARA-06: Forbid downgrading an agent-latched session to human/hybrid
                if (agent_session_latched && (req == "human" || req == "hybrid")) {
                    append_audit_event(cfg, mode_to_string(ctx.mode), "agent_downgrade_attempt", "agent-latch", ctx.cwd, cmd);
                    std::cerr << "[dara-guard] Agent policy blocks downgrading session mode to `" << req << "`.\n";
                    last_exit = 126; last_dur = 0;
                    continue;
                }
                mode_override = req;
                if (req == "agent" || req == "ci") agent_session_latched = true;
                if (mode_override == "auto") mode_override.clear();
                std::cout << "Mode updated.\n";
            }
            last_exit = 0; last_dur = 0;
            continue;
        }
        if (first == "blocks" || first == "history") {
            int limit = 10;
            std::string search;
            if (sp != std::string::npos) {
                std::string arg = trim(cmd.substr(sp + 1));
                if (first == "blocks") {
                    try { limit = std::stoi(arg); } catch (...) { search = arg; }
                } else {
                    search = arg;
                }
            }
            auto blks = history.recent(limit, search);
            for (const auto& b : blks) {
                std::cout << "#" << b.id << " [" << (b.exit_code == 0 ? "ok" : "err:" + std::to_string(b.exit_code))
                          << " · " << format_duration_ms(b.duration_ms) << "] " << b.command << "\n";
            }
            last_exit = 0; last_dur = 0;
            continue;
        }

        // Security AST Guardrail Check
        auto guard = evaluate_command_guard(cmd, ctx, cfg);
        if (guard.action == GuardAction::Deny) {
            append_audit_event(cfg, mode_to_string(ctx.mode), "guard_deny", guard.rule_id, ctx.cwd, cmd);
            if (ctx.mode == SessionMode::Agent || ctx.mode == SessionMode::Ci) {
                std::cerr << guard_result_to_json(guard) << "\n";
            } else {
                std::cerr << "\033[1;38;5;203m[DARA GUARD · DENIED · " << guard.rule_id << "]\033[0m " << guard.reason << "\n";
            }
            last_exit = 126;
            last_dur = 0;
            continue;
        } else if (guard.action == GuardAction::Confirm) {
            std::cerr << "\033[1;38;5;203m[DARA AST GUARD · " << guard.rule_id << " (" << guard.severity << ")]\033[0m "
                      << guard.reason << "\n"
                      << "Type '" << guard.confirm_token << "' to proceed, or press Enter to cancel: " << std::flush;
            std::string confirm;
            if (!std::getline(std::cin, confirm) || trim(confirm) != guard.confirm_token) {
                append_audit_event(cfg, mode_to_string(ctx.mode), "guard_cancelled", guard.rule_id, ctx.cwd, cmd);
                std::cerr << "Command cancelled by Dara Guard.\n";
                last_exit = 126;
                last_dur = 0;
                continue;
            }
            append_audit_event(cfg, mode_to_string(ctx.mode), "guard_confirmed", guard.rule_id, ctx.cwd, cmd);
        }

        // Secret scan before execution & history persistence
        auto cmd_sec = scan_and_redact_secrets(cmd);
        if (cmd_sec.found && cfg.security_block_secret_in_history) {
            append_audit_event(cfg, mode_to_string(ctx.mode), "secret_detected_in_cmd", "history-hygiene", ctx.cwd, cmd);
            std::cerr << "\033[38;5;220m[dara-guard] Secret detected in command — omitted from persistent history.\033[0m\n";
        }

        if (cfg.agent_osc133) std::cout << osc133_output_start() << std::flush;
        auto exec_res = execute_in_pty_or_subshell(cmd);
        if (cfg.agent_osc133) std::cout << osc133_command_end(exec_res.exit_code) << std::flush;

        last_exit = exec_res.exit_code;
        last_dur = exec_res.duration_ms;

        // Persist structured command block (unless secret was in command)
        if (!(cmd_sec.found && cfg.security_block_secret_in_history)) {
            auto out_sec = scan_and_redact_secrets(exec_res.captured_output);
            CommandBlock blk;
            blk.ts = now_unix_sec();
            blk.cwd = ctx.cwd;
            blk.command = cmd;
            blk.exit_code = exec_res.exit_code;
            blk.duration_ms = exec_res.duration_ms;
            blk.git_branch = ctx.git.branch;
            blk.mode = mode_to_string(ctx.mode);
            blk.output_preview = out_sec.redacted;
            blk.redacted_count = static_cast<int>(out_sec.labels.size());
            history.record(blk);
        }
    }
    return 0;
}

} // namespace dara
