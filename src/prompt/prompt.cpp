#include "prompt/prompt.hpp"
#include "common/toml.hpp"
#include "common/util.hpp"

#include <algorithm>
#include <set>
#include <sstream>

namespace dara {

namespace {

std::string wrap_esc(const std::string& seq, ShellWrap wrap) {
    if (seq.empty()) return "";
    switch (wrap) {
        case ShellWrap::Zsh: return "%{" + seq + "%}";
        case ShellWrap::Bash: return "\\[" + seq + "\\]";
        case ShellWrap::None: return seq;
    }
    return seq;
}

// DARA-10: Allow only pure SGR color sequences (\033[<digits;>m) from custom themes
bool is_safe_sgr_ansi(const std::string& seq) {
    if (seq.size() < 3 || seq.size() > 36) return false;
    if (seq[0] != '\033' || seq[1] != '[' || seq.back() != 'm') return false;
    for (size_t i = 2; i + 1 < seq.size(); ++i) {
        char c = seq[i];
        if (!((c >= '0' && c <= '9') || c == ';')) return false;
    }
    return true;
}

// DARA-03: Sanitize dynamic text and escape shell-specific prompt expansion metacharacters
std::string safe_prompt_text(const std::string& raw, ShellWrap wrap) {
    std::string s = sanitize_terminal_text(raw);
    if (wrap == ShellWrap::Zsh) {
        s = replace_all(s, "%", "%%");
    } else if (wrap == ShellWrap::Bash) {
        s = replace_all(s, "\\", "\\\\");
        s = replace_all(s, "$", "\\$");
        s = replace_all(s, "`", "\\`");
    }
    return s;
}

std::string color_name_to_ansi(const std::string& name, const std::string& fallback) {
    std::string k = to_lower(trim(name));
    if (k.empty()) return fallback;
    if (starts_with(k, "\\033") || starts_with(k, "\033")) {
        std::string unesc = replace_all(trim(name), "\\033", "\033");
        return is_safe_sgr_ansi(unesc) ? unesc : fallback;
    }
    if (k == "blue") return "\033[1;38;5;75m";
    if (k == "cobalt") return "\033[1;38;5;26m";
    if (k == "purple" || k == "violet") return "\033[38;5;141m";
    if (k == "magenta") return "\033[1;38;5;207m";
    if (k == "green" || k == "emerald") return "\033[1;38;5;78m";
    if (k == "forest") return "\033[1;38;5;28m";
    if (k == "red" || k == "crimson") return "\033[1;38;5;203m";
    if (k == "yellow" || k == "amber") return "\033[38;5;220m";
    if (k == "orange") return "\033[38;5;209m";
    if (k == "cyan") return "\033[38;5;81m";
    if (k == "gray" || k == "muted") return "\033[38;5;244m";
    if (k == "white") return "\033[1;37m";
    if (k == "black" || k == "ink") return "\033[38;5;235m";
    return fallback;
}

std::string reset_seq(ShellWrap wrap, bool use_color) {
    return use_color ? wrap_esc("\033[0m", wrap) : "";
}

std::string paint(const std::string& text, const std::string& ansi, ShellWrap wrap, bool use_color) {
    if (!use_color || ansi.empty() || text.empty()) return text;
    return wrap_esc(ansi, wrap) + text + wrap_esc("\033[0m", wrap);
}

std::string find_theme_file(const std::string& name) {
    // DARA-10: Prevent path traversal in theme names
    if (!is_safe_identifier(name)) return "";
    std::vector<std::string> candidates = {
        config_dir() + "/themes/" + name + ".toml",
        binary_dir() + "/builtins/themes/" + name + ".toml",
        binary_dir() + "/../builtins/themes/" + name + ".toml",
        binary_dir() + "/../share/dara/builtins/themes/" + name + ".toml",
        data_dir() + "/builtins/themes/" + name + ".toml",
        data_dir() + "/themes/" + name + ".toml"
    };
    for (const auto& p : candidates) {
        if (file_exists(p)) return p;
    }
    return "";
}

} // namespace

std::string osc133_prompt_start(ShellWrap wrap) {
    return wrap_esc("\033]133;A\007", wrap);
}

std::string osc133_command_start(ShellWrap wrap) {
    return wrap_esc("\033]133;B\007", wrap);
}

std::string osc133_output_start() {
    return "\033]133;C\007";
}

std::string osc133_command_end(int exit_code) {
    return "\033]133;D;" + std::to_string(exit_code) + "\007";
}

ThemeStyle load_theme(const std::string& name, SessionMode mode) {
    ThemeStyle t;
    std::string effective = (mode == SessionMode::Agent || mode == SessionMode::Ci)
        ? "agent-plain"
        : to_lower(trim(name.empty() ? "obsidian" : name));
    t.name = effective;

    if (effective == "agent-plain") {
        t.layout = "agent-plain";
        t.use_color = false;
        t.glyph_prompt = "$";
        t.glyph_prompt_ascii = "$";
        return t;
    } else if (effective == "minimal") {
        t.layout = "single-line";
        t.color_dir = "\033[1;37m";
        t.color_git = "\033[38;5;246m";
        t.color_dirty = "\033[38;5;221m";
        t.color_runtime = "\033[38;5;244m";
        t.color_cloud = "\033[38;5;244m";
        t.color_ok = "\033[1;38;5;114m";
        t.color_err = "\033[1;38;5;203m";
        t.color_muted = "\033[38;5;242m";
    } else if (effective == "cyber") {
        t.layout = "powerline";
        t.color_dir = "\033[1;37;48;5;26m";
        t.color_git = "\033[1;37;48;5;55m";
        t.color_dirty = "\033[1;38;5;220;48;5;55m";
        t.color_runtime = "\033[1;37;48;5;130m";
        t.color_cloud = "\033[1;37;48;5;30m";
        t.color_ok = "\033[1;38;5;51m";
        t.color_err = "\033[1;38;5;197m";
        t.color_muted = "\033[38;5;105m";
        t.color_accent = "\033[38;5;207m";
    } else if (effective == "paper") {
        t.layout = "two-line";
        t.color_dir = "\033[1;38;5;26m";
        t.color_git = "\033[38;5;56m";
        t.color_dirty = "\033[38;5;166m";
        t.color_runtime = "\033[38;5;130m";
        t.color_cloud = "\033[38;5;24m";
        t.color_ok = "\033[1;38;5;28m";
        t.color_err = "\033[1;38;5;160m";
        t.color_muted = "\033[38;5;243m";
        t.color_accent = "\033[38;5;248m";
    }

    // Override from TOML theme file if present (enables user custom themes!)
    std::string tf = find_theme_file(effective);
    if (!tf.empty()) {
        TomlDoc doc;
        if (doc.load_file(tf)) {
            t.layout = doc.get_string("theme.layout", t.layout);
            t.use_color = doc.get_bool("theme.use_color", t.use_color);
            t.glyph_prompt = sanitize_terminal_text(doc.get_string("glyphs.prompt", t.glyph_prompt));
            t.glyph_prompt_ascii = sanitize_terminal_text(doc.get_string("glyphs.prompt_ascii", t.glyph_prompt_ascii));
            t.glyph_top = sanitize_terminal_text(doc.get_string("glyphs.top", t.glyph_top));
            t.glyph_bot = sanitize_terminal_text(doc.get_string("glyphs.bottom", t.glyph_bot));

            t.color_dir = color_name_to_ansi(doc.get_string("colors.dir"), t.color_dir);
            t.color_git = color_name_to_ansi(doc.get_string("colors.git"), t.color_git);
            t.color_dirty = color_name_to_ansi(doc.get_string("colors.dirty"), t.color_dirty);
            t.color_runtime = color_name_to_ansi(doc.get_string("colors.runtime"), t.color_runtime);
            t.color_cloud = color_name_to_ansi(doc.get_string("colors.cloud"), t.color_cloud);
            t.color_ok = color_name_to_ansi(doc.get_string("colors.ok"), t.color_ok);
            t.color_err = color_name_to_ansi(doc.get_string("colors.err"), t.color_err);
            t.color_muted = color_name_to_ansi(doc.get_string("colors.muted"), t.color_muted);
        }
    }

    if (has_env("NO_COLOR")) t.use_color = false;
    return t;
}

std::vector<std::string> list_available_themes() {
    std::set<std::string> names = {"obsidian", "minimal", "cyber", "paper", "agent-plain"};
    std::vector<std::string> dirs = {
        config_dir() + "/themes",
        binary_dir() + "/builtins/themes",
        binary_dir() + "/../builtins/themes",
        binary_dir() + "/../share/dara/builtins/themes",
        data_dir() + "/builtins/themes"
    };
    for (const auto& d : dirs) {
        for (const auto& f : list_dir_entries(d)) {
            if (ends_with(f, ".toml")) {
                names.insert(f.substr(0, f.size() - 5));
            }
        }
    }
    return std::vector<std::string>(names.begin(), names.end());
}

std::string render_prompt(const ContextSnapshot& ctx, const Config& cfg, const PromptInput& input) {
    std::string theme_name = input.theme_override.empty() ? cfg.theme : input.theme_override;
    ThemeStyle t = load_theme(theme_name, ctx.mode);
    bool ascii = use_ascii_icons(cfg, ctx.mode);
    bool emit_osc = cfg.agent_osc133 && (ctx.mode == SessionMode::Agent || ctx.mode == SessionMode::Hybrid || ctx.mode == SessionMode::Human);

    std::ostringstream out;
    if (emit_osc) out << osc133_prompt_start(input.wrap);

    // Agent / CI compact, deterministic, zero-bloat prompt
    if (ctx.mode == SessionMode::Agent || ctx.mode == SessionMode::Ci || t.layout == "agent-plain") {
        std::string base = safe_prompt_text(ctx.cwd_short, input.wrap);
        auto slash = base.find_last_of('/');
        if (slash != std::string::npos && slash + 1 < base.size()) base = base.substr(slash + 1);
        out << "dara:" << base;
        if (ctx.git.is_repo && !ctx.git.branch.empty()) {
            out << "[" << safe_prompt_text(ctx.git.branch, input.wrap) << (ctx.git.dirty ? "*" : "") << "]";
        }
        if (ctx.cloud.is_prod) out << "[PROD]";
        if (input.last_exit_code != 0) out << "[err:" << input.last_exit_code << "]";
        out << "$ ";
        if (emit_osc) out << osc133_command_start(input.wrap);
        return out.str();
    }

    // Prod Context Warning Banner for Humans
    if (ctx.cloud.is_prod && cfg.security_prod_context_banner) {
        std::string banner = (ascii ? "[!] PROD CONTEXT: " : "⚠ PROD CONTEXT: ") + safe_prompt_text(ctx.cloud.prod_reason, input.wrap);
        out << paint(" " + banner + " ", "\033[1;37;48;5;160m", input.wrap, t.use_color) << "\n";
    }

    // Build segment parts
    std::vector<std::string> left_parts;
    auto has_seg = [&](const std::string& s) {
        return std::find(cfg.prompt_left.begin(), cfg.prompt_left.end(), s) != cfg.prompt_left.end();
    };

    if (has_seg("dir")) {
        std::string icon = ascii ? "" : "◆ ";
        std::string safe_dir = safe_prompt_text(ctx.cwd_short, input.wrap);
        if (t.layout == "powerline") {
            left_parts.push_back(paint(" " + icon + safe_dir + " ", t.color_dir, input.wrap, t.use_color));
        } else {
            left_parts.push_back(paint(icon + safe_dir, t.color_dir, input.wrap, t.use_color));
        }
    }

    if (has_seg("git") && ctx.git.is_repo && !ctx.git.branch.empty()) {
        std::string gtxt = (ascii ? "git:" : "⎇ ") + safe_prompt_text(ctx.git.branch, input.wrap);
        if (ctx.git.dirty) gtxt += "*";
        if (ctx.git.ahead > 0) gtxt += (ascii ? " +" : " ↑") + std::to_string(ctx.git.ahead);
        if (ctx.git.behind > 0) gtxt += (ascii ? " -" : " ↓") + std::to_string(ctx.git.behind);
        if (t.layout == "powerline") {
            left_parts.push_back(paint(" " + gtxt + " ", ctx.git.dirty ? t.color_dirty : t.color_git, input.wrap, t.use_color));
        } else {
            left_parts.push_back(paint(gtxt, ctx.git.dirty ? t.color_dirty : t.color_git, input.wrap, t.use_color));
        }
    }

    if (has_seg("runtime") && !ctx.runtimes.empty() && t.layout != "single-line") {
        std::string rtxt;
        for (size_t i = 0; i < std::min<size_t>(ctx.runtimes.size(), 2); ++i) {
            if (i > 0) rtxt += " ";
            rtxt += ctx.runtimes[i].name;
            if (!ctx.runtimes[i].version.empty()) rtxt += ":" + ctx.runtimes[i].version;
        }
        if (t.layout == "powerline") {
            left_parts.push_back(paint(" " + rtxt + " ", t.color_runtime, input.wrap, t.use_color));
        } else {
            left_parts.push_back(paint((ascii ? "[" : "⚙ ") + rtxt + (ascii ? "]" : ""), t.color_runtime, input.wrap, t.use_color));
        }
    }

    if (has_seg("cloud")) {
        std::string ctxt;
        if (!ctx.cloud.k8s_context.empty()) ctxt = "k8s:" + ctx.cloud.k8s_context;
        else if (!ctx.cloud.aws_profile.empty()) ctxt = "aws:" + ctx.cloud.aws_profile;
        else if (!ctx.cloud.gcp_project.empty()) ctxt = "gcp:" + ctx.cloud.gcp_project;
        if (!ctxt.empty()) {
            ctxt = safe_prompt_text(ctxt, input.wrap);
            if (t.layout == "powerline") {
                left_parts.push_back(paint(" " + ctxt + " ", t.color_cloud, input.wrap, t.use_color));
            } else {
                left_parts.push_back(paint((ascii ? "(" : "☁ ") + ctxt + (ascii ? ")" : ""), t.color_cloud, input.wrap, t.use_color));
            }
        }
    }

    for (const auto& ex : input.extra_segments) {
        if (!ex.text.empty()) {
            std::string c = color_name_to_ansi(ex.color, t.color_muted);
            left_parts.push_back(paint(safe_prompt_text(ex.text, input.wrap), c, input.wrap, t.use_color));
        }
    }

    std::string arrow = ascii ? t.glyph_prompt_ascii : t.glyph_prompt;
    std::string status_color = (input.last_exit_code == 0) ? t.color_ok : t.color_err;

    if (t.layout == "single-line" || !cfg.prompt_newline) {
        for (size_t i = 0; i < left_parts.size(); ++i) {
            if (i > 0) out << " ";
            out << left_parts[i];
        }
        if (input.last_exit_code != 0) {
            out << " " << paint("[" + std::to_string(input.last_exit_code) + "]", t.color_err, input.wrap, t.use_color);
        }
        out << " " << paint(arrow, status_color, input.wrap, t.use_color) << " ";
    } else if (t.layout == "powerline") {
        for (size_t i = 0; i < left_parts.size(); ++i) {
            if (i > 0) out << " ";
            out << left_parts[i];
        }
        if (input.last_duration_ms >= 50) {
            out << " " << paint(" " + format_duration_ms(input.last_duration_ms) + " ", "\033[38;5;51;48;5;17m", input.wrap, t.use_color);
        }
        if (input.last_exit_code != 0) {
            out << " " << paint(" " + std::string(ascii ? "x" : "✘") + " " + std::to_string(input.last_exit_code) + " ", "\033[1;37;48;5;160m", input.wrap, t.use_color);
        }
        out << "\n" << paint(arrow, status_color, input.wrap, t.use_color) << " ";
    } else {
        // Two-line geometric (Obsidian / Paper)
        std::string top_g = ascii ? "+-" : t.glyph_top;
        std::string bot_g = ascii ? "+-" : t.glyph_bot;
        out << paint(top_g, t.color_accent, input.wrap, t.use_color) << " ";
        for (size_t i = 0; i < left_parts.size(); ++i) {
            if (i > 0) out << "  ";
            out << left_parts[i];
        }
        if (input.last_duration_ms >= 50) {
            out << "  " << paint(format_duration_ms(input.last_duration_ms), t.color_muted, input.wrap, t.use_color);
        }
        if (input.last_exit_code != 0) {
            out << "  " << paint(std::string(ascii ? "[err " : "✘ ") + std::to_string(input.last_exit_code) + (ascii ? "]" : ""), t.color_err, input.wrap, t.use_color);
        }
        out << "\n" << paint(bot_g, t.color_accent, input.wrap, t.use_color)
            << paint(arrow, status_color, input.wrap, t.use_color) << " ";
    }

    out << reset_seq(input.wrap, t.use_color);
    if (emit_osc) out << osc133_command_start(input.wrap);
    return out.str();
}

std::string render_right_prompt(const ContextSnapshot& ctx, const Config& cfg, const PromptInput& input) {
    if (ctx.mode == SessionMode::Agent || ctx.mode == SessionMode::Ci) return "";
    ThemeStyle t = load_theme(input.theme_override.empty() ? cfg.theme : input.theme_override, ctx.mode);
    std::vector<std::string> parts;
    for (const auto& s : cfg.prompt_right) {
        if (s == "duration" && input.last_duration_ms >= 50) {
            parts.push_back(format_duration_ms(input.last_duration_ms));
        } else if (s == "time") {
            parts.push_back(format_time_hhmm());
        }
    }
    if (parts.empty()) return "";
    std::string joined;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) joined += " · ";
        joined += parts[i];
    }
    return paint(joined, t.color_muted, input.wrap, t.use_color);
}

std::string render_transient_prompt(const ContextSnapshot& ctx, const Config& cfg, int last_exit_code, const std::string& cmd_line) {
    ThemeStyle t = load_theme(cfg.theme, ctx.mode);
    bool ascii = use_ascii_icons(cfg, ctx.mode);
    std::string arrow = ascii ? t.glyph_prompt_ascii : t.glyph_prompt;
    std::string col = (last_exit_code == 0) ? t.color_ok : t.color_err;
    return paint(arrow, col, ShellWrap::None, t.use_color) + " " + cmd_line;
}

std::string render_dev_preview(const ContextSnapshot& ctx, const Config& cfg) {
    std::ostringstream o;
    o << "\033[1m=== Dara Live Theme & Mode Preview ===\033[0m\n\n";
    for (const std::string& th : {"obsidian", "minimal", "cyber", "paper"}) {
        PromptInput in;
        in.theme_override = th;
        in.last_duration_ms = 240;
        ContextSnapshot hctx = ctx;
        hctx.mode = SessionMode::Human;
        o << "\033[38;5;244m[Theme: " << th << " · Human Mode]\033[0m\n";
        o << render_prompt(hctx, cfg, in) << "dara dev --watch\n\n";
    }
    ContextSnapshot actx = ctx;
    actx.mode = SessionMode::Agent;
    PromptInput ain;
    ain.last_exit_code = 0;
    o << "\033[38;5;244m[Auto Agent Mode · OSC 133 + Compact Prompt]\033[0m\n";
    o << strip_ansi(render_prompt(actx, cfg, ain)) << "dara context --json\n";
    o << context_to_json(actx, cfg) << "\n";
    return o.str();
}

} // namespace dara
