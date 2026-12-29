#pragma once

#include "core/config.hpp"
#include "core/context.hpp"

#include <string>
#include <vector>

namespace dara {

enum class ShellWrap {
    None,
    Zsh,
    Bash
};

struct ExtraSegment {
    std::string name;
    std::string text;
    std::string color;
    int64_t duration_ms = 0;
};

struct PromptInput {
    int last_exit_code = 0;
    int64_t last_duration_ms = 0;
    ShellWrap wrap = ShellWrap::None;
    std::string theme_override;
    std::vector<ExtraSegment> extra_segments;
    int terminal_cols = 100;
};

struct ThemeStyle {
    std::string name = "obsidian";
    std::string layout = "two-line"; // two-line | single-line | powerline | agent-plain
    std::string color_dir = "\033[1;38;5;75m";
    std::string color_git = "\033[38;5;141m";
    std::string color_dirty = "\033[38;5;220m";
    std::string color_runtime = "\033[38;5;209m";
    std::string color_cloud = "\033[38;5;81m";
    std::string color_ok = "\033[1;38;5;78m";
    std::string color_err = "\033[1;38;5;203m";
    std::string color_muted = "\033[38;5;244m";
    std::string color_accent = "\033[38;5;240m";
    std::string glyph_prompt = "❯";
    std::string glyph_prompt_ascii = ">";
    std::string glyph_top = "╭─";
    std::string glyph_bot = "╰─";
    bool use_color = true;
};

ThemeStyle load_theme(const std::string& name, SessionMode mode);
std::vector<std::string> list_available_themes();

std::string osc133_prompt_start(ShellWrap wrap);
std::string osc133_command_start(ShellWrap wrap);
std::string osc133_output_start();
std::string osc133_command_end(int exit_code);

std::string render_prompt(const ContextSnapshot& ctx, const Config& cfg, const PromptInput& input);
std::string render_right_prompt(const ContextSnapshot& ctx, const Config& cfg, const PromptInput& input);
std::string render_transient_prompt(const ContextSnapshot& ctx, const Config& cfg, int last_exit_code, const std::string& cmd_line);
std::string render_dev_preview(const ContextSnapshot& ctx, const Config& cfg);

} // namespace dara
