#pragma once

#include "core/config.hpp"
#include "core/context.hpp"
#include "prompt/prompt.hpp"

#include <string>
#include <vector>

namespace dara {

struct ModulePermissions {
    std::vector<std::string> env_read;
    std::vector<std::string> fs_read;
    std::vector<std::string> exec;
    bool network = false;
};

struct ModuleManifest {
    std::string name;
    std::string version = "0.1.0";
    std::string kind = "segment";     // segment | theme | guard | tool | bundle
    std::string runtime = "toml";     // toml | script | compiled | wasm
    std::string entry;
    std::string description;
    std::string dir_path;
    std::string manifest_path;
    bool builtin = false;
    bool enabled = false;

    int timeout_ms = 50;
    ModulePermissions permissions;

    // Tier-1 declarative segment fields
    std::string seg_text;
    std::string seg_color;
    std::string seg_when_file;
    std::string seg_when_env;

    std::string sha256;
};

struct AuditIssue {
    std::string module_name;
    std::string severity; // info | warn | error
    std::string message;
};

std::vector<ModuleManifest> discover_modules(const Config& cfg);
std::vector<ExtraSegment> evaluate_module_segments(
    const std::vector<ModuleManifest>& mods,
    const ContextSnapshot& ctx,
    const Config& cfg,
    bool enforce_lockfile = true
);

bool sync_lockfile(const std::vector<ModuleManifest>& mods, std::string& out_path, bool allow_network = false);
std::vector<AuditIssue> audit_modules(const std::vector<ModuleManifest>& mods);

bool scaffold_new_module(const std::string& name, const std::string& tier, const std::string& base_dir, std::string& out_msg);
bool scaffold_new_theme(const std::string& name, const std::string& base_dir, std::string& out_msg);
int run_module_tests(const std::string& module_dir, const Config& cfg);

} // namespace dara
