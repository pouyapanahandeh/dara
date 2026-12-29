#pragma once

#include "core/config.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace dara {

struct GitInfo {
    bool is_repo = false;
    std::string root;
    std::string branch;
    std::string sha_short;
    bool dirty = false;
    int staged = 0;
    int modified = 0;
    int untracked = 0;
    int ahead = 0;
    int behind = 0;
};

struct RuntimeInfo {
    std::string name;     // rust, node, python, go, docker
    std::string version;  // optional detected marker/version
};

struct CloudInfo {
    std::string aws_profile;
    std::string k8s_context;
    std::string gcp_project;
    bool is_prod = false;
    std::string prod_reason;
};

struct ContextSnapshot {
    std::string cwd;
    std::string cwd_short;
    SessionMode mode = SessionMode::Human;
    std::string mode_reason;
    GitInfo git;
    std::vector<RuntimeInfo> runtimes;
    CloudInfo cloud;
    int64_t collect_ms = 0;
};

ContextSnapshot collect_context(const Config& cfg, const std::string& cli_mode_override = "", bool fast_prompt_mode = true);
std::string context_to_json(const ContextSnapshot& ctx, const Config& cfg);

} // namespace dara
