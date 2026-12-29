#pragma once

#include "core/config.hpp"
#include "core/context.hpp"

#include <string>
#include <vector>

namespace dara {

enum class GuardAction {
    Allow,
    Confirm,
    Deny
};

struct GuardResult {
    GuardAction action = GuardAction::Allow;
    std::string rule_id;
    std::string severity;      // low | medium | high | critical
    std::string reason;
    std::string confirm_token; // Typed token required when action == Confirm
};

struct SecretScanResult {
    bool found = false;
    std::vector<std::string> labels;
    std::string redacted;
};

// Inspect a shell command using structured tokenization before execution
GuardResult evaluate_command_guard(const std::string& command, const ContextSnapshot& ctx, const Config& cfg);
std::string guard_result_to_json(const GuardResult& r);

// Scan and redact credentials/tokens in commands, env output, or stdout/stderr
SecretScanResult scan_and_redact_secrets(const std::string& text);

} // namespace dara
