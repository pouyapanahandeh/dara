#pragma once

#include "core/config.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace dara {

struct AuditEvent {
    int64_t seq = 0;
    int64_t ts = 0;
    std::string user;
    int pid = 0;
    std::string mode;
    std::string event;    // guard_deny | guard_confirm | exec | secret_redacted | module_blocked | agent_downgrade
    std::string rule;
    std::string cwd;
    std::string summary;
    std::string prev_hash;
    std::string hash;
};

struct AuditVerifyResult {
    bool ok = true;
    bool keyed = false;
    int64_t total_entries = 0;
    int64_t broken_at_seq = 0;
    std::string path;
    std::string detail;
};

std::string resolve_audit_log_path(const Config& cfg);
std::string load_audit_hmac_key(const Config& cfg);
bool append_audit_event(
    const Config& cfg,
    const std::string& mode,
    const std::string& event,
    const std::string& rule,
    const std::string& cwd,
    const std::string& summary
);

AuditVerifyResult verify_audit_log(const std::string& path, const std::string& hmac_key = "");
std::vector<AuditEvent> read_audit_tail(const std::string& path, int limit = 20);
std::string audit_verify_to_json(const AuditVerifyResult& r);
std::string audit_events_to_json(const std::vector<AuditEvent>& events);

} // namespace dara
