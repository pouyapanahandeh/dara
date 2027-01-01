#include "security/audit.hpp"
#include "common/util.hpp"
#include "security/security.hpp"

#include <fcntl.h>
#include <fstream>
#include <map>
#include <sstream>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace dara {

namespace {

const char* kGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

std::string compute_entry_hash(const AuditEvent& e, const std::string& hmac_key) {
    std::ostringstream payload;
    payload << e.prev_hash << "|"
            << e.seq << "|"
            << e.ts << "|"
            << e.user << "|"
            << e.pid << "|"
            << e.mode << "|"
            << e.event << "|"
            << e.rule << "|"
            << e.cwd << "|"
            << e.summary;
    if (!hmac_key.empty()) {
        return hmac_sha256_hex(hmac_key, payload.str());
    }
    return sha256_hex(payload.str());
}

std::string serialize_audit_line(const AuditEvent& e) {
    std::ostringstream o;
    o << "{"
      << "\"seq\":" << e.seq << ","
      << "\"ts\":" << e.ts << ","
      << "\"user\":\"" << json_escape(e.user) << "\","
      << "\"pid\":" << e.pid << ","
      << "\"mode\":\"" << json_escape(e.mode) << "\","
      << "\"event\":\"" << json_escape(e.event) << "\","
      << "\"rule\":\"" << json_escape(e.rule) << "\","
      << "\"cwd\":\"" << json_escape(e.cwd) << "\","
      << "\"summary\":\"" << json_escape(e.summary) << "\","
      << "\"prev_hash\":\"" << json_escape(e.prev_hash) << "\","
      << "\"hash\":\"" << json_escape(e.hash) << "\""
      << "}";
    return o.str();
}

// Strict flat JSON parser for audit log lines
bool parse_audit_line(const std::string& raw, AuditEvent& out) {
    std::string s = trim(raw);
    if (s.size() < 2 || s.front() != '{' || s.back() != '}') return false;

    std::map<std::string, std::string> fields;
    size_t i = 1;
    const size_t n = s.size() - 1;
    auto skip_ws = [&]() { while (i < n && std::isspace(static_cast<unsigned char>(s[i]))) i++; };
    auto parse_str = [&](std::string& dst) -> bool {
        dst.clear();
        if (i >= n || s[i] != '"') return false;
        i++;
        while (i < n) {
            char c = s[i++];
            if (c == '"') return true;
            if (c == '\\') {
                if (i >= n) return false;
                char esc = s[i++];
                switch (esc) {
                    case '"': dst.push_back('"'); break;
                    case '\\': dst.push_back('\\'); break;
                    case '/': dst.push_back('/'); break;
                    case 'n': dst.push_back('\n'); break;
                    case 'r': dst.push_back('\r'); break;
                    case 't': dst.push_back('\t'); break;
                    case 'b': dst.push_back('\b'); break;
                    case 'f': dst.push_back('\f'); break;
                    case 'u': {
                        if (i + 4 > n) return false;
                        unsigned int cp = 0;
                        for (int k = 0; k < 4; ++k) {
                            char hc = s[i++];
                            cp <<= 4;
                            if (hc >= '0' && hc <= '9') cp |= static_cast<unsigned int>(hc - '0');
                            else if (hc >= 'a' && hc <= 'f') cp |= static_cast<unsigned int>(10 + hc - 'a');
                            else if (hc >= 'A' && hc <= 'F') cp |= static_cast<unsigned int>(10 + hc - 'A');
                            else return false;
                        }
                        if (cp < 0x80) dst.push_back(static_cast<char>(cp));
                        break;
                    }
                    default: return false;
                }
            } else {
                dst.push_back(c);
            }
        }
        return false;
    };

    while (i < n) {
        skip_ws();
        std::string key;
        if (!parse_str(key)) return false;
        skip_ws();
        if (i >= n || s[i] != ':') return false;
        i++;
        skip_ws();
        std::string val;
        if (i < n && s[i] == '"') {
            if (!parse_str(val)) return false;
        } else {
            size_t start = i;
            while (i < n && s[i] != ',') i++;
            val = trim(s.substr(start, i - start));
        }
        fields[key] = val;
        skip_ws();
        if (i == n) break;
        if (s[i] != ',') return false;
        i++;
    }

    try {
        out.seq = std::stoll(fields.at("seq"));
        out.ts = std::stoll(fields.at("ts"));
        out.pid = std::stoi(fields.at("pid"));
    } catch (...) {
        return false;
    }
    out.user = fields["user"];
    out.mode = fields["mode"];
    out.event = fields["event"];
    out.rule = fields["rule"];
    out.cwd = fields["cwd"];
    out.summary = fields["summary"];
    out.prev_hash = fields["prev_hash"];
    out.hash = fields["hash"];
    return !out.hash.empty() && !out.prev_hash.empty();
}

} // namespace

std::string resolve_audit_log_path(const Config& cfg) {
    if (!cfg.audit_log_path.empty()) return expand_home(cfg.audit_log_path);
    return data_dir() + "/audit.jsonl";
}

std::string load_audit_hmac_key(const Config& cfg) {
    if (cfg.audit_hmac_key_path.empty()) return "";
    std::string kp = expand_home(cfg.audit_hmac_key_path);
    auto txt = read_file_text(kp);
    if (!txt) return "";
    return trim(*txt);
}

bool append_audit_event(
    const Config& cfg,
    const std::string& mode,
    const std::string& event,
    const std::string& rule,
    const std::string& cwd,
    const std::string& summary
) {
    if (!cfg.audit_log_enabled) return true;

    std::string path = resolve_audit_log_path(cfg);
    auto slash = path.find_last_of('/');
    if (slash != std::string::npos) {
        ensure_dir(path.substr(0, slash));
    }

    int fd = open(path.c_str(), O_RDWR | O_CREAT, 0600);
    if (fd < 0) return false;
    (void)fchmod(fd, 0600);
    (void)flock(fd, LOCK_EX);

    // Read last line to continue the hash chain
    int64_t next_seq = 1;
    std::string prev_hash = kGenesisHash;

    off_t size = lseek(fd, 0, SEEK_END);
    if (size > 0) {
        off_t read_len = (size > 8192) ? 8192 : size;
        lseek(fd, size - read_len, SEEK_SET);
        std::string tail(static_cast<size_t>(read_len), '\0');
        ssize_t got = read(fd, tail.data(), static_cast<size_t>(read_len));
        if (got > 0) {
            tail.resize(static_cast<size_t>(got));
            while (!tail.empty() && (tail.back() == '\n' || tail.back() == '\r')) tail.pop_back();
            auto last_nl = tail.find_last_of('\n');
            std::string last_line = (last_nl == std::string::npos) ? tail : tail.substr(last_nl + 1);
            AuditEvent prev;
            if (parse_audit_line(last_line, prev)) {
                next_seq = prev.seq + 1;
                prev_hash = prev.hash;
            }
        }
    }

    // Never log raw secrets into audit logs
    auto redacted = scan_and_redact_secrets(summary).redacted;
    if (redacted.size() > 512) redacted = redacted.substr(0, 512) + "...";

    AuditEvent e;
    e.seq = next_seq;
    e.ts = now_unix_sec();
    e.user = get_env_str("USER", "unknown");
    e.pid = static_cast<int>(getpid());
    e.mode = mode;
    e.event = event;
    e.rule = rule;
    e.cwd = cwd;
    e.summary = redacted;
    std::string hmac_key = load_audit_hmac_key(cfg);
    e.prev_hash = prev_hash;
    e.hash = compute_entry_hash(e, hmac_key);

    std::string line = serialize_audit_line(e) + "\n";
    lseek(fd, 0, SEEK_END);
    ssize_t written = write(fd, line.data(), line.size());

    (void)flock(fd, LOCK_UN);
    close(fd);
    return written == static_cast<ssize_t>(line.size());
}

AuditVerifyResult verify_audit_log(const std::string& path, const std::string& hmac_key) {
    AuditVerifyResult res;
    res.path = path;
    res.keyed = !hmac_key.empty();
    if (!file_exists(path)) {
        res.ok = true;
        res.detail = "No audit log entries recorded yet.";
        return res;
    }

    std::ifstream in(path);
    if (!in) {
        res.ok = false;
        res.detail = "Failed to open audit log for verification.";
        return res;
    }

    std::string expected_prev = kGenesisHash;
    int64_t expected_seq = 1;
    std::string line;

    while (std::getline(in, line)) {
        if (trim(line).empty()) continue;
        AuditEvent e;
        if (!parse_audit_line(line, e)) {
            res.ok = false;
            res.broken_at_seq = expected_seq;
            res.detail = "Malformed JSON entry at sequence " + std::to_string(expected_seq);
            return res;
        }
        if (e.seq != expected_seq) {
            res.ok = false;
            res.broken_at_seq = expected_seq;
            res.detail = "Sequence gap/tampering: expected seq " + std::to_string(expected_seq) + ", got " + std::to_string(e.seq);
            return res;
        }
        if (e.prev_hash != expected_prev) {
            res.ok = false;
            res.broken_at_seq = e.seq;
            res.detail = "Hash chain broken at seq " + std::to_string(e.seq) + " (prev_hash mismatch)";
            return res;
        }
        std::string recomputed = compute_entry_hash(e, hmac_key);
        if (recomputed != e.hash) {
            res.ok = false;
            res.broken_at_seq = e.seq;
            res.detail = std::string("Entry tampered at seq ") + std::to_string(e.seq) +
                         (res.keyed ? " (HMAC-SHA256 mismatch)" : " (SHA-256 mismatch)");
            return res;
        }
        expected_prev = e.hash;
        expected_seq++;
        res.total_entries++;
    }

    res.ok = true;
    res.detail = std::string(res.keyed ? "Keyed HMAC-SHA256 chain verified across " : "Hash chain verified across ") +
                 std::to_string(res.total_entries) + " entries.";
    return res;
}

std::vector<AuditEvent> read_audit_tail(const std::string& path, int limit) {
    std::vector<AuditEvent> all;
    if (!file_exists(path) || limit <= 0) return all;
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
        if (trim(line).empty()) continue;
        AuditEvent e;
        if (parse_audit_line(line, e)) all.push_back(std::move(e));
    }
    if (static_cast<int>(all.size()) > limit) {
        return std::vector<AuditEvent>(all.end() - limit, all.end());
    }
    return all;
}

std::string audit_verify_to_json(const AuditVerifyResult& r) {
    std::ostringstream o;
    o << "{"
      << "\"ok\":" << (r.ok ? "true" : "false") << ","
      << "\"keyed\":" << (r.keyed ? "true" : "false") << ","
      << "\"total_entries\":" << r.total_entries << ","
      << "\"broken_at_seq\":" << r.broken_at_seq << ","
      << "\"path\":\"" << json_escape(r.path) << "\","
      << "\"detail\":\"" << json_escape(r.detail) << "\""
      << "}";
    return o.str();
}

std::string audit_events_to_json(const std::vector<AuditEvent>& events) {
    std::ostringstream o;
    o << "[";
    for (size_t i = 0; i < events.size(); ++i) {
        if (i > 0) o << ",";
        o << serialize_audit_line(events[i]);
    }
    o << "]";
    return o.str();
}

} // namespace dara
