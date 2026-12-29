#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace dara {

struct CommandBlock {
    int64_t id = 0;
    int64_t ts = 0;
    std::string cwd;
    std::string command;
    int exit_code = 0;
    int64_t duration_ms = 0;
    std::string git_branch;
    std::string mode;
    std::string output_preview;
    int redacted_count = 0;
};

class HistoryStore {
public:
    explicit HistoryStore(const std::string& db_path = "");
    ~HistoryStore();

    bool is_open() const { return db_ != nullptr; }
    std::string db_path() const { return path_; }

    int64_t record(const CommandBlock& block);
    std::vector<CommandBlock> recent(int limit = 20, const std::string& search = "") const;
    std::optional<std::string> suggest_prefix(const std::string& prefix) const;
    int64_t total_count() const;

private:
    std::string path_;
    void* db_ = nullptr; // sqlite3*
    void init_schema();
};

std::string blocks_to_json(const std::vector<CommandBlock>& blocks);

} // namespace dara
