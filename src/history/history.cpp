#include "history/history.hpp"
#include "common/util.hpp"

#include <sqlite3.h>
#include <sstream>
#include <sys/stat.h>

namespace dara {

namespace {

// DARA-12: Escape SQLite LIKE wildcards (%, _, \) so user input is matched literally
std::string escape_sql_like(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 4);
    for (char c : s) {
        if (c == '\\' || c == '%' || c == '_') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

void tighten_db_permissions(const std::string& db_path) {
    (void)chmod(db_path.c_str(), 0600);
    std::string wal = db_path + "-wal";
    std::string shm = db_path + "-shm";
    if (file_exists(wal)) (void)chmod(wal.c_str(), 0600);
    if (file_exists(shm)) (void)chmod(shm.c_str(), 0600);
}

} // namespace

HistoryStore::HistoryStore(const std::string& db_path) {
    path_ = db_path.empty() ? (data_dir() + "/history.db") : expand_home(db_path);
    auto slash = path_.find_last_of('/');
    if (slash != std::string::npos) {
        std::string parent = path_.substr(0, slash);
        ensure_dir(parent);
        (void)chmod(parent.c_str(), 0700);
    }

    // DARA-08: Enforce 0077 umask around SQLite file & WAL creation so files are strictly 0600
    mode_t prev_umask = umask(0077);
    sqlite3* raw = nullptr;
    if (sqlite3_open(path_.c_str(), &raw) == SQLITE_OK) {
        db_ = raw;
        sqlite3_busy_timeout(raw, 250);
        init_schema();
        tighten_db_permissions(path_);
    } else if (raw) {
        sqlite3_close(raw);
    }
    umask(prev_umask);
}

HistoryStore::~HistoryStore() {
    if (db_) {
        sqlite3_close(static_cast<sqlite3*>(db_));
        db_ = nullptr;
    }
}

void HistoryStore::init_schema() {
    if (!db_) return;
    const char* sql = R"(
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=NORMAL;
        CREATE TABLE IF NOT EXISTS blocks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts INTEGER NOT NULL,
            cwd TEXT NOT NULL,
            command TEXT NOT NULL,
            exit_code INTEGER NOT NULL,
            duration_ms INTEGER NOT NULL,
            git_branch TEXT DEFAULT '',
            mode TEXT DEFAULT 'human',
            output_preview TEXT DEFAULT '',
            redacted_count INTEGER DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_blocks_ts ON blocks(ts DESC);
        CREATE INDEX IF NOT EXISTS idx_blocks_cmd ON blocks(command);
    )";
    char* err = nullptr;
    sqlite3_exec(static_cast<sqlite3*>(db_), sql, nullptr, nullptr, &err);
    if (err) sqlite3_free(err);
}

int64_t HistoryStore::record(const CommandBlock& block) {
    if (!db_) return -1;
    const char* sql =
        "INSERT INTO blocks (ts, cwd, command, exit_code, duration_ms, git_branch, mode, output_preview, redacted_count) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);";
    sqlite3_stmt* stmt = nullptr;
    auto* db = static_cast<sqlite3*>(db_);
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) return -1;

    std::string preview = block.output_preview;
    if (preview.size() > 4096) preview = preview.substr(0, 4096) + "\n...[truncated]";

    sqlite3_bind_int64(stmt, 1, block.ts > 0 ? block.ts : now_unix_sec());
    sqlite3_bind_text(stmt, 2, block.cwd.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, block.command.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 4, block.exit_code);
    sqlite3_bind_int64(stmt, 5, block.duration_ms);
    sqlite3_bind_text(stmt, 6, block.git_branch.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, block.mode.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, preview.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 9, block.redacted_count);

    int64_t row_id = -1;
    if (sqlite3_step(stmt) == SQLITE_DONE) {
        row_id = sqlite3_last_insert_rowid(db);
    }
    sqlite3_finalize(stmt);
    tighten_db_permissions(path_);

    // DARA-12: Bounded retention (keep latest 10,000 blocks via fast PK range delete)
    if (row_id > 10000 && (row_id % 100 == 0)) {
        const char* prune_sql = "DELETE FROM blocks WHERE id <= (SELECT MAX(id) - 10000 FROM blocks);";
        sqlite3_exec(db, prune_sql, nullptr, nullptr, nullptr);
    }
    return row_id;
}

std::vector<CommandBlock> HistoryStore::recent(int limit, const std::string& search) const {
    std::vector<CommandBlock> out;
    if (!db_) return out;
    auto* db = static_cast<sqlite3*>(db_);

    std::string sql = search.empty()
        ? "SELECT id, ts, cwd, command, exit_code, duration_ms, git_branch, mode, output_preview, redacted_count "
          "FROM blocks ORDER BY id DESC LIMIT ?;"
        : "SELECT id, ts, cwd, command, exit_code, duration_ms, git_branch, mode, output_preview, redacted_count "
          "FROM blocks WHERE command LIKE ? ESCAPE '\\' OR output_preview LIKE ? ESCAPE '\\' ORDER BY id DESC LIMIT ?;";

    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) return out;

    if (search.empty()) {
        sqlite3_bind_int(stmt, 1, limit);
    } else {
        std::string pat = "%" + escape_sql_like(search) + "%";
        sqlite3_bind_text(stmt, 1, pat.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, pat.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 3, limit);
    }

    auto col_str = [&](int idx) -> std::string {
        const unsigned char* t = sqlite3_column_text(stmt, idx);
        return t ? reinterpret_cast<const char*>(t) : "";
    };

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        CommandBlock b;
        b.id = sqlite3_column_int64(stmt, 0);
        b.ts = sqlite3_column_int64(stmt, 1);
        b.cwd = col_str(2);
        b.command = col_str(3);
        b.exit_code = sqlite3_column_int(stmt, 4);
        b.duration_ms = sqlite3_column_int64(stmt, 5);
        b.git_branch = col_str(6);
        b.mode = col_str(7);
        b.output_preview = col_str(8);
        b.redacted_count = sqlite3_column_int(stmt, 9);
        out.push_back(std::move(b));
    }
    sqlite3_finalize(stmt);
    return out;
}

std::optional<std::string> HistoryStore::suggest_prefix(const std::string& prefix) const {
    if (!db_ || prefix.empty()) return std::nullopt;
    auto* db = static_cast<sqlite3*>(db_);
    const char* sql = "SELECT command FROM blocks WHERE command LIKE ? ESCAPE '\\' AND command != ? ORDER BY id DESC LIMIT 1;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) return std::nullopt;

    std::string pat = escape_sql_like(prefix) + "%";
    sqlite3_bind_text(stmt, 1, pat.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, prefix.c_str(), -1, SQLITE_TRANSIENT);

    std::optional<std::string> res;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const unsigned char* t = sqlite3_column_text(stmt, 0);
        if (t) res = reinterpret_cast<const char*>(t);
    }
    sqlite3_finalize(stmt);
    return res;
}

int64_t HistoryStore::total_count() const {
    if (!db_) return 0;
    auto* db = static_cast<sqlite3*>(db_);
    sqlite3_stmt* stmt = nullptr;
    int64_t cnt = 0;
    if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM blocks;", -1, &stmt, nullptr) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) cnt = sqlite3_column_int64(stmt, 0);
        sqlite3_finalize(stmt);
    }
    return cnt;
}

std::string blocks_to_json(const std::vector<CommandBlock>& blocks) {
    std::ostringstream o;
    o << "[";
    for (size_t i = 0; i < blocks.size(); ++i) {
        const auto& b = blocks[i];
        if (i > 0) o << ",";
        o << "{"
          << "\"id\":" << b.id << ","
          << "\"ts\":" << b.ts << ","
          << "\"cwd\":\"" << json_escape(b.cwd) << "\","
          << "\"command\":\"" << json_escape(b.command) << "\","
          << "\"exit_code\":" << b.exit_code << ","
          << "\"duration_ms\":" << b.duration_ms << ","
          << "\"git_branch\":\"" << json_escape(b.git_branch) << "\","
          << "\"mode\":\"" << json_escape(b.mode) << "\","
          << "\"redacted_count\":" << b.redacted_count << ","
          << "\"output_preview\":\"" << json_escape(b.output_preview) << "\""
          << "}";
    }
    o << "]";
    return o.str();
}

} // namespace dara
