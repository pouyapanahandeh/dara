#include "common/toml.hpp"
#include "common/util.hpp"

#include <sstream>

namespace dara {

namespace {

std::string strip_toml_comment(const std::string& line) {
    bool in_double = false;
    bool in_single = false;
    bool escaped = false;
    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (escaped) { escaped = false; continue; }
        if (c == '\\' && in_double) { escaped = true; continue; }
        if (c == '"' && !in_single) in_double = !in_double;
        else if (c == '\'' && !in_double) in_single = !in_single;
        else if (c == '#' && !in_double && !in_single) return line.substr(0, i);
    }
    return line;
}

std::string unquote_toml(const std::string& raw) {
    std::string s = trim(raw);
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
        std::string out;
        for (size_t i = 1; i + 1 < s.size(); ++i) {
            if (s[i] == '\\' && i + 2 < s.size()) {
                char nxt = s[++i];
                switch (nxt) {
                    case 'n': out.push_back('\n'); break;
                    case 't': out.push_back('\t'); break;
                    case 'r': out.push_back('\r'); break;
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    default: out.push_back(nxt); break;
                }
            } else {
                out.push_back(s[i]);
            }
        }
        return out;
    }
    if (s.size() >= 2 && s.front() == '\'' && s.back() == '\'') {
        return s.substr(1, s.size() - 2);
    }
    return s;
}

std::vector<std::string> parse_toml_array(const std::string& raw) {
    std::vector<std::string> out;
    std::string s = trim(raw);
    if (s.size() < 2 || s.front() != '[' || s.back() != ']') return out;
    std::string inner = s.substr(1, s.size() - 2);
    std::string cur;
    bool in_double = false;
    bool in_single = false;
    bool escaped = false;
    for (size_t i = 0; i < inner.size(); ++i) {
        char c = inner[i];
        if (escaped) { cur.push_back(c); escaped = false; continue; }
        if (c == '\\' && in_double) { cur.push_back(c); escaped = true; continue; }
        if (c == '"' && !in_single) { in_double = !in_double; cur.push_back(c); continue; }
        if (c == '\'' && !in_double) { in_single = !in_single; cur.push_back(c); continue; }
        if (c == ',' && !in_double && !in_single) {
            std::string item = trim(cur);
            if (!item.empty()) out.push_back(unquote_toml(item));
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    std::string last = trim(cur);
    if (!last.empty()) out.push_back(unquote_toml(last));
    return out;
}

} // namespace

bool TomlDoc::parse(const std::string& content) {
    scalars_.clear();
    arrays_.clear();
    std::istringstream iss(content);
    std::string line;
    std::string section;

    while (std::getline(iss, line)) {
        std::string clean = trim(strip_toml_comment(line));
        if (clean.empty()) continue;

        if (clean.front() == '[' && clean.back() == ']') {
            section = trim(clean.substr(1, clean.size() - 2));
            if (starts_with(section, "[") && ends_with(section, "]")) {
                section = trim(section.substr(1, section.size() - 2));
            }
            continue;
        }

        auto eq = clean.find('=');
        if (eq == std::string::npos) continue;

        std::string key = trim(clean.substr(0, eq));
        std::string val = trim(clean.substr(eq + 1));

        // Handle multi-line arrays
        while (!val.empty() && val.front() == '[' && val.back() != ']') {
            std::string next_line;
            if (!std::getline(iss, next_line)) break;
            val += " " + trim(strip_toml_comment(next_line));
        }

        std::string full_key = section.empty() ? key : (section + "." + key);
        if (!val.empty() && val.front() == '[' && val.back() == ']') {
            arrays_[full_key] = parse_toml_array(val);
        } else {
            scalars_[full_key] = unquote_toml(val);
        }
    }
    return true;
}

bool TomlDoc::load_file(const std::string& path) {
    auto txt = read_file_text(path);
    if (!txt) return false;
    return parse(*txt);
}

bool TomlDoc::has(const std::string& key) const {
    return scalars_.count(key) > 0 || arrays_.count(key) > 0;
}

std::string TomlDoc::get_string(const std::string& key, const std::string& def) const {
    auto it = scalars_.find(key);
    return it == scalars_.end() ? def : it->second;
}

bool TomlDoc::get_bool(const std::string& key, bool def) const {
    auto it = scalars_.find(key);
    if (it == scalars_.end()) return def;
    std::string v = to_lower(it->second);
    if (v == "true" || v == "1" || v == "yes") return true;
    if (v == "false" || v == "0" || v == "no") return false;
    return def;
}

int TomlDoc::get_int(const std::string& key, int def) const {
    auto it = scalars_.find(key);
    if (it == scalars_.end()) return def;
    try {
        return std::stoi(it->second);
    } catch (...) {
        return def;
    }
}

std::vector<std::string> TomlDoc::get_array(const std::string& key, const std::vector<std::string>& def) const {
    auto it = arrays_.find(key);
    return it == arrays_.end() ? def : it->second;
}

} // namespace dara
