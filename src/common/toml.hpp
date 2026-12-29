#pragma once

#include <map>
#include <string>
#include <vector>

namespace dara {

// Lightweight zero-dependency TOML table supporting sections, dotted keys,
// strings, booleans, integers, and string arrays.
class TomlDoc {
public:
    bool parse(const std::string& content);
    bool load_file(const std::string& path);

    bool has(const std::string& key) const;
    std::string get_string(const std::string& key, const std::string& def = "") const;
    bool get_bool(const std::string& key, bool def = false) const;
    int get_int(const std::string& key, int def = 0) const;
    std::vector<std::string> get_array(const std::string& key, const std::vector<std::string>& def = {}) const;

    const std::map<std::string, std::string>& raw_scalars() const { return scalars_; }
    const std::map<std::string, std::vector<std::string>>& raw_arrays() const { return arrays_; }

private:
    std::map<std::string, std::string> scalars_;
    std::map<std::string, std::vector<std::string>> arrays_;
};

} // namespace dara
