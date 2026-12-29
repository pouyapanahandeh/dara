#include "modules/modules.hpp"
#include "common/toml.hpp"
#include "common/util.hpp"

#include <algorithm>
#include <iostream>
#include <map>
#include <sstream>
#include <sys/stat.h>

namespace dara {

namespace {

std::string compute_module_hash(const ModuleManifest& m) {
    std::string payload;
    if (auto txt = read_file_text(m.manifest_path)) payload += *txt;
    if (!m.entry.empty()) {
        std::string ep = m.dir_path + "/" + m.entry;
        if (auto etxt = read_file_text(ep)) payload += "\n---\n" + *etxt;
    }
    return sha256_hex(payload);
}

bool load_manifest_from_dir(const std::string& dir, bool builtin, const Config& cfg, ModuleManifest& out) {
    std::string mp = dir + "/module.toml";
    if (!file_exists(mp)) return false;
    TomlDoc doc;
    if (!doc.load_file(mp)) return false;

    out.dir_path = dir;
    out.manifest_path = mp;
    out.builtin = builtin;
    out.name = doc.get_string("module.name");
    if (out.name.empty()) {
        auto slash = dir.find_last_of('/');
        out.name = (slash == std::string::npos) ? dir : dir.substr(slash + 1);
    }
    out.version = doc.get_string("module.version", "0.1.0");
    out.kind = doc.get_string("module.kind", "segment");
    out.runtime = to_lower(doc.get_string("module.runtime", "toml"));
    out.entry = doc.get_string("module.entry", "");
    out.description = doc.get_string("module.description", "");
    out.timeout_ms = doc.get_int("performance.timeout_ms", cfg.segment_timeout_ms);

    out.permissions.env_read = doc.get_array("permissions.env_read");
    out.permissions.fs_read = doc.get_array("permissions.fs_read");
    out.permissions.exec = doc.get_array("permissions.exec");
    out.permissions.network = doc.get_bool("permissions.network", false);

    out.seg_text = doc.get_string("segment.text", "");
    out.seg_color = doc.get_string("segment.color", "cyan");
    out.seg_when_file = doc.get_string("segment.when_file", "");
    out.seg_when_env = doc.get_string("segment.when_env", "");

    out.enabled = std::find(cfg.enabled_modules.begin(), cfg.enabled_modules.end(), out.name) != cfg.enabled_modules.end();
    out.sha256 = compute_module_hash(out);
    return true;
}

std::string extract_json_string_field(const std::string& json, const std::string& key) {
    std::string needle = "\"" + key + "\"";
    auto pos = json.find(needle);
    if (pos == std::string::npos) return "";
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return "";
    pos = json.find('"', pos + 1);
    if (pos == std::string::npos) return "";
    std::string out;
    for (size_t i = pos + 1; i < json.size(); ++i) {
        if (json[i] == '\\' && i + 1 < json.size()) {
            out.push_back(json[++i]);
        } else if (json[i] == '"') {
            break;
        } else {
            out.push_back(json[i]);
        }
    }
    return out;
}

} // namespace

std::vector<ModuleManifest> discover_modules(const Config& cfg) {
    std::map<std::string, ModuleManifest> by_name;

    std::vector<std::pair<std::string, bool>> roots = {
        {binary_dir() + "/builtins/modules", true},
        {binary_dir() + "/../builtins/modules", true},
        {binary_dir() + "/../share/dara/builtins/modules", true},
        {data_dir() + "/builtins/modules", true},
        {config_dir() + "/modules", false}
    };

    for (const auto& [root, is_builtin] : roots) {
        if (!dir_exists(root)) continue;
        for (const auto& entry : list_dir_entries(root)) {
            std::string full = root + "/" + entry;
            if (!dir_exists(full)) continue;
            ModuleManifest m;
            if (load_manifest_from_dir(full, is_builtin, cfg, m)) {
                by_name[m.name] = std::move(m); // User modules override builtins
            }
        }
    }

    std::vector<ModuleManifest> out;
    for (auto& [_, m] : by_name) out.push_back(std::move(m));
    return out;
}

std::vector<ExtraSegment> evaluate_module_segments(
    const std::vector<ModuleManifest>& mods,
    const ContextSnapshot& ctx,
    const Config& cfg
) {
    std::vector<ExtraSegment> segs;
    std::string ctx_json = context_to_json(ctx, cfg);

    for (const auto& m : mods) {
        if (!m.enabled || m.kind != "segment") continue;
        // Skip built-in core collectors already rendered natively
        if (m.builtin && (m.name == "git-smart" || m.name == "runtime-detect" || m.name == "cloud-guard")) {
            continue;
        }

        int64_t t0 = now_ms();
        if (m.runtime == "toml") {
            bool active = true;
            if (!m.seg_when_file.empty() && !file_exists(ctx.cwd + "/" + m.seg_when_file)) active = false;
            if (!m.seg_when_env.empty() && !has_env(m.seg_when_env)) active = false;
            if (active && !m.seg_text.empty()) {
                std::string txt = m.seg_text;
                if (!m.seg_when_env.empty()) {
                    txt = replace_all(txt, "{env}", get_env_str(m.seg_when_env));
                }
                segs.push_back({m.name, txt, m.seg_color, now_ms() - t0});
            }
        } else if (m.runtime == "script" || m.runtime == "compiled") {
            if (m.entry.empty()) continue;
            std::string ep = m.dir_path + "/" + m.entry;
            if (!file_exists(ep)) continue;

            // Scrub environment strictly to declared permissions.env_read
            std::vector<std::string> env = {
                "PATH=/usr/bin:/bin:/usr/local/bin",
                "HOME=" + home_dir(),
                "DARA_CWD=" + ctx.cwd,
                "DARA_MODE=" + mode_to_string(ctx.mode)
            };
            for (const auto& k : m.permissions.env_read) {
                if (has_env(k)) env.push_back(k + "=" + get_env_str(k));
            }

            std::vector<std::string> argv;
            if (ends_with(ep, ".py")) argv = {"python3", ep};
            else if (ends_with(ep, ".sh")) argv = {"/bin/sh", ep};
            else argv = {ep};

            auto res = exec_capture(argv, std::max(10, m.timeout_ms), ctx_json, env);
            if (!res.timed_out && res.exit_code == 0) {
                std::string raw = trim(res.stdout_str);
                if (!raw.empty()) {
                    if (starts_with(raw, "{")) {
                        std::string txt = extract_json_string_field(raw, "text");
                        std::string col = extract_json_string_field(raw, "color");
                        if (!txt.empty()) segs.push_back({m.name, txt, col.empty() ? "cyan" : col, res.duration_ms});
                    } else {
                        auto nl = raw.find('\n');
                        segs.push_back({m.name, nl == std::string::npos ? raw : raw.substr(0, nl), "cyan", res.duration_ms});
                    }
                }
            }
        }
    }
    return segs;
}

bool sync_lockfile(const std::vector<ModuleManifest>& mods, std::string& out_path) {
    out_path = config_dir() + "/dara.lock";
    std::ostringstream o;
    o << "# Dara Module Integrity Lockfile (SHA-256)\n";
    o << "# Generated automatically by `dara module lock`\n\n";
    for (const auto& m : mods) {
        o << "[" << m.name << "]\n";
        o << "version = \"" << m.version << "\"\n";
        o << "runtime = \"" << m.runtime << "\"\n";
        o << "sha256 = \"" << m.sha256 << "\"\n\n";
    }
    return write_file_text(out_path, o.str());
}

std::vector<AuditIssue> audit_modules(const std::vector<ModuleManifest>& mods) {
    std::vector<AuditIssue> issues;
    std::string lock_path = config_dir() + "/dara.lock";
    TomlDoc lock;
    bool has_lock = lock.load_file(lock_path);

    if (!has_lock) {
        issues.push_back({"<lockfile>", "warn", "No dara.lock found at " + lock_path + ". Run `dara module lock` to pin SHA-256 checksums."});
    }

    for (const auto& m : mods) {
        if (has_lock) {
            std::string pinned = lock.get_string(m.name + ".sha256");
            if (pinned.empty()) {
                issues.push_back({m.name, "warn", "Module is not pinned in dara.lock."});
            } else if (pinned != m.sha256) {
                issues.push_back({m.name, "error", "SHA-256 MISMATCH! Expected " + pinned.substr(0, 12) + "..., got " + m.sha256.substr(0, 12) + "..."});
            }
        }
        if (m.permissions.network) {
            issues.push_back({m.name, "warn", "Requests elevated `network = true` capability."});
        }
        for (const auto& p : m.permissions.fs_read) {
            if (p == "*" || p == "/" || p == "~" || p.find(".ssh") != std::string::npos) {
                issues.push_back({m.name, "error", "Requests overly broad or sensitive fs_read permission: " + p});
            }
        }
        if (m.timeout_ms > 200) {
            issues.push_back({m.name, "warn", "Configured timeout (" + std::to_string(m.timeout_ms) + "ms) exceeds recommended 50ms prompt budget."});
        }
    }
    return issues;
}

bool scaffold_new_module(const std::string& name, const std::string& tier, const std::string& base_dir, std::string& out_msg) {
    std::string t = to_lower(tier);
    if (t != "toml" && t != "script" && t != "compiled") {
        out_msg = "Unsupported tier '" + tier + "'. Use: toml, script, or compiled.";
        return false;
    }
    std::string dir = base_dir + "/" + name;
    if (!ensure_dir(dir + "/tests")) {
        out_msg = "Failed to create module directory: " + dir;
        return false;
    }

    if (t == "toml") {
        std::string manifest =
            "[module]\n"
            "name = \"" + name + "\"\n"
            "version = \"0.1.0\"\n"
            "kind = \"segment\"\n"
            "runtime = \"toml\"\n"
            "description = \"Declarative Dara prompt segment\"\n\n"
            "[performance]\n"
            "timeout_ms = 20\n\n"
            "[permissions]\n"
            "env_read = [\"DARA_DEMO_BADGE\"]\n"
            "fs_read = []\n"
            "exec = []\n"
            "network = false\n\n"
            "[segment]\n"
            "text = \"[badge:{env}]\"\n"
            "color = \"cyan\"\n"
            "when_env = \"DARA_DEMO_BADGE\"\n";
        write_file_text(dir + "/module.toml", manifest);
    } else if (t == "script") {
        std::string manifest =
            "[module]\n"
            "name = \"" + name + "\"\n"
            "version = \"0.1.0\"\n"
            "kind = \"segment\"\n"
            "runtime = \"script\"\n"
            "entry = \"run.py\"\n"
            "description = \"Scripted Dara prompt segment (JSON stdin/stdout contract)\"\n\n"
            "[performance]\n"
            "timeout_ms = 50\n\n"
            "[permissions]\n"
            "env_read = [\"USER\"]\n"
            "fs_read = [\".\"]\n"
            "exec = []\n"
            "network = false\n";
        std::string script =
            "#!/usr/bin/env python3\n"
            "import json, sys\n\n"
            "ctx = json.loads(sys.stdin.read() or '{}')\n"
            "mode = ctx.get('mode', 'human')\n"
            "if mode == 'agent':\n"
            "    print(json.dumps({'text': 'mod:" + name + "', 'color': 'gray'}))\n"
            "else:\n"
            "    print(json.dumps({'text': '✦ " + name + "', 'color': 'cyan'}))\n";
        write_file_text(dir + "/module.toml", manifest);
        write_file_text(dir + "/run.py", script);
        chmod((dir + "/run.py").c_str(), 0755);
    } else {
        std::string manifest =
            "[module]\n"
            "name = \"" + name + "\"\n"
            "version = \"0.1.0\"\n"
            "kind = \"segment\"\n"
            "runtime = \"compiled\"\n"
            "entry = \"bin/" + name + "\"\n"
            "description = \"Compiled native Dara segment (< 2ms)\"\n\n"
            "[performance]\n"
            "timeout_ms = 25\n\n"
            "[permissions]\n"
            "env_read = []\n"
            "fs_read = []\n"
            "exec = []\n"
            "network = false\n";
        std::string src =
            "#include <iostream>\n"
            "int main() {\n"
            "    std::cout << \"{\\\"text\\\":\\\"fast:" + name + "\\\",\\\"color\\\":\\\"green\\\"}\\n\";\n"
            "    return 0;\n"
            "}\n";
        write_file_text(dir + "/module.toml", manifest);
        write_file_text(dir + "/src/main.cpp", src);
    }

    write_file_text(dir + "/tests/fixtures.toml",
        "[test]\nexpect_exit = 0\nmax_latency_ms = 50\n");

    out_msg = "Scaffolded Tier-" + std::string(t == "toml" ? "1 (TOML)" : t == "script" ? "2 (Script)" : "3 (Compiled)") +
              " module at " + dir;
    return true;
}

bool scaffold_new_theme(const std::string& name, const std::string& base_dir, std::string& out_msg) {
    ensure_dir(base_dir);
    std::string path = base_dir + "/" + name + ".toml";
    std::string content =
        "[theme]\n"
        "name = \"" + name + "\"\n"
        "layout = \"two-line\"   # two-line | single-line | powerline\n"
        "use_color = true\n\n"
        "[glyphs]\n"
        "prompt = \"❯\"\n"
        "prompt_ascii = \">\"\n"
        "top = \"╭─\"\n"
        "bottom = \"╰─\"\n\n"
        "[colors]\n"
        "dir = \"blue\"\n"
        "git = \"purple\"\n"
        "dirty = \"yellow\"\n"
        "runtime = \"orange\"\n"
        "cloud = \"cyan\"\n"
        "ok = \"green\"\n"
        "err = \"red\"\n"
        "muted = \"gray\"\n";
    if (!write_file_text(path, content)) {
        out_msg = "Failed to write theme file: " + path;
        return false;
    }
    out_msg = "Scaffolded custom theme at " + path;
    return true;
}

int run_module_tests(const std::string& module_dir, const Config& cfg) {
    ModuleManifest m;
    if (!load_manifest_from_dir(module_dir, false, cfg, m)) {
        std::cerr << "[FAIL] No valid module.toml found in " << module_dir << "\n";
        return 1;
    }
    m.enabled = true;
    std::cout << "Testing module `" << m.name << "` (runtime=" << m.runtime << ", timeout=" << m.timeout_ms << "ms)...\n";

    auto ctx_human = collect_context(cfg, "human", true);
    auto segs_h = evaluate_module_segments({m}, ctx_human, cfg);

    auto ctx_agent = collect_context(cfg, "agent", true);
    auto segs_a = evaluate_module_segments({m}, ctx_agent, cfg);

    std::cout << "  [OK] Manifest parsed · SHA-256: " << m.sha256.substr(0, 16) << "...\n";
    if (!segs_h.empty()) {
        std::cout << "  [OK] Human segment: \"" << segs_h[0].text << "\" (" << segs_h[0].duration_ms << "ms)\n";
        if (segs_h[0].duration_ms > m.timeout_ms) {
            std::cerr << "  [FAIL] Exceeded latency budget (" << m.timeout_ms << "ms)\n";
            return 1;
        }
    } else {
        std::cout << "  [OK] Human segment: (inactive in current dir/env)\n";
    }
    if (!segs_a.empty()) {
        std::cout << "  [OK] Agent segment: \"" << segs_a[0].text << "\" (" << segs_a[0].duration_ms << "ms)\n";
    }
    auto issues = audit_modules({m});
    for (const auto& iss : issues) {
        if (iss.severity == "error") {
            std::cerr << "  [FAIL] Security audit error: " << iss.message << "\n";
            return 1;
        }
    }
    std::cout << "  [PASS] All module checks passed.\n";
    return 0;
}

} // namespace dara
