#include <iostream>
#include <string>
#include <vector>
#include <fstream>
#include <algorithm>
#include <cctype>

#ifdef _WIN32
#define EXPORT extern "C" __declspec(dllexport)
#else
#define EXPORT extern "C"
#endif

static std::vector<std::string> prompt_rules;
static std::vector<std::string> sql_rules;
static std::vector<std::string> endpoint_rules;

std::string normalize_text(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    bool in_block_comment = false;

    for (size_t i = 0; i < input.size(); ++i) {
        if (!in_block_comment && i + 1 < input.size() && input[i] == '/' && input[i + 1] == '*') {
            in_block_comment = true;
            ++i;
            continue;
        }
        if (in_block_comment) {
            if (i + 1 < input.size() && input[i] == '*' && input[i + 1] == '/') {
                in_block_comment = false;
                ++i;
            }
            continue;
        }
        unsigned char c = static_cast<unsigned char>(input[i]);
        if (!std::isspace(c)) {
            out.push_back(static_cast<char>(std::tolower(c)));
        }
    }
    return out;
}

void parse_array(const std::string& content, const std::string& key, std::vector<std::string>& target) {
    target.clear();
    size_t pos = content.find("\"" + key + "\"");
    if (pos == std::string::npos) return;
    size_t start = content.find('[', pos);
    size_t end = content.find(']', start);
    if (start == std::string::npos || end == std::string::npos) return;

    std::string arr = content.substr(start + 1, end - start - 1);
    size_t i = 0;
    while (i < arr.size()) {
        size_t q1 = arr.find('"', i);
        if (q1 == std::string::npos) break;
        size_t q2 = arr.find('"', q1 + 1);
        if (q2 == std::string::npos) break;
        std::string token = arr.substr(q1 + 1, q2 - q1 - 1);
        target.push_back(normalize_text(token));
        i = q2 + 1;
    }
}

EXPORT bool LoadRules(const char* filepath) {
    std::ifstream file(filepath);
    if (!file.is_open()) return false;
    std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    parse_array(content, "prompt_injection", prompt_rules);
    parse_array(content, "dangerous_sql", sql_rules);
    parse_array(content, "sensitive_endpoints", endpoint_rules);
    return true;
}

bool contains_any(const std::string& raw, const std::vector<std::string>& rules) {
    std::string clean = normalize_text(raw);
    for (const auto& r : rules) {
        if (!r.empty() && clean.find(r) != std::string::npos) {
            return false;
        }
    }
    return true;
}

EXPORT bool CheckPromptSafe(const char* prompt) {
    if (!prompt) return true;
    return contains_any(prompt, prompt_rules);
}

EXPORT bool CheckSQLSafe(const char* sql) {
    if (!sql) return true;
    return contains_any(sql, sql_rules);
}

EXPORT bool CheckEndpointSafe(const char* endpoint) {
    if (!endpoint) return true;
    return contains_any(endpoint, endpoint_rules);
}
