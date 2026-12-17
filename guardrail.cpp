
#include <iostream>
#include <string>
#include <vector>
#include <fstream>
#include <algorithm>
#include <cctype>
#include <regex>

#ifdef _WIN32
#define EXPORT extern "C" __declspec(dllexport)
#else
#define EXPORT extern "C"
#endif

static std::vector<std::string> prompt_rules;
static std::vector<std::string> sql_rules;
static std::vector<std::string> endpoint_rules;

// Küçük harfe çevir ve boşlukları kaldır.
std::string normalize_text(const std::string& input) {
    std::string out;
    out.reserve(input.size());

    bool in_block_comment = false;

    for (size_t i = 0; i < input.size(); ++i) {
        if (!in_block_comment &&
            i + 1 < input.size() &&
            input[i] == '/' && input[i + 1] == '*') {
            in_block_comment = true;
            ++i;
            continue;
        }

        if (in_block_comment) {
            if (i + 1 < input.size() &&
                input[i] == '*' && input[i + 1] == '/') {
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

// SQL yorumlarını boşlukla değiştirerek temizle.
std::string clean_sql(const std::string& input) {
    std::string out;
    bool in_block_comment = false;
    bool in_line_comment = false;

    for (size_t i = 0; i < input.size(); ++i) {
        if (in_line_comment) {
            if (input[i] == '\n') {
                in_line_comment = false;
                out.push_back(' ');
            }
            continue;
        }

        if (in_block_comment) {
            if (i + 1 < input.size() &&
                input[i] == '*' && input[i + 1] == '/') {
                in_block_comment = false;
                ++i;
                out.push_back(' ');
            }
            continue;
        }

        if (i + 1 < input.size() &&
            input[i] == '/' && input[i + 1] == '*') {
            in_block_comment = true;
            ++i;
            out.push_back(' ');
            continue;
        }

        if (i + 1 < input.size() &&
            input[i] == '-' && input[i + 1] == '-') {
            in_line_comment = true;
            ++i;
            continue;
        }

        unsigned char c = static_cast<unsigned char>(input[i]);
        out.push_back(static_cast<char>(std::tolower(c)));
    }

    return out;
}

void parse_array(
    const std::string& content,
    const std::string& key,
    std::vector<std::string>& target
) {
    target.clear();

    size_t pos = content.find("\"" + key + "\"");
    if (pos == std::string::npos) return;

    size_t start = content.find('[', pos);
    if (start == std::string::npos) return;

    size_t end = content.find(']', start);
    if (end == std::string::npos) return;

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
    if (!filepath) return false;

    std::ifstream file(filepath);

    if (!file.is_open()) {
        return false;
    }

    std::string content(
        (std::istreambuf_iterator<char>(file)),
        std::istreambuf_iterator<char>()
    );

    parse_array(content, "prompt_injection", prompt_rules);
    parse_array(content, "dangerous_sql", sql_rules);
    parse_array(content, "sensitive_endpoints", endpoint_rules);

    return true;
}

bool contains_any(
    const std::string& raw,
    const std::vector<std::string>& rules
) {
    std::string clean = normalize_text(raw);

    for (const auto& rule : rules) {
        if (!rule.empty() &&
            clean.find(rule) != std::string::npos) {
            return false;
        }
    }

    return true;
}

// SQL Injection örüntülerini kontrol et.
bool has_sql_injection(const std::string& raw) {
    std::string sql = clean_sql(raw);

    // OR 1=1, OR '1'='1', AND 'a'='a' gibi ifadeler.
    static const std::regex tautology(
        R"(\b(or|and)\s+(['"][^'"]*['"]|\d+)\s*=\s*(['"][^'"]*['"]|\d+))",
        std::regex_constants::icase
    );

    // UNION SELECT ve UNION ALL SELECT.
    static const std::regex union_select(
        R"(\bunion\s+(all\s+)?select\b)",
        std::regex_constants::icase
    );

    // Sorgu sonuna eklenmiş ikinci bir tehlikeli komut.
    static const std::regex stacked_query(
        R"(;\s*(drop|truncate|alter|insert|update|delete|exec|execute)\b)",
        std::regex_constants::icase
    );

    if (std::regex_search(sql, tautology)) {
        return true;
    }

    if (std::regex_search(sql, union_select)) {
        return true;
    }

    if (std::regex_search(sql, stacked_query)) {
        return true;
    }

    return false;
}

EXPORT bool CheckPromptSafe(const char* prompt) {
    if (!prompt) return true;

    return contains_any(prompt, prompt_rules);
}

EXPORT bool CheckSQLSafe(const char* sql) {
    if (!sql) return true;

    std::string input(sql);

    if (has_sql_injection(input)) {
        return false;
    }

    if (!contains_any(input, sql_rules)) {
        return false;
    }

    return true;
}

EXPORT bool CheckEndpointSafe(const char* endpoint) {
    if (!endpoint) return true;

    return contains_any(endpoint, endpoint_rules);
}
