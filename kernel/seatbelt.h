// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <regex.h>

#include <cctype>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace idroid::seatbelt {

enum class Subject { None, Path, UnixSocket, GlobalService, XpcService };

struct Request {
  std::string_view operation;
  // For network operations, None identifies an Internet endpoint.
  Subject subject = Subject::None;
  std::string_view name{};  // Canonical guest path or trusted Mach service name.
};

struct Decision {
  bool allow;
  bool no_sandbox = false;  // Requested by the matching exec rule, for the exec machinery to interpret.
};

// Flat, source-form SBPL rules. Unsupported expressions reject the entire profile.
// This does not install policy or decode Apple's compiled profiles.
class Profile {
 public:
  static std::optional<Profile> parse(std::string_view source);
  Decision evaluate(const Request& request) const;
  bool permits(const Request& request) const { return evaluate(request).allow; }

 private:
  enum class FilterKind { Literal, Subpath, Regex, UnixSocket, UnixPath, GlobalService, XpcService };
  struct Regex {
    regex_t compiled{};
    bool ready = false;
    ~Regex() { if (ready) regfree(&compiled); }
  };
  struct Filter {
    FilterKind kind;
    std::string value;
    std::unique_ptr<Regex> regex;
    bool matches(const Request& request) const;
  };
  struct Rule {
    Decision decision;
    std::vector<std::string> operations;
    std::vector<Filter> filters;
  };

  static bool known_operation(std::string_view op, bool group);
  static bool filter_applies(FilterKind kind, std::string_view op);
  static std::unique_ptr<Regex> compile_regex(const std::string& pattern);
  std::vector<Rule> rules_;
  bool default_allow_ = false;
};

namespace detail {

inline bool canonical_path(std::string_view path) {
  if (!path.starts_with('/') || path.find('\0') != std::string_view::npos) return false;
  if (path == "/") return true;
  path.remove_prefix(1);
  for (;;) {
    size_t end = path.find('/');
    auto component = path.substr(0, end);
    if (component.empty() || component == "." || component == "..") return false;
    if (end == std::string_view::npos) return true;
    path.remove_prefix(end + 1);
  }
}

class Reader {
 public:
  explicit Reader(std::string_view source) : source_(source) {}

  bool take(char ch) {
    skip();
    if (source_.empty() || source_.front() != ch) return false;
    source_.remove_prefix(1);
    return true;
  }

  bool end() {
    skip();
    return source_.empty();
  }

  std::string_view word() {
    skip();
    size_t n = 0;
    while (n < source_.size() && (std::isalnum(static_cast<unsigned char>(source_[n])) ||
                                  source_[n] == '-' || source_[n] == '*')) ++n;
    auto word = source_.substr(0, n);
    source_.remove_prefix(n);
    return word;
  }

  bool quoted(std::string& out) {
    if (!take('"')) return false;
    bool escape = false;
    while (!source_.empty()) {
      char ch = source_.front();
      source_.remove_prefix(1);
      if (!escape && ch == '"') return true;
      if (!escape && ch == '\\') {
        escape = true;
        continue;
      }
      if (escape && ch != '"' && ch != '\\') return false;
      out.push_back(ch);
      escape = false;
    }
    return false;
  }

 private:
  void skip() {
    while (!source_.empty()) {
      if (source_.front() == ';') {
        size_t end = source_.find('\n');
        source_.remove_prefix(end == std::string_view::npos ? source_.size() : end);
      } else if (std::isspace(static_cast<unsigned char>(source_.front()))) {
        source_.remove_prefix(1);
      } else {
        break;
      }
    }
  }

  std::string_view source_;
};

}  // namespace detail

inline bool Profile::known_operation(std::string_view op, bool group) {
  if (group && (op == "file-read*" || op == "file-write*" || op == "network*")) return true;
  constexpr std::string_view leaves[] = {
      "file-read-data", "file-read-metadata", "file-read-xattr", "file-write-data",
      "file-write-create", "file-write-unlink", "file-write-mode", "file-write-owner",
      "file-write-setugid", "file-write-xattr", "network-outbound", "network-inbound",
      "network-bind", "mach-lookup", "process-exec", "lsopen", "appleevent-send",
      "system-set-time", "signal",
  };
  for (auto leaf : leaves)
    if (leaf == op) return true;
  return false;
}

inline bool Profile::filter_applies(FilterKind kind, std::string_view op) {
  switch (kind) {
    case FilterKind::Literal:
    case FilterKind::Subpath:
    case FilterKind::Regex:
      return op.starts_with("file-") || op.starts_with("network") || op == "process-exec";
    case FilterKind::UnixSocket:
    case FilterKind::UnixPath:
      return op == "network-outbound" || op == "network*";
    case FilterKind::GlobalService:
    case FilterKind::XpcService:
      return op == "mach-lookup";
  }
  return false;
}

inline std::unique_ptr<Profile::Regex> Profile::compile_regex(const std::string& pattern) {
  // shortcut: anchored ASCII path expressions with plain character classes, extend only
  // when more SBPL regex syntax can be checked against Seatbelt.
  if (pattern.size() > 512 || !pattern.starts_with("^/")) return nullptr;
  bool can_repeat = false;
  int groups = 0;
  for (size_t i = 1; i < pattern.size(); ++i) {
    unsigned char ch = pattern[i];
    if (ch == '$' && i == pattern.size() - 1) break;
    if (ch == '*' || ch == '+' || ch == '?') {
      if (!can_repeat) return nullptr;
      can_repeat = false;
      continue;
    }
    if (ch == '(') {
      ++groups;
      can_repeat = false;
      continue;
    }
    if (ch == ')') {
      if (pattern[i - 1] == '(' || --groups < 0) return nullptr;
    } else if (ch == '[') {
      const size_t end = pattern.find(']', i + 1);
      if (end == std::string::npos) return nullptr;
      for (size_t j = i + 1; j < end; ++j) {
        unsigned char item = pattern[j];
        if (!std::isalnum(item) && item != '-' && item != '/' && item != ',' && !(item == '^' && j == i + 1))
          return nullptr;
      }
      i = end;
    } else if (ch == '\\') {
      if (++i == pattern.size() || std::string_view(".[]^$*+?(){}|\\").find(pattern[i]) == std::string_view::npos)
        return nullptr;
    } else if (!std::isalnum(ch) && std::string_view("/_ .-").find(static_cast<char>(ch)) == std::string_view::npos) {
      return nullptr;
    }
    can_repeat = true;
  }
  if (groups) return nullptr;
  auto regex = std::make_unique<Regex>();
  regex->ready = regcomp(&regex->compiled, pattern.c_str(), REG_EXTENDED | REG_NOSUB) == 0;
  if (!regex->ready) return nullptr;
  return regex;
}

inline std::optional<Profile> Profile::parse(std::string_view source) {
  if (source.size() > 65536 || source.find('\0') != std::string_view::npos) return std::nullopt;
  detail::Reader reader(source);
  if (!reader.take('(') || reader.word() != "version" || reader.word() != "1" || !reader.take(')'))
    return std::nullopt;
  Profile profile;
  bool has_default = false;
  while (!reader.end()) {
    if (!reader.take('(')) return std::nullopt;
    auto action = reader.word();
    if (action == "debug") {
      if (reader.word() != "deny" || !reader.take(')')) return std::nullopt;
      continue;
    }
    if (action != "allow" && action != "deny") return std::nullopt;
    auto op = reader.word();
    if (op == "default") {
      if (has_default || !reader.take(')')) return std::nullopt;
      has_default = true;
      profile.default_allow_ = action == "allow";
      continue;
    }
    Rule rule{{action == "allow"}, {}, {}};
    do {
      if (!known_operation(op, true)) return std::nullopt;
      rule.operations.emplace_back(op);
      op = reader.word();
    } while (!op.empty());
    while (reader.take('(')) {
      auto name = reader.word();
      Filter filter{};
      if (name == "with") {
        if (rule.decision.no_sandbox || !rule.decision.allow ||
            rule.operations.size() != 1 || rule.operations.front() != "process-exec" ||
            reader.word() != "no-sandbox" || !reader.take(')')) return std::nullopt;
        rule.decision.no_sandbox = true;
        continue;
      }
      if (name == "regex") {
        filter.kind = FilterKind::Regex;
        if (!reader.take('#') || !reader.quoted(filter.value)) return std::nullopt;
        filter.regex = compile_regex(filter.value);
        if (!filter.regex) return std::nullopt;
      } else if (name == "to") {
        if (reader.word() != "unix-socket") return std::nullopt;
        filter.kind = FilterKind::UnixSocket;
        if (reader.take('(')) {
          filter.kind = FilterKind::UnixPath;
          if (reader.word() != "path-literal" || !reader.quoted(filter.value) || !reader.take(')'))
            return std::nullopt;
        }
      } else {
        if (name == "literal") filter.kind = FilterKind::Literal;
        else if (name == "subpath") filter.kind = FilterKind::Subpath;
        else if (name == "global-name") filter.kind = FilterKind::GlobalService;
        else if (name == "xpc-service-name") filter.kind = FilterKind::XpcService;
        else return std::nullopt;
        if (!reader.quoted(filter.value) || filter.value.empty()) return std::nullopt;
      }
      if (filter.kind == FilterKind::Literal || filter.kind == FilterKind::Subpath ||
          filter.kind == FilterKind::UnixPath) {
        if (filter.kind == FilterKind::Subpath)
          while (filter.value.size() > 1 && filter.value.back() == '/') filter.value.pop_back();
        if (!detail::canonical_path(filter.value)) return std::nullopt;
      }
      for (const auto& operation : rule.operations)
        if (!filter_applies(filter.kind, operation)) return std::nullopt;
      if (!reader.take(')')) return std::nullopt;
      rule.filters.push_back(std::move(filter));
    }
    if (rule.decision.no_sandbox &&
        (rule.filters.size() != 1 || rule.filters.front().kind != FilterKind::Literal))
      return std::nullopt;
    if (!reader.take(')')) return std::nullopt;
    profile.rules_.push_back(std::move(rule));
  }
  if (!has_default) return std::nullopt;
  return profile;
}

inline bool Profile::Filter::matches(const Request& request) const {
  bool path = request.subject == Subject::Path || request.subject == Subject::UnixSocket;
  switch (kind) {
    case FilterKind::Literal:
      return path && request.name == value;
    case FilterKind::Subpath:
      return path && request.name.starts_with(value) &&
             (value == "/" || request.name.size() == value.size() || request.name[value.size()] == '/');
    case FilterKind::Regex:
      return path && regexec(&regex->compiled, std::string(request.name).c_str(), 0, nullptr, 0) == 0;
    case FilterKind::UnixSocket:
      return request.subject == Subject::UnixSocket;
    case FilterKind::UnixPath:
      return request.subject == Subject::UnixSocket && request.name == value;
    case FilterKind::GlobalService:
      return request.subject == Subject::GlobalService && request.name == value;
    case FilterKind::XpcService:
      return request.subject == Subject::XpcService && request.name == value;
  }
  return false;
}

inline Decision Profile::evaluate(const Request& request) const {
  if (!known_operation(request.operation, false)) return {false};
  if ((request.subject == Subject::Path || request.subject == Subject::UnixSocket) &&
      !detail::canonical_path(request.name)) return {false};
  if ((request.operation.starts_with("file-") || request.operation == "process-exec") &&
      request.subject != Subject::Path) return {false};
  if (request.operation.starts_with("network-") &&
      request.subject != Subject::None && request.subject != Subject::UnixSocket) return {false};
  if (request.operation == "mach-lookup" &&
      ((request.subject != Subject::GlobalService && request.subject != Subject::XpcService) ||
       request.name.empty())) return {false};
  std::optional<Decision> unfiltered;
  // Later filtered rules win; unfiltered rules for the operation set its fallback.
  // See Microsoft's mxc Seatbelt backend documentation, "Filesystem policy".
  for (auto rule = rules_.rbegin(); rule != rules_.rend(); ++rule) {
    bool matches = false;
    for (std::string_view op : rule->operations) {
      if (op == request.operation ||
          (op.ends_with('*') && request.operation.starts_with(op.substr(0, op.size() - 1)))) {
        matches = true;
        break;
      }
    }
    if (!matches) continue;
    if (rule->filters.empty() && !unfiltered.has_value()) unfiltered = rule->decision;
    for (const auto& filter : rule->filters)
      if (filter.matches(request)) return rule->decision;
  }
  return unfiltered.value_or(Decision{default_allow_});
}

}  // namespace idroid::seatbelt
