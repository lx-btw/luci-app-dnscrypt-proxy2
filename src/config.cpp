#include "config.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <charconv>
#include <cstring>
#include <filesystem>
#include <map>
#include <set>
#include <sstream>
#include <vector>

void require(bool condition, const string& message) {
    if (!condition) throw std::runtime_error(message);
}

static void validate_host(const string& endpoint, bool ip_only) {
    require(!endpoint.empty() && endpoint.find_first_of(" /@?#\\\r\n\t") == string::npos &&
            std::none_of(endpoint.begin(), endpoint.end(), [](unsigned char c) {return c < 33 || c == 127;}),
            "Invalid stamp hostname or address.");
    string host = endpoint, port;
    auto colon = endpoint.rfind(':');
    if (endpoint.front() == '[') {
        auto end = endpoint.find(']');
        require(end != string::npos, "Invalid IPv6 address.");
        host = endpoint.substr(1, end - 1);
        in6_addr addr{};
        require(inet_pton(AF_INET6, host.c_str(), &addr) == 1, "Invalid IPv6 address.");
        if (end + 1 == endpoint.size()) return;
        require(colon == end + 1, "Invalid IPv6 port.");
    } else {
        if (colon != string::npos) host = endpoint.substr(0, colon);
        require(!host.empty() && host.find_first_of("[]:") == string::npos, "Invalid hostname.");
        if (ip_only) {
            in_addr addr{};
            require(inet_pton(AF_INET, host.c_str(), &addr) == 1, "Invalid IPv4 address.");
        }
    }
    if (colon != string::npos) {
        port = endpoint.substr(colon + 1);
        require(!port.empty() && port.size() <= 5 && port.find_first_not_of("0123456789") == string::npos &&
                std::stoul(port) > 0 && std::stoul(port) <= 65535, "Invalid port.");
    }
}

void validate_stamp(const string& stamp) {
    require(stamp.size() >= 12 && stamp.size() <= 8192 && stamp.rfind("sdns://", 0) == 0,
            "Enter a valid sdns:// stamp.");
    const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::vector<unsigned char> bytes;
    unsigned bits = 0, value = 0;
    for (size_t i = 7; i < stamp.size(); ++i) {
        auto n = alphabet.find(stamp[i]);
        require(n != string::npos, "Invalid base64url in stamp.");
        value = (value << 6) | unsigned(n);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            bytes.push_back(static_cast<unsigned char>(value >> bits));
        }
    }
    require(bits != 6 && !(value & ((1u << bits) - 1)), "Invalid stamp padding.");
    require(bytes.size() > 9 && (bytes[0] == 1 || bytes[0] == 2), "Use a DNSCrypt or DoH resolver stamp.");
    size_t pos = 9;
    auto field = [&](bool list = false) {
        require(pos < bytes.size(), "Truncated stamp.");
        unsigned tag = bytes[pos++], length = list ? tag & 127 : tag;
        require(pos + length <= bytes.size(), "Truncated stamp field.");
        pos += length;
        return tag;
    };
    auto string_field = [&]() {
        auto start = pos + 1;
        auto count = field();
        return string(bytes.begin() + start, bytes.begin() + start + count);
    };
    auto addr = string_field();
    if (!addr.empty()) validate_host(addr, true);
    if (bytes[0] == 1) {
        require(bytes.size() >= 66 && !addr.empty() && field() == 32 && field() > 0, "Invalid DNSCrypt address, public key or provider.");
    } else {
        unsigned tag;
        do {
            tag = field(true);
            require(tag == 0 || (tag & 127) == 32, "Invalid DoH certificate hash.");
        } while (tag & 128);
        validate_host(string_field(), false);
        auto path = pos;
        require(field() > 0 && bytes[path + 1] == '/', "Invalid DoH path.");
    }
    require(pos == bytes.size(), "Unexpected trailing stamp data.");
}

static std::vector<string> selected(const toml::table& cfg) {
    std::vector<string> names;
    if (auto node = cfg.get("server_names")) {
        require(node->is_array(), "Invalid server_names in configuration.");
        for (auto& n : *node->as_array()) names.push_back(n.value<string>().value());
    }
    return names;
}

// Only inactive subscription names need a bookmark; dnscrypt-proxy ignores TOML comments.
static const string bookmarks = "# luci-app-dnscrypt-proxy2 inactive sources = ";

Json resolver_rows(const toml::table& cfg, const string& text) {
    auto active = selected(cfg);
    Json rows = Json::array();
    if (auto list = cfg["static"].as_table()) {
        std::vector<std::pair<unsigned, Json>> ordered;
        for (const auto& [key, node] : *list) {
            string name(key.str());
            auto stamp = node.as_table() ? (*node.as_table())["stamp"].value<string>() : std::nullopt;
            require(stamp.has_value(), "Unsupported static entry: " + name);
            ordered.emplace_back(node.source().begin.line, Json{
                {"name", name}, {"stamp", *stamp}, {"source", false},
                {"enabled", std::find(active.begin(), active.end(), name) != active.end()}});
        }
        std::stable_sort(ordered.begin(), ordered.end(), [](auto& a, auto& b) {return a.first < b.first;});
        for (auto& item : ordered) rows.push_back(item.second);
    }
    for (auto& name : active) {
        if (!cfg["static"][name]) rows.push_back({{"name", name}, {"enabled", true}, {"source", true}, {"stamp", ""}});
    }
    if (text.compare(0, bookmarks.size(), bookmarks) == 0) {
        auto end = text.find('\n');
        auto names = Json::parse(text.substr(bookmarks.size(), end - bookmarks.size())).get<std::set<string>>();
        for (const string& name : names) {
            if (!cfg["static"][name] && std::find(active.begin(), active.end(), name) == active.end())
                rows.push_back({{"name", name}, {"enabled", false}, {"source", true}, {"stamp", ""}});
        }
    }
    return rows;
}

// TOML columns count Unicode code points. Convert parser ranges to UTF-8 byte offsets.
static size_t offset(const string& text, toml::source_position p) {
    size_t i = 0;
    for (unsigned line = 1; line < p.line; ++line) {
        i = text.find('\n', i);
        require(i != string::npos, "Invalid TOML source range.");
        ++i;
    }
    for (unsigned col = 1; col < p.column; ++col) {
        require(i < text.size(), "Invalid TOML column.");
        do { ++i; } while (i < text.size() && (static_cast<unsigned char>(text[i]) & 192) == 128);
    }
    return i;
}

struct Edit { size_t begin, end; string value; };

static string toml_text(const toml::node& node) {
    std::ostringstream stream;
    stream << toml::toml_formatter{node};
    return stream.str();
}

static bool valid_name(const string& name) {
    return !name.empty() && name.size() <= 253 && name.find_first_of("\r\n\t") == string::npos
        && std::none_of(name.begin(), name.end(), [](unsigned char c) {return c < 32 || c == 127;});
}

DnsEndpoint dns_endpoint(const string& address) {
    const string error = "Use an IPv4 address and port or a bracketed IPv6 address and port.";
    const auto colon = address.rfind(':');
    require(colon != string::npos && colon > 0, error);
    unsigned port = 0;
    const auto end = address.data() + address.size();
    const auto parsed = std::from_chars(address.data() + colon + 1, end, port);
    require(parsed.ec == std::errc{} && parsed.ptr == end && port > 0 && port <= 65535,
            "Use a port from 1 to 65535 for each listen address.");
    const string host = address.substr(0, colon);
    require(host.find('\0') == string::npos, error);
    DnsEndpoint endpoint;
    if (host.front() == '[' && host.back() == ']') {
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons(port);
        require(inet_pton(AF_INET6, host.substr(1, host.size() - 2).c_str(), &addr.sin6_addr) == 1, error);
        std::memcpy(&endpoint.addr, &addr, sizeof(addr));
        endpoint.size = sizeof(addr);
    } else {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        require(inet_pton(AF_INET, host.c_str(), &addr.sin_addr) == 1, error);
        std::memcpy(&endpoint.addr, &addr, sizeof(addr));
        endpoint.size = sizeof(addr);
    }
    return endpoint;
}

Json listen_addresses(const toml::table& cfg) {
    auto node = cfg.get("listen_addresses");
    if (!node) return Json::array({"127.0.0.1:53"});
    require(node->is_array(), "Expected a list of listen addresses.");
    Json addresses = Json::array();
    for (const auto& entry : *node->as_array()) addresses.push_back(entry.value<string>().value());
    return addresses;
}

Json proxy_settings(const toml::table& cfg) {
    string strategy = cfg["lb_strategy"].value_or(string("p2"));
    std::transform(strategy.begin(), strategy.end(), strategy.begin(),
        [](unsigned char c) { return std::tolower(c); });
    Json bootstrap = nullptr;
    if (auto list = cfg["bootstrap_resolvers"].as_array()) {
        bootstrap = Json::array();
        for (const auto& entry : *list) bootstrap.push_back(entry.value<string>().value());
    }
    return {{"lb_strategy", strategy.empty() ? "p2" : strategy},
            {"http3", cfg["http3"].value_or(false)}, {"bootstrap_resolvers", bootstrap},
            {"listen_addresses", listen_addresses(cfg)}};
}

static void validate_strategy(const string& strategy) {
    if (strategy == "first" || strategy == "ph" || strategy == "random") return;
    require(strategy.size() > 1 && strategy.front() == 'p', "Select a valid load-balancing strategy.");
    int32_t count = 0;
    const auto end = strategy.data() + strategy.size();
    auto parsed = std::from_chars(strategy.data() + 1, end, count);
    require(parsed.ec == std::errc{} && parsed.ptr == end && count > 0,
            "Enter a positive resolver count up to 2147483647.");
}

string edit_config(const string& original, const Json& rows, const Json& settings) {
    auto cfg = toml::parse(original);
    auto expected = cfg;
    require(rows.is_array() && rows.size() <= 1024, "Invalid resolver list.");
    std::set<string> old_sources, seen;
    const auto current_rows = resolver_rows(cfg, original);
    for (const auto& row : current_rows)
        if (row.at("source") == true) old_sources.insert(row.at("name").get<string>());

    std::map<string, string> wanted;
    std::vector<string> active;
    for (const auto& row : rows) {
        string name = row.at("name"), stamp = row.at("stamp");
        require(valid_name(name) && seen.insert(name).second, "Resolver names must be unique and nonempty.");
        if (row.at("source").get<bool>()) {
            require(old_sources.count(name) && stamp.empty(), "Unknown subscription resolver.");
        } else {
            require(!old_sources.count(name), "Name belongs to a subscription resolver.");
            if (cfg["static"][name]["stamp"].value<string>() != stamp) validate_stamp(stamp);
            wanted[name] = stamp;
        }
        if (row.at("enabled").get<bool>()) active.push_back(name);
    }
    require(!active.empty() || (!settings.empty() && rows == current_rows), "Select at least one resolver.");

    std::vector<Edit> edits;
    string additions;
    auto replace_node = [&](const toml::node& node, const string& value) {
        edits.push_back({offset(original, node.source().begin), offset(original, node.source().end), value});
    };
    auto set_root = [&](const string& key, auto value) {
        if (auto old = cfg.get(key)) replace_node(*old, toml_text(value));
        else additions += key + " = " + toml_text(value) + "\n";
        expected.insert_or_assign(key, std::move(value));
    };
    require(settings.is_object(), "Invalid proxy settings.");
    if (!settings.empty()) {
        const auto current = proxy_settings(cfg);
        for (const auto& [key, value] : settings.items()) {
            require(current.contains(key), "Unknown proxy setting.");
            if (value == current.at(key)) continue;
            if (key == "http3") {
                set_root(key, toml::value(value.get<bool>()));
            } else if (key == "lb_strategy") {
                auto strategy = value.get<string>();
                validate_strategy(strategy);
                set_root(key, toml::value(strategy));
            } else if (key == "listen_addresses") {
                require(value.is_array() && !value.empty() && value.size() <= 64,
                        "Enter 1 to 64 DNS listen addresses.");
                toml::array addresses;
                std::set<string> unique;
                for (const auto& item : value) {
                    const auto address = item.get<string>();
                    dns_endpoint(address);
                    require(unique.insert(address).second, "DNS listen addresses must be unique.");
                    addresses.push_back(address);
                }
                set_root(key, std::move(addresses));
            } else {
                require(value.is_array() && value.size() <= 64, "Enter up to 64 bootstrap addresses.");
                toml::array servers;
                for (const auto& item : value) {
                    const auto address = item.get<string>();
                    const auto colon = address.rfind(':');
                    require(address.size() <= 53 && colon != string::npos &&
                            (address.front() != '[' || address.find(']') < colon),
                            "Use an IP address and port for each bootstrap server.");
                    validate_host(address, true);
                    servers.push_back(address);
                }
                set_root(key, std::move(servers));
            }
        }
    }
    auto before = selected(cfg), after = active;
    std::sort(before.begin(), before.end());
    std::sort(after.begin(), after.end());
    if (before != after) {
        toml::array names;
        for (auto& name : active) names.push_back(name);
        set_root("server_names", std::move(names));
    }
    if (!additions.empty()) {
        const size_t begin = original.compare(0, 3, "\xef\xbb\xbf") == 0 ? 3 : 0;
        edits.push_back({begin, begin, std::move(additions)});
    }
    if (!expected.contains("static") && !wanted.empty()) expected.insert("static", toml::table{});
    auto expected_static = expected["static"].as_table();
    if (auto list = cfg["static"].as_table()) {
        for (const auto& [key, entry] : *list) {
            string name(key.str());
            auto& stamp = *entry.as_table()->get("stamp");
            auto found = wanted.find(name);
            if (found != wanted.end()) {
                if (stamp.value<string>() != found->second) {
                    replace_node(stamp, Json(found->second).dump());
                    (*expected_static)[name].as_table()->insert_or_assign("stamp", found->second);
                }
                wanted.erase(found);
                continue;
            }
            // Delete only the header and assignment. A semantic reparse below checks the result.
            size_t header = offset(original, entry.source().begin);
            require(original.at(header) == '[' && entry.as_table()->size() == 1, "Cannot safely remove this TOML table.");
            size_t header_end = original.find('\n', header);
            require(header_end != string::npos, "Invalid static table header.");
            size_t value = offset(original, stamp.source().begin);
            size_t line = original.rfind('\n', value);
            require(line != string::npos && line >= header_end, "Unsupported inline static table.");
            edits.push_back({header, header_end, ""});
            edits.push_back({line + 1, offset(original, stamp.source().end), ""});
            expected_static->erase(name);
        }
    }
    std::sort(edits.begin(), edits.end(), [](auto& a, auto& b) {
        return a.begin == b.begin ? a.end > b.end : a.begin > b.begin;
    });
    string result = original;
    size_t boundary = original.size();
    for (auto& e : edits) {
        require(e.end <= boundary, "Overlapping TOML changes.");
        result.replace(e.begin, e.end - e.begin, e.value);
        boundary = e.begin;
    }
    for (auto& [name, stamp] : wanted) {
        result += "\n[static." + Json(name).dump() + "]\nstamp = " + Json(stamp).dump() + "\n";
        expected_static->insert(name, toml::table{{"stamp", stamp}});
    }
    // Removing the final child can also remove its implicit TOML parent.
    auto check = toml::parse(result);
    if (!check.contains("static") && expected_static && expected_static->empty()) expected.erase("static");
    require(check == expected, "Cannot safely edit this TOML layout. The configuration was left intact.");
    std::set<string> inactive = old_sources;
    for (auto& name : active) inactive.erase(name);
    if (original.compare(0, bookmarks.size(), bookmarks) == 0) {
        auto start = result.find(bookmarks);
        require(start != string::npos, "Cannot update subscription bookmarks.");
        auto end = result.find('\n', start);
        result.erase(start, end == string::npos ? end : end + 1 - start);
    }
    if (!inactive.empty()) result.insert(0, bookmarks + Json(inactive).dump() + "\n");
    return result;
}

string test_config(const toml::table& current, const string& name, const string& stamp, int port, const string& config_dir) {
    require(valid_name(name), "Enter a valid resolver name.");
    validate_stamp(stamp);
    toml::table cfg;
    for (auto key : {"bootstrap_resolvers", "fallback_resolvers", "ignore_system_dns", "proxy", "http_proxy",
                     "force_tcp", "http3", "timeout", "ipv4_servers", "ipv6_servers", "tls_cipher_suite",
                     "tls_disable_session_tickets", "tls_client_auth", "doh_client_x509_auth", "query_meta"}) {
        if (auto node = current.get(key)) cfg.insert(key, *node);
    }
    if (auto creds = cfg["doh_client_x509_auth"]["creds"].as_array()) {
        for (auto& node : *creds) {
            auto table = node.as_table();
            require(table, "Invalid TLS client credential.");
            for (auto key : {"client_cert", "client_key", "root_ca"}) {
                if (auto value = (*table)[key].value<string>(); value && !value->empty())
                    table->insert_or_assign(key, (std::filesystem::path(config_dir) / *value).string());
            }
        }
    }
    if (auto routes = current["anonymized_dns"]["routes"].as_array()) {
        for (auto& route : *routes) {
            auto target = route.as_table() ? (*route.as_table())["server_name"].value<string>() : std::nullopt;
            require(target != "*" && target != name, "Individual testing for anonymized routes is unavailable.");
        }
    }
    cfg.insert("listen_addresses", toml::array{"127.0.0.1:" + std::to_string(port)});
    cfg.insert("server_names", toml::array{name});
    cfg.insert("static", toml::table{{name, toml::table{{"stamp", stamp}}}});
    cfg.insert("cache", false);
    cfg.insert("log_level", 1);
    cfg.insert("netprobe_timeout", 0);
    return toml_text(cfg);
}
