#pragma once
#include <nlohmann/json.hpp>
#include <toml++/toml.hpp>
#include <string>
#include <sys/socket.h>

using Json = nlohmann::json;
using std::string;
struct DnsEndpoint {
    sockaddr_storage addr{};
    socklen_t size = 0;
};

void require(bool condition, const string& message);
DnsEndpoint dns_endpoint(const string& address);
Json resolver_rows(const toml::table& config, const string& text);
Json listen_addresses(const toml::table& config);
Json proxy_settings(const toml::table& config);
string edit_config(const string& original, const Json& rows, const Json& settings = Json::object());
string test_config(const toml::table& current, const string& name, const string& stamp, int port, const string& config_dir);
void validate_stamp(const string& stamp);
