#pragma once
#include <nlohmann/json.hpp>
#include <toml++/toml.hpp>
#include <string>

using Json = nlohmann::json;
using std::string;
void require(bool condition, const string& message);
Json resolver_rows(const toml::table& config, const string& text);
Json proxy_settings(const toml::table& config);
string edit_config(const string& original, const Json& rows, const Json& settings = Json::object());
string test_config(const toml::table& current, const string& name, const string& stamp, int port, const string& config_dir);
void validate_stamp(const string& stamp);
