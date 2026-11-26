#include "../src/config.hpp"
#include <cassert>
#include <iostream>

int main() {
    const string first = "sdns://AgAAAAAAAAAAAAAPZG5zLmV4YW1wbGUub3JnCi9kbnMtcXVlcnk";
    const string second = "sdns://AgAAAAAAAAAAAAAPZG5zLmV4YW1wbGUub3JnBC90d28";
    string original = "# manual setup\nserver_names = [\n# 'one',\n 'two',\n 'catalog',\n]\n"
        "listen_addresses = ['127.0.0.53:53']\n[sources.relays]\n# keep\n"
        "[static]\n  [static.'one']\n    stamp = '" + first + "'\n"
        "  [static.'two']\n    stamp = '" + first + "' # keep this note\n";
    auto rows = resolver_rows(toml::parse(original), original);
    assert(rows.size() == 3 && rows[0]["enabled"] == false && rows[1]["enabled"] == true && rows[2]["source"] == true);
    assert(edit_config(original, rows) == original);
    rows[0]["enabled"] = true; rows[1]["enabled"] = false;
    auto next = edit_config(original, rows);
    assert(next.find("# keep\n") != string::npos && next.find("# keep this note") != string::npos);
    assert(resolver_rows(toml::parse(next), next).at(0).at("enabled") == true);
    auto deselected = rows;
    deselected[2]["enabled"] = false;
    auto saved = edit_config(original, deselected);
    auto reopened = resolver_rows(toml::parse(saved), saved);
    assert(reopened[2]["name"] == "catalog" && reopened[2]["enabled"] == false);
    reopened[2]["enabled"] = true;
    auto restored = edit_config(saved, reopened);
    assert(restored.find("inactive sources") == string::npos);
    rows[0]["name"] = "новый.сервер"; rows[0]["stamp"] = second;
    rows.erase(rows.begin() + 1);
    next = edit_config(original, rows);
    assert(toml::parse(next)["static"]["новый.сервер"]["stamp"].value<string>() == second);
    assert(toml::parse(next)["static"].as_table()->size() == 1);
    assert(next.find("# keep this note") != string::npos);
    auto bad = rows; bad[0]["stamp"] = "sdns://broken";
    try {edit_config(original, bad); assert(false);} catch (std::runtime_error&) {}
    bad = rows; bad[0]["enabled"] = false; bad[1]["enabled"] = false;
    try {edit_config(original, bad); assert(false);} catch (std::runtime_error&) {}
    bad = rows; bad.push_back(rows[0]);
    try {edit_config(original, bad); assert(false);} catch (std::runtime_error&) {}
    string empty = "# no servers yet\n[query_log]\nformat='tsv'\n";
    rows.erase(rows.begin()+1);
    next = edit_config(empty, rows);
    assert(next.find(empty) != string::npos);
    const auto defaults = proxy_settings(toml::parse(empty));
    assert(defaults["bootstrap_resolvers"].is_null() && defaults["lb_strategy"] == "p2" && defaults["http3"] == false);
    assert(defaults["listen_addresses"] == Json::array({"127.0.0.1:53"}));
    const auto disabled = edit_config(empty, Json::array(), {{"bootstrap_resolvers", Json::array()}});
    assert(proxy_settings(toml::parse(disabled))["bootstrap_resolvers"] == Json::array());
    assert(disabled.find(empty) != string::npos);
    assert(edit_config(original, resolver_rows(toml::parse(original), original), proxy_settings(toml::parse(original))) == original);
    const Json connection = {{"lb_strategy", "p3"}, {"http3", true},
        {"bootstrap_resolvers", {"8.8.8.8:53", "[2001:db8::1]:54"}}};
    const string custom = "# settings\nbootstrap_resolvers = ['1.1.1.1:53'] # keep this comment\n"
        "ignore_system_dns = true\n" + original;
    const auto custom_rows = resolver_rows(toml::parse(custom), custom);
    const auto updated = edit_config(custom, custom_rows, connection);
    assert(updated.find(" # keep this comment\nignore_system_dns = true\n" + original) != string::npos);
    auto expected = connection;
    expected["listen_addresses"] = {"127.0.0.53:53"};
    assert(proxy_settings(toml::parse(updated)) == expected);
    assert(edit_config(updated, custom_rows, connection) == updated);
    const auto cleared = edit_config(updated, custom_rows, {{"bootstrap_resolvers", Json::array()}});
    assert(toml::parse(cleared)["bootstrap_resolvers"].as_array()->empty());
    expected["listen_addresses"] = defaults["listen_addresses"];
    assert(proxy_settings(toml::parse(edit_config(empty, Json::array(), connection))) == expected);
    const Json listeners = {"127.0.0.1:5353", "[::1]:5353", "192.0.2.1:53"};
    const auto moved = edit_config(updated, custom_rows, {{"listen_addresses", listeners}});
    assert(proxy_settings(toml::parse(moved))["listen_addresses"] == listeners);
    assert(moved.find("[sources.relays]\n# keep\n") != string::npos);
    assert(moved.find("ignore_system_dns = true\n") != string::npos);
    for (const Json& invalid : {Json::array(), Json::array({"127.0.0.1"}),
                                Json::array({"127.0.0.1:0"}), Json::array({"127.0.0.1:65536"}),
                                Json::array({"::1:53"}), Json::array({"localhost:53"}),
                                Json::array({"127.0.0.1:53", "127.0.0.1:53"})}) {
        try {
            edit_config(custom, custom_rows, {{"listen_addresses", invalid}});
            assert(false);
        } catch (std::runtime_error&) {}
    }
    for (const auto& invalid : {"localhost:53", "8.8.8.8", "[2001:db8::1]", "[2001:db8::1]:65536"}) {
        try {
            edit_config(custom, custom_rows, {{"bootstrap_resolvers", Json::array({invalid})}});
            assert(false);
        } catch (std::runtime_error&) {}
    }
    for (const auto& invalid : {"p0", "p2147483648", "fastest"}) {
        try {
            edit_config(custom, custom_rows, {{"lb_strategy", invalid}});
            assert(false);
        } catch (std::runtime_error&) {}
    }
    const auto test = toml::parse(test_config(toml::parse(original), "test", first, 5699, "/etc/dnscrypt-proxy2"));
    assert(test["listen_addresses"][0].value<string>() == "127.0.0.1:5699" && !test.contains("sources"));
    std::cout << "Configuration tests passed\n";
}
