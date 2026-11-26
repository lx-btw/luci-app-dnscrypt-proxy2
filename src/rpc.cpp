#include "config.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <ctime>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <set>
#include <sstream>
#include <thread>

namespace fs = std::filesystem;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
#ifndef ROOT_DIR
#define ROOT_DIR ""
#endif
const string config = ROOT_DIR "/etc/dnscrypt-proxy2/dnscrypt-proxy.toml";
const string runtime = ROOT_DIR "/tmp/luci-dnscrypt-proxy2";
const string proxy = ROOT_DIR "/usr/sbin/dnscrypt-proxy";
const string service = ROOT_DIR "/etc/init.d/dnscrypt-proxy";
const string backup = config + ".luci-backup";
const string test_results = runtime + "/tests";
const string default_domain = "example.com";


static string read_file(const string& path) {
    std::ifstream in(path, std::ios::binary);
    require(in.good(), "Cannot open " + path);
    std::ostringstream out;
    out << in.rdbuf();
    require(!in.bad(), "Cannot read " + path);
    return out.str();
}

struct TempFile {
    string path;
    int fd;
    explicit TempFile(string pattern) : path(std::move(pattern)), fd(mkstemp(path.data())) {
        require(fd >= 0, "Cannot create temporary file.");
        fcntl(fd, F_SETFD, FD_CLOEXEC);
    }
    void write_all(const string& text) {
        size_t pos = 0;
        while (pos < text.size()) {
            ssize_t n = write(fd, text.data() + pos, text.size() - pos);
            if (n < 0 && errno == EINTR) continue;
            require(n > 0, "Cannot write temporary file.");
            pos += n;
        }
        require(fsync(fd) == 0, "Cannot sync temporary file.");
    }
    ~TempFile() { close(fd); unlink(path.c_str()); }
};

static void atomic_write(const string& path, const string& text) {
    TempFile file(path + ".XXXXXX");
    file.write_all(text);
    require(rename(file.path.c_str(), path.c_str()) == 0, "Cannot replace " + path);
}

static string revision(const string& bytes) {
    // A change detector, never an authorization token.
    uint64_t hash = 14695981039346656037ull;
    for (unsigned char c : bytes) hash = (hash ^ c) * 1099511628211ull;
    std::ostringstream out;
    out << std::hex << hash;
    return out.str();
}

struct WorkDir {
    string path = runtime + "/job-XXXXXX";
    WorkDir() {require(mkdtemp(path.data()) != nullptr, "Cannot create job directory.");}
    ~WorkDir() {std::error_code ignored; fs::remove_all(path, ignored);}
};

struct Child {
    pid_t pid = -1;
    int status = 0;
    Child(const std::vector<string>& args, const string& out, const string& err) {
        std::vector<char*> argv;
        for (auto& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
        argv.push_back(nullptr);
        pid = fork();
        require(pid >= 0, "Cannot start process.");
        if (!pid) {
            setpgid(0, 0);
            int o = open(out.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
            int e = open(err.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (o < 0 || e < 0 || dup2(o, 1) < 0 || dup2(e, 2) < 0) _exit(126);
            close(o); close(e);
            execv(argv[0], argv.data());
            _exit(127);
        }
        setpgid(pid, pid);
    }
    bool ended() {
        if (pid <= 0) return true;
        if (waitpid(pid, &status, WNOHANG) == pid) {pid = -1; return true;}
        return false;
    }
    ~Child() {
        if (pid > 0) {
            kill(-pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        }
    }
};

static string log_tail(const string& path) {
    string log = read_file(path);
    auto end = log.find_last_not_of("\r\n ");
    if (end == string::npos) return "";
    auto start = log.rfind('\n', end);
    string line = log.substr(start == string::npos ? 0 : start + 1);
    return line.substr(0, 400);
}

static int command_status(const std::vector<string>& args, const WorkDir& work, int seconds) {
    Child child(args, work.path + "/out", work.path + "/err");
    auto deadline = Clock::now() + std::chrono::seconds(seconds);
    while (!child.ended()) {
        require(Clock::now() < deadline, "Command timed out: " + fs::path(args[0]).filename().string());
        std::this_thread::sleep_for(60ms);
    }
    return WIFEXITED(child.status) ? WEXITSTATUS(child.status) : -1;
}

static void run(const std::vector<string>& args, const WorkDir& work, int seconds) {
    const int status = command_status(args, work, seconds);
    require(status == 0,
            "Command failed: " + fs::path(args[0]).filename().string() + ". " + log_tail(work.path + "/err"));
}

struct Socket {
    int fd;
    explicit Socket(int family) : fd(socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0)) {
        require(fd >= 0, "Could not open DNS socket.");
    }
    ~Socket() {close(fd);}
};

static int unused_port() {
    Socket sock(AF_INET);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(addr);
    require(bind(sock.fd, reinterpret_cast<sockaddr*>(&addr), len) == 0 &&
            getsockname(sock.fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0, "Cannot allocate a test port.");
    return ntohs(addr.sin_port);
}

static size_t skip_dns_name(const unsigned char* msg, size_t len, size_t pos) {
    while (pos < len) {
        unsigned n = msg[pos++];
        if (!n) return pos;
        if ((n & 192) == 192) return pos < len ? pos + 1 : len + 1;
        if (n > 63) break;
        pos += n;
    }
    return len + 1;
}

static std::vector<unsigned char> dns_question(string domain, bool ipv6) {
    require(!domain.empty() && domain.size() <= 254, "Enter a valid DNS name.");
    if (domain.back() == '.') domain.pop_back();
    require(!domain.empty() && domain.size() <= 253 && domain.back() != '.', "Enter a valid DNS name.");
    std::vector<unsigned char> query{0,0,1,0,0,1,0,0,0,0,0,0};
    for (size_t pos = 0; pos < domain.size();) {
        auto end = domain.find('.', pos);
        if (end == string::npos) end = domain.size();
        require(end > pos && end - pos <= 63 && domain[pos] != '-' && domain[end - 1] != '-',
                "Enter a valid DNS name.");
        query.push_back(end - pos);
        for (; pos < end; ++pos) {
            unsigned char c = domain[pos];
            require((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-',
                    "Use a DNS name with ASCII letters, digits and hyphens.");
            query.push_back(std::tolower(c));
        }
        ++pos;
    }
    query.insert(query.end(), {0, 0, static_cast<unsigned char>(ipv6 ? 28 : 1), 0, 1});
    return query;
}

struct DnsReply {
    int code = -1;
    Json addresses = Json::array();
};

static DnsReply lookup(DnsEndpoint target, const string& domain, bool ipv6 = false, int timeout = 700) {
    auto query = dns_question(domain, ipv6);
    require(getrandom(query.data(), 2, 0) == 2, "Cannot allocate DNS query ID.");
    if (target.addr.ss_family == AF_INET) {
        auto& addr = reinterpret_cast<sockaddr_in&>(target.addr);
        if (addr.sin_addr.s_addr == INADDR_ANY) addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    } else {
        auto& addr = reinterpret_cast<sockaddr_in6&>(target.addr);
        if (IN6_IS_ADDR_UNSPECIFIED(&addr.sin6_addr)) addr.sin6_addr = in6addr_loopback;
    }
    Socket sock(target.addr.ss_family);
    if (connect(sock.fd, reinterpret_cast<const sockaddr*>(&target.addr), target.size) != 0 ||
        send(sock.fd, query.data(), query.size(), 0) != static_cast<ssize_t>(query.size())) return {};
    pollfd p{sock.fd, POLLIN, 0};
    if (poll(&p, 1, timeout) <= 0) return {};
    unsigned char response[4096];
    ssize_t len = recv(sock.fd, response, sizeof(response), 0);
    if (len < static_cast<ssize_t>(query.size()) || memcmp(response, query.data(), 2) ||
        !(response[2] & 128) || (response[2] & 2) ||
        response[4] || response[5] != 1 || memcmp(query.data() + 12, response + 12, query.size() - 12)) return {};
    DnsReply reply;
    reply.code = response[3] & 15;
    size_t pos = query.size();
    unsigned answers = response[6] * 256 + response[7];
    while (answers--) {
        pos = skip_dns_name(response, len, pos);
        if (pos + 10 > size_t(len)) return {};
        size_t size = response[pos + 8] * 256 + response[pos + 9];
        if (pos + 10 + size > size_t(len)) return {};
        if (!response[pos] && response[pos + 1] == (ipv6 ? 28 : 1) &&
            !response[pos + 2] && response[pos + 3] == 1 && size == (ipv6 ? 16u : 4u)) {
            char value[INET6_ADDRSTRLEN];
            if (inet_ntop(ipv6 ? AF_INET6 : AF_INET, response + pos + 10, value, sizeof(value)))
                reply.addresses.push_back(value);
        }
        pos += 10 + size;
    }
    return reply;
}

static Json service_instances(const WorkDir& work) {
    run({"/bin/ubus", "call", "service", "list", R"({"name":"dnscrypt-proxy"})"}, work, 2);
    const auto services = Json::parse(read_file(work.path + "/out"));
    return services.value("dnscrypt-proxy", Json::object()).value("instances", Json::object());
}

static bool service_running(const Json& instances) {
    return std::any_of(instances.begin(), instances.end(),
        [](const Json& instance) { return instance.value("running", false); });
}

static bool boot_enabled(const WorkDir& work) {
    const int status = command_status({service, "enabled"}, work, 2);
    require(status == 0 || status == 1, "Cannot check whether DNSCrypt Proxy starts on boot.");
    return status == 0;
}

// A DNS reply alone cannot distinguish the proxy from a service already using the new port.
static std::set<string> service_listeners(const Json& instances) {
    std::set<string> inodes, listeners;
    for (const auto& instance : instances) {
        const int pid = instance.value("pid", 0);
        if (pid <= 1 || !instance.value("running", false)) continue;
        std::error_code error;
        fs::directory_iterator fd("/proc/" + std::to_string(pid) + "/fd", error), end;
        for (; !error && fd != end; fd.increment(error)) {
            std::error_code link_error;
            auto target = fs::read_symlink(fd->path(), link_error).string();
            if (target.rfind("socket:[", 0) == 0) inodes.insert(target.substr(8, target.size() - 9));
        }
    }
    if (inodes.empty()) return listeners;
    for (auto table : {"/proc/net/tcp", "/proc/net/tcp6"}) {
        std::ifstream sockets(table);
        for (string line; std::getline(sockets, line);) {
            std::istringstream fields(line);
            string ignored, address, state, inode;
            if (fields >> ignored >> address >> ignored >> state >> ignored >> ignored >> ignored
                       >> ignored >> ignored >> inode && state == "0A" && inodes.count(inode))
                listeners.insert(address);
        }
    }
    return listeners;
}

static string listener_key(const DnsEndpoint& endpoint) {
    std::ostringstream key;
    key << std::uppercase << std::hex << std::setfill('0');
    unsigned port;
    if (endpoint.addr.ss_family == AF_INET) {
        const auto& addr = reinterpret_cast<const sockaddr_in&>(endpoint.addr);
        key << std::setw(8) << addr.sin_addr.s_addr;
        port = ntohs(addr.sin_port);
    } else {
        const auto& addr = reinterpret_cast<const sockaddr_in6&>(endpoint.addr);
        for (size_t offset = 0; offset < sizeof(addr.sin6_addr); offset += sizeof(uint32_t)) {
            uint32_t word;
            memcpy(&word, addr.sin6_addr.s6_addr + offset, sizeof(word));
            key << std::setw(8) << word;
        }
        port = ntohs(addr.sin6_port);
    }
    key << ':' << std::setw(4) << port;
    return key.str();
}

static bool is_listening(const std::set<string>& listeners, const DnsEndpoint& target) {
    const auto key = listener_key(target);
    // Older dnscrypt-proxy versions can bind 0.0.0.0 using a dual-stack socket.
    return listeners.count(key) ||
        (key.rfind("00000000:", 0) == 0 && listeners.count(string(24, '0') + key));
}

static Json describe_reply(const DnsReply& reply) {
    static const char* codes[] = {"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"};
    return {{"answers", reply.addresses}, {"ok", reply.code == 0 && !reply.addresses.empty()},
            {"code", reply.code < 0 ? "No response" :
             reply.code < 6 ? codes[reply.code] : "RCODE " + std::to_string(reply.code)}};
}

static Json diagnose(const Json& req, const WorkDir& work, bool detailed) {
    const string domain = detailed ? req.at("domain").get<string>() : default_domain;
    const string type = detailed ? req.at("type").get<string>() : "A";
    require(type == "A" || type == "AAAA", "Select A or AAAA.");
    Json result = {{"domain", domain}, {"type", type}, {"running", nullptr}};
    if (!detailed) {
        result["boot_enabled"] = nullptr;
        try { result["boot_enabled"] = boot_enabled(work); }
        catch (const std::exception&) {}
    }
    std::set<string> listeners;
    try {
        const auto instances = service_instances(work);
        result["running"] = service_running(instances);
        listeners = service_listeners(instances);
    } catch (const std::exception&) {}
    const auto addresses = listen_addresses(toml::parse(read_file(config)));
    Json checks = Json::array();
    const int timeout = std::min(2200, 4400 / std::max(1, int(addresses.size())));
    for (const string address : addresses) {
        const auto target = dns_endpoint(address);
        const bool bound = is_listening(listeners, target);
        Json check = describe_reply(bound ? lookup(target, domain, type == "AAAA", timeout) : DnsReply{});
        if (!bound) check["code"] = "Proxy is not listening";
        check["address"] = address;
        if (checks.empty()) result.update(check);
        checks.push_back(std::move(check));
        if (!detailed) break;
    }
    if (checks.empty()) result.update({{"code", "No DNS listener configured"}, {"ok", false}});
    if (detailed) {
        result["listeners"] = std::move(checks);
        Json local = describe_reply(lookup(dns_endpoint("127.0.0.1:53"), domain, type == "AAAA", 2200));
        local["forwarders"] = Json::array();
        try {
            run({"/sbin/uci", "-q", "show", "dhcp"}, work, 2);
            const string output = read_file(work.path + "/out");
            std::vector<string> sections;
            std::istringstream settings(output);
            for (string line; std::getline(settings, line);) {
                auto equal = line.find('=');
                if (equal != string::npos && line.substr(equal + 1) == "dnsmasq")
                    sections.push_back(line.substr(0, equal) + ".server=");
            }
            settings = std::istringstream(output);
            for (string line; std::getline(settings, line);)
                for (const auto& prefix : sections)
                    if (line.rfind(prefix, 0) == 0) local["forwarders"].push_back(line.substr(prefix.size()));
        } catch (const std::exception&) {}
        result["dnsmasq"] = std::move(local);
        std::vector<string> entries;
        try {
            run({"/sbin/logread", "-e", "dnscrypt-proxy"}, work, 3);
            std::istringstream log(read_file(work.path + "/out"));
            for (string line; std::getline(log, line);) {
                if (line.find(" dnscrypt-proxy[") == string::npos && line.find(" dnscrypt-proxy:") == string::npos) continue;
                // Provider URLs may contain private paths. Keep the service message, omit URL tokens.
                for (size_t pos = 0; (pos = line.find("://", pos)) != string::npos;) {
                    const auto separator = line.find_last_of(" [(", pos);
                    const auto start = separator == string::npos ? 0 : separator + 1;
                    const auto end = line.find_first_of(" \t", pos + 3);
                    line.replace(start, end == string::npos ? end : end - start, "[URL]");
                    pos = start + 5;
                }
                entries.push_back(line.substr(0, 800));
            }
        } catch (const std::exception&) {}
        if (entries.size() > 25) entries.erase(entries.begin(), entries.end() - 25);
        result["logs"] = entries;
    }
    return result;
}

static void probe(const DnsEndpoint& addr, Child* child, const string& error_file) {
    auto deadline = Clock::now() + 18s;
    do {
        if (child && child->ended()) throw std::runtime_error("Test proxy exited. " + log_tail(error_file));
        auto reply = lookup(addr, default_domain);
        if (reply.code == 0 && !reply.addresses.empty() && (!child || !child->ended())) return;
        std::this_thread::sleep_for(250ms);
    } while (Clock::now() < deadline);
    throw std::runtime_error("No A answer for example.com within 18 seconds." +
                             (error_file.empty() ? "" : " " + log_tail(error_file)));
}

static void probe_listeners(const Json& addresses, const WorkDir& work) {
    std::vector<std::pair<string, DnsEndpoint>> pending;
    for (const string address : addresses) {
        auto target = dns_endpoint(address);
        pending.emplace_back(address, target);
    }
    require(!pending.empty(), "No DNS listen addresses are configured.");
    const auto deadline = Clock::now() + 18s;
    do {
        const auto listeners = service_listeners(service_instances(work));
        pending.erase(std::remove_if(pending.begin(), pending.end(), [&](const auto& entry) {
            const auto timeout = std::min(700, int(std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - Clock::now()).count()));
            if (timeout <= 0 || !is_listening(listeners, entry.second)) return false;
            const auto reply = lookup(entry.second, default_domain, false, timeout);
            return reply.code == 0 && !reply.addresses.empty();
        }), pending.end());
        if (pending.empty()) return;
        std::this_thread::sleep_for(250ms);
    } while (Clock::now() < deadline);
    throw std::runtime_error("No A answer from dnscrypt-proxy on " + pending.front().first +
                             " for example.com within 18 seconds.");
}

static string control_service(const string& action, const WorkDir& work) {
    run({service, action}, work, 20);
    if (action == "enable" || action == "disable") {
        const bool enabled = action == "enable";
        require(boot_enabled(work) == enabled, "Could not confirm the start-on-boot setting.");
        return enabled ? "Start on boot enabled." : "Start on boot disabled.";
    }

    const bool running = action != "stop";
    const auto deadline = Clock::now() + 5s;
    while (service_running(service_instances(work)) != running) {
        require(Clock::now() < deadline, running ? "DNSCrypt Proxy did not start." : "DNSCrypt Proxy did not stop.");
        std::this_thread::sleep_for(250ms);
    }
    if (!running) return "DNSCrypt Proxy stopped.";

    const string message = action == "restart" ? "DNSCrypt Proxy restarted." : "DNSCrypt Proxy started.";
    try {
        const auto addresses = listen_addresses(toml::parse(read_file(config)));
        if (addresses.empty()) return message;
        probe_listeners(addresses, work);
        return message + " The DNS check passed.";
    } catch (const std::exception& error) {
        throw std::runtime_error(message + " DNS check failed. " + error.what());
    }
}

static void collect_test_metrics(Json& result, const WorkDir& work, const string& name) {
    const string prefix = "[" + name + "] ";
    for (const auto file : {"/err", "/out"}) {
        std::ifstream log(work.path + file);
        for (string line; std::getline(log, line);) {
            auto marker = line.find(prefix);
            if (marker == string::npos) continue;
            const string text = line.substr(marker + prefix.size());
            const string rtt = ") - rtt: ";
            if (auto pos = text.find(rtt); text.rfind("OK (", 0) == 0 && pos != string::npos) {
                const auto start = pos + rtt.size();
                const auto end = text.find_first_not_of("0123456789", start);
                if (end != string::npos && end > start && end - start < 10 && text.compare(end, 2, "ms") == 0)
                    result["initial_rtt_ms"] = std::stoul(text.substr(start, end - start));
            }
            const string protocol = " - Protocol: ";
            if (auto pos = text.find(protocol); text.rfind("TLS version: ", 0) == 0 && pos != string::npos) {
                const auto start = pos + protocol.size();
                const auto alpn = text.substr(start, text.find(' ', start) - start);
                if (alpn == "h2") result["transport"] = "HTTP/2";
                else if (alpn == "h3" || alpn.rfind("h3-", 0) == 0) result["transport"] = "HTTP/3";
                else if (alpn == "http/1.x" || alpn == "http/1.1") result["transport"] = alpn;
            }
        }
    }
}

static Json test(const Json& row, const WorkDir& work) {
    string original = read_file(config);
    auto cfg = toml::parse(original);
    string name = row.at("name"), stamp = row.at("stamp");
    if (row.at("source").get<bool>()) {
        stamp.clear();
        Json rows = resolver_rows(cfg, original);
        require(std::any_of(rows.begin(), rows.end(), [&](auto& r){return r["source"] == true && r["name"] == name;}),
                "Unknown subscription resolver.");
        run({proxy, "-config", config, "-list-all", "-json"}, work, 25);
        for (auto& item : Json::parse(read_file(work.path + "/out")).get<std::vector<Json>>())
            if (item.at("name") == name) { stamp = item.at("stamp"); break; }
        require(!stamp.empty(), "Resolver is missing from its subscription.");
    }
    int port = unused_port();
    string path = work.path + "/test.toml";
    atomic_write(path, test_config(cfg, name, stamp, port, fs::path(config).parent_path().string()));
    Child child({proxy, "-config", path}, work.path + "/out", work.path + "/err");
    Json result;
    try {
        probe(dns_endpoint("127.0.0.1:" + std::to_string(port)), &child, work.path + "/err");
        result = {{"ok", true}, {"message", "DNS query succeeded via " + name + "."}};
    } catch (const std::exception& error) {
        result = {{"ok", false}, {"message", error.what()}};
    }
    collect_test_metrics(result, work, name);
    return result;
}

static Json apply_changes(const Json& req, const WorkDir& work, bool restore) {
    string old = read_file(config);
    require(req.at("revision") == revision(old), "Configuration changed. Reload before applying.");
    const bool had_backup = fs::exists(backup);
    const string previous = had_backup ? read_file(backup) : "";
    if (restore) require(had_backup && req.at("backup_revision") == revision(previous),
                         "The backup changed. Reload before restoring.");
    string next = restore ? previous : edit_config(old, req.at("rows"), req.value("settings", Json::object()));
    if (old == next) return {{"ok", true}, {"message", "Configuration already matches."}};
    const auto next_addresses = listen_addresses(toml::parse(next));
    require(!next_addresses.empty(), "Configure at least one DNS listen address to apply changes.");
    for (const string address : next_addresses) dns_endpoint(address);
    const auto old_addresses = listen_addresses(toml::parse(old));
    // Relative lists and keys are resolved from the candidate file's directory.
    TempFile candidate(config + ".candidate-XXXXXX");
    candidate.write_all(next);
    run({proxy, "-config", candidate.path, "-check"}, work, 30);
    require(read_file(config) == old, "Configuration changed during validation. Reload before applying.");
    if (restore) require(read_file(backup) == previous, "The backup changed during validation. Reload before restoring.");
    atomic_write(backup, old);
    require(rename(candidate.path.c_str(), config.c_str()) == 0, "Cannot install candidate configuration.");
    try {
        run({service, "restart"}, work, 20);
        probe_listeners(next_addresses, work);
        return {{"ok", true}, {"message", restore ? "Backup restored. The DNS check passed." :
                                                  "Configuration applied. The DNS check passed."}};
    } catch (const std::exception& e) {
        string cause = e.what();
        try {
            require(read_file(config) == next, "The file was edited externally during apply.");
            atomic_write(config, old);
            run({service, "restart"}, work, 20);
            if (!old_addresses.empty()) probe_listeners(old_addresses, work);
            if (had_backup) atomic_write(backup, previous);
            return {{"ok", false}, {"message", cause + " Previous configuration restored." +
                (old_addresses.empty() ? " It has no plain DNS listeners to check." : " The DNS check passed.")}};
        } catch (const std::exception& rollback) {
            return {{"ok", false}, {"message", cause + " Recovery needs attention: " + rollback.what()}};
        }
    }
}

static void prepare_runtime() {
    struct stat st{};
    if (mkdir(runtime.c_str(), 0700) < 0) require(errno == EEXIST, "Cannot create runtime directory.");
    require(!lstat(runtime.c_str(), &st) && S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
            (st.st_mode & 077) == 0, "Unsafe runtime directory.");
}

static Json job_status() {
    if (!fs::exists(runtime + "/status")) return Json::object();
    Json status = Json::parse(read_file(runtime + "/status"));
    if (status.value("running", false)) {
        int fd = open((runtime + "/lock").c_str(), O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
                status = Json::parse(read_file(runtime + "/status"));
                if (status.value("running", false)) {
                    status["running"] = false; status["ok"] = false;
                    status["message"] = "Operation was interrupted. Check service status and the backup.";
                }
            }
            close(fd);
        }
    }
    return status;
}

static Json saved_results() {
    return fs::exists(test_results) ? Json::parse(read_file(test_results)) : Json::array();
}

static void run_tests(const Json& rows, const WorkDir& work, Json& status) {
    require(rows.is_array() && !rows.empty() && rows.size() <= 1024, "Choose resolvers to test.");
    auto results = saved_results();
    size_t passed = 0, completed = 0;
    for (const auto& row : rows) {
        const string name = row.at("name"), stamp = row.at("stamp");
        const bool source = row.at("source");
        require(name.size() <= 253 && stamp.size() <= 8192, "Resolver entry is too long.");
        status["message"] = "Testing " + name + " (" + std::to_string(completed + 1) + "/" +
                            std::to_string(rows.size()) + ")…";
        atomic_write(runtime + "/status", status.dump(-1, ' ', false, Json::error_handler_t::replace));
        Json result;
        try {
            result = test(row, work);
        } catch (const std::exception& error) {
            result = {{"ok", false}, {"message", error.what()}};
        }
        passed += result.at("ok").get<bool>();
        result.update({{"name", name}, {"stamp", stamp}, {"source", source}, {"time", std::time(nullptr)}});
        results.erase(std::remove_if(results.begin(), results.end(), [&](const Json& r) { return r.at("name") == name; }),
                      results.end());
        results.push_back(result);
        if (results.size() > 1024) results.erase(results.begin());
        atomic_write(test_results, results.dump(-1, ' ', false, Json::error_handler_t::replace));
        status["latest_test"] = result;
        status["completed"] = ++completed;
        if (rows.size() == 1) status.update({{"message", result.at("message")}});
    }
    status["ok"] = passed == completed;
    if (rows.size() > 1)
        status["message"] = std::to_string(passed) + " of " + std::to_string(completed) + " resolvers passed.";
}

static Json read_state() {
    string current = read_file(config);
    const auto settings = toml::parse(current);
    const auto legacy_bootstrap = settings["fallback_resolvers"].as_array();
    Json state = {{"rows", resolver_rows(settings, current)}, {"revision", revision(current)},
                  {"settings", proxy_settings(settings)}, {"bootstrap_first", settings["ignore_system_dns"].value_or(false)},
                  {"legacy_bootstrap", legacy_bootstrap && !legacy_bootstrap->empty()},
                  {"job", job_status()}, {"tests", saved_results()}, {"backup", nullptr}};
    if (fs::exists(backup)) {
        try {
            string bytes = read_file(backup);
            if (bytes != current) {
                const auto previous = toml::parse(bytes);
                Json names = Json::array();
                for (const auto& row : resolver_rows(previous, bytes))
                    if (row.at("enabled") == true) names.push_back(row.at("name"));
                state["backup"] = {{"revision", revision(bytes)}, {"enabled", names}, {"settings", proxy_settings(previous)}};
            }
        } catch (const std::exception&) {}
    }
    return state;
}

static Json start(const string& method, const Json& req) {
    int lock = open((runtime + "/lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    require(lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == 0, "Another operation is running.");
    string id = std::to_string(getpid()) + "-" + std::to_string(Clock::now().time_since_epoch().count());
    Json status = {{"id", id}, {"method", method}, {"running", true}};
    atomic_write(runtime + "/status", status.dump(-1, ' ', false, Json::error_handler_t::replace));
    pid_t pid = fork();
    require(pid >= 0, "Cannot start background worker.");
    if (pid > 0) { close(lock); return status; }
    setsid();
    int nullfd = open("/dev/null", O_RDWR);
    if (nullfd < 0) _exit(1);
    for (int fd : {0,1,2}) dup2(nullfd, fd);
    close(nullfd);
    try {
        WorkDir work;
        if (method == "test" || method == "test_all")
            run_tests(method == "test" ? Json::array({req.at("row")}) : req.at("rows"), work, status);
        else if (method == "service_action")
            status.update({{"ok", true}, {"message", control_service(req.at("action"), work)}});
        else
            status.update(apply_changes(req, work, method == "restore"));
    } catch (const std::exception& e) {
        status["ok"] = false; status["message"] = e.what();
    }
    status["running"] = false;
    atomic_write(runtime + "/status", status.dump(-1, ' ', false, Json::error_handler_t::replace));
    close(lock);
    _exit(0);
}

int main(int argc, char** argv) {
    umask(0077);
    try {
        Json result;
        if (argc == 2 && string(argv[1]) == "list") {
            result = {{"read", Json::object()}, {"status", Json::object()}, {"test", {{"row", Json::object()}}},
                      {"apply", {{"revision", ""}, {"rows", Json::array()}, {"settings", Json::object()}}},
                      {"test_all", {{"rows", Json::array()}}},
                      {"overview", Json::object()}, {"diagnose", {{"domain", ""}, {"type", ""}}},
                      {"restore", {{"revision", ""}, {"backup_revision", ""}}}, {"service_action", {{"action", ""}}}};
        } else {
            require(argc == 3 && string(argv[1]) == "call", "Invalid RPC invocation.");
            string method(argv[2]);
            prepare_runtime();
            if (method == "status") result = job_status();
            else if (method == "read") result = read_state();
            else if (method == "overview" || method == "diagnose") {
                WorkDir work;
                result = diagnose(method == "diagnose" ? Json::parse(std::cin) : Json::object(),
                                  work, method == "diagnose");
            } else {
                require(method == "apply" || method == "test" || method == "test_all" || method == "restore" ||
                        method == "service_action", "Unknown RPC method.");
                const auto request = Json::parse(std::cin);
                if (method == "service_action") {
                    const string action = request.at("action");
                    require(action == "start" || action == "restart" || action == "stop" || action == "enable" ||
                            action == "disable", "Unknown service action.");
                }
                result = start(method, request);
            }
        }
        std::cout << result.dump(-1, ' ', false, Json::error_handler_t::replace) << std::endl;
    } catch (const std::exception& e) {
        std::cout << Json{{"error", e.what()}}.dump(-1, ' ', false, Json::error_handler_t::replace) << std::endl;
    }
}
