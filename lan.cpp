#include "lan.hpp"
#include "ndp.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <fstream>
#include <iostream>
#include <list>
#include <map>
#include <set>
#include <sstream>
#include <unordered_set>
#include <utility>

#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

std::string get_mac_vendor(const std::string& mac_address);

namespace lan {
namespace {
std::string in_green(const std::string& s) {
    static const bool tty = ::isatty(STDOUT_FILENO) != 0;
    return (tty && !s.empty()) ? "\033[32m" + s + "\033[0m" : s;
}

std::string strip_color(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\033') {
            if (i + 1 < s.size() && s[i + 1] == '[') {
                i += 2;
                while (i < s.size() && !std::isalpha(static_cast<unsigned char>(s[i]))) ++i;
            }
            continue;
        }
        out += s[i];
    }
    return out;
}

std::string printable(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
    for (char& c : s)
        if (static_cast<unsigned char>(c) < 0x20 || c == 0x7f) c = '?';
    return s;
}

std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

enum class PortState : uint8_t { Open, Closed, Filtered };

struct HostScan {
    std::string        ip;
    bool               v6 = false;
    std::set<uint16_t> open;
    std::set<uint16_t> filtered;

    PortState state(uint16_t p) const {
        if (open.count(p))     return PortState::Open;
        if (filtered.count(p)) return PortState::Filtered;
        return PortState::Closed;
    }
};

const char* state_name(PortState s) {
    switch (s) {
    case PortState::Open:     return "open";
    case PortState::Closed:   return "closed";
    case PortState::Filtered: return "filtered";
    }
    return "?";
}

std::string states_of(const std::vector<const HostScan*>& hosts, uint16_t port) {
    std::string s;
    for (const HostScan* h : hosts) {
        if (!s.empty()) s += ", ";
        s += h->ip + "=" + state_name(h->state(port));
    }
    return s;
}

size_t print_one_sided(const char* open_name, const char* other_name,
                       const std::vector<const HostScan*>& open_side,
                       const std::vector<const HostScan*>& other_side,
                       const std::set<uint16_t>& ports) {
    size_t found = 0;
    for (uint16_t p : ports) {
        const auto is_open = [p](const HostScan* h) { return h->state(p) == PortState::Open; };
        if (!std::any_of(open_side.begin(), open_side.end(), is_open)) continue;
        if (std::any_of(other_side.begin(), other_side.end(), is_open)) continue;

        const bool all_filtered = std::all_of(other_side.begin(), other_side.end(),
            [p](const HostScan* h) { return h->state(p) == PortState::Filtered; });
        const bool all_closed = std::all_of(other_side.begin(), other_side.end(),
            [p](const HostScan* h) { return h->state(p) == PortState::Closed; });

        std::cout << "  " << p << "/tcp  open on " << open_name << ", ";
        if (all_filtered)    std::cout << "filtered on " << other_name << "  [possible firewall gap]";
        else if (all_closed) std::cout << "closed on " << other_name << "  [service not bound/exposed there]";
        else                 std::cout << "closed or filtered on " << other_name << "  [mixed]";
        std::cout << "\n      " << open_name << ": " << states_of(open_side, p)
                  << "\n      " << other_name << ": " << states_of(other_side, p) << "\n";
        ++found;
    }
    return found;
}

using Clock = std::chrono::steady_clock;
using Mac   = std::array<uint8_t, 6>;

constexpr size_t kMaxBindings   = 65536;
constexpr size_t kMaxRouters    = 256;
constexpr size_t kMaxPerRouter  = NDP_MAX_RA_PREFIXES;
constexpr size_t kMaxDedup      = 4096;
constexpr int    kRepeatSecs    = 60;
constexpr int    kFlapSecs      = 60;
constexpr int    kMaxLinesPerS  = 50;
constexpr int    kMaxCriticalPS = 100;
constexpr unsigned kGroupBurst  = 10;
constexpr size_t kSnapLen       = NDP_MAX_RX_FRAME + 64;
constexpr size_t kArpLen        = 28;
constexpr size_t kMaxHistoryHi  = 200;
constexpr size_t kMaxHistoryLo  = 100;
constexpr size_t kMaxBaseline   = 64u * 1024 * 1024;
constexpr size_t kMaxBaseLine   = 512;
constexpr int    kBatch         = 256;
constexpr int    kHousekeepSecs = 30;
constexpr unsigned kRxSlots     = 64;
constexpr size_t kLogFlush      = 64u * 1024;
constexpr size_t kMaxVendors    = 4096;
constexpr size_t kMaxVendorText = 64;
constexpr size_t kMaxDomain     = 253;
constexpr char   kBaselineHead[] = "# shiv-l2-baseline-v2";
constexpr char   kBaselineEnd[]  = "# shiv-l2-baseline-end";

enum class Sev { Info, Low, Medium, High, Critical };

const char* sev_name(Sev s) {
    switch (s) {
    case Sev::Info:     return "INFO";
    case Sev::Low:      return "LOW";
    case Sev::Medium:   return "MEDIUM";
    case Sev::High:     return "HIGH";
    case Sev::Critical: return "CRITICAL";
    }
    return "?";
}

struct Key {
    uint16_t               vlan = 0;
    uint8_t                fam  = 0;
    std::array<uint8_t, 16> b{};
    bool operator<(const Key& o) const {
        if (vlan != o.vlan) return vlan < o.vlan;
        if (fam != o.fam)   return fam < o.fam;
        return b < o.b;
    }
    bool operator==(const Key& o) const { return vlan == o.vlan && fam == o.fam && b == o.b; }
};

uint64_t random_seed() noexcept {
    uint64_t v = 0;
    if (::getrandom(&v, sizeof(v), GRND_NONBLOCK) != static_cast<ssize_t>(sizeof(v)))
        v = static_cast<uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count()) ^
            (static_cast<uint64_t>(::getpid()) << 32);
    return v;
}

struct KeyHash {
    size_t operator()(const Key& k) const noexcept {
        static const uint64_t seed = random_seed();
        const auto mix = [](uint64_t x) noexcept {
            x ^= x >> 30;
            x *= 0xbf58476d1ce4e5b9ULL;
            x ^= x >> 27;
            x *= 0x94d049bb133111ebULL;
            return x ^ (x >> 31);
        };
        uint64_t a, b;
        std::memcpy(&a, k.b.data(), 8);
        std::memcpy(&b, k.b.data() + 8, 8);
        return static_cast<size_t>(mix(mix(a ^ seed) ^ b ^ (static_cast<uint64_t>(k.vlan) << 8) ^ k.fam));
    }
};

Key make_key4(uint16_t vlan, const uint8_t* a) {
    Key k;
    k.vlan = vlan;
    k.fam  = 4;
    std::memcpy(k.b.data(), a, 4);
    return k;
}

Key make_key6(uint16_t vlan, const struct in6_addr& a) {
    Key k;
    k.vlan = vlan;
    k.fam  = 6;
    std::memcpy(k.b.data(), &a, 16);
    return k;
}

std::string ip_str(int family, const void* addr) {
    char buf[INET6_ADDRSTRLEN] = {0};
    return inet_ntop(family, addr, buf, sizeof(buf)) ? std::string(buf) : std::string();
}

std::string key_ip(const Key& k) { return ip_str(k.fam == 4 ? AF_INET : AF_INET6, k.b.data()); }

bool parse_key(const std::string& in, uint16_t vlan, Key& k) {
    uint8_t raw[16];
    if (inet_pton(AF_INET, in.c_str(), raw) == 1)  { k = make_key4(vlan, raw); return true; }
    struct in6_addr a6 {};
    if (inet_pton(AF_INET6, in.c_str(), &a6) == 1) { k = make_key6(vlan, a6);  return true; }
    return false;
}

std::string prefix_text(const struct in6_addr& a, unsigned len) {
    struct in6_addr m = a;
    if (len > 128) len = 128;
    for (unsigned bit = len; bit < 128; ++bit)
        m.s6_addr[bit / 8] &= static_cast<uint8_t>(~(0x80u >> (bit % 8)));
    return ip_str(AF_INET6, &m) + "/" + std::to_string(len);
}

bool canonical_prefix(const std::string& in, std::string& out) {
    const size_t slash = in.find('/');
    if (slash == std::string::npos) return false;
    const std::string l = in.substr(slash + 1);
    if (l.empty() || l.size() > 3 || l.find_first_not_of("0123456789") != std::string::npos) return false;
    const unsigned len = static_cast<unsigned>(std::atoi(l.c_str()));
    struct in6_addr a {};
    if (len > 128 || inet_pton(AF_INET6, in.substr(0, slash).c_str(), &a) != 1) return false;
    out = prefix_text(a, len);
    return true;
}

bool valid_domain(const std::string& d) {
    if (d.empty() || d.size() > 253) return false;
    for (unsigned char c : d)
        if (!(std::isalnum(c) || c == '.' || c == '-' || c == '_' || c == '?')) return false;
    return true;
}

std::string mac_str(const Mac& m) { return format_mac(m.data()); }

bool parse_mac_text(const std::string& s, Mac& m) {
    unsigned b[6];
    char     extra;
    if (std::sscanf(s.c_str(), "%2x:%2x:%2x:%2x:%2x:%2x%c",
                    &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &extra) != 6) return false;
    for (int i = 0; i < 6; ++i) m[i] = static_cast<uint8_t>(b[i]);
    return ndp_mac_usable(m.data());
}

std::string vlan_tag(uint16_t vlan) {
    return vlan ? " [vlan " + std::to_string(vlan) + "]" : std::string();
}

bool is_ethernet(const std::string& name) {
    if (name.empty() || name.size() >= IFNAMSIZ) return false;
    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    struct ifreq ifr {};
    std::snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name.c_str());
    const bool ok = ioctl(fd, SIOCGIFHWADDR, &ifr) == 0 && ifr.ifr_hwaddr.sa_family == 1  ;
    close(fd);
    return ok;
}

std::string detect_interface(std::string& how) {
    std::string   best;
    unsigned long best_metric = 0;
    std::ifstream r4("/proc/net/route");
    std::string   line;
    std::getline(r4, line);
    while (std::getline(r4, line)) {
        std::istringstream in(line);
        std::string name, dst, gw, flags, ref, use, metric, mask;
        if (!(in >> name >> dst >> gw >> flags >> ref >> use >> metric >> mask)) continue;
        if (dst != "00000000" || mask != "00000000" || !is_ethernet(name)) continue;
        const unsigned long m = std::strtoul(metric.c_str(), nullptr, 10);
        if (best.empty() || m < best_metric) { best = name; best_metric = m; }
    }
    if (!best.empty()) { how = "IPv4 default route"; return best; }

    std::ifstream r6("/proc/net/ipv6_route");
    while (std::getline(r6, line)) {
        std::istringstream in(line);
        std::string dst, dlen, src, slen, hop, metric, ref, use, flags, name;
        if (!(in >> dst >> dlen >> src >> slen >> hop >> metric >> ref >> use >> flags >> name)) continue;
        if (dlen != "00" || dst.find_first_not_of('0') != std::string::npos || !is_ethernet(name)) continue;
        const unsigned long m = std::strtoul(metric.c_str(), nullptr, 16);
        if (best.empty() || m < best_metric) { best = name; best_metric = m; }
    }
    if (!best.empty()) { how = "IPv6 default route"; return best; }

    struct ifaddrs* ifa = nullptr;
    if (getifaddrs(&ifa) == 0) {
        for (auto* p = ifa; p; p = p->ifa_next) {
            if (!p->ifa_name || (p->ifa_flags & IFF_LOOPBACK)) continue;
            if (!(p->ifa_flags & IFF_UP) || !(p->ifa_flags & IFF_RUNNING)) continue;
            if (is_ethernet(p->ifa_name)) { best = p->ifa_name; break; }
        }
        freeifaddrs(ifa);
    }
    how = "first active Ethernet interface";
    return best;
}

struct Binding {
    Mac               mac{};
    Mac               prev{};
    bool              has_prev = false;
    bool              trusted  = false;
    bool              seen     = false;
    bool              conflict = false;
    Clock::time_point last_seen{};
};

struct RaParams {
    bool    managed = false, other = false, home_agent = false;
    uint8_t pref = 0, hop = 0;
    bool operator==(const RaParams& o) const {
        return managed == o.managed && other == o.other && home_agent == o.home_agent && pref == o.pref && hop == o.hop;
    }
};

struct Router {
    Mac                   mac{};
    bool                  trusted  = false;
    bool                  seen     = false;
    bool                  conflict = false;
    uint16_t              lifetime = 0;
    bool                  params_known = false;
    RaParams              params;
    bool                  mtu_known = false;
    uint32_t              mtu = 0;
    bool                  complete        = false;
    bool                  params_unstable = false;
    bool                  mtu_unstable    = false;
    std::set<std::string> prefixes;
    std::set<std::string> dns;
    std::set<std::string> dnssl;
    std::set<std::string> routes;
};

bool parse_params(const std::string& s, RaParams& out) {
    unsigned m, o, h, pref, hop;
    char extra;
    if (std::sscanf(s.c_str(), "M%1u,O%1u,H%1u,P%1u,L%3u%c", &m, &o, &h, &pref, &hop, &extra) != 5) return false;
    if (m > 1 || o > 1 || h > 1 || pref > 3 || hop > 255) return false;
    out.managed    = m != 0;
    out.other      = o != 0;
    out.home_agent = h != 0;
    out.pref       = static_cast<uint8_t>(pref);
    out.hop        = static_cast<uint8_t>(hop);
    return true;
}

std::string params_text(const RaParams& p) {
    return std::string("M") + (p.managed ? "1" : "0") + ",O" + (p.other ? "1" : "0") + ",H" +
           (p.home_agent ? "1" : "0") + ",P" + std::to_string(p.pref) + ",L" + std::to_string(p.hop);
}

template <class V>
class LruTable {
public:
    explicit LruTable(size_t cap) : cap_(cap) { index_.reserve(cap); }
    std::pair<V*, bool> touch(const std::string& key) {
        if (auto it = index_.find(key); it != index_.end()) {
            order_.splice(order_.end(), order_, it->second);
            return {&it->second->second, false};
        }
        if (order_.size() >= cap_) {
            index_.erase(order_.front().first);
            order_.pop_front();
        }
        order_.emplace_back(key, V{});
        index_.emplace(key, std::prev(order_.end()));
        return {&order_.back().second, true};
    }
    size_t size() const { return order_.size(); }

private:
    using List = std::list<std::pair<std::string, V>>;
    size_t cap_;
    List   order_;
    std::unordered_map<std::string, typename List::iterator> index_;
};

struct Hist {
    uint64_t    seq;
    std::string line;
};

class History {
public:
    explicit History(size_t cap) : half_(cap / 2) {}
    void push(uint64_t seq, const std::string& line) {
        if (first_.size() < half_) {
            first_.push_back({seq, line});
            return;
        }
        last_.push_back({seq, line});
        if (last_.size() > half_) {
            last_.pop_front();
            ++omitted_;
        }
    }
    void collect(std::vector<const Hist*>& out) const {
        for (const auto& h : first_) out.push_back(&h);
        for (const auto& h : last_) out.push_back(&h);
    }
    uint64_t omitted() const { return omitted_; }

private:
    size_t            half_;
    std::vector<Hist> first_;
    std::deque<Hist>  last_;
    uint64_t          omitted_ = 0;
};

std::string describe_params(const RaParams& a, const RaParams& b) {
    std::string s;
    const auto add = [&](const std::string& x) { if (!s.empty()) s += ", "; s += x; };
    if (a.managed != b.managed)       add(std::string("M ") + (a.managed ? "1" : "0") + "->" + (b.managed ? "1" : "0"));
    if (a.other != b.other)           add(std::string("O ") + (a.other ? "1" : "0") + "->" + (b.other ? "1" : "0"));
    if (a.home_agent != b.home_agent) add(std::string("H ") + (a.home_agent ? "1" : "0") + "->" + (b.home_agent ? "1" : "0"));
    if (a.pref != b.pref)             add("preference " + std::to_string(a.pref) + "->" + std::to_string(b.pref));
    if (a.hop != b.hop)               add("hop limit " + std::to_string(a.hop) + "->" + std::to_string(b.hop));
    return s;
}

class Watcher {
public:
    explicit Watcher(const L2WatchOptions& o) : opt_(o) {}
    ~Watcher() {
        flush_output();
        if (sock_ >= 0) close(sock_);
        if (log_ >= 0)  close(log_);
    }
    Watcher(const Watcher&) = delete;
    Watcher& operator=(const Watcher&) = delete;

    int run();

#ifdef SHIV_LAN_TESTING
public:
#else
private:
#endif
    const L2WatchOptions& opt_;
    int      sock_ = -1;
    int      log_  = -1;
    uint64_t log_bytes_ = 0;
    std::string log_buf_;
    unsigned ifindex_ = 0;
    Mac      own_mac_{};
    std::unordered_set<Key, KeyHash> own_ips_;
    std::set<Key> route_gateways_;
    std::set<Key> file_gateways_;
    std::unordered_map<Key, Binding, KeyHash> bindings_;
    std::map<Key, Router>  routers_;
    std::set<std::pair<Key, Mac>> allowed_;
    std::unordered_map<uint64_t, std::string> vendors_;
    bool baseline_loaded_      = false;
    bool baseline_has_hosts_   = false;
    bool baseline_has_routers_ = false;
    bool binding_full_reported_ = false;
    bool router_full_reported_  = false;
    bool link_down_reported_    = false;

    struct Repeat { Clock::time_point last{}; uint64_t suppressed = 0; };
    struct Group  { Clock::time_point start{}; unsigned emitted = 0; uint64_t suppressed = 0; };
    LruTable<Repeat> repeats_{kMaxDedup};
    LruTable<Group>  groups_{kMaxDedup};
    Clock::time_point window_start_{};
    int      window_lines_ = 0, crit_lines_ = 0;
    uint64_t limited_ = 0, group_suppressed_ = 0, truncated_ = 0, duplicates_ = 0, log_skipped_ = 0;
    uint64_t rep_limited_ = 0, rep_group_ = 0, rep_truncated_ = 0, rep_log_skipped_ = 0;
    uint64_t counts_[5] = {0, 0, 0, 0, 0};
    uint64_t frames_ = 0, arp_ = 0, nd_ = 0, dropped_ = 0;
    History  hist_hi_{kMaxHistoryHi}, hist_lo_{kMaxHistoryLo}, hist_quiet_{kMaxHistoryLo};
    uint64_t hist_seq_ = 0;

    void emit(const std::string& line);
    void write_log(const std::string& line);
    void flush_log();
    void flush_output();
    template <class TextFn>
    void alert(Sev sev, const std::string& dedup_key, const std::string& group, TextFn&& text);
    void publish(Sev sev, const std::string& group, const std::string& text, uint64_t repeated,
                 Clock::time_point now);
    const std::string& vendor_of(const Mac& m);
    std::string mac_desc(const Mac& m);
    bool open_socket();
    bool open_log();
    void refresh_local();
    bool load_baseline();
    void save_baseline();
    bool publish_file(const std::string& text);
    bool is_gateway(const Key& k) const;
    bool any_conflict() const;
    void claim(const Key& k, const Mac& mac, const char* proto, Clock::time_point now);
    void router_advert(uint16_t vlan, const NdpFrameEvent& ev);
    void check_set(const Key& k, Router& r, std::set<std::string>& known, const std::vector<std::string>& now_seen,
                   const char* what, bool first, bool first_ra);
    void handle_frame(const uint8_t* f, size_t len, uint16_t vlan, Clock::time_point now);
    void handle_arp(const uint8_t* eth_src, const uint8_t* p, size_t len, uint16_t vlan, Clock::time_point now);
    void read_drops();
    void housekeeping();
    void print_report();
};

void Watcher::flush_log() {
    if (log_ < 0 || log_buf_.empty()) return;
    size_t done = 0;
    while (done < log_buf_.size()) {
        const ssize_t n = write(log_, log_buf_.data() + done, log_buf_.size() - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            std::cerr << "[l2-watch] log write failed (" << std::strerror(errno) << "), logging stopped\n";
            close(log_);
            log_ = -1;
            break;
        }
        done += static_cast<size_t>(n);
        log_bytes_ += static_cast<uint64_t>(n);
    }
    log_buf_.clear();
}

void Watcher::flush_output() {
    std::cout.flush();
    flush_log();
}

void Watcher::write_log(const std::string& line) {
    if (log_ < 0) return;
    const std::string out = strip_color(line) + "\n";
    if (opt_.max_log_bytes != 0 && log_bytes_ + log_buf_.size() + out.size() > opt_.max_log_bytes) {
        flush_log();
        std::cerr << "[l2-watch] log size limit (" << opt_.max_log_bytes << " bytes) reached, logging stopped\n";
        if (log_ >= 0) close(log_);
        log_ = -1;
        return;
    }
    log_buf_ += out;
    if (log_buf_.size() >= kLogFlush) flush_log();
}

void Watcher::emit(const std::string& line) {
    std::cout << line << '\n';
    write_log(line);
}

const std::string& Watcher::vendor_of(const Mac& m) {
    uint64_t key = 0;
    for (uint8_t b : m) key = (key << 8) | b;
    if (auto it = vendors_.find(key); it != vendors_.end()) return it->second;
    if (vendors_.size() >= kMaxVendors) vendors_.clear();
    std::string v = printable(get_mac_vendor(mac_str(m)));
    if (v.size() > kMaxVendorText) v.resize(kMaxVendorText);
    return vendors_.emplace(key, std::move(v)).first->second;
}

std::string Watcher::mac_desc(const Mac& m) {
    const std::string s = mac_str(m);
    const std::string& v = vendor_of(m);
    return v.empty() ? s : s + " (" + in_green(v) + ")";
}

template <class TextFn>
void Watcher::alert(Sev sev, const std::string& dedup_key, const std::string& group, TextFn&& text) {
    const auto now = Clock::now();
    const auto [entry, created] = repeats_.touch(dedup_key);
    if (!created && now - entry->last < std::chrono::seconds(kRepeatSecs)) {
        ++entry->suppressed;
        ++duplicates_;
        return;
    }
    const uint64_t repeated = entry->suppressed;
    *entry = Repeat{now, 0};
    publish(sev, group, text(), repeated, now);
}

void Watcher::publish(Sev sev, const std::string& group, const std::string& text, uint64_t repeated,
                      Clock::time_point now) {
    ++counts_[static_cast<int>(sev)];

    bool quiet = false;
    uint64_t similar = 0;
    if (!group.empty()) {
        const auto [g, created] = groups_.touch(std::string(sev_name(sev)) + '|' + group);
        if (created) g->start = now;
        if (now - g->start >= std::chrono::seconds(kRepeatSecs)) {
            similar = g->suppressed;
            *g = Group{now, 0, 0};
        }
        if (g->emitted >= kGroupBurst) {
            ++g->suppressed;
            ++group_suppressed_;
            quiet = true;
        } else {
            ++g->emitted;
        }
    }

    if (!quiet) {
        if (now - window_start_ >= std::chrono::seconds(1)) {
            window_start_ = now;
            window_lines_ = 0;
            crit_lines_   = 0;
        }
        const bool over = (sev == Sev::Critical) ? ++crit_lines_ > kMaxCriticalPS
                                                 : ++window_lines_ > kMaxLinesPerS;
        if (over) {
            ++limited_;
            quiet = true;
        }
    }

    const std::time_t t = std::time(nullptr);
    struct tm tmv {};
    localtime_r(&t, &tmv);
    char stamp[32];
    std::strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", &tmv);

    std::string line = std::string(stamp) + " [" + sev_name(sev) + "] " + text;
    if (repeated) line += " (repeated " + std::to_string(repeated) + " more times)";
    if (similar)  line += " (+" + std::to_string(similar) + " similar alerts not shown on the console)";

    if (sev != Sev::Info) {
        History& h = quiet ? hist_quiet_ : (sev >= Sev::High ? hist_hi_ : hist_lo_);
        h.push(++hist_seq_, line);
    }

    if (!quiet) {
        emit(line);
        return;
    }
    if (log_ < 0) return;
    const uint64_t quiet_budget = opt_.max_log_bytes - opt_.max_log_bytes / 4;
    const uint64_t reserve_limit = sev >= Sev::High ? quiet_budget : opt_.max_log_bytes / 2;
    if (opt_.max_log_bytes != 0 && log_bytes_ + log_buf_.size() + line.size() >= reserve_limit) {
        ++log_skipped_;
        return;
    }
    write_log(line);
}

bool Watcher::open_socket() {
    if (opt_.interface.empty() || opt_.interface.size() >= IFNAMSIZ) {
        std::cerr << "[l2-watch] invalid interface name\n";
        return false;
    }
    const unsigned ifindex = if_nametoindex(opt_.interface.c_str());
    if (ifindex == 0) {
        std::cerr << "[l2-watch] unknown interface: " << opt_.interface << "\n";
        return false;
    }
    sock_ = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
    if (sock_ < 0) {
        std::cerr << "[l2-watch] packet socket failed (" << std::strerror(errno)
                  << ") - needs root/CAP_NET_RAW\n";
        return false;
    }

    struct ifreq ifr {};
    std::snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", opt_.interface.c_str());
    if (ioctl(sock_, SIOCGIFHWADDR, &ifr) != 0 || ifr.ifr_hwaddr.sa_family != 1  ) {
        std::cerr << "[l2-watch] " << opt_.interface << " is not an Ethernet interface\n";
        return false;
    }
    std::memcpy(own_mac_.data(), ifr.ifr_hwaddr.sa_data, 6);

    if (!ndp_attach_frame_filter(sock_, true)) {
        std::cerr << "[l2-watch] cannot attach packet filter: " << std::strerror(errno) << "\n";
        return false;
    }

    const int one = 1;
    if (setsockopt(sock_, SOL_PACKET, PACKET_AUXDATA, &one, sizeof(one)) < 0)
        std::cerr << "[l2-watch] warning: no VLAN information (PACKET_AUXDATA failed)\n";
#ifdef PACKET_IGNORE_OUTGOING
    setsockopt(sock_, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one, sizeof(one));
#endif
    const int rcvbuf = 8 * 1024 * 1024;
    if (setsockopt(sock_, SOL_SOCKET, SO_RCVBUFFORCE, &rcvbuf, sizeof(rcvbuf)) < 0)
        setsockopt(sock_, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    ifindex_ = ifindex;
    struct sockaddr_ll sll {};
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex  = static_cast<int>(ifindex);
    if (bind(sock_, reinterpret_cast<sockaddr*>(&sll), sizeof(sll)) < 0) {
        std::cerr << "[l2-watch] bind failed: " << std::strerror(errno) << "\n";
        return false;
    }

    struct packet_mreq mr {};
    mr.mr_ifindex = static_cast<int>(ifindex);
    mr.mr_type    = PACKET_MR_PROMISC;
    if (setsockopt(sock_, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof(mr)) < 0)
        std::cerr << "[l2-watch] warning: promiscuous mode not enabled: " << std::strerror(errno) << "\n";

    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    return true;
}

bool Watcher::open_log() {
    if (opt_.log_file.empty()) return true;
    log_ = open(opt_.log_file.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    if (log_ < 0) {
        std::cerr << "[l2-watch] cannot open log " << opt_.log_file << ": " << std::strerror(errno) << "\n";
        return false;
    }
    struct stat st {};
    if (fstat(log_, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink > 1 || (st.st_mode & S_IWOTH)) {
        std::cerr << "[l2-watch] log " << opt_.log_file
                  << " must be a regular file with a single link that is not world-writable\n";
        close(log_);
        log_ = -1;
        return false;
    }
    const int fl = fcntl(log_, F_GETFL);
    if (fl >= 0) fcntl(log_, F_SETFL, fl & ~O_NONBLOCK);
    log_bytes_ = static_cast<uint64_t>(st.st_size);
    if (!opt_.baseline_file.empty()) {
        struct stat base {};
        if (opt_.baseline_file == opt_.log_file ||
            (stat(opt_.baseline_file.c_str(), &base) == 0 && base.st_dev == st.st_dev && base.st_ino == st.st_ino)) {
            std::cerr << "[l2-watch] the log and the baseline must be different files\n";
            close(log_);
            log_ = -1;
            return false;
        }
    }
    return true;
}

void Watcher::refresh_local() {
    std::unordered_set<Key, KeyHash> own;
    std::set<Key> gws;
    struct ifaddrs* ifa = nullptr;
    if (getifaddrs(&ifa) == 0) {
        for (auto* p = ifa; p; p = p->ifa_next) {
            if (!p->ifa_addr || !p->ifa_name || opt_.interface != p->ifa_name) continue;
            if (p->ifa_addr->sa_family == AF_INET)
                own.insert(make_key4(0, reinterpret_cast<const uint8_t*>(&reinterpret_cast<sockaddr_in*>(p->ifa_addr)->sin_addr)));
            else if (p->ifa_addr->sa_family == AF_INET6)
                own.insert(make_key6(0, reinterpret_cast<sockaddr_in6*>(p->ifa_addr)->sin6_addr));
        }
        freeifaddrs(ifa);
    }

    std::ifstream routes("/proc/net/route");
    std::string line;
    std::getline(routes, line);
    while (std::getline(routes, line)) {
        std::istringstream in(line);
        std::string name, dst, gw, flags, ref, use, metric, mask;
        if (!(in >> name >> dst >> gw >> flags >> ref >> use >> metric >> mask)) continue;
        if (name != opt_.interface || dst != "00000000" || mask != "00000000") continue;
        const uint32_t raw = static_cast<uint32_t>(std::strtoul(gw.c_str(), nullptr, 16));
        if (raw != 0) gws.insert(make_key4(0, reinterpret_cast<const uint8_t*>(&raw)));
    }
    own_ips_.swap(own);
    route_gateways_.swap(gws);
}

bool Watcher::load_baseline() {
    if (opt_.baseline_file.empty()) return true;

    const int fd = open(opt_.baseline_file.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        if (errno == ENOENT) return true;
        std::cerr << "[l2-watch] cannot access " << opt_.baseline_file << ": " << std::strerror(errno) << "\n";
        return false;
    }
    struct stat st {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        std::cerr << "[l2-watch] baseline is not a regular file: " << opt_.baseline_file << "\n";
        close(fd);
        return false;
    }
    if (st.st_mode & S_IWOTH) {
        std::cerr << "[l2-watch] baseline is world-writable and cannot be trusted: " << opt_.baseline_file << "\n";
        close(fd);
        return false;
    }
    if ((st.st_mode & S_IWGRP) || (st.st_uid != 0 && st.st_uid != geteuid()))
        std::cerr << "[l2-watch] warning: other accounts may be able to modify " << opt_.baseline_file << "\n";
    std::string data;
    char chunk[8192];
    for (;;) {
        const ssize_t n = read(fd, chunk, sizeof(chunk));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            std::cerr << "[l2-watch] cannot read " << opt_.baseline_file << ": " << std::strerror(errno) << "\n";
            close(fd);
            return false;
        }
        if (n == 0) break;
        data.append(chunk, static_cast<size_t>(n));
        if (data.size() > kMaxBaseline) {
            std::cerr << "[l2-watch] baseline larger than " << kMaxBaseline << " bytes: " << opt_.baseline_file << "\n";
            close(fd);
            return false;
        }
    }
    close(fd);

    const bool complete = data.rfind(std::string(kBaselineHead) + "\n", 0) == 0;
    if (complete && data.find(std::string("\n") + kBaselineEnd + "\n") == std::string::npos) {
        std::cerr << "[l2-watch] baseline is truncated (end marker missing): " << opt_.baseline_file << "\n";
        return false;
    }

    std::istringstream file(data);
    std::string line;
    size_t number = 0, entries = 0;
    const auto bad = [&](const char* why) {
        std::cerr << "[l2-watch] " << opt_.baseline_file << ":" << number << ": " << why << "\n";
        return false;
    };
    while (std::getline(file, line)) {
        ++number;
        if (line.size() > kMaxBaseLine) return bad("line too long");
        const size_t hash = line.find('#');
        if (hash != std::string::npos) line.erase(hash);
        std::istringstream ls(line);
        std::string kind, a, b, v, extra;
        if (!(ls >> kind)) continue;
        if (!(ls >> a >> b)) return bad("expected: <kind> <address> <value> [vlan]");
        long vlan = 0;
        if (ls >> v) {
            char* end = nullptr;
            vlan = std::strtol(v.c_str(), &end, 10);
            if (*end != '\0' || vlan < 0 || vlan > 4095 || (ls >> extra)) return bad("invalid VLAN / trailing text");
        }
        Key k;
        if (!parse_key(a, static_cast<uint16_t>(vlan), k)) return bad("invalid address");
        ++entries;

        if (kind == "prefix" || kind == "dns" || kind == "dnssl" || kind == "route" || kind == "params" ||
            kind == "mtu") {
            auto it = routers_.find(k);
            if (it == routers_.end()) return bad("the router line must come first");
            if (kind == "params") {
                if (!parse_params(b, it->second.params)) return bad("invalid params (expected M0,O0,H0,P0,L64)");
                it->second.params_known = true;
                it->second.complete     = true;
                continue;
            }
            if (kind == "mtu") {
                if (b.size() > 10 || b.find_first_not_of("0123456789") != std::string::npos)
                    return bad("invalid MTU");
                const unsigned long long mtu = std::strtoull(b.c_str(), nullptr, 10);
                if (mtu > UINT32_MAX) return bad("invalid MTU");
                it->second.mtu       = static_cast<uint32_t>(mtu);
                it->second.mtu_known = true;
                continue;
            }
            std::set<std::string>* set = nullptr;
            std::string value;
            if (kind == "prefix" || kind == "route") {
                if (!canonical_prefix(b, value)) return bad("invalid prefix (expected <ipv6>/<0-128>)");
                set = (kind == "prefix") ? &it->second.prefixes : &it->second.routes;
            } else if (kind == "dns") {
                Key d;
                if (!parse_key(b, 0, d) || d.fam != 6) return bad("invalid IPv6 DNS server");
                value = key_ip(d);
                set = &it->second.dns;
            } else {
                value = lower(b);
                if (!valid_domain(value)) return bad("invalid DNS search domain");
                set = &it->second.dnssl;
            }
            if (set->size() >= kMaxPerRouter) return bad("too many values for one router");
            set->insert(value);
            continue;
        }

        Mac m{};
        if (!parse_mac_text(b, m)) return bad("invalid or unusable MAC address");
        if (bindings_.size() >= kMaxBindings + 2 * kMaxRouters || allowed_.size() >= kMaxBindings) return bad("too many entries");
        if (kind == "allow") {
            allowed_.insert({k, m});
            continue;
        }
        if (kind == "router") {
            if (k.fam != 6 || routers_.size() >= kMaxRouters) return bad("router needs an IPv6 address (max 256 routers)");
            Router r;
            r.mac      = m;
            r.trusted  = true;
            r.complete = complete;
            routers_[k] = r;
            baseline_has_routers_ = true;
        } else if (kind == "gateway") {
            if (k.fam != 4) return bad("gateway needs an IPv4 address");
            file_gateways_.insert(k);
            baseline_has_hosts_ = true;
        } else if (kind == "host") {
            baseline_has_hosts_ = true;
        } else {
            return bad("unknown line kind");
        }
        Binding bd;
        bd.mac     = m;
        bd.trusted = true;
        bindings_[k] = bd;
    }
    if (entries == 0) {
        std::cerr << "[l2-watch] baseline has no entries (delete it to learn a new one): " << opt_.baseline_file << "\n";
        return false;
    }
    baseline_loaded_ = true;
    return true;
}

bool Watcher::any_conflict() const {
    for (const auto& e : bindings_) if (e.second.conflict) return true;
    for (const auto& e : routers_)  if (e.second.conflict) return true;
    return false;
}

void Watcher::save_baseline() {
    if (opt_.baseline_file.empty() || baseline_loaded_) return;
    if (bindings_.empty() && routers_.empty()) {
        emit("[l2-watch] nothing learned: baseline not written");
        return;
    }
    std::ostringstream out;
    out << kBaselineHead << "\n# learned from live traffic: REVIEW BEFORE TRUSTING\n";
    for (const auto& [k, r] : routers_) {
        if (r.conflict || !ndp_mac_usable(r.mac.data())) {
            out << "# NOT TRUSTED (disputed or unusable MAC while learning): router " << key_ip(k) << ' ' << mac_str(r.mac)
                << ' ' << k.vlan << '\n';
            continue;
        }
        out << "router " << key_ip(k) << ' ' << mac_str(r.mac) << ' ' << k.vlan
            << " # " << vendor_of(r.mac) << '\n';
        if (r.params_known) {
            out << (r.params_unstable ? "# NOT TRUSTED (changed while learning): " : "") << "params " << key_ip(k)
                << ' ' << params_text(r.params) << ' ' << k.vlan << '\n';
        }
        if (r.mtu_known) {
            out << (r.mtu_unstable ? "# NOT TRUSTED (changed while learning): " : "") << "mtu " << key_ip(k)
                << ' ' << r.mtu << ' ' << k.vlan << '\n';
        }
        for (const auto& p : r.prefixes) out << "prefix " << key_ip(k) << ' ' << p << ' ' << k.vlan << '\n';
        for (const auto& d : r.dns)      out << "dns "    << key_ip(k) << ' ' << d << ' ' << k.vlan << '\n';
        for (const auto& d : r.dnssl)    out << "dnssl "  << key_ip(k) << ' ' << d << ' ' << k.vlan << '\n';
        for (const auto& d : r.routes)   out << "route "  << key_ip(k) << ' ' << d << ' ' << k.vlan << '\n';
    }
    std::vector<std::pair<Key, const Binding*>> sorted;
    sorted.reserve(bindings_.size());
    for (const auto& e : bindings_) sorted.emplace_back(e.first, &e.second);
    std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    for (const auto& [k, bp] : sorted) {
        const Binding& b = *bp;
        if (routers_.count(k)) continue;
        if (b.conflict) {
            out << "# NOT TRUSTED (two MACs answered while learning): host " << key_ip(k) << ' ' << mac_str(b.mac)
                << ' ' << k.vlan << '\n';
            continue;
        }
        out << (is_gateway(k) ? "gateway " : "host ") << key_ip(k) << ' ' << mac_str(b.mac) << ' ' << k.vlan
            << " # " << vendor_of(b.mac) << '\n';
    }
    out << kBaselineEnd << '\n';
    if (publish_file(out.str())) emit("[l2-watch] baseline saved to " + opt_.baseline_file);
}

bool Watcher::publish_file(const std::string& text) {
    const auto write_all = [&text](int fd) {
        size_t done = 0;
        while (done < text.size()) {
            const ssize_t n = write(fd, text.data() + done, text.size() - done);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                if (n == 0) errno = EIO;
                return false;
            }
            done += static_cast<size_t>(n);
        }
        return fsync(fd) == 0;
    };
    const auto fail = [](int error) {
        std::cerr << "[l2-watch] baseline not saved: " << std::strerror(error) << "\n";
        return false;
    };
    constexpr int kFlags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC;
    const char* path = opt_.baseline_file.c_str();

    const std::string tmp = opt_.baseline_file + ".part." + std::to_string(random_seed());
    int fd = open(tmp.c_str(), kFlags, 0600);
    if (fd < 0) return fail(errno);
    bool ok = write_all(fd);
    int error = errno;
    if (close(fd) != 0 && ok) { ok = false; error = errno; }
    if (!ok) {
        unlink(tmp.c_str());
        return fail(error);
    }

    bool placed = false;
#ifdef SYS_renameat2
    placed = syscall(SYS_renameat2, AT_FDCWD, tmp.c_str(), AT_FDCWD, path, 1u) == 0;
    error  = errno;
#endif
    if (!placed && error != EEXIST) {
        placed = link(tmp.c_str(), path) == 0;
        error  = errno;
    }
    unlink(tmp.c_str());
    if (!placed) {
        if (error == EEXIST) return fail(error);
        fd = open(path, kFlags, 0600);
        if (fd < 0) return fail(errno);
        ok    = write_all(fd);
        error = errno;
        if (close(fd) != 0 && ok) { ok = false; error = errno; }
        if (!ok) {
            unlink(path);
            return fail(error);
        }
    }

    const size_t slash = opt_.baseline_file.rfind('/');
    const std::string dir = slash == std::string::npos ? std::string(".")
                                                       : opt_.baseline_file.substr(0, slash + 1);
    const int dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        fsync(dfd);
        close(dfd);
    }
    return true;
}

bool Watcher::is_gateway(const Key& k) const {
    return file_gateways_.count(k) || (k.vlan == 0 && route_gateways_.count(k));
}

void Watcher::claim(const Key& k, const Mac& mac, const char* proto, Clock::time_point now) {
    const bool ours = own_ips_.count(k) != 0;
    if (ours && mac == own_mac_) return;

    auto it = bindings_.find(k);
    if (it != bindings_.end() && it->second.mac == mac && !ours) {
        it->second.seen      = true;
        it->second.last_seen = now;
        return;
    }

    const std::string where = key_ip(k) + vlan_tag(k.vlan);
    if (ours) {
        alert(Sev::Critical, "own|" + where + mac_str(mac), "own|" + where,
              [&] { return std::string(proto) + ": " + mac_desc(mac) + " claims OUR address " + where; });
        return;
    }

    const bool gw  = is_gateway(k);
    const bool rtr = routers_.count(k) != 0;
    const char* role = gw ? "gateway " : (rtr ? "router " : "");

    if (it == bindings_.end()) {
        if (bindings_.size() >= kMaxBindings && !gw && !rtr) {
            if (!binding_full_reported_) {
                binding_full_reported_ = true;
                alert(Sev::High, "full|bindings", "", [] {
                    return std::string("host table is full: new addresses are no longer tracked (flood?)");
                });
            }
            return;
        }
        Binding b;
        b.mac       = mac;
        b.seen      = true;
        b.last_seen = now;
        bindings_.emplace(k, b);
        if (baseline_has_hosts_)
            alert(Sev::Medium, "new|" + where, "new", [&] {
                return std::string(proto) + ": host not in baseline: " + where + " at " + mac_desc(mac);
            });
        else
            alert(Sev::Info, "new|" + where, "", [&] {
                return std::string(proto) + ": learned " + role + where + " at " + mac_desc(mac);
            });
        return;
    }

    Binding& b = it->second;
    if (allowed_.count({k, mac})) return;

    b.conflict = true;
    if (auto ri = routers_.find(k); ri != routers_.end()) ri->second.conflict = true;

    const bool recent = b.seen && now - b.last_seen < std::chrono::seconds(kFlapSecs);
    const bool flap   = recent || (b.has_prev && b.prev == mac);
    const Sev sev = (gw || rtr) ? Sev::Critical : (flap || b.trusted ? Sev::High : Sev::Medium);
    alert(sev, "mac|" + where + mac_str(mac), "mac|" + where, [&] {
        return std::string(proto) + ": " + role + where +
               (flap && !b.trusted ? " is answered by two MACs: " : " MAC changed: ") +
               mac_desc(b.mac) + (b.trusted ? " (baseline)" : "") + " -> " + mac_desc(mac);
    });

    if (!b.trusted) {
        b.prev      = b.mac;
        b.has_prev  = true;
        b.mac       = mac;
        b.seen      = true;
        b.last_seen = now;
    }
}

void Watcher::check_set(const Key& k, Router& r, std::set<std::string>& known,
                        const std::vector<std::string>& now_seen, const char* what, bool first, bool first_ra) {
    const bool had_any = !known.empty();
    const std::string where = key_ip(k) + vlan_tag(k.vlan);
    for (const auto& value : now_seen) {
        if (known.count(value)) continue;
        const bool learn_quiet = first || (r.trusted && !r.complete && first_ra && !had_any);
        if (!learn_quiet)
            alert(Sev::High, std::string(what) + "|" + where + "|" + value, std::string("set|") + what + "|" + where,
                  [&] { return "RA: router " + where + " announces new " + what + " " + value; });
        else if (!first)
            alert(Sev::Info, std::string("learn|") + what + "|" + where + "|" + value, "", [&] {
                return "RA: router " + where + " " + what + " " + value +
                       " not listed in the baseline (learned from its first RA)";
            });
        if ((!r.trusted || learn_quiet) && known.size() < kMaxPerRouter) known.insert(value);
    }
}

void Watcher::router_advert(uint16_t vlan, const NdpFrameEvent& ev) {
    const Key k = make_key6(vlan, ev.claimed);
    Mac mac;
    std::memcpy(mac.data(), ev.mac, 6);
    const bool ours = own_ips_.count(k) != 0;
    if (ours && mac == own_mac_) return;
    const NdpRouter& ra = ev.router;
    const std::string where = key_ip(k) + vlan_tag(vlan);
    if (ours) {
        alert(Sev::Critical, "own|" + where + mac_str(mac), "own|" + where,
              [&] { return "RA: " + mac_desc(mac) + " advertises from OUR address " + where; });
        return;
    }
    if (ev.bad_l2)
        alert(Sev::High, "badl2|" + where + mac_str(mac), "badl2|" + where, [&] {
            return "RA: router " + where + " sent an unusable link-layer address (evasion attempt?), Ethernet sender " +
                   mac_desc(mac);
        });

    std::vector<std::string> prefixes, dns, dnssl, routes;
    for (const auto& p : ra.prefixes)
        if (p.valid_lt != 0) prefixes.push_back(prefix_text(p.prefix, p.len));
    for (size_t i = 0; i < ra.rdnss.size(); ++i) {
        const uint32_t lt = i < ra.rdnss_lifetimes.size() ? ra.rdnss_lifetimes[i] : ra.rdnss_lifetime;
        if (lt != 0) dns.push_back(ip_str(AF_INET6, &ra.rdnss[i]));
    }
    for (size_t i = 0; i < ra.dnssl.size(); ++i) {
        const uint32_t lt = i < ra.dnssl_lifetimes.size() ? ra.dnssl_lifetimes[i] : 1;
        if (lt == 0) continue;
        std::string name = lower(ra.dnssl[i]);
        if (name.size() > kMaxDomain) name.resize(kMaxDomain);
        for (char& c : name)
            if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '-' || c == '_')) c = '?';
        if (!name.empty()) dnssl.push_back(std::move(name));
    }
    for (const auto& rt : ra.routes)
        if (rt.lifetime != 0) routes.push_back(prefix_text(rt.prefix, rt.len));

    auto       it    = routers_.find(k);
    const bool first = (it == routers_.end());
    if (first) {
        if (routers_.size() >= kMaxRouters) {
            if (!router_full_reported_) {
                router_full_reported_ = true;
                alert(Sev::Critical, "full|routers", "", [] {
                    return std::string("router table is full: probable Router Advertisement flood");
                });
            }
            return;
        }
        const bool others = std::any_of(routers_.begin(), routers_.end(),
            [vlan](const auto& e) { return e.first.vlan == vlan; });
        Router r;
        r.mac      = mac;
        r.seen     = false;
        r.lifetime = ra.lifetime;
        it = routers_.emplace(k, r).first;

        const auto describe = [&](const char* lead) {
            return lead + where + " at " + mac_desc(mac) + ", lifetime " + std::to_string(ra.lifetime) + "s";
        };
        if (baseline_has_routers_)
            alert(Sev::Critical, "router|" + where, "router|" + where,
                  [&] { return describe("RA: router NOT in baseline (possible rogue RA): "); });
        else if (others)
            alert(Sev::High, "router|" + where, "router|" + where,
                  [&] { return describe("RA: additional router appeared: "); });
        else
            alert(Sev::Info, "router|" + where, "", [&] { return describe("RA: router learned: "); });
    } else {
        Router& r = it->second;
        if (baseline_has_routers_ && !r.trusted)
            alert(Sev::Critical, "router|" + where, "router|" + where,
                  [&] { return "RA: router NOT in baseline is still advertising: " + where; });
        if (r.mac != mac && !allowed_.count({k, mac})) {
            r.conflict = true;
            alert(Sev::Critical, "ramac|" + where + mac_str(mac), "ramac|" + where, [&] {
                return "RA: router " + where + " MAC changed: " + mac_desc(r.mac) + " -> " + mac_desc(mac);
            });
            if (!r.trusted) r.mac = mac;
        }
    }

    Router& r = it->second;
    const bool first_ra = first || !r.seen;

    if (ra.truncated)
        alert(Sev::High, "trunc|" + where, "trunc|" + where, [&] {
            return "RA: router " + where +
                   " announces more options than are inspected - the lists below are incomplete (evasion?)";
        });
    if (ra.malformed_options != 0)
        alert(Sev::Medium, "malformed|" + where, "malformed|" + where, [&] {
            return "RA: router " + where + " sent " + std::to_string(ra.malformed_options) +
                   " malformed option(s) that were not inspected";
        });
    if (ra.slla_conflict) {
        Mac alt;
        std::memcpy(alt.data(), ra.slla_alt, 6);
        alert(Sev::High, "slla|" + where + mac_str(alt), "slla|" + where, [&] {
            return "RA: router " + where + " sent two different source link-layer options (ambiguous sender): " +
                   mac_desc(mac) + " and " + mac_desc(alt);
        });
    }

    if (ra.lifetime == 0)
        alert(Sev::High, "life0|" + where + mac_str(mac), "life0|" + where, [&] {
            return "RA: router lifetime 0 from " + where + " at " + mac_desc(mac) +
                   " (router withdrawing itself, or a spoofed RA removing the default route)";
        });

    RaParams now_params;
    now_params.managed = ra.managed;
    now_params.other = ra.other;
    now_params.home_agent = ra.home_agent;
    now_params.pref = ra.pref;
    now_params.hop = ra.cur_hop_limit;
    if (!r.params_known) {
        r.params_known = true;
        r.params       = now_params;
        if (r.trusted)
            alert(Sev::Info, "learnparams|" + where, "", [&] {
                return "RA: router " + where + " parameters not listed in the baseline (learned from this RA): " +
                       params_text(now_params);
            });
    } else if (!(r.params == now_params)) {
        const std::string what = describe_params(r.params, now_params);
        alert(Sev::High, "params|" + where + "|" + what, "params|" + where,
              [&] { return "RA: router " + where + " changed its parameters: " + what; });
        if (!r.trusted) {
            r.params_unstable = true;
            r.params          = now_params;
        }
    }
    if (ra.has_mtu) {
        if (!r.mtu_known) {
            if (r.trusted && r.complete) {
                alert(Sev::High, "mtu|" + where + "|" + std::to_string(ra.mtu), "mtu|" + where, [&] {
                    return "RA: router " + where + " advertises an MTU that the baseline does not list: " +
                           std::to_string(ra.mtu);
                });
            } else {
                r.mtu_known = true;
                r.mtu       = ra.mtu;
            }
        } else if (r.mtu != ra.mtu) {
            alert(Sev::High, "mtu|" + where + "|" + std::to_string(ra.mtu), "mtu|" + where, [&] {
                return "RA: router " + where + " changed its advertised MTU: " + std::to_string(r.mtu) + " -> " +
                       std::to_string(ra.mtu);
            });
            if (!r.trusted) {
                r.mtu_unstable = true;
                r.mtu          = ra.mtu;
            }
        }
    }

    r.seen     = true;
    r.lifetime = ra.lifetime;
    check_set(k, r, r.prefixes, prefixes, "prefix", first, first_ra);
    check_set(k, r, r.dns,      dns,      "DNS server", first, first_ra);
    check_set(k, r, r.dnssl,    dnssl,    "DNS search domain", first, first_ra);
    check_set(k, r, r.routes,   routes,   "route", first, first_ra);
}

void Watcher::handle_arp(const uint8_t* eth_src, const uint8_t* p, size_t len, uint16_t vlan, Clock::time_point now) {
    if (len < kArpLen) return;
    if (p[0] != 0 || p[1] != 1 || p[2] != 0x08 || p[3] != 0 || p[4] != 6 || p[5] != 4) return;
    if (p[6] != 0 || (p[7] != 1 && p[7] != 2)) return;
    Mac sha, src;
    std::memcpy(sha.data(), p + 8, 6);
    std::memcpy(src.data(), eth_src, 6);
    if (!ndp_mac_usable(sha.data())) return;
    ++arp_;

    const uint8_t* spa = p + 14;
    const uint32_t spa_host = (static_cast<uint32_t>(spa[0]) << 24) | (static_cast<uint32_t>(spa[1]) << 16) |
                              (static_cast<uint32_t>(spa[2]) << 8) | spa[3];
    if (spa_host == 0) return;
    if (spa[0] == 127 || (spa[0] & 0xF0) == 0xE0 || spa_host == 0xFFFFFFFFu) return;

    const Key k = make_key4(vlan, spa);
    if (sha != src && src != own_mac_) {
        const std::string ip = key_ip(k);
        alert(Sev::Low, "l2mm|" + ip + mac_str(src), "l2mm", [&] {
            return "ARP: Ethernet source " + mac_desc(src) + " differs from ARP sender " + mac_desc(sha) +
                   " for " + ip + vlan_tag(vlan);
        });
    }
    claim(k, sha, "ARP", now);
}

void Watcher::handle_frame(const uint8_t* f, size_t len, uint16_t vlan, Clock::time_point now) {
    if (len < 14) return;
    size_t   off  = 12;
    uint16_t type = static_cast<uint16_t>((f[off] << 8) | f[off + 1]);
    off += 2;
    for (size_t tags = 0; (type == 0x8100 || type == 0x88a8 || type == 0x9100) && tags < NDP_MAX_VLAN_TAGS; ++tags) {
        if (len < off + 4) return;
        if (vlan == 0) vlan = static_cast<uint16_t>(((f[off] << 8) | f[off + 1]) & 0x0FFF);
        type = static_cast<uint16_t>((f[off + 2] << 8) | f[off + 3]);
        off += 4;
    }

    if (type == ETH_P_ARP) {
        handle_arp(f + 6, f + off, len - off, vlan, now);
        return;
    }
    if (type != ETH_P_IPV6) return;

    NdpFrameEvent ev;
    if (!ndp_decode_frame(f, len, ev)) return;
    ++nd_;
    Mac mac, src;
    std::memcpy(mac.data(), ev.mac, 6);
    std::memcpy(src.data(), ev.eth_src, 6);
    if (ev.has_l2_option && mac != src && src != own_mac_) {
        const std::string ip = ip_str(AF_INET6, &ev.claimed);
        alert(Sev::Low, "l2mm|" + ip + mac_str(src), "l2mm", [&] {
            return "NDP: Ethernet source " + mac_desc(src) + " differs from link-layer option " + mac_desc(mac) +
                   " for " + ip + vlan_tag(vlan);
        });
    }
    if (ev.type == 134) router_advert(vlan, ev);
    else                claim(make_key6(vlan, ev.claimed), mac, "NDP", now);
}

void Watcher::read_drops() {
    struct tpacket_stats st {};
    socklen_t len = sizeof(st);
    if (getsockopt(sock_, SOL_PACKET, PACKET_STATISTICS, &st, &len) == 0 && st.tp_drops) {
        dropped_ += st.tp_drops;
        alert(Sev::Medium, "drops", "", [&] {
            return "capture dropped " + std::to_string(st.tp_drops) + " frame(s): some traffic was not inspected";
        });
    }
}

void Watcher::housekeeping() {
    refresh_local();
    read_drops();
    if (limited_ != rep_limited_ || group_suppressed_ != rep_group_) {
        emit("[l2-watch] alert output was reduced: " + std::to_string(limited_ - rep_limited_) +
             " line(s) rate-limited, " + std::to_string(group_suppressed_ - rep_group_) +
             " alert(s) held back from the console as similar in the last interval (all were counted; see the log "
             "and the final report)");
        rep_limited_ = limited_;
        rep_group_   = group_suppressed_;
    }
    if (log_skipped_ != rep_log_skipped_) {
        emit("[l2-watch] " + std::to_string(log_skipped_ - rep_log_skipped_) +
             " held-back alert(s) were not logged to preserve the remaining log space");
        rep_log_skipped_ = log_skipped_;
    }
    if (truncated_ != rep_truncated_) {
        alert(Sev::Medium, "oversize", "", [&] {
            return std::to_string(truncated_ - rep_truncated_) + " frame(s) larger than " + std::to_string(kSnapLen) +
                   " bytes were not inspected";
        });
        rep_truncated_ = truncated_;
    }
}

int Watcher::run() {
    if (!open_socket() || !load_baseline() || !open_log()) return 1;
    refresh_local();

    emit("[l2-watch] listening on " + opt_.interface +
         (baseline_loaded_ ? ", comparing against " + opt_.baseline_file
                           : std::string(", learning (changes are reported against first sight)")) +
         (opt_.duration_ms > 0 ? "" : " - press Ctrl-C to stop"));
    if (!baseline_loaded_ && !opt_.baseline_file.empty())
        emit("[l2-watch] learning mode: the FIRST MAC seen for each address is trusted. Learn only on a network you "
             "trust, then review " + opt_.baseline_file + " before relying on it.");

    flush_output();

    struct alignas(struct cmsghdr) Control {
        char data[CMSG_SPACE(sizeof(struct tpacket_auxdata))];
    };
    const auto start = Clock::now();
    auto       last_housekeeping = start;
    std::vector<uint8_t>            buf(kSnapLen * kRxSlots);
    std::vector<struct mmsghdr>     msgs(kRxSlots);
    std::vector<struct iovec>       iovs(kRxSlots);
    std::vector<struct sockaddr_ll> froms(kRxSlots);
    std::vector<Control>            controls(kRxSlots);
    int        rc_exit = 0;
    for (unsigned i = 0; i < kRxSlots; ++i) {
        iovs[i] = {buf.data() + static_cast<size_t>(i) * kSnapLen, kSnapLen};
        msgs[i] = {};
        msgs[i].msg_hdr.msg_name   = &froms[i];
        msgs[i].msg_hdr.msg_iov    = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }

    while (!terminate_flag.load(std::memory_order_relaxed)) {
        auto now = Clock::now();
        if (opt_.duration_ms > 0 && now - start >= std::chrono::milliseconds(opt_.duration_ms)) break;
        if (now - last_housekeeping >= std::chrono::seconds(kHousekeepSecs)) {
            last_housekeeping = now;
            housekeeping();
        }

        struct pollfd p { sock_, POLLIN, 0 };
        const int pr = poll(&p, 1, 200);
        if (pr == 0 || (pr < 0 && errno == EINTR)) {
            flush_output();
            continue;
        }
        if (pr < 0) {
            std::cerr << "[l2-watch] poll failed: " << std::strerror(errno) << "\n";
            rc_exit = 1;
            break;
        }
        now = Clock::now();

        bool fatal = false;
        for (unsigned handled = 0; handled < kBatch;) {
            for (unsigned i = 0; i < kRxSlots; ++i) {
                msgs[i].msg_hdr.msg_namelen    = sizeof(struct sockaddr_ll);
                msgs[i].msg_hdr.msg_control    = controls[i].data;
                msgs[i].msg_hdr.msg_controllen = sizeof(controls[i].data);
                msgs[i].msg_hdr.msg_flags      = 0;
            }
            const int got = recvmmsg(sock_, msgs.data(), kRxSlots, MSG_DONTWAIT, nullptr);
            if (got < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
                if (errno == ENETDOWN && if_nametoindex(opt_.interface.c_str()) == ifindex_) {
                    if (!link_down_reported_) {
                        link_down_reported_ = true;
                        emit("[l2-watch] warning: " + opt_.interface + " went down, waiting for it to return");
                    }
                    break;
                }
                std::cerr << "[l2-watch] receive failed: " << std::strerror(errno) << "\n";
                rc_exit = 1;
                fatal   = true;
                break;
            }
            link_down_reported_ = false;
            for (int i = 0; i < got; ++i) {
                struct msghdr& msg = msgs[i].msg_hdr;
                if (froms[i].sll_pkttype == PACKET_OUTGOING) continue;
                if (msg.msg_flags & MSG_TRUNC) { ++truncated_; continue; }

                uint16_t vlan = 0;
                for (struct cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
                    if (c->cmsg_level != SOL_PACKET || c->cmsg_type != PACKET_AUXDATA ||
                        c->cmsg_len < CMSG_LEN(sizeof(struct tpacket_auxdata))) continue;
                    struct tpacket_auxdata aux {};
                    std::memcpy(&aux, CMSG_DATA(c), sizeof(aux));
                    if (aux.tp_status & TP_STATUS_VLAN_VALID) vlan = aux.tp_vlan_tci & 0x0FFF;
                }
                ++frames_;
                handle_frame(static_cast<const uint8_t*>(iovs[i].iov_base), msgs[i].msg_len, vlan, now);
            }
            if (got == 0) break;
            handled += static_cast<unsigned>(got);
            if (got < static_cast<int>(kRxSlots)) break;
        }
        flush_output();
        if (fatal) break;
        if ((p.revents & (POLLERR | POLLNVAL | POLLHUP)) && if_nametoindex(opt_.interface.c_str()) != ifindex_) {
            std::cerr << "[l2-watch] interface " << opt_.interface << " disappeared\n";
            rc_exit = 1;
            break;
        }
    }

    housekeeping();
    print_report();
    if (!baseline_loaded_ && !opt_.baseline_file.empty() && (counts_[4] || counts_[3] || any_conflict()))
        emit("[l2-watch] warning: HIGH/CRITICAL alerts or MAC conflicts occurred while learning - conflicting "
             "entries are NOT written as trusted; review the saved baseline");
    save_baseline();
    flush_output();

    if (rc_exit != 0) return rc_exit;
    return (counts_[4] || counts_[3]) ? 2 : 0;
}

void Watcher::print_report() {
    const auto pad = [](std::string v, size_t w) {
        if (v.size() < w) v.append(w - v.size(), ' ');
        return v;
    };
    const auto status = [this](bool trusted, bool seen, bool conflict) -> std::string {
        if (conflict)          return "MAC CONFLICT";
        if (!baseline_loaded_) return "seen";
        if (!trusted)          return "NEW (not in baseline)";
        return seen ? "matches baseline" : "not seen this run";
    };

    size_t ipw = 10;
    for (const auto& e : bindings_) ipw = std::max(ipw, key_ip(e.first).size());
    for (const auto& e : routers_)  ipw = std::max(ipw, key_ip(e.first).size());
    ipw += 2;

    const std::string rule(73, '=');
    emit("\n" + rule + "\nL2 WATCH REPORT - " + opt_.interface + "\n" + rule);

    std::vector<std::pair<Key, const Binding*>> sorted;
    sorted.reserve(bindings_.size());
    for (const auto& e : bindings_) sorted.emplace_back(e.first, &e.second);
    std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) { return a.first < b.first; });

    emit("\nHosts:");
    emit("  " + pad("IP", ipw) + pad("VLAN", 6) + pad("MAC", 19) + pad("STATUS", 23) + "VENDOR");
    size_t hosts = 0;
    for (const auto& [k, bp] : sorted) {
        const Binding& b = *bp;
        if (routers_.count(k)) continue;
        const std::string mac = mac_str(b.mac);
        emit("  " + pad(key_ip(k), ipw) + pad(k.vlan ? std::to_string(k.vlan) : "-", 6) + pad(mac, 19) +
             pad(status(b.trusted, b.seen, b.conflict), 23) + in_green(vendor_of(b.mac)) +
             (is_gateway(k) ? "  [gateway]" : ""));
        ++hosts;
    }
    if (hosts == 0) emit("  (none)");

    emit("\nIPv6 routers:");
    if (routers_.empty()) emit("  (none)");
    for (const auto& [k, r] : routers_) {
        const std::string mac = mac_str(r.mac);
        emit("  " + pad(key_ip(k), ipw) + pad(k.vlan ? std::to_string(k.vlan) : "-", 6) + pad(mac, 19) +
             pad(status(r.trusted, r.seen, r.conflict), 23) + in_green(vendor_of(r.mac)));
        if (r.seen)                      emit("      lifetime: " + std::to_string(r.lifetime) + "s");
        if (r.params_known)              emit("      params  : " + params_text(r.params));
        if (r.mtu_known)                 emit("      mtu     : " + std::to_string(r.mtu));
        for (const auto& p : r.prefixes) emit("      prefix  : " + p);
        for (const auto& d : r.dns)      emit("      dns     : " + d);
        for (const auto& d : r.dnssl)    emit("      dnssl   : " + d);
        for (const auto& d : r.routes)   emit("      route   : " + d);
    }

    emit("\nAlerts:");
    std::vector<const Hist*> merged;
    hist_hi_.collect(merged);
    hist_lo_.collect(merged);
    hist_quiet_.collect(merged);
    const uint64_t history_omitted = hist_hi_.omitted() + hist_lo_.omitted() + hist_quiet_.omitted();
    std::sort(merged.begin(), merged.end(), [](const Hist* a, const Hist* b) { return a->seq < b->seq; });
    if (merged.empty()) emit("  (none)");
    if (history_omitted) emit("  (" + std::to_string(history_omitted) + " alerts not repeated here)");
    for (const Hist* h : merged) emit("  " + h->line);

    emit("\nTotals: " + std::to_string(frames_) + " frames inspected (" + std::to_string(arp_) + " ARP, " +
         std::to_string(nd_) + " ND); alerts: " + std::to_string(counts_[4]) + " critical, " +
         std::to_string(counts_[3]) + " high, " + std::to_string(counts_[2]) + " medium, " +
         std::to_string(counts_[1]) + " low");
    emit("Coverage: " + std::to_string(dropped_) + " frame(s) dropped by the kernel, " + std::to_string(truncated_) +
         " oversize frame(s) not inspected, " + std::to_string(limited_) + " alert line(s) rate-limited, " +
         std::to_string(group_suppressed_) + " similar alert(s) held back from the console, " +
         std::to_string(log_skipped_) + " not logged, " + std::to_string(duplicates_) +
         " exact repeat(s) of an already counted alert");
    emit("");
}
}

bool dualstack_check_options(bool sn_discovery, bool scan_type_specified, ScanType scan_type,
                             std::string& err) {
    if (!sn_discovery) {
        err = "--dualstack needs -sn or -sn6 (MAC addresses come from ARP/NDP discovery)";
        return false;
    }
    if (!scan_type_specified || scan_type != ScanType::SYN) {
        err = "--dualstack needs a TCP SYN scan (-sS)";
        return false;
    }
    return true;
}

bool dualstack_check_targets(const std::vector<std::string>& ips, const std::string& interface,
                             std::string& err) {
    bool has_v4 = false, has_v6 = false;
    for (const auto& s : ips) {
        struct in_addr  a4 {};
        struct in6_addr a6 {};
        if (inet_pton(AF_INET, s.c_str(), &a4) == 1) {
            has_v4 = true;
        } else if (inet_pton(AF_INET6, s.c_str(), &a6) == 1) {
            has_v6 = true;
            if (IN6_IS_ADDR_LINKLOCAL(&a6) && interface.empty()) {
                err = "--dualstack: link-local target " + s + " needs --interface";
                return false;
            }
        }
    }
    if (!has_v4 || !has_v6) {
        err = "--dualstack needs at least one IPv4 and one IPv6 target";
        return false;
    }
    return true;
}

void dualstack_report(const std::vector<std::string>& ips,
                      const std::vector<RecPross>& results,
                      const std::unordered_map<uint32_t, std::string>& mac_cache4,
                      const std::unordered_map<std::string, std::string>& mac_cache6,
                      const std::vector<int>& ports,
                      bool interrupted) {
    std::cout << "\n" << std::string(73, '=') << "\n"
              << "DUAL-STACK EXPOSURE COMPARISON (TCP SYN, unconfirmed single pass)\n"
              << std::string(73, '=') << "\n";
    if (interrupted) {
        std::cout << "Skipped: the scan was interrupted, results are incomplete.\n";
        return;
    }

    std::set<uint16_t> scanned;
    for (int p : ports)
        if (p > 0 && p <= 65535) scanned.insert(static_cast<uint16_t>(p));

    std::map<std::string, std::vector<HostScan>> groups;
    std::vector<std::string> skipped;
    std::set<std::string> listed;
    const size_t count = std::min(ips.size(), results.size());

    for (size_t i = 0; i < count; ++i) {
        const std::string& ip = ips[i];
        HostScan h;
        h.ip = ip;
        std::string mac;

        struct in_addr a4 {};
        struct in6_addr a6 {};
        Key canonical;
        if (parse_key(ip, 0, canonical) && !listed.insert(key_ip(canonical)).second) continue;
        if (inet_pton(AF_INET, ip.c_str(), &a4) == 1) {
            auto it = mac_cache4.find(a4.s_addr);
            if (it != mac_cache4.end()) mac = it->second;
        } else if (inet_pton(AF_INET6, ip.c_str(), &a6) == 1) {
            h.v6 = true;
            auto it = mac_cache6.find(ndp_canonical_ip6(ip));
            if (it != mac_cache6.end()) mac = it->second;
        } else {
            skipped.push_back(printable(ip) + ": not an IP address");
            continue;
        }
        mac = lower(printable(mac));
        if (mac.empty()) {
            skipped.push_back(ip + ": no usable MAC (off-link, this host, or conflicting NDP replies)");
            continue;
        }

        const RecPross& r = results[i];
        h.open.insert(r.open_ports.begin(), r.open_ports.end());
        h.filtered.insert(r.filtered_ports.begin(), r.filtered_ports.end());
        const size_t accounted = h.open.size() + h.filtered.size() +
                                 static_cast<size_t>(std::max(0, r.closed_ports));
        if (r.aborted_fatal || r.packets_sent == 0 || accounted < scanned.size()) {
            skipped.push_back(ip + ": scan incomplete, not compared");
            continue;
        }
        groups[mac].push_back(std::move(h));
    }

    size_t compared = 0, differences = 0;
    for (const auto& [mac, hosts] : groups) {
        std::vector<const HostScan*> v4, v6;
        for (const auto& h : hosts) (h.v6 ? v6 : v4).push_back(&h);
        if (v4.empty() || v6.empty()) {
            for (const auto& h : hosts)
                skipped.push_back(h.ip + ": no " + (h.v6 ? "IPv4" : "IPv6") + " address with MAC " + mac);
            continue;
        }
        ++compared;

        const std::string vendor = printable(get_mac_vendor(mac));
        std::cout << "\nHost " << mac;
        if (!vendor.empty()) std::cout << " (" << in_green(vendor) << ")";
        std::cout << "\n  IPv4:";
        for (const auto* h : v4) std::cout << ' ' << h->ip;
        std::cout << "\n  IPv6:";
        for (const auto* h : v6) std::cout << ' ' << h->ip;
        std::cout << "\n";
        if (v4.size() > 1)
            std::cout << "  [ambiguous] several IPv4 addresses share this MAC (multi-homed host, proxy ARP, "
                         "router or spoofing) - verify before trusting the grouping\n";

        size_t n = print_one_sided("IPv6", "IPv4", v6, v4, scanned);
        n       += print_one_sided("IPv4", "IPv6", v4, v6, scanned);
        if (n == 0) std::cout << "  No open-port differences between IPv4 and IPv6.\n";
        differences += n;
    }

    if (!skipped.empty()) {
        std::cout << "\nNot compared:\n";
        for (const auto& s : skipped) std::cout << "  " << s << "\n";
    }
    std::cout << "\nCompared " << compared << " host(s) over " << scanned.size() << " port(s): "
              << differences << " difference(s).\n"
              << "Note: pairings rest on MACs taken from unauthenticated ARP/NDP replies. A spoofer on the link can "
                 "create a false pair or break a real one; confirm important results with `--l2-watch`.\n";
}

int run_l2_watch(const L2WatchOptions& opts) {
    L2WatchOptions o = opts;
    if (o.interface.empty()) {
        std::string how;
        o.interface = detect_interface(how);
        if (o.interface.empty()) {
            std::cerr << "[l2-watch] no Ethernet interface detected - use --interface <n>\n";
            return 1;
        }
        std::cout << "[l2-watch] using " << o.interface << " (auto-detected: " << how << ")" << std::endl;
    }
    Watcher w(o);
    return w.run();
}
}
