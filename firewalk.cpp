#include "firewalk.hpp"
#include "scan.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <map>
#include <random>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <arpa/inet.h>
#include <linux/filter.h>
#include <netdb.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

void reverse_dns_lookup_batch(const std::vector<std::string>& ips,
                              std::unordered_map<std::string, std::string>& out_hostnames,
                              int timeout_ms, int retries, int concurrency);
bool route_lookup(const std::string& target_ip, int family, std::string& out_iface,
                  bool& out_is_onlink, std::string* out_gateway);
bool resolve_domain_to_ip(const std::string& domain, std::string& resolved_ip);
const std::string& udp_probe_payload_bytes(uint16_t port);

namespace fw {

using Clock = std::chrono::steady_clock;

constexpr int      kMaxHopsCap    = 64;
constexpr size_t   kPayload       = 16;
constexpr size_t   kTcpSynLen     = 32;
constexpr size_t   kTcpAckLen     = 20;
constexpr int      kDrainBudget   = 4096;
constexpr int      kSolRaw        = 255;
constexpr int      kIcmpFilter    = 1;
constexpr int      kHorizonSlack  = 5;
constexpr size_t   kMaxProbes     = 600000;
constexpr size_t   kMaxIcmpProbes = 60000;
constexpr size_t   kMaxSeenPerTtl = 16;
constexpr size_t   kMaxNames      = 512;
constexpr size_t   kDetailPorts   = 16;
constexpr size_t   kMaxAnsTimes   = 32;
constexpr size_t   kMaxMpls       = 8;
constexpr uint8_t  kConfirmRound  = 100;
constexpr uint16_t kControls[]    = {443, 80};
constexpr uint16_t kControlsUdp[] = {53, 33434};
constexpr size_t   kMaxUdpProbes  = 60000;
constexpr size_t   kMaxUdpPayload = 400;
constexpr uint16_t kProbeWindow   = 64240;
constexpr uint8_t  kSynOpts[12]   = {2, 4, 0x05, 0xB4, 1, 1, 4, 2, 1, 3, 3, 7};

inline uint16_t rd16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
inline uint32_t rd32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8)  |  static_cast<uint32_t>(p[3]);
}
inline void wr16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v);
}
inline void wr32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

inline uint32_t csum_add(uint32_t sum, const uint8_t* d, size_t n) {
    while (n > 1) { sum += rd16(d); d += 2; n -= 2; }
    if (n) sum += static_cast<uint32_t>(d[0]) << 8;
    return sum;
}
inline uint16_t csum_fold(uint32_t sum) {
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<uint16_t>(~sum);
}

inline double ms_between(Clock::time_point later, Clock::time_point earlier) {
    return std::chrono::duration<double, std::milli>(later - earlier).count();
}

struct Addr {
    std::array<uint8_t, 16> b{};
    bool v6 = false;
    bool operator==(const Addr& o) const { return v6 == o.v6 && b == o.b; }
    bool operator!=(const Addr& o) const { return !(*this == o); }
};

std::string addr_str(const Addr& a) {
    char buf[INET6_ADDRSTRLEN] = {0};
    if (!inet_ntop(a.v6 ? AF_INET6 : AF_INET, a.b.data(), buf, sizeof(buf))) return std::string();
    return std::string(buf);
}

bool parse_target(const std::string& s, Addr& a) {
    in_addr a4{};
    in6_addr a6{};
    if (::inet_pton(AF_INET, s.c_str(), &a4) == 1) {
        a.v6 = false;
        a.b.fill(0);
        std::memcpy(a.b.data(), &a4, 4);
        return true;
    }
    if (::inet_pton(AF_INET6, s.c_str(), &a6) == 1) {
        a.v6 = true;
        std::memcpy(a.b.data(), &a6, 16);
        return true;
    }
    return false;
}

bool target_usable(const Addr& a, std::string& err) {
    if (!a.v6) {
        const bool zero = a.b[0] == 0;
        const bool mc   = a.b[0] >= 224;
        if (zero || mc) { err = "address is not a unicast host address"; return false; }
        return true;
    }
    in6_addr t{};
    std::memcpy(&t, a.b.data(), 16);
    if (IN6_IS_ADDR_UNSPECIFIED(&t) || IN6_IS_ADDR_MULTICAST(&t)) {
        err = "address is not a unicast host address";
        return false;
    }
    if (IN6_IS_ADDR_LINKLOCAL(&t)) {
        err = "link-local IPv6 addresses are not supported (needs a scope id)";
        return false;
    }
    return true;
}

std::string clean_name(const std::string& in) {
    std::string h = in.substr(0, 253);
    if (!h.empty() && h.back() == '.') h.pop_back();
    for (char& ch : h) {
        const unsigned char u = static_cast<unsigned char>(ch);
        if (u < 0x21 || u > 0x7E) ch = '?';
    }
    return h;
}

bool fill_random(void* buf, size_t n) {
    auto* p = static_cast<uint8_t*>(buf);
    size_t off = 0;
    while (off < n) {
        const ssize_t r = ::getrandom(p + off, n - off, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            std::random_device rd;
            for (; off < n; ++off) p[off] = static_cast<uint8_t>(rd());
            return true;
        }
        off += static_cast<size_t>(r);
    }
    return true;
}

std::string join(const std::vector<std::string>& v, const char* sep) {
    std::string s;
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) s += sep;
        s += v[i];
    }
    return s;
}

struct Fd {
    int fd = -1;
    Fd() = default;
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() { reset(); }
    void reset() {
        if (fd >= 0) {
            untrack_raw_socket(fd);
            ::close(fd);
            fd = -1;
        }
    }
};

struct Slot {
    FwCell              cell;
    std::vector<Addr>   seen;
    std::vector<float>  ans_ms;
    uint32_t            n_rtt = 0;
    double              rtt_mean = 0.0, rtt_m2 = 0.0, rtt_max = 0.0;
    int                 last_resp = -1;
};

struct BareRst {
    int  count = 0;
    Addr from;
    int  ttl = -1;
    int  window = -1;
};

struct Track {
    bool     icmp        = false;
    bool     control     = false;
    uint16_t dport       = 0;
    uint16_t lport       = 0;
    uint32_t flow        = 0;
    int      limit       = 0;
    int      reached_ttl = 0;
    int      sent_total  = 0;
    int      send_failed = 0;
    BareRst  bare;
    int       data_replies = 0;
    Addr      data_from;
    FwReplyFp data_fp;
    std::vector<Slot> slots;
};

struct Probe {
    uint32_t          track = 0;
    uint16_t          ttl   = 0;
    uint8_t           round = 0;
    bool              done  = false;
    Clock::time_point sent;
};

struct Ctx {
    bool     v6 = false;
    FwScan   scan = FwScan::Syn;
    FwSport  sport_mode = FwSport::Fixed;
    Addr     target;
    Addr     local;
    uint16_t sport     = 0;
    uint16_t icmp_id   = 0;
    uint16_t icmp_base = 0;
    uint32_t flow_seed = 0;
    uint32_t seq_base  = 0;
    uint16_t udp_key   = 0;
    size_t   probe_cap = kMaxProbes;
    uint8_t  rx_proto  = 6;
    int      max_hops  = 30;
    int      first_ttl = 1;
    int      timeout_cap_ms = 1000;
    int      cur_round = 0;
    double   max_rtt_ms = 0.0;
    bool     budget_hit = false;
    Clock::time_point t0 = Clock::now();
    std::vector<Track>    tracks;
    std::vector<Probe>    probes;
    std::vector<uint32_t> icmp_map;
    std::vector<uint16_t> port_track;
    std::vector<uint16_t> lport_track;
    FwDiscards disc;
    Fd       send;
    Fd       tcp;
    Fd       icmp;
    sockaddr_storage dst{};
    socklen_t        dstlen = 0;
    uint64_t sent = 0, replies = 0, send_errors = 0;
    int      last_send_errno = 0;
};

struct IpMeta {
    int ttl = -1;
    int id  = -1;
    int df  = -1;
};

struct Reply {
    FwKind      kind = FwKind::None;
    Addr        from;
    int         code = -1;
    int         mtu  = -1;
    int         ptr  = -1;
    FwReplyFp   fp;
    FwQuoteInfo quote;
    std::vector<uint32_t> mpls;
    bool        other_source = false;
    std::string redirect_gw;
};

uint32_t pseudo_sum(const Ctx& c, uint8_t proto, uint32_t len) {
    uint32_t s = 0;
    const size_t alen = c.v6 ? 16 : 4;
    s = csum_add(s, c.local.b.data(), alen);
    s = csum_add(s, c.target.b.data(), alen);
    s += (len >> 16) & 0xFFFFu;
    s += len & 0xFFFFu;
    s += proto;
    return s;
}

size_t write_ip_header(const Ctx& c, uint8_t* p, uint8_t proto, size_t l4len,
                       int ttl, uint16_t id, uint32_t flow) {
    if (!c.v6) {
        p[0] = 0x45;
        wr16(p + 2, static_cast<uint16_t>(20 + l4len));
        wr16(p + 4, id);
        wr16(p + 6, 0x4000);
        p[8] = static_cast<uint8_t>(ttl);
        p[9] = proto;
        std::memcpy(p + 12, c.local.b.data(), 4);
        std::memcpy(p + 16, c.target.b.data(), 4);
        return 20;
    }
    wr32(p, (6u << 28) | (flow & 0xFFFFFu));
    wr16(p + 4, static_cast<uint16_t>(l4len));
    p[6] = proto;
    p[7] = static_cast<uint8_t>(ttl);
    std::memcpy(p + 8, c.local.b.data(), 16);
    std::memcpy(p + 24, c.target.b.data(), 16);
    return 40;
}

size_t build_tcp(const Ctx& c, const Track& t, int ttl, uint32_t serial, uint8_t* p) {
    const bool   syn     = c.scan == FwScan::Syn;
    const size_t tcp_len = syn ? kTcpSynLen : kTcpAckLen;
    const size_t ip_len  = c.v6 ? 40 : 20;
    std::memset(p, 0, ip_len + tcp_len);
    write_ip_header(c, p, 6, tcp_len, ttl, static_cast<uint16_t>(serial + 1u), t.flow);
    uint8_t* tcp = p + ip_len;
    const uint32_t seq = c.seq_base + serial;
    wr16(tcp, t.lport);
    wr16(tcp + 2, t.dport);
    wr32(tcp + 4, seq);
    if (!syn) wr32(tcp + 8, seq);
    tcp[12] = static_cast<uint8_t>((tcp_len / 4) << 4);
    tcp[13] = syn ? 0x02 : 0x10;
    wr16(tcp + 14, kProbeWindow);
    if (syn) std::memcpy(tcp + 20, kSynOpts, sizeof(kSynOpts));
    uint32_t sum = pseudo_sum(c, 6, static_cast<uint32_t>(tcp_len));
    sum = csum_add(sum, tcp, tcp_len);
    wr16(tcp + 16, csum_fold(sum));
    return ip_len + tcp_len;
}

size_t build_icmp(const Ctx& c, const Track& t, int ttl, uint32_t serial, uint16_t off, uint8_t* p) {
    const size_t ip_len   = c.v6 ? 40 : 20;
    const size_t icmp_len = 8 + kPayload;
    std::memset(p, 0, ip_len + icmp_len);
    write_ip_header(c, p, c.v6 ? 58 : 1, icmp_len, ttl, static_cast<uint16_t>(serial + 1u), t.flow);
    uint8_t* ic = p + ip_len;
    const uint16_t seq = static_cast<uint16_t>(c.icmp_base + off);
    ic[0] = c.v6 ? 128 : 8;
    wr16(ic + 4, c.icmp_id);
    wr16(ic + 6, seq);

    wr16(ic + 8, static_cast<uint16_t>(~seq));
    for (size_t i = 2; i < kPayload; ++i) ic[8 + i] = static_cast<uint8_t>(0x20 + i);
    uint32_t sum = c.v6 ? pseudo_sum(c, 58, static_cast<uint32_t>(icmp_len)) : 0u;
    sum = csum_add(sum, ic, icmp_len);
    wr16(ic + 2, csum_fold(sum));
    return ip_len + icmp_len;
}

inline uint16_t udp_id_token(const Ctx& c, uint32_t serial) {
    return static_cast<uint16_t>((serial + 1u) ^ c.udp_key);
}

size_t build_udp(const Ctx& c, const Track& t, int ttl, uint32_t serial, uint8_t* p) {
    const size_t ip_len = c.v6 ? 40 : 20;
    uint8_t token[4];
    const uint8_t* data = nullptr;
    size_t dlen = 0;
    if (c.v6) {
        wr32(token, c.seq_base + serial);
        data = token;
        dlen = sizeof(token);
    } else {
        const std::string& pl = udp_probe_payload_bytes(t.dport);
        if (!pl.empty()) {
            dlen = std::min(pl.size(), kMaxUdpPayload);
            data = reinterpret_cast<const uint8_t*>(pl.data());
        }
    }
    const size_t ulen = 8 + dlen;
    std::memset(p, 0, ip_len + ulen);
    write_ip_header(c, p, 17, ulen, ttl, c.v6 ? uint16_t{0} : udp_id_token(c, serial), t.flow);
    uint8_t* u = p + ip_len;
    wr16(u, t.lport);
    wr16(u + 2, t.dport);
    wr16(u + 4, static_cast<uint16_t>(ulen));
    if (dlen) std::memcpy(u + 8, data, dlen);
    uint32_t sum = pseudo_sum(c, 17, static_cast<uint32_t>(ulen));
    sum = csum_add(sum, u, ulen);
    uint16_t ck = csum_fold(sum);
    if (ck == 0) ck = 0xFFFF;
    wr16(u + 6, ck);
    return ip_len + ulen;
}

bool send_probe(Ctx& c, size_t ti, int ttl) {
    Track& t = c.tracks[ti];
    if (c.scan == FwScan::Udp && !t.icmp && !c.v6) {

        while (c.probes.size() < c.probe_cap && udp_id_token(c, static_cast<uint32_t>(c.probes.size())) == 0) {
            Probe b;
            b.track = static_cast<uint32_t>(ti);
            b.done = true;
            c.probes.push_back(b);
        }
    }
    if (c.probes.size() >= c.probe_cap || (t.icmp && c.icmp_map.size() >= kMaxIcmpProbes)) {
        c.budget_hit = true;
        return false;
    }
    const uint32_t serial = static_cast<uint32_t>(c.probes.size());
    uint8_t buf[512];
    size_t n;
    if (t.icmp) {
        const uint16_t off = static_cast<uint16_t>(c.icmp_map.size());
        n = build_icmp(c, t, ttl, serial, off, buf);
        c.icmp_map.push_back(serial);
    } else if (c.scan == FwScan::Udp) {
        n = build_udp(c, t, ttl, serial, buf);
    } else {
        n = build_tcp(c, t, ttl, serial, buf);
    }
    Probe pr;
    pr.track = static_cast<uint32_t>(ti);
    pr.ttl   = static_cast<uint16_t>(ttl);
    pr.round = static_cast<uint8_t>(c.cur_round);
    pr.sent  = Clock::now();
    c.probes.push_back(pr);
    for (int attempt = 0; attempt < 4; ++attempt) {
        const ssize_t r = ::sendto(c.send.fd, buf, n, 0,
                                   reinterpret_cast<const sockaddr*>(&c.dst), c.dstlen);
        if (r == static_cast<ssize_t>(n)) {
            ++c.sent;
            ++t.sent_total;
            FwCell& cell = t.slots[static_cast<size_t>(ttl)].cell;
            ++cell.sent;
            if (pr.round == 0) ++cell.first_try_sent;
            if (pr.round >= kConfirmRound) ++cell.conf_sent;
            return true;
        }
        if (r < 0 && errno == EINTR) continue;
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS)) {
            pollfd pf{c.send.fd, POLLOUT, 0};
            ::poll(&pf, 1, 5);
            continue;
        }
        c.last_send_errno = errno;
        break;
    }
    c.probes.back().done = true;
    ++c.send_errors;
    ++t.send_failed;
    return false;
}

int rank(FwKind k) {
    switch (k) {
        case FwKind::Reached:
        case FwKind::Reset:           return 3;
        case FwKind::AdminProhibited:
        case FwKind::Unreachable:
        case FwKind::TooBig:
        case FwKind::ParamProblem:    return 2;
        case FwKind::TimeExceeded:    return 1;
        case FwKind::None:            return 0;
    }
    return 0;
}

bool passed(FwKind k) {
    return k == FwKind::TimeExceeded || k == FwKind::Reached || k == FwKind::Reset;
}
bool rejected(FwKind k) {
    return k == FwKind::AdminProhibited || k == FwKind::Unreachable;
}
bool path_problem(FwKind k) {
    return k == FwKind::TooBig || k == FwKind::ParamProblem;
}

FwKind reject_kind4(int code) {
    switch (code) {
        case 2: case 3: case 9: case 10: case 13: return FwKind::AdminProhibited;
        default:                                  return FwKind::Unreachable;
    }
}

FwKind reject_kind6(int code) {
    switch (code) {
        case 1: case 4: case 5: return FwKind::AdminProhibited;
        default:                return FwKind::Unreachable;
    }
}

int guess_init_ttl(int ttl) {
    if (ttl <= 0 || ttl > 255) return -1;
    if (ttl <= 64) return 64;
    if (ttl <= 128) return 128;
    return 255;
}

void merge_quote(FwQuoteInfo& a, const FwQuoteInfo& b) {
    if (!b.present) return;
    a.present       = true;
    a.full_tcp      = a.full_tcp      || b.full_tcp;
    a.weak_match    = a.weak_match    || b.weak_match;
    a.src_changed   = a.src_changed   || b.src_changed;
    a.dst_changed   = a.dst_changed   || b.dst_changed;
    a.sport_changed = a.sport_changed || b.sport_changed;
    a.dport_changed = a.dport_changed || b.dport_changed;
    a.seq_changed   = a.seq_changed   || b.seq_changed;
    a.win_changed   = a.win_changed   || b.win_changed;
    a.opts_changed  = a.opts_changed  || b.opts_changed;
    a.tos_changed   = a.tos_changed   || b.tos_changed;
    a.ttl_mangled   = a.ttl_mangled   || b.ttl_mangled;
    a.df_changed    = a.df_changed    || b.df_changed;
    if (b.quoted_ttl >= 0) a.quoted_ttl = b.quoted_ttl;
    if (b.l4_quoted > a.l4_quoted) a.l4_quoted = b.l4_quoted;
}

void resolve(Ctx& c, size_t serial, const Reply& rp) {
    if (serial >= c.probes.size()) { ++c.disc.bad_serial; return; }
    Probe& p = c.probes[serial];
    if (p.done) { ++c.disc.duplicate; return; }
    p.done = true;
    ++c.replies;
    Track& t = c.tracks[p.track];
    Slot& s = t.slots[p.ttl];
    FwCell& cell = s.cell;
    const auto now = Clock::now();
    const double rtt = ms_between(now, p.sent);
    if (rtt > static_cast<double>(c.timeout_cap_ms)) ++c.disc.late;
    c.max_rtt_ms = std::max(c.max_rtt_ms, rtt);

    ++cell.answered;
    if (p.round == 0) ++cell.first_try_answers;
    if (p.round >= kConfirmRound) ++cell.conf_answered;
    if (cell.rtt_ms < 0 || rtt < cell.rtt_ms) cell.rtt_ms = rtt;
    ++s.n_rtt;
    const double d = rtt - s.rtt_mean;
    s.rtt_mean += d / static_cast<double>(s.n_rtt);
    s.rtt_m2 += d * (rtt - s.rtt_mean);
    s.rtt_max = std::max(s.rtt_max, rtt);
    if (s.ans_ms.size() < kMaxAnsTimes)
        s.ans_ms.push_back(static_cast<float>(ms_between(now, c.t0)));
    if (rp.other_source) ++cell.other_source_replies;

    int idx = -1;
    for (size_t i = 0; i < s.seen.size(); ++i)
        if (s.seen[i] == rp.from) { idx = static_cast<int>(i); break; }
    if (idx < 0 && s.seen.size() < kMaxSeenPerTtl) {
        s.seen.push_back(rp.from);
        cell.all_ips.push_back(addr_str(rp.from));
        cell.all_fps.push_back(rp.fp);
        idx = static_cast<int>(s.seen.size()) - 1;
    }
    if (idx >= 0) {
        if (s.last_resp >= 0 && idx != s.last_resp) ++s.cell.resp_changes;
        s.last_resp = idx;
    }

    merge_quote(cell.quote, rp.quote);
    for (uint32_t m : rp.mpls) {
        if (cell.mpls.size() >= kMaxMpls) break;
        if (std::find(cell.mpls.begin(), cell.mpls.end(), m) == cell.mpls.end()) cell.mpls.push_back(m);
    }
    if (rp.mtu >= 0) cell.pmtu = rp.mtu;
    if (rp.ptr >= 0) cell.param_ptr = rp.ptr;

    if (rank(rp.kind) > rank(cell.kind)) {
        cell.kind      = rp.kind;
        cell.ip        = addr_str(rp.from);
        cell.reply_ttl = rp.fp.ip_ttl;
        cell.icmp_code = rp.code;
        cell.fp        = rp.fp;
    }
    if (rp.kind != FwKind::TimeExceeded) {
        if (rank(rp.kind) == 3 && (t.reached_ttl == 0 || p.ttl < t.reached_ttl)) t.reached_ttl = p.ttl;
        t.limit = std::min(t.limit, static_cast<int>(p.ttl));
    }
}

void note_redirect(Ctx& c, size_t serial, const Reply& rp) {
    if (serial >= c.probes.size()) { ++c.disc.bad_serial; return; }
    const Probe& p = c.probes[serial];
    FwCell& cell = c.tracks[p.track].slots[p.ttl].cell;
    if (cell.redirect_gw.empty()) cell.redirect_gw = addr_str(rp.from) + " -> " + rp.redirect_gw;
}

void note_bare_rst(Ctx& c, size_t ti, const Addr& from, int ttl, int window) {
    Track& t = c.tracks[ti];
    ++c.disc.untied_rst;
    if (t.bare.count++ == 0) {
        t.bare.from   = from;
        t.bare.ttl    = ttl;
        t.bare.window = window;
    }
}

bool our_port(const Ctx& c, uint16_t port) {
    if (c.sport_mode == FwSport::PerTrack) return c.lport_track[port] != 0;
    return port == c.sport;
}

void parse_tcp_opts(const uint8_t* tcp, size_t hdr_len, FwReplyFp& fp) {
    std::string out;
    auto add = [&](const char* s) {
        if (out.size() > 48) return;
        if (!out.empty()) out += ',';
        out += s;
    };
    size_t i = 20;
    while (i < hdr_len) {
        const uint8_t kind = tcp[i];
        if (kind == 0) { add("EOL"); break; }
        if (kind == 1) { add("NOP"); ++i; continue; }
        if (i + 1 >= hdr_len) break;
        const size_t l = tcp[i + 1];
        if (l < 2 || i + l > hdr_len) break;
        switch (kind) {
            case 2: add("MSS"); if (l == 4) fp.mss = rd16(tcp + i + 2); break;
            case 3: add("WS");  if (l == 3) fp.wscale = tcp[i + 2]; break;
            case 4: add("SACK"); fp.sack = true; break;
            case 8: add("TS");   fp.ts = true; break;
            default: {
                char tmp[16];
                std::snprintf(tmp, sizeof(tmp), "O%u", static_cast<unsigned>(kind));
                add(tmp);
            }
        }
        i += l;
    }
    fp.opts = out;
}

void handle_tcp(Ctx& c, const Addr& from, const uint8_t* tcp, size_t len, const IpMeta& ip) {
    if (len < 20) { ++c.disc.malformed; return; }
    const uint16_t sp = rd16(tcp);
    const uint16_t dp = rd16(tcp + 2);
    if (!our_port(c, dp)) { ++c.disc.wrong_port; return; }
    const size_t hdr_len = static_cast<size_t>(tcp[12] >> 4) * 4u;
    if (hdr_len < 20 || hdr_len > len) { ++c.disc.malformed; return; }
    const uint8_t fl = tcp[13];

    uint32_t serial = 0;
    FwKind kind = FwKind::None;
    if (c.scan == FwScan::Syn) {
        const uint8_t m = fl & 0x16;
        if (m == 0x12)      kind = FwKind::Reached;
        else if (m == 0x14) kind = FwKind::Reset;
        else if (m == 0x04) {
            size_t ti = 0;
            if (c.sport_mode == FwSport::PerTrack) ti = c.lport_track[dp];
            else ti = c.port_track[sp];
            if (ti == 0) { ++c.disc.wrong_port; return; }
            note_bare_rst(c, ti, from, ip.ttl, rd16(tcp + 14));
            return;
        } else { ++c.disc.bad_flags; return; }
        serial = rd32(tcp + 8) - 1u - c.seq_base;
    } else {
        if ((fl & 0x06) != 0x04) { ++c.disc.bad_flags; return; }
        kind = FwKind::Reset;
        serial = rd32(tcp + 4) - c.seq_base;
    }
    if (serial >= c.probes.size()) { ++c.disc.bad_serial; return; }
    const uint32_t ti = c.probes[serial].track;
    if (ti == 0) { ++c.disc.track_mismatch; return; }
    const Track& t = c.tracks[ti];
    if (dp != t.lport) { ++c.disc.track_mismatch; return; }

    Reply r;
    r.kind = kind;
    r.from = from;
    r.other_source = from != c.target;
    r.fp.valid     = true;
    r.fp.ip_ttl    = ip.ttl;
    r.fp.ip_id     = ip.id;
    r.fp.df        = ip.df;
    r.fp.window    = rd16(tcp + 14);
    r.fp.tcp_flags = fl;
    r.fp.port_rewritten = sp != t.dport;
    parse_tcp_opts(tcp, hdr_len, r.fp);
    resolve(c, serial, r);
}

void handle_udp(Ctx& c, const Addr& from, const uint8_t* udp, size_t len, const IpMeta& ip) {
    if (len < 8) { ++c.disc.malformed; return; }
    const uint16_t sp = rd16(udp);
    const uint16_t dp = rd16(udp + 2);
    if (!our_port(c, dp)) { ++c.disc.wrong_port; return; }
    const size_t ulen = rd16(udp + 4);
    if (ulen < 8 || ulen > len) { ++c.disc.malformed; return; }
    size_t ti = c.sport_mode == FwSport::PerTrack ? c.lport_track[dp] : c.port_track[sp];
    if (ti == 0 || ti >= c.tracks.size()) { ++c.disc.wrong_port; return; }
    Track& t = c.tracks[ti];
    if (sp != t.dport || dp != t.lport) { ++c.disc.track_mismatch; return; }

    if (t.sent_total == 0) { ++c.disc.bad_serial; return; }
    ++c.replies;
    if (t.data_replies++ == 0) {
        t.data_from = from;
        t.data_fp.valid  = true;
        t.data_fp.ip_ttl = ip.ttl;
        t.data_fp.ip_id  = ip.id;
        t.data_fp.df     = ip.df;
        t.data_fp.port_rewritten = false;
    }
}

void parse_ext(const uint8_t* ext, size_t n, std::vector<uint32_t>& mpls) {
    if (n < 8 || (ext[0] >> 4) != 2) return;
    if (rd16(ext + 2) != 0 && csum_fold(csum_add(0, ext, n)) != 0) return;
    size_t o = 4;
    while (o + 4 <= n) {
        const size_t ol = rd16(ext + o);
        if (ol < 4 || o + ol > n) break;
        if (ext[o + 2] == 1 && ext[o + 3] == 1) {
            for (size_t k = o + 4; k + 4 <= o + ol && mpls.size() < kMaxMpls; k += 4)
                mpls.push_back(rd32(ext + k));
        }
        o += ol;
    }
}

struct Inner {
    uint8_t        proto = 0;
    const uint8_t* l4 = nullptr;
    size_t         l4len = 0;
    size_t         total = 0;
    int            tos = 0, ttl = 0, id = -1, df = -1;
    Addr           src, dst;
};

bool parse_inner(bool v6, const uint8_t* p, size_t n, Inner& o) {
    o.src.v6 = o.dst.v6 = v6;
    if (!v6) {
        if (n < 20 || (p[0] >> 4) != 4) return false;
        const size_t ihl = static_cast<size_t>(p[0] & 0x0F) * 4;
        if (ihl < 20 || n < ihl + 8) return false;
        o.proto = p[9];
        o.tos   = p[1];
        o.ttl   = p[8];
        o.id    = rd16(p + 4);
        o.df    = (p[6] & 0x40) ? 1 : 0;
        std::memcpy(o.src.b.data(), p + 12, 4);
        std::memcpy(o.dst.b.data(), p + 16, 4);
        o.l4 = p + ihl;
        o.l4len = n - ihl;
        o.total = n;
        return true;
    }
    if (n < 48 || (p[0] >> 4) != 6) return false;
    o.proto = p[6];
    o.tos   = static_cast<int>((rd32(p) >> 20) & 0xFF);
    o.ttl   = p[7];
    o.id    = -1;
    o.df    = -1;
    std::memcpy(o.src.b.data(), p + 8, 16);
    std::memcpy(o.dst.b.data(), p + 24, 16);
    o.l4 = p + 40;
    o.l4len = n - 40;
    o.total = n;
    return true;
}

void handle_icmp_error(Ctx& c, int type, int code, const Addr& replier, const IpMeta& om,
                       const uint8_t* icmp, size_t len) {
    if (len < 8 + 20) { ++c.disc.malformed; return; }

    size_t inner_len = len - 8;
    const uint8_t* ext = nullptr;
    size_t ext_len = 0;
    const bool has_len_field = c.v6 ? (type == 1 || type == 3) : (type == 3 || type == 11 || type == 12);
    const size_t len_field = c.v6 ? icmp[4] : icmp[5];
    if (has_len_field && len_field != 0) {
        const size_t il = len_field * (c.v6 ? 8u : 4u);
        if (il >= 20 && 8 + il <= len) {
            inner_len = il;
            ext = icmp + 8 + il;
            ext_len = len - 8 - il;
        }
    }

    Inner in;
    if (!parse_inner(c.v6, icmp + 8, inner_len, in)) { ++c.disc.malformed; return; }

    size_t serial = 0;
    bool weak = false;
    FwQuoteInfo q;
    q.present = true;
    q.l4_quoted = static_cast<int>(in.l4len);

    if (in.proto == 6 && c.scan != FwScan::Udp) {
        const uint16_t sp = rd16(in.l4);
        const uint16_t dp = rd16(in.l4 + 2);
        const uint32_t s = rd32(in.l4 + 4) - c.seq_base;
        if (s < c.probes.size() && c.probes[s].track != 0) {
            serial = s;
        } else {

            bool ok = false;
            if (!c.v6 && in.id >= 1 && c.probes.size() <= 65535) {
                const size_t cand = static_cast<size_t>(in.id) - 1;
                if (cand < c.probes.size() && c.probes[cand].track != 0) {
                    const Track& tc = c.tracks[c.probes[cand].track];
                    if (sp == tc.lport && dp == tc.dport && in.dst == c.target && in.src == c.local) {
                        serial = cand;
                        weak = true;
                        q.seq_changed = true;
                        ok = true;
                    }
                }
            }
            if (!ok) {
                if (our_port(c, sp)) ++c.disc.bad_serial; else ++c.disc.wrong_port;
                return;
            }
        }
        const Track& t = c.tracks[c.probes[serial].track];
        q.sport_changed = sp != t.lport;
        q.dport_changed = dp != t.dport;
        if (in.l4len >= 16) q.win_changed = rd16(in.l4 + 14) != kProbeWindow;
        if (c.scan == FwScan::Syn) {
            q.full_tcp = in.l4len >= kTcpSynLen;
            if (q.full_tcp) q.opts_changed = std::memcmp(in.l4 + 20, kSynOpts, sizeof(kSynOpts)) != 0;
        } else {
            q.full_tcp = in.l4len >= kTcpAckLen;
        }
    } else if (in.proto == 17 && c.scan == FwScan::Udp) {
        const uint16_t sp = rd16(in.l4);
        const uint16_t dp = rd16(in.l4 + 2);
        size_t s = c.probes.size();
        if (!c.v6) {
            s = static_cast<size_t>((static_cast<uint32_t>(in.id) ^ c.udp_key) - 1u);
        } else if (in.l4len >= 12) {
            s = static_cast<size_t>(rd32(in.l4 + 8) - c.seq_base);
        }
        if (s >= c.probes.size() || c.probes[s].track == 0) {
            if (our_port(c, sp)) ++c.disc.bad_serial; else ++c.disc.wrong_port;
            return;
        }
        serial = s;
        const Track& t = c.tracks[c.probes[serial].track];
        if (t.icmp) { ++c.disc.track_mismatch; return; }
        q.sport_changed = sp != t.lport;
        q.dport_changed = dp != t.dport;

        if (!c.v6 && (q.sport_changed || q.dport_changed || in.dst != c.target || in.src != c.local)) {
            ++c.disc.inner_mismatch;
            return;
        }
    } else if (in.proto == (c.v6 ? 58 : 1)) {
        if (in.l4[0] != (c.v6 ? 128 : 8) || rd16(in.l4 + 4) != c.icmp_id) { ++c.disc.wrong_port; return; }
        const uint16_t off = static_cast<uint16_t>(rd16(in.l4 + 6) - c.icmp_base);
        if (off >= c.icmp_map.size()) { ++c.disc.bad_serial; return; }
        serial = c.icmp_map[off];
        if (c.probes[serial].track != 0) { ++c.disc.track_mismatch; return; }

        if (in.dst != c.target) { ++c.disc.inner_mismatch; return; }
    } else {
        ++c.disc.wrong_port;
        return;
    }

    q.src_changed = in.src != c.local;
    q.dst_changed = in.dst != c.target;
    q.tos_changed = in.tos != 0;
    if (!c.v6) {
        q.df_changed = in.df != 1;
    }
    if (q.src_changed || q.dst_changed || q.sport_changed || q.dport_changed) weak = true;

    Reply r;
    r.from = replier;
    r.code = code;
    r.fp.valid  = true;
    r.fp.ip_ttl = om.ttl;
    r.fp.ip_id  = om.id;
    r.fp.df     = om.df;

    if (!c.v6) {
        switch (type) {
            case 11: if (code != 0) { ++c.disc.bad_flags; return; } r.kind = FwKind::TimeExceeded; break;
            case 3:
                if (code == 4) { r.kind = FwKind::TooBig; r.mtu = rd16(icmp + 6); }
                else if (c.scan == FwScan::Udp && code == 3 && replier == c.target) r.kind = FwKind::Reset;
                else r.kind = reject_kind4(code);
                break;
            case 12: r.kind = FwKind::ParamProblem; r.ptr = icmp[4]; break;
            case 5:
                if (len < 8) { ++c.disc.malformed; return; }
                {
                    char buf[INET_ADDRSTRLEN] = {0};
                    if (::inet_ntop(AF_INET, icmp + 4, buf, sizeof(buf))) r.redirect_gw = buf;
                }
                r.kind = FwKind::None;
                break;
            default: ++c.disc.bad_flags; return;
        }
    } else {
        switch (type) {
            case 3: if (code != 0) { ++c.disc.bad_flags; return; } r.kind = FwKind::TimeExceeded; break;
            case 1:
                if (c.scan == FwScan::Udp && code == 4 && replier == c.target) r.kind = FwKind::Reset;
                else r.kind = reject_kind6(code);
                break;
            case 2: r.kind = FwKind::TooBig; r.mtu = static_cast<int>(rd32(icmp + 4) & 0x7FFFFFFFu); break;
            case 4: r.kind = FwKind::ParamProblem; r.ptr = static_cast<int>(rd32(icmp + 4) & 0x7FFFFFFFu); break;
            default: ++c.disc.bad_flags; return;
        }
    }

    if (ext) parse_ext(ext, ext_len, r.mpls);

    if (r.kind == FwKind::TimeExceeded && r.mpls.empty()) {
        q.quoted_ttl = in.ttl;
        q.ttl_mangled = in.ttl > 1;
    }
    q.weak_match = weak;
    r.quote = q;
    r.fp.valid = true;

    if (type == 5 && !c.v6) {
        note_redirect(c, serial, r);
        return;
    }
    resolve(c, serial, r);
}

void handle_echo(Ctx& c, const Addr& replier, const IpMeta& om, const uint8_t* l4, size_t len) {
    if (len < 8) { ++c.disc.malformed; return; }
    if (rd16(l4 + 4) != c.icmp_id) { ++c.disc.wrong_port; return; }
    const uint16_t seq = rd16(l4 + 6);
    const uint16_t off = static_cast<uint16_t>(seq - c.icmp_base);
    if (off >= c.icmp_map.size()) { ++c.disc.bad_serial; return; }
    const uint32_t serial = c.icmp_map[off];
    if (c.probes[serial].track != 0) { ++c.disc.track_mismatch; return; }

    bool weak = false;
    if (len >= 8 + kPayload) {
        bool ok = rd16(l4 + 8) == static_cast<uint16_t>(~seq);
        for (size_t i = 2; ok && i < kPayload; ++i) ok = l4[8 + i] == static_cast<uint8_t>(0x20 + i);
        if (!ok) { ++c.disc.bad_payload; return; }
    } else {
        weak = true;
    }
    Reply r;
    r.kind = FwKind::Reached;
    r.from = replier;
    r.other_source = replier != c.target;
    r.fp.valid  = true;
    r.fp.ip_ttl = om.ttl;
    r.fp.ip_id  = om.id;
    r.fp.df     = om.df;
    r.quote.weak_match = weak;
    resolve(c, serial, r);
}

void drain(Ctx& c, int fd, bool tcp_sock) {
    alignas(8) uint8_t buf[2048];
    alignas(cmsghdr) uint8_t ctl[128];
    int consecutive_errors = 0;
    for (int i = 0; i < kDrainBudget; ++i) {
        sockaddr_in6 from{};
        iovec iov{buf, sizeof(buf)};
        msghdr msg{};
        msg.msg_name       = &from;
        msg.msg_namelen    = sizeof(from);
        msg.msg_iov        = &iov;
        msg.msg_iovlen     = 1;
        msg.msg_control    = ctl;
        msg.msg_controllen = sizeof(ctl);
        const ssize_t n = ::recvmsg(fd, &msg, 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            if (errno == EINTR) continue;
            ++c.disc.recv_errors;
            if (++consecutive_errors >= 8) return;
            continue;
        }
        consecutive_errors = 0;
        if (msg.msg_flags & MSG_TRUNC) { ++c.disc.truncated; continue; }

        const uint8_t* l4 = buf;
        size_t len = static_cast<size_t>(n);
        Addr replier;
        replier.v6 = c.v6;
        IpMeta meta;
        if (!c.v6) {
            if (len < 20 || (buf[0] >> 4) != 4) { ++c.disc.malformed; continue; }
            const size_t ihl = static_cast<size_t>(buf[0] & 0x0F) * 4;
            if (ihl < 20 || len < ihl + 8) { ++c.disc.malformed; continue; }
            if (buf[9] != (tcp_sock ? c.rx_proto : 1)) { ++c.disc.malformed; continue; }
            const size_t tot = rd16(buf + 2);
            if (tot >= ihl + 8 && tot < len) len = tot;
            std::memcpy(replier.b.data(), buf + 12, 4);
            meta.ttl = buf[8];
            meta.id  = rd16(buf + 4);
            meta.df  = (buf[6] & 0x40) ? 1 : 0;
            l4  += ihl;
            len -= ihl;
        } else {
            if (len < 8 || from.sin6_family != AF_INET6) { ++c.disc.malformed; continue; }
            std::memcpy(replier.b.data(), &from.sin6_addr, 16);
            for (cmsghdr* h = CMSG_FIRSTHDR(&msg); h; h = CMSG_NXTHDR(&msg, h)) {
                if (h->cmsg_level == IPPROTO_IPV6 && h->cmsg_type == IPV6_HOPLIMIT) {
                    int v = 0;
                    std::memcpy(&v, CMSG_DATA(h), sizeof(v));
                    meta.ttl = v;
                }
            }
        }
        if (tcp_sock) {

            if (c.scan == FwScan::Udp) handle_udp(c, replier, l4, len, meta);
            else handle_tcp(c, replier, l4, len, meta);
            continue;
        }
        if (len < 8) { ++c.disc.malformed; continue; }
        if (!c.v6 && csum_fold(csum_add(0, l4, len)) != 0) { ++c.disc.bad_checksum; continue; }
        const int type = l4[0];
        const int code = l4[1];
        if (type == (c.v6 ? 129 : 0)) {
            handle_echo(c, replier, meta, l4, len);
        } else if (c.v6 ? (type >= 1 && type <= 4) : (type == 3 || type == 5 || type == 11 || type == 12)) {
            handle_icmp_error(c, type, code, replier, meta, l4, len);
        } else {
            ++c.disc.bad_flags;
        }
    }
}

void pump(Ctx& c, Clock::time_point deadline, long first_pending = -1, double wait_limit_ms = -1.0) {
    pollfd fds[2] = {{c.tcp.fd, POLLIN, 0}, {c.icmp.fd, POLLIN, 0}};
    size_t cursor = first_pending >= 0 ? static_cast<size_t>(first_pending) : 0;
    while (!terminate_flag.load()) {
        if (first_pending >= 0) {
            const auto now = Clock::now();

            while (cursor < c.probes.size()) {
                const Probe& p = c.probes[cursor];
                const bool skip = p.done || p.ttl > c.tracks[p.track].limit ||
                                  (wait_limit_ms > 0 && ms_between(now, p.sent) >= wait_limit_ms);
                if (!skip) break;
                ++cursor;
            }
            if (cursor >= c.probes.size()) return;
        }
        const auto left = std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - Clock::now()).count();
        const long long ns = std::clamp<long long>(left, 0, 100'000'000LL);
        timespec ts{0, static_cast<long>(ns)};
        fds[0].revents = fds[1].revents = 0;
        const int pr = ::ppoll(fds, 2, &ts, nullptr);
        if (pr < 0 && errno != EINTR) return;
        if (pr > 0) {
            for (auto& f : fds) {
                if (f.revents & (POLLERR | POLLNVAL)) {
                    int e = 0;
                    socklen_t l = sizeof(e);
                    ::getsockopt(f.fd, SOL_SOCKET, SO_ERROR, &e, &l);
                }
            }
            if (fds[0].revents & (POLLIN | POLLERR)) drain(c, c.tcp.fd, true);
            if (fds[1].revents & (POLLIN | POLLERR)) drain(c, c.icmp.fd, false);
        }
        if (left <= 0) return;
    }
}

bool open_raw(Fd& f, int family, int proto, const char* what, std::string& err) {
    const int fd = ::socket(family, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, proto);
    if (fd < 0) {
        const int e = errno;
        err = std::string("cannot open raw ") + what + " socket: " + std::strerror(e);
        if (e == EPERM || e == EACCES) err += " (root or CAP_NET_RAW required)";
        return false;
    }
    f.fd = fd;
    track_raw_socket(fd);
    if (!bind_socket_to_iface(fd)) {
        err = std::string("--interface: SO_BINDTODEVICE failed on ") + what + " socket: " +
              std::strerror(errno);
        return false;
    }
    return true;
}

void attach_port_filter(int fd, uint16_t lo, uint16_t hi) {
    sock_filter code[] = {
        BPF_STMT(BPF_LDX | BPF_B | BPF_MSH, 0),
        BPF_STMT(BPF_LD | BPF_H | BPF_IND, 2),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo, 0, 2),
        BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, hi, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, 0xFFFFFFFFu),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    sock_fprog prog{};
    prog.len = static_cast<unsigned short>(sizeof(code) / sizeof(code[0]));
    prog.filter = code;
    ::setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog));
}

bool open_sockets(Ctx& c, std::string& err) {
    const int fam = c.v6 ? AF_INET6 : AF_INET;
    if (!open_raw(c.send, fam, IPPROTO_RAW, "send", err)) return false;
    if (c.v6) {
        const int one = 1;
        if (::setsockopt(c.send.fd, IPPROTO_IPV6, IPV6_HDRINCL, &one, sizeof(one)) < 0) {
            err = std::string("IPV6_HDRINCL failed: ") + std::strerror(errno);
            return false;
        }
    }

    if (!open_raw(c.tcp, fam, c.rx_proto == 17 ? IPPROTO_UDP : IPPROTO_TCP,
                  c.rx_proto == 17 ? "udp receive" : "tcp receive", err)) return false;
    if (!open_raw(c.icmp, fam, c.v6 ? static_cast<int>(IPPROTO_ICMPV6) : static_cast<int>(IPPROTO_ICMP), "icmp receive", err))
        return false;
    if (c.v6) {
        const int on = 1;
        ::setsockopt(c.tcp.fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof(on));
        ::setsockopt(c.icmp.fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof(on));
    } else {
        uint16_t lo = 65535, hi = 0;
        for (size_t i = 1; i < c.tracks.size(); ++i) {
            lo = std::min(lo, c.tracks[i].lport);
            hi = std::max(hi, c.tracks[i].lport);
        }
        if (lo <= hi) attach_port_filter(c.tcp.fd, lo, hi);
    }
    const int rcvbuf = 1 << 20;
    ::setsockopt(c.tcp.fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    ::setsockopt(c.icmp.fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    if (!c.v6) {

        const uint32_t block = ~((1u << 0) | (1u << 3) | (1u << 5) | (1u << 11) | (1u << 12));
        if (::setsockopt(c.icmp.fd, kSolRaw, kIcmpFilter, &block, sizeof(block)) < 0) {
            err = std::string("ICMP_FILTER failed: ") + std::strerror(errno);
            return false;
        }
    } else {
        icmp6_filter f;
        ICMP6_FILTER_SETBLOCKALL(&f);
        ICMP6_FILTER_SETPASS(1, &f);
        ICMP6_FILTER_SETPASS(2, &f);
        ICMP6_FILTER_SETPASS(3, &f);
        ICMP6_FILTER_SETPASS(4, &f);
        ICMP6_FILTER_SETPASS(129, &f);
        if (::setsockopt(c.icmp.fd, IPPROTO_ICMPV6, ICMP6_FILTER, &f, sizeof(f)) < 0) {
            err = std::string("ICMP6_FILTER failed: ") + std::strerror(errno);
            return false;
        }
    }
    return true;
}

int highest_resolved(const Ctx& c) {
    int hi = 0;
    for (const auto& t : c.tracks)
        for (int ttl = c.max_hops; ttl > hi; --ttl)
            if (t.slots[static_cast<size_t>(ttl)].cell.kind != FwKind::None) { hi = ttl; break; }
    return hi;
}

double adaptive_wait_ms(const Ctx& c, const FirewalkOptions& o) {
    if (!o.adaptive_timeout || c.max_rtt_ms <= 0.0) return -1.0;
    return std::clamp(1.5 * c.max_rtt_ms + 25.0, static_cast<double>(o.min_timeout_ms),
                      static_cast<double>(o.timeout_ms));
}

void sweep(Ctx& c, const FirewalkOptions& o, int rounds) {
    int horizon = c.max_hops;
    for (int r = 0; r < rounds && !terminate_flag.load() && !c.budget_hit; ++r) {
        c.cur_round = r;
        const size_t first = c.probes.size();
        for (size_t ti = 0; ti < c.tracks.size() && !c.budget_hit; ++ti) {
            for (int ttl = c.first_ttl; ttl <= horizon && !terminate_flag.load(); ++ttl) {
                const Track& t = c.tracks[ti];
                if (ttl > t.limit) break;
                if (t.slots[static_cast<size_t>(ttl)].cell.kind != FwKind::None) continue;
                if (send_probe(c, ti, ttl))
                    pump(c, Clock::now() + std::chrono::microseconds(o.pace_us));
                else if (c.budget_hit)
                    break;
            }
        }
        if (c.probes.size() == first) break;
        const double wait = (r == 0) ? -1.0 : adaptive_wait_ms(c, o);
        pump(c, Clock::now() + std::chrono::milliseconds(o.timeout_ms), static_cast<long>(first), wait);
        horizon = std::min(c.max_hops, highest_resolved(c) + kHorizonSlack);
    }
}

const char* proto_sfx(FwScan s) { return s == FwScan::Udp ? "/udp" : "/tcp"; }

std::string track_label(const Ctx& c, const Track& t) {
    return t.icmp ? std::string("ICMP echo") : std::to_string(t.dport) + proto_sfx(c.scan);
}

struct PassIndex {
    std::vector<std::array<uint16_t, 2>> tcp;
    std::vector<uint8_t> icmp;
};

PassIndex build_pass_index(const Ctx& c) {
    PassIndex x;
    x.tcp.assign(static_cast<size_t>(c.max_hops) + 1, std::array<uint16_t, 2>{0, 0});
    x.icmp.assign(static_cast<size_t>(c.max_hops) + 1, 0);
    for (size_t ti = 0; ti < c.tracks.size(); ++ti) {
        const Track& t = c.tracks[ti];
        for (int ttl = 1; ttl <= c.max_hops; ++ttl) {
            if (!passed(t.slots[static_cast<size_t>(ttl)].cell.kind)) continue;
            if (t.icmp) {
                x.icmp[static_cast<size_t>(ttl)] = 1;
            } else {
                auto& a = x.tcp[static_cast<size_t>(ttl)];
                if (a[0] == 0) a[0] = static_cast<uint16_t>(ti);
                else if (a[1] == 0) a[1] = static_cast<uint16_t>(ti);
            }
        }
    }
    return x;
}

struct Boundary {
    int    last_pass  = 0;
    int    proof      = 0;
    size_t proof_track = 0;
};

Boundary find_boundary(const Ctx& c, const PassIndex& idx, size_t ti) {
    Boundary b;
    const Track& t = c.tracks[ti];
    for (int ttl = 1; ttl <= c.max_hops; ++ttl)
        if (t.slots[static_cast<size_t>(ttl)].cell.kind == FwKind::TimeExceeded) b.last_pass = ttl;
    for (int ttl = b.last_pass + 1; ttl <= c.max_hops && b.proof == 0; ++ttl) {

        for (uint16_t a : idx.tcp[static_cast<size_t>(ttl)]) {
            if (a != 0 && a != ti) { b.proof = ttl; b.proof_track = a; break; }
        }
        if (b.proof == 0 && ti != 0 && idx.icmp[static_cast<size_t>(ttl)]) {
            b.proof = ttl;
            b.proof_track = 0;
        }
    }
    return b;
}

int first_with(const Ctx& c, const Track& t, bool (*pred)(FwKind)) {
    for (int ttl = 1; ttl <= c.max_hops; ++ttl)
        if (pred(t.slots[static_cast<size_t>(ttl)].cell.kind)) return ttl;
    return 0;
}

void confirm(Ctx& c, const FirewalkOptions& o) {
    const PassIndex idx = build_pass_index(c);
    std::set<std::pair<size_t, int>> want;
    auto add = [&](size_t ti, int ttl) {
        if (ttl >= c.first_ttl && ttl <= c.max_hops) want.insert({ti, ttl});
    };
    for (size_t ti = 1; ti < c.tracks.size(); ++ti) {
        const Track& t = c.tracks[ti];
        if (t.sent_total == 0) continue;
        if (t.reached_ttl > 0) {

            const int below = t.reached_ttl - 1;
            if (below > 0 && t.slots[static_cast<size_t>(below)].cell.kind == FwKind::None)
                add(ti, below);
            continue;
        }
        int rej = first_with(c, t, rejected);
        if (rej == 0) rej = first_with(c, t, path_problem);
        if (rej > 0) {
            add(ti, rej);
            if (rej > 1) add(ti, rej - 1);
            continue;
        }
        const Boundary b = find_boundary(c, idx, ti);
        if (b.last_pass > 0) add(ti, b.last_pass);
        if (b.last_pass < c.max_hops) add(ti, b.last_pass + 1);
        if (b.proof > 0) {
            add(ti, b.proof);
            add(b.proof_track, b.proof);
        }
    }
    if (want.empty() || c.budget_hit) return;
    std::cerr << "[firewalk] confirming suspected block points (" << want.size() << " hop/probe pairs x "
              << o.confirm_probes << ")..." << std::endl;

    const auto round_len = std::chrono::milliseconds(o.confirm_round_ms);
    const auto gap = std::chrono::duration_cast<std::chrono::microseconds>(round_len) /
                     static_cast<long>(want.size());

    for (const auto& w : want) c.tracks[w.first].limit = std::max(c.tracks[w.first].limit, w.second);
    c.cur_round = kConfirmRound;
    const size_t first = c.probes.size();
    for (int r = 0; r < o.confirm_probes && !terminate_flag.load() && !c.budget_hit; ++r) {
        for (const auto& w : want) {
            if (terminate_flag.load() || c.budget_hit) break;
            if (send_probe(c, w.first, w.second)) pump(c, Clock::now() + gap);
        }
    }
    pump(c, Clock::now() + std::chrono::milliseconds(o.timeout_ms), static_cast<long>(first),
         adaptive_wait_ms(c, o));
}

FwRate classify_rate(const FwCell& c, const std::vector<float>& ans_ms, double& per_s) {
    per_s = 0.0;
    if (c.sent == 0) return FwRate::Unknown;
    if (c.answered == 0) return c.sent >= 2 ? FwRate::Silent : FwRate::Unknown;
    if (c.answered >= c.sent) return FwRate::AnswersAll;
    if (c.first_try_sent > 0 && c.first_try_answers == 0) return FwRate::OnlyOnRetry;
    if (c.sent >= 4 && c.answered * 10 < c.sent * 7) {
        if (ans_ms.size() >= 2) {
            std::vector<double> gaps;
            for (size_t i = 1; i < ans_ms.size(); ++i)
                gaps.push_back(std::max(1.0, static_cast<double>(ans_ms[i] - ans_ms[i - 1])));
            std::sort(gaps.begin(), gaps.end());
            per_s = 1000.0 / gaps[gaps.size() / 2];
        }
        return FwRate::Limited;
    }
    return FwRate::AnswersAll;
}

std::vector<FwCell> export_cells(const Ctx& c, const Track& t) {
    std::vector<FwCell> out(static_cast<size_t>(c.max_hops) + 1);
    for (int ttl = 1; ttl <= c.max_hops; ++ttl) {
        const Slot& s = t.slots[static_cast<size_t>(ttl)];
        FwCell& cell = out[static_cast<size_t>(ttl)];
        cell = s.cell;
        cell.skipped = (t.reached_ttl > 0 && ttl > t.reached_ttl) || cell.sent == 0;
        if (s.n_rtt > 0) {
            cell.rtt_mean = s.rtt_mean;
            cell.rtt_max  = s.rtt_max;
            if (s.n_rtt > 1) cell.rtt_jitter = std::sqrt(s.rtt_m2 / static_cast<double>(s.n_rtt - 1));
        }
        if (cell.sent > 0) {
            const int lost = std::max(0, cell.sent - cell.answered);
            cell.loss_pct = 100.0 * lost / cell.sent;
        }
        cell.rate = classify_rate(cell, s.ans_ms, cell.rate_per_s);
        if (cell.fp.valid && cell.fp.ip_ttl > 0) {
            cell.init_ttl = guess_init_ttl(cell.fp.ip_ttl);
            if (cell.init_ttl > 0) {
                cell.ret_hops = cell.init_ttl - cell.fp.ip_ttl + 1;

                cell.asymmetric = cell.mpls.empty() && cell.kind != FwKind::None &&
                                  std::abs(cell.ret_hops - ttl) > 2;
            }
        }
    }
    return out;
}

using Fin = std::vector<std::vector<FwCell>>;

bool share_ip(const FwCell& a, const FwCell& b) {
    for (const auto& x : a.all_ips)
        if (std::find(b.all_ips.begin(), b.all_ips.end(), x) != b.all_ips.end()) return true;
    return false;
}

void compare_paths(const Ctx& c, const Fin& fin, size_t a, size_t b, int& compared, int& mismatch, int& first_bad) {
    compared = mismatch = first_bad = 0;
    for (int ttl = std::max(1, c.first_ttl); ttl <= c.max_hops; ++ttl) {
        const FwCell& x = fin[a][static_cast<size_t>(ttl)];
        const FwCell& y = fin[b][static_cast<size_t>(ttl)];
        if (x.kind != FwKind::TimeExceeded || y.kind != FwKind::TimeExceeded) continue;
        if (x.all_ips.empty() || y.all_ips.empty()) continue;
        ++compared;
        if (!share_ip(x, y)) {
            ++mismatch;
            if (first_bad == 0) first_bad = ttl;
        }
    }
}

FwConfidence cap_conf(FwConfidence cur, FwConfidence limit) {
    return static_cast<uint8_t>(cur) > static_cast<uint8_t>(limit) ? limit : cur;
}

std::string fmt_ms(double v) {
    std::ostringstream s;
    s << std::fixed << std::setprecision(v < 10 ? 2 : 1) << v;
    return s.str();
}

const char* rate_phrase(FwRate r) {
    switch (r) {
        case FwRate::OnlyOnRetry: return "answers only on a retry";
        case FwRate::Limited:     return "rate-limited (answers only a fraction of the probes)";
        case FwRate::Silent:      return "never answers";
        default:                  return "";
    }
}

void rtt_jump_hint(FwPortResult& r, double before, double after, int hop) {
    if (before > 0 && after >= 3.0 * before && after - before >= 20.0)
        r.hints.push_back("RTT jumps from " + fmt_ms(before) + " ms to " + fmt_ms(after) + " ms at hop " +
                          std::to_string(hop) + " (inspection or a proxy is possible; a long link would look the same)");
}

FwPortResult analyze_port(const Ctx& c, const Fin& fin, const PassIndex& idx, size_t ti) {
    const Track& t = c.tracks[ti];
    const std::vector<FwCell>& tc = fin[ti];
    const std::vector<FwCell>& bc = fin[0];
    FwPortResult r;
    r.port       = t.dport;
    r.control    = t.control;
    r.local_port = t.lport;
    r.cells      = tc;
    const std::string target = addr_str(c.target);
    auto at = [](const std::vector<FwCell>& v, int ttl) -> const FwCell& { return v[static_cast<size_t>(ttl)]; };

    if (t.bare.count > 0) {
        r.bare_rst_count  = t.bare.count;
        r.bare_rst_ip     = addr_str(t.bare.from);
        r.bare_rst_ttl    = t.bare.ttl;
        r.bare_rst_window = t.bare.window;
    }
    compare_paths(c, fin, 0, ti, r.path_compared, r.path_mismatch, r.path_first_mismatch);

    const Boundary b = find_boundary(c, idx, ti);
    r.last_pass_ttl = b.last_pass;
    if (b.last_pass > 0) r.last_pass_ip = at(tc, b.last_pass).ip;

    auto add_rst_hint = [&]() {
        if (r.bare_rst_count > 0) {
            r.hints.push_back("RST without ACK seen " + std::to_string(r.bare_rst_count) + "x from " + r.bare_rst_ip +
                              " (ttl " + std::to_string(r.bare_rst_ttl) + ", window " + std::to_string(r.bare_rst_window) +
                              "): a real stack answers a SYN with RST+ACK, so this is a typical forged reset; "
                              "it cannot be tied to one hop and was not used as a hop answer");
            r.reasons.push_back("a forged-looking bare RST was seen for this port");
        }
    };

    if (c.scan == FwScan::Udp && t.data_replies > 0) {
        r.verdict          = FwVerdict::Open;
        r.confidence       = FwConfidence::Medium;
        r.udp_data_replies = t.data_replies;
        r.reply_fp         = t.data_fp;
        r.reply_ip         = addr_str(t.data_from);
        r.reply_from_other = t.data_from != c.target;
        r.reasons.push_back("UDP replies carry no token that proves they answer our probe");
        if (r.reply_from_other) {
            r.hints.push_back("answered from a different address (" + r.reply_ip + ") than the target (" + target +
                              "): NAT/DNAT, a proxy or an anycast front-end");
            r.reasons.push_back("the reply did not come from the target's own address");
        }
        return r;
    }

    if (t.reached_ttl > 0) {
        r.reached_ttl = t.reached_ttl;
        const FwCell& rc = at(tc, t.reached_ttl);
        if (c.scan == FwScan::Ack) r.verdict = FwVerdict::Unfiltered;
        else r.verdict = rc.kind == FwKind::Reached ? FwVerdict::Open : FwVerdict::Closed;
        r.reply_ip = rc.ip;
        r.reply_from_other = rc.ip != target || rc.other_source_replies > 0;

        for (int ttl = t.reached_ttl; ttl <= c.max_hops; ++ttl)
            if (at(bc, ttl).kind == FwKind::TimeExceeded) r.intercepted = true;
        r.confidence = FwConfidence::High;
        if (r.intercepted) {
            r.confidence = FwConfidence::Low;
            r.interceptor_hop = t.reached_ttl;
            if (at(bc, t.reached_ttl).kind == FwKind::TimeExceeded) r.interceptor_router = at(bc, t.reached_ttl).ip;
            r.reasons.push_back("a router answers the baseline at this distance or beyond, so the target is farther away");
        }
        if (r.reply_from_other) {
            r.hints.push_back("answered from a different address (" + rc.ip + ") than the target (" + target +
                              "): NAT/DNAT, a proxy or an anycast front-end");
            r.confidence = cap_conf(r.confidence, FwConfidence::Medium);
            r.reasons.push_back("the reply did not come from the target's own address");
        }
        if (rc.fp.port_rewritten) {
            r.hints.push_back("reply carried a different source port than the port probed (port rewriting)");
            r.confidence = cap_conf(r.confidence, FwConfidence::Medium);
        }

        if (c.tracks[0].reached_ttl > 0) {
            const FwCell& ec = at(bc, c.tracks[0].reached_ttl);
            if (rc.ret_hops > 0 && ec.ret_hops > 0 && std::abs(rc.ret_hops - ec.ret_hops) > 2) {
                r.hints.push_back("reply TTL " + std::to_string(rc.fp.ip_ttl) + " implies about " + std::to_string(rc.ret_hops) +
                                  " return hops, the echo reply implies " + std::to_string(ec.ret_hops) +
                                  ": a different device may be answering this port (forged RST / proxy)");
                r.confidence = cap_conf(r.confidence, FwConfidence::Medium);
                r.reasons.push_back("reply distance differs from the target's echo reply");
            }
            if (rc.kind == FwKind::Reached && ec.rtt_ms > 0 && rc.rtt_ms >= 0 &&
                rc.rtt_ms < 0.4 * ec.rtt_ms && ec.rtt_ms - rc.rtt_ms >= 3.0) {
                r.hints.push_back("SYN-ACK came back in " + fmt_ms(rc.rtt_ms) + " ms but the echo reply took " +
                                  fmt_ms(ec.rtt_ms) + " ms: a SYN proxy, CDN or load balancer is likely answering");
                r.confidence = cap_conf(r.confidence, FwConfidence::Medium);
                r.reasons.push_back("SYN-ACK much faster than the target's echo reply");
            }
        }

        for (int ttl = t.reached_ttl - 1; ttl >= 1; --ttl) {
            const FwCell& pc = at(tc, ttl);
            if (pc.kind == FwKind::TimeExceeded && pc.rtt_ms > 0) { rtt_jump_hint(r, pc.rtt_ms, rc.rtt_ms, t.reached_ttl); break; }
        }
        if (rc.quote.weak_match) r.reasons.push_back("matched with weaker evidence than the sequence number");
        if (r.path_mismatch > 0 && r.intercepted)
            r.reasons.push_back("ICMP baseline and TCP took different routers at hop " + std::to_string(r.path_first_mismatch));
        add_rst_hint();
        if (r.bare_rst_count > 0) r.confidence = cap_conf(r.confidence, FwConfidence::Medium);
        return r;
    }
    if (t.sent_total == 0 && t.send_failed > 0) {
        r.verdict = FwVerdict::LocalError;
        r.confidence = FwConfidence::High;
        return r;
    }

    int rej = first_with(c, t, rejected);
    int pp  = first_with(c, t, path_problem);
    if (rej > 0 || pp > 0) {
        const bool is_rej = rej > 0 && (pp == 0 || rej <= pp);
        const int  ttl = is_rej ? rej : pp;
        const FwCell& rc = at(tc, ttl);
        r.verdict     = !is_rej ? FwVerdict::PathProblem
                                : (rc.kind == FwKind::AdminProhibited ? FwVerdict::Rejected : FwVerdict::Unreachable);
        r.reject_ttl  = ttl;
        r.reject_ip   = rc.ip;
        r.reject_code = rc.icmp_code;
        r.reject_kind = rc.kind;
        r.reject_mtu  = rc.pmtu;
        r.destination_side = rc.ip == target;
        for (int h = 1; h <= ttl && r.reject_hop == 0; ++h)
            for (const auto& k : fin)
                if (at(k, h).kind == FwKind::TimeExceeded && at(k, h).ip == rc.ip) { r.reject_hop = h; break; }
        r.confidence = (r.reject_hop > 0 || r.destination_side) ? FwConfidence::High : FwConfidence::Medium;
        if (r.reject_hop == 0 && !r.destination_side)
            r.reasons.push_back("the rejecting device never appeared as a hop (it may use another interface)");
        if (rc.quote.weak_match) {
            r.confidence = cap_conf(r.confidence, FwConfidence::Medium);
            r.reasons.push_back("the quoted packet matched only through weaker evidence (IP-ID or rewritten identity)");
        }
        if (rc.asymmetric) r.reasons.push_back("return path of the rejecting device looks asymmetric");
        if (rc.rate == FwRate::Limited || rc.rate == FwRate::OnlyOnRetry)
            r.reasons.push_back("the rejecting hop is rate-limited, so some probes went unanswered");
        add_rst_hint();
        return r;
    }

    if (b.proof == 0) {
        r.verdict = FwVerdict::Inconclusive;
        r.confidence = FwConfidence::None;
        add_rst_hint();
        return r;
    }

    const Track& proof = c.tracks[b.proof_track];
    const FwCell& pc = at(fin[b.proof_track], b.proof);
    r.verdict           = FwVerdict::Dropped;
    r.proof_ttl         = b.proof;
    r.proof_ip          = pc.ip;
    r.proof_by          = track_label(c, proof);
    r.proof_is_tcp      = !proof.icmp;
    r.proof_sent        = pc.sent;
    r.proof_answered    = pc.answered;
    r.own_sent_at_proof = at(tc, b.proof).sent;
    r.destination_side  = pc.ip == target;

    const bool tight  = b.proof == b.last_pass + 1;
    const bool steady = pc.sent > 0 && pc.answered * 2 >= pc.sent && r.own_sent_at_proof >= 3;
    if (!steady || b.last_pass == 0)       r.confidence = FwConfidence::Low;
    else if (tight && r.proof_is_tcp)      r.confidence = FwConfidence::High;
    else                                   r.confidence = FwConfidence::Medium;

    if (b.last_pass == 0) r.reasons.push_back("no router ever answered this port");
    if (!tight)
        r.reasons.push_back("hops " + std::to_string(b.last_pass + 1) + "-" + std::to_string(b.proof - 1) +
                            " gave no reply, so the block cannot be narrowed to one link");
    if (!r.proof_is_tcp) r.reasons.push_back("the proof came from ICMP only (ICMP and TCP may be routed differently)");
    if (pc.sent > 0 && pc.answered * 2 < pc.sent)
        r.reasons.push_back("the proof hop answered only " + std::to_string(pc.answered) + "/" + std::to_string(pc.sent));
    if (r.own_sent_at_proof < 3)
        r.reasons.push_back("fewer than 3 probes of this port reached the proof hop (" + std::to_string(r.own_sent_at_proof) + ")");
    if (c.scan == FwScan::Udp) {

        r.confidence = cap_conf(r.confidence, FwConfidence::Medium);
        r.reasons.push_back("UDP silence also fits an open port whose service ignores the probe");
    }

    auto rate_check = [&](const FwCell& x, int hop, const char* what) {
        if (x.rate == FwRate::Limited || x.rate == FwRate::OnlyOnRetry) {
            std::string s = std::string(what) + " at hop " + std::to_string(hop) + " " + rate_phrase(x.rate);
            if (x.rate == FwRate::Limited && x.rate_per_s > 0) s += " (about " + fmt_ms(x.rate_per_s) + " replies/s)";
            r.reasons.push_back(s);
            r.confidence = cap_conf(r.confidence, FwConfidence::Medium);
        }
    };
    rate_check(pc, b.proof, "the proof hop");
    if (b.last_pass + 1 <= c.max_hops) {
        const FwCell& nx = at(bc, b.last_pass + 1);
        if (nx.kind == FwKind::TimeExceeded) rate_check(nx, b.last_pass + 1, "the hop behind the last reply (baseline)");
    }
    if (b.last_pass > 0) rate_check(at(tc, b.last_pass), b.last_pass, "the last answering hop");

    if (r.path_mismatch > 0) {
        r.confidence = cap_conf(r.confidence, FwConfidence::Medium);
        r.reasons.push_back("ICMP baseline and this port's TCP probes took different routers at hop " +
                            std::to_string(r.path_first_mismatch) + " (ECMP or separate routing)");
    }
    if (r.proof_is_tcp) {
        int cmp = 0, mis = 0, bad = 0;
        compare_paths(c, fin, ti, b.proof_track, cmp, mis, bad);
        if (mis > 0) {
            r.confidence = cap_conf(r.confidence, FwConfidence::Medium);
            r.reasons.push_back("the proving control port took a different route at hop " + std::to_string(bad));
        }
    }

    if (b.last_pass > 0 && at(tc, b.last_pass).asymmetric) {
        r.confidence = cap_conf(r.confidence, FwConfidence::Medium);
        r.reasons.push_back("hop " + std::to_string(b.last_pass) + " has an asymmetric return path (reply TTL implies " +
                            std::to_string(at(tc, b.last_pass).ret_hops) + " hops back)");
    }
    if (pc.asymmetric) {
        r.confidence = cap_conf(r.confidence, FwConfidence::Medium);
        r.reasons.push_back("the proof hop has an asymmetric return path (reply TTL implies " +
                            std::to_string(pc.ret_hops) + " hops back)");
    }
    if (b.last_pass > 0 && pc.rtt_ms > 0 && at(tc, b.last_pass).rtt_ms > 0)
        rtt_jump_hint(r, at(tc, b.last_pass).rtt_ms, pc.rtt_ms, b.proof);
    if (!at(tc, std::max(1, b.last_pass)).mpls.empty() || !pc.mpls.empty())
        r.reasons.push_back("an MPLS tunnel is on the path; hops inside it can look silent");
    add_rst_hint();
    return r;
}

void cross_check_fingerprints(FwTargetResult& res) {
    const FwVerdict groups[] = {FwVerdict::Open, FwVerdict::Closed, FwVerdict::Unfiltered};
    for (FwVerdict g : groups) {
        std::vector<size_t> members;
        for (size_t i = 0; i < res.ports.size(); ++i) {
            const FwPortResult& p = res.ports[i];
            if (p.verdict != g || p.reached_ttl <= 0) continue;
            const FwCell& rc = p.cells[static_cast<size_t>(p.reached_ttl)];
            if (rc.fp.valid && rc.fp.window >= 0) members.push_back(i);
        }
        if (members.size() < 3) continue;
        auto key_of = [&](size_t i) {
            const FwCell& rc = res.ports[i].cells[static_cast<size_t>(res.ports[i].reached_ttl)];
            return std::to_string(rc.fp.window) + "|" + rc.fp.opts + "|" + std::to_string(rc.fp.mss) + "|" +
                   std::to_string(rc.fp.wscale);
        };
        std::map<std::string, int> count;
        for (size_t i : members) ++count[key_of(i)];
        std::string best;
        int best_n = 0;
        for (const auto& kv : count) if (kv.second > best_n) { best = kv.first; best_n = kv.second; }
        std::vector<int> ttls;
        for (size_t i : members) ttls.push_back(res.ports[i].cells[static_cast<size_t>(res.ports[i].reached_ttl)].fp.ip_ttl);
        std::sort(ttls.begin(), ttls.end());
        const int med_ttl = ttls[ttls.size() / 2];
        for (size_t i : members) {
            FwPortResult& p = res.ports[i];
            const FwCell& rc = p.cells[static_cast<size_t>(p.reached_ttl)];
            const bool fp_off  = best_n * 2 > static_cast<int>(members.size()) && key_of(i) != best;
            const bool ttl_off = rc.fp.ip_ttl > 0 && med_ttl > 0 && std::abs(rc.fp.ip_ttl - med_ttl) > 2;
            if (!fp_off && !ttl_off) continue;
            std::string s = "answer differs from the other " + std::string(g == FwVerdict::Open ? "open" : "closed/unfiltered") +
                            " ports (";
            if (fp_off) s += "window " + std::to_string(rc.fp.window) + ", options " + (rc.fp.opts.empty() ? "none" : rc.fp.opts);
            if (fp_off && ttl_off) s += "; ";
            if (ttl_off) s += "ttl " + std::to_string(rc.fp.ip_ttl) + " vs " + std::to_string(med_ttl);
            s += "): a different device or proxy may be answering this port";
            p.hints.push_back(s);
            p.reasons.push_back("reply fingerprint differs from the target's other ports");
            p.confidence = cap_conf(p.confidence, FwConfidence::Medium);
        }
    }
}

std::map<std::string, std::string> resolve_names(const std::set<std::string>& ips) {
    std::map<std::string, std::string> names;
    std::vector<std::string> v;
    for (const auto& ip : ips) {
        if (v.size() >= kMaxNames) break;
        v.push_back(ip);
    }
    if (v.empty() || terminate_flag.load()) return names;
    std::unordered_map<std::string, std::string> out;
    reverse_dns_lookup_batch(v, out, 2000, 2, 32);
    for (const auto& kv : out) {
        if (kv.second.empty() || ips.find(kv.first) == ips.end()) continue;
        const std::string n = clean_name(kv.second);
        if (!n.empty()) names[kv.first] = n;
    }
    return names;
}

int hop_of(const FwTargetResult& r, const std::string& ip) {
    if (ip.empty()) return 0;
    auto has = [&](const FwCell& c) {
        return std::find(c.all_ips.begin(), c.all_ips.end(), ip) != c.all_ips.end();
    };
    for (int ttl = std::max(1, r.first_ttl); ttl <= r.max_hops; ++ttl) {
        const size_t i = static_cast<size_t>(ttl);
        if (has(r.baseline[i])) return ttl;
        for (const auto& p : r.ports)
            if (has(p.cells[i])) return ttl;
    }
    return 0;
}

void pick_gateway(FwTargetResult& res, const std::string& given) {
    FwGateway& g = res.gateway;
    if (!given.empty()) {
        g.requested = true;
        g.ip  = given;
        g.hop = hop_of(res, given);
        g.reason = g.hop ? "given with --fw-gateway"
                         : "given with --fw-gateway, but it never answered on the path";
        return;
    }
    std::map<std::string, int> votes;
    int filtered = 0;
    for (const auto& p : res.ports) {
        if (p.verdict == FwVerdict::Dropped && !p.last_pass_ip.empty()) {
            ++votes[p.last_pass_ip];
            ++filtered;
        } else if (p.verdict == FwVerdict::Rejected && !p.destination_side && !p.reject_ip.empty()) {
            ++votes[p.reject_ip];
            ++filtered;
        }
    }
    if (!votes.empty()) {
        std::string best;
        int best_n = 0, best_hop = 0;
        for (const auto& kv : votes) {
            const int h = hop_of(res, kv.first);
            const bool better = kv.second > best_n ||
                (kv.second == best_n && h != 0 && (best_hop == 0 || h < best_hop));
            if (better) { best = kv.first; best_n = kv.second; best_hop = h; }
        }
        g.ip  = best;
        g.hop = best_hop;
        g.reason = "auto: " + std::to_string(best_n) + " of " + std::to_string(filtered) +
                   " filtered port(s) stop at this device";
        return;
    }
    if (res.baseline_dest_ttl > 1) {
        for (int ttl = res.baseline_dest_ttl - 1; ttl >= std::max(1, res.first_ttl); --ttl) {
            const FwCell& c = res.baseline[static_cast<size_t>(ttl)];
            if (c.kind == FwKind::TimeExceeded && !c.ip.empty()) {
                g.ip  = c.ip;
                g.hop = ttl;
                g.reason = "auto: last router before the target (no filtering located)";
                return;
            }
        }
    }
    g.reason = (res.baseline_dest_ttl == 1 || res.target_on_link)
                   ? "none: the target is directly reachable, no router in between"
                   : "none: no router in front of the target could be identified";
}

FwGwState gw_state_of(const FwPortResult& p, const FwGateway& g) {
    if (g.ip.empty() || g.hop == 0) return FwGwState::NotOnPath;
    const int h = g.hop;
    switch (p.verdict) {
        case FwVerdict::Open:
        case FwVerdict::Closed:
        case FwVerdict::Unfiltered:
            if (p.udp_data_replies > 0) return FwGwState::Passes;
            return p.reached_ttl >= h ? FwGwState::Passes : FwGwState::StopsBefore;
        case FwVerdict::Dropped:
            if (p.last_pass_ttl > h)  return FwGwState::Passes;
            if (p.last_pass_ttl == h) return FwGwState::StopsAfter;
            return FwGwState::StopsBefore;
        case FwVerdict::Rejected:
        case FwVerdict::Unreachable:
        case FwVerdict::PathProblem:
            if (p.reject_ip == g.ip || p.reject_hop == h) return FwGwState::RejectedBy;
            if (p.reject_hop > h)  return FwGwState::Passes;
            if (p.reject_hop > 0)  return FwGwState::StopsBefore;
            return FwGwState::Unknown;
        case FwVerdict::Inconclusive:
            return p.last_pass_ttl > h ? FwGwState::Passes : FwGwState::Unknown;
        case FwVerdict::LocalError:
            return FwGwState::NotOnPath;
    }
    return FwGwState::Unknown;
}

struct Style {
    bool on = false;
    const char* c(const char* code) const { return on ? code : ""; }
    const char* reset()  const { return c("\033[0m"); }
    const char* bold()   const { return c("\033[1m"); }
    const char* dim()    const { return c("\033[2m"); }
    const char* red()    const { return c("\033[91m"); }
    const char* green()  const { return c("\033[32m"); }
    const char* yellow() const { return c("\033[93m"); }
    const char* cyan()   const { return c("\033[36m"); }
};

std::string pad(const std::string& s, size_t w) {
    return s.size() >= w ? s : s + std::string(w - s.size(), ' ');
}

std::string scope_of(const std::string& ip) {
    in_addr a4{};
    if (::inet_pton(AF_INET, ip.c_str(), &a4) == 1) {
        const uint32_t h = ntohl(a4.s_addr);
        if ((h >> 24) == 10 || (h >> 20) == 0xAC1 || (h >> 16) == 0xC0A8) return "private";
        if ((h >> 22) == (0x64400000u >> 22)) return "carrier-grade NAT";
        if ((h >> 16) == 0xA9FE) return "link-local";
        return "";
    }
    in6_addr a6{};
    if (::inet_pton(AF_INET6, ip.c_str(), &a6) == 1) {
        if ((a6.s6_addr[0] & 0xFE) == 0xFC) return "private (ULA)";
        if (IN6_IS_ADDR_LINKLOCAL(&a6)) return "link-local";
    }
    return "";
}

std::string describe(const Style& st, const FwTargetResult& r, const std::string& ip) {
    std::string s = ip;
    std::string name;
    if (ip == r.target && !r.target_name.empty()) {
        name = r.target_name;
    } else {
        const auto it = r.names.find(ip);
        if (it != r.names.end()) name = it->second;
    }
    if (!name.empty()) s += std::string(" (") + st.green() + name + st.reset() + ")";
    const std::string sc = scope_of(ip);
    if (!sc.empty()) s += " [" + sc + "]";
    if (ip == r.target) s += " [TARGET]";
    return s;
}

std::string reject_name(bool v6, int code) {
    if (!v6) {
        switch (code) {
            case 0:  return "network unreachable";
            case 1:  return "host unreachable";
            case 2:  return "protocol unreachable";
            case 3:  return "port unreachable";
            case 5:  return "source route failed";
            case 6:  return "destination network unknown";
            case 7:  return "destination host unknown";
            case 8:  return "source host isolated";
            case 9:  return "network administratively prohibited";
            case 10: return "host administratively prohibited";
            case 11: return "network unreachable for ToS";
            case 12: return "host unreachable for ToS";
            case 13: return "communication administratively prohibited";
            default: return "destination unreachable";
        }
    }
    switch (code) {
        case 0:  return "no route to destination";
        case 1:  return "administratively prohibited";
        case 2:  return "beyond scope of source address";
        case 3:  return "address unreachable";
        case 4:  return "port unreachable";
        case 5:  return "source address failed policy";
        case 6:  return "reject route";
        default: return "destination unreachable";
    }
}

bool is_v6_str(const std::string& s) { return s.find(':') != std::string::npos; }

std::string cell_short(const FwCell& c, bool icmp, bool udp = false) {
    if (c.skipped) return "-";
    switch (c.kind) {
        case FwKind::None:            return "*";
        case FwKind::TimeExceeded:    return c.ip;
        case FwKind::Reached:         return c.ip + (icmp ? " echo-reply" : " SYN-ACK");
        case FwKind::Reset:           return c.ip + (udp ? " PORT-UNREACH" : " RST");
        case FwKind::AdminProhibited: return c.ip + " REJECT";
        case FwKind::Unreachable:     return c.ip + " NO-ROUTE";
        case FwKind::TooBig:          return c.ip + " TOO-BIG" + (c.pmtu >= 0 ? "(mtu " + std::to_string(c.pmtu) + ")" : std::string());
        case FwKind::ParamProblem:    return c.ip + " PARAM-PROBLEM";
    }
    return "*";
}

std::string num(double v) {
    std::ostringstream s;
    s << std::fixed << std::setprecision(v < 10 ? 2 : 1) << v;
    return s.str();
}

std::string stats(const FwCell& c) {
    if (c.skipped) return "-";
    std::string s = std::to_string(c.answered) + "/" + std::to_string(c.sent);
    if (c.rtt_ms >= 0) s += "  " + num(c.rtt_ms) + "ms";
    return s;
}

const char* verdict_word(FwVerdict v) {
    switch (v) {
        case FwVerdict::Open:         return "OPEN";
        case FwVerdict::Closed:       return "CLOSED";
        case FwVerdict::Rejected:     return "REJECTED";
        case FwVerdict::Dropped:      return "DROPPED";
        case FwVerdict::Inconclusive: return "INCONCLUSIVE";
        case FwVerdict::LocalError:   return "NOT SENT";
        case FwVerdict::Unfiltered:   return "UNFILTERED";
        case FwVerdict::Unreachable:  return "NO ROUTE";
        case FwVerdict::PathProblem:  return "PATH ISSUE";
    }
    return "?";
}
const char* confidence_word(FwConfidence c) {
    switch (c) {
        case FwConfidence::High:   return "HIGH";
        case FwConfidence::Medium: return "MEDIUM";
        case FwConfidence::Low:    return "LOW";
        case FwConfidence::None:   return "none";
    }
    return "?";
}
const char* verdict_color(const Style& s, FwVerdict v) {
    if (v == FwVerdict::Open || v == FwVerdict::Unfiltered) return s.green();
    if (v == FwVerdict::Dropped || v == FwVerdict::Rejected) return s.red();
    return s.yellow();
}
const char* gw_word(FwGwState g) {
    switch (g) {
        case FwGwState::NotOnPath:  return "-";
        case FwGwState::Passes:     return "passes";
        case FwGwState::StopsAfter: return "stops after";
        case FwGwState::StopsBefore:return "stops before";
        case FwGwState::RejectedBy: return "rejected by";
        case FwGwState::Unknown:    return "?";
    }
    return "?";
}
const char* scan_word(FwScan s) { return s == FwScan::Ack ? "ACK" : (s == FwScan::Udp ? "UDP" : "SYN"); }

std::string mpls_text(const std::vector<uint32_t>& m) {
    std::string s = "MPLS";
    for (uint32_t v : m) s += " " + std::to_string(v >> 12);
    return s;
}

std::string fp_text(const FwReplyFp& f) {
    std::vector<std::string> v;
    if (f.window >= 0) v.push_back("window " + std::to_string(f.window));
    if (!f.opts.empty()) v.push_back("options " + f.opts);
    if (f.mss >= 0) v.push_back("mss " + std::to_string(f.mss));
    if (f.wscale >= 0) v.push_back("wscale " + std::to_string(f.wscale));
    if (f.df >= 0) v.push_back(std::string("DF=") + (f.df ? "1" : "0"));
    if (f.ip_id >= 0) v.push_back("ip-id " + std::to_string(f.ip_id));
    if (f.ip_ttl >= 0) v.push_back("ttl " + std::to_string(f.ip_ttl));
    return join(v, ", ");
}

std::vector<std::string> quote_notes(const FwQuoteInfo& q) {
    std::vector<std::string> v;
    if (!q.present) return v;
    if (q.sport_changed) v.push_back("source port rewritten in the quote (NAT/PAT)");
    if (q.dport_changed) v.push_back("destination port rewritten (port forwarding / DNAT)");
    if (q.src_changed)   v.push_back("source address rewritten (NAT)");
    if (q.dst_changed)   v.push_back("destination address rewritten (DNAT)");
    if (q.seq_changed)   v.push_back("TCP sequence number altered (normalising or proxying device); matched by IP-ID");
    if (q.win_changed)   v.push_back("TCP window altered (normalising or proxying device)");
    if (q.opts_changed)  v.push_back("TCP options altered");
    if (q.tos_changed)   v.push_back("ToS / traffic class altered");
    if (q.df_changed)    v.push_back("DF bit cleared");
    if (q.ttl_mangled)   v.push_back("quoted TTL " + std::to_string(q.quoted_ttl) + " (an expiring packet shows 0-1): TTL rewritten upstream");
    if (q.l4_quoted == 8) v.push_back("only 8 bytes of the transport header quoted (RFC 792 minimum; older or embedded stack)");
    return v;
}

std::vector<std::string> cell_flags(const FwCell& c) {
    std::vector<std::string> f;
    if (c.resp_changes >= 2) f.push_back("flapping responders");
    else if (c.all_ips.size() > 1) f.push_back("multiple routers");
    if (!c.mpls.empty()) f.push_back(mpls_text(c.mpls));
    if (c.rate == FwRate::Limited) f.push_back("rate-limited");
    else if (c.rate == FwRate::OnlyOnRetry) f.push_back("retry-only");
    if (c.quote.sport_changed || c.quote.src_changed || c.quote.dst_changed || c.quote.dport_changed) f.push_back("NAT seen");
    if (c.quote.seq_changed || c.quote.win_changed) f.push_back("rewritten TCP");
    if (c.quote.ttl_mangled) f.push_back("TTL rewritten");
    if (!c.redirect_gw.empty()) f.push_back("redirect " + c.redirect_gw);
    return f;
}

std::string location(const FwPortResult& p) {
    const std::string lp = std::to_string(p.last_pass_ttl);
    switch (p.verdict) {
        case FwVerdict::Open:
        case FwVerdict::Closed:
        case FwVerdict::Unfiltered:
            if (p.udp_data_replies > 0)
                return std::string("answered with data (hop not recorded)") +
                       (p.reply_from_other ? " (from " + p.reply_ip + ")" : std::string());
            return std::string(p.intercepted ? "answered early at hop " : "target answered at hop ")
                   + std::to_string(p.reached_ttl) + (p.reply_from_other ? " (from " + p.reply_ip + ")" : std::string());
        case FwVerdict::Rejected:
            return "rejected by " + p.reject_ip +
                   (p.reject_hop ? " (hop " + std::to_string(p.reject_hop) + ")" : std::string());
        case FwVerdict::Unreachable:
            return "routing error from " + p.reject_ip +
                   (p.reject_hop ? " (hop " + std::to_string(p.reject_hop) + ")" : std::string());
        case FwVerdict::PathProblem:
            return std::string(p.reject_kind == FwKind::TooBig ? "packet too big" : "parameter problem") + " from " +
                   p.reject_ip + (p.reject_hop ? " (hop " + std::to_string(p.reject_hop) + ")" : std::string());
        case FwVerdict::Dropped:
            return (p.last_pass_ttl ? "after hop " + lp : std::string("before first reply")) +
                   ", no later than hop " + std::to_string(p.proof_ttl);
        case FwVerdict::Inconclusive:
            return p.last_pass_ttl ? "unknown, beyond hop " + lp : std::string("unknown");
        case FwVerdict::LocalError:
            return "this host";
    }
    return "";
}

int last_row(const FwTargetResult& r, const FwPortResult& p) {
    int hi = 0;
    for (int ttl = std::max(1, r.first_ttl); ttl <= r.max_hops; ++ttl) {
        const FwCell& a = r.baseline[static_cast<size_t>(ttl)];
        const FwCell& b = p.cells[static_cast<size_t>(ttl)];
        if ((!a.skipped && a.kind != FwKind::None) || (!b.skipped && b.kind != FwKind::None)) hi = ttl;
    }
    return std::min(r.max_hops, std::max({hi, p.proof_ttl, p.last_pass_ttl + 1, r.first_ttl}));
}

void print_path(std::ostringstream& o, const Style& st, const FwTargetResult& r, const FwPortResult& p) {
    const int from = std::max(1, r.first_ttl);
    const int rows = last_row(r, p);
    const std::string head = std::to_string(p.port) + proto_sfx(r.scan) + " reply";
    size_t w1 = std::string("ICMP baseline").size(), w2 = head.size();
    for (int ttl = from; ttl <= rows; ++ttl) {
        w1 = std::max(w1, cell_short(r.baseline[static_cast<size_t>(ttl)], true).size());
        w2 = std::max(w2, cell_short(p.cells[static_cast<size_t>(ttl)], false, r.scan == FwScan::Udp).size());
    }
    o << st.bold() << "  " << pad("Hop", 5) << pad("ICMP baseline", w1 + 2) << pad(head, w2 + 2)
      << pad(r.scan == FwScan::Udp ? "UDP got/sent" : "TCP got/sent", 16) << "Note" << st.reset() << "\n";
    o << "  " << std::string(5 + w1 + 2 + w2 + 2 + 16 + 4, '-') << "\n";
    for (int ttl = from; ttl <= rows; ++ttl) {
        const FwCell& a = r.baseline[static_cast<size_t>(ttl)];
        const FwCell& b = p.cells[static_cast<size_t>(ttl)];
        std::vector<std::string> notes;
        const char* color = "";
        const bool problem = p.verdict == FwVerdict::Rejected || p.verdict == FwVerdict::Unreachable ||
                             p.verdict == FwVerdict::PathProblem;
        if (p.verdict == FwVerdict::Dropped) {
            if (ttl == p.last_pass_ttl) { notes.push_back("<- last reply to this port"); color = st.green(); }
            else if (ttl > p.last_pass_ttl && ttl < p.proof_ttl) { notes.push_back("?  silent, block may be here"); color = st.yellow(); }
            else if (ttl == p.proof_ttl) { notes.push_back("X  " + p.proof_by + " answers, this port does not"); color = st.red(); }
        } else if (problem) {
            if (ttl == p.reject_hop) { notes.push_back("X  this device sent the reply"); color = st.red(); }
            else if (ttl == p.reject_ttl) { notes.push_back("<- probe TTL that drew the reply"); color = st.red(); }
        } else if (p.verdict == FwVerdict::Inconclusive && ttl == p.last_pass_ttl) {
            notes.push_back("<- last reply to this port"); color = st.yellow();
        } else if (ttl == p.reached_ttl) {
            notes.push_back("<- answer for this port"); color = st.green();
        }
        if (r.gateway.hop == ttl && !r.gateway.ip.empty()) notes.push_back("gateway");
        std::vector<std::string> fl = cell_flags(b);
        for (const auto& x : cell_flags(a))
            if (std::find(fl.begin(), fl.end(), x) == fl.end()) fl.push_back(x);
        for (const auto& x : fl) notes.push_back(x);
        o << color << "  " << pad(std::to_string(ttl), 5) << pad(cell_short(a, true), w1 + 2)
          << pad(cell_short(b, false, r.scan == FwScan::Udp), w2 + 2) << pad(stats(b), 16) << join(notes, "; ") << st.reset() << "\n";
    }
    if (rows < r.max_hops && p.reached_ttl == 0 && p.reject_ttl == 0)
        o << st.dim() << "  (later hops: nothing answered)" << st.reset() << "\n";
}

void print_explanation(std::ostringstream& o, const Style& st, const FwTargetResult& r, const FwPortResult& p) {
    const std::string port = std::to_string(p.port);
    const bool ack = r.scan == FwScan::Ack;
    const bool v6  = is_v6_str(r.target);
    auto line = [&](const std::string& k, const std::string& v) { o << "  " << pad(k, 12) << ": " << v << "\n"; };
    o << "\n";
    line("Result", std::string(verdict_color(st, p.verdict)) + verdict_word(p.verdict) + st.reset() +
                       "   (confidence: " + confidence_word(p.confidence) + ")");
    switch (p.verdict) {
        case FwVerdict::Open:
        case FwVerdict::Closed:
        case FwVerdict::Unfiltered: {
            const bool udp = r.scan == FwScan::Udp;
            const char* what = p.verdict == FwVerdict::Open ? "SYN-ACK" : "RST";
            if (udp && p.udp_data_replies > 0)
                line("Meaning", "a UDP datagram came back from port " + port + " (" + std::to_string(p.udp_data_replies) +
                     "x). The TTL of the probe that drew it is not recorded, so the hop is unknown.");
            else if (udp)
                line("Meaning", "ICMP port unreachable came back from the target for the probe with TTL " +
                     std::to_string(p.reached_ttl) + ".");
            else
                line("Meaning", std::string(what) + " came back for the " + scan_word(r.scan) +
                     " probe with TTL " + std::to_string(p.reached_ttl) + ".");
            if (p.intercepted) {
                line("Warning", "the baseline shows a router at this distance or further, so the target is");
                line("", "farther away. A firewall or proxy is likely answering in the target's name.");
                line("Interceptor", "hop " + std::to_string(p.interceptor_hop) + " (lowest TTL that got a TCP answer)" +
                     (p.interceptor_router.empty() ? std::string(", no router seen there on the baseline")
                                                   : ", router seen there on the baseline: " + describe(st, r, p.interceptor_router)));
            } else if (p.verdict == FwVerdict::Unfiltered) {
                line("Note", "an ACK probe shows only that nothing blocked it; it cannot tell open from closed.");
            } else if (p.verdict == FwVerdict::Closed) {
                line("Note", udp ? "an ICMP port unreachable can also be forged by a firewall right in front of the target."
                                 : "an RST can also be forged by a firewall right in front of the target.");
            } else if (udp) {
                line("Note", "a service answered; no filtering of this port's datagrams was observed.");
            } else {
                line("Note", "no filtering of this port's SYN was observed.");
            }
            if (p.reply_from_other) line("Answered by", describe(st, r, p.reply_ip));
            const FwCell& pc = p.cells[static_cast<size_t>(p.reached_ttl)];
            const std::string ft = fp_text(p.udp_data_replies > 0 ? p.reply_fp : pc.fp);
            if (!ft.empty()) line("Reply", ft);
            if (pc.ret_hops > 0)
                line("Return path", "about " + std::to_string(pc.ret_hops) + " hops back (initial TTL guessed as " +
                     std::to_string(pc.init_ttl) + ")" + (pc.asymmetric ? "; differs from the forward distance" : ""));
            break;
        }
        case FwVerdict::Rejected:
        case FwVerdict::Unreachable:
        case FwVerdict::PathProblem: {
            line(p.verdict == FwVerdict::PathProblem ? "Reported by" : "Rejected by", describe(st, r, p.reject_ip));
            if (p.verdict == FwVerdict::PathProblem) {
                if (p.reject_kind == FwKind::TooBig)
                    line("ICMP reason", std::string("fragmentation needed / packet too big") +
                         (p.reject_mtu >= 0 ? " (next-hop MTU " + std::to_string(p.reject_mtu) + ")" : std::string()));
                else
                    line("ICMP reason", "parameter problem (code " + std::to_string(p.reject_code) + ")");
                line("Meaning", "a path or MTU problem, not a policy decision; a black hole for large packets "
                                "or filtered ICMP is possible.");
            } else {
                line("ICMP reason", reject_name(v6, p.reject_code) + " (code " + std::to_string(p.reject_code) + ")");
                if (p.verdict == FwVerdict::Unreachable)
                    line("Meaning", "a routing error: the device has no route / cannot reach the destination. "
                                    "This is not a firewall decision.");
                else
                    line("Meaning", "a device actively refused the packet (policy / REJECT rule).");
            }
            if (p.destination_side)
                line("Where", "the target itself replied (host firewall REJECT or no route/service).");
            else if (p.reject_hop > 0)
                line("Where", "hop " + std::to_string(p.reject_hop) + " on the path; first probe TTL that drew it was " +
                     std::to_string(p.reject_ttl) + ".");
            else
                line("Where", "a device first hit with probe TTL " + std::to_string(p.reject_ttl) +
                     "; its address did not appear as a hop (it may use another interface).");
            const FwCell& rc = p.cells[static_cast<size_t>(p.reject_ttl)];
            for (const auto& n : quote_notes(rc.quote)) line("Quote", n);
            if (rc.fp.ip_ttl >= 0) line("Reply", "ttl " + std::to_string(rc.fp.ip_ttl) +
                                        (rc.ret_hops > 0 ? ", about " + std::to_string(rc.ret_hops) + " hops back" : std::string()));
            break;
        }
        case FwVerdict::Dropped: {
            const bool tight = p.proof_ttl == p.last_pass_ttl + 1;
            if (p.last_pass_ttl > 0)
                line("Passed", "hop " + std::to_string(p.last_pass_ttl) + "  " + describe(st, r, p.last_pass_ip));
            else
                line("Passed", "no router ever answered this port");
            line("Proof", "hop " + std::to_string(p.proof_ttl) + "  " + describe(st, r, p.proof_ip) + " answered " +
                 p.proof_by + " " + std::to_string(p.proof_answered) + "/" + std::to_string(p.proof_sent) +
                 "; " + port + proto_sfx(r.scan) + " got 0/" + std::to_string(p.own_sent_at_proof));
            const std::string from = p.last_pass_ttl ? "hop " + std::to_string(p.last_pass_ttl) : "this host";
            line("Block zone", "after " + from + ", no later than hop " + std::to_string(p.proof_ttl) +
                 (p.destination_side ? " (the target, including its own firewall)" : ""));
            if (tight) {
                line("Narrowed to", "the link " + from + " -> hop " + std::to_string(p.proof_ttl) +
                     " (outbound filter of the first, or inbound filter of the second).");
            } else {
                const int lo = p.last_pass_ttl + 1, hi = p.proof_ttl - 1;
                const std::string which = lo == hi ? "hop " + std::to_string(lo)
                                        : "hops " + std::to_string(lo) + "-" + std::to_string(hi);
                line("Not known", which + " gave no reply to this port or any control, so the zone cannot be narrowed.");
            }
            if (!p.proof_is_tcp)
                line("Caveat", "only ICMP proves the later hop; ICMP and TCP may be routed differently.");
            if (ack)
                line("Caveat", "a stateful firewall drops unsolicited ACKs even for allowed ports; rerun with -sS to see the port policy.");
            break;
        }
        case FwVerdict::Inconclusive:
            line("Meaning", p.last_pass_ttl
                 ? "last reply at hop " + std::to_string(p.last_pass_ttl) + " (" + p.last_pass_ip +
                   "); no probe of any kind got further, so a filter cannot be located."
                 : "nothing answered: host down, replies filtered on the way back, or local filtering.");
            for (int ttl = std::max(1, r.first_ttl); ttl <= r.max_hops; ++ttl) {
                const FwCell& b = r.baseline[static_cast<size_t>(ttl)];
                if (!rejected(b.kind)) continue;
                line("Clue", "ICMP baseline was rejected by " + describe(st, r, b.ip) + ": " +
                     reject_name(v6, b.icmp_code) + (b.kind == FwKind::Unreachable ? " (routing error: host down or unroutable?)"
                                                                                    : " (policy)"));
                break;
            }
            break;
        case FwVerdict::LocalError:
            line("Meaning", "the kernel refused to send: " + r.last_send_error);
            line("Check", "local firewall OUTPUT rules, routing and --interface.");
            break;
    }
    if (p.gw_state != FwGwState::NotOnPath) {
        const std::string gw = r.gateway.ip + " (hop " + std::to_string(r.gateway.hop) + ")";
        switch (p.gw_state) {
            case FwGwState::Passes:      line("Gateway", "this port gets beyond " + gw); break;
            case FwGwState::StopsAfter:  line("Gateway", "last reply came from " + gw + "; the block is right behind it"); break;
            case FwGwState::StopsBefore: line("Gateway", "never gets as far as " + gw); break;
            case FwGwState::RejectedBy:  line("Gateway", gw + " sent the rejection"); break;
            default:                     line("Gateway", "cannot tell where this port stands relative to " + gw); break;
        }
    }
    for (const auto& h : p.hints) line("Hint", h);
    if (p.confidence != FwConfidence::High && p.verdict != FwVerdict::LocalError) {
        if (p.reasons.empty()) {
            if (p.verdict == FwVerdict::Inconclusive) line("Why", "nothing was learned that could support a verdict");
        } else {
            for (size_t i = 0; i < p.reasons.size(); ++i) line(i == 0 ? "Why not HIGH" : "", p.reasons[i]);
        }
    }
    if (p.verdict == FwVerdict::Dropped || p.verdict == FwVerdict::Inconclusive) {
        if (r.scan == FwScan::Udp) {
            line("Verify", std::string("sudo traceroute ") + (v6 ? "-6 " : "") + "-U -n -p " + port + " " + r.target);
            line("", "on the target: tcpdump -ni any 'udp dst port " + port + "'  (probe seen = filtered by the host)");
        } else if (ack) {
            line("Verify", std::string("sudo hping3 ") + (v6 ? "-6 " : "") + "-A -p " + port + " -t " +
                 std::to_string(std::max(1, p.last_pass_ttl + 1)) + " " + r.target);
        } else {
            line("Verify", std::string("sudo traceroute ") + (v6 ? "-6 " : "") + "-T -n -p " + port + " " + r.target);
        }
        if (r.scan != FwScan::Udp)
            line("", "on the target: tcpdump -ni any 'tcp dst port " + port + "'  (probe seen = filtered by the host)");
    }
}

std::string format_ranges(std::vector<uint16_t> v) {
    std::sort(v.begin(), v.end());
    std::string out;
    for (size_t i = 0; i < v.size();) {
        size_t j = i;
        while (j + 1 < v.size() && v[j + 1] == v[j] + 1) ++j;
        if (!out.empty()) out += ',';
        out += std::to_string(v[i]);
        if (j > i) out += "-" + std::to_string(v[j]);
        i = j + 1;
        if (out.size() > 160) { out += ",..."; break; }
    }
    return out;
}

struct DevRow {
    int                ttl = 0;
    std::string        ip;
    const FwCell*      cell = nullptr;
    const FwReplyFp*   fp = nullptr;
};

std::string dash_or(int v) { return v < 0 ? std::string("-") : std::to_string(v); }

void print_devices(std::ostringstream& o, const Style& st, const FwTargetResult& r) {
    std::vector<DevRow> devs;
    std::map<std::pair<int, std::string>, size_t> dev_idx;
    for (int ttl = std::max(1, r.first_ttl); ttl <= r.max_hops; ++ttl) {
        auto add = [&](const FwCell& c) {
            if (c.skipped) return;
            for (size_t k = 0; k < c.all_ips.size(); ++k) {
                const std::string& ip = c.all_ips[k];
                const auto key = std::make_pair(ttl, ip);
                auto it = dev_idx.find(key);
                if (it == dev_idx.end()) {
                    dev_idx[key] = devs.size();
                    devs.push_back(DevRow{ttl, ip, nullptr, nullptr});
                    it = dev_idx.find(key);
                }
                DevRow& d = devs[it->second];
                if (!d.cell || c.answered > d.cell->answered) d.cell = &c;
                if (!d.fp && k < c.all_fps.size() && c.all_fps[k].valid) d.fp = &c.all_fps[k];
            }
        };
        add(r.baseline[static_cast<size_t>(ttl)]);
        for (const auto& p : r.ports) add(p.cells[static_cast<size_t>(ttl)]);
    }
    if (devs.empty()) return;

    struct Line { std::vector<std::string> col; std::string tail; };
    const char* heads[] = {"Hop", "Address", "GotSent", "RTM", "RTG", "RTMX", "Jtr", "Loss",
                           "TTL", "Init", "Back", "IPID", "DF", "Qte", "Flag"};
    const char* tail_head = "Name";
    constexpr size_t kCols = sizeof(heads) / sizeof(heads[0]);
    std::vector<Line> lines;
    std::vector<size_t> width(kCols);
    for (size_t i = 0; i < kCols; ++i) width[i] = std::string(heads[i]).size();
    auto visible_len = [](const std::string& t) {
        size_t n = 0;
        for (size_t i = 0; i < t.size(); ++i) {
            if (t[i] == '\033') {
                while (i < t.size() && t[i] != 'm') ++i;
                continue;
            }
            ++n;
        }
        return n;
    };
    size_t tail_w = std::string(tail_head).size();
    auto gap = [](size_t) { return size_t(2); };

    static const std::pair<const char*, const char*> kFlagLegend[] = {
        {"AR",   "asymmetric return (reply came back over a different-length path)"},
        {"RL",   "rate-limited (answers only a fraction of the probes)"},
        {"RO",   "retry-only (answers only on retries)"},
        {"FL",   "flapping responders (the answering router keeps changing)"},
        {"MR",   "multiple routers answered at this hop"},
        {"MPLS", "MPLS labels seen in the reply"},
        {"NAT",  "NAT seen (addresses or ports changed in the quoted packet)"},
        {"RW",   "rewritten TCP (sequence or window altered)"},
        {"TW",   "TTL rewritten upstream"},
        {"RD",   "ICMP redirect (followed by the gateway address)"},
        {"MTU",  "next-hop MTU in bytes (followed by the value)"},
    };
    std::set<std::string> used_flags;
    for (const auto& d : devs) {
        Line ln;
        ln.col.assign(kCols, "-");
        const FwCell& c = *d.cell;
        ln.col[0] = std::to_string(d.ttl);
        ln.col[1] = d.ip;
        ln.col[2] = std::to_string(c.answered) + "/" + std::to_string(c.sent);
        if (c.rtt_ms >= 0)     ln.col[3] = num(c.rtt_ms);
        if (c.rtt_mean >= 0)   ln.col[4] = num(c.rtt_mean);
        if (c.rtt_max >= 0)    ln.col[5] = num(c.rtt_max);
        if (c.rtt_jitter >= 0) ln.col[6] = num(c.rtt_jitter);
        if (c.sent > 0 && c.loss_pct >= 0) ln.col[7] = std::to_string(static_cast<int>(std::lround(c.loss_pct))) + "%";
        std::vector<std::string> flags;
        auto add_flag = [&](const std::string& key, const std::string& shown) {
            used_flags.insert(key);
            flags.push_back(shown);
        };
        if (d.fp) {
            const int ttl_seen = d.fp->ip_ttl;
            ln.col[8] = dash_or(ttl_seen);
            const int init = guess_init_ttl(ttl_seen);
            if (init > 0) {
                ln.col[9]  = std::to_string(init);
                const int back = init - ttl_seen + 1;
                ln.col[10] = std::to_string(back);
                if (c.mpls.empty() && std::abs(back - d.ttl) > 2) add_flag("AR", "AR");
            }
            ln.col[11] = dash_or(d.fp->ip_id);
            ln.col[12] = d.fp->df < 0 ? std::string("-") : std::string(d.fp->df ? "1" : "0");
        }
        if (c.quote.present && c.quote.l4_quoted >= 0) ln.col[13] = std::to_string(c.quote.l4_quoted);
        if (c.rate == FwRate::Limited) add_flag("RL", "RL");
        else if (c.rate == FwRate::OnlyOnRetry) add_flag("RO", "RO");
        if (c.resp_changes >= 2) add_flag("FL", "FL");
        else if (c.all_ips.size() > 1) add_flag("MR", "MR");
        if (!c.mpls.empty()) add_flag("MPLS", "MPLS");
        if (c.quote.sport_changed || c.quote.src_changed || c.quote.dst_changed || c.quote.dport_changed)
            add_flag("NAT", "NAT");
        if (c.quote.seq_changed || c.quote.win_changed) add_flag("RW", "RW");
        if (c.quote.ttl_mangled) add_flag("TW", "TW");
        if (!c.redirect_gw.empty()) add_flag("RD", "RD:" + c.redirect_gw);
        if (c.pmtu >= 0) add_flag("MTU", "MTU" + std::to_string(c.pmtu));
        ln.col[14] = flags.empty() ? std::string("-") : join(flags, "-");
        const std::string full = describe(st, r, d.ip);
        ln.tail = full.size() > d.ip.size() ? full.substr(d.ip.size() + 1) : std::string();
        if (ln.tail.empty()) ln.tail = "-";
        tail_w = std::max(tail_w, visible_len(ln.tail));
        for (size_t i = 0; i < kCols; ++i) width[i] = std::max(width[i], ln.col[i].size());
        lines.push_back(std::move(ln));
    }
    o << "\n" << st.bold() << "Devices seen on the path" << st.reset() << "\n";
    if (!used_flags.empty()) {
        o << st.dim() << "  Flags (several are joined with '-', e.g. AR-RL):\n";
        for (const auto& kv : kFlagLegend)
            if (used_flags.count(kv.first)) o << "    " << pad(kv.first, 6) << "= " << kv.second << "\n";
        o << st.reset();
    }
    o << st.bold() << "  ";
    for (size_t i = 0; i < kCols; ++i) {
        o << pad(heads[i], i + 1 == kCols ? 0 : width[i] + gap(i));
        if (i == 1) o << pad(tail_head, tail_w + 2);
    }
    o << st.reset() << "\n";
    for (const auto& ln : lines) {
        o << "  ";
        for (size_t i = 0; i < kCols; ++i) {
            o << pad(ln.col[i], i + 1 == kCols ? 0 : width[i] + gap(i));
            if (i == 1) o << ln.tail << std::string(tail_w + 2 - visible_len(ln.tail), ' ');
        }
        o << "\n";
    }
    o << st.dim()
      << "  Name = reverse-DNS name and scope of the address. Got/Sent and Loss are per hop.\n"
         "  RTM / RTG / RTMX = RTT min / avg / max in ms, Jtr = jitter in ms.\n"
         "  TTL, Init, Back, IPID and DF come from the first reply of that address:\n"
         "  TTL = value received, Init = guessed starting TTL (64/128/255), Back = estimated return hops,\n"
         "  IPID = IP identification field, DF = Don't Fragment bit.\n"
         "  Quote = bytes of our transport header quoted in the ICMP error (8 = minimum).\n"
      << st.reset();
}

}

bool firewalk_parse_sport(const std::string& spec, FwSport& mode, uint16_t& port, std::string& err) {
    if (spec == "fixed") { mode = FwSport::Fixed; port = 0; return true; }
    if (spec == "track") { mode = FwSport::PerTrack; port = 0; return true; }
    if (spec.empty() || spec.size() > 5 ||
        !std::all_of(spec.begin(), spec.end(), [](unsigned char ch) { return std::isdigit(ch) != 0; })) {
        err = "--fw-sport: expected fixed, track or a port number (1024-65535)";
        return false;
    }
    const long v = std::strtol(spec.c_str(), nullptr, 10);
    if (v < 1024 || v > 65535) { err = "--fw-sport: port must be 1024-65535"; return false; }
    mode = FwSport::Explicit;
    port = static_cast<uint16_t>(v);
    return true;
}

bool firewalk_assign_gateways(const std::string& spec, size_t target_count,
                              std::vector<std::string>& out, std::string& err) {
    using namespace fw;
    out.clear();
    if (target_count == 0) { err = "no targets"; return false; }
    if (spec.size() > 4096) { err = "--fw-gateway: value too long"; return false; }

    std::vector<std::string> toks;
    {
        std::string cur;
        for (char ch : spec) {
            if (ch == ',') { toks.push_back(cur); cur.clear(); }
            else if (ch != ' ' && ch != '\t') cur += ch;
        }
        toks.push_back(cur);
    }
    if (toks.size() > FIREWALK_MAX_TARGETS) {
        err = "--fw-gateway: too many entries";
        return false;
    }
    for (const auto& t : toks) {
        if (t.empty()) { err = "--fw-gateway: empty entry in the list"; return false; }
        if (t == "auto" || t == "-") { out.push_back(std::string()); continue; }
        Addr a;
        std::string ip = t;
        if (!parse_target(ip, a)) {
            const bool name_ok = t.size() <= 253 &&
                std::all_of(t.begin(), t.end(), [](char ch) {
                    return std::isalnum(static_cast<unsigned char>(ch)) || ch == '.' || ch == '-' || ch == '_';
                });
            if (!name_ok) { err = "--fw-gateway: '" + clean_name(t) + "' is not an IP address or host name"; return false; }
            std::string resolved;
            if (!resolve_domain_to_ip(t, resolved) || !parse_target(resolved, a)) {
                err = "--fw-gateway: cannot resolve '" + clean_name(t) + "'";
                return false;
            }
        }
        std::string why;
        if (!target_usable(a, why)) { err = "--fw-gateway: " + clean_name(t) + ": " + why; return false; }
        out.push_back(addr_str(a));
    }
    if (out.size() == 1) {
        out.assign(target_count, out[0]);
    } else if (out.size() != target_count) {
        err = "--fw-gateway: " + std::to_string(out.size()) + " entries for " + std::to_string(target_count) +
              " target(s); give one entry for all targets or exactly one per target";
        out.clear();
        return false;
    }
    return true;
}

FwTargetResult run_firewalk(const std::string& target_ip, const FirewalkOptions& in) {
    using namespace fw;
    FwTargetResult res;
    res.target      = target_ip;
    res.scan        = in.scan;
    res.sport_mode  = in.sport_mode;
    res.target_name = clean_name(in.target_name);
    const auto started = Clock::now();

    std::vector<uint16_t> ports;
    for (uint16_t p : in.ports)
        if (p != 0 && std::find(ports.begin(), ports.end(), p) == ports.end()) ports.push_back(p);
    const bool udp = in.scan == FwScan::Udp;
    if (in.ports.empty()) ports = udp ? std::vector<uint16_t>{53, 123} : std::vector<uint16_t>{443, 80};
    if (ports.empty()) { res.error = "no valid ports"; return res; }
    if (ports.size() > FIREWALK_MAX_PORTS) {
        res.error = "too many ports for --firewalk (maximum " + std::to_string(FIREWALK_MAX_PORTS) + ")";
        return res;
    }
    const size_t requested = ports.size();
    if (in.auto_controls && requested <= 4) {
        const uint16_t* cb = udp ? std::begin(kControlsUdp) : std::begin(kControls);
        const uint16_t* ce = udp ? std::end(kControlsUdp) : std::end(kControls);
        for (const uint16_t* p = cb; p != ce; ++p)
            if (std::find(ports.begin(), ports.end(), *p) == ports.end()) ports.push_back(*p);
    }

    FirewalkOptions o = in;
    o.timeout_ms       = std::clamp(in.timeout_ms, 100, 10000);
    o.min_timeout_ms   = std::clamp(in.min_timeout_ms, 50, o.timeout_ms);
    o.pace_us          = std::clamp(in.pace_us, 0, 100000);
    o.confirm_probes   = std::clamp(in.confirm_probes, 0, 20);
    o.confirm_round_ms = std::clamp(in.confirm_round_ms, 50, 5000);
    const int rounds   = std::clamp(in.retries, 0, 5) + 1;

    Ctx c;
    c.scan      = in.scan;
    c.probe_cap = udp ? kMaxUdpProbes : kMaxProbes;
    c.rx_proto  = udp ? 17 : 6;
    c.sport_mode = in.sport_mode;
    c.max_hops  = std::clamp(in.max_hops, 1, kMaxHopsCap);
    c.first_ttl = std::clamp(in.first_ttl, 1, c.max_hops);
    c.timeout_cap_ms = o.timeout_ms;
    c.t0        = started;
    res.max_hops  = c.max_hops;
    res.first_ttl = c.first_ttl;

    {
        const size_t tracks = ports.size() + 1;
        const size_t span   = static_cast<size_t>(c.max_hops - c.first_ttl + 1);
        const size_t est    = tracks * span * static_cast<size_t>(rounds) +
                              tracks * 4u * static_cast<size_t>(o.confirm_probes);
        if (est > c.probe_cap) {
            res.error = "too many probes (about " + std::to_string(est) + "): reduce -p, --fw-hop or --fw-retries";
            return res;
        }
    }

    if (!parse_target(target_ip, c.target)) { res.error = "not a valid IPv4/IPv6 address"; return res; }
    c.v6 = c.target.v6;
    c.local.v6 = c.v6;
    if (!target_usable(c.target, res.error)) { res.error = "target " + res.error; return res; }
    res.target = addr_str(c.target);

    std::string explicit_gw;
    if (!in.gateway.empty()) {
        Addr g;
        std::string why;
        if (!parse_target(in.gateway, g) || !target_usable(g, why)) {
            res.error = "--fw-gateway is not a usable unicast IP address";
            return res;
        }
        if (g.v6 != c.v6) { res.error = "--fw-gateway and the target use different IP versions"; return res; }
        explicit_gw = addr_str(g);
    }

    if (!c.v6) {
        const uint32_t lip = get_local_ip(target_ip.c_str());
        if (lip == 0) { res.error = "no route to target (or none via --interface)"; return res; }
        std::memcpy(c.local.b.data(), &lip, 4);
    } else if (!get_local_ip6(target_ip.c_str(), c.local.b.data())) {
        res.error = "no IPv6 route to target (or none via --interface)";
        return res;
    }
    res.source = addr_str(c.local);

    {
        std::string iface, gw;
        bool onlink = false;
        if (route_lookup(res.target, c.v6 ? AF_INET6 : AF_INET, iface, onlink, &gw)) {
            res.target_on_link = onlink;
            if (!onlink) res.local_gateway = clean_name(gw);
        }
    }

    std::array<uint32_t, 4> rnd{};
    fill_random(rnd.data(), sizeof(rnd));
    c.icmp_id   = static_cast<uint16_t>(rnd[0] >> 16);
    c.icmp_base = static_cast<uint16_t>(rnd[1]);
    c.flow_seed = rnd[2];
    c.seq_base  = rnd[3];
    fill_random(&c.udp_key, sizeof(c.udp_key));
    if (c.udp_key == 0) c.udp_key = 0x5A5A;
    if (in.sport_mode == FwSport::Explicit && in.sport != 0) c.sport = in.sport;
    else c.sport = static_cast<uint16_t>(49152u + (rnd[0] % 16000u));
    res.local_port = c.sport;

    if (c.v6) {
        auto* d = reinterpret_cast<sockaddr_in6*>(&c.dst);
        d->sin6_family = AF_INET6;
        std::memcpy(&d->sin6_addr, c.target.b.data(), 16);
        c.dstlen = sizeof(sockaddr_in6);
    } else {
        auto* d = reinterpret_cast<sockaddr_in*>(&c.dst);
        d->sin_family = AF_INET;
        std::memcpy(&d->sin_addr, c.target.b.data(), 4);
        c.dstlen = sizeof(sockaddr_in);
    }

    c.tracks.resize(ports.size() + 1);
    c.port_track.assign(65536, 0);
    c.lport_track.assign(65536, 0);
    c.probes.reserve(std::min<size_t>(kMaxProbes, c.tracks.size() * static_cast<size_t>(c.max_hops) + 1024));
    std::vector<uint32_t> seeds(c.tracks.size());
    fill_random(seeds.data(), seeds.size() * sizeof(uint32_t));
    uint16_t pt_base = 0;
    if (in.sport_mode == FwSport::PerTrack) {

        const uint32_t span = 60999u - 32768u - static_cast<uint32_t>(ports.size());
        pt_base = static_cast<uint16_t>(32768u + (rnd[0] % span));
    }
    for (size_t i = 0; i < c.tracks.size(); ++i) {
        Track& t   = c.tracks[i];
        t.icmp     = i == 0;
        t.dport    = i == 0 ? 0 : ports[i - 1];
        t.control  = i > requested;
        t.flow     = ((c.flow_seed + static_cast<uint32_t>(i) * 0x9E3779B1u + seeds[i]) & 0xFFFFFu) | 1u;
        t.limit    = c.max_hops;
        t.slots.resize(static_cast<size_t>(c.max_hops) + 1);
        if (i > 0) {
            c.port_track[t.dport] = static_cast<uint16_t>(i);
            t.lport = in.sport_mode == FwSport::PerTrack ? static_cast<uint16_t>(pt_base + (i - 1)) : c.sport;
            if (in.sport_mode == FwSport::PerTrack) c.lport_track[t.lport] = static_cast<uint16_t>(i);
        }
    }

    if (!open_sockets(c, res.error)) return res;

    std::cerr << "[firewalk] " << res.target << ": probing " << ports.size() << (udp ? " UDP" : " TCP") << " port(s) (" << scan_word(c.scan)
              << ") + ICMP baseline, hops " << c.first_ttl << "-" << c.max_hops << "..." << std::endl;
    sweep(c, o, rounds);
    if (o.confirm_probes > 0 && !terminate_flag.load()) confirm(c, o);

    res.probes_sent = c.sent;
    res.replies     = c.replies;
    res.send_errors = c.send_errors;
    res.truncated   = c.budget_hit;
    res.discards    = c.disc;
    res.max_rtt_ms  = c.max_rtt_ms;
    if (c.send_errors) res.last_send_error = std::strerror(c.last_send_errno);
    if (terminate_flag.load()) { res.error = "interrupted"; return res; }
    if (c.sent == 0) {
        res.error = "probes could not be sent: " + res.last_send_error + " (check local firewall OUTPUT rules)";
        return res;
    }

    res.ok = true;
    Fin fin(c.tracks.size());
    for (size_t i = 0; i < c.tracks.size(); ++i) fin[i] = export_cells(c, c.tracks[i]);
    res.baseline = fin[0];
    res.baseline_dest_ttl = c.tracks[0].reached_ttl;
    const PassIndex idx = build_pass_index(c);
    res.ports.reserve(c.tracks.size() - 1);
    for (size_t i = 1; i < c.tracks.size(); ++i) res.ports.push_back(analyze_port(c, fin, idx, i));
    cross_check_fingerprints(res);

    pick_gateway(res, explicit_gw);
    for (auto& p : res.ports) p.gw_state = gw_state_of(p, res.gateway);

    if (o.resolve_names) {
        std::set<std::string> ips;
        for (const auto& t : c.tracks)
            for (const auto& s : t.slots) ips.insert(s.cell.all_ips.begin(), s.cell.all_ips.end());
        ips.insert(res.target);
        if (!res.gateway.ip.empty()) ips.insert(res.gateway.ip);
        if (!res.local_gateway.empty()) ips.insert(res.local_gateway);
        res.names = resolve_names(ips);
    }
    res.elapsed_s = std::chrono::duration<double>(Clock::now() - started).count();
    return res;
}

void print_firewalk_results(const FwTargetResult& r) {
    using namespace fw;
    Style st;
    st.on = ::isatty(STDOUT_FILENO) && std::getenv("NO_COLOR") == nullptr;
    std::ostringstream o;

    if (!r.ok) {
        o << "\n" << st.red() << "Firewalk to " << r.target << " could not run: " << r.error << st.reset() << "\n\n";
        std::cout << o.str() << std::flush;
        return;
    }

    size_t shown_ports = 0;
    for (const auto& p : r.ports) if (!p.control) ++shown_ports;
    const bool detail = shown_ports <= kDetailPorts;
    const bool ack = r.scan == FwScan::Ack;

    o << "\n" << st.bold() << "Firewalk to " << describe(st, r, r.target) << st.reset() << "\n"
      << "  source " << r.source << " | " << (r.scan == FwScan::Udp ? "" : "TCP ") << scan_word(r.scan) << " probes | hops " << r.first_ttl << "-"
      << r.max_hops << " | " << r.probes_sent << " probes, " << r.replies << " replies | "
      << num(r.elapsed_s) << "s\n"
      << "  source port " << (r.sport_mode == FwSport::PerTrack ? std::string("one per target port")
                                                                 : std::to_string(r.local_port) +
                                                                   (r.sport_mode == FwSport::Explicit ? " (set by --fw-sport)" : " (fixed for the run)"))
      << "\n  ICMP echo "
      << (r.baseline_dest_ttl ? "reached the target at hop " + std::to_string(r.baseline_dest_ttl)
                              : std::string("never reached the target"))
      << "\n  Legend: * = no reply, - = not probed. \"Hop N\" means the reply to a probe sent with TTL N.\n";
    if (ack)
        o << "  ACK mode: an RST means the packet got through; it does not say whether the port is open.\n";
    if (r.scan == FwScan::Udp)
        o << "  UDP mode: a datagram back = open, ICMP port unreachable from the target = closed, silence = open or\n"
             "  filtered (a service that ignores the probe looks like a drop).\n";
    if (r.first_ttl > 1)
        o << "  Hops 1-" << (r.first_ttl - 1) << " were not probed (--ttl " << r.first_ttl << ").\n";

    o << "\n" << st.bold() << "Gateway" << st.reset() << "\n";
    if (!r.gateway.ip.empty()) {
        o << "  " << describe(st, r, r.gateway.ip);
        if (r.gateway.hop > 0) o << " at hop " << r.gateway.hop;
        o << "\n  " << (r.gateway.hop == 0 && r.gateway.requested ? st.yellow() : st.dim()) << r.gateway.reason
          << st.reset() << "\n";
    } else {
        o << "  " << st.dim() << r.gateway.reason << st.reset() << "\n";
    }
    if (!r.local_gateway.empty())
        o << "  next hop from this host: " << describe(st, r, r.local_gateway) << "\n";
    else if (r.target_on_link)
        o << "  the target is on-link for this host (no gateway used)\n";

    if (detail) {
        for (const auto& p : r.ports) {
            if (p.control) continue;
            o << "\n" << st.cyan() << st.bold() << "=== Port " << p.port << proto_sfx(r.scan) << " " << std::string(50, '=')
              << st.reset() << "\n";
            print_path(o, st, r, p);
            print_explanation(o, st, r, p);
        }
    }

    print_devices(o, st, r);

    const bool show_gw = r.gateway.hop > 0;
    o << "\n" << st.bold() << "Summary" << st.reset() << "\n";
    size_t dropped = 0, through = 0;
    std::set<int> drop_points;
    for (const auto& p : r.ports) {
        if (p.verdict == FwVerdict::Dropped) { ++dropped; drop_points.insert(p.last_pass_ttl); }
        if ((p.verdict == FwVerdict::Open || p.verdict == FwVerdict::Closed ||
             p.verdict == FwVerdict::Unfiltered) && !p.intercepted) ++through;
    }
    if (detail) {
        o << "  " << pad("Port", 12) << pad("Result", 14) << pad("Confidence", 12)
          << (show_gw ? pad("Gateway", 14) : std::string()) << "Where\n";
        for (const auto& p : r.ports) {
            o << "  " << pad(std::to_string(p.port) + proto_sfx(r.scan), 12) << verdict_color(st, p.verdict)
              << pad(verdict_word(p.verdict), 14) << st.reset() << pad(confidence_word(p.confidence), 12)
              << (show_gw ? pad(gw_word(p.gw_state), 14) : std::string())
              << location(p) << (p.control ? "  (control)" : "") << "\n";
        }
    } else {

        struct Group {
            FwVerdict v; FwConfidence conf; std::string where; FwGwState gw;
            std::vector<uint16_t> ports;
        };
        std::vector<Group> groups;
        for (const auto& p : r.ports) {
            const std::string where = location(p);
            Group* hit = nullptr;
            for (auto& g : groups)
                if (g.v == p.verdict && g.conf == p.confidence && g.gw == p.gw_state && g.where == where) { hit = &g; break; }
            if (!hit) {
                groups.push_back(Group{p.verdict, p.confidence, where, p.gw_state, {}});
                hit = &groups.back();
            }
            hit->ports.push_back(p.port);
        }
        std::stable_sort(groups.begin(), groups.end(),
                         [](const Group& a, const Group& b) { return a.ports.size() > b.ports.size(); });
        for (const auto& g : groups) {
            o << "  " << verdict_color(st, g.v) << pad(verdict_word(g.v), 14) << st.reset()
              << pad(confidence_word(g.conf), 8) << (show_gw ? pad(gw_word(g.gw), 14) : std::string())
              << g.where << "  (" << g.ports.size() << " port" << (g.ports.size() == 1 ? "" : "s") << ")\n"
              << "      " << format_ranges(g.ports) << proto_sfx(r.scan) << "\n";
        }

        for (const auto& p : r.ports) {
            for (const auto& h : p.hints) o << "  " << st.yellow() << p.port << proto_sfx(r.scan) << ": " << h << st.reset() << "\n";
        }
    }
    if (dropped && through)
        o << "  => Some TCP ports get an answer while others are dropped: this points to port-specific filtering.\n";
    else if (dropped > 1 && !through && drop_points.size() == 1)
        o << "  => All dropped ports stop after the same hop and no TCP port got through: the filter may\n"
             "     affect all TCP (or all but ports not tested here).\n";

    if (r.discards.any()) {
        const FwDiscards& d = r.discards;
        std::vector<std::string> v;
        auto add = [&](const char* n, uint64_t x) { if (x) v.push_back(std::string(n) + " " + std::to_string(x)); };
        add("not-ours", d.wrong_port);
        add("bad-token", d.bad_serial);
        add("track-mismatch", d.track_mismatch);
        add("inner-mismatch", d.inner_mismatch);
        add("duplicate", d.duplicate);
        add("bad-flags", d.bad_flags);
        add("bad-payload", d.bad_payload);
        add("bad-checksum", d.bad_checksum);
        add("malformed", d.malformed);
        add("truncated", d.truncated);
        add("recv-errors", d.recv_errors);
        add("late(accepted)", d.late);
        add("untied-RST", d.untied_rst);
        o << st.dim() << "\nPackets not used: " << join(v, ", ")
          << "  (\"not-ours\" includes unrelated traffic seen by the raw sockets)" << st.reset() << "\n";
    }

    o << st.dim() << "\nLimits: results describe the forward path of these probes at this moment. Silent routers, ICMP rate\n"
         "limits, packet loss and load balancing can hide or mimic filtering; repeat the run before relying on it.\n"
      << st.reset();
    if (r.truncated)
        o << st.yellow() << "Probe budget exhausted: results are incomplete. Use fewer ports, a lower --fw-hop or --fw-retries.\n"
          << st.reset();
    if (r.send_errors)
        o << st.yellow() << r.send_errors << " probe(s) could not be sent: " << r.last_send_error << st.reset() << "\n";
    o << "\n";
    std::cout << o.str() << std::flush;
}
