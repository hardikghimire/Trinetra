#include "ndp.hpp"
#include "utils.hpp"
#include <atomic>
#include <thread>
#include <map>
#include <mutex>
#include <iostream>
#include <sstream>
#include <poll.h>
#include <netinet/icmp6.h>
#include <netinet/ip6.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <unistd.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/random.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <linux/filter.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/neighbour.h>

extern std::atomic<bool> terminate_flag;
std::string get_mac_vendor(const std::string& mac_address);

NdpOptions g_ndp_opts;
NdpPinSet  g_ndp_pins;

namespace {
using clock_t_ = std::chrono::steady_clock;

constexpr uint8_t ICMP6_NS_TYPE   = 135;
constexpr uint8_t ICMP6_NA_TYPE   = 136;
constexpr uint8_t ICMP6_RS_TYPE   = 133;
constexpr uint8_t ICMP6_RA_TYPE   = 134;
constexpr uint8_t ICMP6_ECHO_REQ  = 128;
constexpr uint8_t ICMP6_ECHO_REP  = 129;
constexpr uint8_t ICMP6_PARAMPROB = 4;
constexpr uint8_t NDO_SLLA     = 1;
constexpr uint8_t NDO_TLLA     = 2;
constexpr uint8_t NDO_PREFIX   = 3;
constexpr uint8_t NDO_MTU      = 5;
constexpr uint8_t NDO_RDNSS    = 25;
constexpr uint8_t NDO_DNSSL    = 31;
constexpr uint8_t NDO_ROUTE    = 24;
constexpr uint8_t DSTOPT_UNKNOWN_DISCARD_ICMP = 0x9E;
constexpr size_t  ETH_HDR_BASE    = 14;
constexpr size_t  IP6_HDR_LEN     = 40;
constexpr size_t  NS_FIXED_LEN    = 24;
constexpr size_t  RS_FIXED_LEN    = 8;
constexpr size_t  RA_FIXED_LEN    = 16;
constexpr size_t  ECHO_FIXED_LEN  = 8;
constexpr size_t  ECHO_PAYLOAD    = 8;
constexpr size_t  SLLA_OPT_LEN    = 8;
constexpr size_t  EXT_HDR_LEN     = 8;
constexpr size_t  MAX_RA_PREFIXES = NDP_MAX_RA_PREFIXES;
constexpr size_t  MAX_RA_DNS      = NDP_MAX_RA_DNS;
constexpr size_t  MAX_RA_ROUTES   = NDP_MAX_RA_ROUTES;
constexpr size_t  MAX_ROUTERS     = NDP_MAX_ROUTERS;

inline bool stop_requested() noexcept { return terminate_flag.load(std::memory_order_relaxed); }

struct Col { const char *r, *b, *g, *y, *red; };
const Col& col() noexcept
{
    static const Col on  {"\033[0m", "\033[1m", "\033[32m", "\033[93m", "\033[31m"};
    static const Col off {"", "", "", "", ""};
    static const bool tty = ::isatty(STDOUT_FILENO) != 0;
    return tty ? on : off;
}

std::string ip6s(const struct in6_addr& a)
{
    char buf[INET6_ADDRSTRLEN] = {0};
    if (!::inet_ntop(AF_INET6, &a, buf, sizeof(buf))) return "?";
    return buf;
}

std::string macs(const uint8_t* m)
{
    char b[18];
    std::snprintf(b, sizeof(b), "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    return b;
}

std::string mac_with_vendor(const uint8_t* m, bool tint = true)
{
    std::string s = macs(m);
    std::string v = get_mac_vendor(s);
    while (!v.empty() && (v.back() == '\n' || v.back() == '\r' || v.back() == ' ')) v.pop_back();
    for (char& ch : v)
        if (static_cast<unsigned char>(ch) < 0x20 || ch == 0x7f) ch = '?';
    if (v.empty() || v == "unknown") return s;
    return s + " (" + (tint ? col().g : "") + v + (tint ? col().r : "") + ")";
}

inline double secs_since(clock_t_::time_point t0) noexcept
{
    return std::chrono::duration<double>(clock_t_::now() - t0).count();
}

bool addr_is_pinnable(const struct in6_addr& a) noexcept
{
    return !IN6_IS_ADDR_UNSPECIFIED(&a) && !IN6_IS_ADDR_MULTICAST(&a) && !IN6_IS_ADDR_LOOPBACK(&a);
}

bool ifname_valid(const char* ifname) noexcept
{
    return ifname != nullptr && ifname[0] != '\0' && ::strnlen(ifname, IF_NAMESIZE) < IF_NAMESIZE;
}

struct FdGuard {
    int fd;
    explicit FdGuard(int f) noexcept : fd(f) {}
    ~FdGuard() noexcept { if (fd >= 0) ::close(fd); }
    FdGuard(const FdGuard&)            = delete;
    FdGuard& operator=(const FdGuard&) = delete;
};

bool iface_mac(const char* ifname, uint8_t out[6]) noexcept
{
    if (!ifname_valid(ifname)) return false;
    const int s = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) return false;
    struct ifreq ifr {};
    std::snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    uint8_t tmp[6] = {0};
    const bool ok = (::ioctl(s, SIOCGIFHWADDR, &ifr) == 0);
    ::close(s);
    if (!ok) return false;
    std::memcpy(tmp, ifr.ifr_hwaddr.sa_data, 6);
    if (!ndp_mac_usable(tmp)) return false;
    std::memcpy(out, tmp, 6);
    return true;
}

std::vector<struct in6_addr> iface_addrs6(const char* ifname)
{
    std::vector<struct in6_addr> v;
    if (!ifname_valid(ifname)) return v;
    struct ifaddrs* ifa = nullptr;
    if (::getifaddrs(&ifa) != 0) return v;
    for (struct ifaddrs* p = ifa; p != nullptr; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET6 || !p->ifa_name) continue;
        if (std::strcmp(p->ifa_name, ifname) != 0) continue;
        struct sockaddr_in6 sa {};
        std::memcpy(&sa, p->ifa_addr, sizeof(sa));
        v.push_back(sa.sin6_addr);
        if (v.size() >= 64) break;
    }
    ::freeifaddrs(ifa);
    return v;
}

bool addr_is_tentative(const char* ifname, const struct in6_addr& want) noexcept
{
    FILE* f = std::fopen("/proc/net/if_inet6", "re");
    if (!f) return false;
    char hex[40], dev[IF_NAMESIZE + 1];
    unsigned idx, plen, scope, flags;
    bool tentative = false;
    while (std::fscanf(f, "%32s %x %x %x %x %16s", hex, &idx, &plen, &scope, &flags, dev) == 6) {
        if (std::strcmp(dev, ifname) != 0) continue;
        uint8_t b[16];
        bool ok = std::strlen(hex) == 32;
        for (int i = 0; ok && i < 16; ++i) {
            unsigned v = 0;
            ok = std::sscanf(hex + 2 * i, "%2x", &v) == 1;
            b[i] = static_cast<uint8_t>(v);
        }
        if (ok && std::memcmp(b, &want, 16) == 0) { tentative = (flags & (0x40u | 0x08u)) != 0; break; }
    }
    std::fclose(f);
    return tentative;
}

bool iface_ll(const char* ifname, struct in6_addr& out)
{
    for (const auto& a : iface_addrs6(ifname))
        if (IN6_IS_ADDR_LINKLOCAL(&a) && !addr_is_tentative(ifname, a)) { out = a; return true; }
    return false;
}

bool iface_global(const char* ifname, struct in6_addr& out)
{
    for (const auto& a : iface_addrs6(ifname))
        if (!IN6_IS_ADDR_LINKLOCAL(&a) && addr_is_pinnable(a)) { out = a; return true; }
    return false;
}

bool iface_has_addr(const char* ifname, const struct in6_addr& want)
{
    for (const auto& a : iface_addrs6(ifname))
        if (std::memcmp(&a, &want, sizeof(a)) == 0) return true;
    return false;
}

bool resolve_probe_src(const char* ifname, NdpSrcMode mode, const struct in6_addr& want,
                       struct in6_addr& out, std::string& err)
{
    switch (mode) {
    case NdpSrcMode::LinkLocal:
        if (!iface_ll(ifname, out)) { err = std::string("no link-local IPv6 address on ") + ifname; return false; }
        return true;
    case NdpSrcMode::Global:
        if (!iface_global(ifname, out)) { err = std::string("no global/ULA IPv6 address on ") + ifname; return false; }
        return true;
    case NdpSrcMode::Dad:
        out = IN6ADDR_ANY_INIT;
        return true;
    case NdpSrcMode::Address:
        if (!iface_has_addr(ifname, want)) {
            err = ip6s(want) + " is not configured on " + ifname + " (replies could never reach us)";
            return false;
        }
        out = want;
        return true;
    }
    err = "bad source mode";
    return false;
}

uint16_t random_u16() noexcept
{
    uint16_t v = 0;
    for (int i = 0; i < 4; ++i) {
        const ssize_t r = ::getrandom(&v, sizeof(v), 0);
        if (r == static_cast<ssize_t>(sizeof(v))) return v;
        if (r < 0 && errno == EINTR) continue;
        break;
    }
    return static_cast<uint16_t>(::getpid() ^ (clock_t_::now().time_since_epoch().count() & 0xFFFF));
}

bool prefix_match(const struct in6_addr& a, const struct in6_addr& p, int len) noexcept
{
    if (len < 0 || len > 128) return false;
    const int full = len / 8;
    const int rem  = len % 8;
    if (full > 0 && std::memcmp(a.s6_addr, p.s6_addr, static_cast<size_t>(full)) != 0) return false;
    if (rem == 0) return true;
    const uint8_t mask = static_cast<uint8_t>(0xFF << (8 - rem));
    return (a.s6_addr[full] & mask) == (p.s6_addr[full] & mask);
}

struct NlNeighReq {
    struct nlmsghdr nh;
    struct ndmsg    nd;
    uint8_t         attrs[64];
};

bool nl_add_attr(NlNeighReq& r, uint16_t type, const void* data, size_t len) noexcept
{
    const size_t pos   = NLMSG_ALIGN(r.nh.nlmsg_len);
    const size_t total = pos + NLA_HDRLEN + len;
    if (total > sizeof(r)) return false;
    auto* base = reinterpret_cast<uint8_t*>(&r);
    struct nlattr na {};
    na.nla_len  = static_cast<uint16_t>(NLA_HDRLEN + len);
    na.nla_type = type;
    std::memcpy(base + pos, &na, sizeof(na));
    std::memcpy(base + pos + NLA_HDRLEN, data, len);
    r.nh.nlmsg_len = static_cast<uint32_t>(total);
    return true;
}

uint32_t next_nl_seq() noexcept
{
    static std::atomic<uint32_t> counter{
        static_cast<uint32_t>(std::chrono::steady_clock::now().time_since_epoch().count()) ^
        static_cast<uint32_t>(::getpid())};
    return counter.fetch_add(1, std::memory_order_relaxed) + 1;
}

int open_netlink(uint32_t& portid) noexcept
{
    int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return -1;
    struct timeval tv {};
    tv.tv_sec = 2;
    struct sockaddr_nl local {};
    local.nl_family = AF_NETLINK;
    socklen_t llen = sizeof(local);
    if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0 ||
        ::bind(fd, reinterpret_cast<struct sockaddr*>(&local), sizeof(local)) < 0 ||
        ::getsockname(fd, reinterpret_cast<struct sockaddr*>(&local), &llen) < 0) {
        const int saved = errno;
        ::close(fd);
        errno = saved;
        return -1;
    }
    portid = local.nl_pid;
    return fd;
}

bool nl_send(int fd, const void* req, size_t len) noexcept
{
    struct sockaddr_nl kernel {};
    kernel.nl_family = AF_NETLINK;
    ssize_t sent;
    do {
        sent = ::sendto(fd, req, len, 0, reinterpret_cast<struct sockaddr*>(&kernel), sizeof(kernel));
    } while (sent < 0 && errno == EINTR);
    if (sent != static_cast<ssize_t>(len)) {
        if (sent >= 0) errno = EIO;
        return false;
    }
    return true;
}

ssize_t nl_recv(int fd, uint8_t* buf, size_t cap) noexcept
{
    for (;;) {
        struct sockaddr_nl from {};
        struct iovec iov { buf, cap };
        struct msghdr msg {};
        msg.msg_name    = &from;
        msg.msg_namelen = sizeof(from);
        msg.msg_iov     = &iov;
        msg.msg_iovlen  = 1;
        ssize_t n = ::recvmsg(fd, &msg, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (msg.msg_flags & MSG_TRUNC) { errno = EMSGSIZE; return -1; }
        if (msg.msg_namelen != sizeof(from) || from.nl_family != AF_NETLINK || from.nl_pid != 0) continue;
        return n;
    }
}

bool nl_neigh_request(uint16_t type, uint16_t flags, unsigned ifindex,
                      const struct in6_addr& ip, const uint8_t* mac, uint16_t state) noexcept
{
    NlNeighReq req {};
    req.nh.nlmsg_len   = NLMSG_LENGTH(sizeof(struct ndmsg));
    req.nh.nlmsg_type  = type;
    req.nh.nlmsg_flags = flags;
    req.nh.nlmsg_seq   = next_nl_seq();
    req.nd.ndm_family  = AF_INET6;
    req.nd.ndm_ifindex = static_cast<int>(ifindex);
    req.nd.ndm_state   = state;

    if (!nl_add_attr(req, NDA_DST, &ip, sizeof(ip))) { errno = EMSGSIZE; return false; }
    if (mac && !nl_add_attr(req, NDA_LLADDR, mac, 6)) { errno = EMSGSIZE; return false; }

    uint32_t portid = 0;
    int fd = open_netlink(portid);
    if (fd < 0) return false;
    FdGuard guard{fd};
    if (!nl_send(fd, &req, req.nh.nlmsg_len)) return false;

    alignas(8) uint8_t buf[8192];
    for (int attempt = 0; attempt < 8; ++attempt) {
        ssize_t n = nl_recv(fd, buf, sizeof(buf));
        if (n < 0) return false;
        size_t remaining = static_cast<size_t>(n);
        const struct nlmsghdr* nh = reinterpret_cast<const struct nlmsghdr*>(buf);
        while (NLMSG_OK(nh, remaining)) {
            if (nh->nlmsg_seq == req.nh.nlmsg_seq && nh->nlmsg_pid == portid &&
                nh->nlmsg_type == NLMSG_ERROR) {
                if (nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr))) { errno = EBADMSG; return false; }
                struct nlmsgerr err {};
                std::memcpy(&err, NLMSG_DATA(nh), sizeof(err));
                if (err.error == 0) return true;
                errno = -err.error;
                return false;
            }
            nh = NLMSG_NEXT(nh, remaining);
        }
    }
    errno = ETIMEDOUT;
    return false;
}

bool read_neighbor_table(int ifindex, NdpNeighborMap& out, NdpKeySet* perm)
{
    out.clear();
    if (perm) perm->clear();
    if (ifindex <= 0) return false;

    uint32_t portid = 0;
    int fd = open_netlink(portid);
    if (fd < 0) return false;
    FdGuard guard{fd};

    struct {
        struct nlmsghdr nh;
        struct ndmsg    nd;
    } req {};
    req.nh.nlmsg_len   = NLMSG_LENGTH(sizeof(struct ndmsg));
    req.nh.nlmsg_type  = RTM_GETNEIGH;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nh.nlmsg_seq   = next_nl_seq();
    req.nd.ndm_family  = AF_INET6;
    if (!nl_send(fd, &req, req.nh.nlmsg_len)) return false;

    constexpr size_t   kMaxEntries = 200000;
    constexpr uint16_t kUsable = NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE | NUD_PERMANENT;
    std::vector<uint8_t> buf(65536);

    for (int iter = 0; iter < 100000; ++iter) {
        ssize_t n = nl_recv(fd, buf.data(), buf.size());
        if (n < 0) return false;
        size_t remaining = static_cast<size_t>(n);
        const struct nlmsghdr* nh = reinterpret_cast<const struct nlmsghdr*>(buf.data());
        while (NLMSG_OK(nh, remaining)) {
            if (nh->nlmsg_seq == req.nh.nlmsg_seq && nh->nlmsg_pid == portid) {
                if (nh->nlmsg_type == NLMSG_DONE) return true;
                if (nh->nlmsg_type == NLMSG_ERROR) { errno = EPROTO; return false; }
                if (nh->nlmsg_type == RTM_NEWNEIGH && nh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct ndmsg))) {
                    struct ndmsg nd {};
                    std::memcpy(&nd, NLMSG_DATA(nh), sizeof(nd));
                    if (nd.ndm_family == AF_INET6 && nd.ndm_ifindex == ifindex && (nd.ndm_state & kUsable)) {
                        const uint8_t* p = reinterpret_cast<const uint8_t*>(nh) + NLMSG_LENGTH(sizeof(struct ndmsg));
                        size_t left = nh->nlmsg_len - NLMSG_LENGTH(sizeof(struct ndmsg));
                        struct in6_addr dst {};
                        std::array<uint8_t, 6> lladdr {};
                        bool have_dst = false, have_ll = false;
                        while (left >= NLA_HDRLEN) {
                            struct nlattr na {};
                            std::memcpy(&na, p, sizeof(na));
                            if (na.nla_len < NLA_HDRLEN || na.nla_len > left) break;
                            const size_t   plen  = na.nla_len - NLA_HDRLEN;
                            const uint16_t atype = na.nla_type & NLA_TYPE_MASK;
                            if (atype == NDA_DST && plen == 16) {
                                std::memcpy(&dst, p + NLA_HDRLEN, 16);
                                have_dst = true;
                            } else if (atype == NDA_LLADDR && plen == 6) {
                                std::memcpy(lladdr.data(), p + NLA_HDRLEN, 6);
                                have_ll = true;
                            }
                            const size_t step = NLA_ALIGN(na.nla_len);
                            if (step >= left) break;
                            p += step;
                            left -= step;
                        }
                        if (have_dst && !IN6_IS_ADDR_MULTICAST(&dst)) {
                            if (perm && (nd.ndm_state & NUD_PERMANENT) && perm->size() < kMaxEntries)
                                perm->insert(icmp_detail::make_icmp6_key(dst));
                            if (have_ll && ndp_mac_usable(lladdr.data()) && out.size() < kMaxEntries)
                                out[icmp_detail::make_icmp6_key(dst)] = lladdr;
                        }
                    }
                }
            }
            nh = NLMSG_NEXT(nh, remaining);
        }
    }
    errno = ETIMEDOUT;
    return false;
}

struct NdFrame {
    uint8_t         eth_src[6];
    uint8_t         eth_dst[6];
    struct in6_addr src;
    struct in6_addr dst;
    uint8_t         hop_limit;
    const uint8_t*  icmp;
    size_t          icmp_len;
};

inline uint16_t rd16(const uint8_t* p) noexcept { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
inline uint32_t rd32(const uint8_t* p) noexcept
{
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8)  |  static_cast<uint32_t>(p[3]);
}

bool parse_nd_frame(const uint8_t* f, size_t len, NdFrame& o) noexcept
{
    if (!f || len < ETH_HDR_BASE + IP6_HDR_LEN + 4) return false;
    std::memcpy(o.eth_dst, f, 6);
    std::memcpy(o.eth_src, f + 6, 6);
    size_t   off = 12;
    uint16_t et  = rd16(f + off);
    off += 2;
    size_t tags = 0;
    while (et == 0x8100 || et == 0x88a8 || et == 0x9100) {
        if (++tags > NDP_MAX_VLAN_TAGS || len < off + 4) return false;
        off += 2;
        et   = rd16(f + off);
        off += 2;
    }
    if (et != 0x86DD || len < off + IP6_HDR_LEN) return false;
    const uint8_t* ip = f + off;
    if ((ip[0] >> 4) != 6) return false;
    const size_t payload_len = rd16(ip + 4);
    if (payload_len == 0 || payload_len > len - off - IP6_HDR_LEN) return false;
    uint8_t nh = ip[6];
    o.hop_limit = ip[7];
    std::memcpy(&o.src, ip + 8, 16);
    std::memcpy(&o.dst, ip + 24, 16);

    const uint8_t* pl  = ip + IP6_HDR_LEN;
    size_t         pos = 0;
    size_t         rem = payload_len;
    for (size_t i = 0; i < NDP_MAX_EXT_HEADERS && (nh == 0 || nh == 43 || nh == 60); ++i) {
        if (rem < 8) return false;
        const size_t hl = (static_cast<size_t>(pl[pos + 1]) + 1) * 8;
        if (hl > rem) return false;
        nh   = pl[pos];
        pos += hl;
        rem -= hl;
    }
    if (nh != IPPROTO_ICMPV6 || rem < 4) return false;
    o.icmp     = pl + pos;
    o.icmp_len = rem;
    return true;
}

bool nd_header_ok(const NdFrame& n, uint8_t type) noexcept
{
    if (n.hop_limit != 255) return false;
    if (n.icmp[0] != type || n.icmp[1] != 0) return false;
    return icmp_detail::icmp6_checksum_ok(n.src, n.dst, n.icmp, n.icmp_len);
}

template <typename F>
bool walk_options(const uint8_t* p, size_t len, size_t off, F&& f)
{
    while (off < len) {
        if (len - off < 2) return false;
        const size_t olen = static_cast<size_t>(p[off + 1]) * 8;
        if (olen == 0 || olen > len - off) return false;
        f(p[off], p + off, olen);
        off += olen;
    }
    return true;
}

bool options_ok(const uint8_t* p, size_t len, size_t off) noexcept
{
    return walk_options(p, len, off, [](uint8_t, const uint8_t*, size_t) {});
}

bool find_lla_option(const uint8_t* p, size_t len, size_t off, uint8_t want_type, uint8_t out[6]) noexcept
{
    bool found = false;
    const bool ok = walk_options(p, len, off, [&](uint8_t t, const uint8_t* o, size_t olen) {
        if (t == want_type && !found && olen == 8) {
            std::memcpy(out, o + 2, 6);
            found = true;
        }
    });
    return ok && found;
}

bool parse_ra(const NdFrame& n, NdpRouter& r)
{
    if (n.icmp_len < RA_FIXED_LEN) return false;
    if (!IN6_IS_ADDR_LINKLOCAL(&n.src)) return false;
    const uint8_t* p = n.icmp;
    r = NdpRouter{};
    r.src           = n.src;
    r.cur_hop_limit = p[4];
    r.managed       = (p[5] & 0x80) != 0;
    r.other         = (p[5] & 0x40) != 0;
    r.home_agent    = (p[5] & 0x20) != 0;
    r.pref          = static_cast<uint8_t>((p[5] >> 3) & 0x03);
    r.lifetime      = rd16(p + 6);
    r.reachable_ms  = rd32(p + 8);
    r.retrans_ms    = rd32(p + 12);
    r.n_ra          = 1;
    if (ndp_mac_usable(n.eth_src)) { std::memcpy(r.l2, n.eth_src, 6); r.has_l2 = true; }

    bool    slla_seen = false;
    uint8_t slla_first[6] = {0, 0, 0, 0, 0, 0};
    const auto malformed = [&r]() noexcept { if (r.malformed_options < UINT32_MAX) ++r.malformed_options; };

    const bool ok = walk_options(p, n.icmp_len, RA_FIXED_LEN, [&](uint8_t t, const uint8_t* o, size_t olen) {
        switch (t) {
        case NDO_SLLA:
            if (olen != 8) { malformed(); break; }
            if (!slla_seen) {
                slla_seen = true;
                std::memcpy(slla_first, o + 2, 6);
                if (ndp_mac_usable(o + 2)) { std::memcpy(r.l2, o + 2, 6); r.has_l2 = true; }
                else r.slla_unusable = true;
            } else if (std::memcmp(slla_first, o + 2, 6) != 0) {
                r.slla_conflict = true;
                std::memcpy(r.slla_alt, o + 2, 6);
            }
            break;
        case NDO_PREFIX: {
            if (olen != 32 || o[2] > 128) { malformed(); break; }
            if (r.prefixes.size() >= MAX_RA_PREFIXES) { r.truncated = true; break; }
            NdpRaPrefix pf;
            pf.len        = o[2];
            pf.on_link    = (o[3] & 0x80) != 0;
            pf.autonomous = (o[3] & 0x40) != 0;
            pf.valid_lt   = rd32(o + 4);
            pf.pref_lt    = rd32(o + 8);
            std::memcpy(&pf.prefix, o + 16, 16);
            r.prefixes.push_back(pf);
            break;
        }
        case NDO_MTU:
            if (olen != 8) { malformed(); break; }
            r.has_mtu = true;
            r.mtu     = rd32(o + 4);
            break;
        case NDO_RDNSS: {
            if (olen < 24 || (olen - 8) % 16 != 0) { malformed(); break; }
            const uint32_t lt = rd32(o + 4);
            if (lt > r.rdnss_lifetime) r.rdnss_lifetime = lt;
            for (size_t a = 8; a + 16 <= olen; a += 16) {
                if (r.rdnss.size() >= MAX_RA_DNS) { r.truncated = true; break; }
                struct in6_addr d {};
                std::memcpy(&d, o + a, 16);
                r.rdnss.push_back(d);
                r.rdnss_lifetimes.push_back(lt);
            }
            break;
        }
        case NDO_DNSSL: {
            if (olen < 16) { malformed(); break; }
            const uint32_t lt = rd32(o + 4);
            std::string name;
            size_t pos = 8;
            while (pos < olen) {
                const uint8_t l = o[pos++];
                if (l == 0) {
                    if (name.size() > 253) {
                        malformed();
                    } else if (!name.empty()) {
                        if (r.dnssl.size() >= MAX_RA_DNS) { r.truncated = true; name.clear(); break; }
                        r.dnssl.push_back(name);
                        r.dnssl_lifetimes.push_back(lt);
                    }
                    name.clear();
                    continue;
                }
                if (l > 63 || pos + l > olen) { malformed(); name.clear(); break; }
                if (!name.empty()) name += '.';
                for (size_t k = 0; k < l; ++k) {
                    const uint8_t ch = o[pos + k];
                    name += (ch >= 0x21 && ch <= 0x7e) ? static_cast<char>(ch) : '?';
                }
                pos += l;
            }
            if (!name.empty()) malformed();
            break;
        }
        case NDO_ROUTE: {
            const size_t units = olen / 8;
            const uint8_t plen = o[2];
            const bool fits = units <= 3 && plen <= 128 &&
                              ((plen == 0) || (plen <= 64 && units >= 2) || units == 3);
            if (!fits) { malformed(); break; }
            if (r.routes.size() >= MAX_RA_ROUTES) { r.truncated = true; break; }
            NdpRaRoute rt;
            rt.len      = plen;
            rt.pref     = static_cast<uint8_t>((o[3] >> 3) & 0x03);
            rt.lifetime = rd32(o + 4);
            std::memcpy(&rt.prefix, o + 8, olen - 8);
            r.routes.push_back(rt);
            break;
        }
        default: break;
        }
    });
    if (!ok) return false;

    NdpRaScalars sc;
    sc.managed    = r.managed;
    sc.other      = r.other;
    sc.home_agent = r.home_agent;
    sc.pref       = r.pref;
    sc.hop        = r.cur_hop_limit;
    sc.lifetime   = r.lifetime;
    sc.has_mtu    = r.has_mtu;
    sc.mtu        = r.mtu;
    r.variants.push_back(sc);
    return true;
}

enum class Ev : uint8_t { Ns, Na, Rs, Ra, Dad, Echo, ParamErr };

class HostTable {
public:
    bool full() const noexcept { return full_; }
    void touch(const struct in6_addr& ip, const uint8_t* mac, Ev ev, double t, bool router)
    {
        if (IN6_IS_ADDR_UNSPECIFIED(&ip) || IN6_IS_ADDR_MULTICAST(&ip)) return;
        const auto key = icmp_detail::make_icmp6_key(ip);
        auto it = idx_.find(key);
        size_t i;
        if (it == idx_.end()) {
            if (v_.size() >= NDP_MAX_TRACKED_HOSTS) { full_ = true; return; }
            i = v_.size();
            idx_.emplace(key, i);
            v_.emplace_back();
            v_[i].ip      = ip;
            v_[i].first_s = t;
        } else {
            i = it->second;
        }
        NdpHostEntry& e = v_[i];
        e.last_s = t;
        if (router) e.is_router = true;
        switch (ev) {
        case Ev::Ns:       ++e.n_ns;   break;
        case Ev::Na:       ++e.n_na;   break;
        case Ev::Rs:       ++e.n_rs;   break;
        case Ev::Ra:       ++e.n_ra;   break;
        case Ev::Dad:      ++e.n_dad;  break;
        case Ev::Echo:     ++e.n_echo; break;
        case Ev::ParamErr: ++e.n_perr; break;
        }
        if (mac && ndp_mac_usable(mac)) {
            if (!e.has_mac) {
                std::memcpy(e.mac, mac, 6);
                e.has_mac = true;
            } else if (!e.mac_conflict && std::memcmp(e.mac, mac, 6) != 0) {
                e.mac_conflict = true;
                std::memcpy(e.alt_mac, mac, 6);
            }
        }
    }
    std::vector<NdpHostEntry>& entries() noexcept { return v_; }
private:
    std::unordered_map<icmp_detail::Icmp6Key, size_t, icmp_detail::Icmp6KeyHash> idx_;
    std::vector<NdpHostEntry> v_;
    bool full_ = false;
};

void sort_hosts(std::vector<NdpHostEntry>& v)
{
    std::sort(v.begin(), v.end(), [](const NdpHostEntry& a, const NdpHostEntry& b) {
        return std::memcmp(a.ip.s6_addr, b.ip.s6_addr, 16) < 0;
    });
}

bool merge_router(std::vector<NdpRouter>& routers, const NdpRouter& r)
{
    for (auto& e : routers) {
        if (std::memcmp(&e.src, &r.src, 16) != 0) continue;
        NdpRouter m = r;
        m.n_ra          = e.n_ra + 1;
        m.l2_conflict   = e.l2_conflict;
        m.truncated     = e.truncated || r.truncated;
        m.slla_conflict = e.slla_conflict || r.slla_conflict;
        m.slla_unusable = e.slla_unusable || r.slla_unusable;
        if (!r.slla_conflict && e.slla_conflict) std::memcpy(m.slla_alt, e.slla_alt, 6);
        m.malformed_options = e.malformed_options > UINT32_MAX - r.malformed_options
                                  ? UINT32_MAX : e.malformed_options + r.malformed_options;
        m.variants           = e.variants;
        m.variants_truncated = e.variants_truncated || r.variants_truncated;
        for (const NdpRaScalars& v : r.variants) {
            if (std::find(m.variants.begin(), m.variants.end(), v) != m.variants.end()) continue;
            if (m.variants.size() >= NDP_MAX_RA_VARIANTS) { m.variants_truncated = true; break; }
            m.variants.push_back(v);
        }
        if (!r.has_mtu && e.has_mtu) { m.has_mtu = true; m.mtu = e.mtu; }
        if (e.has_l2 && r.has_l2 && std::memcmp(e.l2, r.l2, 6) != 0) m.l2_conflict = true;
        if (!r.has_l2 && e.has_l2) { std::memcpy(m.l2, e.l2, 6); m.has_l2 = true; }

        for (const NdpRaPrefix& old : e.prefixes) {
            bool have = false;
            for (const NdpRaPrefix& cur : m.prefixes)
                if (cur.len == old.len && std::memcmp(&cur.prefix, &old.prefix, 16) == 0) { have = true; break; }
            if (have) continue;
            if (m.prefixes.size() >= MAX_RA_PREFIXES) { m.truncated = true; break; }
            m.prefixes.push_back(old);
        }
        for (size_t i = 0; i < e.rdnss.size(); ++i) {
            bool have = false;
            for (const auto& cur : m.rdnss) if (std::memcmp(&cur, &e.rdnss[i], 16) == 0) { have = true; break; }
            if (have) continue;
            if (m.rdnss.size() >= MAX_RA_DNS) { m.truncated = true; break; }
            m.rdnss.push_back(e.rdnss[i]);
            m.rdnss_lifetimes.push_back(i < e.rdnss_lifetimes.size() ? e.rdnss_lifetimes[i] : 0);
        }
        for (size_t i = 0; i < e.dnssl.size(); ++i) {
            if (std::find(m.dnssl.begin(), m.dnssl.end(), e.dnssl[i]) != m.dnssl.end()) continue;
            if (m.dnssl.size() >= MAX_RA_DNS) { m.truncated = true; break; }
            m.dnssl.push_back(e.dnssl[i]);
            m.dnssl_lifetimes.push_back(i < e.dnssl_lifetimes.size() ? e.dnssl_lifetimes[i] : 0);
        }
        for (const NdpRaRoute& old : e.routes) {
            bool have = false;
            for (const NdpRaRoute& cur : m.routes)
                if (cur.len == old.len && std::memcmp(&cur.prefix, &old.prefix, 16) == 0) { have = true; break; }
            if (have) continue;
            if (m.routes.size() >= MAX_RA_ROUTES) { m.truncated = true; break; }
            m.routes.push_back(old);
        }
        m.rdnss_lifetime = std::max(m.rdnss_lifetime, e.rdnss_lifetime);
        e = std::move(m);
        return true;
    }
    if (routers.size() >= MAX_ROUTERS) return false;
    routers.push_back(r);
    return true;
}
}

std::string ndp_canonical_ip6(const std::string& ip)
{
    struct in6_addr a {};
    if (::inet_pton(AF_INET6, ip.c_str(), &a) != 1) return std::string();
    char buf[INET6_ADDRSTRLEN] = {0};
    if (!::inet_ntop(AF_INET6, &a, buf, sizeof(buf))) return std::string();
    return std::string(buf);
}

bool ndp_attach_frame_filter(int fd, bool include_arp) noexcept
{
    constexpr size_t kCap = 128;
    struct sock_filter code[kCap];
    size_t n = 0;
    const auto put = [&](uint16_t op, uint32_t k, uint8_t jt, uint8_t jf) noexcept {
        if (n < kCap) code[n] = sock_filter{op, jt, jf, k};
        ++n;
    };
    const auto load = [&](uint16_t size, uint32_t off) noexcept {
        put(static_cast<uint16_t>(BPF_LD | size | BPF_ABS), off, 0, 0);
    };
    const auto ret = [&](uint32_t v) noexcept { put(static_cast<uint16_t>(BPF_RET | BPF_K), v, 0, 0); };
    const auto jeq = [&](uint32_t k, uint8_t jt, uint8_t jf) noexcept {
        put(static_cast<uint16_t>(BPF_JMP | BPF_JEQ | BPF_K), k, jt, jf);
    };

    for (uint32_t depth = 0; depth <= NDP_MAX_VLAN_TAGS; ++depth) {
        const uint32_t shift = depth * 4;
        load(BPF_H, 12 + shift);
        if (include_arp) {
            jeq(ETH_P_ARP, 0, 1);
            ret(0x00040000u);
        }
        jeq(ETH_P_IPV6, 0, 10);
        load(BPF_B, 20 + shift);
        for (uint32_t next : {58u, 0u, 43u, 60u}) {
            jeq(next, 0, 1);
            ret(0x00040000u);
        }
        ret(0);
        if (depth < NDP_MAX_VLAN_TAGS) {
            jeq(0x8100, 3, 0);
            jeq(0x88a8, 2, 0);
            jeq(0x9100, 1, 0);
            ret(0);
        }
    }
    ret(0);
    if (n > kCap) { errno = EMSGSIZE; return false; }

    struct sock_fprog prog {};
    prog.len    = static_cast<unsigned short>(n);
    prog.filter = code;
    return ::setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) == 0;
}

bool ndp_mac_usable(const uint8_t* mac) noexcept
{
    if (!mac) return false;
    if (mac[0] & 0x01) return false;
    return (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0;
}

void ndp_solicited_node(const struct in6_addr& target, struct in6_addr& out) noexcept
{
    std::memset(&out, 0, sizeof(out));
    out.s6_addr[0]  = 0xff;
    out.s6_addr[1]  = 0x02;
    out.s6_addr[11] = 0x01;
    out.s6_addr[12] = 0xff;
    out.s6_addr[13] = target.s6_addr[13];
    out.s6_addr[14] = target.s6_addr[14];
    out.s6_addr[15] = target.s6_addr[15];
}

void ndp_multicast_mac(const struct in6_addr& group, uint8_t out[6]) noexcept
{
    out[0] = 0x33;
    out[1] = 0x33;
    std::memcpy(out + 2, group.s6_addr + 12, 4);
}

uint16_t ndp_icmp6_checksum(const struct in6_addr& src, const struct in6_addr& dst,
                            const uint8_t* msg, size_t len) noexcept
{
    uint64_t sum = 0;
    for (int i = 0; i < 16; i += 2) {
        sum += (static_cast<uint32_t>(src.s6_addr[i]) << 8) | src.s6_addr[i + 1];
        sum += (static_cast<uint32_t>(dst.s6_addr[i]) << 8) | dst.s6_addr[i + 1];
    }
    sum += static_cast<uint32_t>(len >> 16);
    sum += static_cast<uint32_t>(len & 0xFFFFu);
    sum += IPPROTO_ICMPV6;
    size_t i = 0;
    for (; i + 1 < len; i += 2) sum += (static_cast<uint32_t>(msg[i]) << 8) | msg[i + 1];
    if (i < len) sum += static_cast<uint32_t>(msg[i]) << 8;
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

std::string ndp_default_interface()
{
    std::string best;
    struct if_nameindex* list = ::if_nameindex();
    if (!list) return best;
    const int s = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    for (struct if_nameindex* p = list; p->if_index != 0 && p->if_name != nullptr; ++p) {
        if (s >= 0) {
            struct ifreq ifr {};
            std::snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", p->if_name);
            if (::ioctl(s, SIOCGIFFLAGS, &ifr) != 0) continue;
            if (!(ifr.ifr_flags & IFF_UP) || (ifr.ifr_flags & IFF_LOOPBACK)) continue;
        }
        struct in6_addr ll {};
        if (iface_ll(p->if_name, ll)) { best = p->if_name; break; }
    }
    if (s >= 0) ::close(s);
    ::if_freenameindex(list);
    return best;
}

bool ndp_parse_src_mode(const std::string& s, NdpSrcMode& mode, struct in6_addr& addr)
{
    addr = IN6ADDR_ANY_INIT;
    if (s == "ll" || s == "link-local") { mode = NdpSrcMode::LinkLocal; return true; }
    if (s == "global")                  { mode = NdpSrcMode::Global;    return true; }
    if (s == "dad" || s == "::")        { mode = NdpSrcMode::Dad;       return true; }
    struct in6_addr a {};
    if (::inet_pton(AF_INET6, s.c_str(), &a) != 1) return false;
    if (!addr_is_pinnable(a)) return false;
    mode = NdpSrcMode::Address;
    addr = a;
    return true;
}

bool ndp_parse_guess_prefix(const std::string& s, struct in6_addr& base, int& len, std::string& err)
{
    if (s.empty() || s.size() > 80) { err = "empty or oversized prefix"; return false; }
    std::string addr = s;
    int plen = 64;
    const size_t slash = s.find('/');
    if (slash != std::string::npos) {
        addr = s.substr(0, slash);
        const std::string l = s.substr(slash + 1);
        if (l.empty() || l.size() > 3 || l.find_first_not_of("0123456789") != std::string::npos) {
            err = "prefix length must be a number";
            return false;
        }
        plen = std::atoi(l.c_str());
    }
    if (plen < 64 || plen > 120) { err = "prefix length must be between 64 and 120"; return false; }
    struct in6_addr a {};
    if (::inet_pton(AF_INET6, addr.c_str(), &a) != 1) { err = "not a valid IPv6 prefix"; return false; }
    if (IN6_IS_ADDR_MULTICAST(&a) || IN6_IS_ADDR_LOOPBACK(&a)) { err = "multicast/loopback prefixes cannot be probed"; return false; }
    for (int bit = plen; bit < 128; ++bit) a.s6_addr[bit / 8] &= static_cast<uint8_t>(~(0x80u >> (bit % 8)));
    base = a;
    len  = plen;
    return true;
}

void ndp_apply_eth_options(NdpFrameSpec& spec, const EthArpOptions& eth, const uint8_t real_mac[6])
{
    std::memcpy(spec.src_mac, eth.use_custom_src_mac ? eth.custom_src_mac : real_mac, 6);
    std::memcpy(spec.slla, real_mac, 6);
    spec.vlan_ids.clear();
    for (uint16_t vid : eth.vlan_ids) {
        if (spec.vlan_ids.size() >= NDP_MAX_VLAN_TAGS) break;
        spec.vlan_ids.push_back(static_cast<uint16_t>(vid & 0x0FFFu));
    }
    spec.padding_size   = eth.padding_size;
    spec.random_padding = eth.random_padding;
}

size_t ndp_build_frame(const NdpFrameSpec& s, uint8_t* out, size_t cap) noexcept
{
    if (!out) return 0;
    const size_t tags = s.vlan_ids.size();
    if (tags > NDP_MAX_VLAN_TAGS) return 0;

    const bool unspecified_src = IN6_IS_ADDR_UNSPECIFIED(&s.src_ip);
    const bool with_slla       = s.include_slla && !unspecified_src;
    size_t  l4     = 0;
    size_t  ext    = 0;
    uint8_t ip_nh  = IPPROTO_ICMPV6;
    switch (s.kind) {
    case NdpMsg::NeighborSolicit:   l4 = NS_FIXED_LEN + (with_slla ? SLLA_OPT_LEN : 0); break;
    case NdpMsg::RouterSolicit:     l4 = RS_FIXED_LEN + (with_slla ? SLLA_OPT_LEN : 0); break;
    case NdpMsg::EchoRequest:       l4 = ECHO_FIXED_LEN + ECHO_PAYLOAD; break;
    case NdpMsg::EchoRequestBadOpt: l4 = ECHO_FIXED_LEN + ECHO_PAYLOAD; ext = EXT_HDR_LEN; ip_nh = 60; break;
    default: return 0;
    }

    const size_t eth_len = ETH_HDR_BASE + tags * 4;
    const size_t total   = eth_len + IP6_HDR_LEN + ext + l4 + s.padding_size;
    if (total > NDP_MAX_FRAME || total > cap) return 0;

    std::memset(out, 0, total);
    std::memcpy(out, s.dst_mac, 6);
    std::memcpy(out + 6, s.src_mac, 6);

    size_t off = 12;
    for (uint16_t vid : s.vlan_ids) {
        out[off++] = 0x81;
        out[off++] = 0x00;
        out[off++] = static_cast<uint8_t>((vid >> 8) & 0x0F);
        out[off++] = static_cast<uint8_t>(vid & 0xFF);
    }
    out[off++] = 0x86;
    out[off++] = 0xDD;

    uint8_t* ip6 = out + off;
    const size_t payload = ext + l4;
    ip6[0] = 0x60;
    ip6[4] = static_cast<uint8_t>((payload >> 8) & 0xFF);
    ip6[5] = static_cast<uint8_t>(payload & 0xFF);
    ip6[6] = ip_nh;
    ip6[7] = s.hop_limit;
    std::memcpy(ip6 + 8,  &s.src_ip, 16);
    std::memcpy(ip6 + 24, &s.dst_ip, 16);

    if (ext) {
        uint8_t* eh = ip6 + IP6_HDR_LEN;
        eh[0] = IPPROTO_ICMPV6;
        eh[1] = 0;
        eh[2] = DSTOPT_UNKNOWN_DISCARD_ICMP;
        eh[3] = 4;
    }

    uint8_t* icmp = ip6 + IP6_HDR_LEN + ext;
    switch (s.kind) {
    case NdpMsg::NeighborSolicit:
        icmp[0] = ICMP6_NS_TYPE;
        std::memcpy(icmp + 8, &s.target, 16);
        if (with_slla) {
            icmp[24] = NDO_SLLA;
            icmp[25] = s.slla_units;
            std::memcpy(icmp + 26, s.slla, 6);
        }
        break;
    case NdpMsg::RouterSolicit:
        icmp[0] = ICMP6_RS_TYPE;
        if (with_slla) {
            icmp[8] = NDO_SLLA;
            icmp[9] = s.slla_units;
            std::memcpy(icmp + 10, s.slla, 6);
        }
        break;
    case NdpMsg::EchoRequest:
    case NdpMsg::EchoRequestBadOpt:
        icmp[0] = ICMP6_ECHO_REQ;
        icmp[4] = static_cast<uint8_t>(s.echo_id >> 8);
        icmp[5] = static_cast<uint8_t>(s.echo_id & 0xFF);
        icmp[6] = static_cast<uint8_t>(s.echo_seq >> 8);
        icmp[7] = static_cast<uint8_t>(s.echo_seq & 0xFF);
        std::memcpy(icmp + 8, "shivndp", 7);
        break;
    default: return 0;
    }
    const uint16_t ck = ndp_icmp6_checksum(s.src_ip, s.dst_ip, icmp, l4);
    icmp[2] = static_cast<uint8_t>((ck >> 8) & 0xFF);
    icmp[3] = static_cast<uint8_t>(ck & 0xFF);

    if (s.padding_size > 0 && s.random_padding) {
        uint8_t* pad = icmp + l4;
        size_t got = 0;
        while (got < s.padding_size) {
            ssize_t r = ::getrandom(pad + got, s.padding_size - got, 0);
            if (r < 0) {
                if (errno == EINTR) continue;
                std::memset(pad + got, 0, s.padding_size - got);
                break;
            }
            got += static_cast<size_t>(r);
        }
    }
    return total;
}

size_t ndp_build_ns_frame(const NdpFrameSpec& spec, uint8_t* out, size_t cap) noexcept
{
    NdpFrameSpec s = spec;
    s.kind = NdpMsg::NeighborSolicit;
    return ndp_build_frame(s, out, cap);
}

NdpRatePacer::NdpRatePacer(uint32_t pps) noexcept
{
    if (pps > NDP_MAX_RATE_PPS) pps = NDP_MAX_RATE_PPS;
    interval_ = (pps == 0) ? std::chrono::nanoseconds(0)
                           : std::chrono::nanoseconds(1'000'000'000LL / static_cast<long long>(pps));
    next_ = std::chrono::steady_clock::now();
}

bool NdpRatePacer::wait() noexcept
{
    if (stop_requested()) return false;
    if (interval_.count() == 0) return true;

    auto now = std::chrono::steady_clock::now();
    if (next_ < now) next_ = now;
    for (;;) {
        now = std::chrono::steady_clock::now();
        if (now >= next_) break;
        if (stop_requested()) return false;
        const auto left = next_ - now;
        if (left > std::chrono::microseconds(300)) {
            std::this_thread::sleep_for(std::min<std::chrono::steady_clock::duration>(
                left - std::chrono::microseconds(150), std::chrono::milliseconds(50)));
        } else {
            std::this_thread::yield();
        }
    }
    next_ += interval_;
    return true;
}

NdpPacketSocket::~NdpPacketSocket()
{
    if (fd_ >= 0) ::close(fd_);
}

bool NdpPacketSocket::open(const char* ifname, bool send_only) noexcept
{
    if (fd_ >= 0) return false;
    if (!send_only) return open_rx(ifname, false);
    if (!ifname_valid(ifname)) return false;
    const unsigned idx = ::if_nametoindex(ifname);
    if (idx == 0) return false;

    const int fd = ::socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;

    struct sockaddr_ll sll {};
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = 0;
    sll.sll_ifindex  = static_cast<int>(idx);
    if (::bind(fd, reinterpret_cast<struct sockaddr*>(&sll), sizeof(sll)) < 0) {
        const int saved = errno;
        ::close(fd);
        errno = saved;
        return false;
    }
    fd_      = fd;
    ifindex_ = static_cast<int>(idx);
    return true;
}

bool NdpPacketSocket::open_rx(const char* ifname, bool allmulti) noexcept
{
    if (fd_ >= 0) return false;
    if (!ifname_valid(ifname)) return false;
    const unsigned idx = ::if_nametoindex(ifname);
    if (idx == 0) return false;

    const int fd = ::socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    const auto fail = [fd]() noexcept {
        const int saved = errno;
        ::close(fd);
        errno = saved;
        return false;
    };
    const int rcvbuf = 4 * 1024 * 1024;
    if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &rcvbuf, sizeof(rcvbuf)) < 0)
        ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    struct sockaddr_ll sll {};
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_IPV6);
    sll.sll_ifindex  = static_cast<int>(idx);
    if (::bind(fd, reinterpret_cast<struct sockaddr*>(&sll), sizeof(sll)) < 0) return fail();
    if (allmulti) {
        struct packet_mreq mr {};
        mr.mr_ifindex = static_cast<int>(idx);
        mr.mr_type    = PACKET_MR_ALLMULTI;
        if (::setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof(mr)) < 0) return fail();
    }
    fd_      = fd;
    ifindex_ = static_cast<int>(idx);
    return true;
}

bool NdpPacketSocket::send_frame(const uint8_t* frame, size_t len, const uint8_t dst_mac[6]) noexcept
{
    if (fd_ < 0 || !frame || !dst_mac) return false;
    if (len < ETH_HDR_BASE || len > NDP_MAX_FRAME) return false;

    struct sockaddr_ll sll {};
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_IPV6);
    sll.sll_ifindex  = ifindex_;
    sll.sll_halen    = ETH_ALEN;
    std::memcpy(sll.sll_addr, dst_mac, ETH_ALEN);

    for (int tries = 0;; ++tries) {
        const ssize_t n = ::sendto(fd_, frame, len, 0, reinterpret_cast<struct sockaddr*>(&sll), sizeof(sll));
        if (n >= 0) return n == static_cast<ssize_t>(len);
        if (tries >= 8 || stop_requested()) return false;
        if (errno == EINTR) continue;
        if (errno != ENOBUFS && errno != EAGAIN) return false;
        const int saved = errno;
        std::this_thread::sleep_for(std::chrono::microseconds(100u << std::min(tries, 6)));
        errno = saved;
    }
}

int NdpPacketSocket::recv_frame(uint8_t* buf, size_t cap, size_t& len, bool& outgoing, int timeout_ms) noexcept
{
    len      = 0;
    outgoing = false;
    if (fd_ < 0 || !buf || cap == 0) return -1;
    struct sockaddr_ll from {};
    ssize_t n = -1;
    for (int pass = 0;; ++pass) {
        socklen_t fl = sizeof(from);
        n = ::recvfrom(fd_, buf, cap, MSG_TRUNC | MSG_DONTWAIT, reinterpret_cast<struct sockaddr*>(&from), &fl);
        if (n >= 0) break;
        if (errno == EINTR) return 0;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return -1;
        if (pass > 0 || timeout_ms == 0) return 0;
        struct pollfd p { fd_, POLLIN, 0 };
        const int pr = ::poll(&p, 1, timeout_ms);
        if (pr == 0) return 0;
        if (pr < 0) return (errno == EINTR) ? 0 : -1;
        if (p.revents & POLLNVAL) return -1;
    }
    if (static_cast<size_t>(n) > cap) { ++oversize_; return 0; }
    len      = static_cast<size_t>(n);
    outgoing = (from.sll_pkttype == PACKET_OUTGOING);
    return 1;
}

bool ndp_pin_neighbor(const char* ifname, const struct in6_addr& ip, const uint8_t mac[6])
{
    if (!ifname_valid(ifname) || !mac) return false;
    if (!addr_is_pinnable(ip)) return false;
    if (!ndp_mac_usable(mac)) return false;
    const unsigned idx = ::if_nametoindex(ifname);
    if (idx == 0) return false;

    const bool ok = nl_neigh_request(RTM_NEWNEIGH,
                                     NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
                                     idx, ip, mac, NUD_PERMANENT);
    if (!ok) {
        const int saved = errno;
        std::fprintf(stderr, "ndp_pin_neighbor: failed to pin %s -> %s on %s: %s (need root/CAP_NET_ADMIN)\n",
                     ip6s(ip).c_str(), macs(mac).c_str(), ifname, std::strerror(saved));
        errno = saved;
    }
    return ok;
}

bool ndp_unpin_neighbor(const char* ifname, const struct in6_addr& ip)
{
    if (!ifname_valid(ifname)) return false;
    if (!addr_is_pinnable(ip)) return false;
    const unsigned idx = ::if_nametoindex(ifname);
    if (idx == 0) return false;

    const bool ok = nl_neigh_request(RTM_DELNEIGH, NLM_F_REQUEST | NLM_F_ACK, idx, ip, nullptr, 0);
    return ok || errno == ENOENT || errno == ESRCH;
}

bool NdpPinSet::pin(const std::string& ifname, const std::string& ip6, const uint8_t mac[6])
{
    std::vector<NdpPinRequest> one(1);
    one[0].ip6 = ip6;
    std::memcpy(one[0].mac, mac, 6);
    return pin_many(ifname, one) == 1;
}

size_t NdpPinSet::pin_many(const std::string& ifname, const std::vector<NdpPinRequest>& reqs)
{
    if (reqs.empty() || !ifname_valid(ifname.c_str())) return 0;
    const unsigned idx = ::if_nametoindex(ifname.c_str());
    if (idx == 0) return 0;

    NdpNeighborMap cache;
    NdpKeySet      perm;
    if (!read_neighbor_table(static_cast<int>(idx), cache, &perm)) {
        std::fprintf(stderr, "[NDP] cannot read the neighbor table (%s) - not pinning anything\n", std::strerror(errno));
        return 0;
    }

    std::lock_guard<std::mutex> lk(mu_);
    size_t done = 0, skipped = 0;
    for (const NdpPinRequest& r : reqs) {
        struct in6_addr a {};
        if (::inet_pton(AF_INET6, r.ip6.c_str(), &a) != 1) continue;
        bool ours = false;
        for (const Entry& e : entries_)
            if (e.ifname == ifname && std::memcmp(&e.ip, &a, sizeof(a)) == 0) { ours = true; break; }
        if (!ours && perm.count(icmp_detail::make_icmp6_key(a)) != 0) { ++skipped; continue; }
        if (!ours && entries_.size() >= NDP_MAX_PINS) break;
        if (!ndp_pin_neighbor(ifname.c_str(), a, r.mac)) {
            if (errno == EPERM || errno == EACCES) break;
            continue;
        }
        if (!ours) entries_.push_back(Entry{ifname, a});
        ++done;
    }
    if (skipped)
        std::fprintf(stderr, "[NDP] %zu neighbor entr%s already static (not created by Shiv) - left untouched\n",
                     skipped, skipped == 1 ? "y is" : "ies are");
    return done;
}

void NdpPinSet::release_all() noexcept
{
    std::lock_guard<std::mutex> lk(mu_);
    for (const Entry& e : entries_) ndp_unpin_neighbor(e.ifname.c_str(), e.ip);
    entries_.clear();
}

size_t NdpPinSet::size() const noexcept
{
    std::lock_guard<std::mutex> lk(mu_);
    return entries_.size();
}

void ndp_release_pins() noexcept { g_ndp_pins.release_all(); }

bool ndp_read_neighbor_cache(int ifindex, NdpNeighborMap& out)
{
    return read_neighbor_table(ifindex, out, nullptr);
}

std::vector<IcmpResult> ndp_probe_sweep(const std::vector<std::string>& ips, const NdpSweepConfig& cfg)
{
    using namespace icmp_detail;
    using clock = std::chrono::steady_clock;

    std::vector<IcmpResult> results(ips.size());
    for (size_t i = 0; i < ips.size(); ++i) results[i].ip = ips[i];
    if (ips.empty() || cfg.ifindex <= 0) return results;

    const int timeout_ms = std::clamp(cfg.timeout_ms, 100, 60000);
    const int retries    = std::clamp(cfg.retries, 0, 5);
    const int linger_ms  = std::clamp(cfg.conflict_linger_ms, 0, 1000);

    char ifname[IF_NAMESIZE] = {0};
    if (!::if_indextoname(static_cast<unsigned>(cfg.ifindex), ifname)) return results;

    uint8_t my_mac[6];
    std::memcpy(my_mac, cfg.real_mac, 6);
    if (!ndp_mac_usable(my_mac) && !iface_mac(ifname, my_mac)) {
        std::fprintf(stderr, "[NDP] no usable source MAC on %s - NDP sweep NOT performed\n", ifname);
        return results;
    }

    struct in6_addr our_ll = IN6ADDR_ANY_INIT;
    if (!iface_ll(ifname, our_ll)) {
        std::fprintf(stderr, "[NDP] no link-local IPv6 address on %s - NDP sweep NOT performed\n", ifname);
        return results;
    }

    struct in6_addr probe_src = our_ll;
    {
        std::string err;
        if (!resolve_probe_src(ifname, cfg.src_mode, cfg.src_addr, probe_src, err)) {
            std::fprintf(stderr, "[NDP] --ndp-src: %s - NDP sweep NOT performed\n", err.c_str());
            return results;
        }
    }
    const bool dad_mode = IN6_IS_ADDR_UNSPECIFIED(&probe_src);
    struct in6_addr all_nodes {};
    all_nodes.s6_addr[0]  = 0xff;
    all_nodes.s6_addr[1]  = 0x02;
    all_nodes.s6_addr[15] = 0x01;

    int rfd = ::socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_ICMPV6);
    if (rfd < 0) {
        std::fprintf(stderr, "[NDP] raw ICMPv6 socket unavailable (%s) - needs root/CAP_NET_RAW; NDP sweep NOT performed\n",
                     std::strerror(errno));
        return results;
    }
    FdGuard rguard{rfd};
    {
        int rcvbuf = 4 * 1024 * 1024;
        ::setsockopt(rfd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
        if (::setsockopt(rfd, SOL_SOCKET, SO_BINDTODEVICE, ifname, static_cast<socklen_t>(std::strlen(ifname) + 1)) < 0) {
            std::fprintf(stderr, "[NDP] cannot bind to %s (%s) - NDP sweep NOT performed\n", ifname, std::strerror(errno));
            return results;
        }
        struct icmp6_filter filt;
        ICMP6_FILTER_SETBLOCKALL(&filt);
        ICMP6_FILTER_SETPASS(ND_NEIGHBOR_ADVERT, &filt);
        if (::setsockopt(rfd, IPPROTO_ICMPV6, ICMP6_FILTER, &filt, sizeof(filt)) < 0) return results;
        int on = 1;
        if (::setsockopt(rfd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof(on)) < 0) return results;
        if (::setsockopt(rfd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on)) < 0) return results;
    }

    NdpPacketSocket tx;
    if (!tx.open(ifname, true)) {
        std::fprintf(stderr, "[NDP] AF_PACKET socket unavailable (%s) - needs root/CAP_NET_RAW; NDP sweep NOT performed\n",
                     std::strerror(errno));
        return results;
    }

    const size_t n = ips.size();
    std::vector<struct in6_addr> targets(n);
    std::vector<uint8_t> valid(n, 0);
    std::unordered_map<Icmp6Key, size_t, Icmp6KeyHash> ip_to_idx;
    ip_to_idx.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        struct in6_addr a {};
        if (::inet_pton(AF_INET6, ips[i].c_str(), &a) != 1) continue;
        if (IN6_IS_ADDR_MULTICAST(&a) || IN6_IS_ADDR_UNSPECIFIED(&a) || IN6_IS_ADDR_LOOPBACK(&a)) continue;
        targets[i] = a;
        if (ip_to_idx.emplace(make_icmp6_key(a), i).second) valid[i] = 1;
    }
    const size_t hosts_n = ip_to_idx.size();
    if (hosts_n == 0) return results;

    NdpFrameSpec spec;
    std::memcpy(spec.src_mac, my_mac, 6);
    std::memcpy(spec.slla, my_mac, 6);
    spec.src_ip = probe_src;
    if (cfg.apply_eth) ndp_apply_eth_options(spec, cfg.eth_opts, my_mac);
    NdpFrameSpec uspec = spec;
    uspec.src_ip = our_ll;

    std::vector<uint8_t> known_mac(n * 6, 0);
    std::vector<uint8_t> has_known(n, 0);
    std::vector<uint8_t> verified(n, 0);
    std::vector<uint8_t> sent_once(n, 0);
    std::vector<clock::time_point> send_time(n);
    const auto t_start = clock::now();

    size_t classified    = 0;
    bool   unicast_phase = false;

    alignas(8) uint8_t rbuf[RECV_BUF_SIZE];
    alignas(struct cmsghdr) char rctl[128];

    auto process_na = [&](size_t nbytes, const struct sockaddr_in6& src, const struct msghdr& msg) {
        if (msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC)) return;
        if (src.sin6_family != AF_INET6) return;
        if (nbytes < sizeof(struct nd_neighbor_advert) || nbytes > RECV_BUF_SIZE) return;

        int  hop_limit = -1;
        bool have_pi   = false;
        struct in6_pktinfo pi {};
        for (struct cmsghdr* cm = CMSG_FIRSTHDR(&msg); cm != nullptr; cm = CMSG_NXTHDR(const_cast<struct msghdr*>(&msg), cm)) {
            if (cm->cmsg_level != IPPROTO_IPV6) continue;
            if (cm->cmsg_type == IPV6_HOPLIMIT && cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                int hl = 0;
                std::memcpy(&hl, CMSG_DATA(cm), sizeof(hl));
                hop_limit = hl;
            } else if (cm->cmsg_type == IPV6_PKTINFO && cm->cmsg_len >= CMSG_LEN(sizeof(pi))) {
                std::memcpy(&pi, CMSG_DATA(cm), sizeof(pi));
                have_pi = true;
            }
        }
        if (hop_limit != 255 || !have_pi) return;
        if (pi.ipi6_ifindex != static_cast<unsigned>(cfg.ifindex)) return;

        const bool want_dad = dad_mode && !unicast_phase;
        const struct in6_addr& want_dst = want_dad ? all_nodes : (unicast_phase ? our_ll : probe_src);
        if (std::memcmp(&pi.ipi6_addr, &want_dst, sizeof(want_dst)) != 0) return;
        if (IN6_IS_ADDR_UNSPECIFIED(&src.sin6_addr) || IN6_IS_ADDR_MULTICAST(&src.sin6_addr)) return;

        if (rbuf[0] != ND_NEIGHBOR_ADVERT || rbuf[1] != 0) return;
        if (!icmp6_checksum_ok(src.sin6_addr, pi.ipi6_addr, rbuf, nbytes)) return;

        struct nd_neighbor_advert na {};
        std::memcpy(&na, rbuf, sizeof(na));
        if (IN6_IS_ADDR_MULTICAST(&na.nd_na_target)) return;
        const uint32_t flags = na.nd_na_flags_reserved;
        const bool solicited = (flags & ND_NA_FLAG_SOLICITED) != 0;
        if (want_dad ? solicited : !solicited) return;

        auto it = ip_to_idx.find(make_icmp6_key(na.nd_na_target));
        if (it == ip_to_idx.end()) return;
        const size_t idx = it->second;
        if (unicast_phase && std::memcmp(&src.sin6_addr, &na.nd_na_target, sizeof(struct in6_addr)) != 0) return;

        const NaOptions opt = parse_na_options(rbuf, nbytes);
        if (!opt.ok) return;
        const bool mac_ok = opt.has_tlla && ndp_mac_usable(opt.tlla);

        IcmpResult& R = results[idx];
        const auto now_tp = clock::now();
        if (R.state == IcmpHostState::NoResponse) {
            R.state     = IcmpHostState::Alive;
            R.is_router = (flags & ND_NA_FLAG_ROUTER) != 0;
            const auto base_tp = sent_once[idx] ? send_time[idx] : t_start;
            R.rtt_s = std::chrono::duration<double>(now_tp - base_tp).count();
            ++classified;
        }
        if (unicast_phase) {
            verified[idx] = 1;
            if (!R.has_mac && has_known[idx]) {
                std::memcpy(R.mac, &known_mac[idx * 6], 6);
                R.has_mac = true;
            }
        }
        if (mac_ok) {
            if (!R.has_mac) {
                std::memcpy(R.mac, opt.tlla, 6);
                R.has_mac = true;
            } else if (!R.mac_conflict && std::memcmp(R.mac, opt.tlla, 6) != 0) {
                R.mac_conflict = true;
                std::memcpy(R.alt_mac, opt.tlla, 6);
            }
        }
        if ((flags & ND_NA_FLAG_ROUTER) != 0 && !R.mac_conflict) R.is_router = true;
    };

    auto drain_rx = [&]() {
        for (int k = 0; k < 4096; ++k) {
            struct sockaddr_in6 src {};
            struct iovec iov { rbuf, sizeof(rbuf) };
            struct msghdr msg {};
            msg.msg_name       = &src;
            msg.msg_namelen    = sizeof(src);
            msg.msg_iov        = &iov;
            msg.msg_iovlen     = 1;
            msg.msg_control    = rctl;
            msg.msg_controllen = sizeof(rctl);
            ssize_t r = ::recvmsg(rfd, &msg, MSG_DONTWAIT);
            if (r < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (r > 0) process_na(static_cast<size_t>(r), src, msg);
        }
    };

    auto wait_until = [&](clock::time_point until, const auto& stop) {
        while (!stop_requested()) {
            const auto now = clock::now();
            if (now >= until || stop()) break;
            const long long left_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(until - now).count() + 1;
            struct pollfd p { rfd, POLLIN, 0 };
            const int pr = ::poll(&p, 1, static_cast<int>(std::min<long long>(left_ms, 100)));
            if (pr > 0 && (p.revents & POLLIN)) drain_rx();
            else if (pr < 0 && errno != EINTR) break;
        }
    };

    NdpRatePacer pacer(cfg.rate_pps);
    size_t tx_failures = 0;

    auto send_round = [&](const std::vector<size_t>& list, bool unicast) -> bool {
        size_t ok = 0, fail = 0;
        uint8_t frame[NDP_MAX_FRAME];
        NdpFrameSpec& s = unicast ? uspec : spec;
        for (size_t k = 0; k < list.size(); ++k) {
            const size_t i = list[k];
            if (!pacer.wait()) return false;
            s.target = targets[i];
            if (unicast) {
                s.dst_ip = targets[i];
                std::memcpy(s.dst_mac, &known_mac[i * 6], 6);
            } else {
                ndp_solicited_node(targets[i], s.dst_ip);
                ndp_multicast_mac(s.dst_ip, s.dst_mac);
            }
            const size_t len = ndp_build_frame(s, frame, sizeof(frame));
            if (len != 0 && tx.send_frame(frame, len, s.dst_mac)) {
                ++ok;
                if (!sent_once[i]) { sent_once[i] = 1; send_time[i] = clock::now(); }
            } else {
                ++fail;
                ++tx_failures;
                if (ok == 0 && fail >= 16) {
                    std::fprintf(stderr, "[NDP] frame transmit keeps failing (%s) - aborting sweep\n", std::strerror(errno));
                    return false;
                }
            }
            if ((k & 15u) == 15u) drain_rx();
        }
        return true;
    };

    const int round_ms = std::max(150, timeout_ms / (retries + 1));

    for (int attempt = 0; attempt <= retries && classified < hosts_n && !stop_requested(); ++attempt) {
        std::vector<size_t> list;
        list.reserve(hosts_n);
        for (size_t i = 0; i < n; ++i)
            if (valid[i] && results[i].state == IcmpHostState::NoResponse) list.push_back(i);
        if (list.empty()) break;
        if (!send_round(list, false)) break;
        wait_until(clock::now() + std::chrono::milliseconds(round_ms), [&] { return classified >= hosts_n; });
    }
    if (classified >= hosts_n && linger_ms > 0)
        wait_until(clock::now() + std::chrono::milliseconds(linger_ms), [] { return false; });

    if (cfg.unicast_verify && !stop_requested()) {
        NdpNeighborMap cache;
        const bool have_cache = read_neighbor_table(cfg.ifindex, cache, nullptr);
        std::vector<size_t> ulist;
        for (size_t i = 0; i < n; ++i) {
            if (!valid[i]) continue;
            if (results[i].has_mac && !results[i].mac_conflict) {
                std::memcpy(&known_mac[i * 6], results[i].mac, 6);
                has_known[i] = 1;
            } else if (have_cache && !results[i].mac_conflict) {
                auto it = cache.find(make_icmp6_key(targets[i]));
                if (it != cache.end()) {
                    std::memcpy(&known_mac[i * 6], it->second.data(), 6);
                    has_known[i] = 1;
                }
            }
            if (has_known[i]) ulist.push_back(i);
        }
        unicast_phase = true;
        const int u_rounds = std::min(retries, 1) + 1;
        for (int attempt = 0; attempt < u_rounds && !ulist.empty() && !stop_requested(); ++attempt) {
            std::vector<size_t> list;
            for (size_t i : ulist) if (!verified[i]) list.push_back(i);
            if (list.empty()) break;
            if (!send_round(list, true)) break;
            wait_until(clock::now() + std::chrono::milliseconds(round_ms), [&] {
                for (size_t i : list) if (!verified[i]) return false;
                return true;
            });
        }
        if (linger_ms > 0)
            wait_until(clock::now() + std::chrono::milliseconds(linger_ms), [] { return false; });
        unicast_phase = false;
    }

    if (tx_failures != 0)
        std::fprintf(stderr, "[NDP] %zu probe frame(s) could not be transmitted: some hosts may be reported silent\n",
                     tx_failures);

    for (size_t i = 0; i < n; ++i) {
        if (!valid[i]) {
            struct in6_addr a {};
            if (::inet_pton(AF_INET6, ips[i].c_str(), &a) != 1) continue;
            auto it = ip_to_idx.find(make_icmp6_key(a));
            if (it == ip_to_idx.end() || it->second == i) continue;
            std::string keep = results[i].ip;
            results[i]    = results[it->second];
            results[i].ip = keep;
        }
    }
    return results;
}

namespace {
std::mutex g_pfx_mu;
std::vector<std::pair<struct in6_addr, uint8_t>> g_pfx;
}

void ndp_note_ra_prefixes(const std::vector<NdpRouter>& routers)
{
    std::lock_guard<std::mutex> lk(g_pfx_mu);
    for (const NdpRouter& r : routers) {
        for (const NdpRaPrefix& p : r.prefixes) {
            if (!p.on_link || p.valid_lt == 0 || p.len == 0 || p.len > 128) continue;
            if (IN6_IS_ADDR_LINKLOCAL(&p.prefix) || IN6_IS_ADDR_MULTICAST(&p.prefix)) continue;
            bool dup = false;
            for (const auto& e : g_pfx)
                if (e.second == p.len && std::memcmp(&e.first, &p.prefix, 16) == 0) { dup = true; break; }
            if (!dup && g_pfx.size() < 256) g_pfx.emplace_back(p.prefix, p.len);
        }
    }
}

bool ndp_prefix_is_onlink(const struct in6_addr& addr)
{
    if (IN6_IS_ADDR_MULTICAST(&addr) || IN6_IS_ADDR_UNSPECIFIED(&addr) || IN6_IS_ADDR_LOOPBACK(&addr)) return false;
    std::lock_guard<std::mutex> lk(g_pfx_mu);
    for (const auto& e : g_pfx)
        if (prefix_match(addr, e.first, e.second)) return true;
    return false;
}

bool ndp_passive_listen(const char* ifname, uint32_t seconds, NdpPassiveResult& out)
{
    out = NdpPassiveResult{};
    if (!ifname_valid(ifname) || seconds == 0 || seconds > NDP_MAX_PASSIVE_SECONDS) return false;

    NdpPacketSocket rx;
    if (!rx.open_rx(ifname,  true)) {
        std::fprintf(stderr, "[NDP] cannot open a packet socket on %s (%s) - needs root/CAP_NET_RAW\n",
                     ifname, std::strerror(errno));
        return false;
    }

    if (!ndp_attach_frame_filter(rx.fd(), false))
        std::fprintf(stderr, "[NDP] warning: cannot attach the ICMPv6 filter (%s)\n", std::strerror(errno));

    HostTable hosts;
    std::vector<NdpRouter> routers;
    std::vector<uint8_t> buf(NDP_MAX_RX_FRAME + 64);

    const auto t0   = clock_t_::now();
    const auto stop = t0 + std::chrono::seconds(seconds);

    while (!stop_requested()) {
        const auto now = clock_t_::now();
        if (now >= stop) break;
        const long long left_ms = std::chrono::duration_cast<std::chrono::milliseconds>(stop - now).count() + 1;
        size_t len = 0;
        bool outgoing = false;
        const int rc = rx.recv_frame(buf.data(), buf.size(), len, outgoing,
                                     static_cast<int>(std::min<long long>(left_ms, 250)));
        if (rc < 0) { std::fprintf(stderr, "[NDP] receive error on %s (%s)\n", ifname, std::strerror(errno)); break; }
        if (rc == 0 || outgoing) continue;

        ++out.frames_seen;
        NdFrame f {};
        if (!parse_nd_frame(buf.data(), len, f)) continue;
        const uint8_t type = f.icmp[0];
        if (type < ICMP6_RS_TYPE || type > 136) continue;
        if (!nd_header_ok(f, type)) { ++out.nd_invalid; continue; }
        const double t = secs_since(t0);

        const size_t fixed = (type == ICMP6_NS_TYPE || type == ICMP6_NA_TYPE) ? NS_FIXED_LEN
                           : (type == ICMP6_RS_TYPE ? RS_FIXED_LEN : RA_FIXED_LEN);
        if (f.icmp_len < fixed || !options_ok(f.icmp, f.icmp_len, fixed)) { ++out.nd_invalid; continue; }

        uint8_t lla[6];
        if (type == ICMP6_NS_TYPE) {
            if (f.icmp_len < NS_FIXED_LEN) { ++out.nd_invalid; continue; }
            struct in6_addr tgt {};
            std::memcpy(&tgt, f.icmp + 8, 16);
            if (IN6_IS_ADDR_MULTICAST(&tgt)) { ++out.nd_invalid; continue; }
            const bool has = find_lla_option(f.icmp, f.icmp_len, NS_FIXED_LEN, NDO_SLLA, lla);
            if (IN6_IS_ADDR_UNSPECIFIED(&f.src)) {
                if (!IN6_IS_ADDR_MULTICAST(&f.dst) || has) { ++out.nd_invalid; continue; }
                ++out.nd_valid;
                hosts.touch(tgt, f.eth_src, Ev::Dad, t, false);
            } else {
                ++out.nd_valid;
                hosts.touch(f.src, has ? lla : f.eth_src, Ev::Ns, t, false);
            }
        } else if (type == ICMP6_NA_TYPE) {
            if (f.icmp_len < NS_FIXED_LEN) { ++out.nd_invalid; continue; }
            struct in6_addr tgt {};
            std::memcpy(&tgt, f.icmp + 8, 16);
            if (IN6_IS_ADDR_MULTICAST(&tgt)) { ++out.nd_invalid; continue; }
            const uint32_t flags = rd32(f.icmp + 4);
            if (IN6_IS_ADDR_MULTICAST(&f.dst) && (flags & 0x40000000u)) { ++out.nd_invalid; continue; }
            const bool has = find_lla_option(f.icmp, f.icmp_len, NS_FIXED_LEN, NDO_TLLA, lla);
            ++out.nd_valid;
            const uint8_t* m = has ? lla : (std::memcmp(&f.src, &tgt, 16) == 0 ? f.eth_src : nullptr);
            hosts.touch(tgt, m, Ev::Na, t, (flags & 0x80000000u) != 0);
        } else if (type == ICMP6_RS_TYPE) {
            const bool has = find_lla_option(f.icmp, f.icmp_len, RS_FIXED_LEN, NDO_SLLA, lla);
            if (IN6_IS_ADDR_UNSPECIFIED(&f.src)) {
                if (has) { ++out.nd_invalid; continue; }
                ++out.nd_valid;
            } else {
                ++out.nd_valid;
                hosts.touch(f.src, has ? lla : f.eth_src, Ev::Rs, t, false);
            }
        } else {
            NdpRouter r;
            if (!parse_ra(f, r)) { ++out.nd_invalid; continue; }
            ++out.nd_valid;
            hosts.touch(f.src, r.has_l2 ? r.l2 : f.eth_src, Ev::Ra, t, true);
            if (!merge_router(routers, r)) ++out.routers_dropped;
        }
    }

    struct tpacket_stats stats {};
    socklen_t stats_len = sizeof(stats);
    if (::getsockopt(rx.fd(), SOL_PACKET, PACKET_STATISTICS, &stats, &stats_len) == 0) out.dropped = stats.tp_drops;

    out.oversize   = rx.oversize_count();
    out.hosts      = std::move(hosts.entries());
    out.routers    = std::move(routers);
    out.table_full = hosts.full();
    sort_hosts(out.hosts);
    return true;
}

bool ndp_decode_frame(const uint8_t* frame, size_t len, NdpFrameEvent& out)
{
    out = NdpFrameEvent{};
    NdFrame f {};
    if (!parse_nd_frame(frame, len, f)) return false;
    const uint8_t type = f.icmp[0];
    if (type != ICMP6_RA_TYPE && type != ICMP6_NS_TYPE && type != ICMP6_NA_TYPE) return false;
    if (!nd_header_ok(f, type)) return false;
    const size_t fixed = (type == ICMP6_RA_TYPE) ? RA_FIXED_LEN : NS_FIXED_LEN;
    if (f.icmp_len < fixed || !options_ok(f.icmp, f.icmp_len, fixed)) return false;

    out.type = type;
    std::memcpy(out.eth_src, f.eth_src, 6);
    const uint8_t want = (type == ICMP6_NA_TYPE) ? NDO_TLLA : NDO_SLLA;
    uint8_t lla[6];
    const bool has = find_lla_option(f.icmp, f.icmp_len, fixed, want, lla);

    if (type == ICMP6_RA_TYPE) {
        if (!parse_ra(f, out.router)) return false;
        out.claimed = f.src;
        const bool usable_option = has && ndp_mac_usable(lla);
        std::memcpy(out.mac, usable_option ? lla : f.eth_src, 6);
        out.has_l2_option = usable_option;
        out.bad_l2        = (has && !usable_option) || !ndp_mac_usable(out.mac);
        return true;
    }

    struct in6_addr tgt {};
    std::memcpy(&tgt, f.icmp + 8, 16);
    if (IN6_IS_ADDR_MULTICAST(&tgt)) return false;
    if (type == ICMP6_NS_TYPE) {
        if (IN6_IS_ADDR_UNSPECIFIED(&f.src)) return false;
        out.claimed = f.src;
    } else {
        if (IN6_IS_ADDR_MULTICAST(&f.dst) && (rd32(f.icmp + 4) & 0x40000000u)) return false;
        if (!has && std::memcmp(&f.src, &tgt, 16) != 0) return false;
        out.claimed = tgt;
    }
    if (IN6_IS_ADDR_UNSPECIFIED(&out.claimed) || IN6_IS_ADDR_MULTICAST(&out.claimed)) return false;
    std::memcpy(out.mac, has ? lla : f.eth_src, 6);
    out.has_l2_option = has;
    return ndp_mac_usable(out.mac);
}

bool ndp_router_discover(const char* ifname, const NdpOptions& o, int listen_ms, std::vector<NdpRouter>& out,
                         uint64_t* routers_dropped)
{
    out.clear();
    if (routers_dropped) *routers_dropped = 0;
    if (!ifname_valid(ifname)) return false;
    listen_ms = std::clamp(listen_ms, 500, 30000);
    const unsigned ifidx = ::if_nametoindex(ifname);
    if (ifidx == 0) return false;

    uint8_t my_mac[6];
    if (!iface_mac(ifname, my_mac)) { std::fprintf(stderr, "[RS] no usable MAC on %s\n", ifname); return false; }
    struct in6_addr ll {};
    if (!iface_ll(ifname, ll)) { std::fprintf(stderr, "[RS] no link-local IPv6 address on %s\n", ifname); return false; }

    int rfd = ::socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_ICMPV6);
    if (rfd < 0) {
        std::fprintf(stderr, "[RS] raw ICMPv6 socket unavailable (%s) - needs root/CAP_NET_RAW\n", std::strerror(errno));
        return false;
    }
    FdGuard guard{rfd};
    {
        int rcvbuf = 1024 * 1024;
        ::setsockopt(rfd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
        if (::setsockopt(rfd, SOL_SOCKET, SO_BINDTODEVICE, ifname, static_cast<socklen_t>(std::strlen(ifname) + 1)) < 0) return false;
        struct icmp6_filter filt;
        ICMP6_FILTER_SETBLOCKALL(&filt);
        ICMP6_FILTER_SETPASS(ND_ROUTER_ADVERT, &filt);
        if (::setsockopt(rfd, IPPROTO_ICMPV6, ICMP6_FILTER, &filt, sizeof(filt)) < 0) return false;
        int on = 1;
        if (::setsockopt(rfd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof(on)) < 0) return false;
        if (::setsockopt(rfd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on)) < 0) return false;
    }
    NdpPacketSocket tx;
    if (!tx.open(ifname, true)) {
        std::fprintf(stderr, "[RS] AF_PACKET socket unavailable (%s)\n", std::strerror(errno));
        return false;
    }

    NdpFrameSpec spec;
    spec.kind = NdpMsg::RouterSolicit;
    std::memcpy(spec.src_mac, my_mac, 6);
    std::memcpy(spec.slla, my_mac, 6);
    spec.src_ip = ll;
    if (!inet_pton(AF_INET6, "ff02::2", &spec.dst_ip)) return false;
    ndp_multicast_mac(spec.dst_ip, spec.dst_mac);
    if (o.eth) ndp_apply_eth_options(spec, o.eth_opts, my_mac);
    uint8_t frame[NDP_MAX_FRAME];
    const size_t flen = ndp_build_frame(spec, frame, sizeof(frame));
    if (flen == 0) { std::fprintf(stderr, "[RS] cannot build the Router Solicitation\n"); return false; }

    std::vector<uint8_t> rbuf(65535);
    alignas(struct cmsghdr) char rctl[128];
    uint64_t oversize = 0;
    const auto t0       = clock_t_::now();
    const auto deadline = t0 + std::chrono::milliseconds(listen_ms);
    int sent = 0;
    auto next_send = t0;

    while (!stop_requested()) {
        const auto now = clock_t_::now();
        if (now >= deadline) break;
        if (sent < 3 && now >= next_send) {
            if (!tx.send_frame(frame, flen, spec.dst_mac)) {
                std::fprintf(stderr, "[RS] transmit failed (%s)\n", std::strerror(errno));
                return false;
            }
            ++sent;
            next_send = now + std::chrono::milliseconds(std::max(500, listen_ms / 4));
        }
        struct pollfd p { rfd, POLLIN, 0 };
        const auto wake = std::min(deadline, sent < 3 ? next_send : deadline);
        const long long wait_ms = std::max<long long>(
            1, std::chrono::duration_cast<std::chrono::milliseconds>(wake - clock_t_::now()).count() + 1);
        const int pr = ::poll(&p, 1, static_cast<int>(std::min<long long>(wait_ms, 200)));
        if (pr < 0 && errno != EINTR) break;
        if (pr <= 0 || !(p.revents & POLLIN)) continue;

        for (int k = 0; k < 256; ++k) {
            struct sockaddr_in6 src {};
            struct iovec iov { rbuf.data(), rbuf.size() };
            struct msghdr msg {};
            msg.msg_name       = &src;
            msg.msg_namelen    = sizeof(src);
            msg.msg_iov        = &iov;
            msg.msg_iovlen     = 1;
            msg.msg_control    = rctl;
            msg.msg_controllen = sizeof(rctl);
            const ssize_t r = ::recvmsg(rfd, &msg, MSG_DONTWAIT);
            if (r < 0) { if (errno == EINTR) continue; break; }
            if (msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC)) { ++oversize; continue; }
            if (src.sin6_family != AF_INET6) continue;
            const size_t nbytes = static_cast<size_t>(r);
            if (nbytes < RA_FIXED_LEN) continue;

            int  hop_limit = -1;
            bool have_pi   = false;
            struct in6_pktinfo pi {};
            for (struct cmsghdr* cm = CMSG_FIRSTHDR(&msg); cm != nullptr; cm = CMSG_NXTHDR(&msg, cm)) {
                if (cm->cmsg_level != IPPROTO_IPV6) continue;
                if (cm->cmsg_type == IPV6_HOPLIMIT && cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                    int hl = 0;
                    std::memcpy(&hl, CMSG_DATA(cm), sizeof(hl));
                    hop_limit = hl;
                } else if (cm->cmsg_type == IPV6_PKTINFO && cm->cmsg_len >= CMSG_LEN(sizeof(pi))) {
                    std::memcpy(&pi, CMSG_DATA(cm), sizeof(pi));
                    have_pi = true;
                }
            }
            if (hop_limit != 255 || !have_pi || pi.ipi6_ifindex != ifidx) continue;
            if (rbuf[0] != ND_ROUTER_ADVERT || rbuf[1] != 0) continue;
            if (!icmp_detail::icmp6_checksum_ok(src.sin6_addr, pi.ipi6_addr, rbuf.data(), nbytes)) continue;

            NdFrame f {};
            f.hop_limit = 255;
            f.src       = src.sin6_addr;
            f.dst       = pi.ipi6_addr;
            f.icmp      = rbuf.data();
            f.icmp_len  = nbytes;
            std::memset(f.eth_src, 0, 6);
            std::memset(f.eth_dst, 0, 6);
            NdpRouter router;
            if (!parse_ra(f, router)) continue;
            if (!merge_router(out, router) && routers_dropped) ++*routers_dropped;
        }
    }

    if (oversize != 0)
        std::fprintf(stderr, "[RS] %llu truncated reply/replies were not inspected\n",
                     static_cast<unsigned long long>(oversize));

    NdpNeighborMap cache;
    if (read_neighbor_table(static_cast<int>(ifidx), cache, nullptr)) {
        for (NdpRouter& r : out) {
            if (r.has_l2) continue;
            auto it = cache.find(icmp_detail::make_icmp6_key(r.src));
            if (it != cache.end()) { std::memcpy(r.l2, it->second.data(), 6); r.has_l2 = true; }
        }
    }
    return true;
}

bool ndp_multicast_discover(const char* ifname, const NdpOptions& o, int listen_ms, std::vector<NdpHostEntry>& out)
{
    out.clear();
    if (!ifname_valid(ifname)) return false;
    listen_ms = std::clamp(listen_ms, 500, 30000);
    const unsigned ifidx = ::if_nametoindex(ifname);
    if (ifidx == 0) return false;

    uint8_t my_mac[6];
    if (!iface_mac(ifname, my_mac)) { std::fprintf(stderr, "[NDP] no usable MAC on %s\n", ifname); return false; }
    struct in6_addr ll {};
    if (!iface_ll(ifname, ll)) { std::fprintf(stderr, "[NDP] no link-local IPv6 address on %s\n", ifname); return false; }

    int rfd = ::socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_ICMPV6);
    if (rfd < 0) {
        std::fprintf(stderr, "[NDP] raw ICMPv6 socket unavailable (%s) - needs root/CAP_NET_RAW\n", std::strerror(errno));
        return false;
    }
    FdGuard guard{rfd};
    {
        int rcvbuf = 4 * 1024 * 1024;
        ::setsockopt(rfd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
        if (::setsockopt(rfd, SOL_SOCKET, SO_BINDTODEVICE, ifname, static_cast<socklen_t>(std::strlen(ifname) + 1)) < 0) return false;
        struct icmp6_filter filt;
        ICMP6_FILTER_SETBLOCKALL(&filt);
        ICMP6_FILTER_SETPASS(ICMP6_ECHO_REPLY, &filt);
        ICMP6_FILTER_SETPASS(ICMP6_PARAM_PROB, &filt);
        if (::setsockopt(rfd, IPPROTO_ICMPV6, ICMP6_FILTER, &filt, sizeof(filt)) < 0) return false;
        int on = 1;
        if (::setsockopt(rfd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on)) < 0) return false;
    }
    NdpPacketSocket tx;
    if (!tx.open(ifname, true)) {
        std::fprintf(stderr, "[NDP] AF_PACKET socket unavailable (%s)\n", std::strerror(errno));
        return false;
    }

    const uint16_t id = random_u16();
    NdpFrameSpec spec;
    std::memcpy(spec.src_mac, my_mac, 6);
    spec.src_ip    = ll;
    spec.hop_limit = 1;
    spec.echo_id   = id;
    if (!inet_pton(AF_INET6, "ff02::1", &spec.dst_ip)) return false;
    ndp_multicast_mac(spec.dst_ip, spec.dst_mac);
    if (o.eth) ndp_apply_eth_options(spec, o.eth_opts, my_mac);

    HostTable hosts;
    const struct in6_addr probe_dst = spec.dst_ip;
    alignas(8) uint8_t rbuf[icmp_detail::RECV_BUF_SIZE];
    alignas(struct cmsghdr) char rctl[128];
    const auto t0 = clock_t_::now();
    const auto deadline = t0 + std::chrono::milliseconds(listen_ms);

    auto send_pair = [&](uint16_t seq) -> bool {
        uint8_t frame[NDP_MAX_FRAME];
        spec.echo_seq = seq;
        spec.kind = NdpMsg::EchoRequest;
        size_t len = ndp_build_frame(spec, frame, sizeof(frame));
        if (len == 0 || !tx.send_frame(frame, len, spec.dst_mac)) return false;
        spec.kind = NdpMsg::EchoRequestBadOpt;
        len = ndp_build_frame(spec, frame, sizeof(frame));
        return len != 0 && tx.send_frame(frame, len, spec.dst_mac);
    };

    uint16_t seq = 0;
    auto next_send = t0;
    int rounds = 0;
    while (!stop_requested()) {
        const auto now = clock_t_::now();
        if (now >= deadline) break;
        if (rounds < 2 && now >= next_send) {
            if (!send_pair(++seq)) {
                std::fprintf(stderr, "[NDP] transmit failed (%s)\n", std::strerror(errno));
                return false;
            }
            ++rounds;
            next_send = now + std::chrono::milliseconds(listen_ms / 2);
        }
        struct pollfd p { rfd, POLLIN, 0 };
        const int pr = ::poll(&p, 1, 100);
        if (pr < 0 && errno != EINTR) break;
        if (pr <= 0 || !(p.revents & POLLIN)) continue;

        for (int k = 0; k < 1024; ++k) {
            struct sockaddr_in6 src {};
            struct iovec iov { rbuf, sizeof(rbuf) };
            struct msghdr msg {};
            msg.msg_name       = &src;
            msg.msg_namelen    = sizeof(src);
            msg.msg_iov        = &iov;
            msg.msg_iovlen     = 1;
            msg.msg_control    = rctl;
            msg.msg_controllen = sizeof(rctl);
            const ssize_t r = ::recvmsg(rfd, &msg, MSG_DONTWAIT);
            if (r < 0) { if (errno == EINTR) continue; break; }
            if ((msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC)) || src.sin6_family != AF_INET6) continue;
            const size_t nbytes = static_cast<size_t>(r);
            if (nbytes < 8) continue;

            bool have_pi = false;
            struct in6_pktinfo pi {};
            for (struct cmsghdr* cm = CMSG_FIRSTHDR(&msg); cm != nullptr; cm = CMSG_NXTHDR(&msg, cm))
                if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_PKTINFO && cm->cmsg_len >= CMSG_LEN(sizeof(pi))) {
                    std::memcpy(&pi, CMSG_DATA(cm), sizeof(pi));
                    have_pi = true;
                }
            if (!have_pi || pi.ipi6_ifindex != ifidx) continue;
            if (std::memcmp(&pi.ipi6_addr, &ll, 16) != 0) continue;
            const struct in6_addr& from = src.sin6_addr;
            if (IN6_IS_ADDR_UNSPECIFIED(&from) || IN6_IS_ADDR_MULTICAST(&from) || std::memcmp(&from, &ll, 16) == 0) continue;
            if (!icmp_detail::icmp6_checksum_ok(from, pi.ipi6_addr, rbuf, nbytes)) continue;

            const double t = secs_since(t0);
            if (rbuf[0] == ICMP6_ECHO_REP && rbuf[1] == 0) {
                if (rd16(rbuf + 4) != id) continue;
                hosts.touch(from, nullptr, Ev::Echo, t, false);
            } else if (rbuf[0] == ICMP6_PARAMPROB && rbuf[1] == 2) {
                if (nbytes < 8 + IP6_HDR_LEN + 4) continue;
                const uint8_t* q = rbuf + 8;
                if ((q[0] >> 4) != 6 || q[6] != 60) continue;
                if (std::memcmp(q + 8, &ll, 16) != 0) continue;
                if (std::memcmp(q + 24, &probe_dst, 16) != 0) continue;
                if (q[IP6_HDR_LEN + 2] != DSTOPT_UNKNOWN_DISCARD_ICMP) continue;
                hosts.touch(from, nullptr, Ev::ParamErr, t, false);
            }
        }
    }

    NdpNeighborMap cache;
    const bool have_cache = read_neighbor_table(static_cast<int>(ifidx), cache, nullptr);
    auto& v = hosts.entries();
    if (have_cache) {
        for (NdpHostEntry& e : v) {
            auto it = cache.find(icmp_detail::make_icmp6_key(e.ip));
            if (it != cache.end()) { std::memcpy(e.mac, it->second.data(), 6); e.has_mac = true; }
        }
    }
    out = std::move(v);
    sort_hosts(out);
    return true;
}

namespace {
bool read_arp_macs(const char* ifname, std::vector<std::array<uint8_t, 6>>& macs)
{
    FILE* f = std::fopen("/proc/net/arp", "re");
    if (!f) return false;
    char line[256];
    int  n = 0;
    if (!std::fgets(line, sizeof(line), f)) { std::fclose(f); return false; }
    while (std::fgets(line, sizeof(line), f) && n++ < 4096) {
        char ip[64], hw[64], flags[32], mac[64], mask[64], dev[64];
        if (std::sscanf(line, "%63s %63s %31s %63s %63s %63s", ip, hw, flags, mac, mask, dev) != 6) continue;
        if (std::strcmp(dev, ifname) != 0) continue;
        unsigned v[6];
        if (std::sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6) continue;
        std::array<uint8_t, 6> m {};
        for (int i = 0; i < 6; ++i) m[static_cast<size_t>(i)] = static_cast<uint8_t>(v[i]);
        if (ndp_mac_usable(m.data())) macs.push_back(m);
    }
    std::fclose(f);
    return true;
}

std::vector<uint32_t> iface_ipv4s(const char* ifname)
{
    std::vector<uint32_t> v;
    struct ifaddrs* ifa = nullptr;
    if (::getifaddrs(&ifa) != 0) return v;
    for (struct ifaddrs* p = ifa; p != nullptr; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET || !p->ifa_name) continue;
        if (std::strcmp(p->ifa_name, ifname) != 0) continue;
        struct sockaddr_in sa {};
        std::memcpy(&sa, p->ifa_addr, sizeof(sa));
        v.push_back(ntohl(sa.sin_addr.s_addr));
        if (v.size() >= 4) break;
    }
    ::freeifaddrs(ifa);
    return v;
}

uint64_t eui64_from_mac(uint32_t oui, uint32_t nic) noexcept
{
    const uint8_t m0 = static_cast<uint8_t>(((oui >> 16) & 0xFF) ^ 0x02);
    const uint8_t m1 = static_cast<uint8_t>((oui >> 8) & 0xFF);
    const uint8_t m2 = static_cast<uint8_t>(oui & 0xFF);
    const uint8_t m3 = static_cast<uint8_t>((nic >> 16) & 0xFF);
    const uint8_t m4 = static_cast<uint8_t>((nic >> 8) & 0xFF);
    const uint8_t m5 = static_cast<uint8_t>(nic & 0xFF);
    return (static_cast<uint64_t>(m0) << 56) | (static_cast<uint64_t>(m1) << 48) | (static_cast<uint64_t>(m2) << 40) |
           (static_cast<uint64_t>(0xFF) << 32) | (static_cast<uint64_t>(0xFE) << 24) |
           (static_cast<uint64_t>(m3) << 16) | (static_cast<uint64_t>(m4) << 8) | m5;
}

uint64_t dec_as_hex(unsigned v) noexcept
{
    return static_cast<uint64_t>(((v / 100) % 10) * 0x100 + ((v / 10) % 10) * 0x10 + (v % 10));
}
}

std::vector<std::string> ndp_guess_candidates(const char* ifname, const std::string& prefix,
                                              uint32_t max_count, std::string& err)
{
    std::vector<std::string> out;
    err.clear();
    struct in6_addr base {};
    int plen = 0;
    if (!ndp_parse_guess_prefix(prefix, base, plen, err)) return out;
    if (max_count == 0) max_count = NDP_GUESS_DEFAULT;
    if (max_count > NDP_GUESS_HARD_CAP) max_count = NDP_GUESS_HARD_CAP;
    out.reserve(max_count);

    const int      host_bits = 128 - plen;
    const uint64_t host_mask = host_bits >= 64 ? ~0ULL : ((1ULL << host_bits) - 1);
    uint64_t base_low = 0;
    for (int i = 0; i < 8; ++i) base_low = (base_low << 8) | base.s6_addr[8 + i];

    const std::vector<struct in6_addr> own = ifname_valid(ifname) ? iface_addrs6(ifname) : std::vector<struct in6_addr>();
    std::unordered_set<uint64_t> seen;
    seen.reserve(max_count * 2);

    auto add = [&](uint64_t iid) -> bool {
        iid &= host_mask;
        if (iid == 0) return true;
        const uint64_t low = base_low | iid;
        if (!seen.insert(low).second) return true;
        struct in6_addr a = base;
        for (int i = 0; i < 8; ++i) a.s6_addr[8 + i] = static_cast<uint8_t>(low >> (56 - 8 * i));
        for (const auto& o : own)
            if (std::memcmp(&o, &a, sizeof(a)) == 0) return true;
        out.push_back(ip6s(a));
        return out.size() < max_count;
    };

    for (uint64_t v = 1; v <= 0xFF; ++v) if (!add(v)) return out;

    if (ifname_valid(ifname)) {
        for (uint32_t ip4 : iface_ipv4s(ifname)) {
            const uint32_t net = ip4 & 0xFFFFFF00u;
            for (uint32_t h = 1; h <= 254; ++h) {
                const uint32_t a4 = net | h;
                if (!add(static_cast<uint64_t>(a4))) return out;
                const uint64_t dec = (dec_as_hex((a4 >> 24) & 0xFF) << 48) | (dec_as_hex((a4 >> 16) & 0xFF) << 32) |
                                     (dec_as_hex((a4 >> 8) & 0xFF) << 16)  |  dec_as_hex(a4 & 0xFF);
                if (!add(dec)) return out;
            }
        }
    }

    static const uint64_t wordy[] = {
        0xcafe, 0xbeef, 0xdeadbeefULL, 0xfaceb00cULL, 0xfeedfaceULL, 0xc0de, 0xfade, 0xbadc0deULL,
        0xabcd, 0x1234, 0x4321, 0x1111, 0x2222, 0xaaaa, 0xdead, 0xd00d, 0x100, 0x200, 0x1000, 0x2000,
        0x22, 0x25, 0x53, 0x80, 0x110, 0x143, 0x443, 0x445, 0x993, 0x3306, 0x3389, 0x8080,
        0x1000000000000ULL, 0x1000000000001ULL
    };
    for (uint64_t w : wordy) if (!add(w)) return out;

    if (plen == 64 && ifname_valid(ifname)) {
        std::vector<std::array<uint8_t, 6>> macs;
        uint8_t mine[6];
        if (iface_mac(ifname, mine)) { std::array<uint8_t, 6> m {}; std::memcpy(m.data(), mine, 6); macs.push_back(m); }
        read_arp_macs(ifname, macs);
        NdpNeighborMap cache;
        if (read_neighbor_table(static_cast<int>(::if_nametoindex(ifname)), cache, nullptr))
            for (const auto& kv : cache) { if (macs.size() >= 1024) break; macs.push_back(kv.second); }
        std::unordered_set<uint64_t> uniq;
        std::vector<std::pair<uint32_t, uint32_t>> pairs;
        for (const auto& m : macs) {
            const uint64_t key = (static_cast<uint64_t>(m[0]) << 40) | (static_cast<uint64_t>(m[1]) << 32) |
                                 (static_cast<uint64_t>(m[2]) << 24) | (static_cast<uint64_t>(m[3]) << 16) |
                                 (static_cast<uint64_t>(m[4]) << 8)  |  m[5];
            if (!uniq.insert(key).second) continue;
            pairs.emplace_back((static_cast<uint32_t>(m[0]) << 16) | (static_cast<uint32_t>(m[1]) << 8) | m[2],
                               (static_cast<uint32_t>(m[3]) << 16) | (static_cast<uint32_t>(m[4]) << 8) | m[5]);
        }
        for (uint32_t d = 0; d <= 128; ++d) {
            for (const auto& pr : pairs) {
                if (pr.second + d <= 0xFFFFFF && !add(eui64_from_mac(pr.first, pr.second + d))) return out;
                if (d != 0 && pr.second >= d && !add(eui64_from_mac(pr.first, pr.second - d))) return out;
            }
        }
    }
    return out;
}

std::vector<NdpFingerprint> ndp_fingerprint_hosts(const char* ifname, const std::vector<NdpFpTarget>& targets,
                                                  const NdpOptions& o)
{
    std::vector<NdpFingerprint> res;
    const size_t n = std::min<size_t>(targets.size(), NDP_MAX_FP_TARGETS);
    if (targets.size() > n)
        std::fprintf(stderr, "[NDP] fingerprint: %zu target(s) beyond the limit of %zu were NOT assessed\n",
                     targets.size() - n, n);
    res.resize(n);
    for (size_t i = 0; i < n; ++i) {
        res[i].ip = targets[i].ip;
        std::memcpy(res[i].mac, targets[i].mac, 6);
    }
    if (n == 0 || !ifname_valid(ifname)) return res;

    uint8_t my_mac[6];
    struct in6_addr ll {};
    if (!iface_mac(ifname, my_mac) || !iface_ll(ifname, ll)) {
        std::fprintf(stderr, "[NDP] fingerprint: no usable MAC / link-local address on %s\n", ifname);
        return res;
    }
    NdpPacketSocket rx, tx;
    if (!rx.open_rx(ifname, false) || !tx.open(ifname, true)) {
        std::fprintf(stderr, "[NDP] fingerprint: packet sockets unavailable (%s) - needs root/CAP_NET_RAW\n", std::strerror(errno));
        return res;
    }

    if (!ndp_attach_frame_filter(rx.fd(), false))
        std::fprintf(stderr, "[NDP] warning: cannot attach the ICMPv6 filter (%s)\n", std::strerror(errno));

    std::vector<struct in6_addr> addr(n);
    std::unordered_map<icmp_detail::Icmp6Key, size_t, icmp_detail::Icmp6KeyHash> by_ip;
    std::vector<uint8_t> usable(n, 0);
    for (size_t i = 0; i < n; ++i) {
        if (::inet_pton(AF_INET6, targets[i].ip.c_str(), &addr[i]) != 1) continue;
        if (!addr_is_pinnable(addr[i]) || !ndp_mac_usable(targets[i].mac)) continue;
        if (by_ip.emplace(icmp_detail::make_icmp6_key(addr[i]), i).second) usable[i] = 1;
    }

    struct in6_addr fake {};
    ::inet_pton(AF_INET6, "2001:db8:ffff:ffff::1", &fake);

    NdpFrameSpec base;
    std::memcpy(base.src_mac, my_mac, 6);
    std::memcpy(base.slla, my_mac, 6);
    base.src_ip = ll;
    if (o.eth) ndp_apply_eth_options(base, o.eth_opts, my_mac);

    NdpRatePacer pacer(o.effective_rate_pps());
    std::vector<uint8_t> buf(NDP_MAX_FRAME + 64);

    auto drain = [&]() {
        size_t len; bool outg;
        for (int k = 0; k < 4096; ++k) if (rx.recv_frame(buf.data(), buf.size(), len, outg, 0) != 1) break;
    };

    auto run_test = [&](const std::vector<size_t>& list, const auto& tweak,
                        const struct in6_addr& expect_dst, int wait_ms) {
        std::vector<uint8_t> got(n, 0);
        drain();
        uint8_t frame[NDP_MAX_FRAME];
        for (size_t i : list) {
            if (!pacer.wait()) return got;
            NdpFrameSpec s = base;
            s.kind   = NdpMsg::NeighborSolicit;
            s.target = addr[i];
            s.dst_ip = addr[i];
            std::memcpy(s.dst_mac, targets[i].mac, 6);
            tweak(s);
            const size_t len = ndp_build_frame(s, frame, sizeof(frame));
            if (len != 0) tx.send_frame(frame, len, s.dst_mac);
        }
        const auto until = clock_t_::now() + std::chrono::milliseconds(wait_ms);
        while (!stop_requested()) {
            const auto now = clock_t_::now();
            if (now >= until) break;
            const long long left = std::chrono::duration_cast<std::chrono::milliseconds>(until - now).count() + 1;
            size_t len = 0; bool outg = false;
            const int rc = rx.recv_frame(buf.data(), buf.size(), len, outg, static_cast<int>(std::min<long long>(left, 100)));
            if (rc < 0) break;
            if (rc == 0 || outg) continue;
            NdFrame f {};
            if (!parse_nd_frame(buf.data(), len, f) || f.icmp_len < NS_FIXED_LEN) continue;
            if (!nd_header_ok(f, ICMP6_NA_TYPE)) continue;
            if (std::memcmp(&f.dst, &expect_dst, 16) != 0) continue;
            struct in6_addr tgt {};
            std::memcpy(&tgt, f.icmp + 8, 16);
            auto it = by_ip.find(icmp_detail::make_icmp6_key(tgt));
            if (it == by_ip.end()) continue;
            if (std::memcmp(f.eth_src, targets[it->second].mac, 6) != 0) continue;
            got[it->second] = 1;
        }
        return got;
    };

    auto noop = [](NdpFrameSpec&) {};

    std::vector<uint8_t> ok(n, 0);
    for (int attempt = 0; attempt < 2 && !stop_requested(); ++attempt) {
        std::vector<size_t> list;
        for (size_t i = 0; i < n; ++i) if (usable[i] && !ok[i]) list.push_back(i);
        if (list.empty()) break;
        const auto got = run_test(list, noop, ll, 700);
        for (size_t i : list) if (got[i]) ok[i] = 1;
    }
    std::vector<size_t> live;
    for (size_t i = 0; i < n; ++i) { res[i].control_ok = ok[i] != 0; if (ok[i]) live.push_back(i); }

    auto outcome = [&](NdpProbeResult NdpFingerprint::* field, const auto& tweak,
                       const struct in6_addr& dst, int wait_ms) {
        if (live.empty() || stop_requested()) return;
        std::vector<uint8_t> got(n, 0);
        std::vector<size_t>  pending = live;
        for (int attempt = 0; attempt < 2 && !pending.empty() && !stop_requested(); ++attempt) {
            const auto r = run_test(pending, tweak, dst, wait_ms);
            std::vector<size_t> still;
            for (size_t i : pending) { if (r[i]) got[i] = 1; else still.push_back(i); }
            pending.swap(still);
        }
        for (size_t i : live) res[i].*field = got[i] ? NdpProbeResult::Answered : NdpProbeResult::Dropped;
    };
    outcome(&NdpFingerprint::hop_limit,   [](NdpFrameSpec& s) { s.hop_limit = 254; }, ll, 700);
    outcome(&NdpFingerprint::bad_optlen,  [](NdpFrameSpec& s) { s.slla_units = 0; },  ll, 700);
    outcome(&NdpFingerprint::no_slla,     [](NdpFrameSpec& s) { s.include_slla = false; }, ll, 1200);
    outcome(&NdpFingerprint::offlink_src, [&](NdpFrameSpec& s) { s.src_ip = fake; },  fake, 900);

    for (NdpFingerprint& r : res) {
        if (!r.control_ok) { r.assessment = "no answer to a well-formed NS - not assessed"; continue; }
        std::string bad;
        if (r.hop_limit == NdpProbeResult::Answered)  bad += "accepts hop limit < 255";
        if (r.bad_optlen == NdpProbeResult::Answered) bad += std::string(bad.empty() ? "" : ", ") + "accepts a zero-length option";
        if (!bad.empty())
            r.assessment = "non-compliant ND validation (" + bad + ") - typical of embedded/IoT, legacy or minimal stacks";
        else if (r.hop_limit == NdpProbeResult::Dropped && r.bad_optlen == NdpProbeResult::Dropped)
            r.assessment = "RFC 4861 validation enforced on both probes (heuristic, not a definitive OS identification)";
        else
            r.assessment = "inconclusive";
        if (r.no_slla == NdpProbeResult::Answered)     r.assessment += "; answers NS without a source link-layer option";
        if (r.offlink_src == NdpProbeResult::Answered) r.assessment += "; answers NS from an off-link source on the link";
    }
    return res;
}

namespace {
bool looks_random_iid(const struct in6_addr& a) noexcept
{
    if (a.s6_addr[11] == 0xff && a.s6_addr[12] == 0xfe) return false;
    for (int i = 8; i < 14; ++i) if (a.s6_addr[i] != 0) return true;
    return false;
}

const char* probe_txt(NdpProbeResult r) noexcept
{
    switch (r) {
    case NdpProbeResult::Answered: return "answered";
    case NdpProbeResult::Dropped:  return "dropped";
    default:                       return "-";
    }
}

std::string pad_to(std::string s, size_t w)
{
    if (s.size() < w) s.append(w - s.size(), ' ');
    return s;
}
}

void ndp_print_hosts(const char* title, const std::vector<NdpHostEntry>& hosts)
{
    const Col& c = col();
    std::cout << "\n" << c.b << title << c.r << " (" << hosts.size() << ")\n";
    if (hosts.empty()) { std::cout << "  none\n"; return; }
    constexpr size_t kMaxLines = 5000;
    size_t shown = 0;
    for (const NdpHostEntry& h : hosts) {
        if (shown++ >= kMaxLines) { std::cout << "  ... " << (hosts.size() - kMaxLines) << " more not shown\n"; break; }
        std::string info;
        auto add = [&](const std::string& s) { if (!info.empty()) info += ", "; info += s; };
        if (h.n_ns)   add("NS x" + std::to_string(h.n_ns));
        if (h.n_na)   add("NA x" + std::to_string(h.n_na));
        if (h.n_rs)   add("RS x" + std::to_string(h.n_rs));
        if (h.n_ra)   add("RA x" + std::to_string(h.n_ra));
        if (h.n_dad)  add("DAD x" + std::to_string(h.n_dad));
        if (h.n_echo) add("echo reply");
        if (h.n_perr) add("param-problem");
        if (h.is_router) add("router");
        if (looks_random_iid(h.ip) && !IN6_IS_ADDR_LINKLOCAL(&h.ip)) add("random-looking IID");
        if (h.mac_conflict) add(std::string(c.red) + "MAC CONFLICT (also " + mac_with_vendor(h.alt_mac, false) + ")" + c.r);
        std::cout << "  " << pad_to(ip6s(h.ip), 40) << " " << (h.has_mac ? mac_with_vendor(h.mac) : std::string("(mac unknown)  "))
                  << "  " << info << "\n";
    }
}

void ndp_print_routers(const std::vector<NdpRouter>& routers, uint64_t routers_dropped)
{
    const Col& c = col();
    std::cout << "\n" << c.b << "Router Advertisements" << c.r << " (" << routers.size() << " router"
              << (routers.size() == 1 ? "" : "s") << ")\n";
    if (routers.empty()) { std::cout << "  no Router Advertisement received\n"; return; }
    if (routers_dropped != 0)
        std::cout << "  " << c.y << "router table full (" << NDP_MAX_ROUTERS << "): " << routers_dropped
                  << " RA(s) from further sources were NOT recorded - this list is INCOMPLETE" << c.r << "\n";

    static const char* kPref[4] = {"medium", "high", "reserved", "low"};
    for (const NdpRouter& r : routers) {
        std::cout << "  " << c.g << ip6s(r.src) << c.r << "  " << (r.has_l2 ? mac_with_vendor(r.l2) : std::string("(mac unknown)"))
                  << "  RAs heard: " << r.n_ra << "\n";
        std::cout << "    router lifetime " << r.lifetime << " s" << (r.lifetime == 0 ? " (not a default router)" : "")
                  << ", preference " << kPref[r.pref & 3] << ", hop limit " << static_cast<unsigned>(r.cur_hop_limit)
                  << ", M=" << r.managed << " O=" << r.other << " H=" << r.home_agent << "\n";
        if (r.reachable_ms || r.retrans_ms || r.has_mtu) {
            std::cout << "   ";
            if (r.reachable_ms) std::cout << " reachable " << r.reachable_ms << " ms";
            if (r.retrans_ms)   std::cout << " retrans " << r.retrans_ms << " ms";
            if (r.has_mtu)      std::cout << " MTU " << r.mtu;
            std::cout << "\n";
        }
        if (r.variants.size() > 1) {
            for (const NdpRaScalars& v : r.variants) {
                std::cout << "    seen variant: lifetime " << v.lifetime << " s, preference " << kPref[v.pref & 3]
                          << ", hop limit " << static_cast<unsigned>(v.hop) << ", M=" << v.managed << " O=" << v.other
                          << " H=" << v.home_agent;
                if (v.has_mtu) std::cout << ", MTU " << v.mtu;
                std::cout << "\n";
            }
        }
        for (const NdpRaPrefix& p : r.prefixes)
            std::cout << "    prefix " << ip6s(p.prefix) << "/" << static_cast<unsigned>(p.len)
                      << "  L=" << p.on_link << " A=" << p.autonomous << "  valid " << p.valid_lt
                      << " s, preferred " << p.pref_lt << " s\n";
        for (size_t i = 0; i < r.rdnss.size(); ++i)
            std::cout << "    DNS server " << ip6s(r.rdnss[i]) << " (lifetime "
                      << (i < r.rdnss_lifetimes.size() ? r.rdnss_lifetimes[i] : r.rdnss_lifetime) << " s)\n";
        for (size_t i = 0; i < r.dnssl.size(); ++i)
            std::cout << "    DNS search " << r.dnssl[i] << " (lifetime "
                      << (i < r.dnssl_lifetimes.size() ? r.dnssl_lifetimes[i] : 0u) << " s)\n";
        for (const auto& rt : r.routes)
            std::cout << "    route " << ip6s(rt.prefix) << "/" << static_cast<unsigned>(rt.len)
                      << "  preference " << kPref[rt.pref & 3] << "  lifetime " << rt.lifetime << " s\n";
    }

    std::vector<std::string> notes;
    size_t defaults = 0;
    for (const NdpRouter& r : routers) if (r.lifetime > 0) ++defaults;
    if (defaults > 1)
        notes.push_back(std::to_string(defaults) + " routers advertise themselves as default routers: expected only with redundant routers, otherwise a rogue RA is possible");
    if (routers.size() > 1) {
        for (const NdpRouter& r : routers) {
            for (const NdpRaPrefix& p : r.prefixes) {
                size_t carriers = 0;
                for (const NdpRouter& q : routers)
                    for (const NdpRaPrefix& qp : q.prefixes)
                        if (qp.len == p.len && std::memcmp(&qp.prefix, &p.prefix, 16) == 0) { ++carriers; break; }
                if (carriers < routers.size()) {
                    notes.push_back("prefix " + ip6s(p.prefix) + "/" + std::to_string(p.len) + " is advertised by " +
                                    std::to_string(carriers) + " of " + std::to_string(routers.size()) +
                                    " routers (an unexpected prefix is a rogue-RA sign)");
                    break;
                }
            }
        }
    }
    for (const NdpRouter& r : routers) {
        if (r.l2_conflict) notes.push_back("router " + ip6s(r.src) + " sent RAs from different MAC addresses (spoofing or duplicate address)");
        if (r.slla_conflict) notes.push_back("router " + ip6s(r.src) + " sent an RA with two different source link-layer options (ambiguous, possible evasion)");
        if (r.truncated) notes.push_back("router " + ip6s(r.src) + " announced more options than are tracked (" + std::to_string(MAX_RA_PREFIXES) + " prefixes / " + std::to_string(MAX_RA_DNS) + " DNS entries / " + std::to_string(MAX_RA_ROUTES) + " routes): this list is INCOMPLETE");
        if (r.slla_unusable) notes.push_back("router " + ip6s(r.src) + " sent an unusable (zero or group) source link-layer address");
        if (r.malformed_options != 0) notes.push_back("router " + ip6s(r.src) + " sent " + std::to_string(r.malformed_options) + " malformed option(s) that were skipped: this list may be INCOMPLETE");
        if (r.variants.size() > 1) notes.push_back("router " + ip6s(r.src) + " sent RAs with differing parameters" + (r.variants_truncated ? " (more variants than are tracked)" : "") + ": the summary line shows only the latest one");
        for (const NdpRaScalars& v : r.variants)
            if (v.has_mtu && v.mtu < 1280 && v.mtu != r.mtu) notes.push_back("router " + ip6s(r.src) + " also advertised MTU " + std::to_string(v.mtu) + " (< 1280, invalid for IPv6)");
        if (r.has_mtu && r.mtu < 1280) notes.push_back("router " + ip6s(r.src) + " advertises MTU " + std::to_string(r.mtu) + " (< 1280, invalid for IPv6)");
        for (const NdpRaPrefix& p : r.prefixes) {
            if (p.autonomous && p.len != 64)
                notes.push_back("prefix " + ip6s(p.prefix) + "/" + std::to_string(p.len) + " has the A flag but is not a /64 (SLAAC cannot work)");
            if (p.pref_lt > p.valid_lt)
                notes.push_back("prefix " + ip6s(p.prefix) + "/" + std::to_string(p.len) + " has preferred lifetime > valid lifetime (malformed)");
        }
    }
    if (!notes.empty()) {
        std::cout << "  " << c.y << "Possible issues:" << c.r << "\n";
        for (const auto& s : notes) std::cout << "    - " << s << "\n";
    }
}

void ndp_print_fingerprints(const std::vector<NdpFingerprint>& fps)
{
    const Col& c = col();
    std::cout << "\n" << c.b << "NDP fingerprint" << c.r << " (" << fps.size() << ")\n";
    if (fps.empty()) { std::cout << "  none\n"; return; }
    for (const NdpFingerprint& f : fps) {
        std::cout << "  " << c.g << f.ip << c.r << "  " << mac_with_vendor(f.mac) << "\n";
        if (!f.control_ok) { std::cout << "    " << f.assessment << "\n"; continue; }
        std::cout << "    hop limit 254: " << probe_txt(f.hop_limit)
                  << " | zero-length option: " << probe_txt(f.bad_optlen)
                  << " | no source LLA: " << probe_txt(f.no_slla)
                  << " | off-link source: " << probe_txt(f.offlink_src) << "\n";
        std::cout << "    -> " << f.assessment << "\n";
    }
}

void ndp_print_passive(const NdpPassiveResult& r, uint32_t seconds)
{
    const Col& c = col();
    std::cout << "\n" << c.b << "Passive NDP inventory" << c.r << " (" << seconds << " s, nothing sent)\n";
    std::cout << "  candidate ICMPv6 frames: " << r.frames_seen << ", valid ND messages: " << r.nd_valid
              << ", rejected as invalid: " << r.nd_invalid << "\n";
    if (r.table_full) std::cout << "  " << c.y << "host table full - later hosts were not recorded" << c.r << "\n";
    if (r.oversize)   std::cout << "  " << c.y << r.oversize << " frame(s) larger than the receive buffer were NOT inspected" << c.r << "\n";
    if (r.dropped)     std::cout << "  " << c.y << r.dropped << " frame(s) were dropped by the kernel and NOT inspected" << c.r << "\n";
    ndp_print_hosts("Hosts heard", r.hosts);
    if (!r.routers.empty()) ndp_print_routers(r.routers, r.routers_dropped);
}

int ndp_run_standalone(const std::string& ifname_in, const NdpOptions& o)
{
    const Col& c = col();
    const std::string iface = ifname_in.empty() ? ndp_default_interface() : ifname_in;
    if (iface.empty()) {
        std::cerr << "NDP: no usable interface (needs an up interface with a link-local IPv6 address); use --interface\n";
        return 1;
    }
    if (::if_nametoindex(iface.c_str()) == 0) {
        std::cerr << "NDP: no such interface '" << iface << "'\n";
        return 1;
    }
    if (::geteuid() != 0)
        std::cerr << c.y << "NDP: raw sockets need root / CAP_NET_RAW - expect failures if you have neither" << c.r << "\n";
    std::cout << "\nStarting " << c.b << "Shiv" << c.r << " (NDP) on " << iface << "\n";

    if (o.passive) {
        NdpPassiveResult pr;
        if (!ndp_passive_listen(iface.c_str(), o.passive_seconds, pr)) return 1;
        ndp_print_passive(pr, o.passive_seconds);
        return 0;
    }

    int rc = 0;
    std::vector<NdpHostEntry> found;
    std::unordered_map<icmp_detail::Icmp6Key, size_t, icmp_detail::Icmp6KeyHash> idx;
    auto remember = [&](const NdpHostEntry& h) {
        const auto key = icmp_detail::make_icmp6_key(h.ip);
        auto it = idx.find(key);
        if (it == idx.end()) { idx.emplace(key, found.size()); found.push_back(h); return; }
        NdpHostEntry& e = found[it->second];
        if (!e.has_mac && h.has_mac) { std::memcpy(e.mac, h.mac, 6); e.has_mac = true; }
        else if (e.has_mac && h.has_mac && !e.mac_conflict && std::memcmp(e.mac, h.mac, 6) != 0) {
            e.mac_conflict = true;
            std::memcpy(e.alt_mac, h.mac, 6);
        }
        if (h.mac_conflict && !e.mac_conflict) { e.mac_conflict = true; std::memcpy(e.alt_mac, h.alt_mac, 6); }
    };

    if (o.router_solicit) {
        std::vector<NdpRouter> routers;
        uint64_t dropped = 0;
        if (ndp_router_discover(iface.c_str(), o, NDP_DEFAULT_LISTEN_MS, routers, &dropped)) {
            ndp_note_ra_prefixes(routers);
            ndp_print_routers(routers, dropped);
        } else rc = 1;
    }

    if (o.multicast) {
        std::cerr << c.y << "NDP: --ndp-multicast makes EVERY host on the link answer - noisy and visible to IDS" << c.r << "\n";
        std::vector<NdpHostEntry> hosts;
        if (ndp_multicast_discover(iface.c_str(), o, NDP_DEFAULT_LISTEN_MS, hosts)) {
            ndp_print_hosts("Hosts answering the ff02::1 probes", hosts);
            for (const auto& h : hosts) remember(h);
        } else rc = 1;
    }

    if (o.guess) {
        std::string err;
        const auto cands = ndp_guess_candidates(iface.c_str(), o.guess_prefix, o.effective_guess_max(), err);
        if (cands.empty()) {
            std::cerr << "NDP: --ndp-guess: " << (err.empty() ? "no candidate addresses" : err) << "\n";
            rc = 1;
        } else {
            const uint32_t pps = o.effective_rate_pps();
            std::cout << "\nProbing " << cands.size() << " guessed addresses in " << o.guess_prefix << " at " << pps
                      << " pps (up to " << (cands.size() / pps + 1) << " s per round)\n";
            if (cands.size() > 1024)
                std::cerr << c.y << "NDP: many probes for non-existent addresses can fill the router's neighbor cache (RFC 6583); lower --ndp-rate if the router struggles" << c.r << "\n";
            NdpSweepConfig cfg;
            cfg.ifindex = static_cast<int>(::if_nametoindex(iface.c_str()));
            uint8_t mac[6];
            if (!iface_mac(iface.c_str(), mac)) { std::cerr << "NDP: no usable MAC on " << iface << "\n"; return 1; }
            std::memcpy(cfg.real_mac, mac, 6);
            cfg.apply_eth      = o.eth;
            cfg.eth_opts       = o.eth_opts;
            cfg.src_mode       = o.eth ? o.src_mode : NdpSrcMode::LinkLocal;
            cfg.src_addr       = o.src_addr;
            cfg.rate_pps       = pps;
            cfg.unicast_verify = o.unicast;
            cfg.retries        = 1;
            const auto results = ndp_probe_sweep(cands, cfg);
            std::vector<NdpHostEntry> alive;
            for (const IcmpResult& r : results) {
                if (r.state != IcmpHostState::Alive) continue;
                NdpHostEntry h;
                if (::inet_pton(AF_INET6, r.ip.c_str(), &h.ip) != 1) continue;
                h.n_na      = 1;
                h.is_router = r.is_router;
                if (r.has_mac) { std::memcpy(h.mac, r.mac, 6); h.has_mac = true; }
                if (r.mac_conflict) { h.mac_conflict = true; std::memcpy(h.alt_mac, r.alt_mac, 6); }
                alive.push_back(h);
            }
            sort_hosts(alive);
            ndp_print_hosts("Guessed addresses that answered", alive);
            for (const auto& h : alive) remember(h);
        }
    }

    if (o.fingerprint) {
        std::vector<NdpFpTarget> targets;
        for (const NdpHostEntry& h : found) {
            if (!h.has_mac || h.mac_conflict) continue;
            NdpFpTarget t;
            t.ip = ip6s(h.ip);
            std::memcpy(t.mac, h.mac, 6);
            targets.push_back(t);
        }
        if (targets.empty()) std::cout << "\nNDP fingerprint: no discovered host with a known MAC\n";
        else ndp_print_fingerprints(ndp_fingerprint_hosts(iface.c_str(), targets, o));
    }
    return rc;
}
