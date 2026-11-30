#pragma once

#include "scan.hpp"
#include "icmp_ping.hpp"
#include <array>
#include <unordered_map>
#include <unordered_set>
#include <cstdint>
#include <cstddef>
#include <mutex>
#include <string>
#include <vector>
#include <chrono>
#include <cstring>
#include <netinet/in.h>
#include <netinet/icmp6.h>

inline constexpr uint32_t NDP_MAX_PASSIVE_SECONDS = 3600;
inline constexpr uint32_t NDP_MAX_RATE_PPS        = 100000;
inline constexpr uint32_t NDP_DEFAULT_RATE_PPS    = 500;
inline constexpr uint32_t NDP_GUESS_HARD_CAP      = 65536;
inline constexpr uint32_t NDP_GUESS_DEFAULT       = 4096;
inline constexpr size_t   NDP_MAX_FRAME           = 1514;
inline constexpr size_t   NDP_MAX_RX_FRAME        = 9216;
inline constexpr size_t   NDP_MAX_RA_PREFIXES     = 128;
inline constexpr size_t   NDP_MAX_RA_DNS          = 64;
inline constexpr size_t   NDP_MAX_RA_ROUTES       = 128;
inline constexpr size_t   NDP_MAX_VLAN_TAGS       = 4;
inline constexpr size_t   NDP_MAX_EXT_HEADERS     = 8;
inline constexpr size_t   NDP_MAX_ROUTERS         = 64;
inline constexpr size_t   NDP_MAX_RA_VARIANTS     = 8;
inline constexpr size_t   NDP_MAX_FP_TARGETS      = 4096;
inline constexpr size_t   NDP_MAX_TRACKED_HOSTS   = 200000;
inline constexpr size_t   NDP_MAX_PINS            = 4096;
inline constexpr int      NDP_DEFAULT_LISTEN_MS   = 3000;

enum class NdpSrcMode : uint8_t {
    LinkLocal = 0,
    Global    = 1,
    Dad       = 2,
    Address   = 3
};

struct NdpOptions {
    bool        multicast       = false;
    bool        passive         = false;
    uint32_t    passive_seconds = 0;
    bool        router_solicit  = false;
    bool        guess           = false;
    std::string guess_prefix;
    uint32_t    guess_max       = NDP_GUESS_DEFAULT;
    bool        rate_set        = false;
    uint32_t    rate_pps        = 0;
    bool        fingerprint     = false;
    bool        unicast         = false;
    bool        pin             = false;
    bool        eth             = false;
    bool        src_set         = false;
    NdpSrcMode  src_mode        = NdpSrcMode::LinkLocal;
    struct in6_addr src_addr    = IN6ADDR_ANY_INIT;
    EthArpOptions eth_opts;

    bool any() const noexcept {
        return multicast || passive || router_solicit || guess ||
               rate_set || fingerprint || unicast || pin || eth || src_set;
    }
    bool standalone_mode() const noexcept {
        return multicast || passive || router_solicit || guess;
    }
    uint32_t effective_rate_pps() const noexcept {
        if (!rate_set) return NDP_DEFAULT_RATE_PPS;
        if (rate_pps == 0) return NDP_DEFAULT_RATE_PPS;
        return rate_pps > NDP_MAX_RATE_PPS ? NDP_MAX_RATE_PPS : rate_pps;
    }
    uint32_t effective_guess_max() const noexcept {
        if (guess_max == 0) return NDP_GUESS_DEFAULT;
        return guess_max > NDP_GUESS_HARD_CAP ? NDP_GUESS_HARD_CAP : guess_max;
    }
};

extern NdpOptions g_ndp_opts;

std::string ndp_canonical_ip6(const std::string& ip);
bool        ndp_mac_usable(const uint8_t* mac) noexcept;
bool        ndp_attach_frame_filter(int fd, bool include_arp) noexcept;
void        ndp_solicited_node(const struct in6_addr& target, struct in6_addr& out) noexcept;
void        ndp_multicast_mac(const struct in6_addr& group, uint8_t out[6]) noexcept;
uint16_t    ndp_icmp6_checksum(const struct in6_addr& src, const struct in6_addr& dst,
                               const uint8_t* msg, size_t len) noexcept;

std::string ndp_default_interface();
bool        ndp_parse_src_mode(const std::string& s, NdpSrcMode& mode, struct in6_addr& addr);
bool        ndp_parse_guess_prefix(const std::string& s, struct in6_addr& base, int& len, std::string& err);

enum class NdpMsg : uint8_t {
    NeighborSolicit,
    RouterSolicit,
    EchoRequest,
    EchoRequestBadOpt
};

struct NdpFrameSpec {
    NdpMsg                kind         = NdpMsg::NeighborSolicit;
    uint8_t               src_mac[6]   = {0, 0, 0, 0, 0, 0};
    uint8_t               dst_mac[6]   = {0, 0, 0, 0, 0, 0};
    struct in6_addr       src_ip       = IN6ADDR_ANY_INIT;
    struct in6_addr       dst_ip       = IN6ADDR_ANY_INIT;
    struct in6_addr       target       = IN6ADDR_ANY_INIT;
    uint8_t               hop_limit    = 255;
    bool                  include_slla = true;
    uint8_t               slla[6]      = {0, 0, 0, 0, 0, 0};
    uint8_t               slla_units   = 1;
    std::vector<uint16_t> vlan_ids;
    uint16_t              padding_size   = 0;
    bool                  random_padding = false;
    uint16_t              echo_id      = 0;
    uint16_t              echo_seq     = 0;
};

void   ndp_apply_eth_options(NdpFrameSpec& spec, const EthArpOptions& eth,
                             const uint8_t real_mac[6]);
size_t ndp_build_frame(const NdpFrameSpec& spec, uint8_t* out, size_t cap) noexcept;
size_t ndp_build_ns_frame(const NdpFrameSpec& spec, uint8_t* out, size_t cap) noexcept;

class NdpRatePacer {
public:
    explicit NdpRatePacer(uint32_t pps) noexcept;
    bool wait() noexcept;
    bool unlimited() const noexcept { return interval_.count() == 0; }
private:
    std::chrono::nanoseconds              interval_{0};
    std::chrono::steady_clock::time_point next_;
};

class NdpPacketSocket {
public:
    NdpPacketSocket() noexcept = default;
    ~NdpPacketSocket();
    NdpPacketSocket(const NdpPacketSocket&)            = delete;
    NdpPacketSocket& operator=(const NdpPacketSocket&) = delete;

    bool open(const char* ifname, bool send_only) noexcept;
    bool open_rx(const char* ifname, bool allmulti) noexcept;
    bool valid() const noexcept   { return fd_ >= 0; }
    int  fd() const noexcept      { return fd_; }
    int  ifindex() const noexcept { return ifindex_; }
    bool send_frame(const uint8_t* frame, size_t len, const uint8_t dst_mac[6]) noexcept;
    int  recv_frame(uint8_t* buf, size_t cap, size_t& len, bool& outgoing, int timeout_ms) noexcept;
    uint64_t oversize_count() const noexcept { return oversize_; }

private:
    int fd_      = -1;
    int ifindex_ = 0;
    uint64_t oversize_ = 0;
};

bool ndp_pin_neighbor(const char* ifname, const struct in6_addr& ip, const uint8_t mac[6]);
bool ndp_unpin_neighbor(const char* ifname, const struct in6_addr& ip);

struct NdpPinRequest {
    std::string ip6;
    uint8_t     mac[6] = {0, 0, 0, 0, 0, 0};
};

class NdpPinSet {
public:
    NdpPinSet() = default;
    ~NdpPinSet() { release_all(); }
    NdpPinSet(const NdpPinSet&)            = delete;
    NdpPinSet& operator=(const NdpPinSet&) = delete;

    bool   pin(const std::string& ifname, const std::string& ip6, const uint8_t mac[6]);
    size_t pin_many(const std::string& ifname, const std::vector<NdpPinRequest>& reqs);
    void   release_all() noexcept;
    size_t size() const noexcept;

private:
    struct Entry {
        std::string     ifname;
        struct in6_addr ip;
    };
    mutable std::mutex mu_;
    std::vector<Entry> entries_;
};

extern NdpPinSet g_ndp_pins;
void ndp_release_pins() noexcept;

using NdpNeighborMap = std::unordered_map<icmp_detail::Icmp6Key, std::array<uint8_t, 6>, icmp_detail::Icmp6KeyHash>;
using NdpKeySet      = std::unordered_set<icmp_detail::Icmp6Key, icmp_detail::Icmp6KeyHash>;

bool ndp_read_neighbor_cache(int ifindex, NdpNeighborMap& out);

struct NdpSweepConfig {
    int           ifindex        = 0;
    uint8_t       real_mac[6]    = {0, 0, 0, 0, 0, 0};
    bool          apply_eth      = false;
    EthArpOptions eth_opts;
    NdpSrcMode    src_mode       = NdpSrcMode::LinkLocal;
    struct in6_addr src_addr     = IN6ADDR_ANY_INIT;
    uint32_t      rate_pps       = NDP_DEFAULT_RATE_PPS;
    bool          unicast_verify = false;
    int           timeout_ms     = 1200;
    int           retries        = 2;
    int           conflict_linger_ms = 100;
};

std::vector<IcmpResult> ndp_probe_sweep(const std::vector<std::string>& ips, const NdpSweepConfig& cfg);

struct NdpHostEntry {
    struct in6_addr ip      = IN6ADDR_ANY_INIT;
    uint8_t  mac[6]         = {0, 0, 0, 0, 0, 0};
    bool     has_mac        = false;
    uint8_t  alt_mac[6]     = {0, 0, 0, 0, 0, 0};
    bool     mac_conflict   = false;
    bool     is_router      = false;
    uint32_t n_ns = 0, n_na = 0, n_rs = 0, n_ra = 0, n_dad = 0, n_echo = 0, n_perr = 0;
    double   first_s = 0.0, last_s = 0.0;
};

struct NdpRaPrefix {
    struct in6_addr prefix = IN6ADDR_ANY_INIT;
    uint8_t  len        = 0;
    bool     on_link    = false;
    bool     autonomous = false;
    uint32_t valid_lt   = 0;
    uint32_t pref_lt    = 0;
};

struct NdpRaRoute {
    struct in6_addr prefix = IN6ADDR_ANY_INIT;
    uint8_t  len      = 0;
    uint8_t  pref     = 0;
    uint32_t lifetime = 0;
};

struct NdpRaScalars {
    bool     managed = false, other = false, home_agent = false;
    uint8_t  pref     = 0;
    uint8_t  hop      = 0;
    uint16_t lifetime = 0;
    bool     has_mtu  = false;
    uint32_t mtu      = 0;
    bool operator==(const NdpRaScalars& o) const noexcept {
        return managed == o.managed && other == o.other && home_agent == o.home_agent && pref == o.pref &&
               hop == o.hop && lifetime == o.lifetime && has_mtu == o.has_mtu && mtu == o.mtu;
    }
};

struct NdpRouter {
    struct in6_addr src = IN6ADDR_ANY_INIT;
    uint8_t  l2[6]      = {0, 0, 0, 0, 0, 0};
    bool     has_l2     = false;
    uint8_t  cur_hop_limit = 0;
    bool     managed = false, other = false, home_agent = false;
    uint8_t  pref       = 0;
    uint16_t lifetime   = 0;
    uint32_t reachable_ms = 0, retrans_ms = 0;
    bool     has_mtu    = false;
    uint32_t mtu        = 0;
    std::vector<NdpRaPrefix>       prefixes;
    std::vector<struct in6_addr>   rdnss;
    std::vector<std::string>       dnssl;
    std::vector<NdpRaRoute>        routes;
    uint32_t rdnss_lifetime = 0;
    std::vector<uint32_t>          rdnss_lifetimes;
    std::vector<uint32_t>          dnssl_lifetimes;
    uint32_t n_ra       = 0;
    bool     l2_conflict = false;
    bool     truncated   = false;
    bool     slla_conflict = false;
    uint8_t  slla_alt[6]   = {0, 0, 0, 0, 0, 0};
    bool     slla_unusable = false;
    uint32_t malformed_options = 0;
    std::vector<NdpRaScalars> variants;
    bool     variants_truncated = false;
};

struct NdpPassiveResult {
    std::vector<NdpHostEntry> hosts;
    std::vector<NdpRouter>    routers;
    uint64_t frames_seen = 0;
    uint64_t nd_valid    = 0;
    uint64_t nd_invalid  = 0;
    uint64_t oversize    = 0;
    bool     table_full  = false;
    uint64_t dropped     = 0;
    uint64_t routers_dropped = 0;
};

bool ndp_passive_listen(const char* ifname, uint32_t seconds, NdpPassiveResult& out);

struct NdpFrameEvent {
    uint8_t         type          = 0;
    uint8_t         eth_src[6]    = {0, 0, 0, 0, 0, 0};
    struct in6_addr claimed       = IN6ADDR_ANY_INIT;
    uint8_t         mac[6]        = {0, 0, 0, 0, 0, 0};
    bool            has_l2_option = false;
    bool            bad_l2        = false;
    NdpRouter       router;
};
bool ndp_decode_frame(const uint8_t* frame, size_t len, NdpFrameEvent& out);
bool ndp_router_discover(const char* ifname, const NdpOptions& o, int listen_ms, std::vector<NdpRouter>& out,
                         uint64_t* routers_dropped = nullptr);
bool ndp_multicast_discover(const char* ifname, const NdpOptions& o, int listen_ms, std::vector<NdpHostEntry>& out);
std::vector<std::string> ndp_guess_candidates(const char* ifname, const std::string& prefix,
                                              uint32_t max_count, std::string& err);

void ndp_note_ra_prefixes(const std::vector<NdpRouter>& routers);
bool ndp_prefix_is_onlink(const struct in6_addr& addr);

enum class NdpProbeResult : uint8_t { NotRun, Dropped, Answered };

struct NdpFpTarget {
    std::string ip;
    uint8_t     mac[6] = {0, 0, 0, 0, 0, 0};
};

struct NdpFingerprint {
    std::string    ip;
    uint8_t        mac[6]    = {0, 0, 0, 0, 0, 0};
    bool           control_ok = false;
    NdpProbeResult hop_limit  = NdpProbeResult::NotRun;
    NdpProbeResult bad_optlen = NdpProbeResult::NotRun;
    NdpProbeResult no_slla    = NdpProbeResult::NotRun;
    NdpProbeResult offlink_src = NdpProbeResult::NotRun;
    std::string    assessment;
};

std::vector<NdpFingerprint> ndp_fingerprint_hosts(const char* ifname, const std::vector<NdpFpTarget>& targets,
                                                  const NdpOptions& o);

void ndp_print_hosts(const char* title, const std::vector<NdpHostEntry>& hosts);
void ndp_print_routers(const std::vector<NdpRouter>& routers, uint64_t routers_dropped = 0);
void ndp_print_fingerprints(const std::vector<NdpFingerprint>& fps);
void ndp_print_passive(const NdpPassiveResult& r, uint32_t seconds);

int ndp_run_standalone(const std::string& ifname, const NdpOptions& o);

namespace icmp_detail {
inline bool icmp6_checksum_ok(const struct in6_addr& src, const struct in6_addr& dst,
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
    return sum == 0xFFFFu;
}

struct NaOptions {
    bool    ok       = false;
    bool    has_tlla = false;
    uint8_t tlla[6]  = {0, 0, 0, 0, 0, 0};
};

inline NaOptions parse_na_options(const uint8_t* buf, size_t len) noexcept
{
    NaOptions r;
    constexpr size_t kFixed = sizeof(struct nd_neighbor_advert);
    if (!buf || len < kFixed) return r;
    size_t off = kFixed;
    while (off < len) {
        if (len - off < 2) return r;
        const uint8_t type = buf[off];
        const size_t  olen = static_cast<size_t>(buf[off + 1]) * 8;
        if (olen == 0 || olen > len - off) return r;
        if (type == ND_OPT_TARGET_LINKADDR && !r.has_tlla && olen == 8) {
            std::memcpy(r.tlla, buf + off + 2, 6);
            r.has_tlla = true;
        }
        off += olen;
    }
    r.ok = true;
    return r;
}
}
