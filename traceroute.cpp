#include "traceroute.hpp"
#include <netinet/tcp.h>
#include "icmp_ping.hpp"
#include "utils.hpp"       
#include <curl/curl.h>
#include <iostream>
#include <iomanip>
#include <sstream>
#include <cstring>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <atomic>
#include <chrono>
#include <mutex>
#include <unordered_map>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <netinet/icmp6.h>
#include <sys/socket.h>
#include <algorithm>
#include <random>
#include "termscan.hpp"

extern std::atomic<bool> terminate_flag;

namespace {

namespace trcolor {
    constexpr const char* reset  = "\033[0m";
    constexpr const char* bold   = "\033[1m";
    constexpr const char* green  = "\033[32m";
    constexpr const char* yellow = "\033[93m";
    constexpr const char* dim    = "\033[2m";
    constexpr const char* cyan   = "\033[36m";
    constexpr const char* red    = "\033[91m";
}

#pragma pack(push, 1)
struct IcmpExtHdr {
    uint8_t  version_flags; 
    uint8_t  reserved;
    uint16_t checksum;
};
struct IcmpExtObjHdr {
    uint16_t length;    
    uint8_t  class_num;
    uint8_t  c_type;
};
#pragma pack(pop)

constexpr uint8_t ICMP_EXT_CLASS_MPLS       = 1;
constexpr uint8_t ICMP_EXT_CTYPE_MPLS_STACK = 1;

std::vector<MplsLabelEntry> parse_mpls_extensions(const uint8_t* icmp_payload,
                                                    size_t payload_len,
                                                    uint8_t icmp_length_field,
                                                    size_t length_unit)
{
    std::vector<MplsLabelEntry> out;

    if (icmp_length_field == 0) return out;

    const size_t quoted_len = 8u + static_cast<size_t>(icmp_length_field) * length_unit;
    if (quoted_len >= payload_len) return out;

    const uint8_t* ext       = icmp_payload + quoted_len;
    const size_t   ext_avail = payload_len - quoted_len;
    if (ext_avail < sizeof(IcmpExtHdr)) return out;

    IcmpExtHdr hdr;
    std::memcpy(&hdr, ext, sizeof(hdr));
    if ((hdr.version_flags >> 4) != 2) return out;

    size_t off = sizeof(IcmpExtHdr);
    while (off + sizeof(IcmpExtObjHdr) <= ext_avail) {
        IcmpExtObjHdr obj;
        std::memcpy(&obj, ext + off, sizeof(obj));
        const uint16_t obj_len = ntohs(obj.length);
        if (obj_len < sizeof(IcmpExtObjHdr) || off + obj_len > ext_avail) break;

        if (obj.class_num == ICMP_EXT_CLASS_MPLS &&
            obj.c_type    == ICMP_EXT_CTYPE_MPLS_STACK) {
            const size_t stack_off = off + sizeof(IcmpExtObjHdr);
            const size_t stack_len = obj_len - sizeof(IcmpExtObjHdr);
            for (size_t s = 0; s + 4 <= stack_len; s += 4) {
                uint32_t word;
                std::memcpy(&word, ext + stack_off + s, 4);
                word = ntohl(word);
                MplsLabelEntry e;
                e.label = (word >> 12) & 0xFFFFFu;
                e.exp   = (word >> 9)  & 0x7u;
                e.bos   = (word >> 8)  & 0x1u;
                e.ttl   =  word        & 0xFFu;
                out.push_back(e);
            }
        }
        off += obj_len;
    }
    return out;
}

std::mutex                                  g_geo_cache_mu;
std::unordered_map<std::string, GeoIspInfo> g_geo_cache;

std::string json_extract_str(const std::string& body, const std::string& key) {
    const std::string pat = "\"" + key + "\":\"";
    size_t p = body.find(pat);
    if (p == std::string::npos) return "";
    p += pat.size();
    size_t e = body.find('"', p);
    if (e == std::string::npos) return "";
    return body.substr(p, e - p);
}

double json_extract_num(const std::string& body, const std::string& key) {
    const std::string pat = "\"" + key + "\":";
    size_t p = body.find(pat);
    if (p == std::string::npos) return 0.0;
    p += pat.size();
    try { return std::stod(body.substr(p, 32)); } catch (...) { return 0.0; }
}

GeoIspInfo geoip_lookup(const std::string& ip) {
    {
        std::lock_guard<std::mutex> lk(g_geo_cache_mu);
        auto it = g_geo_cache.find(ip);
        if (it != g_geo_cache.end()) return it->second;
    }

    GeoIspInfo info;
    static std::once_flag curl_once;
    std::call_once(curl_once, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });
    struct CurlHandle {
        CURL* h = curl_easy_init();
        ~CurlHandle() { if (h) curl_easy_cleanup(h); }
    };
    thread_local CurlHandle tl_curl;
    CURL* curl = tl_curl.h;
    if (!curl) return info;
    curl_easy_reset(curl);

    std::string response;
    const std::string url =
        "http://ip-api.com/json/" + ip +
        "?fields=status,country,regionName,city,lat,lon,isp,org,as,query";

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 1500L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 800L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    #if CURL_AT_LEAST_VERSION(7, 85, 0)
        curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
        curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
    #else
        curl_easy_setopt(curl, CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
        curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
    #endif
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    const CURLcode res = curl_easy_perform(curl);
    if (res != CURLE_OK || response.empty()) return info;

    if (json_extract_str(response, "status") == "success") {
        info.resolved = true;
        info.country  = json_extract_str(response, "country");
        info.region   = json_extract_str(response, "regionName");
        info.city     = json_extract_str(response, "city");
        info.isp      = json_extract_str(response, "isp");
        info.org      = json_extract_str(response, "org");
        info.asn      = json_extract_str(response, "as");
        info.lat      = json_extract_num(response, "lat");
        info.lon      = json_extract_num(response, "lon");
    }

    std::lock_guard<std::mutex> lk(g_geo_cache_mu);
    g_geo_cache[ip] = info;
    return info;
}

bool is_private_v4(const struct in_addr& a) {
    const uint32_t ip = ntohl(a.s_addr);
    return ((ip >> 24) == 10) ||
           ((ip >> 20) == ((172u << 4) | 1)) ||
           ((ip >> 16) == ((192u << 8) | 168)) ||
           ((ip >> 24) == 127) ||
           ((ip >> 16) == ((169u << 8) | 254));
}

TracerouteOptions clamp_options(TracerouteOptions o) {
    o.max_hops       = std::clamp(o.max_hops, 1, 255);
    o.probes_per_hop = std::clamp(o.probes_per_hop, 1, 99);
    o.timeout_ms     = std::clamp(o.timeout_ms, 1, 60000);
    return o;
}

bool is_private_addr(const std::string& ip) {
    struct in_addr a4{};
    if (::inet_pton(AF_INET, ip.c_str(), &a4) == 1) return is_private_v4(a4);
    struct in6_addr a6{};
    if (::inet_pton(AF_INET6, ip.c_str(), &a6) == 1) {
        return IN6_IS_ADDR_LOOPBACK(&a6) ||
               (a6.s6_addr[0] & 0xFE) == 0xFC ||
               (a6.s6_addr[0] == 0xFE && (a6.s6_addr[1] & 0xC0) == 0x80);
    }
    return false;
}

void enrich_hop(TracerouteHop& hop, const TracerouteOptions& opts, bool skip_public_lookups) {
    if (hop.ip.empty() || skip_public_lookups) return;

    if (opts.resolve_dns) {
        std::string cached;
        if (ptr_cache_lookup(hop.ip, cached)) {
            hop.hostname = cached;
        } else {
            hop.hostname = reverse_dns_lookup(hop.ip);
            if (!hop.hostname.empty()) ptr_cache_store(hop.ip, hop.hostname);
        }
        hop.hostname = ts::sanitized(hop.hostname);
    }
    if (opts.resolve_geoip) {
        hop.geo = geoip_lookup(hop.ip);
        hop.geo.asn     = ts::sanitized(hop.geo.asn);
        hop.geo.isp     = ts::sanitized(hop.geo.isp);
        hop.geo.org     = ts::sanitized(hop.geo.org);
        hop.geo.country = ts::sanitized(hop.geo.country);
        hop.geo.region  = ts::sanitized(hop.geo.region);
        hop.geo.city    = ts::sanitized(hop.geo.city);
    }
}

} 

std::vector<TracerouteHop> run_traceroute(const std::string& target_ip,
                                           const TracerouteOptions& opts_in)
{
    using namespace icmp_detail;
    std::vector<TracerouteHop> hops;
    const TracerouteOptions opts = clamp_options(opts_in);

    struct in_addr dst{};
    if (::inet_pton(AF_INET, target_ip.c_str(), &dst) != 1) return hops;
    RawSocket sock;
    if (!sock.valid()) return hops;

    {
        int fl = ::fcntl(sock.fd, F_GETFL, 0);
        if (fl >= 0) ::fcntl(sock.fd, F_SETFL, fl | O_NONBLOCK);
    }
    { int rcvbuf = 1 * 1024 * 1024; ::setsockopt(sock.fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)); }

    struct sockaddr_in dst_addr{};
    dst_addr.sin_family = AF_INET;
    dst_addr.sin_addr   = dst;

    std::random_device rd;
    const uint16_t ident    = static_cast<uint16_t>(rd() & 0xFFFFu);
    const uint16_t seq_base = static_cast<uint16_t>(rd() & 0xFFFFu);
    bool done = false;

    for (int ttl = 1; ttl <= opts.max_hops && !done && !terminate_flag; ++ttl) {
        if (::setsockopt(sock.fd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl)) < 0) break;

        TracerouteHop hop;
        hop.ttl = ttl;
        hop.probes.resize(static_cast<size_t>(opts.probes_per_hop));
        std::vector<std::chrono::steady_clock::time_point> sent_at(
            static_cast<size_t>(opts.probes_per_hop));

        for (int p = 0; p < opts.probes_per_hop; ++p) {
            struct { struct icmphdr hdr; uint8_t pad[32]; } pkt{};
            pkt.hdr.type             = ICMP_ECHO;
            pkt.hdr.code             = 0;
            pkt.hdr.un.echo.id       = htons(ident);
            pkt.hdr.un.echo.sequence = htons(static_cast<uint16_t>(seq_base + ttl * 100 + p));
            pkt.hdr.checksum         = 0;
            pkt.hdr.checksum         = icmp_checksum(&pkt, sizeof(pkt));

            sent_at[static_cast<size_t>(p)] = std::chrono::steady_clock::now();
            ::sendto(sock.fd, &pkt, sizeof(pkt), 0,
                     reinterpret_cast<sockaddr*>(&dst_addr), sizeof(dst_addr));
        }

        struct pollfd pfd{ sock.fd, POLLIN, 0 };
        const auto deadline = std::chrono::steady_clock::now() +
                               std::chrono::milliseconds(opts.timeout_ms);
        int answered = 0;

        while (answered < opts.probes_per_hop && !terminate_flag) {
            const auto left_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                      deadline - std::chrono::steady_clock::now()).count();
            if (left_ms <= 0) break;
            const int pr = ::poll(&pfd, 1, static_cast<int>(left_ms));
            if (pr <= 0) break;

            uint8_t buf[576];
            struct sockaddr_in from{};
            socklen_t fromlen = sizeof(from);
            const ssize_t n = ::recvfrom(sock.fd, buf, sizeof(buf), 0,
                                          reinterpret_cast<sockaddr*>(&from), &fromlen);
            if (n < static_cast<ssize_t>(sizeof(struct ip) + sizeof(struct icmphdr))) continue;

            const auto* iph = reinterpret_cast<const struct ip*>(buf);
            if (iph->ip_v != 4u) continue;
            const int iphlen = iph->ip_hl * 4;
            if (iphlen < 20 || iphlen > 60 || n < iphlen + 8) continue;
            const auto* ih = reinterpret_cast<const struct icmphdr*>(buf + iphlen);

            bool     is_reply_to_us = false;
            bool     unreachable    = false;
            uint8_t  icmp_len_field = 0;
            int      matched_p      = -1;
            const uint8_t* icmp_payload     = buf + iphlen;
            const size_t   icmp_payload_len = static_cast<size_t>(n) - static_cast<size_t>(iphlen);

            if (ih->type == ICMP_ECHOREPLY) {
                if (ntohs(ih->un.echo.id) == ident) {
                    const int rel = static_cast<int>(static_cast<uint16_t>(ntohs(ih->un.echo.sequence) - seq_base)) - ttl * 100;
                    if (rel >= 0 && rel < opts.probes_per_hop) { is_reply_to_us = true; matched_p = rel; }
                }
            } else if ((ih->type == ICMP_TIME_EXCEEDED && ih->code == 0) ||
                       ih->type == ICMP_DEST_UNREACH) {
                icmp_len_field = buf[iphlen + 5];

                const size_t off_inner = static_cast<size_t>(iphlen) + 8u;
                if (n >= static_cast<ssize_t>(off_inner + 20)) {
                    const auto* iip = reinterpret_cast<const struct ip*>(buf + off_inner);
                    const size_t iiphlen = static_cast<size_t>(iip->ip_hl) * 4u;
                    if (iip->ip_v == 4u && iiphlen >= 20 && iip->ip_p == IPPROTO_ICMP &&
                        iip->ip_dst.s_addr == dst.s_addr &&
                        n >= static_cast<ssize_t>(off_inner + iiphlen + 8)) {
                        const auto* iicmp = reinterpret_cast<const struct icmphdr*>(buf + off_inner + iiphlen);
                        if (iicmp->type == ICMP_ECHO && ntohs(iicmp->un.echo.id) == ident) {
                            const int rel = static_cast<int>(static_cast<uint16_t>(ntohs(iicmp->un.echo.sequence) - seq_base)) - ttl * 100;
                            if (rel >= 0 && rel < opts.probes_per_hop) { is_reply_to_us = true; matched_p = rel; }
                        }
                    }
                }
                if (is_reply_to_us && ih->type == ICMP_DEST_UNREACH) unreachable = true;
            }

            if (!is_reply_to_us || matched_p < 0 ||
                hop.probes[static_cast<size_t>(matched_p)].responded) {
                continue;
            }
            if (ih->type == ICMP_ECHOREPLY || unreachable) done = true;

            const double rtt_ms = std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - sent_at[static_cast<size_t>(matched_p)]).count();

            hop.probes[static_cast<size_t>(matched_p)].responded = true;
            hop.probes[static_cast<size_t>(matched_p)].rtt_ms    = rtt_ms;
            hop.unreachable = hop.unreachable || unreachable;
            ++answered;

            char ipstr[INET_ADDRSTRLEN];
            ::inet_ntop(AF_INET, &from.sin_addr, ipstr, sizeof(ipstr));
            if (hop.ip.empty()) hop.ip = ipstr;

            if (hop.mpls_labels.empty()) {
                auto labels = parse_mpls_extensions(icmp_payload, icmp_payload_len, icmp_len_field, 4);
                if (!labels.empty()) hop.mpls_labels = std::move(labels);
            }
        }

        if (!hop.ip.empty()) {
            struct in_addr hop_addr{};
            const bool priv = (::inet_pton(AF_INET, hop.ip.c_str(), &hop_addr) == 1) &&
                               is_private_v4(hop_addr);
            enrich_hop(hop, opts, priv);
            if (hop.ip == target_ip) { hop.is_destination = true; done = true; }
        }

        hops.push_back(std::move(hop));
    }

    return hops;
}

std::vector<TracerouteHop> run_traceroute6(const std::string& target_ip6,
                                            const TracerouteOptions& opts_in)
{
    std::vector<TracerouteHop> hops;
    const TracerouteOptions opts = clamp_options(opts_in);

    struct in6_addr dst6{};
    if (::inet_pton(AF_INET6, target_ip6.c_str(), &dst6) != 1) return hops;

    int fd = ::socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    if (fd < 0) fd = ::socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
    if (fd < 0) return hops;
    struct FdGuard { int f; ~FdGuard() { if (f >= 0) ::close(f); } } guard{fd};

    {
        int fl = ::fcntl(fd, F_GETFL, 0);
        if (fl >= 0) ::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }
    { int rcvbuf = 1 * 1024 * 1024; ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)); }

    struct sockaddr_in6 dst_addr{};
    dst_addr.sin6_family = AF_INET6;
    dst_addr.sin6_addr   = dst6;

    std::random_device rd;
    const uint16_t ident    = static_cast<uint16_t>(rd() & 0xFFFFu);
    const uint16_t seq_base = static_cast<uint16_t>(rd() & 0xFFFFu);
    bool done = false;

    for (int ttl = 1; ttl <= opts.max_hops && !done && !terminate_flag; ++ttl) {
        if (::setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl, sizeof(ttl)) < 0) break;

        TracerouteHop hop;
        hop.ttl = ttl;
        hop.probes.resize(static_cast<size_t>(opts.probes_per_hop));
        std::vector<std::chrono::steady_clock::time_point> sent_at(
            static_cast<size_t>(opts.probes_per_hop));

        for (int p = 0; p < opts.probes_per_hop; ++p) {
            struct { struct icmp6_hdr hdr; uint8_t pad[32]; } pkt{};
            pkt.hdr.icmp6_type              = ICMP6_ECHO_REQUEST;
            pkt.hdr.icmp6_code              = 0;
            pkt.hdr.icmp6_id                = htons(ident);
            pkt.hdr.icmp6_seq               = htons(static_cast<uint16_t>(seq_base + ttl * 100 + p));
            pkt.hdr.icmp6_cksum             = 0;

            int on = 2;
            ::setsockopt(fd, IPPROTO_IPV6, IPV6_CHECKSUM, &on, sizeof(on));

            sent_at[static_cast<size_t>(p)] = std::chrono::steady_clock::now();
            ::sendto(fd, &pkt, sizeof(pkt), 0,
                     reinterpret_cast<sockaddr*>(&dst_addr), sizeof(dst_addr));
        }

        struct pollfd pfd{ fd, POLLIN, 0 };
        const auto deadline = std::chrono::steady_clock::now() +
                               std::chrono::milliseconds(opts.timeout_ms);
        int answered = 0;

        while (answered < opts.probes_per_hop && !terminate_flag) {
            const auto left_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                      deadline - std::chrono::steady_clock::now()).count();
            if (left_ms <= 0) break;
            const int pr = ::poll(&pfd, 1, static_cast<int>(left_ms));
            if (pr <= 0) break;

            uint8_t buf[576];
            struct sockaddr_in6 from{};
            socklen_t fromlen = sizeof(from);
            const ssize_t n = ::recvfrom(fd, buf, sizeof(buf), 0,
                                          reinterpret_cast<sockaddr*>(&from), &fromlen);
            if (n < static_cast<ssize_t>(sizeof(struct icmp6_hdr))) continue;

            const auto* ih = reinterpret_cast<const struct icmp6_hdr*>(buf);
            bool     is_reply_to_us = false;
            bool     unreachable    = false;
            uint8_t  icmp_len_field = 0;
            int      matched_p      = -1;
            const uint8_t* icmp_payload     = buf;
            const size_t   icmp_payload_len = static_cast<size_t>(n);

            if (ih->icmp6_type == ICMP6_ECHO_REPLY) {
                if (ntohs(ih->icmp6_id) == ident) {
                    const int rel = static_cast<int>(static_cast<uint16_t>(ntohs(ih->icmp6_seq) - seq_base)) - ttl * 100;
                    if (rel >= 0 && rel < opts.probes_per_hop) { is_reply_to_us = true; matched_p = rel; }
                }
            } else if ((ih->icmp6_type == ICMP6_TIME_EXCEEDED && ih->icmp6_code == 0) ||
                       ih->icmp6_type == ICMP6_DST_UNREACH) {
                if (n >= 8) icmp_len_field = buf[4];

                const size_t off_inner = 8u;
                if (n >= static_cast<ssize_t>(off_inner + sizeof(struct ip6_hdr) + 8)) {
                    const auto* iip6 = reinterpret_cast<const struct ip6_hdr*>(buf + off_inner);
                    const size_t off_iicmp = off_inner + sizeof(struct ip6_hdr);
                    const auto* iicmp = reinterpret_cast<const struct icmp6_hdr*>(buf + off_iicmp);
                    if (iip6->ip6_nxt == IPPROTO_ICMPV6 &&
                        IN6_ARE_ADDR_EQUAL(&iip6->ip6_dst, &dst6) &&
                        iicmp->icmp6_type == ICMP6_ECHO_REQUEST &&
                        ntohs(iicmp->icmp6_id) == ident) {
                        const int rel = static_cast<int>(static_cast<uint16_t>(ntohs(iicmp->icmp6_seq) - seq_base)) - ttl * 100;
                        if (rel >= 0 && rel < opts.probes_per_hop) { is_reply_to_us = true; matched_p = rel; }
                    }
                }
                if (is_reply_to_us && ih->icmp6_type == ICMP6_DST_UNREACH) unreachable = true;
            }

            if (!is_reply_to_us || matched_p < 0 ||
                hop.probes[static_cast<size_t>(matched_p)].responded) {
                continue;
            }
            if (ih->icmp6_type == ICMP6_ECHO_REPLY || unreachable) done = true;

            const double rtt_ms = std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - sent_at[static_cast<size_t>(matched_p)]).count();

            hop.probes[static_cast<size_t>(matched_p)].responded = true;
            hop.probes[static_cast<size_t>(matched_p)].rtt_ms    = rtt_ms;
            hop.unreachable = hop.unreachable || unreachable;
            ++answered;

            char ipstr[INET6_ADDRSTRLEN];
            ::inet_ntop(AF_INET6, &from.sin6_addr, ipstr, sizeof(ipstr));
            if (hop.ip.empty()) hop.ip = ipstr;

            if (hop.mpls_labels.empty()) {
                auto labels = parse_mpls_extensions(icmp_payload, icmp_payload_len, icmp_len_field, 8);
                if (!labels.empty()) hop.mpls_labels = std::move(labels);
            }
        }

        if (!hop.ip.empty()) {
            const bool priv = is_private_addr(hop.ip);
            enrich_hop(hop, opts, priv);
            if (hop.ip == target_ip6) { hop.is_destination = true; done = true; }
        }

        hops.push_back(std::move(hop));
    }

    return hops;
}

void print_traceroute_results(const std::string& target_display,
                               const std::vector<TracerouteHop>& hops,
                               int max_hops_requested)
{

    if (hops.empty()) {
        std::cout << "\n" << trcolor::red << "Traceroute to " << target_display
                  << " could not run: address is not valid for this IP version, raw ICMP socket unavailable (root needed), or interrupted"
                  << trcolor::reset << "\n\n";
        return;
    }
    constexpr int HOP_W  = 5;
    constexpr int IP_W   = 17;
    constexpr int HOST_W = 50;
    constexpr int RTT_W  = 26;
    constexpr int ASN_W  = 10;
    constexpr int LOC_W  = 24;
    constexpr int TOTAL_W = HOP_W + IP_W + HOST_W + RTT_W + ASN_W + LOC_W;

    const int probes_per_hop = hops.empty() ? 0 : static_cast<int>(hops.front().probes.size());
    auto is_private_ip = [](const std::string& ip) { return is_private_addr(ip); };
    auto truncate = [](const std::string& text, size_t max_len) -> std::string {
        if (text.size() <= max_len) return text;
        if (max_len <= 3) return text.substr(0, max_len);
        return text.substr(0, max_len - 3) + "...";
    };
    auto cell = [&](const std::string& text, int width, const char* color = nullptr) {
        const std::string shown = truncate(text, static_cast<size_t>(width > 1 ? width - 1 : width));
        if (color) std::cout << color << shown << trcolor::reset;
        else       std::cout << shown;
        const int pad = width - static_cast<int>(shown.size());
        if (pad > 0) std::cout << std::string(static_cast<size_t>(pad), ' ');
    };

    std::cout << "\n" << trcolor::bold << "Traceroute to " << target_display
               << trcolor::reset << trcolor::dim
               << "  (max " << max_hops_requested << " hops, "
               << probes_per_hop << " probes/hop)" << trcolor::reset << "\n\n";

    std::cout << trcolor::bold;
    cell("Hop",        HOP_W);
    cell("IP Address", IP_W);
    cell("Hostname",   HOST_W);
    cell("RTT (ms)",   RTT_W);
    cell("ASN",        ASN_W);
    cell("Location",   LOC_W);
    std::cout << trcolor::reset << "\n";
    std::cout << std::string(static_cast<size_t>(TOTAL_W), '-') << "\n";

    for (const auto& hop : hops) {
        cell(std::to_string(hop.ttl), HOP_W, trcolor::yellow);

        if (hop.ip.empty()) {
            cell("*", IP_W, trcolor::dim);
            cell("No response", HOST_W);
            cell("* / * / *", RTT_W);
            cell("-", ASN_W);
            cell("-", LOC_W);
            std::cout << "\n";
            continue;
        }

        cell(hop.ip, IP_W, trcolor::green);

        const std::string hostname = (!hop.hostname.empty() && hop.hostname != hop.ip)
                                          ? hop.hostname : "-";
        cell(hostname, HOST_W, trcolor::yellow);

        std::ostringstream rtt_stream;
        for (size_t i = 0; i < hop.probes.size(); ++i) {
            if (i > 0) rtt_stream << " / ";
            const auto& probe = hop.probes[i];
            if (probe.responded) {
                rtt_stream << std::fixed << std::setprecision(2) << probe.rtt_ms;
            } else {
                rtt_stream << "*";
            }
        }
        cell(rtt_stream.str(), RTT_W);
        std::string asn = "-";
        if (hop.geo.resolved && !hop.geo.asn.empty()) {
            std::istringstream asn_stream(hop.geo.asn);
            asn_stream >> asn;
        }
        cell(asn, ASN_W);
        std::string loc;
        if (hop.geo.resolved) {
            loc = hop.geo.city;
            if (!hop.geo.country.empty()) loc += (loc.empty() ? "" : ", ") + hop.geo.country;
        }
        if (loc.empty()) loc = is_private_ip(hop.ip) ? "Local Gateway" : "-";
        cell(loc, LOC_W);

        if (hop.is_destination) std::cout << trcolor::cyan << "[destination]" << trcolor::reset;
        if (hop.unreachable)    std::cout << trcolor::red   << "[unreachable]" << trcolor::reset;
        std::cout << "\n";
    }
    std::cout << "\n";
}
