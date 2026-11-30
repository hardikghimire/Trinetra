#ifndef TRACEROUTE_HPP
#define TRACEROUTE_HPP


#include <string>
#include <vector>
#include <cstdint>

struct MplsLabelEntry {
    uint32_t label = 0;
    uint8_t  exp    = 0;
    uint8_t  bos    = 0;
    uint8_t  ttl    = 0;
};

struct GeoIspInfo {
    bool        resolved = false;
    std::string asn;
    std::string isp;
    std::string org;
    std::string country;
    std::string region;
    std::string city;
    double      lat = 0.0;
    double      lon = 0.0;
};

struct TracerouteProbe {
    bool   responded = false;
    double rtt_ms     = 0.0;
};

struct TracerouteHop {
    int                          ttl = 0;
    std::string                  ip;
    std::string                  hostname;
    std::vector<TracerouteProbe> probes;
    std::vector<MplsLabelEntry>  mpls_labels;
    GeoIspInfo                   geo;
    bool                         is_destination = false;
    bool                         unreachable    = false;
};

struct TracerouteOptions {
    int  max_hops       = 30;
    int  probes_per_hop = 3;
    int  timeout_ms      = 1000;
    bool resolve_dns     = true;
    bool resolve_geoip    = true;
    std::string interface;
};

std::vector<TracerouteHop> run_traceroute(const std::string& target_ip,
                                           const TracerouteOptions& opts);
std::vector<TracerouteHop> run_traceroute6(const std::string& target_ip6,
                                            const TracerouteOptions& opts);
void print_traceroute_results(const std::string& target_display,
                               const std::vector<TracerouteHop>& hops,
                               int max_hops_requested);

#endif
