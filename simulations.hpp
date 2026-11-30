#pragma once

#include <string>
#include <vector>
#include <cstddef>

namespace simulations {
struct SimHostResolution {
    std::string hostname;
    std::vector<std::string> ips;
};

struct SimulationResult {
    bool ok = false;
    std::string error;
    std::string base_domain;
    std::vector<SimHostResolution> resolved_hosts;
    std::vector<std::string> unresolved_hosts;
    std::vector<std::string> unique_ips;
    size_t total_hosts_discovered = 0;
};

bool is_wildcard_target_spec(const std::string& token, std::string& out_domain);
SimulationResult run_wildcard_enum_simulation(const std::string& base_domain,
                                               int timeout_ms = 3000,
                                               int retries = 2,
                                               int resolve_concurrency = 300,
                                               bool use_edns0 = true,
                                               bool verbose = false);

}
