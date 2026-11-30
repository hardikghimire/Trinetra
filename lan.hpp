#pragma once

#include "scan.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace lan {
bool dualstack_check_options(bool sn_discovery, bool scan_type_specified, ScanType scan_type,
                             std::string& err);

bool dualstack_check_targets(const std::vector<std::string>& ips, const std::string& interface,
                             std::string& err);

void dualstack_report(const std::vector<std::string>& ips,
                      const std::vector<RecPross>& results,
                      const std::unordered_map<uint32_t, std::string>& mac_cache4,
                      const std::unordered_map<std::string, std::string>& mac_cache6,
                      const std::vector<int>& ports,
                      bool interrupted);

struct L2WatchOptions {
    std::string interface;
    std::string baseline_file;
    std::string log_file;
    int         duration_ms = 0;
    bool        verbose     = false;
    std::size_t max_log_bytes = 64ull * 1024 * 1024;
};

int run_l2_watch(const L2WatchOptions& opts);
}
