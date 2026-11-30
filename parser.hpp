#ifndef PARSER_HPP
#define PARSER_HPP


#include "utils.hpp"
#include "public_db.hpp"
#include "scan.hpp"
#include <fstream>
#include <termios.h>
#include <cstdlib>
#include "icmp_ping.hpp"
#include "traceroute.hpp"
#include "probe.hpp"
#include "ndp.hpp"
#include "async_io.hpp"
#include "netns_split.hpp"
#include "net_capture.hpp"
#include "os_detect.hpp"
#include <stdexcept>
#include <future>
#include <thread>
#include <ctime>
#include <map>
#include <algorithm>
#include <pthread.h>
#include <malloc.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <sstream>
#include <set>
#include <iomanip>
#include <cstdio>
#include <cerrno>
#include <queue>
#include <unordered_set>
#include <csignal>
#include <charconv>
#include <array>
#include <sys/select.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include "handler.hpp"
#include "dns_enum.hpp"
#include <sys/utsname.h>
#include "ssl_enum.hpp"
#include "discover.hpp"
#include "firewalk.hpp"
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

bool parse_sport_range_config(const std::string& arg, SportRangeConfig& out);
bool parse_gsport_config(const std::string& arg, GsportConfig& out);
bool parse_duration_to_us(std::string_view s, uint64_t& out, const char* flag_name);
bool parse_rate_config(const std::string& arg, RateConfig& out);
bool parse_jitter_config(const std::string& arg, JitterConfig& out);
bool parse_batch_delay_config(const std::string& arg, BatchDelayConfig& out);
bool parse_bandwidth_config(const std::string& arg, BandwidthConfig& out);
bool parse_packet_length(const std::string& arg, PacketLengthConfig& out);
bool parse_dscp_value(const std::string& arg, uint8_t& out_dscp);
bool parse_ip_tos_value(const std::string& arg, uint8_t& out_tos);
bool parse_ip_id_mode(const std::string& arg, IpIdMode& out_mode, uint16_t& out_value);
bool parse_hop_option(const std::string& arg, Ipv6ExtHeaderOptions& out);
bool parse_dest_option(const std::string& arg, Ipv6ExtHeaderOptions& out);
bool parse_route_option(const std::string& arg, Ipv6ExtHeaderOptions& out);
bool parse_ah_option(const std::string& arg, Ipv6ExtHeaderOptions& out);
bool parse_esp_option(const std::string& arg, Ipv6ExtHeaderOptions& out);
bool parse_flow_option(const std::string& arg, Ipv6ExtHeaderOptions& out);
bool chain_token_to_proto(const std::string& tok, uint8_t& proto);
bool parse_chain_option(const std::string& arg, Ipv6ExtHeaderOptions& out);
bool parse_stop_option(const std::string& arg, Ipv6ExtHeaderOptions& out);

std::string sanitize_echo(const std::string& s);
bool decode_data_arg(const std::string& in, std::string& out, std::string& err);


struct ShivConfig {
   bool use_badsum = false,badsum_value_set = false,use_partial_badsum = false, fast_scan = true,use_file = true, print_individual_closed_filtered = false,
        print_filtered_if_few = false, graceful_scan = false,use_manual_tcp_checksum = false,
        sack_permitted = true, use_custom_data = false, generate_random_data = false,debug_packet = false,use_trial_api = false,expect_domain_for_trial = false,use_shodan_enum = false,
        force_sqpoll = false;
   uint16_t custom_badsum_value = 0, manual_tcp_checksum = 0,base_source_port = 0,win_size = 0, custom_ip_flags = 0x4000,
            fixed_ip_id = 0, data_length = 0, nops_count = 0, mss_value = 1460,frag_offset_size  = 8,mtu_size = 0;
   int user_rcvbuf_size = -1,port_timeout_min_ms = 5,port_timeout_max_ms = 700;
   uint8_t custom_ttl = 64, window_scale = 7,custom_dscp = 0,custom_ip_tos = 0;SportRangeConfig sport_range_cfg;GsportConfig gsport_cfg;
   uint32_t seq_num = 0, timestamp_val = generate_tcp_tsval(), timestamp_ecr_custom = 0;
   bool use_custom_tsval = false;
   size_t send_uring_depth = 2048, rcv_uring_depth = 0, main_batch_size = 500;
   bool batch_specified = false;
   bool debug_rtt = false;
   int initial_rtt_ms = 290;
   uint64_t rate_dyn_window_us = 200'000;
   uint32_t rate_dyn_min = 20, rate_dyn_max = 150;
   uint64_t batch_delay_dyn_min_us = 0;
   uint64_t batch_delay_dyn_max_us = 800'000;
   bool rate_explicit = false, rate_dyn_explicit = false;
   bool batch_delay_explicit = false, batch_delay_dyn_explicit = false;
   bool debug_wsn = false;
   bool debug_ttl = false;
   bool debug_demux = false;
   bool debug_strack = false;
   bool debug_send = false;
   bool use_ip_tos = false;
   bool use_fragmentation = false;
   bool frag_out_of_order = false;
   uint16_t frag_overlap_bytes = 8;
   bool frag_overlap = false;
   bool frag_zof = false; 
   ScanType scan_type = ScanType::SYN;
   bool scan_type_specified = false;
   std::string partial_badsum_type, source_ip, ip_file, port_spec, interface,
               output_file, exclude_ports_spec, custom_data, tfo_cookie_str,trial_api_key,
               target_spec_display, first_target_arg;
   bool use_split = false;
   std::string split_iface, split_mac, split_ip, split_gw, split_ip6, split_gw6;
   bool split_iface_set = false, split_mac_set = false,
        split_ip_set = false, split_gw_set = false,
        split_ip6_set = false, split_gw6_set = false;std::string split_conf_path;
   bool split_conf_set = false;
   std::vector<int> excluded_ports,parsed_ports;
   bool use_tfo_cookie = false, tfo_cookie_as_hex = false, tfo_cookie_random = false;
   uint64_t tfo_cookie_num = 0;
   size_t tfo_cookie_length = 0;
   bool    use_tcp_mptcp = false;
   bool    use_tcp_ao = false;
   uint8_t tcp_ao_keyid = 1, tcp_ao_rnextkeyid = 1, tcp_ao_mac_len = 12;
   bool    use_ip_router_alert = false;
   bool    use_ip_security = false;
   uint8_t ip_security_classification = 0x01;
   Ipv6ExtHeaderOptions ipv6_ext_opts;
   RateConfig rate_config;
   JitterConfig  jitter_config;
   BatchDelayConfig batch_delay_config;
   BandwidthConfig   bandwidth_config;
   PacketLengthConfig packet_length_config;
   IpIdMode ip_id_mode  = IpIdMode::RANDOM;
   bool skip_ping       = false;
   bool sn_scan         = false;
   bool sn6_scan        = false;
   bool traceroute           = false;
   int  traceroute_max_hops  = 30;
   int  traceroute_probes    = 3;
   int  traceroute_timeout_ms = 1000;
   bool traceroute_no_dns    = false;
   bool traceroute_no_geo    = false;
   int  traceroute_ip_version = 4;
   bool firewalk = false;
   bool        ttl_specified = false;   
   int         fw_hop = 0;              
   std::string fw_gateway;
   int         fw_timeout_ms  = -1; 
   int         fw_retries     = -1;
   int         fw_pace_us     = -1;
   int         fw_confirm     = -1;
   bool        fw_no_controls = false;
   bool        fw_no_adaptive = false;
   std::string fw_sport;                           
   bool print_grepable  = false;
   bool enable_version_detection = false;
   int  sv_timeout_sec         = 3;
   int  sv_connect_timeout_sec = 0;
   int  sv_intensity           = 7;
   bool sv_udp                 = false;
   bool sv_force_raw           = false;
   bool sv_force_http          = false;
   bool sv_force_https         = false;
   bool sv_tls_verify          = false;
   bool sv_verbose             = false;
   std::string sv_save_file, sv_tls_ca_file, sv_tls_ca_path,
               sv_tls_cert, sv_tls_key, sv_tls_sni, sv_host_override;
   EthArpOptions eth_opts;
   bool dns_enum_enabled = false;
   bool ssl_enum_enabled = false;
   bool netradar_enabled = false;
   int  netradar_duration_ms = 0;     
   bool netradar_time_specified = false;
   bool dualstack = false;
   bool l2_watch  = false;
   std::string l2_baseline_file;
   std::string discover_country;
   std::string discover_cn;
   std::string discover_org;
   bool        discover_owner = false;
   std::string discover_owner_name;
   std::string discover_ip;
   std::string discover_range;
   std::string discover_asn;
   bool     deadline_enabled = false;   
   uint64_t deadline_us      = 0;
   bool     deadline_retry_aware = false;  
   bool     debug_timing     = false;  
   bool saw_dash4 = false, saw_dash6 = false;
};

bool parse_dns_server_overrides(int argc, char* argv[]);
bool parse_command_line(int argc, char* argv[], ShivConfig& config, std::vector<std::string>& ips);

namespace server_opts {
inline constexpr int    kDefaultTlsPort   = 8443;
inline constexpr int    kMinCount         = 2;
inline constexpr int    kMaxCount         = 15;
inline constexpr size_t kMinFixedTokenLen = 16;
inline constexpr size_t kMaxFixedTokenLen = 128;
}

struct ServerOptions {
    int         base_port    = server_opts::kDefaultTlsPort;
    int         count        = 1;
    bool        count_given  = false;
    std::string fixed_token;
    bool        token_given  = false;
};

bool parse_server_options(int argc, char* argv[], ServerOptions& out);

bool tokenize_command_line(const std::string& line, std::vector<std::string>& out, std::string& err);
bool command_requests_nested_server(const std::vector<std::string>& tokens);

#endif
