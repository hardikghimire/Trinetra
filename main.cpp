#include "utils.hpp"
#include "public_db.hpp"
#include "parser.hpp"
#include <fstream>
#include <termios.h>
#include <cstdlib>
#include "scan.hpp"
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
#include "server.hpp"
#include <sys/utsname.h>
#include "dns_enum.hpp"
#include "ssl_enum.hpp"
#include "discover.hpp"
#include "lan.hpp"

namespace color {
    const std::string reset   = "\033[0m";
    const std::string bold    = "\033[1m";
    const std::string green   = "\033[32m";
    const std::string blue    = "\033[94m";
    const std::string yellow  = "\033[93m";
    const std::string white   = "\033[97m";
    const std::string red     = "\033[91m";
    const std::string dim     = "\033[2m";    
    const std::string cyan    = "\033[36m";    
    const std::string bright_cyan = "\033[96m";
    
}
bool get_local_ip6(const char* remote_ip6, uint8_t out_ip6[16]);

static std::string shiv_get_os_pretty_name() {
    std::ifstream f("/etc/os-release");
    std::string line;
    while (std::getline(f, line)) {
        if (line.rfind("PRETTY_NAME=", 0) == 0) {
            std::string val = line.substr(12);
            if (!val.empty() && val.front() == '"') val.erase(0, 1);
            if (!val.empty() && val.back() == '"') val.pop_back();
            return val;
        }
    }
    return "Unknown";
}

static std::string shiv_get_kernel_release() {
    struct utsname uts{};
    if (uname(&uts) == 0) return std::string(uts.release);
    return "Unknown";
}

static bool shiv_kernel_supports_io_uring(const std::string& release) {
    int major = 0, minor = 0;
    if (sscanf(release.c_str(), "%d.%d", &major, &minor) != 2) return false;
    if (major > 5) return true;
    if (major == 5 && minor >= 1) return true;
    return false;
}

static std::string shiv_enum_timestamp() {
    time_t now = time(nullptr);
    struct tm t;
    localtime_r(&now, &t);
    char buf[100];
    strftime(buf, sizeof(buf), "%a %b %d %H:%M:%S %Y", &t);
    return std::string(buf);
}

static void print_shiv_enum_banner(const std::string& scan_name) {
    std::cout << "\nStarting " << color::bold << "Shiv" << color::reset
               << " (" << color::yellow << scan_name << color::reset << ") at "
               << shiv_enum_timestamp() << "\n";
}

static bool network_is_up() {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(53);
    if (inet_pton(AF_INET, "8.8.8.8", &addr.sin_addr) != 1) {
        close(fd);
        return false;
    }

    int rc = connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    close(fd);
    return rc == 0;
}

int main(int argc, char *argv[]) {
    if (argc > 1 && std::string(argv[1]) == "--server") {
        return server::run(argc, argv);
    }

    mallopt(M_ARENA_MAX, 2);          
    mallopt(M_MMAP_THRESHOLD, 1 << 20);
    mallopt(M_TRIM_THRESHOLD, -1); 
    mallopt(M_TOP_PAD, 4 << 20);
    std::streambuf* teeOut_orig = std::cout.rdbuf();
    std::streambuf* teeErr_orig = std::cerr.rdbuf();
    bool want_capture = false;
    for (int i = 1; i < argc; ++i)
        if (std::string(argv[i]) == "-o") { want_capture = true; break; }
    TeeBuf teeOut(teeOut_orig, want_capture);
    TeeBuf teeErr(teeErr_orig, want_capture);
    std::cout.rdbuf(&teeOut);
    std::cerr.rdbuf(&teeErr);
    std::cout.rdbuf(&teeOut);
    std::cerr.rdbuf(&teeErr);

    struct StreamRestore {
        std::streambuf* o; std::streambuf* e;
        ~StreamRestore() { std::cout.rdbuf(o); std::cerr.rdbuf(e); }
    } stream_restore{teeOut_orig, teeErr_orig};

    load_mac_vendors("/usr/share/shiv/mac-vendors.txt");
    load_ip_range_databases(
        "/usr/share/shiv/aws.txt",
        "/usr/share/shiv/cloudflare_range.txt",
        "/usr/share/shiv/akamai.txt",
        "/usr/share/shiv/azure_range.txt",
        "/usr/share/shiv/digitalocean_range.txt",
        "/usr/share/shiv/google_range.txt",
        "/usr/share/shiv/alibaba.txt",
        "/usr/share/shiv/fastly.txt",
        "/usr/share/shiv/hetzner.txt",
        "/usr/share/shiv/vultr.txt",
        "/usr/share/shiv/zscaler.txt",
        "/usr/share/shiv/googlebot.txt",
        "/usr/share/shiv/linode.txt",
        "/usr/share/shiv/tor.txt");
        
    if (isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &g_orig_termios) == 0) {
        g_termios_saved = true;
        struct termios raw = g_orig_termios;
        raw.c_lflag &= ~(ECHO | ICANON); 
        tcsetattr(STDIN_FILENO, TCSANOW, &raw);
        std::atexit(restore_terminal_echo);   
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = signal_handler;
    sa.sa_flags = 0;
    sigemptyset(&sa.sa_mask);
    
    struct SignalRegistrar {
        static bool register_signals(struct sigaction* sa) {
            const std::pair<int, const char*> signals[] = {
                {SIGINT,  "SIGINT"},   {SIGSEGV, "SIGSEGV"}, {SIGABRT, "SIGABRT"},
                {SIGTERM, "SIGTERM"},  {SIGFPE,  "SIGFPE"},  {SIGBUS,  "SIGBUS"},
                {SIGILL,  "SIGILL"},   {SIGSYS,  "SIGSYS"},  {SIGPIPE, "SIGPIPE"},
                {SIGXCPU, "SIGXCPU"},  {SIGXFSZ, "SIGXFSZ"}
            };
            
            for (const auto& [sig, name] : signals) {
                if (sigaction(sig, sa, nullptr) == -1) {
                    std::cerr << "Failed to register " << name << ": " 
                              << strerror(errno) << std::endl;
                    return false;
                }
            }
            return true;
        }
    };

    if (!SignalRegistrar::register_signals(&sa)) {
        return 1;
    }
    {
        struct sigaction old_hup;
        if (sigaction(SIGHUP, nullptr, &old_hup) == 0 && old_hup.sa_handler != SIG_IGN) {
            sigaction(SIGHUP, &sa, nullptr);
        }
    }

    {
        struct rlimit memlock_limit{};
        if (getrlimit(RLIMIT_MEMLOCK, &memlock_limit) == 0) {
            constexpr rlim_t DESIRED_MEMLOCK = 64ULL * 1024 * 1024; 
            if (memlock_limit.rlim_cur != RLIM_INFINITY &&
                memlock_limit.rlim_cur < DESIRED_MEMLOCK) {
                rlim_t new_soft = (memlock_limit.rlim_max == RLIM_INFINITY)
                                       ? DESIRED_MEMLOCK
                                       : std::min(DESIRED_MEMLOCK, memlock_limit.rlim_max);
                struct rlimit updated = memlock_limit;
                updated.rlim_cur = new_soft;
                if (setrlimit(RLIMIT_MEMLOCK, &updated) != 0) {
                    std::cerr << "[main] warning: could not raise RLIMIT_MEMLOCK ("
                              << strerror(errno)
                              << "); idle-ring creation may fail under concurrent load\n";
                }
            }
        }
    }

    ShivConfig config;
   
    std::vector<std::string> ips;
    if (!parse_dns_server_overrides(argc, argv)) return 1;

    bool wants_l2_watch = false;     
    for (int i = 1; i < argc; ++i)
        if (std::string(argv[i]) == "--l2-watch") { wants_l2_watch = true; break; }

    if (!wants_l2_watch && !network_is_up()) {
        std::cerr << "network seems down, scan terminated\n";
        return 0;
    }
    
    if (!parse_command_line(argc, argv, config, ips)) return 1;
    bool saw_dash4 = config.saw_dash4, saw_dash6 = config.saw_dash6;
    
    if (config.netradar_time_specified && !config.netradar_enabled && !config.l2_watch) {
        std::cerr << "--time is only valid together with --netradar or --l2-watch.\n";
        return 1;
    }

    if (!config.l2_baseline_file.empty() && !config.l2_watch) {
        std::cerr << "--l2-baseline is only valid together with --l2-watch.\n";
        return 1;
    }
    if (config.l2_watch) {
        const bool other_work =
            !ips.empty() || !config.ip_file.empty() || config.scan_type_specified ||
            !config.port_spec.empty() || !config.excluded_ports.empty() ||
            config.sn_scan || config.sn6_scan || config.netradar_enabled || config.dualstack ||
            config.traceroute || config.firewalk || config.use_split || config.dns_enum_enabled ||
            config.ssl_enum_enabled || config.use_shodan_enum || config.use_trial_api ||
            !config.discover_country.empty() || !config.discover_cn.empty() ||
            !config.discover_org.empty() || !config.discover_ip.empty() ||
            !config.discover_range.empty() || !config.discover_asn.empty() ||
            config.discover_owner || g_ndp_opts.any() || g_ndp_opts.guess_max != NDP_GUESS_DEFAULT;
        if (other_work) {
            std::cerr << "--l2-watch runs on its own: use it only with --interface, --l2-baseline, --time and -o.\n";
            return 1;
        }
        std::cout.rdbuf(teeOut_orig);    
        std::cerr.rdbuf(teeErr_orig);
        lan::L2WatchOptions wopts;
        wopts.interface     = config.interface;
        wopts.baseline_file = config.l2_baseline_file;
        wopts.log_file      = config.output_file;
        wopts.duration_ms   = config.netradar_duration_ms;
        wopts.verbose       = config.sv_verbose;
        return lan::run_l2_watch(wopts);
    }
    if (config.dualstack) {
        std::string err;
        if (!lan::dualstack_check_options(config.sn_scan || config.sn6_scan,
                                          config.scan_type_specified, config.scan_type, err)) {
            std::cerr << err << "\n";
            return 1;
        }
    }

    if (config.netradar_enabled) {
        net_capture::Options nopts;
        nopts.verbose = config.sv_verbose;
        nopts.duration_ms = config.netradar_duration_ms;
        nopts.iface = config.interface;
        return net_capture::run_netradar(nopts);
    }
    
        if (g_ndp_opts.any() || g_ndp_opts.guess_max != NDP_GUESS_DEFAULT) {
        NdpOptions& no = g_ndp_opts;
        const bool ndp_sn       = config.sn_scan || config.sn6_scan;
        const bool have_targets = !ips.empty() || !config.ip_file.empty();
        const bool other_work   = have_targets || config.scan_type_specified;
        const bool active_mode  = no.multicast || no.router_solicit || no.guess;

        if (!no.guess && no.guess_max != NDP_GUESS_DEFAULT) {
            std::cerr << "--ndp-guess-max needs --ndp-guess\n"; return 1;
        }
        if (no.src_set && !no.eth) {
            std::cerr << "--ndp-src needs --ndp-eth\n"; return 1;
        }
        if (no.passive && (active_mode || no.rate_set || no.fingerprint || no.unicast ||
                           no.pin || no.eth || no.src_set)) {
            std::cerr << "--ndp-passive sends nothing, so it cannot be combined with other --ndp-*/--rs options\n";
            return 1;
        }
        const bool rs_only = no.router_solicit && !no.multicast && !no.passive && !no.guess;
        if (no.standalone_mode() && other_work && !(rs_only && ndp_sn)) {
            std::cerr << "--ndp-multicast/--ndp-passive/--ndp-guess run on their own: don't combine them with "
                         "targets, -iL or scan flags (--rs may be combined with -sn/-sn6)\n";
            return 1;
        }
        if ((no.rate_set || no.unicast || no.src_set) && !(ndp_sn || no.guess)) {
            std::cerr << "--ndp-rate/--ndp-unicast/--ndp-src apply to -sn/-sn6 IPv6 discovery or to --ndp-guess\n";
            return 1;
        }
        if (no.pin && !(ndp_sn && have_targets)) {
            std::cerr << "--ndp-pin needs -sn/-sn6 with targets (it pins MACs for the follow-up scan)\n";
            return 1;
        }
        if ((no.fingerprint || no.eth) && !(ndp_sn || no.standalone_mode())) {
            std::cerr << "--ndp-fingerprint/--ndp-eth need -sn/-sn6 or an NDP mode\n";
            return 1;
        }
        no.eth_opts = config.eth_opts;
        if (no.eth && (config.eth_opts.use_custom_dst_mac || config.eth_opts.use_custom_ethertype))
            std::cerr << "NDP: --ndp-eth ignores --dst-mac/--ether-dst-multicast/--ether-type "
                         "(ND needs its own destination MAC and EtherType 0x86DD)\n";
        if (no.standalone_mode() && !other_work)
            return ndp_run_standalone(config.interface, no);
    }

    if (saw_dash4 && saw_dash6) {
        std::cerr << "Error: -4 and -6 are mutually exclusive , default it use both\n";
        return 1;
    }

    if ((saw_dash4 || saw_dash6) && g_saw_literal_target) {
        std::cerr << "Error: -4/-6 only apply to DNS domain-name resolution — "
                      "not to literal IPs or CIDR ranges.\n";
        return 1;
    }
    
    if (config.graceful_scan && config.scan_type == ScanType::UDP) {
        std::cerr << "-sU does not support TCP-only options: -G\n";
        return 1;
    }
    
    const bool disc_country = !config.discover_country.empty();
    const bool disc_asnlist = !config.discover_cn.empty() || !config.discover_org.empty();
    const bool disc_reverse = !config.discover_ip.empty() || !config.discover_range.empty();
    const bool disc_routes  = !config.discover_asn.empty();
    const int  disc_modes   = disc_country + disc_asnlist + disc_reverse + disc_routes;

    if (disc_modes > 0) {
        if (!ips.empty() || !config.ip_file.empty() || config.scan_type_specified) {
            std::cerr << "Discovery options run on their own: don't combine them with targets, -iL or scan flags.\n";
            return 1;
        }
        if (disc_modes > 1) {
            std::cerr << "Use only one of --country, --cn/--org, --ip/--range, --asn at a time.\n";
            return 1;
        }
        if (!config.discover_ip.empty() && !config.discover_range.empty()) {
            std::cerr << "--ip and --range are mutually exclusive.\n";
            return 1;
        }
        if (disc_asnlist && config.discover_owner) {
            std::cerr << "--owner only applies to --country.\n";
            return 1;
        }
        if (disc_reverse && (config.discover_owner || saw_dash4 || saw_dash6)) {
            std::cerr << "--owner/-4/-6/--ipv4/--ipv6 don't apply to --ip/--range.\n";
            return 1;
        }
        std::cout.rdbuf(teeOut_orig);
        std::cerr.rdbuf(teeErr_orig);
        discover::Options dopts;
        dopts.want_v4     = !saw_dash6;
        dopts.want_v6     = !saw_dash4;
        dopts.verbose     = config.sv_verbose;
        dopts.output_file = config.output_file;
        if (disc_country) {
            dopts.mode       = discover::Mode::Ranges;
            dopts.country    = config.discover_country;
            dopts.owner      = config.discover_owner;
            dopts.owner_name = config.discover_owner_name;
        } else if (disc_asnlist) {
            dopts.mode    = discover::Mode::AsnList;
            dopts.country = config.discover_cn;
            dopts.org     = config.discover_org;
        } else if (disc_reverse) {
            dopts.mode  = discover::Mode::ReverseIp;
            dopts.ip    = config.discover_ip;
            dopts.range = config.discover_range;
        } else {
            dopts.mode = discover::Mode::AsnRoutes;
            dopts.asn  = config.discover_asn;
        }
        return discover::run(dopts);
    }
    if (config.discover_owner) {
        std::cerr << "--owner only applies to --country.\n";
        return 1;
    }
    if (config.use_split && !ips.empty()) {
        std::unordered_map<std::string, std::string> pre_ptr;
        reverse_dns_lookup_batch(ips, pre_ptr);
    }

    if (config.use_split) {
        bool need4 = false, need6 = false;
        for (const auto& t : ips) {
            int v = get_ip_version(t.c_str());
            if (v == 6) need6 = true; else if (v == 4) need4 = true;
        }

        SplitFileConf fc;
        bool have_conf = false;
        if (config.split_conf_set) {
            std::string conf_err;
            have_conf = load_split_conf(config.split_conf_path, fc, conf_err);
            if (!have_conf) {
                std::cerr << color::red << "[--split] " << conf_err << color::reset << "\n";
                return 1;
            }
        }

        SplitNsConfig split_cfg;
        split_cfg.base_iface = config.split_iface_set ? config.split_iface : config.interface;
        split_cfg.mac = config.split_mac_set ? config.split_mac : (have_conf ? fc.mac : "");
        if (need4 || config.split_ip_set || config.split_gw_set) {
            if (config.split_ip_set) split_cfg.ip_cidr = config.split_ip;
            else if (have_conf && !fc.ip_addr.empty()) {
                std::string e;
                if (!build_split_ip_cidr(fc.ip_addr, fc.ip_prefix, split_cfg.ip_cidr, e)) {
                    std::cerr << color::red << "[--split] " << e << color::reset << "\n"; return 1;
                }
            }
            split_cfg.gateway = config.split_gw_set ? config.split_gw : (have_conf ? fc.gateway : "");
        }
        if (need6 || config.split_ip6_set || config.split_gw6_set) {
            if (config.split_ip6_set) split_cfg.ip6_cidr = config.split_ip6;
            else if (have_conf && !fc.ip6_addr.empty()) {
                std::string e;
                if (!build_split_ip6_cidr(fc.ip6_addr, fc.ip6_prefix, split_cfg.ip6_cidr, e)) {
                    std::cerr << color::red << "[--split] " << e << color::reset << "\n"; return 1;
                }
            }
            split_cfg.gateway6 = config.split_gw6_set ? config.split_gw6 : (have_conf ? fc.ip6_gateway : "");

            if (split_cfg.ip6_cidr.empty() || split_cfg.gateway6.empty()) {
                std::string a_if, a_cidr, a_gw, a_err;
                if (!autodetect_split_v6(split_cfg.base_iface, a_if, a_cidr, a_gw, a_err)) {
                    std::cerr << color::red << "[--split] IPv6 auto-detect failed: " << a_err
                              << color::reset << "\n  (pass --split-ip6/--split-gw6 or --split-config <file>)\n";
                    return 1;
                }
                if (split_cfg.ip6_cidr.empty())  split_cfg.ip6_cidr  = a_cidr;
                if (split_cfg.gateway6.empty())  split_cfg.gateway6  = a_gw;
                if (split_cfg.base_iface.empty()) split_cfg.base_iface = a_if;
            }
        }

        std::string split_err;
        if (!enter_split_namespace(split_cfg, split_err)) {
            std::cerr << color::red << "[--split] failed: " << split_err << color::reset << "\n"
                      << "  (needs root/CAP_SYS_ADMIN + CAP_NET_ADMIN; for IPv4 pass --split-ip/--split-gw "
                         "or --split-config <file>)\n";
            return 1;
        }
    }
    RstBlockGuard rst_guard(config.graceful_scan);

    if (!config.interface.empty() && !ips.empty()) {
        bool reachable = true;
        if (get_ip_version(ips[0].c_str()) == 6) {
            uint8_t tmp6[16];
            reachable = get_local_ip6(ips[0].c_str(), tmp6);
        } else {
            reachable = (get_local_ip(ips[0].c_str()) != 0);
        }
        if (!reachable) {
            std::cerr << "--interface " << config.interface << ": target " << ips[0]
                      << " is not reachable through this interface (no route via "
                      << config.interface << ")\n";
            return 1;
        }
    }

    {
        std::string health_iface = config.interface.empty()
            ? (config.split_iface_set ? config.split_iface
               : (!ips.empty() ? autodetect_interface(get_local_ip(ips[0].c_str())) : ""))
            : config.interface;
        if (!health_iface.empty()) {
            InterfaceHealth health;
            if (assess_interface_health(health_iface, health)) {
                if (health.carrier_readable && !health.carrier_up) {
                    std::cerr << color::yellow << "[warning] interface " << health_iface
                              << " reports no carrier -- a scan that gets no replies from "
                              << "anyone is likely this, not 500 dead hosts.\n" << color::reset;
                }
                if (health.speed_mbps > 0 && health.speed_mbps < 1000) {
                     std::cerr << color::yellow << "[note] " << health_iface << " negotiated at "
                              << health.speed_mbps << " Mbps"
                              << (health.duplex_readable ? (health.full_duplex ? "" : " (half-duplex)") : "")
                              << " -- unusually slow scans may be your own link, not the target.\n"
                              << color::reset;
                }
            }
        }

        bool has_ipt = false, has_nft = false;
        detect_local_firewall_active(has_ipt, has_nft);
        if (has_ipt || has_nft) {
            std::cerr << color::yellow << "[note] local packet-filter rules present ("
                      << (has_ipt ? "iptables" : "") << (has_ipt && has_nft ? "+" : "")
                      << (has_nft ? "nftables" : "") << ") -- common with Docker/UFW/firewalld "
                      << "and usually harmless, but if a scan gets no replies at all, check "
                      << "for an OUTPUT/INPUT DROP rule before blaming the target.\n" << color::reset;
        }

        bool scanning_self = false;
        for (const auto& t : ips) {
            if (is_target_local_to_host(t)) { scanning_self = true; break; }
        }
        if (scanning_self) {
            int icmp_rl_ms = 0, icmp_rm = 0;
            if (get_icmp_ratelimit(icmp_rl_ms, icmp_rm) && icmp_rl_ms > 0) {
                std::cerr << color::yellow << "[note] local icmp_ratelimit=" << icmp_rl_ms
                          << "ms -- expect throttled/suppressed ICMP replies when scanning "
                          << "yourself or localhost.\n" << color::reset;
            }
        }
    }

    if (!config.ip_file.empty()) {
        if (!read_ips_from_file(config.ip_file, ips)) {
            return 1;
        }
        if (!config.target_spec_display.empty()) config.target_spec_display += ", ";
        config.target_spec_display += config.ip_file;
    }
    if (config.dualstack) {
        std::string err;
        if (!lan::dualstack_check_targets(ips, config.interface, err)) {
            std::cerr << err << "\n";
            return 1;
        }
    }
    if (custom_dns_configured() && !config.use_trial_api) {
        if (ip_to_domain_map.empty()) {
            std::cerr << color::yellow
                      << "IP is in resoluted form , it bypass resolvers , can't comproise scan, Exiting...\n"
                      << color::reset;
            return 1;
        } else if (!g_dns_bypassed_targets.empty()) {
            for (const auto& t : g_dns_bypassed_targets) {
                std::cerr << color::yellow
                          << "IP is in resoluted form , it bypass resolvers , can't comproise scan"
                          << " (target: " << t << ")\n"
                          << color::reset;
            }
        }
    }

    if ((config.sn_scan || config.sn6_scan) && config.skip_ping && !config.scan_type_specified) {
        std::cerr << color::yellow
                  << "-Pn only allowed when used with -sn/-sn6 and -sS together\n"
                  << color::reset << "\n";
        return 1;
    }

    if (config.use_trial_api) {
        std::string target_domain = config.first_target_arg;
        if (size_t comma = target_domain.find(','); comma != std::string::npos)
            target_domain.erase(comma);
        trim_in_place(target_domain);
        for (unsigned char c : target_domain) {
            if (!(std::isalnum(c) || c == '.' || c == '-' || c == '_')) {
                std::cerr << "Error: --enum trail: target contains characters not allowed in a domain name\n";
                return 1;
            }
        }
    
        if (target_domain.empty()) {
            std::cerr << "Error: --enum trail:<key> requires a domain (e.g., example.com)\n";
            return 1;
        }

        print_shiv_enum_banner("TRAIL");
        std::cout << "\nSubdomain Enum for \"" << color::bold << sanitize_echo(target_domain) << color::reset << "\"\n";

        ips.clear();
        std::vector<std::string> subdomains = fetch_subdomains_from_api(target_domain, config.trial_api_key);
        if (subdomains.empty()) {
            std::cout << std::left << std::setw(20) << "API Lookup"
                      << ": " << color::yellow << "trying jq-less method..." << color::reset << "\n";
            subdomains = fetch_subdomains_from_api_no_jq(target_domain, config.trial_api_key);
        }

        if (subdomains.empty()) {
            std::cerr << std::left << std::setw(20) << "API Lookup"
                      << ": " << color::red << "no subdomains found or API request failed" << color::reset << "\n";
            return 1;
        }

        std::cout << "Subdomain Found : " << subdomains.size() << "\n";

        std::vector<std::string> unique_subdomains;
        std::unordered_set<std::string> seen;

        for (const auto& sub : subdomains) {
            if (seen.find(sub) == seen.end()) {
                seen.insert(sub);
                unique_subdomains.push_back(sub);
            }
        }
        subdomains = std::move(unique_subdomains);

        std::vector<std::string> resolved_ips;
        std::unordered_map<std::string, std::vector<std::string>> ip_to_domains;
        std::vector<std::string> unresolved_subdomains;

        for (const auto& subdomain : subdomains) {
            std::string resolved_ip;
            if (!resolve_domain_to_ip(subdomain, resolved_ip)) {
                unresolved_subdomains.push_back(subdomain);
                continue;
            }
            ip_to_domains[resolved_ip].push_back(subdomain);
        }

        if (!unresolved_subdomains.empty()) {
            std::cout << "Unresolved : " << color::yellow << unresolved_subdomains.size()
                      << color::reset << " | ";
            for (size_t i = 0; i < unresolved_subdomains.size(); ++i) {
                std::cout << color::yellow << sanitize_echo(unresolved_subdomains[i]) << color::reset;
                if (i + 1 < unresolved_subdomains.size()) std::cout << " , ";
            }
            std::cout << "\n";
        }

        std::cout << "Resolved IPs : " << ip_to_domains.size() << " unique ip addresses\n";

        std::vector<std::pair<std::string, std::vector<std::string>>> ip_domain_pairs(
            ip_to_domains.begin(), ip_to_domains.end());

        std::sort(ip_domain_pairs.begin(), ip_domain_pairs.end(),
            [](const auto& a, const auto& b) {
                return a.second.size() > b.second.size();
            });

        const int MAX_PER_ROW = 5;
        const std::string separator(70, '_');

        for (const auto& [ip, domains] : ip_domain_pairs) {
            std::cout << color::green << separator << color::reset << "\n";
            std::cout << "\nResolved Hosts for \"" << color::green << ip << color::reset << "\"\n";
            for (size_t i = 0; i < domains.size(); ++i) {
                std::cout << sanitize_echo(domains[i]);
                if ((i + 1) % MAX_PER_ROW == 0 || i + 1 == domains.size())
                    std::cout << "\n";
                else
                    std::cout << "  ";
            }
        }

        for (const auto& [ip, domains] : ip_domain_pairs) {
            resolved_ips.push_back(ip);
        }
        ips = resolved_ips;

        if (resolved_ips.empty()) { 
            std::cerr << color::red << "Error: No subdomains could be resolved." 
                      << color::reset << "\n";
            return 1;
        }
        std::cout << color::bold << "\nSummary" << color::reset << "\n";
        std::cout << std::left << std::setw(20) << "Total Subdomains" << ": " << subdomains.size() << "\n";
        std::cout << std::left << std::setw(20) << "Resolved to IPv4" << ": " << subdomains.size() - unresolved_subdomains.size() << "\n";
        std::cout << std::left << std::setw(20) << "Unresolved"       << ": " << unresolved_subdomains.size() << "\n";
        std::cout << std::left << std::setw(20) << "Unique IPs"       << ": " << ip_to_domains.size() << "\n\n";

        std::cout << color::bold << "Ready to scan " << ip_to_domains.size() 
                  << " unique IP addresses" << color::reset << "\n\n";
                  
    }
    
    if (!config.scan_type_specified && (config.use_trial_api || config.use_shodan_enum)) {
        if (config.skip_ping) {
            std::cerr << color::yellow
                      << "-Pn is a scan-only flag; ignored — no scan type (-sS/-sT/...) was given.\n"
                      << color::reset;
        }

        if (config.use_shodan_enum) {
            print_shiv_enum_banner("SHODAN");
            std::cout << "\n" << std::string(60, '-') << std::endl;
            std::cout << "SHODAN INTERNETDB ENUMERATION" << std::endl;
            std::cout << std::string(60, '-') << std::endl;
            std::set<std::string> unique_ips(ips.begin(), ips.end());
            int ip_count = 1;
            int total_ips = unique_ips.size();
            for (const auto& ip : unique_ips) {
                if (terminate_flag) break;
                std::cout << "\n[" << ip_count << "/" << total_ips << "] ";
                std::cout.flush();

                std::string shodan_data = fetch_shodan_info(ip);
                if (!shodan_data.empty()) {
                    display_shodan_info(shodan_data, ip);
                } else {
                    std::cout << "No data for " << ip << std::endl;
                }

                ip_count++;
                if (ip_count <= total_ips && !terminate_flag) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(500));
                }
            }
        }
        if (config.print_grepable) {
            std::cout << "\n";
            print_grepable_output(config.target_spec_display, ips, config.use_trial_api);
        }

        return 0;
    }
    
     auto run_ssl_enum_step = [&]() {
        if (ips.empty()) {
            std::cerr << color::yellow
                      << "--enum ssl needs at least one resolved target IP.\n"
                      << color::reset;
            return;
        }
        std::vector<SslTarget> ssl_targets;
        ssl_targets.reserve(ips.size());
        for (const auto& ip : ips) {
            std::string hostname;
            auto it = ip_to_domain_map.find(ip);
            if (it != ip_to_domain_map.end()) hostname = it->second;
            ssl_targets.push_back({ip, hostname});
        }

        SslEnumOptions opts;
        opts.ports = !config.parsed_ports.empty() ? config.parsed_ports : std::vector<int>{443};

        print_shiv_enum_banner("SSL");
        auto results = run_ssl_enum_batch(ssl_targets, opts);
        for (auto& r : results) print_ssl_enum_result(r, opts);
    };
    
    auto run_dns_enum_step = [&]() {
        if (ip_to_domain_map.empty()) {
            std::cerr << color::yellow
                      << "--enum dns needs a domain name target (e.g. example.com), not a raw IP.\n"
                      << color::reset;
            return;
        }
        std::unordered_set<std::string> unique_domains;
        for (const auto& [ip, domain] : ip_to_domain_map) unique_domains.insert(domain);

        DnsEnumOptions opts;
        opts.ptr_sweep_prefix = true;
        if (const char* key = std::getenv("GOOGLE_CSE_API_KEY"))
            if (const char* cx = std::getenv("GOOGLE_CSE_CX")) {
                opts.google_dork = true;
                opts.google_api_key = key;
                opts.google_cx = cx;
            }

        for (const auto& domain : unique_domains) {
            if (terminate_flag) break;
            print_shiv_enum_banner("DNS");
            auto result = run_dns_enum(domain, opts);
            print_dns_enum_result(result, opts);
        }
    };

    if (config.dns_enum_enabled && !config.scan_type_specified) {
        run_dns_enum_step();
        return 0;
    }
    
    if (config.ssl_enum_enabled && !config.scan_type_specified) {
        run_ssl_enum_step();
        return 0;
    }

    if (ips.size() > 5000000000) {
        std::cerr << color::red << "❌ Error: Maximum 5000000000 IPs supported" 
                  << color::reset << "\n";
        return 1;
    }
    if (ips.empty()) {
        std::string os_name         = shiv_get_os_pretty_name();
        std::string kernel_release  = shiv_get_kernel_release();
        bool io_uring_supported     = shiv_kernel_supports_io_uring(kernel_release);

        std::cerr
            << "\nOS               : " << color::green << os_name << color::reset << "\n"
            << "Kernel           : " << color::green << kernel_release << color::reset << "\n"
            << "IO_URING         : "
            << (io_uring_supported ? color::green : color::red)
            << (io_uring_supported ? "yes (Supported)" : "no (Not Supported)")
            << color::reset << "\n"
            << "Async I/O        : " << color::green << "IO_URING" << color::reset << "\n"
            << "Queue            : " << color::green << "moodycamel::ConcurrentQueue" << color::reset << "\n"
            << "SIMD             : " << color::green << "SSE2/AVX (intrinsics)" << color::reset << "\n"
            << "Memory           : " << color::green << "RAII" << color::reset << "\n"
            << "LinkLayer        : " << color::green << "yes" << color::reset << "\n"
            << "Sockets          : " << color::green << "Raw" << color::reset << "\n"
            << "IP-Stack         : " << color::green << "Dual" << color::reset << "\n"
            << "Isolation        : " << color::green << "Namespaces (CLONE_NEWNET)" << color::reset << "\n"
            << "Signals          : " << color::green << "SIGINT" << color::reset << "\n"
            << "Incident         : " << color::green << "checkpoints" << color::reset << "\n"
            << "VersionDetection : " << color::green << "Dual staged" << color::reset << "\n\n"
            << "Help:\n"
            << "  Run "
            << color::green << "shiv --help" << color::reset
            << " for more information and unleash the power.\n";

        return 1;
    }
    if (ips.size() > 5000000000000) {
        std::cerr << "Maximum 5000000000000 IPs supported\n";
        return 1;
    }
    if (!config.firewalk && (config.fw_hop != 0 || !config.fw_gateway.empty() ||
                             config.fw_timeout_ms >= 0 || config.fw_retries >= 0 ||
                             config.fw_pace_us >= 0 || config.fw_confirm >= 0 ||
                             config.fw_no_controls || config.fw_no_adaptive ||
                             !config.fw_sport.empty())) {
        std::cerr << color::red << "Error: " << color::reset
                  << "--fw-* options only work together with --firewalk.\n";
        return 1;
    }
    if (config.firewalk) {
        const bool scan_ok = !config.scan_type_specified ||
                             config.scan_type == ScanType::SYN || config.scan_type == ScanType::ACK ||
                             config.scan_type == ScanType::UDP;
        if (!scan_ok || config.sn_scan || config.sn6_scan || config.traceroute ||
            config.skip_ping || config.enable_version_detection || config.dns_enum_enabled ||
            config.ssl_enum_enabled || config.use_shodan_enum || config.use_trial_api ||
            config.dualstack || config.netradar_enabled) {
            std::cerr << color::red << "Error: " << color::reset
                      << "--firewalk runs on its own; use it only with a target, -p, -sS/-sA/-sU, --ttl,"
                         " --fw-* options, -4/-6 and --interface.\n";
            return 1;
        }
        if (ips.size() > FIREWALK_MAX_TARGETS) {
            std::cerr << color::red << "Error: " << color::reset
                      << "--firewalk supports at most " << FIREWALK_MAX_TARGETS << " targets.\n";
            return 1;
        }
        if (config.parsed_ports.size() > FIREWALK_MAX_PORTS) {
            std::cerr << color::red << "Error: " << color::reset
                      << "--firewalk supports at most " << FIREWALK_MAX_PORTS << " ports.\n";
            return 1;
        }
        std::vector<std::string> gateways;
        if (!config.fw_gateway.empty()) {
            std::string gw_err;
            if (!firewalk_assign_gateways(config.fw_gateway, ips.size(), gateways, gw_err)) {
                std::cerr << color::red << "Error: " << color::reset << sanitize_echo(gw_err) << "\n";
                return 1;
            }
        }
        FirewalkOptions fopts;
        fopts.scan = (config.scan_type == ScanType::ACK) ? FwScan::Ack
                   : (config.scan_type == ScanType::UDP) ? FwScan::Udp : FwScan::Syn;
        if (config.fw_hop > 0) fopts.max_hops = config.fw_hop;
        if (config.fw_timeout_ms >= 0) fopts.timeout_ms       = config.fw_timeout_ms;
        if (config.fw_retries    >= 0) fopts.retries          = config.fw_retries;
        if (config.fw_pace_us    >= 0) fopts.pace_us          = config.fw_pace_us;
        if (config.fw_confirm    >= 0) fopts.confirm_probes   = config.fw_confirm;
        if (config.fw_no_controls)     fopts.auto_controls    = false;
        if (config.fw_no_adaptive)     fopts.adaptive_timeout = false;
        if (!config.fw_sport.empty()) {
            std::string sp_err;
            if (!firewalk_parse_sport(config.fw_sport, fopts.sport_mode, fopts.sport, sp_err)) {
                std::cerr << color::red << "Error: " << color::reset << sanitize_echo(sp_err) << "\n";
                return 1;
            }
        }
        if (config.ttl_specified) {
            fopts.first_ttl = config.custom_ttl;
            if (fopts.first_ttl > fopts.max_hops) {
                std::cerr << color::red << "Error: " << color::reset
                          << "--ttl " << fopts.first_ttl << " is above the highest hop ("
                          << fopts.max_hops << "); raise --fw-hop.\n";
                return 1;
            }
        }
        for (int p : config.parsed_ports) {
            if (p < 1 || p > 65535) {
                std::cerr << color::red << "Error: " << color::reset
                          << "--firewalk: invalid port " << p << "\n";
                return 1;
            }
            fopts.ports.push_back(static_cast<uint16_t>(p));
        }
        if (ips.size() == 1 && config.first_target_arg.find('/') == std::string::npos &&
            get_ip_version(config.first_target_arg.c_str()) <= 0)
            fopts.target_name = config.first_target_arg;
        for (size_t i = 0; i < ips.size(); ++i) {
            if (terminate_flag) break;
            if (!gateways.empty()) fopts.gateway = gateways[i];
            print_firewalk_results(run_firewalk(ips[i], fopts));
        }
        return 0;
    }
    std::vector<int> ports;
    if (config.use_file) {
        const char* default_ports_file = (config.scan_type == ScanType::UDP)
            ? "/usr/share/shiv/udp_1001_ports.txt"
            : "/usr/share/shiv/ports.txt";
        ports = read_ports_from_file(default_ports_file, true);
        if (ports.empty()) {
            std::cerr << "Default port list " << default_ports_file
                      << " is missing, empty or untrusted; use -p to specify ports\n";
            return 1;
        }
    } else {
        ports = std::move(config.parsed_ports);
    }
    
    if (!config.excluded_ports.empty()) {
        std::vector<int> filtered_ports;
        std::sort(ports.begin(), ports.end());
        std::sort(config.excluded_ports.begin(), config.excluded_ports.end());
        
        std::set_difference(ports.begin(), ports.end(), 
                           config.excluded_ports.begin(), config.excluded_ports.end(),
                           std::back_inserter(filtered_ports));
        
        ports = filtered_ports;
        
        if (ports.empty()) {
            std::cerr << "No valid ports to scan after exclusion.\n";
            return 1;
        }
    }
    
    if (ports.size() <= 9) {
        config.print_individual_closed_filtered = true;
    }
    if (ports.size() <= 4) {
        config.print_filtered_if_few = true;
    }
    
    if (ports.empty() || terminate_flag) {
        std::cerr << "No valid ports to scan.\n";
        return 1;
    }
    
    if (config.batch_specified && config.main_batch_size > ports.size()) {
         std::cerr << "Batch size (-b " << config.main_batch_size
                   << ") must be equal to or less than the number of ports scanned ("
                   << ports.size() << ")\n";
        return 1;
    }

    if (config.rate_explicit && config.rate_dyn_explicit) {
        std::cerr << "--rate and --rate-dyn-* are not compatible with each other:\n"
                   << "  --rate switches the rate limiter to a fixed/random window,\n"
                   << "  which makes --rate-dyn-window/--rate-dyn-min/--rate-dyn-max have no effect.\n"
                   << "  Use --rate for a fixed window, or --rate-dyn-* to tune the adaptive default, not both.\n";
        return 1;
    }
    if (config.batch_delay_explicit && config.batch_delay_dyn_explicit) {
        std::cerr << "--batch-delay and --batch-delay-dyn-* are not compatible with each other:\n"
                   << "  --batch-delay switches to a fixed/random/range delay,\n"
                   << "  which makes --batch-delay-dyn-min/--batch-delay-dyn-max have no effect.\n"
                   << "  Use --batch-delay for a fixed delay, or --batch-delay-dyn-* to tune the adaptive default, not both.\n";
        return 1;
    }
    if (g_cong_tune.retry_delay_min_us > g_cong_tune.retry_delay_max_us) {
        std::cerr << "--retry-delay-min (" << g_cong_tune.retry_delay_min_us / 1000.0
                  << "ms) must be <= --retry-delay-max (" << g_cong_tune.retry_delay_max_us / 1000.0 << "ms)\n";
        return 1;
    }
    if (g_cong_tune.min_retries > g_cong_tune.max_retries) {
        std::cerr << "--retries-min (" << g_cong_tune.min_retries
                  << ") must be <= --retries-max (" << g_cong_tune.max_retries << ")\n";
        return 1;
    }
    if (config.rate_dyn_min > config.rate_dyn_max) {
        std::cerr << "--rate-dyn-min (" << config.rate_dyn_min
                  << ") must be <= --rate-dyn-max (" << config.rate_dyn_max << ")\n";
        return 1;
    }
    if (config.batch_delay_dyn_min_us > config.batch_delay_dyn_max_us) {
        std::cerr << "--batch-delay-dyn-min (" << config.batch_delay_dyn_min_us / 1000.0
                  << "ms) must be <= --batch-delay-dyn-max (" << config.batch_delay_dyn_max_us / 1000.0 << "ms)\n";
        return 1;
    }
    static const std::unordered_map<ScanType, std::string> scan_names = {
        {ScanType::SYN, "SYN"}, {ScanType::FIN, "FIN"}, {ScanType::ACK, "ACK"},
        {ScanType::NULL_SCAN, "NULL"}, {ScanType::XMAS, "XMAS"}, {ScanType::WINDOW, "WINDOW"},
        {ScanType::MAIMON, "MAIMON"}, {ScanType::CWR, "CWR"}, {ScanType::ECE, "ECE"},
        {ScanType::URG, "URG"}, {ScanType::PSH, "PSH"}, {ScanType::HANUMAN, "HANUMAN"},
        {ScanType::KAKABHUSUNDI, "KAKABHUSUNDI"}, {ScanType::GANESH, "GANESH"},
        {ScanType::RAM, "RAM"}, {ScanType::GARUD, "GARUD"}, {ScanType::JATAYU, "JATAYU"}, {ScanType::UDP, "UDP"}
    };

    std::string scan_name = scan_names.count(config.scan_type) 
                            ? scan_names.at(config.scan_type) 
                            : "UNKNOWN";
    auto total_scan_start = std::chrono::steady_clock::now();
    struct rusage ru_total_start{};
    getrusage(RUSAGE_SELF, &ru_total_start);
    bool all_targets_internal = !ips.empty();
    bool any_routed_internal_vlan   = false;
    bool any_routed_internal_tunnel = false;
    const bool discovery_only_run = (config.sn_scan || config.sn6_scan) && !config.scan_type_specified;
    if (!discovery_only_run) {
        for (const auto& t_ip : ips) {
            TargetLocality loc = assess_target_locality(t_ip, config.interface);
            if (!loc.onlink) {
                all_targets_internal = false;
                if (loc.same_network_internal) {
                     bool is_tunnel = !loc.routed_iface.empty() &&
                                      !is_vlan_interface(loc.routed_iface) &&
                                      (is_point_to_point_interface(loc.routed_iface) ||
                                       classify_interface_kind(loc.routed_iface) == "virtual");
                    if (is_tunnel) any_routed_internal_tunnel = true;
                    else           any_routed_internal_vlan   = true;
                }
                continue;
            }
            if (loc.via_virtual_interface && !loc.corroborated) {
                all_targets_internal = false;
            }
        }
        if (any_routed_internal_vlan) {
            std::cerr << "[i] some targets are routed-but-internal (different VLAN)\n";
        }
        if (any_routed_internal_tunnel) {
            std::cerr << "[i] some targets are routed via a separate tunnel/VPN interface\n";
        }
    }

    if (!config.rate_config.enabled) {
        config.rate_config.enabled       = true;
        config.rate_config.dynamic_mode  = true;
        config.rate_config.window_us     = config.rate_dyn_window_us;
        config.rate_config.min_packets   = config.rate_dyn_min;
        config.rate_config.max_packets   = config.rate_dyn_max;
        config.rate_config.gate_by_retry = all_targets_internal;
    }
    if (!config.batch_delay_config.enabled) {
        config.batch_delay_config.enabled      = true;
        config.batch_delay_config.dynamic_mode = true;
        config.batch_delay_config.min_us       = config.batch_delay_dyn_min_us;
        config.batch_delay_config.max_us       = config.batch_delay_dyn_max_us;
    }
    const size_t pool_batch_cap = (config.send_uring_depth > 0)
        ? std::min(config.main_batch_size, config.send_uring_depth)
        : config.main_batch_size;
    PacketBufferPool pool(ports.size(), 1, pool_batch_cap);
    std::atomic<int> total_down_hosts{0};
    AllProbes vprobes;
    bool version_probes_loaded = false;
    if (config.enable_version_detection) {
        try {
            vprobes.loadFromFile("/usr/share/nmap/nmap-service-probes");
            version_probes_loaded = true;
        } catch (const std::exception& e) {
            std::cerr << "[-sV] Failed to load service-probes: "
                      << e.what() << "\n";
        }
        constexpr unsigned kMaxConcurrentProbesHint = 16;
        unsigned reactor_threads = std::min({
            std::max(2u, std::thread::hardware_concurrency()),
            kMaxConcurrentProbesHint,
            std::max<unsigned>(2u, static_cast<unsigned>(std::min<size_t>(ports.size(), 8)))
        });
        async_io::configure_shared_reactor(reactor_threads);
    }

    int send_sock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (send_sock < 0) {
        std::cerr << "Socket creation failed: " << strerror(errno) << std::endl;
        return 1;
    }
    track_raw_socket(send_sock);
    if (!bind_socket_to_iface(send_sock)) {
        std::cerr << "--interface " << g_bind_iface
                  << ": SO_BINDTODEVICE failed on send socket: " << strerror(errno) << "\n";
        close(send_sock);
        return 1;
    }
    int reuseport = 1;
    if (setsockopt(send_sock, SOL_SOCKET, SO_REUSEPORT, &reuseport, sizeof(reuseport)) < 0) {
        std::cerr << "Failed to set SO_REUSEPORT: " << strerror(errno) << std::endl;
        close(send_sock);
        return 1;
    }
    int one = 1;
    if (setsockopt(send_sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
        std::cerr << "Setsockopt IP_HDRINCL failed: " << strerror(errno) << std::endl;
        close(send_sock);
        return 1;
    }

    ips.erase(std::remove_if(ips.begin(), ips.end(),
        [](const std::string& s) { return s.empty(); }), ips.end());

    if (ips.empty()) {
        std::cerr << "No valid IPs to scan after expansion.\n";
        close(send_sock);
        return 1;
    }

    bool have_ipv6_target = std::any_of(ips.begin(), ips.end(),
        [](const std::string& s) { return get_ip_version(s.c_str()) == 6; });
        
    const bool wants_v6_ext = config.ipv6_ext_opts.use_hop_opts   || config.ipv6_ext_opts.use_dest_opts ||
                               config.ipv6_ext_opts.use_route_hdr || config.ipv6_ext_opts.use_ah        ||
                               config.ipv6_ext_opts.use_esp       ||
                               config.ipv6_ext_opts.chain_mode != ChainMode::NONE ||
                               config.ipv6_ext_opts.stop_mode  != StopMode::NONE;
    if (wants_v6_ext && !have_ipv6_target) {
        std::cerr << "--hop/--dest/--route/--ah/--esp/--chain/--stop only apply to IPv6 targets; "
                     "no IPv6 address is in the target list.\n";
        close(send_sock);
        return 1;
    }
    if (wants_v6_ext && config.use_fragmentation) {
        std::cerr << "--hop/--dest/--route/--ah/--esp/--chain/--stop cannot be combined with --fragment/--mtu "
                     "(IPv6 refragmentation doesn't yet carry hand-built extension headers).\n";
        close(send_sock);
        return 1;
    }
    if (config.ipv6_ext_opts.force_atomic_fragment && !have_ipv6_target) {
        std::cerr << "--atomic-frag only applies to IPv6 targets; no IPv6 address is in the target list.\n";
        close(send_sock);
        return 1;
    }
    if (config.ipv6_ext_opts.force_atomic_fragment && config.use_fragmentation) {
        std::cerr << "--atomic-frag sends one complete datagram with a Fragment header stamped "
                     "offset=0/M=0 — it cannot be combined with --fragment/--mtu, which do a real split.\n";
        close(send_sock);
        return 1;
    }
    if (config.scan_type == ScanType::UDP) {
        g_udp_mode.store(true, std::memory_order_relaxed);
        if (g_state_mask.load(std::memory_order_relaxed) & STATE_UNFILTERED) {
            std::cerr << "--state with -sU supports only: closed,filtered,confused\n";
            close(send_sock);
            return 1;
        }
        {
            std::vector<std::string> tcp_only;
            if (config.debug_wsn)                    tcp_only.push_back("--debug wsn");
            if (g_os_detect)                         tcp_only.push_back("--os-detect");
            if (config.use_tfo_cookie)               tcp_only.push_back("--inj-tfo-cookie");
            if (config.use_tcp_mptcp)                tcp_only.push_back("--tcp-mtcp");
            if (config.use_tcp_ao)                   tcp_only.push_back("--tcp-ao");
            if (config.graceful_scan)                tcp_only.push_back("-G");
            if (!tcp_only.empty()) {
                std::cerr << "-sU does not support TCP-only options:";
                for (const auto& o : tcp_only) std::cerr << " " << o;
                std::cerr << "\n";
                close(send_sock);
                return 1;
            }
        }
        if (config.packet_length_config.enabled && have_ipv6_target &&
            config.packet_length_config.target_len < 48) {
            std::cerr << "--packet-length: -sU needs at least 48 bytes for IPv6 targets "
                         "(40-byte IPv6 header + 8-byte UDP header); got "
                      << config.packet_length_config.target_len << ".\n";
            close(send_sock);
            return 1;
        }
        {
            std::vector<std::string> ignored;
            if (config.win_size != 0)             ignored.push_back("--win-size");
            if (config.seq_num != 0 &&
                !(config.use_partial_badsum && config.partial_badsum_type == "seq-tied"))
                ignored.push_back("--seq-num (only used by --prsum seq-tied on UDP)");
            if (config.window_scale != 7)         ignored.push_back("--ws");
            if (config.mss_value != 1460)         ignored.push_back("--mss");
            if (config.use_custom_tsval)          ignored.push_back("--t");
            if (config.timestamp_ecr_custom != 0) ignored.push_back("--tsecr");
            if (config.nops_count != 0)           ignored.push_back("--nops");
            if (!config.sack_permitted)           ignored.push_back("--sack");
            if (!ignored.empty()) {
                std::cerr << color::yellow << "[warning] -sU ignores these options (no TCP header / no flow label in UDP probes):"
                          << color::reset;
                for (const auto& o : ignored) std::cerr << " " << o;
                std::cerr << "\n";
            }
        }
        if (config.ip_id_mode != IpIdMode::RANDOM &&
            std::any_of(ips.begin(), ips.end(),
                        [](const std::string& s) { return get_ip_version(s.c_str()) == 4; })) {
            std::cerr << color::yellow
                      << "[warning] -sU: --ip-id other than 'random' disables the IP-ID token on IPv4 probes. "
                         "ICMP errors are then authenticated only by source port, destination IP and quoted UDP length "
                         "(weaker). Use '--ip-id random' for full authentication. IPv6 is unaffected."
                      << color::reset << "\n";
        }
        {
            std::vector<std::string> weak;
            if (config.packet_length_config.enabled) weak.push_back("--packet-length (payload validation and UDP-length matching of ICMP errors are off)");
            if (config.ipv6_ext_opts.use_flow_label && have_ipv6_target)
                weak.push_back("--flow (IPv6 flow-label reply token is off)");
            if (config.ipv6_ext_opts.use_esp || config.ipv6_ext_opts.stop_mode != StopMode::NONE)
                weak.push_back("--esp/--stop (ICMPv6 errors may not be decodable)");
            if (config.use_badsum || config.use_partial_badsum)
                weak.push_back("--badsum/--prsum (targets normally drop these silently)");
            if (!weak.empty()) {
                std::cerr << color::yellow << "[warning] -sU reply matching is weaker with:" << color::reset;
                for (const auto& w : weak) std::cerr << "\n  - " << w;
                std::cerr << "\n";
            }
        }
        if (config.enable_version_detection) config.sv_udp = true;  
    }
    if (config.scan_type != ScanType::UDP && config.packet_length_config.enabled &&
        config.packet_length_config.target_len < 40) {
        std::cerr << "--packet-length: TCP scans need at least 40 bytes (20-byte IP + 20-byte TCP header).\n";
        close(send_sock);
        return 1;
    }
    if (config.scan_type != ScanType::UDP && config.packet_length_config.enabled && have_ipv6_target) {
        std::cerr << "--packet-length is not supported for IPv6 targets in TCP scans.\n";
        close(send_sock);
        return 1;
    }
    if (g_os_detect && have_ipv6_target) {
        std::cerr << "--os-detect needs the received hop limit, which is not captured for IPv6 targets.\n";
        close(send_sock);
        return 1;
    }
    if (config.scan_type != ScanType::UDP && config.seq_num != 0) {
        std::cerr << color::yellow
                  << "[warning] --seq-num fixes the TCP sequence number for every probe, so ICMP errors are "
                     "only authenticated against that single known value; random per-port tokens are off."
                  << color::reset << "\n";
    }
    if (config.ipv6_ext_opts.use_flow_label && !have_ipv6_target) {
        std::cerr << "--flow only applies to IPv6 targets; no IPv6 address is in the target list.\n";
        close(send_sock);
        return 1;
    }
    if (config.ipv6_ext_opts.chain_mode == ChainMode::SPLIT) {
        std::cerr << "--chain split is not implemented: it would require the IPv6 "
                     "fragmentation path (send_tcp_packets()'s per-fragment rebuild) to "
                     "become extension-header aware, which this codebase doesn't yet do.\n";
        close(send_sock);
        return 1;
    }

    if (config.ipv6_ext_opts.chain_mode != ChainMode::NONE) {
        bool any_hdr = config.ipv6_ext_opts.use_hop_opts  || config.ipv6_ext_opts.use_dest_opts ||
                       config.ipv6_ext_opts.use_route_hdr || config.ipv6_ext_opts.use_ah        ||
                       config.ipv6_ext_opts.use_esp;
        if (!any_hdr) {
            std::cerr << "--chain requires at least one of --hop/--dest/--route/--ah/--esp to be set.\n";
            close(send_sock);
            return 1;
        }
    }

    if (config.ipv6_ext_opts.chain_mode == ChainMode::DUP) {
        bool target_active =
            (config.ipv6_ext_opts.chain_dup_target == IPPROTO_HOPOPTS  && config.ipv6_ext_opts.use_hop_opts)  ||
            (config.ipv6_ext_opts.chain_dup_target == IPPROTO_DSTOPTS  && config.ipv6_ext_opts.use_dest_opts) ||
            (config.ipv6_ext_opts.chain_dup_target == IPPROTO_ROUTING && config.ipv6_ext_opts.use_route_hdr) ||
            (config.ipv6_ext_opts.chain_dup_target == IPPROTO_AH      && config.ipv6_ext_opts.use_ah);
        if (!target_active) {
            std::cerr << "--chain dup: the requested header isn't enabled "
                         "(pass the matching --hop/--dest/--route/--ah too).\n";
            close(send_sock);
            return 1;
        }
    }
    if (config.ipv6_ext_opts.stop_mode == StopMode::HOP && !config.ipv6_ext_opts.use_hop_opts) {
        std::cerr << "--stop hop requires --hop to be set.\n";
        close(send_sock);
        return 1;
    }
    if (config.ipv6_ext_opts.stop_mode == StopMode::ROUTE && !config.ipv6_ext_opts.use_route_hdr) {
        std::cerr << "--stop route requires --route to be set.\n";
        close(send_sock);
        return 1;
    }
    if (config.ipv6_ext_opts.stop_mode == StopMode::DEST) {
        if (!config.ipv6_ext_opts.use_dest_opts) {
            std::cerr << "--stop dest requires --dest to be set.\n";
            close(send_sock);
            return 1;
        }
        uint32_t dest_occurrences = 1;
        if (config.ipv6_ext_opts.chain_mode == ChainMode::DUP &&
            config.ipv6_ext_opts.chain_dup_target == IPPROTO_DSTOPTS) {
            dest_occurrences = config.ipv6_ext_opts.chain_dup_count;
        }
        if (config.ipv6_ext_opts.stop_dest_n > dest_occurrences) {
            std::cerr << "--stop dest:" << config.ipv6_ext_opts.stop_dest_n
                       << " requested but only " << dest_occurrences
                       << " Destination Options header(s) will be sent "
                          "(use --chain dup:dest:N to add more).\n";
            close(send_sock);
            return 1;
        }
    }
    
    int send_sock6 = -1;
    if (have_ipv6_target) {
        send_sock6 = socket(AF_INET6, SOCK_RAW, IPPROTO_RAW);
        if (send_sock6 < 0) {
            std::cerr << "IPv6 socket creation failed: " << strerror(errno)
                      << " — IPv6 targets in this run will fail to send.\n";
        } else if (setsockopt(send_sock6, SOL_SOCKET, SO_REUSEPORT,
                               &reuseport, sizeof(reuseport)) < 0) {
            std::cerr << "Failed to set SO_REUSEPORT on IPv6 socket: "
                      << strerror(errno) << " — closing it; IPv6 targets "
                         "in this run will fail to send.\n";
            close(send_sock6);
            send_sock6 = -1;
        } else if (!bind_socket_to_iface(send_sock6)) {
            std::cerr << "--interface " << g_bind_iface
                      << ": SO_BINDTODEVICE failed on IPv6 send socket: "
                      << strerror(errno) << " — IPv6 targets will fail to send.\n";
            close(send_sock6);
            send_sock6 = -1;
        } else if (setsockopt(send_sock6, IPPROTO_IPV6, IPV6_HDRINCL,
                               &one, sizeof(one)) < 0) {
            std::cerr << "Failed to set IPV6_HDRINCL on IPv6 socket: "
                      << strerror(errno) << " — closing it; IPv6 targets "
                         "in this run will fail to send.\n";
            close(send_sock6);
            send_sock6 = -1;
        } else {
            track_raw_socket(send_sock6);
        }
    }
    auto close_send_sockets = [&]() {
        if (send_sock >= 0) {
            untrack_raw_socket(send_sock);
            close(send_sock);
            send_sock = -1;
        }
        if (send_sock6 >= 0) {
            untrack_raw_socket(send_sock6);
            close(send_sock6);
            send_sock6 = -1;
        }
    };
    std::unordered_map<uint32_t, std::string> sn_mac_cache;
    std::unordered_map<std::string, std::string> sn_mac_cache6;
    if (config.sn_scan || config.sn6_scan) {
        size_t down_hosts = 0;
        std::vector<std::string> alive = perform_sn_discovery(ips, config.interface, down_hosts, sn_mac_cache, config.eth_opts, &sn_mac_cache6);

        if (!config.scan_type_specified) {
            if (config.print_grepable) {
                 print_grepable_output(config.target_spec_display, alive, config.use_trial_api);
            }
            close_send_sockets();
            return 0;
        }
        ips = std::move(alive);
        if (ips.empty()) {
            close_send_sockets();
            return 1;
        }
    }
    
    auto run_traceroute_for_targets = [&]() {
        TracerouteOptions topts;
        topts.max_hops       = config.traceroute_max_hops;
        topts.probes_per_hop = config.traceroute_probes;
        topts.timeout_ms     = config.traceroute_timeout_ms;
        topts.resolve_dns    = !config.traceroute_no_dns;
        topts.resolve_geoip  = !config.traceroute_no_geo;
        topts.interface      = config.interface;

        for (const auto& ip : ips) {
	    if (terminate_flag) break;
	    struct in6_addr target_addr6{};
	    const bool target_is_v6 = (::inet_pton(AF_INET6, ip.c_str(), &target_addr6) == 1);
	    auto hops = target_is_v6 ? run_traceroute6(ip, topts) : run_traceroute(ip, topts);
	    print_traceroute_results(ip, hops, topts.max_hops);
	}
    };

    if (config.traceroute) {
        const bool has_scan_flag = config.scan_type_specified;
        const bool has_pn_or_p   = config.skip_ping || !config.port_spec.empty();

        if (!has_scan_flag && has_pn_or_p) {
            std::cerr << color::red << "Error: " << color::reset
                       << "-Pn and -p are not valid together with --traceroute on its own.\n"
                       << "  Use " << color::yellow << "--traceroute" << color::reset
                       << " alone to trace only, or add a scan flag (e.g. "
                       << color::yellow << "-sS" << color::reset
                       << ") to run a scan and a traceroute together.\n";
            close_send_sockets();
            return 1;
        }

        if (!has_scan_flag) {
            run_traceroute_for_targets();
            close_send_sockets();
            return 0;
        }
    }

    if (!config.skip_ping) {
        uint32_t ping_local_ip  = 0;
        uint32_t ping_netmask   = 0;
        bool     ping_subnet_ok = false;
        if (!ips.empty()) {
            ping_local_ip = get_local_ip(ips[0].c_str());
            if (ping_local_ip != 0) {
                std::string iface = autodetect_interface(ping_local_ip);
                int tmp_sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
                if (tmp_sock >= 0) {
                    uint8_t lip[4], mask[4];
                    memcpy(lip, &ping_local_ip, 4);
                    if (get_interface_ip_and_netmask(tmp_sock, iface.c_str(), lip, mask)) {
                        memcpy(&ping_netmask, mask, 4);
                        ping_subnet_ok = true;
                    }
                    close(tmp_sock);
                }
            }
        }

        std::vector<std::string> external_ips;
        std::vector<size_t>      external_indices;
        for (size_t i = 0; i < ips.size(); ++i) {
            in_addr a{};
            if (inet_pton(AF_INET, ips[i].c_str(), &a) != 1) continue;
            uint32_t tip = a.s_addr;
            bool internal = ping_subnet_ok &&
                            is_same_subnet(tip, ping_local_ip, ping_netmask);
            if (!internal) {
                external_ips.push_back(ips[i]);
                external_indices.push_back(i);
            }
        }

        if (!external_ips.empty()) {
            auto ping_results = icmp_ping_sweep(external_ips, 1200);

            std::vector<std::string> surviving_ips;
            surviving_ips.reserve(ips.size());

            std::unordered_set<size_t> external_set(
                external_indices.begin(), external_indices.end());

            std::vector<bool> keep(ips.size(), true);
            
            for (size_t pi = 0; pi < ping_results.size(); ++pi) {
                const auto& pr  = ping_results[pi];
                size_t      idx = external_indices[pi];
                switch (pr.state) {
                    case IcmpHostState::Alive:
                        break;
                    case IcmpHostState::Dead:
		        std::cout << "[ping] " << pr.ip
			          << " appears down (ICMP type 3 code 1: host unreachable) — skipping\n";
		        keep[idx] = false;
		        total_down_hosts++;
		        break;

		    case IcmpHostState::NoResponse:
		        std::cout << "[ping] " << pr.ip
			          << " no response (timeout — ICMP blocked or host down use -Pn) — skipping\n";
		        keep[idx] = false;
		        total_down_hosts++;
		        break;
                    case IcmpHostState::NetUnreachable:
                        std::cout << "[ping] " << pr.ip
                                  << " network unreachable"
                                     " (ICMP type 3 code 0: net unreachable)"
                                     " — skipping\n";
                        keep[idx] = false;
                        total_down_hosts++;
                        break;
                    case IcmpHostState::NetAdminProhibited:
                        std::cout << "[ping] " << pr.ip
                                  << " network admin prohibited"
                                     " (ICMP type 3 code 9:"
                                     " ACL/router policy blocks subnet)"
                                     " — scanning anyway\n";
                        break;
                    case IcmpHostState::HostAdminProhibited:
                        std::cout << "[ping] " << pr.ip
                                  << " host admin prohibited"
                                     " (ICMP type 3 code 10:"
                                     " host firewall/ACL denies this IP)"
                                     " — scanning anyway\n";
                        break;
                    case IcmpHostState::CommAdminProhibited:
                        std::cout << "[ping] " << pr.ip
                                  << " communication admin prohibited"
                                     " (ICMP type 3 code 13:"
                                     " iptables REJECT / firewall policy)"
                                     " — scanning anyway\n";
                        break;
                }
            }

            std::vector<std::string> new_ips;
            new_ips.reserve(ips.size());
            for (size_t i = 0; i < ips.size(); ++i) {
                if (keep[i]) new_ips.push_back(ips[i]);
            }
            ips = std::move(new_ips);

            if (ips.empty()) {
                close_send_sockets();
                return 1;
            }
        }
    }

    constexpr size_t TARGETS_PER_QUEUE = 1000;  

    if (!config.jitter_config.enabled) {
        std::string default_iface,  default_gw;
        std::string default_iface6, default_gw6;
        bool have_default_v4 = get_default_route(AF_INET,  default_iface,  default_gw);
        bool have_default_v6 = get_default_route(AF_INET6, default_iface6, default_gw6);

        bool targets_gateway = std::any_of(ips.begin(), ips.end(), [&](const std::string& ip) {
            return (have_default_v4 && ip == default_gw) ||
                   (have_default_v6 && ip == default_gw6);
        });

        if (any_routed_internal_tunnel) {
            config.jitter_config.enabled     = true;
            config.jitter_config.random_mode = false;
            config.jitter_config.delay_us    = 600;  
        } else if (targets_gateway) {
            config.jitter_config.enabled     = true;
            config.jitter_config.random_mode = false;
            config.jitter_config.delay_us    = 500;
        }
    }
    if (config.deadline_enabled && !discovery_only_run) {
        DeadlineConfig dl;
        dl.enabled       = true;
        dl.duration_us   = config.deadline_us;
        dl.tail_us       = DeadlinePacer::default_tail_us(config.deadline_us);
        dl.start         = total_scan_start;
        dl.total_probes  = static_cast<uint64_t>(ips.size()) * ports.size();
        const size_t bsz = std::max<size_t>(1, config.main_batch_size);
        dl.total_batches = static_cast<uint64_t>(ips.size()) * ((ports.size() + bsz - 1) / bsz);
        const uint64_t groups = (ips.size() + TARGETS_PER_QUEUE - 1) / TARGETS_PER_QUEUE;
        dl.group_pauses   = groups > 0 ? groups - 1 : 0;
        dl.group_pause_us = 5'000'000ULL;

        const double reserve_us = static_cast<double>(DeadlinePacer::safety_us(config.deadline_us))
                                + static_cast<double>(dl.tail_us)
                                + static_cast<double>(dl.group_pauses) * static_cast<double>(dl.group_pause_us);
        const double usable_s = std::max(1e-3, (static_cast<double>(config.deadline_us) - reserve_us) / 1e6);
        const double r_req    = static_cast<double>(dl.total_probes) / usable_s;
        const RateConfig& rc0 = config.rate_config;
        const double r_ref = (rc0.enabled && rc0.window_us > 0 && rc0.max_packets > 0)
            ? static_cast<double>(rc0.max_packets) * 1e6 / static_cast<double>(rc0.window_us) : 0.0;
        const double pace = (r_ref > 0.0) ? std::min(1.0, r_req / r_ref) : 1.0;
        const double knob = std::min(1.0, pace * (1.0 + DEADLINE_HEADROOM_PCT / 100.0));
        dl.pace_pct = pace * 100.0;
        dl.target_pps    = r_req;
        dl.ref_pps       = r_ref;
        dl.retry_aware   = config.deadline_retry_aware;
        if (knob < 1.0) {
            RateConfig& rc = config.rate_config;
            if (rc.enabled && rc.window_us > 0 && rc.max_packets > 0) {
                const double mx = static_cast<double>(rc.max_packets) * knob;
                const double mn = static_cast<double>(rc.min_packets) * knob;
                if (mx < 1.0) {
                    rc.window_us   = static_cast<uint64_t>(static_cast<double>(rc.window_us) / mx);
                    rc.max_packets = 1;
                    rc.min_packets = 1;
                } else {
                    rc.max_packets = static_cast<uint32_t>(std::llround(mx));
                    rc.min_packets = std::clamp<uint32_t>(static_cast<uint32_t>(std::llround(mn)), 1u, rc.max_packets);
                }
            }
            JitterConfig& jc = config.jitter_config;
            if (jc.enabled && !jc.random_mode && jc.delay_us > 0)
                jc.delay_us = static_cast<uint64_t>(static_cast<double>(jc.delay_us) / knob);
            BatchDelayConfig& bd = config.batch_delay_config;
            if (bd.enabled) {
                const uint64_t cap = static_cast<uint64_t>(
                    static_cast<double>(config.deadline_us) * DEADLINE_BATCHDELAY_CAP_PCT / 100.0);
                auto grow = [&](uint64_t v) -> uint64_t {
                    const uint64_t g = std::min<uint64_t>(cap, static_cast<uint64_t>(static_cast<double>(v) / knob));
                    return std::max<uint64_t>(v, g);
                };
                bd.delay_us = grow(bd.delay_us);
                bd.min_us   = grow(bd.min_us);
                bd.max_us   = grow(bd.max_us);
            }
            BandwidthConfig& bw = config.bandwidth_config;
            if (bw.enabled) {
                bw.total_bytes_max = std::max<uint64_t>(1, static_cast<uint64_t>(
                    std::llround(static_cast<double>(bw.total_bytes_max) * knob)));
                bw.total_bytes_min = std::clamp<uint64_t>(static_cast<uint64_t>(
                    std::llround(static_cast<double>(bw.total_bytes_min) * knob)), 1ULL, bw.total_bytes_max);
            }
        }
        global_deadline_pacer().configure(dl);
    }

    std::vector<RecPross> all_results(ips.size());
    const size_t total_targets = ips.size();
    size_t batch_start = 0;
    while (batch_start < total_targets && !terminate_flag) {
        size_t batch_end = std::min(batch_start + TARGETS_PER_QUEUE, total_targets);
        std::vector<std::string> batch_ips(
            ips.begin() + batch_start, ips.begin() + batch_end);

        std::vector<std::string> batch_hostnames;
        batch_hostnames.reserve(batch_ips.size());
        for (const auto& bip : batch_ips) {
            auto host_it = ip_to_domain_map.find(bip);
            batch_hostnames.push_back(
                host_it != ip_to_domain_map.end() ? host_it->second : std::string());
        }

        std::vector<RecPross> batch_results(batch_ips.size());
        const size_t batch_probe_volume = batch_ips.size() * ports.size();

        const bool rate_is_predictable =
            !(config.rate_config.enabled && config.rate_config.dynamic_mode);
        const bool batch_delay_is_predictable =
            !(config.batch_delay_config.enabled && config.batch_delay_config.dynamic_mode);
        const bool deadline_on = global_deadline_pacer().active();
        const bool pacing_is_predictable =
            rate_is_predictable && batch_delay_is_predictable;

        constexpr double SQPOLL_MIN_DURATION_MS = 8000.0;     
        const size_t SQPOLL_FALLBACK_VOLUME = g_cong_tune.sqpoll_threshold; 

        double estimated_duration_ms = estimate_scan_duration_ms(
            batch_probe_volume, config.rate_config, config.jitter_config,
            config.batch_delay_config, config.initial_rtt_ms);

        const bool enable_sqpoll = config.force_sqpoll || (
            !deadline_on && (
                pacing_is_predictable
                    ? estimated_duration_ms >= SQPOLL_MIN_DURATION_MS
                    : batch_probe_volume    >= SQPOLL_FALLBACK_VOLUME)
        );

        {
            uint16_t udp6_lo = 32768, udp6_hi = 60999;
            auto widen = [&](uint16_t p) {
                if (p == 0) return;
                udp6_lo = std::min(udp6_lo, p);
                udp6_hi = std::max(udp6_hi, p);
            };
            widen(config.base_source_port);
            for (int s = 0; s < 6; ++s) {
                if (config.sport_range_cfg.stage_is_range[s]) {
                    widen(config.sport_range_cfg.stage_min[s]);
                    widen(config.sport_range_cfg.stage_max[s]);
                }
                if (config.gsport_cfg.stage_is_set[s]) widen(config.gsport_cfg.stage_port[s]);
            }
            std::unique_ptr<GlobalRecvCtx> g_recv_ctx = init_global_recv_ctx(
                batch_ips, config.rcv_uring_depth, config.user_rcvbuf_size,
                enable_sqpoll, udp6_lo, udp6_hi);
            GlobalRecvCtx* g_recv = g_recv_ctx.get();
            if (!g_recv || !g_recv->valid) {
                std::cerr << "[main] Failed to init global recv context for batch "
                          << batch_start << "–" << batch_end << " — skipping\n";
                batch_start = batch_end;
                continue;
            }

            const int recv_wq_fd = g_recv->sqpoll_active ? g_recv->ring.ring_fd : -1;
            std::unique_ptr<GlobalSendCtx> g_send_ctx = init_global_send_ctx(
                send_sock, config.send_uring_depth, ports.size(), enable_sqpoll, send_sock6,
                recv_wq_fd);
            GlobalSendCtx* g_send = g_send_ctx.get();
            if (!g_send || !g_send->valid) {
                std::cerr << "[main] Failed to init global send context for batch "
                          << batch_start << "–" << batch_end << " — skipping\n";
                batch_start = batch_end;
                continue;
            }
            if (config.debug_packet || enable_sqpoll) {
                auto ring_state = [](bool active) {
                    return active ? (color::green + "active" + color::reset)
                                  : (color::red + "inactive" + color::reset);
                };
                std::cerr << "[main] SQPOLL: requested=" << (enable_sqpoll ? "yes" : "no")
                          << ", TX ring " << ring_state(g_send->sqpoll_active)
                          << ", RX ring " << ring_state(g_recv->sqpoll_active) << "\n";
            }

            if (total_targets > TARGETS_PER_QUEUE) {
                std::cout << "[batch] Scanning targets "
                          << (batch_start + 1) << "–" << batch_end
                          << " of " << total_targets << "\n";
            }

            TcpBuildOptions opts;
            opts.use_ip_tos              = config.use_ip_tos;
            opts.custom_ip_tos_byte      = config.custom_ip_tos;
            opts.use_manual_tcp_checksum = config.use_manual_tcp_checksum;
            opts.manual_tcp_checksum     = config.manual_tcp_checksum;
            opts.window_scale            = config.window_scale;
            opts.mss_value               = config.mss_value;
            opts.timestamp_val           = config.timestamp_val;
            opts.use_custom_tsval        = config.use_custom_tsval;
            opts.timestamp_ecr_custom    = config.timestamp_ecr_custom;
            opts.nops_count              = config.nops_count;
            opts.sack_permitted          = config.sack_permitted;
            opts.custom_data             = config.custom_data;
            opts.data_length             = config.data_length;
            opts.use_custom_data         = config.use_custom_data;
            opts.generate_random_data    = config.generate_random_data;
            opts.use_badsum              = config.use_badsum;
            opts.custom_badsum_value     = config.custom_badsum_value;
            opts.badsum_value_set        = config.badsum_value_set;
            opts.use_partial_badsum      = config.use_partial_badsum;
            opts.partial_badsum_type     = config.partial_badsum_type;
            opts.use_tfo_cookie          = config.use_tfo_cookie;
            opts.tfo_cookie_as_hex       = config.tfo_cookie_as_hex;
            opts.tfo_cookie_random       = config.tfo_cookie_random;
            opts.tfo_cookie_str          = config.tfo_cookie_str;
            opts.tfo_cookie_num          = config.tfo_cookie_num;
            opts.tfo_cookie_length       = config.tfo_cookie_length;
            opts.use_fragmentation       = config.use_fragmentation;
            opts.frag_size               = config.frag_offset_size;
            opts.mtu_size                = config.mtu_size;
            opts.packet_length_config    = config.packet_length_config;
            opts.use_tcp_mptcp              = config.use_tcp_mptcp;
            opts.use_tcp_ao                 = config.use_tcp_ao;
            opts.tcp_ao_keyid               = config.tcp_ao_keyid;
            opts.tcp_ao_rnextkeyid          = config.tcp_ao_rnextkeyid;
            opts.tcp_ao_mac_len             = config.tcp_ao_mac_len;
            opts.use_ip_router_alert        = config.use_ip_router_alert;
            opts.use_ip_security            = config.use_ip_security;
            opts.ip_security_classification = config.ip_security_classification;
            opts.ipv6_ext_opts = config.ipv6_ext_opts;
            VersionDetectOptions sv_opts_from_config;
            sv_opts_from_config.timeout_sec         = config.sv_read_timeout_sec;
            sv_opts_from_config.connect_timeout_sec = config.sv_connect_timeout_sec;
            sv_opts_from_config.intensity           = config.sv_intensity;
            sv_opts_from_config.udp                 = config.sv_udp;
            sv_opts_from_config.force_raw           = config.sv_force_raw;
            sv_opts_from_config.force_http          = config.sv_force_http;
            sv_opts_from_config.force_https         = config.sv_force_https;
            sv_opts_from_config.tls_verify          = config.sv_tls_verify;
            sv_opts_from_config.verbose             = config.sv_verbose;
            sv_opts_from_config.save_file           = config.sv_save_file;
            sv_opts_from_config.tls_ca_file         = config.sv_tls_ca_file;
            sv_opts_from_config.tls_ca_path         = config.sv_tls_ca_path;
            sv_opts_from_config.tls_cert            = config.sv_tls_cert;
            sv_opts_from_config.tls_key             = config.sv_tls_key;
            sv_opts_from_config.tls_sni             = config.sv_tls_sni;
            sv_opts_from_config.host_override       = config.sv_host_override;

            thread_worker(batch_ips, batch_hostnames, ports, pool, send_sock,
                 batch_results, config.main_batch_size, config.seq_num, config.win_size,
                 config.print_individual_closed_filtered, config.print_filtered_if_few, config.fast_scan,
                 total_down_hosts, config.scan_type, config.custom_ttl, config.custom_dscp, config.custom_ip_flags,
                 config.ip_id_mode, config.fixed_ip_id,
                 opts,
                 config.user_rcvbuf_size, config.source_ip,
                 config.send_uring_depth, config.rcv_uring_depth,
                 config.base_source_port, config.debug_packet,
                 config.debug_rtt, config.debug_wsn, config.debug_ttl, config.debug_demux, config.debug_strack, config.debug_send,
                 config.frag_out_of_order, config.frag_overlap, config.frag_overlap_bytes, config.frag_zof,
                 config.sport_range_cfg, config.gsport_cfg, config.initial_rtt_ms,
                 config.port_timeout_min_ms, config.port_timeout_max_ms,
                 config.rate_config, config.jitter_config, config.batch_delay_config,
                 config.bandwidth_config,
                 false, g_recv, g_send, config.interface, config.eth_opts,sn_mac_cache,config.enable_version_detection && version_probes_loaded, &vprobes,sv_opts_from_config);
        }  
        for (size_t j = 0; j < batch_results.size(); ++j) {
            all_results[batch_start + j] = std::move(batch_results[j]);
        }

        batch_start = batch_end;
        if (batch_start < total_targets && !terminate_flag) {
            std::cout << "[batch] Waiting 5 seconds before next batch...\n";
            std::this_thread::sleep_for(std::chrono::seconds(5));
            global_deadline_pacer().note_pause();
        }
    }
    emergency_cleanup();
    ndp_release_pins();
    auto total_scan_end = std::chrono::steady_clock::now();
    auto total_duration = total_scan_end - total_scan_start;

    double total_elapsed_ms = std::chrono::duration_cast<std::chrono::microseconds>(
        total_duration).count() / 1000.0;

    struct rusage ru_total_end{};
    getrusage(RUSAGE_SELF, &ru_total_end);
    double total_cpu_seconds =
        (ru_total_end.ru_utime.tv_sec  - ru_total_start.ru_utime.tv_sec)  +
        (ru_total_end.ru_utime.tv_usec - ru_total_start.ru_utime.tv_usec) / 1e6 +
        (ru_total_end.ru_stime.tv_sec  - ru_total_start.ru_stime.tv_sec)  +
        (ru_total_end.ru_stime.tv_usec - ru_total_start.ru_stime.tv_usec) / 1e6;

    std::cout << "\n";
    if (ips.size() > 1 || !g_eliminated_targets.empty()) {
    
        if (total_elapsed_ms < 1.0) {
            double total_elapsed_us = total_elapsed_ms * 1000;
            std::cout << "Overall scan completed in " << std::fixed << std::setprecision(1) 
                      << total_elapsed_us << " microseconds\n";
        } else if (total_elapsed_ms < 1000.0) {
            std::cout << "Overall scan completed in " << std::fixed << std::setprecision(2) 
                      << total_elapsed_ms << " milliseconds\n";
        } else {
            double total_elapsed_seconds = total_elapsed_ms / 1000.0;
            std::cout << "Overall scan completed in " << std::fixed << std::setprecision(2) 
                      << total_elapsed_seconds << " seconds\n";
        }
        for (const auto& [eliminated_target, eliminated_ip] : g_eliminated_targets) {
            std::cout << "Eliminated : " << sanitize_echo(eliminated_target)
                      << " (duplicate ip [" << eliminated_ip << "])\n";
        }
        std::cout << "CPU time used: " << std::fixed << std::setprecision(3)
                  << total_cpu_seconds << " seconds (user+sys)\n";
    
    }
    if (config.debug_timing) {
        auto fmt_us = [](uint64_t us) -> std::string {
            std::ostringstream o; o << std::fixed << std::setprecision(2);
            if      (us >= 3600000000ULL) o << us / 3.6e9 << "h";
            else if (us >=   60000000ULL) o << us / 6e7   << "m";
            else if (us >=    1000000ULL) o << us / 1e6   << "s";
            else if (us >=       1000ULL) o << us / 1e3   << "ms";
            else                          o << us         << "us";
            return o.str();
        };
        const DeadlineStats st = global_deadline_pacer().stats();
        std::cout << "\n---- Timing Report ----\n";
        if (st.enabled) {
            const double dev = st.duration_us
                ? (static_cast<double>(st.elapsed_us) - st.duration_us) * 100.0 / st.duration_us : 0.0;
            std::cout << "T target           : " << fmt_us(st.duration_us) << "\n"
                      << "Actual elapsed     : " << fmt_us(st.elapsed_us)
                      << " (" << std::showpos << std::setprecision(1) << dev << "%" << std::noshowpos << ")\n"
                      << "Pace               : " << std::fixed << std::setprecision(2) << st.pace_pct
                      << "% of default rate ceiling (settings scaled by this %, +"
                      << DEADLINE_HEADROOM_PCT << "% headroom)\n"
                      << "Required rate      : " << std::setprecision(1) << st.target_pps
                      << " probes/s (nominal ceiling " << st.ref_pps
                      << " probes/s; the real default is uncapped until congestion)\n"
                      << "Retry tail         : " << fmt_us(st.retry_tail_us)
                      << (st.retry_tail_us ? "" : " (--deadline-retry off)") << "\n"
                      << std::setprecision(2)
                      << "Tail (probe->end)  : " << fmt_us(st.tail_us)
                      << " (measured drain " << fmt_us(static_cast<uint64_t>(st.drain_us)) << ")\n"
                      << "Effective rate     : " << std::setprecision(0)
                      << (st.elapsed_us ? st.scheduled * 1e6 / st.elapsed_us : 0.0) << " probes/s"
                      << std::setprecision(2) << "\n"
                      << "Probes paced       : " << st.scheduled << " / " << st.total_probes
                      << " (delayed " << st.delayed << ", credited " << st.credited
                      << ", unpaced " << st.unpaced << ")\n"
                      << "Gap avg/min/max    : " << fmt_us(static_cast<uint64_t>(st.avg_gap_us))
                      << " / " << fmt_us(st.min_gap_us) << " / " << fmt_us(st.max_gap_us) << "\n"
                      << "Batch stall        : " << fmt_us(static_cast<uint64_t>(st.overhead_us))
                      << " per boundary (" << st.boundaries << " measured)\n";
        } else {
            std::cout << "T                  : not set (default speed)\n";
        }
        const auto& rc = config.rate_config;
        std::cout << "Rate               : ";
        if (!rc.enabled) std::cout << "off\n";
        else if (rc.dynamic_mode) std::cout << "adaptive, window " << fmt_us(rc.window_us) << ", "
                                            << rc.min_packets << "-" << rc.max_packets << " pkts\n";
        else std::cout << "window " << fmt_us(rc.window_us) << ", " << rc.min_packets << "-"
                       << rc.max_packets << " pkts\n";
        const auto& jc = config.jitter_config;
        std::cout << "Jitter             : ";
        if (!jc.enabled) std::cout << "off\n";
        else if (jc.random_mode) std::cout << (st.enabled ? "random, 0-50% of the pacing gap per probe"
                                                           : "random 0.9ms-7ms per probe") << "\n";
        else std::cout << "fixed " << fmt_us(jc.delay_us) << " per probe\n";
        const auto& bd = config.batch_delay_config;
        std::cout << "Batch-delay        : ";
        if (!bd.enabled) std::cout << "off\n";
        else if (bd.dynamic_mode) std::cout << "adaptive " << fmt_us(bd.min_us) << "-" << fmt_us(bd.max_us) << "\n";
        else if (bd.random_mode || bd.range_mode) std::cout << "range " << fmt_us(bd.min_us) << "-" << fmt_us(bd.max_us) << "\n";
        else std::cout << "fixed " << fmt_us(bd.delay_us) << "\n";
        const auto& bw = config.bandwidth_config;
        std::cout << "Bandwidth          : ";
        if (!bw.enabled) std::cout << "off\n";
        else std::cout << bw.total_bytes_min << "-" << bw.total_bytes_max << " bytes per " << fmt_us(bw.window_us) << "\n";
        std::cout << "Total wall time    : " << std::fixed << std::setprecision(2)
                  << total_elapsed_ms / 1000.0 << "s\n";
    }
    if (config.dualstack) {          
        lan::dualstack_report(ips, all_results, sn_mac_cache, sn_mac_cache6, ports,
                              terminate_flag.load());
    }
    if (!config.output_file.empty()) {
        save_scan_results(all_results, config.output_file, teeOut.str() + teeErr.str());
    }
    std::cout.rdbuf(teeOut_orig);
    std::cerr.rdbuf(teeErr_orig);

    if (terminate_flag) {
        std::cout << "\nScan interrupted by user.\n";
    }

    if (config.use_shodan_enum && !ips.empty() && !terminate_flag) {
        std::cout << "\n" << std::string(60, '-') << std::endl;
        std::cout << "SHODAN INTERNETDB ENUMERATION" << std::endl;
        std::cout << std::string(60, '-') << std::endl;
        std::set<std::string> unique_ips(ips.begin(), ips.end());
        int ip_count = 1;
        int total_ips = unique_ips.size();
        for (const auto& ip : unique_ips) {
            if (terminate_flag) {
                std::cout << "\nShodan enumeration interrupted by user.\n";
                break;
            }

            std::cout << "\n[" << ip_count << "/" << total_ips << "] ";
            std::cout.flush();
        
            std::string shodan_data = fetch_shodan_info(ip);
        
            if (!shodan_data.empty()) {
                display_shodan_info(shodan_data, ip);
            } else {
                std::cout << "No data for " << ip << std::endl;
            }
        
            ip_count++;
            if (ip_count <= total_ips && !terminate_flag) {
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
            }
        }
    }
    int total_down_hosts_count = total_down_hosts.load();
    if (total_down_hosts_count > 0) {
        print_output(PrintOutputType::DOWN_HOSTS_SUMMARY, "", 0, "", "", "",
                     0, 0, total_down_hosts_count, 0, 0, ips.size(), 
                     "", "", 0.0, "", false, true);
    }

    if (config.print_grepable) {
        std::cout << "\n";
        print_grepable_output(config.target_spec_display, ips, config.use_trial_api);
    }

    if (config.traceroute && config.scan_type_specified) {
        run_traceroute_for_targets();
    }
    
    if (config.dns_enum_enabled && config.scan_type_specified) {
        run_dns_enum_step();
    }
    if (config.ssl_enum_enabled && config.scan_type_specified) {
        run_ssl_enum_step();
    }

    return 0;
}
