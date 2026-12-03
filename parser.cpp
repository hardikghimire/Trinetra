#include "parser.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iomanip>
#include <iostream>
#include <limits>
#include <net/if.h>
#include <sstream>
#include <stdexcept>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>

std::string sanitize_echo(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out += (c < 0x20 || c == 0x7F) ? '?' : static_cast<char>(c);
    }
    return out;
}

bool decode_data_arg(const std::string& in, std::string& out, std::string& err) {
    out.clear();
    auto hv = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    if (in.size() >= 2 && in[0] == '0' && (in[1] == 'x' || in[1] == 'X')) {
        const size_t n = in.size() - 2;
        if (n == 0)     { err = "no hex digits after 0x"; return false; }
        if (n % 2 != 0) { err = "hex data needs an even number of digits"; return false; }
        out.reserve(n / 2);
        for (size_t i = 2; i < in.size(); i += 2) {
            const int hi = hv(in[i]), lo = hv(in[i + 1]);
            if (hi < 0 || lo < 0) { err = "invalid hex digit near position " + std::to_string(i); return false; }
            out.push_back(static_cast<char>((hi << 4) | lo));
        }
        return true;
    }
    for (size_t i = 0; i < in.size(); ++i) {
        const char c = in[i];
        if (c != '\\') { out.push_back(c); continue; }
        if (++i >= in.size()) { err = "dangling backslash at end of data"; return false; }
        switch (in[i]) {
            case 'n':  out.push_back('\n'); break;
            case 'r':  out.push_back('\r'); break;
            case 't':  out.push_back('\t'); break;
            case '0':  out.push_back('\0'); break;
            case '\\': out.push_back('\\'); break;
            case 'x': {
                if (i + 2 >= in.size()) { err = "\\x needs two hex digits"; return false; }
                const int hi = hv(in[i + 1]), lo = hv(in[i + 2]);
                if (hi < 0 || lo < 0)   { err = "invalid \\x escape (needs two hex digits)"; return false; }
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                break;
            }
            default:
                err = std::string("unknown escape \\") + in[i];
                return false;
        }
    }
    return true;
}

bool parse_sport_range_config(const std::string& arg, SportRangeConfig& out) {
    auto parse_one_range = [](const std::string& s, uint16_t& lo, uint16_t& hi) -> bool {
        size_t dash = s.find('-');
        if (dash == std::string::npos || dash == 0 || dash == s.size() - 1) {
            std::cerr << "--sport-range: range must be MIN-MAX (e.g. 2222-3333)\n";
            return false;
        }
        long lo_v, hi_v;
        try {
            lo_v = std::stol(s.substr(0, dash));
            hi_v = std::stol(s.substr(dash + 1));
        } catch (const std::exception&) {
            std::cerr << "--sport-range: invalid numeric value in '" << s << "'\n";
            return false;
        }
        if (lo_v < 1 || lo_v > 65535 || hi_v < 1 || hi_v > 65535) {
            std::cerr << "--sport-range: ports must be 1-65535\n";
            return false;
        }
        if (lo_v >= hi_v) {
            std::cerr << "--sport-range: min must be smaller than max (got "
                       << lo_v << "-" << hi_v << ")\n";
            return false;
        }
        lo = static_cast<uint16_t>(lo_v);
        hi = static_cast<uint16_t>(hi_v);
        return true;
    };

    if (arg.find(':') == std::string::npos) {
        uint16_t lo, hi;
        if (!parse_one_range(arg, lo, hi)) return false;
        for (int i = 0; i < 6; ++i) {
            out.stage_is_range[i] = true;
            out.stage_min[i] = lo;
            out.stage_max[i] = hi;
        }
        return true;
    }

    bool seen[6] = {false, false, false, false, false, false};
    size_t pos = 0;
    while (pos <= arg.size()) {
        size_t comma = arg.find(',', pos);
        std::string token = arg.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
        pos = (comma == std::string::npos) ? arg.size() + 1 : comma + 1;

        size_t colon = token.find(':');
        if (colon == std::string::npos || colon == 0 || colon == token.size() - 1) {
            std::cerr << "--sport-range: use format N:MIN-MAX (N=0-5), e.g. 0:2222-3333\n";
            return false;
        }
        int stage_num;
        try {
            stage_num = std::stoi(token.substr(0, colon));
        } catch (const std::exception&) {
            std::cerr << "--sport-range: invalid attempt number '" << token.substr(0, colon) << "'\n";
            return false;
        }
        if (stage_num < 0 || stage_num > 5) {
            std::cerr << "--sport-range: attempt number must be 0-5 (0=initial, 1-5=retries)\n";
            return false;
        }
        int idx = stage_num;
        if (seen[idx]) {
            std::cerr << "--sport-range: attempt " << stage_num << " specified more than once\n";
            return false;
        }
        seen[idx] = true;

        uint16_t lo, hi;
        if (!parse_one_range(token.substr(colon + 1), lo, hi)) return false;
        out.stage_is_range[idx] = true;
        out.stage_min[idx] = lo;
        out.stage_max[idx] = hi;
    }
    return true;
}

bool parse_gsport_config(const std::string& arg, GsportConfig& out) {
    auto parse_one_port = [](const std::string& s, uint16_t& port) -> bool {
        if (s.find('-') != std::string::npos) {
            std::cerr << "-g: expected a single port number, not a range (got '"
                       << s << "')\n";
            return false;
        }
        long v;
        try {
            size_t consumed = 0;
            v = std::stol(s, &consumed);
            if (consumed != s.size()) throw std::invalid_argument("trailing characters");
        } catch (const std::exception&) {
            std::cerr << "-g: invalid port number '" << s << "'\n";
            return false;
        }
        if (v < 1 || v > 65535) {
            std::cerr << "-g: port must be 1-65535 (got " << v << ")\n";
            return false;
        }
        port = static_cast<uint16_t>(v);
        return true;
    };

    if (arg.find(':') == std::string::npos) {
        uint16_t port;
        if (!parse_one_port(arg, port)) return false;
        out.stage_is_set[0] = true;
        out.stage_port[0]   = port;
        return true;
    }

    bool seen[6] = {false, false, false, false, false, false};
    size_t pos = 0;
    while (pos <= arg.size()) {
        size_t comma = arg.find(',', pos);
        std::string token = arg.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
        pos = (comma == std::string::npos) ? arg.size() + 1 : comma + 1;

        size_t colon = token.find(':');
        if (colon == std::string::npos || colon == 0 || colon == token.size() - 1) {
            std::cerr << "-g: use format N:PORT (N=0-5), e.g. 0:443\n";
            return false;
        }
        int stage_num;
        try {
            stage_num = std::stoi(token.substr(0, colon));
        } catch (const std::exception&) {
            std::cerr << "-g: invalid attempt number '" << token.substr(0, colon) << "'\n";
            return false;
        }
        if (stage_num < 0 || stage_num > 5) {
            std::cerr << "-g: attempt number must be 0-5 (0=initial, 1-5=retries)\n";
            return false;
        }
        if (seen[stage_num]) {
            std::cerr << "-g: attempt " << stage_num << " specified more than once\n";
            return false;
        }
        seen[stage_num] = true;

        uint16_t port;
        if (!parse_one_port(token.substr(colon + 1), port)) return false;
        out.stage_is_set[stage_num] = true;
        out.stage_port[stage_num]   = port;
    }
    return true;
}

bool parse_duration_to_us(std::string_view s,
                                  uint64_t& out,
                                  const char* flag_name)
{
    double   multiplier = 0.0;
    size_t   num_len    = 0;

    if (s.size() >= 2 && s.substr(s.size() - 2) == "ms") {
        multiplier = 1'000.0;
        num_len    = s.size() - 2;
    } else if (!s.empty() && s.back() == 's' &&
               (s.size() < 2 || s[s.size() - 2] != 'm')) {
        multiplier = 1'000'000.0;
        num_len    = s.size() - 1;
    } else if (!s.empty() && s.back() == 'm') {
        multiplier = 60'000'000.0;
        num_len    = s.size() - 1;
    } else {
        std::cerr << flag_name
                  << ": unknown time unit (use ms, s, or m)"
                     " e.g. 500ms, 2s, 1m\n";
        return false;
    }

    if (num_len == 0) {
        std::cerr << flag_name << ": missing numeric value before unit\n";
        return false;
    }
    std::string num(s.substr(0, num_len));
    for (char c : num) {
        if (!(std::isdigit(static_cast<unsigned char>(c)) || c == '.')) {
            std::cerr << flag_name << ": invalid numeric value '" << s << "'\n";
            return false;
        }
    }
    double val = 0.0;
    try {
        size_t used = 0;
        val = std::stod(num, &used);
        if (used != num.size()) throw std::invalid_argument("trailing characters");
    } catch (const std::exception&) {
        std::cerr << flag_name << ": invalid numeric value '" << s << "'\n";
        return false;
    }

    if (!std::isfinite(val)) {
        std::cerr << flag_name << ": value must be a finite number (not NaN/Inf)\n";
        return false;
    }

    if (val <= 0.0) {
        std::cerr << flag_name << ": time must be > 0\n";
        return false;
    }

    double us = val * multiplier;
    if (us < 1.0) {
        std::cerr << flag_name << ": value is below 1 microsecond\n";
        return false;
    }
    if (us > 1.8e19) {
        std::cerr << flag_name << ": value too large\n";
        return false;
    }

    out = static_cast<uint64_t>(us);
    return true;
}

bool parse_rate_config(const std::string& arg, RateConfig& out) {
    size_t colon = arg.find(':');
    if (colon == std::string::npos || colon == 0 || colon == arg.size() - 1) {
        std::cerr << "--rate: use format TIME:MIN-MAX e.g. 500ms:300-500\n";
        return false;
    }

    std::string time_part  = arg.substr(0, colon);
    std::string range_part = arg.substr(colon + 1);

     uint64_t window_us = 0;
     if (!parse_duration_to_us(time_part, window_us, "--rate")) return false;

    size_t dash = range_part.find('-');
    if (dash == std::string::npos || dash == 0 || dash == range_part.size() - 1) {
        std::cerr << "--rate: packet range must be MIN-MAX e.g. 300-500\n";
        return false;
    }
    uint32_t pmin = 0, pmax = 0;
    try {
        pmin = static_cast<uint32_t>(std::stoul(range_part.substr(0, dash)));
        pmax = static_cast<uint32_t>(std::stoul(range_part.substr(dash + 1)));
    } catch (const std::exception&) {
        std::cerr << "--rate: packet range must be numeric, e.g. 300-500\n";
        return false;
    }
    if (pmin == 0 || pmax == 0) {
        std::cerr << "--rate: min and max packets must be > 0\n";
        return false;
    }
    if (pmin > pmax) {
        std::cerr << "--rate: min must be <= max\n";
        return false;
    }

    out.enabled      = true;
    out.window_us    = window_us;
    out.min_packets  = pmin;
    out.max_packets  = pmax;
    return true;
}

bool parse_jitter_config(const std::string& arg, JitterConfig& out) {
    if (arg.empty()) {
        out.enabled     = true;
        out.random_mode = true;
        out.delay_us    = 0;
        return true;
    }

    if (!parse_duration_to_us(arg, out.delay_us, "--jitter")) return false;

    out.enabled     = true;
    out.random_mode = false;
    return true;
}

bool parse_batch_delay_config(const std::string& arg, BatchDelayConfig& out) {
    auto parse_us = [](const std::string& s, uint64_t& us) -> bool {
        if (s.size() >= 2 && s.substr(s.size() - 2) == "ms") {
            double ms = std::stod(s.substr(0, s.size() - 2));
            if (ms <= 0) { std::cerr << "--batch-delay: time must be > 0\n"; return false; }
            us = static_cast<uint64_t>(ms * 1000.0);
        } else if (!s.empty() && s.back() == 's' &&
                   (s.size() < 2 || s[s.size()-2] != 'm')) {
            double sv = std::stod(s.substr(0, s.size() - 1));
            if (sv <= 0) { std::cerr << "--batch-delay: time must be > 0\n"; return false; }
            us = static_cast<uint64_t>(sv * 1'000'000.0);
        } else if (!s.empty() && s.back() == 'm') {
            double mv = std::stod(s.substr(0, s.size() - 1));
            if (mv <= 0) { std::cerr << "--batch-delay: time must be > 0\n"; return false; }
            us = static_cast<uint64_t>(mv * 60'000'000.0);
        } else {
            std::cerr << "--batch-delay: unknown time unit (use ms, s, or m)\n";
            return false;
        }
        return true;
    };

    if (arg.empty()) {
        out.enabled     = true;
        out.random_mode = true;
        out.min_us      = 10'000;   
        out.max_us      = 60'000;  
        return true;
    }
    size_t dash = std::string::npos;
    for (size_t i = 1; i < arg.size(); ++i) {
        if (arg[i] == '-') { dash = i; break; }
    }

    if (dash != std::string::npos && dash != arg.size() - 1) {
        std::string min_str = arg.substr(0, dash);
        std::string max_str = arg.substr(dash + 1);
        uint64_t min_us = 0, max_us = 0;
        if (!parse_duration_to_us(min_str, min_us, "--batch-delay")) return false;
        if (!parse_duration_to_us(max_str, max_us, "--batch-delay")) return false;
        if (min_us >= max_us) {
            std::cerr << "--batch-delay: min must be less than max\n";
            return false;
        }
        out.enabled    = true;
        out.range_mode = true;
        out.min_us     = min_us;
        out.max_us     = max_us;
        return true;
    }
    uint64_t us = 0;
    if (!parse_duration_to_us(arg, us, "--batch-delay")) return false;
    out.enabled    = true;
    out.random_mode = false;
    out.range_mode  = false;
    out.delay_us    = us;
    return true;
}

bool parse_bandwidth_config(const std::string& arg, BandwidthConfig& out) {
    size_t colon = arg.find(':');
    if (colon == std::string::npos || colon == 0 || colon == arg.size() - 1) {
        std::cerr << "--bandwidth: use format TIME:BYTES e.g. 1s:500000 or 1s:2MB\n";
        return false;
    }

    std::string time_part  = arg.substr(0, colon);
    std::string bytes_part = arg.substr(colon + 1);

    uint64_t window_us = 0;
    if (!parse_duration_to_us(time_part, window_us, "--bandwidth")) return false;

    uint64_t multiplier = 1;
    std::string num_part = bytes_part;
    if (!bytes_part.empty()) {
        char suf = static_cast<char>(std::toupper(static_cast<unsigned char>(bytes_part.back())));
        if (suf == 'K' || suf == 'M' || suf == 'G') {
            multiplier = (suf == 'K') ? 1024ULL
                       : (suf == 'M') ? 1024ULL * 1024
                                      : 1024ULL * 1024 * 1024;
            num_part = bytes_part.substr(0, bytes_part.size() - 1);
        }
    }
    if (num_part.empty()) {
        std::cerr << "--bandwidth: missing byte value\n";
        return false;
    }

    std::string lo_part = num_part, hi_part;
    bool is_range = false;
    size_t dash = num_part.find('-');
    if (dash != std::string::npos && dash > 0 && dash < num_part.size() - 1) {
        lo_part  = num_part.substr(0, dash);
        hi_part  = num_part.substr(dash + 1);
        is_range = true;
    }

    uint64_t bytes_lo = 0, bytes_hi = 0;
    try {
        bytes_lo = std::stoull(lo_part);
        bytes_hi = is_range ? std::stoull(hi_part) : bytes_lo;
    } catch (const std::exception&) {
        std::cerr << "--bandwidth: invalid byte value '" << bytes_part << "'\n";
        return false;
    }
    if (bytes_lo == 0) {
        std::cerr << "--bandwidth: byte total must be > 0\n";
        return false;
    }
    if (is_range && bytes_hi < bytes_lo) {
        std::cerr << "--bandwidth: range min must be <= max (got "
                   << lo_part << "-" << hi_part << ")\n";
        return false;
    }

    out.enabled         = true;
    out.window_us       = window_us;
    out.total_bytes_min = bytes_lo * multiplier;
    out.total_bytes_max = (is_range ? bytes_hi : bytes_lo) * multiplier;
    return true;
}

bool parse_packet_length(const std::string& arg, PacketLengthConfig& out) {
    try {
        unsigned long v = std::stoul(arg);
        if (v < 28 || v > 65535) {
            std::cerr << "--packet-length: length must be 28–65535 "
                         "(minimums: TCP 40, UDP/IPv4 28, UDP/IPv6 48)\n";
            return false;
        }
        out.enabled    = true;
        out.target_len = static_cast<uint16_t>(v);
        return true;
    } catch (...) {
        std::cerr << "--packet-length: invalid number '" << arg << "'\n";
        return false;
    }
}

bool parse_dscp_value(const std::string& arg, uint8_t& out_dscp) {
    static const std::unordered_map<std::string, uint8_t> dscp_map = {
        {"BE",   0},  {"CS0",  0},
        {"CS1",  8},  {"CS2", 16},  {"CS3", 24},  {"CS4", 32},
        {"CS5", 40},  {"CS6", 48},  {"CS7", 56},
        {"AF11",10},  {"AF12",12},  {"AF13",14},
        {"AF21",18},  {"AF22",20},  {"AF23",22},
        {"AF31",26},  {"AF32",28},  {"AF33",30},
        {"AF41",34},  {"AF42",36},  {"AF43",38},
        {"EF",  46},  {"VA",  44},
    };

    std::string upper = arg;
    for (char& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    auto it = dscp_map.find(upper);
    if (it != dscp_map.end()) {
        out_dscp = it->second;
        return true;
    }

    try {
        unsigned long val;
        if (arg.size() > 2 && (arg[0] == '0') && (arg[1] == 'x' || arg[1] == 'X'))
            val = std::stoul(arg.substr(2), nullptr, 16);
        else
            val = std::stoul(arg);

        if (val > 63) {
            std::cerr << "--dscp: value " << val
                      << " out of range (0-63, or use a name like EF, AF41, CS3)\n";
            return false;
        }
        out_dscp = static_cast<uint8_t>(val);
        return true;
    } catch (...) {
        std::cerr << "--dscp: unrecognized value '" << arg
                  << "'. Use a name (e.g. EF, AF41, CS3, BE) or a number 0-63.\n";
        return false;
    }
}

bool parse_ip_tos_value(const std::string& arg, uint8_t& out_tos) {
    try {
        unsigned long val;
        if (arg.size() > 2 && arg[0] == '0' && (arg[1] == 'x' || arg[1] == 'X'))
            val = std::stoul(arg.substr(2), nullptr, 16);
        else
            val = std::stoul(arg);

        if (val > 255) {
            std::cerr << "--ip-tos: value " << val
                      << " out of range (0x00–0xFF / 0–255)\n";
            return false;
        }
        out_tos = static_cast<uint8_t>(val);
        return true;
    } catch (...) {
        std::cerr << "--ip-tos: invalid value '" << arg
                  << "'. Use hex (e.g. 0xB8) or decimal (e.g. 184).\n";
        return false;
    }
}

bool parse_ip_id_mode(const std::string& arg,
                              IpIdMode& out_mode,
                              uint16_t& out_value)
{
    if (arg == "random")     { out_mode = IpIdMode::RANDOM;     return true; }
    if (arg == "sequential") { out_mode = IpIdMode::SEQUENTIAL; return true; }
    if (arg == "zero")       { out_mode = IpIdMode::ZERO;       return true; }
    if (arg == "iprofile")   { out_mode = IpIdMode::IPROFILE;   return true; }
    if (arg == "time")       { out_mode = IpIdMode::TIME;       return true; }

    try {
        unsigned long v;
        if (arg.size() > 2 && arg[0] == '0' && (arg[1]=='x'||arg[1]=='X'))
            v = std::stoul(arg.substr(2), nullptr, 16);
        else
            v = std::stoul(arg);
        if (v > 65535) {
            std::cerr << "--ip-id: value " << v << " out of range (0–65535)\n";
            return false;
        }
        out_mode  = IpIdMode::FIXED;
        out_value = static_cast<uint16_t>(v);
        return true;
    } catch (...) {
        std::cerr << "--ip-id: unrecognized mode '" << arg
                  << "'. Use: random, sequential, zero, iprofile, time, or a 0–65535 number.\n";
        return false;
    }
}

bool parse_hop_option(const std::string& arg, Ipv6ExtHeaderOptions& out) {
    size_t colon = arg.find(':');
    std::string name = (colon == std::string::npos) ? arg : arg.substr(0, colon);
    std::string val  = (colon == std::string::npos) ? std::string() : arg.substr(colon + 1);

    auto parse_u32 = [](const std::string& s, uint32_t& v) -> bool {
        if (s.empty()) return false;
        try {
            size_t pos = 0;
            unsigned long parsed = std::stoul(s, &pos, 0);
            if (pos != s.size()) return false;
            v = static_cast<uint32_t>(parsed);
            return true;
        } catch (...) { return false; }
    };

    if (name == "alert") {
        uint32_t v = 0;
        if (!parse_u32(val, v) || (v != 0 && v != 1)) {
            std::cerr << "--hop alert: value must be 0 or 1 (got '" << val << "')\n";
            return false;
        }
        out.use_hop_opts = true; out.hop_kind = HopOptKind::ALERT; out.hop_value = v;
        return true;
    }
    if (name == "jumbo") {
        uint32_t v = 0;
        if (!parse_u32(val, v) || v < IP6_JUMBO_MIN) {
            std::cerr << "--hop jumbo: value must be >= " << IP6_JUMBO_MIN
                       << " (jumbograms only apply above 65535 bytes, RFC 2675)\n";
            return false;
        }
        out.use_hop_opts = true; out.hop_kind = HopOptKind::JUMBO; out.hop_value = v;
        return true;
    }
    if (name == "pad") {
        uint32_t v = 0;
        if (!parse_u32(val, v) || v > IP6_HOP_PAD_MAX) {
            std::cerr << "--hop pad: length must be 0-" << IP6_HOP_PAD_MAX << "\n";
            return false;
        }
        out.use_hop_opts = true; out.hop_kind = HopOptKind::PAD; out.hop_value = v;
        return true;
    }
    if (name == "unknown") {
        uint32_t v = 0;
        if (!parse_u32(val, v) || v > 0xFF) {
            std::cerr << "--hop unknown: option type must be 0-255\n";
            return false;
        }
        out.use_hop_opts = true; out.hop_kind = HopOptKind::UNKNOWN;
        out.hop_unknown_type = static_cast<uint8_t>(v);
        return true;
    }
    std::cerr << "--hop: unrecognized option '" << name << "' (expected alert|jumbo|pad|unknown)\n";
    return false;
}

bool parse_dest_option(const std::string& arg, Ipv6ExtHeaderOptions& out) {
    size_t colon = arg.find(':');
    std::string name = (colon == std::string::npos) ? arg : arg.substr(0, colon);
    std::string val  = (colon == std::string::npos) ? std::string() : arg.substr(colon + 1);

    auto parse_u32 = [](const std::string& s, uint32_t& v) -> bool {
        if (s.empty()) return false;
        try {
            size_t pos = 0;
            unsigned long parsed = std::stoul(s, &pos, 0);
            if (pos != s.size()) return false;
            v = static_cast<uint32_t>(parsed);
            return true;
        } catch (...) { return false; }
    };

    if (name == "home") {
        out.use_dest_opts = true; out.dest_kind = DestOptKind::HOME;
        if (!val.empty()) {
            struct in6_addr a{};
            if (inet_pton(AF_INET6, val.c_str(), &a) != 1) {
                std::cerr << "--dest home: invalid IPv6 address '" << val << "'\n";
                return false;
            }
            out.dest_home_addr = a; out.dest_home_addr_set = true;
        }
        return true;
    }
    if (name == "tunnel") {
        uint32_t v = 0;
        if (!parse_u32(val, v) || v > IP6_TUNNEL_MAX) {
            std::cerr << "--dest tunnel: limit must be 0-" << IP6_TUNNEL_MAX << "\n";
            return false;
        }
        out.use_dest_opts = true; out.dest_kind = DestOptKind::TUNNEL; out.dest_value = v;
        return true;
    }
    if (name == "pad") {
        uint32_t v = 0;
        if (!parse_u32(val, v) || v > IP6_DEST_PAD_MAX) {
            std::cerr << "--dest pad: length must be 0-" << IP6_DEST_PAD_MAX << "\n";
            return false;
        }
        out.use_dest_opts = true; out.dest_kind = DestOptKind::PAD; out.dest_value = v;
        return true;
    }
    if (name == "malformed") {
        out.use_dest_opts = true; out.dest_kind = DestOptKind::MALFORMED;
        return true;
    }
    if (name == "unknown") {
        uint32_t v = 0;
        if (!parse_u32(val, v) || v > 0xFF) {
            std::cerr << "--dest unknown: option type must be 0-255\n";
            return false;
        }
        out.use_dest_opts = true; out.dest_kind = DestOptKind::UNKNOWN;
        out.dest_unknown_type = static_cast<uint8_t>(v);
        return true;
    }
    std::cerr << "--dest: unrecognized option '" << name << "' (expected home|tunnel|pad|malformed|unknown)\n";
    return false;
}

bool parse_route_option(const std::string& arg, Ipv6ExtHeaderOptions& out) {
    auto parse_u32 = [](const std::string& s, uint32_t& v) -> bool {
        if (s.empty()) return false;
        try {
            size_t pos = 0;
            unsigned long parsed = std::stoul(s, &pos, 0);
            if (pos != s.size()) return false;
            v = static_cast<uint32_t>(parsed);
            return true;
        } catch (...) { return false; }
    };

    size_t colon = arg.find(':');
    std::string head = (colon == std::string::npos) ? arg : arg.substr(0, colon);
    std::string tail = (colon == std::string::npos) ? std::string() : arg.substr(colon + 1);

    if (head == "srh") {
        uint32_t n = 0;
        if (!parse_u32(tail, n) || n > IP6_ROUTE_SEG_MAX) {
            std::cerr << "--route srh: segment count must be 0-" << IP6_ROUTE_SEG_MAX << "\n";
            return false;
        }
        out.use_route_hdr = true; out.route_kind = RouteHdrType::SRH; out.route_segments = n;
        return true;
    }
    if (head == "0") {
        uint32_t n = 0;
        if (tail.empty() || !parse_u32(tail, n) || n > IP6_ROUTE_SEG_MAX) {
            std::cerr << "--route 0: use 0:N with N = 0-" << IP6_ROUTE_SEG_MAX
                       << " segments (e.g. --route 0:3)\n";
            return false;
        }
        out.use_route_hdr = true; out.route_kind = RouteHdrType::TYPE0; out.route_segments = n;
        return true;
    }
    if (head == "2" && tail.empty()) {
        out.use_route_hdr = true; out.route_kind = RouteHdrType::TYPE2; out.route_segments = 1;
        return true;
    }

    uint32_t raw = 0;
    if (!parse_u32(head, raw) || !tail.empty() || raw > 0xFF) {
        std::cerr << "--route: unrecognized spec '" << arg
                   << "' (expected 0:N, 2, srh:N, or a bare 0-255 routing type)\n";
        return false;
    }
    out.use_route_hdr = true; out.route_kind = RouteHdrType::INVALID;
    out.route_raw_type = static_cast<uint8_t>(raw); out.route_segments = 0;
    return true;
}

bool parse_ah_option(const std::string& arg, Ipv6ExtHeaderOptions& out) {
    if (arg == "yes")     { out.use_ah = true; out.ah_mode = AhMode::VALID;  return true; }
    if (arg == "badspi")  { out.use_ah = true; out.ah_mode = AhMode::BADSPI; return true; }
    if (arg == "noicv")   { out.use_ah = true; out.ah_mode = AhMode::NOICV;  return true; }
    if (arg == "badlen")  { out.use_ah = true; out.ah_mode = AhMode::BADLEN; return true; }
    if (arg == "seq0")    { out.use_ah = true; out.ah_mode = AhMode::SEQ0;   return true; }
    std::cerr << "--ah: unrecognized mode '" << arg
               << "' (expected yes|badspi|noicv|badlen|seq0)\n";
    return false;
}

bool parse_esp_option(const std::string& arg, Ipv6ExtHeaderOptions& out) {
    if (arg == "yes")     { out.use_esp = true; out.esp_mode = EspMode::VALID;     return true; }
    if (arg == "badpad")  { out.use_esp = true; out.esp_mode = EspMode::BADPAD;    return true; }
    if (arg == "badspi")  { out.use_esp = true; out.esp_mode = EspMode::BADSPI;    return true; }
    if (arg == "noiv")    { out.use_esp = true; out.esp_mode = EspMode::NOIV;      return true; }
    if (arg == "bad")     { out.use_esp = true; out.esp_mode = EspMode::MALFORMED; return true; }
    std::cerr << "--esp: unrecognized mode '" << arg
               << "' (expected yes|badpad|badspi|noiv|bad)\n";
    return false;
}

bool parse_flow_option(const std::string& arg, Ipv6ExtHeaderOptions& out) {
    if (arg == "rand") { out.use_flow_label = true; out.flow_mode = FlowLabelMode::RANDOM;    return true; }
    if (arg == "inc")  { out.use_flow_label = true; out.flow_mode = FlowLabelMode::INCREMENT; return true; }
    try {
        size_t pos = 0;
        unsigned long v = std::stoul(arg, &pos, 0);
        if (pos != arg.size() || v > IP6_FLOW_LABEL_MAX) {
            std::cerr << "--flow: value must be 0-" << IP6_FLOW_LABEL_MAX
                       << ", or 'rand'/'inc'\n";
            return false;
        }
        out.use_flow_label = true; out.flow_mode = FlowLabelMode::FIXED;
        out.flow_value = static_cast<uint32_t>(v);
        return true;
    } catch (...) {
        std::cerr << "--flow: unrecognized value '" << arg << "' (expected 0-1048575, 'rand', or 'inc')\n";
        return false;
    }
}

bool chain_token_to_proto(const std::string& tok, uint8_t& proto) {
    if (tok == "HBH")   { proto = IPPROTO_HOPOPTS; return true; }
    if (tok == "DEST")  { proto = IPPROTO_DSTOPTS; return true; }
    if (tok == "ROUTE") { proto = IPPROTO_ROUTING; return true; }
    if (tok == "AH")    { proto = IPPROTO_AH;      return true; }
    if (tok == "ESP")   { proto = IPPROTO_ESP;     return true; }
    return false;
}

bool parse_chain_option(const std::string& arg, Ipv6ExtHeaderOptions& out) {
    size_t colon = arg.find(':');
    std::string name = (colon == std::string::npos) ? arg : arg.substr(0, colon);
    std::string val  = (colon == std::string::npos) ? std::string() : arg.substr(colon + 1);

    if (name == "rand")    { out.chain_mode = ChainMode::RAND;    return true; }
    if (name == "reverse") { out.chain_mode = ChainMode::REVERSE; return true; }
    if (name == "split")   { std::cerr << "--chain split is not implemented (needs extension-header-aware IPv6 fragmentation).\n"; return false; }

    if (name == "custom") {
        if (val.empty()) {
            std::cerr << "--chain custom: requires a comma-separated list, e.g. custom:AH,ESP,HBH\n";
            return false;
        }
        std::vector<uint8_t> order;
        size_t start = 0;
        while (start <= val.size()) {
            size_t comma = val.find(',', start);
            std::string tok = val.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
            uint8_t proto = 0;
            if (!chain_token_to_proto(tok, proto)) {
                std::cerr << "--chain custom: unrecognized header '" << tok
                           << "' (expected HBH|DEST|ROUTE|AH|ESP)\n";
                return false;
            }
            if (std::find(order.begin(), order.end(), proto) != order.end()) {
                std::cerr << "--chain custom: '" << tok << "' listed more than once "
                             "(use --chain dup:<hop|dest|route|ah> to repeat a header)\n";
                return false;
            }
            order.push_back(proto);
            if (comma == std::string::npos) break;
            start = comma + 1;
        }
        out.chain_mode = ChainMode::CUSTOM;
        out.chain_custom_order = std::move(order);
        return true;
    }

    if (name == "dup") {
        size_t colon2 = val.find(':');
        std::string target   = (colon2 == std::string::npos) ? val : val.substr(0, colon2);
        std::string countstr = (colon2 == std::string::npos) ? std::string() : val.substr(colon2 + 1);
        uint8_t proto = 0;
        if      (target == "hop")   proto = IPPROTO_HOPOPTS;
        else if (target == "dest")  proto = IPPROTO_DSTOPTS;
        else if (target == "route") proto = IPPROTO_ROUTING;
        else if (target == "ah")    proto = IPPROTO_AH;
        else {
            std::cerr << "--chain dup: unrecognized header '" << target
                       << "' (expected hop|dest|route|ah — esp can't be duplicated, "
                          "it has no next-header field of its own)\n";
            return false;
        }
        uint32_t count = 2;
        if (!countstr.empty()) {
            try {
                size_t pos = 0;
                unsigned long v = std::stoul(countstr, &pos, 0);
                if (pos != countstr.size() || v < 2 || v > IP6_CHAIN_DUP_MAX) {
                    std::cerr << "--chain dup: count must be 2-" << IP6_CHAIN_DUP_MAX
                               << " (got '" << countstr << "')\n";
                    return false;
                }
                count = static_cast<uint32_t>(v);
            } catch (...) {
                std::cerr << "--chain dup: invalid count '" << countstr << "'\n";
                return false;
            }
        }
        out.chain_mode = ChainMode::DUP;
        out.chain_dup_target = proto;
        out.chain_dup_count  = count;
        return true;
    }

    if (name == "unknown") {
        if (val.empty()) {
            std::cerr << "--chain unknown: requires a next-header value, e.g. unknown:253\n";
            return false;
        }
        try {
            size_t pos = 0;
            unsigned long v = std::stoul(val, &pos, 0);
            if (pos != val.size() || v > 0xFF) {
                std::cerr << "--chain unknown: value must be 0-255 (got '" << val << "')\n";
                return false;
            }
            out.chain_mode = ChainMode::UNKNOWN;
            out.chain_unknown_value = static_cast<uint8_t>(v);
            return true;
        } catch (...) {
            std::cerr << "--chain unknown: invalid value '" << val << "'\n";
            return false;
        }
    }

    std::cerr << "--chain: unrecognized option '" << name
               << "' (expected rand|reverse|custom|dup|unknown|split)\n";
    return false;
}

bool parse_stop_option(const std::string& arg, Ipv6ExtHeaderOptions& out) {
    size_t colon = arg.find(':');
    std::string name = (colon == std::string::npos) ? arg : arg.substr(0, colon);
    std::string val  = (colon == std::string::npos) ? std::string() : arg.substr(colon + 1);

    if (name == "first") { out.stop_mode = StopMode::FIRST; return true; }
    if (name == "hop")   { out.stop_mode = StopMode::HOP;   return true; }
    if (name == "route") { out.stop_mode = StopMode::ROUTE; return true; }
    if (name == "all")   { out.stop_mode = StopMode::ALL;   return true; }
    if (name == "dest") {
        uint32_t n = 1;
        if (!val.empty()) {
            try {
                size_t pos = 0;
                unsigned long v = std::stoul(val, &pos, 0);
                if (pos != val.size() || v < 1 || v > IP6_CHAIN_DUP_MAX) {
                    std::cerr << "--stop dest: occurrence must be 1-" << IP6_CHAIN_DUP_MAX
                               << " (got '" << val << "')\n";
                    return false;
                }
                n = static_cast<uint32_t>(v);
            } catch (...) {
                std::cerr << "--stop dest: invalid occurrence '" << val << "'\n";
                return false;
            }
        }
        out.stop_mode = StopMode::DEST;
        out.stop_dest_n = n;
        return true;
    }
    std::cerr << "--stop: unrecognized position '" << name
               << "' (expected first|hop|dest|route|all)\n";
    return false;
}

bool parse_dns_server_overrides(int argc, char* argv[]) {
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) != "--dns-servers") continue;
        if (i + 1 >= argc) {
            std::cerr << "Option --dns-servers requires an argument\n";
            return false;
        }
        std::string val = argv[i + 1];
        std::vector<std::string> parts;
        std::stringstream ss(val);
        std::string tok;
        while (std::getline(ss, tok, ',')) {
            trim_in_place(tok);
            if (!tok.empty()) parts.push_back(tok);
        }
        if (parts.empty() || parts.size() > 10) {
            std::cerr << "--dns-servers requires 1 to 10 comma-separated server IPs (got "
                      << parts.size() << ")\n";
            return false;
        }
        for (const auto& p : parts) {
            if (get_ip_version(p.c_str()) == 0) {
                std::cerr << "--dns-servers: '" << p << "' is not a valid IPv4 or IPv6 address\n";
                return false;
            }
        }
        g_dns_servers = std::move(parts);
        break;
    }
    
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) != "--dns-servers-tls") continue;
        if (i + 1 >= argc) {
            std::cerr << "Option --dns-servers-tls requires an argument\n";
            return false;
        }
        std::string val = argv[i + 1];
        std::vector<std::string> parts;
        std::stringstream ss(val);
        std::string tok;
        while (std::getline(ss, tok, ',')) {
            trim_in_place(tok);
            if (!tok.empty()) parts.push_back(tok);
        }
        if (parts.empty() || parts.size() > 10) {
            std::cerr << "--dns-servers-tls requires 1 to 10 comma-separated server IPs (got "
                      << parts.size() << ")\n";
            return false;
        }
        for (const auto& p : parts) {
            if (get_ip_version(p.c_str()) == 0) {
                std::cerr << "--dns-servers-tls: '" << p << "' is not a valid IPv4 or IPv6 address\n";
                return false;
            }
        }
        g_dns_tls_servers = std::move(parts);
        break;
    }
    return true;
}

bool parse_command_line(int argc, char* argv[], ShivConfig& config, std::vector<std::string>& ips) {
    int arg_idx = 1;

    auto parse_duration_allow_zero = [](const std::string& s, uint64_t& out, const char* opt) -> bool {
        if (s == "0" || s == "0ms" || s == "0s" || s == "0m") { out = 0; return true; }
        return parse_duration_to_us(s, out, opt);
    };
    auto parse_long_in = [](const std::string& s, const char* opt, long lo, long hi, long& out) -> bool {
        char* end = nullptr; errno = 0;
        long v = s.empty() ? 0 : std::strtol(s.c_str(), &end, 10);
        if (s.empty() || errno != 0 || end == s.c_str() || *end != '\0' || v < lo || v > hi) {
            std::cerr << opt << ": must be an integer between " << lo << " and " << hi << "\n";
            return false;
        }
        out = v; return true;
    };
    auto parse_dbl_in = [](const std::string& s, const char* opt, double lo, double hi, bool lo_excl, double& out) -> bool {
        char* end = nullptr; errno = 0;
        double v = s.empty() ? 0.0 : std::strtod(s.c_str(), &end);
        if (s.empty() || errno != 0 || end == s.c_str() || *end != '\0' || !std::isfinite(v)
            || v > hi || (lo_excl ? v <= lo : v < lo)) {
            std::cerr << opt << ": must be a number " << (lo_excl ? "> " : ">= ") << lo << " and <= " << hi << "\n";
            return false;
        }
        out = v; return true;
    };
    auto parse_port_arg = [](const std::string& arg, std::vector<int>& out, const char* opt) -> bool {
        const bool is_spec = !arg.empty() &&
            arg.find_first_not_of("0123456789,- \t") == std::string::npos;
        out = is_spec ? parse_ports(arg) : read_ports_from_file(arg, false);
        if (out.empty()) {
            std::cerr << opt << ": no valid ports in '" << arg << "' - aborting\n";
            return false;
        }
        return true;
    };

    auto get_next_arg = [&](int& idx, const std::string& option_name) -> std::string {
        if (idx + 1 >= argc) {
            std::cerr << "Option " << option_name << " requires an argument\n";
            exit(1);
        }
        return argv[++idx];
    };

    auto parse_uint16 = [](const std::string& str, const std::string& option_name) -> uint16_t {
        try {
            unsigned long value = std::stoul(str);
            if (value > std::numeric_limits<uint16_t>::max()) {
                throw std::out_of_range("value exceeds uint16_t maximum");
            }
            return static_cast<uint16_t>(value);
        } catch (const std::exception& e) {
            std::cerr << "Invalid value for " << option_name << ": " << str
                      << " (" << e.what() << ")\n";
            exit(1);
        }
    };

    auto parse_uint32 = [](const std::string& str, const std::string& option_name) -> uint32_t {
        try {
            return static_cast<uint32_t>(std::stoul(str));
        } catch (const std::exception& e) {
            std::cerr << "Invalid value for " << option_name << ": " << str << " (" << e.what() << ")\n";
            exit(1);
        }
    };
    auto parse_size_t = [](const std::string& str, const std::string& option_name) -> size_t {
        try {
            return std::stoul(str);
        } catch (const std::exception& e) {
            std::cerr << "Invalid value for " << option_name << ": " << str << " (" << e.what() << ")\n";
            exit(1);
        }
    };
    auto validate_uring_depth = [](size_t depth) -> bool {
        const std::vector<size_t> allowed_depths = {2, 4, 6, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096};
        return std::find(allowed_depths.begin(), allowed_depths.end(), depth) != allowed_depths.end();
    };
    bool saw_dash4 = false, saw_dash6 = false;
    auto read_words = [&](int& idx, const char* flag) {
        std::string v = get_next_arg(idx, flag);
        while (idx + 1 < argc && argv[idx + 1][0] != '-') { v += ' '; v += argv[++idx]; }
        for (unsigned char ch : v) {
            if (ch < 0x20 || ch == 0x7F) { std::cerr << flag << ": disallowed control character\n"; exit(1); }
        }
        return v;
    };

    std::unordered_map<std::string, std::function<void(int&)>> option_handlers = {
        {"-iL", [&](int& idx) {
            config.ip_file = get_next_arg(idx, "-iL");
        }},
        
        {"--dns-servers", [&](int& idx) {
            get_next_arg(idx, "--dns-servers");
        }},
        
        {"--dns-servers-tls", [&](int& idx) {
            get_next_arg(idx, "--dns-servers-tls"); 
        }},
        
        {"--enum", [&](int& idx) {
            std::string arg_val = get_next_arg(idx, "--enum");
            std::vector<std::string> modules;
            std::stringstream ss(arg_val);
            std::string tok;
            while (std::getline(ss, tok, ',')) {
                trim_in_place(tok);
                if (!tok.empty()) modules.push_back(tok);
            }
            if (modules.empty()) {
                std::cerr << "--enum requires at least one of: shodan, dns, trail:<key> (e.g. --enum shodan,ssl,dns,trail:mykey)\n";
                exit(1);
            }
            for (const auto& mod : modules) {
                for (unsigned char c : mod) {
                    if (c < 0x20 || c == 0x7F) {
                        std::cerr << "--enum: module/key contains a disallowed control character\n";
                        exit(1);
                    }
                }
                if (mod == "shodan") {
                    config.use_shodan_enum = true;
                } else if (mod == "dns") {
		    config.dns_enum_enabled = true;
		} else if (mod == "ssl") {
		    config.ssl_enum_enabled = true;
		} else if (mod.rfind("trail:", 0) == 0) {
                    std::string key = mod.substr(6);
                    if (key.empty()) {
                        std::cerr << "--enum trail requires a key, e.g. --enum trail:<api-key>\n";
                        exit(1);
                    }
                    config.use_trial_api = true;
                    config.expect_domain_for_trial = true;
                    config.trial_api_key = key;
                } else if (mod == "trail") {
                    std::cerr << "--enum trail requires a key, e.g. --enum trail:<api-key>\n";
                    exit(1);
                } else {
                    std::cerr << "--enum: unknown module '" << sanitize_echo(mod)
                               << "' (expected shodan, dns, or trail:<key>)\n";
                    exit(1);
                }
            }
        }},
        
        {"--netradar", [&](int& idx) {
            config.netradar_enabled = true;
        }},
        
        {"--dualstack", [&](int&) { config.dualstack = true; }},
        {"--l2-watch",  [&](int&) { config.l2_watch = true; }},
        {"--l2-baseline", [&](int& idx) {
            config.l2_baseline_file = get_next_arg(idx, "--l2-baseline");
        }},
        
        {"--time", [&](int& idx) {
            std::string val = get_next_arg(idx, "--time");
            int ms = 0;
            if (!net_capture::parse_duration_ms(val, ms)) {
                std::cerr << "--time: invalid duration '" << sanitize_echo(val)
                           << "' (expected a positive integer with an optional s/m/h suffix, "
                              "e.g. 30s, 5m, 2h -- a bare number is treated as seconds)\n";
                exit(1);
            }
            config.netradar_duration_ms = ms;
            config.netradar_time_specified = true;
        }},
        
        {"--country", [&](int& idx) { config.discover_country = read_words(idx, "--country"); }},
        {"--cn", [&](int& idx) { config.discover_cn = read_words(idx, "--cn"); }},
        {"--org", [&](int& idx) { config.discover_org = read_words(idx, "--org"); }},
        {"--owner", [&](int& idx) {
            config.discover_owner = true;
            if (idx + 1 < argc && argv[idx + 1][0] != '-') config.discover_owner_name = read_words(idx, "--owner");
        }},
        {"--ip", [&](int& idx) { config.discover_ip = get_next_arg(idx, "--ip"); }},
        {"--range", [&](int& idx) { config.discover_range = get_next_arg(idx, "--range"); }},
        {"--asn", [&](int& idx) { config.discover_asn = get_next_arg(idx, "--asn"); }},
        {"--ipv4", [&](int&) { saw_dash4 = true; }},
        {"--ipv6", [&](int&) { saw_dash6 = true; }},
        
        {"--sport-range", [&](int& idx) {
	    std::string range_str = get_next_arg(idx, "--sport-range");
	    if (!parse_sport_range_config(range_str, config.sport_range_cfg)) {
		exit(1);
	    }
	}},
	
	{"-T", [&](int& idx) {
            std::string val = get_next_arg(idx, "-T");
            std::string err;
            uint64_t us = 0;
            if (!parse_deadline_duration(val, us, err)) {
                std::cerr << "-T: " << err << "\n";
                exit(1);
            }
            config.deadline_enabled = true;
            config.deadline_us      = us;
        }},
        {"--deadline-retry", [&](int& idx) {
            config.deadline_retry_aware = true;
        }},
        
        {"--send-uring", [&](int& idx) {
            size_t depth = parse_size_t(get_next_arg(idx, "--send-uring"), "--send-uring");
            if (!validate_uring_depth(depth)) {
                std::cerr << "Invalid send uring depth. Allowed values: 2, 4, 6, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096\n";
                exit(1);
            }
            config.send_uring_depth = depth;
        }},
        
        {"--rate", [&](int& idx) {
	    std::string rate_str = get_next_arg(idx, "--rate");
	    if (!parse_rate_config(rate_str, config.rate_config)) {
		exit(1);
	    }
	    config.rate_explicit = true;
	}},
	
	{"--rate-dyn-window", [&](int& idx) {
            std::string val = get_next_arg(idx, "--rate-dyn-window");
            if (!parse_duration_to_us(val, config.rate_dyn_window_us, "--rate-dyn-window")) exit(1);
            config.rate_dyn_explicit = true;
        }},
        {"--rate-dyn-min", [&](int& idx) {
            std::string val = get_next_arg(idx, "--rate-dyn-min");
            if (val.find('-') != std::string::npos) {
                std::cerr << "--rate-dyn-min: must be a non-negative number\n"; exit(1);
            }
            try {
                unsigned long v = std::stoul(val);
                if (v == 0 || v > UINT32_MAX) { std::cerr << "--rate-dyn-min: must be between 1 and " << UINT32_MAX << "\n"; exit(1); }
                config.rate_dyn_min = static_cast<uint32_t>(v);
            } catch (...) { std::cerr << "--rate-dyn-min: invalid number\n"; exit(1); }
            config.rate_dyn_explicit = true;
        }},
        
        {"--rate-dyn-max", [&](int& idx) {
            std::string val = get_next_arg(idx, "--rate-dyn-max");
            if (val.find('-') != std::string::npos) {
                std::cerr << "--rate-dyn-max: must be a non-negative number\n"; exit(1);
            }
            try {
                unsigned long v = std::stoul(val);
                if (v == 0 || v > UINT32_MAX) { std::cerr << "--rate-dyn-max: must be between 1 and " << UINT32_MAX << "\n"; exit(1); }
                config.rate_dyn_max = static_cast<uint32_t>(v);
            } catch (...) { std::cerr << "--rate-dyn-max: invalid number\n"; exit(1); }
            config.rate_dyn_explicit = true;
        }},
        
        {"--batch-delay-dyn-min", [&](int& idx) {
            std::string val = get_next_arg(idx, "--batch-delay-dyn-min");
            if (!parse_duration_allow_zero(val, config.batch_delay_dyn_min_us, "--batch-delay-dyn-min")) exit(1);
            config.batch_delay_dyn_explicit = true;
        }},
        {"--batch-delay-dyn-max", [&](int& idx) {
            std::string val = get_next_arg(idx, "--batch-delay-dyn-max");
            if (!parse_duration_allow_zero(val, config.batch_delay_dyn_max_us, "--batch-delay-dyn-max")) exit(1);
            config.batch_delay_dyn_explicit = true;
        }},

	{"--batch-delay", [&](int& idx) {
	    std::string delay_arg;
	    if (idx + 1 < argc && argv[idx + 1][0] != '-') {
		delay_arg = argv[++idx];
	    }
	    if (!parse_batch_delay_config(delay_arg, config.batch_delay_config)) {
		exit(1);
	    }
	    config.batch_delay_explicit = true;
	}},
	
	{"--retry-delay-min", [&](int& idx) {
            std::string val = get_next_arg(idx, "--retry-delay-min");
            if (!parse_duration_allow_zero(val, g_cong_tune.retry_delay_min_us, "--retry-delay-min")) exit(1);
        }},
        {"--retry-delay-max", [&](int& idx) {
            std::string val = get_next_arg(idx, "--retry-delay-max");
            if (!parse_duration_to_us(val, g_cong_tune.retry_delay_max_us, "--retry-delay-max")) exit(1);
        }},
        {"--retry-delay-floor-div", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--retry-delay-floor-div"), "--retry-delay-floor-div", 1, 1000000, v)) exit(1);
            g_cong_tune.rtt_floor_div = static_cast<uint32_t>(v);
        }},
        {"--cong-curve", [&](int& idx) {
            double v;
            if (!parse_dbl_in(get_next_arg(idx, "--cong-curve"), "--cong-curve", 0.0, 1000.0, true, v)) exit(1);
            g_cong_tune.curve_exp = v;
        }},
        {"--cong-alpha-up", [&](int& idx) {
            double v;
            if (!parse_dbl_in(get_next_arg(idx, "--cong-alpha-up"), "--cong-alpha-up", 0.01, 1.0, false, v)) exit(1);
            g_cong_tune.alpha_up = v;
        }},
        {"--cong-alpha-down", [&](int& idx) {
            double v;
            if (!parse_dbl_in(get_next_arg(idx, "--cong-alpha-down"), "--cong-alpha-down", 0.01, 1.0, false, v)) exit(1);
            g_cong_tune.alpha_down = v;
        }},
        {"--retries-min", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--retries-min"), "--retries-min", 1, 5, v)) exit(1);
            g_cong_tune.min_retries = static_cast<int>(v);
        }},
        {"--retries-max", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--retries-max"), "--retries-max", 1, 5, v)) exit(1);
            g_cong_tune.max_retries = static_cast<int>(v);
        }},
        {"--rto-mult", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--rto-mult"), "--rto-mult", 1, 64, v)) exit(1);
            g_cong_tune.rto_mult = static_cast<int>(v);
        }},
        {"--rto-pad1", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--rto-pad1"), "--rto-pad1", 0, 10000, v)) exit(1);
            g_cong_tune.rto_pad1_ms = static_cast<int>(v);
        }},
        {"--rto-pad2", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--rto-pad2"), "--rto-pad2", 0, 10000, v)) exit(1);
            g_cong_tune.rto_pad2_ms = static_cast<int>(v);
        }},
        {"--buf-peak", [&](int& idx) {
            double v;
            if (!parse_dbl_in(get_next_arg(idx, "--buf-peak"), "--buf-peak", 1.0, 20.0, false, v)) exit(1);
            g_cong_tune.buf_peak_factor = v;
        }},
        {"--batch-settle", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--batch-settle"), "--batch-settle", 0, 5000000, v)) exit(1);
            g_cong_tune.batch_settle_us = static_cast<unsigned>(v);
        }},
        {"--sqpoll-threshold", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--sqpoll-threshold"), "--sqpoll-threshold", 0, 1L << 40, v)) exit(1);
            g_cong_tune.sqpoll_threshold = static_cast<size_t>(v);
        }},
        
	{"--bandwidth", [&](int& idx) {
            std::string bw_str = get_next_arg(idx, "--bandwidth");
            if (!parse_bandwidth_config(bw_str, config.bandwidth_config)) {
                exit(1);
            }
        }},
        
        {"--rcv-uring", [&](int& idx) {
            size_t depth = parse_size_t(get_next_arg(idx, "--rcv-uring"), "--rcv-uring");
            if (!validate_uring_depth(depth)) {
                std::cerr << "Invalid receive uring depth. Allowed values: 2, 4, 6, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096\n";
                exit(1);
            }
            config.rcv_uring_depth = depth;
        }},
        
        {"--packet-length", [&](int& idx) {
	    std::string val = get_next_arg(idx, "--packet-length");
	    if (!parse_packet_length(val, config.packet_length_config)) {
		exit(1);
	    }
	}},
        
        {"-p", [&](int& idx) {
	    config.port_spec = get_next_arg(idx, "-p");
	    config.use_file = false;
	    if (!parse_port_arg(config.port_spec, config.parsed_ports, "-p")) {
		exit(1);
	    }
	    if (config.parsed_ports.size() <= 9) {
		config.print_individual_closed_filtered = true;
	    }
	}},
        
        {"--jitter", [&](int& idx) {
	    std::string jitter_arg;
	    if (idx + 1 < argc && argv[idx + 1][0] != '-') {
		jitter_arg = argv[++idx];
	    }
	    if (!parse_jitter_config(jitter_arg, config.jitter_config)) {
		exit(1);
	    }
	}},
	
	{"-h", [&](int& idx) {
            std::string topic;
            if (idx + 1 < argc && argv[idx + 1][0] != '-') topic = argv[++idx];
            print_full_help(topic);
            exit(0);
        }},
        
        {"--help", [&](int& idx) {
            std::string topic;
            if (idx + 1 < argc && argv[idx + 1][0] != '-') topic = argv[++idx];
            print_full_help(topic);
            exit(0);
        }},
        
        {"--port-timeout", [&](int& idx) {
	    std::string val = get_next_arg(idx, "--port-timeout");

	    auto parse_ms = [](const std::string& s) -> int {
		try {
		    if (s.size() >= 2 && s.substr(s.size() - 2) == "ms")
			return static_cast<int>(std::stod(s.substr(0, s.size() - 2)));
		    if (!s.empty() && s.back() == 's')
			return static_cast<int>(std::stod(s.substr(0, s.size() - 1)) * 1000.0);
		    return static_cast<int>(std::stod(s));
		} catch (const std::exception&) {
		    std::cerr << "--port-timeout: invalid numeric value '" << s << "'\n";
		    exit(1);
		}
	    };

	    size_t dash = val.find('-');
	    for (size_t i = 1; i < val.size(); ++i) {
		if (val[i] == '-') { dash = i; break; }
	    }

	    if (dash == std::string::npos || dash == 0 || dash == val.size() - 1) {
		std::cerr << "--port-timeout: use format min-max e.g. 5ms-700ms or 5-700\n";
		exit(1);
	    }

	    int tmin = parse_ms(val.substr(0, dash));
	    int tmax = parse_ms(val.substr(dash + 1));

	    if (tmin < 1 || tmax < 1 || tmin > tmax) {
		std::cerr << "--port-timeout: min must be >= 1 and min <= max\n";
		exit(1);
	    }
	    if (tmax > 30000) {
		std::cerr << "--port-timeout: max cannot exceed 30000ms\n";
		exit(1);
	    }
	    config.port_timeout_min_ms = tmin;
	    config.port_timeout_max_ms = tmax;
	}},
        
        {"--inj-tfo-cookie", [&](int& idx) {
            std::string tfo_arg = get_next_arg(idx, "--inj-tfo-cookie");
            config.use_tfo_cookie = true;
            
            if (tfo_arg.find("len:") == 0) {
                std::string len_str = tfo_arg.substr(4);
                try {
                    config.tfo_cookie_length = std::stoul(len_str);
                    if (config.tfo_cookie_length < 1 || config.tfo_cookie_length > 253) {
                        std::cerr << "TFO random length must be 1-253 bytes\n";
                        exit(1);
                    }
                    config.tfo_cookie_random = true;
                    
                    if (config.tfo_cookie_length % 2 == 0) {
                        std::cout << "[WARNING] TFO cookie length " << config.tfo_cookie_length
                                  << " is EVEN: wire cookie will be odd-length (invalid TFO). Sent as-is.\n";
                    }
                    std::cout << "TFO: Random cookie length: " << config.tfo_cookie_length << " bytes\n";
                } catch (const std::exception& e) {
                    std::cerr << "Invalid TFO length: " << len_str << "\n";
                    exit(1);
                }
            }
            else if (tfo_arg.find("str:") == 0) {
                config.tfo_cookie_str = tfo_arg.substr(4);
                size_t byte_count = config.tfo_cookie_str.length();
                if (byte_count % 2 == 0) {
                    std::cout << "[WARNING] String cookie is " << byte_count
                              << " bytes (EVEN): wire cookie will be odd-length (invalid TFO). Sent as-is.\n";
                }
                std::cout << "TFO: String cookie: \"" << config.tfo_cookie_str 
                          << "\" (" << byte_count << " bytes)\n";
            }
            else if (tfo_arg.find("hex:") == 0) {
                std::string hex_str = tfo_arg.substr(4);
                config.tfo_cookie_as_hex = true;
                config.tfo_cookie_str = "0x" + hex_str;
                size_t byte_count = hex_str.length() / 2;
                if (hex_str.length() % 2 != 0) byte_count++;
                if (byte_count % 2 == 0) {
                    std::cout << "[WARNING] Hex cookie is " << byte_count
                              << " bytes (EVEN): wire cookie will be odd-length (invalid TFO). Sent as-is.\n";
                }
                std::cout << "TFO: Hex cookie: 0x" << hex_str 
                          << " (" << byte_count << " bytes)\n";
            }
            else {
                std::cout << "[INFO] Auto-detecting TFO cookie type...\n";
                if ((tfo_arg.find("0x") == 0 || tfo_arg.find("0X") == 0) && tfo_arg.length() > 2) {
                    config.tfo_cookie_as_hex = true;
                    config.tfo_cookie_str = tfo_arg;
                    std::cout << "TFO: Hex cookie (legacy): " << tfo_arg << "\n";
                }
                else if (std::all_of(tfo_arg.begin(), tfo_arg.end(), [](unsigned char c) { return std::isdigit(c) != 0; })) {
                    try {
                        size_t num_val = std::stoul(tfo_arg);
                        if (num_val <= 253) {
                            config.tfo_cookie_random = true;
                            config.tfo_cookie_length = num_val;
                            std::cout << "TFO: Random length (legacy): " << num_val << " bytes\n";
                        } else {
                            config.tfo_cookie_num = num_val;
                            std::cout << "TFO: Numeric value (legacy): " << num_val << "\n";
                        }
                    } catch (...) {
                        config.tfo_cookie_str = tfo_arg;
                        std::cout << "TFO: String cookie (legacy): \"" << tfo_arg << "\"\n";
                    }
                }
                else {
                    config.tfo_cookie_str = tfo_arg;
                    std::cout << "TFO: String cookie (legacy): \"" << tfo_arg << "\"\n";
                }
            }
        }},

        {"--debug", [&](int& idx) {
	    std::string debug_arg = get_next_arg(idx, "--debug");
	    std::stringstream ss(debug_arg);
	    std::string token;
	    while (std::getline(ss, token, ',')) {
		if (token == "recv") {
		    config.debug_packet = true;
		} else if (token == "rtt") {
		    config.debug_rtt = true;
		} else if (token == "wsn") {
		    config.debug_wsn = true;
		} else if (token == "ttl") {
		    config.debug_ttl = true;
		} else if (token == "demux") {
		    config.debug_demux = true;
		} else if (token == "strack") {
		    config.debug_strack = true;
		} else if (token == "send") {
		    config.debug_send = true;
	 	} else if (token == "timing") {
		    config.debug_timing = true;
		} else {
		    std::cerr << "Invalid --debug token '" << token 
		              << "'. Valid: recv,rtt,wsn,ttl,demux,strack,send,timing\n";
		    exit(1);
		}
	    }
	}},
	
	{"--state", [&](int& idx) {
            std::string state_arg = get_next_arg(idx, "--state");
            if (state_arg.size() > 64) {
                std::cerr << "--state: value too long\n";
                exit(1);
            }
            uint8_t mask = 0;
            std::stringstream ss(state_arg);
            std::string token;
            while (std::getline(ss, token, ',')) {
                trim_in_place(token);
                if (token.empty()) continue;
                if      (token == "closed")     mask |= STATE_CLOSED;
                else if (token == "filtered")   mask |= STATE_FILTERED;
                else if (token == "unfiltered") mask |= STATE_UNFILTERED;
                else if (token == "confused" ||
                         token == "open|filtered" || token == "open-filtered" || token == "openfiltered")
                    mask |= STATE_CONFUSED;      
                else if (token == "open") {
                    std::cerr << "--state: 'open' is not accepted; open ports are always shown\n";
                    exit(1);
                } else {
                    std::cerr << "Invalid --state token '" << sanitize_echo(token)
                              << "'. Valid: closed,filtered,unfiltered,confused\n";
                    exit(1);
                }
            }
            if (mask == 0) {
                std::cerr << "--state requires at least one of: closed,filtered,unfiltered,confused\n";
                exit(1);
            }
            g_state_mask.store(mask, std::memory_order_relaxed);  
        }},
        
        {"-b", [&](int& idx) {
            std::string batch_spec = get_next_arg(idx, "-b");
            try {
                size_t val = std::stoul(batch_spec);
                if (val < 1 || val > 65535) {
                    std::cerr << "Batch size must be between 1 and 65535\n";
                    exit(1);
                }
                config.main_batch_size = val;
            } catch (const std::exception& e) {
                std::cerr << "Invalid batch size: " << batch_spec << " (" << e.what() << ")\n";
                exit(1);
            }
            config.batch_specified = true;
        }},
        
         {"-g", [&](int& idx) {
            std::string gsport_str = get_next_arg(idx, "-g");
            if (!parse_gsport_config(gsport_str, config.gsport_cfg)) {
                exit(1);
            }
        }},
        
        {"--seq-num", [&](int& idx) {
            const std::string seq_raw = get_next_arg(idx, "--seq-num");
            uint32_t seq_parsed = 0;
            const char* seq_first = seq_raw.data();
            const char* seq_last  = seq_raw.data() + seq_raw.size();
            const auto  seq_res   = std::from_chars(seq_first, seq_last, seq_parsed, 10);
            if (seq_raw.empty() || seq_res.ec != std::errc() || seq_res.ptr != seq_last) {
                std::cerr << "--seq-num: must be a plain integer between 0 and 4294967295\n";
                exit(1);
            }
            config.seq_num = seq_parsed;
        }},
        
        {"--win-size", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--win-size"), "--win-size", 0, 65535, v)) exit(1);
            config.win_size = static_cast<uint16_t>(v);
        }},
        
        {"--interface", [&](int& idx) {
            config.interface = get_next_arg(idx, "--interface");
            if (if_nametoindex(config.interface.c_str()) == 0) {
                std::cerr << "--interface: no such interface '" << config.interface << "'\n";
                exit(1);
            }
            struct ifreq ifr_check;
            memset(&ifr_check, 0, sizeof(ifr_check));
            strncpy(ifr_check.ifr_name, config.interface.c_str(), IFNAMSIZ - 1);
            int check_sock = socket(AF_INET, SOCK_DGRAM, 0);
            bool up = false;
            if (check_sock >= 0) {
                if (ioctl(check_sock, SIOCGIFFLAGS, &ifr_check) == 0 &&
                    (ifr_check.ifr_flags & IFF_UP))
                    up = true;
                close(check_sock);
            }
            if (!up) {
                std::cerr << "--interface: interface '" << config.interface << "' is down\n";
                exit(1);
            }
            g_bind_iface = config.interface;  
        }},
        
        {"--split", [&](int& idx) {
            config.use_split = true;
        }},
        
        {"--split-ip", [&](int& idx) {
            config.split_ip = get_next_arg(idx, "--split-ip");
            config.split_ip_set = true;
        }},
        
        {"--split-gw", [&](int& idx) {
            config.split_gw = get_next_arg(idx, "--split-gw");
            config.split_gw_set = true;
        }},
        
        {"--split-ip6", [&](int& idx) {
            config.split_ip6 = get_next_arg(idx, "--split-ip6");
            config.split_ip6_set = true;
        }},
        
        {"--split-gw6", [&](int& idx) {
            config.split_gw6 = get_next_arg(idx, "--split-gw6");
            config.split_gw6_set = true;
        }},
        
        {"--split-mac", [&](int& idx) {
            config.split_mac = get_next_arg(idx, "--split-mac");
            config.split_mac_set = true;
        }},
        
        {"--split-iface", [&](int& idx) {
            config.split_iface = get_next_arg(idx, "--split-iface");
            config.split_iface_set = true;
        }},
        {"--split-config", [&](int& idx) {
            config.split_conf_path = get_next_arg(idx, "--split-config");
            config.split_conf_set = true;
        }},
        
        {"-S", [&](int& idx) {
            config.source_ip = get_next_arg(idx, "-S");
        }},
        
        {"-G", [&](int& idx) {
            config.graceful_scan = true;
            config.fast_scan = false;
        }},
        
        {"--rcvbuf", [&](int& idx) {
            std::string buf_str = get_next_arg(idx, "--rcvbuf");
            try {
                size_t multiplier = 1;
                if (!buf_str.empty()) {
                    char last_char = std::tolower(buf_str.back());
                    if (last_char == 'k') {
                        multiplier = 1024;
                        buf_str.pop_back();
                    } else if (last_char == 'm') {
                        multiplier = 1024 * 1024;
                        buf_str.pop_back();
                    } else if (last_char == 'g') {
                        multiplier = 1024 * 1024 * 1024;
                        buf_str.pop_back();
                    }
                }
                long long computed_rcvbuf = static_cast<long long>(std::stoi(buf_str)) * static_cast<long long>(multiplier);
                if (computed_rcvbuf < 1024 || computed_rcvbuf > 100LL * 1024 * 1024) {
                    std::cerr << "Receive buffer size must be between 1KB and 100MB\n";
                    exit(1);
                }
                config.user_rcvbuf_size = static_cast<int>(computed_rcvbuf);
            } catch (const std::exception& e) {
                std::cerr << "Invalid receive buffer size: " << buf_str 
                          << " (use format: 128k, 2m, 1g, or plain bytes)\n";
                exit(1);
            }
        }},
        
        {"-o", [&](int& idx) {
            config.output_file = get_next_arg(idx, "-o");
        }},
        
        {"--exclude-ports", [&](int& idx) {
            config.exclude_ports_spec = get_next_arg(idx, "--exclude-ports");
            if (!parse_port_arg(config.exclude_ports_spec, config.excluded_ports, "--exclude-ports")) {
                exit(1);
            }
        }},
        
        {"-f", [&](int& idx) {
	    config.use_fragmentation = true;
	    std::string size_str = get_next_arg(idx, "-f");

	    if (size_str.empty()) {
		std::cerr << "-f: no size specified.\n"
		          << "    Usage: -f <size>  (default: 8)\n"
		          << "    Standard range : even 8-65528 (multiples of 8 are RFC 791 valid)\n"
		          << "    Experimental   : 2, 4, 6 (intentionally malformed, for evasion testing)\n";
		exit(1);
	    }
	    bool has_only_digits = !size_str.empty() &&
		                   std::all_of(size_str.begin(), size_str.end(), [](unsigned char c) { return std::isdigit(c) != 0; });
	    if (!has_only_digits) {
		std::cerr << "-f: invalid fragment size '" << size_str << "' (must be a number)\n";
		exit(1);
	    }

	    try {
		int val = std::stoi(size_str);
		if (val < 2 || val > 65528) {
		    std::cerr << "-f: size " << val << " is out of range.\n"
		              << "    Standard range : even 8-65528 (multiples of 8 are RFC 791 valid)\n"
		              << "    Experimental   : 2, 4, 6 (intentionally malformed, for evasion testing)\n";
		    exit(1);
		}
		if (val % 2 != 0) {
		    std::cerr << "-f: size " << val << " is not a multiple of 2.\n"
		              << "    Standard range : even 8-65528 (multiples of 8 are RFC 791 valid)\n"
		              << "    Experimental   : 2, 4, 6 (intentionally malformed, for evasion testing)\n";
		    exit(1);
		}
		if (val < 8) {
		    std::cerr << "[WARN] -f " << val << ": experimental fragment size — produces intentionally\n"
		              << "       malformed fragments that violate RFC 791. Use only for evasion testing.\n";
		}
		if (val >= 8 && val % 8 != 0) {
		    std::cerr << "[WARN] -f " << val << ": not a multiple of 8, so IPv4 fragments will be malformed (IPv6 rounds down to a multiple of 8).\n";
		}
		config.frag_offset_size = static_cast<uint16_t>(val);
	    } catch (const std::exception&) {
		std::cerr << "-f: invalid fragment size '" << size_str << "' (value out of integer range)\n";
		exit(1);
	    }
	}},
	
	{"--frag", [&](int& idx) {
	    config.use_fragmentation = true;
	    std::string frag_arg = get_next_arg(idx, "--frag");

	    if (frag_arg.empty()) {
		std::cerr << "--frag: no option specified. Available: ofo, lap, zof\n"
		          << "        Example: --frag ofo  or  --frag lap  or  --frag zof\n";
		exit(1);
	    }

	    std::string lap_peek_num = "";
	    bool has_lap = (frag_arg.find("lap") != std::string::npos);
	    if (has_lap && idx + 1 < argc) {
		std::string peek = argv[idx + 1];
		bool looks_like_number = !peek.empty() && peek[0] != '-' &&
		                         std::all_of(peek.begin(), peek.end(), [](unsigned char c) { return std::isdigit(c) != 0; });
		if (looks_like_number) {
		    lap_peek_num = peek;
		    ++idx;
		}
	    }

	    bool seen_ofo = false;
	    bool seen_zof = false;
	    bool seen_lap = false;

	    std::stringstream ss(frag_arg);
	    std::string token;
	    while (std::getline(ss, token, ',')) {
		if (token.empty()) continue;

		if (token == "ofo") {
		    if (seen_ofo) {
		        std::cerr << "--frag: duplicate token 'ofo'\n";
		        exit(1);
		    }
		    seen_ofo = true;
		    config.frag_out_of_order = true;

		} else if (token == "lap") {
		    if (seen_lap) {
		        std::cerr << "--frag: duplicate token 'lap'\n";
		        exit(1);
		    }
		    seen_lap = true;
		    config.frag_overlap_bytes = 8;
		    config.frag_overlap = true;
		    if (!lap_peek_num.empty()) {
		        try {
		            int oval = std::stoi(lap_peek_num);
		            if (oval < 8 || oval > 65520 || (oval % 8 != 0)) {
		                std::cerr << "--frag lap: overlap size must be a multiple of 8 "
		                          << "between 8 and 65520 (got " << oval << ").\n"
		                          << "        Note: sizes 2 and 6 are only for -f experimental mode, "
		                          << "not for --frag lap.\n";
		                exit(1);
		            }
		            config.frag_overlap_bytes = static_cast<uint16_t>(oval);
		        } catch (...) {
		            std::cerr << "--frag lap: invalid overlap size '" << lap_peek_num << "'\n";
		            exit(1);
		        }
		    }
		    std::cout << "[INFO] --frag lap: overlapping fragmentation enabled, "
		              << "overlap=" << config.frag_overlap_bytes << " bytes\n";

		} else if (token == "zof") {
		    if (seen_zof) {
		        std::cerr << "--frag: duplicate token 'zof'\n";
		        exit(1);
		    }
		    seen_zof = true;
		    config.frag_zof = true;
		    std::cout << "[INFO] --frag zof: zero-offset fragment will be sent last\n";

		} else {
		    std::cerr << "--frag: unknown token '" << token
		              << "'. Available: ofo, lap, zof\n";
		    exit(1);
		}
	    }
	    if (seen_zof && seen_ofo) {
		std::cerr << "--frag: 'zof' and 'ofo' cannot be used together.\n"
		          << "        zof sends the zero-offset fragment last;\n"
		          << "        ofo shuffles all fragments randomly, which destroys that guarantee.\n"
		          << "        Use one or the other.\n";
		exit(1);
	    }
	}},

	{"--mtu", [&](int& idx) {
	    std::string mtu_str = get_next_arg(idx, "--mtu");
	    int val = 0;
	    try {
		val = std::stoi(mtu_str);
	    } catch (...) {
		std::cerr << "--mtu: invalid value '" << mtu_str << "'\n";
		exit(1);
	    }
	    if (val < 22 || val > 65535) {
		std::cerr << "--mtu: value must be between 22 and 65535\n";
		exit(1);
	    }
	    int payload = val - 20;
	    if (payload % 2 != 0) {
		int adjusted = (payload / 2) * 2;
		if (adjusted < 2) adjusted = 2;
		std::cout << "[INFO] --mtu " << val << ": payload " << payload
		          << " bytes is not even "
		          << "Adjusting to MTU " << (adjusted + 20) << " (payload " << adjusted << " bytes)\n";
		val = adjusted + 20;
	    }
	    config.mtu_size          = static_cast<uint16_t>(val);
	    config.use_fragmentation = true;
	}},
        
        {"--ws", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--ws"), "--ws", 0, 255, v)) exit(1);
            config.window_scale = static_cast<uint8_t>(v);
        }},
        
        {"--mss", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--mss"), "--mss", 0, 65535, v)) exit(1);
            config.mss_value = static_cast<uint16_t>(v);
        }},
        
        {"--t", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--t"), "--t", 0, 4294967295L, v)) exit(1);
            config.timestamp_val = static_cast<uint32_t>(v);
            config.use_custom_tsval = true;
        }},
        
        {"--tsecr", [&](int& idx) {
            std::string tsecr_str = get_next_arg(idx, "--tsecr");
            try {
                if (tsecr_str.find("0x") == 0 || tsecr_str.find("0X") == 0) {
                    config.timestamp_ecr_custom = std::stoul(tsecr_str.substr(2), nullptr, 16);
                } else {
                    config.timestamp_ecr_custom = std::stoul(tsecr_str);
                }
            } catch (const std::exception& e) {
                std::cerr << "Invalid TSecr value: " << tsecr_str << " (" << e.what() << ")\n";
                exit(1);
            }
        }},
        
        {"--nops", [&](int& idx) {
            int temp_nops = 0;
            try {
                temp_nops = std::stoi(get_next_arg(idx, "--nops"));
            } catch (const std::exception&) {
                std::cerr << "--nops: invalid numeric value\n";
                exit(1);
            }
            if (temp_nops < 0 || temp_nops > 300) {
                std::cerr << "NOPs count must be between 0 and 300\n";
                exit(1);
            }
            config.nops_count = static_cast<uint16_t>(temp_nops);
        }},
        
        {"--set-rtt", [&](int& idx) {
	    std::string val = get_next_arg(idx, "--set-rtt");
	    double ms_val = 0.0;
	    try {
		if (val.size() >= 2 && val.substr(val.size() - 2) == "ms") {
		    ms_val = std::stod(val.substr(0, val.size() - 2));
		} else if (!val.empty() && val.back() == 's') {
		    ms_val = std::stod(val.substr(0, val.size() - 1)) * 1000.0;
		} else {
		    ms_val = std::stod(val);
		}
	    } catch (const std::exception&) {
		std::cerr << "--set-rtt: invalid numeric value '" << val << "'\n";
		exit(1);
	    }
	    int rtt = static_cast<int>(ms_val);
	    if (rtt < 1 || rtt > 10000) {
		std::cerr << "--set-rtt: value must be between 1ms and 10000ms\n";
		exit(1);
	    }
	    config.initial_rtt_ms = rtt;
	}},
        
        {"--data", [&](int& idx) {
            const std::string raw = get_next_arg(idx, "--data");
            std::string decoded, derr;
            if (!decode_data_arg(raw, decoded, derr)) {
                std::cerr << "--data: " << derr << "\n";
                exit(1);
            }
            if (decoded.empty()) {
                std::cerr << "--data requires a non-empty value\n";
                exit(1);
            }
            if (decoded.size() > 1000) {
                std::cerr << "--data too long (" << decoded.size() << " bytes, max 1000)\n";
                exit(1);
            }
            config.custom_data = std::move(decoded);
            config.use_custom_data = true;
            config.generate_random_data = false;
        }},
        
        {"--data-length", [&](int& idx) {
            config.data_length = parse_uint16(get_next_arg(idx, "--data-length"), "--data-length");
            if (config.data_length > 1000) {
                std::cerr << "Data length too large (max 1000)\n";
                exit(1);
            }
            config.generate_random_data = true;
            config.use_custom_data = false;
        }},
        
        {"--sack", [&](int& idx) {
            std::string sack_str = get_next_arg(idx, "--sack");
            if (sack_str == "on" || sack_str == "1" || sack_str == "yes" || sack_str == "true") {
                config.sack_permitted = true;
            } else if (sack_str == "off" || sack_str == "0" || sack_str == "no" || sack_str == "false") {
                config.sack_permitted = false;
            } else {
                std::cerr << "Invalid SACK value. Use 'on' or 'off'\n";
                exit(1);
            }
        }},
        
        {"--src-mac", [&](int& idx) {
            std::string s = get_next_arg(idx, "--src-mac");
            if (!parse_mac(s, config.eth_opts.custom_src_mac)) {
                std::cerr << "Invalid --src-mac format, expected aa:bb:cc:dd:ee:ff\n";
                exit(1);
            }
            config.eth_opts.use_custom_src_mac = true;
        }},

        {"--dst-mac", [&](int& idx) {
            std::string s = get_next_arg(idx, "--dst-mac");
            if (!parse_mac(s, config.eth_opts.custom_dst_mac)) {
                std::cerr << "Invalid --dst-mac format, expected aa:bb:cc:dd:ee:ff\n";
                exit(1);
            }
            config.eth_opts.use_custom_dst_mac = true;
        }},

        {"--ether-type", [&](int& idx) {
            std::string s = get_next_arg(idx, "--ether-type");
            try {
                config.eth_opts.custom_ethertype = static_cast<uint16_t>(std::stoul(s, nullptr, 0));
            } catch (const std::exception&) {
                std::cerr << "--ether-type: invalid numeric value '" << s << "'\n";
                exit(1);
            }
            config.eth_opts.use_custom_ethertype = true;
        }},

        {"--vlan", [&](int& idx) {
            uint16_t vid = parse_uint16(get_next_arg(idx, "--vlan"), "--vlan");
            if (vid > 4095) { std::cerr << "--vlan: ID must be 0-4095\n"; exit(1); }
            config.eth_opts.vlan_ids = { vid };
        }},

        {"--vlan-stack", [&](int& idx) {
            std::string v = get_next_arg(idx, "--vlan-stack");
            size_t comma = v.find(',');
            if (comma == std::string::npos) {
                std::cerr << "--vlan-stack requires format ID1,ID2\n";
                exit(1);
            }
            uint16_t id1 = parse_uint16(v.substr(0, comma), "--vlan-stack");
            uint16_t id2 = parse_uint16(v.substr(comma + 1), "--vlan-stack");
            if (id1 > 4095 || id2 > 4095) { std::cerr << "--vlan-stack: IDs must be 0-4095\n"; exit(1); }
            config.eth_opts.vlan_ids = { id1, id2 };
        }},

        {"--ether-dst-multicast", [&](int& idx) {
            static const std::unordered_map<std::string, std::string> multicast_table = {
                {"ipv4-all", "01:00:5e:00:00:01"},
                {"stp",      "01:80:c2:00:00:00"},
                {"lldp",     "01:80:c2:00:00:0e"},
                {"all-nodes","33:33:00:00:00:01"}
            };
            std::string key = get_next_arg(idx, "--ether-dst-multicast");
            auto it = multicast_table.find(key);
            if (it == multicast_table.end()) {
                std::cerr << "Unknown multicast type: " << key << "\n";
                exit(1);
            }
            parse_mac(it->second, config.eth_opts.custom_dst_mac);
            config.eth_opts.use_custom_dst_mac = true;
        }},

        {"--ether-padding", [&](int& idx) {
            std::string v = get_next_arg(idx, "--ether-padding");
            if (v == "random") {
                config.eth_opts.random_padding = true;
                config.eth_opts.padding_size = 16;   
            } else {
                config.eth_opts.padding_size = parse_uint16(v, "--ether-padding");
            }
        }},
        {"--ndp-multicast",   [&](int& idx) { g_ndp_opts.multicast = true; }},
        {"--ndp-fingerprint", [&](int& idx) { g_ndp_opts.fingerprint = true; }},
        {"--ndp-unicast",     [&](int& idx) { g_ndp_opts.unicast = true; }},
        {"--ndp-pin",         [&](int& idx) { g_ndp_opts.pin = true; }},
        {"--ndp-eth",         [&](int& idx) { g_ndp_opts.eth = true; }},
        {"--rs",              [&](int& idx) { g_ndp_opts.router_solicit = true; }},

        {"--ndp-passive", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--ndp-passive"), "--ndp-passive", 1, NDP_MAX_PASSIVE_SECONDS, v)) exit(1);
            g_ndp_opts.passive = true;
            g_ndp_opts.passive_seconds = static_cast<uint32_t>(v);
        }},
        {"--ndp-rate", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--ndp-rate"), "--ndp-rate", 1, NDP_MAX_RATE_PPS, v)) exit(1);
            g_ndp_opts.rate_set = true;
            g_ndp_opts.rate_pps = static_cast<uint32_t>(v);
        }},
        {"--ndp-guess", [&](int& idx) {
            std::string p = get_next_arg(idx, "--ndp-guess");
            struct in6_addr b {}; int l = 0; std::string err;
            if (!ndp_parse_guess_prefix(p, b, l, err)) { std::cerr << "--ndp-guess: " << err << "\n"; exit(1); }
            g_ndp_opts.guess = true;
            g_ndp_opts.guess_prefix = p;
        }},
        {"--ndp-guess-max", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--ndp-guess-max"), "--ndp-guess-max", 1, NDP_GUESS_HARD_CAP, v)) exit(1);
            g_ndp_opts.guess_max = static_cast<uint32_t>(v);
        }},
        {"--ndp-src", [&](int& idx) {
            std::string s = get_next_arg(idx, "--ndp-src");
            if (!ndp_parse_src_mode(s, g_ndp_opts.src_mode, g_ndp_opts.src_addr)) {
                std::cerr << "--ndp-src: expected ll, global, dad or one of your own IPv6 addresses\n"; exit(1);
            }
            g_ndp_opts.src_set = true;
        }},
        
        {"--ttl", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--ttl"), "--ttl", 0, 255, v)) exit(1);
            config.custom_ttl = static_cast<uint8_t>(v);
            config.ttl_specified = true;
        }},
        
        {"--tcp-mtcp", [&](int& idx) {
            config.use_tcp_mptcp = true;
        }},

        {"--tcp-ao", [&](int& idx) {
            config.use_tcp_ao = true;
            if (idx + 1 < argc && argv[idx + 1][0] != '-') {
                std::string val = get_next_arg(idx, "--tcp-ao");
                size_t p1 = val.find(':');
                size_t p2 = (p1 == std::string::npos) ? std::string::npos
                                                        : val.find(':', p1 + 1);
                try {
                    if (p1 != std::string::npos) {
                        config.tcp_ao_keyid = static_cast<uint8_t>(std::stoi(val.substr(0, p1)));
                        if (p2 != std::string::npos) {
                            config.tcp_ao_rnextkeyid =
                                static_cast<uint8_t>(std::stoi(val.substr(p1 + 1, p2 - p1 - 1)));
                            config.tcp_ao_mac_len =
                                static_cast<uint8_t>(std::stoi(val.substr(p2 + 1)));
                        } else {
                            config.tcp_ao_rnextkeyid =
                                static_cast<uint8_t>(std::stoi(val.substr(p1 + 1)));
                        }
                    } else {
                        config.tcp_ao_keyid = static_cast<uint8_t>(std::stoi(val));
                    }
                } catch (...) {
                    std::cerr << "Invalid --tcp-ao value: " << val << "\n";
                    exit(1);
                }
            }
        }},

        {"--ip-rsa", [&](int& idx) {
            config.use_ip_router_alert = true;
        }},
        
        {"--hop", [&](int& idx) {
            std::string val = get_next_arg(idx, "--hop");
            if (!parse_hop_option(val, config.ipv6_ext_opts)) exit(1);
        }},

        {"--dest", [&](int& idx) {
            std::string val = get_next_arg(idx, "--dest");
            if (!parse_dest_option(val, config.ipv6_ext_opts)) exit(1);
        }},
        
        {"--route", [&](int& idx) {
            std::string val = get_next_arg(idx, "--route");
            if (!parse_route_option(val, config.ipv6_ext_opts)) exit(1);
        }},

        {"--ah", [&](int& idx) {
            std::string val = get_next_arg(idx, "--ah");
            if (!parse_ah_option(val, config.ipv6_ext_opts)) exit(1);
        }},

        {"--esp", [&](int& idx) {
            std::string val = get_next_arg(idx, "--esp");
            if (!parse_esp_option(val, config.ipv6_ext_opts)) exit(1);
        }},

        {"--flow", [&](int& idx) {
            std::string val = get_next_arg(idx, "--flow");
            if (!parse_flow_option(val, config.ipv6_ext_opts)) exit(1);
        }},

        {"--chain", [&](int& idx) {
            std::string val = get_next_arg(idx, "--chain");
            if (!parse_chain_option(val, config.ipv6_ext_opts)) exit(1);
        }},

        {"--stop", [&](int& idx) {
            std::string val = get_next_arg(idx, "--stop");
            if (!parse_stop_option(val, config.ipv6_ext_opts)) exit(1);
        }},

        {"--ip-security", [&](int& idx) {
            config.use_ip_security = true;
            if (idx + 1 < argc && argv[idx + 1][0] != '-') {
                std::string val = get_next_arg(idx, "--ip-security");
                try {
                    config.ip_security_classification =
                        static_cast<uint8_t>(std::stoul(val, nullptr, 0));
                } catch (...) {
                    std::cerr << "Invalid --ip-security classification: " << val << "\n";
                    exit(1);
                }
            }
        }},
        
        {"--dscp", [&](int& idx) {
            std::string dscp_arg = get_next_arg(idx, "--dscp");
            if (!parse_dscp_value(dscp_arg, config.custom_dscp)) {
                exit(1);
            }
        }},
        
         {"-Pn", [&](int& idx) {
            config.skip_ping = true;
        }},
        {"-sn", [&](int& idx) {
            config.sn_scan = true;
        }},
        
        {"-sn6", [&](int& idx) {
            config.sn6_scan = true;
        }},
        
        {"--traceroute", [&](int& idx) {
            config.traceroute = true;
        }},
        {"--firewalk", [&](int& idx) {
            config.firewalk = true;
        }},
        {"--fw-hop", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--fw-hop"), "--fw-hop", 1, 64, v)) exit(1);
            config.fw_hop = static_cast<int>(v);
        }},
        {"--fw-gateway", [&](int& idx) {
            config.fw_gateway = get_next_arg(idx, "--fw-gateway");
        }},
        {"--fw-timeout", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--fw-timeout"), "--fw-timeout", 100, 10000, v)) exit(1);
            config.fw_timeout_ms = static_cast<int>(v);
        }},
        {"--fw-retries", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--fw-retries"), "--fw-retries", 0, 5, v)) exit(1);
            config.fw_retries = static_cast<int>(v);
        }},
        {"--fw-pace", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--fw-pace"), "--fw-pace", 0, 100000, v)) exit(1);
            config.fw_pace_us = static_cast<int>(v);
        }},
        {"--fw-confirm", [&](int& idx) {
            long v;
            if (!parse_long_in(get_next_arg(idx, "--fw-confirm"), "--fw-confirm", 0, 20, v)) exit(1);
            config.fw_confirm = static_cast<int>(v);
        }},
        {"--fw-no-controls", [&](int& idx) { config.fw_no_controls = true; }},
        {"--fw-no-adaptive", [&](int& idx) { config.fw_no_adaptive = true; }},
        {"--fw-sport", [&](int& idx) {
            config.fw_sport = get_next_arg(idx, "--fw-sport");
        }},
        {"-6", [&](int& idx) {
            config.traceroute_ip_version = 6;
            g_target_ip_pref = 6;
            saw_dash6 = true;
        }},
        {"-4", [&](int& idx) {
            g_target_ip_pref = 4;
            saw_dash4 = true;
        }},
        
        {"--grep", [&](int& idx) {
            config.print_grepable = true;
        }},
        
         {"-sV", [&](int& idx) {
            config.enable_version_detection = true;
        }},
        
        {"--sv-read-timeout", [&](int& idx) {
             try {
                 config.sv_read_timeout_sec = std::stoi(get_next_arg(idx, "--sv-read-timeout"));
             } catch (const std::exception&) {
                 std::cerr << "--sv-read-timeout: invalid numeric value\n";
                 exit(1);
             }
             if (config.sv_read_timeout_sec < 1) {
                 std::cerr << "--sv-read-timeout: must be >= 1\n";
                 exit(1);
             }
         }},
         {"--sv-timeout", [&](int& idx) {
             std::cerr << "[deprecated] --sv-timeout; use --sv-read-timeout instead\n";
             try {
                 config.sv_read_timeout_sec = std::stoi(get_next_arg(idx, "--sv-timeout"));
             } catch (const std::exception&) {
                 std::cerr << "--sv-timeout: invalid numeric value\n";
                 exit(1);
             }
             if (config.sv_read_timeout_sec < 1) {
                 std::cerr << "--sv-timeout: must be >= 1\n";
                 exit(1);
             }
         }},
         {"--sv-connect-timeout", [&](int& idx) {
            try {
                config.sv_connect_timeout_sec = std::stoi(get_next_arg(idx, "--sv-connect-timeout"));
            } catch (const std::exception&) {
                std::cerr << "--sv-connect-timeout: invalid numeric value\n";
                exit(1);
            }
            if (config.sv_connect_timeout_sec < 0) {
                std::cerr << "--sv-connect-timeout: must be >= 0\n";
                exit(1);
            }
        }},
        
        {"--intensity", [&](int& idx) {
            try {
                config.sv_intensity = std::stoi(get_next_arg(idx, "--intensity"));
            } catch (const std::exception&) {
                std::cerr << "--intensity: invalid numeric value\n";
                exit(1);
            }
            if (config.sv_intensity < 0 || config.sv_intensity > 9) {
                std::cerr << "--intensity: must be 0-9\n";
                exit(1);
            }
        }},
        
         {"--udp",         [&](int& idx) { config.sv_udp = true; }},
         {"--force-raw",   [&](int& idx) { config.sv_force_raw = true; }},
         {"--force-http",  [&](int& idx) { config.sv_force_http = true;  config.sv_force_https = false; }},
         {"--force-https", [&](int& idx) { config.sv_force_https = true; config.sv_force_http  = false; }},
         {"--tls-verify",  [&](int& idx) { config.sv_tls_verify = true; }},
         {"--verbose",     [&](int& idx) { config.sv_verbose = true; }},
         {"--save", [&](int& idx) {
            config.sv_save_file = get_next_arg(idx, "--save");
        }},
        
         {"--tls-ca", [&](int& idx) {
            config.sv_tls_ca_file = get_next_arg(idx, "--tls-ca");
        }},
        
         {"--tls-ca-path", [&](int& idx) {
            config.sv_tls_ca_path = get_next_arg(idx, "--tls-ca-path");
        }},
        
         {"--tls-cert", [&](int& idx) {
            config.sv_tls_cert = get_next_arg(idx, "--tls-cert");
        }},
        
         {"--tls-key", [&](int& idx) {
            config.sv_tls_key = get_next_arg(idx, "--tls-key");
        }},
        
         {"--tls-sni", [&](int& idx) {
            config.sv_tls_sni = get_next_arg(idx, "--tls-sni");
        }},
        
         {"--host", [&](int& idx) {
            config.sv_host_override = get_next_arg(idx, "--host");
        }},
       
        {"--ip-tos", [&](int& idx) {
            std::string tos_arg = get_next_arg(idx, "--ip-tos");
            if (!parse_ip_tos_value(tos_arg, config.custom_ip_tos)) {
                exit(1);
            }
            config.use_ip_tos = true;
            uint8_t dscp_val = (config.custom_ip_tos >> 2) & 0x3F;
            uint8_t ecn_val  =  config.custom_ip_tos & 0x03;
            std::cout << "[ip-tos] TOS=0x" << std::hex << std::uppercase
                      << std::setw(2) << std::setfill('0')
                      << static_cast<unsigned>(config.custom_ip_tos)
                      << std::dec << std::setfill(' ')
                      << "  DSCP=" << static_cast<unsigned>(dscp_val)
                      << "  ECN="  << static_cast<unsigned>(ecn_val)  << "\n";
        }},
        
        {"--ip-flags", [&](int& idx) {
            try {
                config.custom_ip_flags = static_cast<uint16_t>(std::stoi(get_next_arg(idx, "--ip-flags"), nullptr, 0));
            } catch (const std::exception&) {
                std::cerr << "--ip-flags: invalid numeric value\n";
                exit(1);
            }
        }},
        
        {"--ip-id", [&](int& idx) {
	    std::string mode_arg = get_next_arg(idx, "--ip-id");
	    if (!parse_ip_id_mode(mode_arg, config.ip_id_mode, config.fixed_ip_id)) {
		exit(1);
	    }
	}},
	{"--fixed-ip-id", [&](int& idx) {
	    std::string val = get_next_arg(idx, "--fixed-ip-id");
	    std::cerr << "[deprecated] --fixed-ip-id; use --ip-id " << val << " instead\n";
	    if (!parse_ip_id_mode(val, config.ip_id_mode, config.fixed_ip_id)) {
		exit(1);
	    }
	}},
        {"--badsum", [&](int& idx) {
            config.use_badsum = true;
            if (idx + 1 < argc && argv[idx + 1][0] != '-') {
                const char* arg = argv[++idx];
                try {
                    size_t pos;
                    long val = std::stol(arg, &pos, 0);
                    if (pos != std::strlen(arg) || val < 0 || val > 0xFFFF) {
                        std::cerr << "error: --badsum '" << arg
                                  << "' is not a valid 16-bit value (0x0000–0xFFFF)\n";
                        exit(1);
                    }
                    config.custom_badsum_value = static_cast<uint16_t>(val);
                    config.badsum_value_set = true;
                } catch (const std::exception&) {
                    std::cerr << "error: --badsum '" << arg
                              << "' is not a valid hex or decimal number\n";
                    exit(1);
                }
            }
        }},
        
        {"--prsum", [&](int& idx) {
            config.use_partial_badsum = true;
            config.partial_badsum_type = get_next_arg(idx, "--prsum");
        }},
        
        {"--inject-tfo-cookie", [&](int& idx) {
            option_handlers["--inj-tfo-cookie"](idx);
        }},
        
        {"--os-detect", [&](int& idx) {
            g_os_detect = true;
        }},

        {"--sqpoll", [&](int& idx) {
            config.force_sqpoll = true;
        }},

        {"--atomic-frag", [&](int& idx) {
            config.ipv6_ext_opts.force_atomic_fragment = true;
        }},

    };
    std::unordered_map<std::string, ScanType> scan_type_map = {
        {"--syn-scan", ScanType::SYN}, {"-sS", ScanType::SYN},
        {"--fin-scan", ScanType::FIN}, {"-sF", ScanType::FIN},
        {"--ack-scan", ScanType::ACK}, {"-sA", ScanType::ACK},
        {"--null-scan", ScanType::NULL_SCAN}, {"-sN", ScanType::NULL_SCAN},
        {"--xmas-scan", ScanType::XMAS}, {"-sX", ScanType::XMAS},
        {"--window-scan", ScanType::WINDOW}, {"-sW", ScanType::WINDOW},
        {"--maimon-scan", ScanType::MAIMON}, {"-sM", ScanType::MAIMON},
        {"--cwr-scan", ScanType::CWR}, {"-sCW", ScanType::CWR},
        {"--ece-scan", ScanType::ECE}, {"-sE", ScanType::ECE},
        {"--urg-scan", ScanType::URG}, {"-sUG", ScanType::URG},
        {"--psh-scan", ScanType::PSH}, {"-sPH", ScanType::PSH},
        {"--hanuman-scan", ScanType::HANUMAN}, {"-sH", ScanType::HANUMAN},
        {"--kakabhusundi-scan", ScanType::KAKABHUSUNDI}, {"-sK", ScanType::KAKABHUSUNDI},
        {"--ganesh-scan", ScanType::GANESH}, {"-sG", ScanType::GANESH},
        {"--ram-scan", ScanType::RAM}, {"-sR", ScanType::RAM},
        {"--garud-scan", ScanType::GARUD}, {"-sD", ScanType::GARUD},
        {"--jatayu-scan", ScanType::JATAYU}, {"-sJ", ScanType::JATAYU},
        {"--udp-scan", ScanType::UDP}, {"-sU", ScanType::UDP}
    };

    for (int pre_idx = arg_idx; pre_idx < argc; ++pre_idx) {
        const std::string pre_arg = argv[pre_idx];
        if (pre_arg == "-6") g_target_ip_pref = 6;
        else if (pre_arg == "-4") g_target_ip_pref = 4;
    }

    while (arg_idx < argc) {
        std::string arg = argv[arg_idx];
        auto scan_it = scan_type_map.find(arg);
        if (scan_it != scan_type_map.end()) {
            if (config.scan_type_specified && config.scan_type != scan_it->second &&
                (config.scan_type == ScanType::UDP || scan_it->second == ScanType::UDP)) {
                std::cerr << "-sU (UDP) cannot be combined with a TCP scan type\n";
                return false;
            }
            config.scan_type = scan_it->second;
            config.scan_type_specified = true;
            arg_idx++;
            continue;
        }
        
        auto it = option_handlers.find(arg);
        if (it != option_handlers.end()) {
            it->second(arg_idx);
            arg_idx++;
        } else if (arg[0] == '-') {
            std::cerr << "Unknown option: " << arg << "\n";
            return false;
        } else {
	   if (!process_ip_string(arg, ips)) {
	       return false;          
	   }
	   if (config.first_target_arg.empty()) config.first_target_arg = arg;
	   if (!config.target_spec_display.empty()) config.target_spec_display += ", ";
	   config.target_spec_display += arg;
	   arg_idx++;
	}
    }

    config.saw_dash4 = saw_dash4;
    config.saw_dash6 = saw_dash6;
    return true;
}

namespace {

bool parse_server_port(const std::string& s, int& out) {
    if (s.empty() || s.size() > 5) return false;
    for (unsigned char c : s) if (!std::isdigit(c)) return false;
    long v = std::strtol(s.c_str(), nullptr, 10);
    if (v < 1024 || v > 65535) return false;
    out = static_cast<int>(v);
    return true;
}

bool parse_server_count(const std::string& s, int& out) {
    if (s.empty() || s.size() > 3) return false;
    for (unsigned char c : s) if (!std::isdigit(c)) return false;
    long v = std::strtol(s.c_str(), nullptr, 10);
    if (v < server_opts::kMinCount || v > server_opts::kMaxCount) return false;
    out = static_cast<int>(v);
    return true;
}

bool valid_server_token(const std::string& t) {
    if (t.size() < server_opts::kMinFixedTokenLen || t.size() > server_opts::kMaxFixedTokenLen) return false;
    bool seen[256] = {false};
    int distinct = 0;
    for (unsigned char c : t) {
        if (!(std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~')) return false;
        if (!seen[c]) { seen[c] = true; ++distinct; }
    }
    return distinct >= 8;
}

}

bool parse_server_options(int argc, char* argv[], ServerOptions& out) {
    using namespace server_opts;

    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        auto next = [&](const char* name, std::string& value) -> bool {
            if (i + 1 >= argc) {
                std::cerr << name << " requires a value\n";
                return false;
            }
            value = argv[++i];
            return true;
        };

        std::string value;
        if (arg == "--server-port") {
            if (!next("--server-port", value)) return false;
            if (!parse_server_port(value, out.base_port)) {
                std::cerr << "--server-port must be a whole number from 1024 to 65535\n";
                return false;
            }
        } else if (arg == "--server-token") {
            if (!next("--server-token", value)) return false;
            out.fixed_token = value;
            out.token_given = true;
        } else if (arg == "--count") {
            if (!next("--count", value)) return false;
            if (!parse_server_count(value, out.count)) {
                std::cerr << "--count must be a whole number from " << kMinCount << " to " << kMaxCount
                          << " (leave --count out to run a single link)\n";
                return false;
            }
            out.count_given = true;
        } else {
            std::cerr << "Unknown --server option: " << arg << "\n";
            return false;
        }
    }

    if (out.count_given && out.token_given) {
        std::cerr << "--server-token cannot be used together with --count "
                     "(every link gets its own random token)\n";
        return false;
    }
    if (out.base_port + out.count - 1 > 65535) {
        std::cerr << "--server-port " << out.base_port << " with --count " << out.count
                  << " would need ports up to " << (out.base_port + out.count - 1)
                  << ", which is above 65535. Use a lower --server-port.\n";
        return false;
    }
    if (out.token_given && !valid_server_token(out.fixed_token)) {
        std::cerr << "--server-token must be 16-128 characters, only letters, digits and - _ . ~, "
                     "and not repetitive (e.g. not 'aaaaaaaaaaaaaaaa')\n";
        return false;
    }
    if (out.token_given) {
        std::cerr << "warning: --server-token puts the token in argv, which is visible to "
                     "any local user via `ps` or /proc/<pid>/cmdline, and often ends up in "
                     "shell history. Prefer leaving this unset and using the randomly "
                     "generated token shiv prints on startup.\n";
    }
    return true;
}

bool tokenize_command_line(const std::string& line, std::vector<std::string>& out, std::string& err) {
    out.clear();
    std::string cur;
    bool in_token = false;
    size_t i = 0, n = line.size();
    while (i < n) {
        char c = line[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            if (in_token) { out.push_back(cur); cur.clear(); in_token = false; }
            ++i;
        } else if (c == '\'') {
            in_token = true;
            ++i;
            while (i < n && line[i] != '\'') { cur.push_back(line[i]); ++i; }
            if (i >= n) { err = "unterminated ' quote"; return false; }
            ++i;
        } else if (c == '"') {
            in_token = true;
            ++i;
            while (i < n && line[i] != '"') {
                if (line[i] == '\\' && i + 1 < n && (line[i + 1] == '"' || line[i + 1] == '\\')) {
                    cur.push_back(line[i + 1]);
                    i += 2;
                } else {
                    cur.push_back(line[i]);
                    ++i;
                }
            }
            if (i >= n) { err = "unterminated \" quote"; return false; }
            ++i;
        } else if (c == '\0') {
            err = "embedded NUL byte";
            return false;
        } else {
            in_token = true;
            cur.push_back(c);
            ++i;
        }
    }
    if (in_token) out.push_back(cur);
    return true;
}

bool command_requests_nested_server(const std::vector<std::string>& tokens) {
    for (const auto& t : tokens) {
        if (t == "--server") return true;
    }
    return false;
}
