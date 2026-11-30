#ifndef FIREWALK_HPP
#define FIREWALK_HPP

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

enum class FwKind : uint8_t {
    None = 0,
    TimeExceeded,
    Reached,
    Reset,
    AdminProhibited,
    Unreachable,
    TooBig,
    ParamProblem
};

enum class FwScan : uint8_t {
    Syn = 0,
    Ack,
    Udp
};

enum class FwSport : uint8_t {
    Fixed = 0,
    PerTrack,
    Explicit
};

enum class FwVerdict : uint8_t {
    Open,
    Closed,
    Rejected,
    Dropped,
    Inconclusive,
    LocalError,
    Unfiltered,
    Unreachable,
    PathProblem
};

enum class FwConfidence : uint8_t { None, Low, Medium, High };

enum class FwGwState : uint8_t {
    NotOnPath = 0,
    Passes,
    StopsAfter,
    StopsBefore,
    RejectedBy,
    Unknown
};

enum class FwRate : uint8_t {
    Unknown = 0,
    AnswersAll,
    OnlyOnRetry,
    Limited,
    Silent
};

struct FwReplyFp {
    bool        valid = false;
    int         ip_ttl = -1;
    int         ip_id  = -1;
    int         df     = -1;
    int         window = -1;
    int         tcp_flags = -1;
    int         mss    = -1;
    int         wscale = -1;
    bool        sack   = false;
    bool        ts     = false;
    bool        port_rewritten = false;
    std::string opts;
};

struct FwQuoteInfo {
    bool present      = false;
    bool full_tcp     = false;
    bool weak_match   = false;
    bool src_changed  = false;
    bool dst_changed  = false;
    bool sport_changed = false;
    bool dport_changed = false;
    bool seq_changed  = false;
    bool win_changed  = false;
    bool opts_changed = false;
    bool tos_changed  = false;
    bool ttl_mangled  = false;
    bool df_changed   = false;
    int  quoted_ttl   = -1;
    int  l4_quoted    = -1;
};

struct FwDiscards {
    uint64_t wrong_port      = 0;
    uint64_t bad_serial      = 0;
    uint64_t track_mismatch  = 0;
    uint64_t inner_mismatch  = 0;
    uint64_t duplicate       = 0;
    uint64_t late            = 0;
    uint64_t recv_errors     = 0;
    uint64_t malformed       = 0;
    uint64_t bad_flags       = 0;
    uint64_t bad_payload     = 0;
    uint64_t bad_checksum    = 0;
    uint64_t truncated       = 0;
    uint64_t untied_rst      = 0;
    bool any() const {
        return wrong_port || bad_serial || track_mismatch || inner_mismatch || duplicate || late ||
               recv_errors || malformed || bad_flags || bad_payload || bad_checksum || truncated || untied_rst;
    }
};

struct FwCell {
    FwKind                   kind    = FwKind::None;
    bool                     skipped = false;
    std::string              ip;
    std::vector<std::string> all_ips;
    std::vector<FwReplyFp>   all_fps;
    int                      sent      = 0;
    int                      answered  = 0;
    double                   rtt_ms    = -1.0;
    int                      reply_ttl = -1;
    int                      icmp_code = -1;

    FwReplyFp                fp;
    FwQuoteInfo              quote;
    int                      first_try_sent    = 0;
    int                      first_try_answers = 0;
    int                      conf_sent         = 0;
    int                      conf_answered     = 0;
    int                      other_source_replies = 0;
    int                      resp_changes      = 0;
    double                   rtt_mean   = -1.0;
    double                   rtt_jitter = -1.0;
    double                   rtt_max    = -1.0;
    double                   loss_pct   = -1.0;
    int                      init_ttl   = -1;
    int                      ret_hops   = -1;
    bool                     asymmetric = false;
    FwRate                   rate       = FwRate::Unknown;
    double                   rate_per_s = 0.0;
    std::vector<uint32_t>    mpls;
    int                      pmtu       = -1;
    int                      param_ptr  = -1;
    std::string              redirect_gw;
};

struct FirewalkOptions {
    std::vector<uint16_t> ports;
    FwScan scan         = FwScan::Syn;
    int  max_hops       = 30;
    int  first_ttl      = 1;
    int  timeout_ms     = 1000;
    int  retries        = 2;
    int  pace_us        = 2000;
    int  confirm_probes = 5;
    int  confirm_round_ms = 1100;
    bool auto_controls  = true;
    bool resolve_names  = true;
    bool adaptive_timeout = true;
    int  min_timeout_ms = 150;
    FwSport  sport_mode = FwSport::Fixed;
    uint16_t sport      = 0;
    std::string gateway;
    std::string target_name;
};

struct FwPortResult {
    uint16_t     port       = 0;
    bool         control    = false;
    FwVerdict    verdict    = FwVerdict::Inconclusive;
    FwConfidence confidence = FwConfidence::None;
    uint16_t     local_port = 0;

    int         reached_ttl = 0;
    std::string reply_ip;
    bool        reply_from_other = false;
    int         last_pass_ttl = 0;
    std::string last_pass_ip;
    int         proof_ttl = 0;
    std::string proof_ip;
    std::string proof_by;
    bool        proof_is_tcp = false;
    int         proof_sent = 0;
    int         proof_answered = 0;
    int         own_sent_at_proof = 0;

    int         reject_ttl = 0;
    std::string reject_ip;
    int         reject_code = -1;
    int         reject_hop = 0;
    FwKind      reject_kind = FwKind::None;
    int         reject_mtu = -1;

    bool        destination_side = false;
    bool        intercepted      = false;
    int         interceptor_hop  = 0;
    std::string interceptor_router;
    FwGwState   gw_state         = FwGwState::NotOnPath;

    int         udp_data_replies = 0;
    FwReplyFp   reply_fp;

    int         bare_rst_count = 0;
    std::string bare_rst_ip;
    int         bare_rst_ttl = -1;
    int         bare_rst_window = -1;

    int         path_compared = 0;
    int         path_mismatch = 0;
    int         path_first_mismatch = 0;

    std::vector<std::string> hints;
    std::vector<std::string> reasons;
    std::vector<FwCell> cells;
};

struct FwGateway {
    bool        requested = false;
    std::string ip;
    int         hop = 0;
    std::string reason;
};

struct FwTargetResult {
    std::string target;
    std::string target_name;
    std::string source;
    bool        ok       = false;
    std::string error;
    FwScan      scan     = FwScan::Syn;
    FwSport     sport_mode = FwSport::Fixed;
    uint16_t    local_port = 0;
    int         max_hops = 0;
    int         first_ttl = 1;
    int         baseline_dest_ttl = 0;
    uint64_t    probes_sent = 0;
    uint64_t    replies     = 0;
    uint64_t    send_errors = 0;
    std::string last_send_error;
    bool        truncated = false;
    double      elapsed_s = 0.0;
    double      max_rtt_ms = 0.0;
    FwDiscards  discards;
    std::string local_gateway;
    bool        target_on_link = false;
    FwGateway   gateway;
    std::vector<FwCell>       baseline;
    std::vector<FwPortResult> ports;
    std::map<std::string, std::string> names;
};

constexpr size_t FIREWALK_MAX_PORTS   = 1024;
constexpr size_t FIREWALK_MAX_TARGETS = 64;

FwTargetResult run_firewalk(const std::string& target_ip, const FirewalkOptions& opts);
void print_firewalk_results(const FwTargetResult& r);

bool firewalk_assign_gateways(const std::string& spec, size_t target_count,
                              std::vector<std::string>& out, std::string& err);

bool firewalk_parse_sport(const std::string& spec, FwSport& mode, uint16_t& port, std::string& err);

#endif
