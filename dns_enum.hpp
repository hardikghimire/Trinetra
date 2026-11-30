#pragma once

#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <cstdint>
#include <optional>
#include <chrono>
#include <openssl/evp.h>


enum class DnsRRType : uint16_t {
    A      = 1,
    NS     = 2,
    CNAME  = 5,
    SOA    = 6,
    PTR    = 12,
    MX     = 15,
    TXT    = 16,
    AAAA   = 28,
    SRV    = 33,
    NAPTR  = 35,
    DS     = 43,
    RRSIG  = 46,
    NSEC   = 47,
    DNSKEY = 48,
    TLSA   = 52,
    NSEC3  = 50,
    OPT    = 41,
    HINFO      = 13,
    DNAME      = 39,
    SSHFP      = 44,
    NSEC3PARAM = 51,
    SMIMEA     = 53,
    CDS        = 59,
    CDNSKEY    = 60,
    OPENPGPKEY = 61,
    SVCB       = 64,
    HTTPS      = 65,
    CAA    = 257,
    AXFR   = 252,
    ANY    = 255,
};

const char* dns_rrtype_name(DnsRRType t);

struct DnsRecord {
    DnsRRType   type{};
    std::string name;
    std::string value;
    uint32_t    ttl = 0;
    std::string source;
};

enum class DiscoverySource {
    ActiveBruteForce,
    ActiveMutatedBruteForce,
    ActiveZoneTransfer,
    ActiveRecordChain,
    ActiveSrv,
    ActivePtrSweep,
    ActiveNsecWalk,
    PassiveCertLog,
    PassiveCertspotter,
    PassiveWayback,
    PassiveRdap,
    PassiveHackertarget,
    PassiveRapidDns,
    PassiveOtx,
    PassiveUrlscan,
    PassiveDork,
    PassiveRipestat,

    PassiveThcIp,
    PassiveSubdomainCenter,
    PassiveDomainee,
};

struct DiscoveredHost {
    std::string hostname;
    std::unordered_set<std::string> ips;
    std::unordered_set<DiscoverySource> sources;
    bool wildcard_suspect = false;
};

struct EmailSecurityPosture {
    bool has_spf = false;              std::string spf_record;
    bool has_dmarc = false;            std::string dmarc_record;
    bool has_bimi = false;             std::string bimi_record;
    bool has_mta_sts_dns = false;      std::string mta_sts_dns_record;
    bool has_mta_sts_policy = false;   std::string mta_sts_policy_body;
    bool has_tls_rpt = false;          std::string tls_rpt_record;
    std::vector<std::pair<std::string,std::string>> dkim_selectors_found;
    std::vector<std::string> mx_hosts;
};

struct DnssecPosture {
    bool dnskey_present = false;
    bool ds_present_at_parent = false;
    bool rrsig_seen = false;
    int  dnskey_count = 0;
    bool nsec3param_present = false;
    bool cds_present = false;
    bool cdnskey_present = false;
};

struct WhoisRdapInfo {
    bool found = false;
    std::string registrar;
    std::string created;
    std::string updated;
    std::string expires;
    std::vector<std::string> statuses;
    std::vector<std::string> nameservers;
    std::string raw_source_url;
};

struct AsnInfo {
    std::string ip;
    std::string asn;
    std::string as_name;
    std::string prefix;
    std::string country;
    std::string registry;
    std::string allocated;
    std::string source = "cymru";
};

struct ZoneTransferAttempt {
    std::string ns_host;
    std::string ns_ip;
    bool succeeded = false;
    size_t records_pulled = 0;
    std::string error;
};

struct TakeoverFinding {
    std::string hostname;
    std::vector<std::string> cname_chain;
    std::string matched_service;
    bool http_confirmed = false;
    std::string fingerprint_snippet;
};

struct SrvFinding {
    std::string service;
    std::string target;
    uint16_t port = 0;
    uint16_t priority = 0;
    uint16_t weight = 0;
};

struct TlsaFinding {
    std::string service;
    uint8_t cert_usage = 0;
    uint8_t selector = 0;
    uint8_t matching_type = 0;
    std::string data_hex;
};

struct SshfpFinding {
    uint8_t algorithm = 0;
    uint8_t fp_type = 0;
    std::string fingerprint_hex;
};

struct NsecWalkResult {
    bool attempted = false;
    bool zone_signed = false;
    bool wrapped = false;
    std::vector<std::string> names_from_bitmap_gaps;
    std::string note;
};

struct PtrSweepResult {
    bool attempted = false;
    std::string prefix_swept;
    size_t hosts_checked = 0;
    std::vector<std::pair<std::string,std::string>> ptrs;
};

struct DorkHit {
    std::string query;
    std::string title;
    std::string url;
    std::string snippet;
};

struct DorkQueryStatus {
    std::string query;
    long http_status = 0;
    bool blocked = false;
    std::string block_reason;
    size_t result_count = 0;
};

struct PassiveSourceStatus {
    std::string source_name;
    bool ok = false;
    bool rate_limited = false;
    std::string detail;
    size_t items_found = 0;
};

struct BgpSiblingPrefix {
    std::string asn;
    std::string prefix;
    std::string description;
};

struct Stage2SourceStatus {
    std::string source_name;
    bool ok = false;
    std::string detail;
    size_t items_found = 0;
};

struct Stage2SubdomainResult {
    bool attempted = false;
    std::vector<std::string> hostnames;
    std::unordered_map<std::string, std::unordered_set<std::string>> host_ips;
    std::vector<std::string> unresolved;
    std::vector<Stage2SourceStatus> source_status;
    std::chrono::milliseconds duration{0};
    std::chrono::milliseconds resolve_duration{0};
};

struct DnsEnumResult {
    std::string domain;

    std::vector<DnsRecord> records;

    std::unordered_map<std::string, DiscoveredHost> hosts;

    std::vector<ZoneTransferAttempt> axfr_attempts;
    EmailSecurityPosture mail_security;
    DnssecPosture dnssec;
    NsecWalkResult nsec_walk;

    std::vector<SrvFinding> srv_findings;
    std::vector<TlsaFinding> tlsa_findings;
    std::vector<SshfpFinding> sshfp_findings;  
    std::vector<TakeoverFinding> takeover_findings;
    PtrSweepResult ptr_sweep;

    WhoisRdapInfo domain_whois;
    std::vector<AsnInfo> asn_lookups;
    std::vector<BgpSiblingPrefix> sibling_prefixes;
    std::vector<std::string> wayback_urls_sample;
    std::vector<DorkHit> dork_hits;
    std::vector<DorkQueryStatus> dork_query_status;
    std::vector<PassiveSourceStatus> passive_source_status;

    bool wildcard_dns = false;
    std::string wildcard_ip_sample;

    std::chrono::milliseconds active_duration{0};
    std::chrono::milliseconds passive_duration{0};

    Stage2SubdomainResult stage2;
};

struct DnsEnumOptions {
    bool enabled       = false;
    bool do_active      = true;
    bool do_passive     = true;

    int  timeout_ms          = 2000;
    int  retries              = 2;
    int  brute_concurrency    = 200;
    int  active_concurrency   = 300;
    bool attempt_axfr         = true;
    bool skip_wildcard_filter = false;
    std::string wordlist_file;
    bool use_edns0            = true;

    bool   mutate_wordlist       = true;
    size_t mutation_max_candidates = 2000;
    bool   prefer_dork_for_subdomains = false;

    std::vector<std::string> extra_dkim_selectors;

    bool query_srv   = true;
    bool query_tlsa  = true;
    bool query_sshfp = true;
    bool query_email_crypto = true;
    std::vector<std::string> extra_email_locals; 
    std::vector<int> tlsa_ports = {443, 25};
    bool check_takeovers = true;
    bool nsec_walk = true;
    int  nsec_walk_max_steps = 200;

    bool   ptr_sweep_self  = true;
    bool   ptr_sweep_prefix = false;
    size_t ptr_sweep_max_hosts = 256;

    int    passive_timeout_ms = 6000;
    int    passive_concurrency = 8;
    bool   query_crtsh        = true;
    bool   query_certspotter  = true;
    bool   query_wayback      = true;
    bool   query_rdap         = true;
    bool   query_asn          = true;
    bool   query_ripestat     = true;
    bool   query_bgp_siblings = true;
    bool   query_hackertarget = true;
    bool   query_rapiddns     = true;
    bool   query_otx          = true;
    bool   query_urlscan      = true;
    size_t wayback_sample_cap = 50;
    bool        google_dork = false;
    std::string google_api_key;
    std::string google_cx;
    std::vector<std::string> extra_dork_templates;
    int         dork_results_per_query = 10;
    int         dork_max_queries_per_run = 12;

    bool        dork_discover_subdomains = true;

    bool run_stage2          = true;
    int  stage2_timeout_ms   = 10000;

    bool verbose      = false;
    std::string save_json_file;
};

DnsEnumResult run_dns_enum(const std::string& domain, const DnsEnumOptions& opts);
void print_dns_enum_result(const DnsEnumResult& result, const DnsEnumOptions& opts);
bool save_dns_enum_result(const DnsEnumResult& result, const std::string& path);

Stage2SubdomainResult run_stage2_subdomain_enum(const std::string& domain, int timeout_ms,
                                                 std::unordered_map<std::string, DiscoveredHost>* merge_into = nullptr,
                                                 int resolve_concurrency = 300,
                                                 bool use_edns0 = true,
                                                 int retries = 2);


void print_stage2_subdomain_result(const Stage2SubdomainResult& result, bool show_subdomain_list = true);

DnsEnumResult run_dns_enum_two_stage(const std::string& domain, const DnsEnumOptions& opts);

bool dns_query_generic(const std::string& qname, DnsRRType qtype,
                        const std::vector<std::string>& servers,
                        int timeout_ms, int retries,
                        std::vector<DnsRecord>& out_records,
                        std::string* used_server = nullptr);

struct AsyncDnsJob {
    std::string qname;
    DnsRRType   qtype;
    std::string tag;
};
struct AsyncDnsResult {
    std::string tag;
    std::string qname;
    DnsRRType   qtype;
    std::vector<DnsRecord> records;
    bool answered = false;
};
std::vector<AsyncDnsResult> dns_query_batch(const std::vector<AsyncDnsJob>& jobs,
                                             const std::vector<std::string>& servers,
                                             int timeout_ms, int concurrency,
                                             bool use_edns0 = true);
