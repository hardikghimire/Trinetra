#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <set>
#include <map>
#include <unordered_map>
#include <string>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <cassert>
#include <stdexcept>
#include <algorithm>
#include <chrono>
#include <iomanip>
#include <optional>
#include <thread>
#include <csignal>
#include <regex>
#include <future>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/select.h>
#include <poll.h>
#include <linux/errqueue.h>
#include <mutex>
#include <atomic>
#include "async_io.hpp"
#include "utils.hpp"
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/bio.h>

#if OPENSSL_VERSION_NUMBER < 0x10100000L
#  define COMPAT_SSL_library_init()         SSL_library_init()
#  define COMPAT_SSL_load_error_strings()   SSL_load_error_strings()
#  define COMPAT_OpenSSL_add_all_algorithms() OpenSSL_add_all_algorithms()
#else
#  define COMPAT_SSL_library_init()           ((void)0)
#  define COMPAT_SSL_load_error_strings()     ((void)0)
#  define COMPAT_OpenSSL_add_all_algorithms() ((void)0)
#endif

#include <zlib.h>         

#ifdef HAVE_BROTLI
#  include <brotli/decode.h>
#endif

#ifdef HAVE_ZSTD
#  include <zstd.h>
#endif

#include "probe.hpp"
#include <memory>
#include "termscan.hpp"  

static constexpr int MAX_RESPONSE = 65536;
static constexpr int CHUNK        = 4096;

extern std::atomic<bool> terminate_flag;
bool normalize_ip_string(const std::string& in, std::string& out);         
bool resolve_domain_to_ip(const std::string& domain, std::string& out_ip); 
bool custom_dns_configured();                                                       
bool resolve_ptr_via_configured_dns(const std::string& ip, std::string& out_domain);

namespace vlog {

inline bool color_enabled() {
    static const bool enabled = (isatty(fileno(stderr)) != 0);
    return enabled;
}

inline const char* RESET()  { return color_enabled() ? "\x1b[0m"  : ""; }
inline const char* BOLD()   { return color_enabled() ? "\x1b[1m"  : ""; }
inline const char* CYAN()   { return color_enabled() ? "\x1b[36m" : ""; } 
inline const char* GREEN()  { return color_enabled() ? "\x1b[32m" : ""; } 
inline const char* RED()    { return color_enabled() ? "\x1b[31m" : ""; } 
inline const char* YELLOW() { return color_enabled() ? "\x1b[33m" : ""; } 
inline const char* GRAY()   { return color_enabled() ? "\x1b[90m" : ""; } 
inline std::string pad(int level) { return std::string((size_t)level * 3, ' '); }
inline std::string clean(const std::string& s) {
    std::string o;
    o.reserve(s.size());
    for (unsigned char c : s) o += (c < 0x20 || c == 0x7f) ? '?' : static_cast<char>(c);
    return o;
}
inline void phase(bool verbose, const std::string& title) {
    if (!verbose) return;
    fprintf(stderr, "\n%s%s%s%s\n", CYAN(), BOLD(), clean(title).c_str(), RESET());
}

inline void line(bool verbose, const std::string& msg, int level = 1) {
    if (!verbose) return;
    fprintf(stderr, "%s%s·%s %s\n", pad(level).c_str(), GRAY(), RESET(), clean(msg).c_str());
}

inline void ok(bool verbose, const std::string& msg, int level = 1) {
    if (!verbose) return;
    fprintf(stderr, "%s%s✓%s %s\n", pad(level).c_str(), GREEN(), RESET(), clean(msg).c_str());
}

inline void fail(bool verbose, const std::string& msg, int level = 1) {
    if (!verbose) return;
    fprintf(stderr, "%s%s✗%s %s\n", pad(level).c_str(), RED(), RESET(), clean(msg).c_str());
}

inline void warn(bool verbose, const std::string& msg, int level = 1) {
    if (!verbose) return;
    fprintf(stderr, "%s%s!%s %s\n", pad(level).c_str(), YELLOW(), RESET(), clean(msg).c_str());
}

inline void kv(bool verbose, const std::string& key, const std::string& val, int level = 1) {
    if (!verbose) return;
    fprintf(stderr, "%s%s%-11s%s: %s\n", pad(level).c_str(), GRAY(), key.c_str(), RESET(), clean(val).c_str());
}

inline void section(bool verbose, const std::string& title) {
    if (!verbose) return;
    fprintf(stderr, "\n%s%s── %s ──%s\n", GRAY(), BOLD(), clean(title).c_str(), RESET());
}

} 

struct TlsCertInfo {
    std::string subject;         
    std::string issuer;           
    std::string not_before;       
    std::string not_after;        
    std::string serial;           
    std::string fingerprint_sha1; 
    std::string fingerprint_sha256; 
    std::vector<std::string> sans; 
    std::string tls_version;     
    std::string cipher;           
    bool        verify_ok = false; 
    std::string verify_error;     
    bool        populated = false; 

    void print(std::ostream &out) const {
        if (!populated) return;
        auto tls_emit = [&](const char *label, const std::string &val, size_t maxlen = 36) {
            if (val.empty()) return;
            std::string clean;
            clean.reserve(val.size());
            bool in_ws = false;
            for (unsigned char c : val) {
                if (c == '\r' || c == '\n' || c == '\t' || c == ' ') {
                    if (!in_ws) { clean += ' '; in_ws = true; }
                } else { clean += (char)c; in_ws = false; }
            }
            while (!clean.empty() && clean.front() == ' ') clean.erase(clean.begin());
            while (!clean.empty() && clean.back()  == ' ') clean.pop_back();
            if (clean.size() > maxlen) clean = clean.substr(0, maxlen - 3) + "...";
            ts::sanitize_inplace(clean);
            out << "  |  " << std::left << std::setw(13) << label << ": " << clean << "\n";
        };
        tls_emit("TLS version", tls_version);
        tls_emit("Cipher", cipher, 48);
        tls_emit("Subject", subject, 64);
        tls_emit("Issuer", issuer, 64);
        tls_emit("Not before", not_before);
        tls_emit("Not after", not_after);
        tls_emit("Serial", serial, 48);
        tls_emit("SHA-1", fingerprint_sha1, 64);
        tls_emit("SHA-256", fingerprint_sha256, 100);
        for (size_t i = 0; i < sans.size() && i < 8; ++i)
            tls_emit(i == 0 ? "SANs" : "", sans[i], 64);
        if (sans.size() > 8) tls_emit("", "(+" + std::to_string(sans.size() - 8) + " more)");
        tls_emit("Verify", verify_ok ? std::string("ok") : (verify_error.empty() ? std::string("failed") : verify_error), 64);
    }
};

static std::string asn1_time_to_str(const ASN1_TIME *t)
{
    if (!t) return "";
    BIO *bio = BIO_new(BIO_s_mem());
    ASN1_TIME_print(bio, t);
    char buf[128] = {};
    BIO_read(bio, buf, sizeof(buf) - 1);
    BIO_free(bio);
    return buf;
}

static std::string x509_name_to_str(X509_NAME *name)
{
    if (!name) return "";
    BIO *bio = BIO_new(BIO_s_mem());
    X509_NAME_print_ex(bio, name, 0, XN_FLAG_RFC2253);
    char buf[512] = {};
    BIO_read(bio, buf, sizeof(buf) - 1);
    BIO_free(bio);
    return buf;
}

static std::string hex_encode(const unsigned char *data, unsigned int len)
{
    static const char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 3);
    for (unsigned int i = 0; i < len; ++i) {
        if (i) out += ':';
        out += hex[(data[i] >> 4) & 0xf];
        out += hex[ data[i]       & 0xf];
    }
    return out;
}

static std::vector<std::string> extract_sans(X509 *cert)
{
    std::vector<std::string> out;
    GENERAL_NAMES *gnames = (GENERAL_NAMES *)X509_get_ext_d2i(
                                cert, NID_subject_alt_name, nullptr, nullptr);
    if (!gnames) return out;
    int n = sk_GENERAL_NAME_num(gnames);
    for (int i = 0; i < n; ++i) {
        GENERAL_NAME *gn = sk_GENERAL_NAME_value(gnames, i);
        if (gn->type == GEN_DNS) {
            const char *s = (const char *)ASN1_STRING_get0_data(gn->d.dNSName);
            int s_len = ASN1_STRING_length(gn->d.dNSName);
            if (s) {
                std::string dns(s, s_len > 0 ? (size_t)s_len : 0);
                std::replace(dns.begin(), dns.end(), '\0', '?');
                out.push_back("DNS:" + dns);
            }
        } else if (gn->type == GEN_IPADD) {
            const unsigned char *ip_bytes = ASN1_STRING_get0_data(gn->d.iPAddress);
            int ip_len = ASN1_STRING_length(gn->d.iPAddress);
            if (ip_len == 4) {
                char buf[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, ip_bytes, buf, sizeof(buf));
                out.push_back(std::string("IP:") + buf);
            } else if (ip_len == 16) {
                char buf[INET6_ADDRSTRLEN];
                inet_ntop(AF_INET6, ip_bytes, buf, sizeof(buf));
                out.push_back(std::string("IP:") + buf);
            }
        }
    }
    GENERAL_NAMES_free(gnames);
    return out;
}

static TlsCertInfo extract_tls_cert_info(SSL *ssl)
{
    TlsCertInfo info;
    info.populated = true;

    info.tls_version = SSL_get_version(ssl) ? SSL_get_version(ssl) : "unknown";
    const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
    info.cipher = cipher ? SSL_CIPHER_get_name(cipher) : "unknown";

    long vresult = SSL_get_verify_result(ssl);
    info.verify_ok = (vresult == X509_V_OK);
    if (!info.verify_ok)
        info.verify_error = X509_verify_cert_error_string(vresult);

    X509 *cert = SSL_get_peer_certificate(ssl);
    if (!cert) return info;

    info.subject = x509_name_to_str(X509_get_subject_name(cert));
    info.issuer  = x509_name_to_str(X509_get_issuer_name(cert));
    info.not_before = asn1_time_to_str(X509_get_notBefore(cert));
    info.not_after  = asn1_time_to_str(X509_get_notAfter(cert));

    {
        BIGNUM *bn = ASN1_INTEGER_to_BN(X509_get_serialNumber(cert), nullptr);
        if (bn) {
            char *hex = BN_bn2hex(bn);
            if (hex) { info.serial = hex; OPENSSL_free(hex); }
            BN_free(bn);
        }
    }

    {
        unsigned char sha1[EVP_MAX_MD_SIZE], sha256[EVP_MAX_MD_SIZE];
        unsigned int sha1_len = 0, sha256_len = 0;
        X509_digest(cert, EVP_sha1(),   sha1,   &sha1_len);
        X509_digest(cert, EVP_sha256(), sha256, &sha256_len);
        info.fingerprint_sha1   = hex_encode(sha1,   sha1_len);
        info.fingerprint_sha256 = hex_encode(sha256, sha256_len);
    }

    info.sans = extract_sans(cert);

    X509_free(cert);
    return info;
}

static std::string extract_header(const std::vector<u8> &resp,
                                  const std::string     &field_name)
{

    const size_t hard_cap = std::min(resp.size(), (size_t)8192);
    size_t header_end = hard_cap;

    for (size_t i = 0; i + 3 < hard_cap; ++i) {
        if (resp[i]=='\r' && resp[i+1]=='\n' && resp[i+2]=='\r' && resp[i+3]=='\n') {
            header_end = i + 4;
            break;
        }
    }
    if (header_end == hard_cap) {
        for (size_t i = 0; i + 1 < hard_cap; ++i) {
            if (resp[i]=='\n' && resp[i+1]=='\n') {
                header_end = i + 2;
                break;
            }
        }
    }
    const std::string needle_lc = [&]() {
        std::string n = field_name;
        for (char &c : n) c = (char)tolower((unsigned char)c);
        return n;
    }();

    size_t pos = 0;
    while (pos < header_end && resp[pos] != '\r' && resp[pos] != '\n') ++pos;
    if (pos < header_end && resp[pos] == '\r') ++pos;
    if (pos < header_end && resp[pos] == '\n') ++pos;

    while (pos < header_end) {
        size_t line_start = pos;
        while (pos < header_end && resp[pos] != '\r' && resp[pos] != '\n') ++pos;
        size_t line_end = pos;
        if (pos < header_end && resp[pos] == '\r') ++pos;
        if (pos < header_end && resp[pos] == '\n') ++pos;

        if (line_end == line_start) break; 
        size_t colon = line_start;
        while (colon < line_end && resp[colon] != ':') ++colon;
        if (colon >= line_end) continue;
        size_t field_len = colon - line_start;
        if (field_len != needle_lc.size()) continue;
        bool match = true;
        for (size_t k = 0; k < field_len; ++k) {
            if ((char)tolower((unsigned char)resp[line_start + k]) != needle_lc[k]) {
                match = false; break;
            }
        }
        if (!match) continue;
        size_t val_start = colon + 1;
        while (val_start < line_end &&
               (resp[val_start] == ' ' || resp[val_start] == '\t')) ++val_start;

        size_t val_end = line_end;
        while (val_end > val_start &&
               (resp[val_end - 1] == ' ' || resp[val_end - 1] == '\t')) --val_end;

        return std::string(resp.begin() + (std::ptrdiff_t)val_start,
                           resp.begin() + (std::ptrdiff_t)val_end);
    }
    return "";
}

static std::map<std::string, std::string> collect_all_headers(
    const std::vector<u8> &resp,
    std::vector<std::string> *dup_out = nullptr)
{
    std::map<std::string, std::string> headers;

    const size_t hard_cap = std::min(resp.size(), (size_t)8192);
    size_t header_end = hard_cap;

    for (size_t i = 0; i + 3 < hard_cap; ++i) {
        if (resp[i]=='\r' && resp[i+1]=='\n' && resp[i+2]=='\r' && resp[i+3]=='\n') {
            header_end = i + 4;
            break;
        }
    }
    if (header_end == hard_cap) {
        for (size_t i = 0; i + 1 < hard_cap; ++i) {
            if (resp[i]=='\n' && resp[i+1]=='\n') {
                header_end = i + 2;
                break;
            }
        }
    }

    size_t pos = 0;
    while (pos < header_end && resp[pos] != '\r' && resp[pos] != '\n') ++pos;
    if (pos < header_end && resp[pos] == '\r') ++pos;
    if (pos < header_end && resp[pos] == '\n') ++pos;

    while (pos < header_end) {
        size_t line_start = pos;
        while (pos < header_end && resp[pos] != '\r' && resp[pos] != '\n') ++pos;
        size_t line_end = pos;
        if (pos < header_end && resp[pos] == '\r') ++pos;
        if (pos < header_end && resp[pos] == '\n') ++pos;

        if (line_end == line_start) break;

        size_t colon = line_start;
        while (colon < line_end && resp[colon] != ':') ++colon;
        if (colon >= line_end) continue;

        std::string name(resp.begin() + (std::ptrdiff_t)line_start,
                         resp.begin() + (std::ptrdiff_t)colon);
        for (char &c : name) c = (char)tolower((unsigned char)c);

        size_t val_start = colon + 1;
        while (val_start < line_end &&
               (resp[val_start] == ' ' || resp[val_start] == '\t')) ++val_start;
        size_t val_end = line_end;
        while (val_end > val_start &&
               (resp[val_end - 1] == ' ' || resp[val_end - 1] == '\t')) --val_end;

        std::string value(resp.begin() + (std::ptrdiff_t)val_start,
                          resp.begin() + (std::ptrdiff_t)val_end);

        static const std::set<std::string> kMultiValueHeaders = { "set-cookie" };

        auto existing = headers.find(name);
        if (existing != headers.end()) {
            if (kMultiValueHeaders.count(name) && existing->second.size() < 4096 &&
                value.size() <= 1024 && existing->second.find(value) == std::string::npos) {
                existing->second += '\n';
                existing->second += value;
            }
            static const std::set<std::string> kIdentityHeaders = {
                "server", "x-powered-by", "content-length", "content-type",
                "via", "x-generator", "location", "transfer-encoding", "host"
            };
            if (dup_out && existing->second != value &&
                !kMultiValueHeaders.count(name) && kIdentityHeaders.count(name)) {
                std::string entry = name + ": \"" + existing->second + "\" | \"" + value + "\"";
                bool already_recorded = false;
                for (const auto &d : *dup_out) {
                    if (d == entry) { already_recorded = true; break; }
                }
                if (!already_recorded) dup_out->push_back(entry);
            }
            continue;
        }
        headers.emplace(std::move(name), std::move(value));
    }

    return headers;
}

static std::string extract_status_line(const std::vector<u8> &resp)
{
    const size_t limit = std::min(resp.size(), (size_t)256);
    std::string  s(resp.begin(), resp.begin() + (std::ptrdiff_t)limit);
    auto pos = s.find("\r\n");
    if (pos == std::string::npos) pos = s.find('\n');
    return pos != std::string::npos ? s.substr(0, pos) : s;
}

static int extract_status_code(const std::vector<u8> &resp)
{
    if (resp.size() < 12) return 0;
    if (resp[0]!='H'||resp[1]!='T'||resp[2]!='T'||resp[3]!='P'||resp[4]!='/') return 0;
    if (!isdigit(resp[9]) || !isdigit(resp[10]) || !isdigit(resp[11])) return 0;
    return (resp[9]-'0')*100 + (resp[10]-'0')*10 + (resp[11]-'0');
}

static std::string extract_title(const std::vector<u8> &resp)
{
    size_t limit = std::min(resp.size(), (size_t)65536);
    std::string html(resp.begin(), resp.begin() + (std::ptrdiff_t)limit);
    
    std::string lower_html = html;
    for (char &c : lower_html) {
        c = tolower((unsigned char)c);
    }
    
    size_t start = lower_html.find("<title");
    if (start == std::string::npos) {
        return "";
    }
    
    size_t gt = html.find('>', start);
    if (gt == std::string::npos) {
        return "";
    }
    
    size_t end = lower_html.find("</title>", gt);
    if (end == std::string::npos) {
        end = lower_html.find("</head", gt);
        if (end == std::string::npos) {
            end = lower_html.length();
        }
    }
    
    std::string title = html.substr(gt + 1, end - gt - 1);
    
    while (!title.empty() && isspace((unsigned char)title.front())) title.erase(title.begin());
    while (!title.empty() && isspace((unsigned char)title.back())) title.pop_back();
    
    {
        std::string decoded;
        decoded.reserve(title.size());
        for (size_t i = 0; i < title.size();) {
            if (title[i] == '&') {
                if (title.compare(i, 5, "&amp;") == 0)  { decoded += '&';  i += 5; continue; }
                if (title.compare(i, 4, "&lt;") == 0)   { decoded += '<';  i += 4; continue; }
                if (title.compare(i, 4, "&gt;") == 0)   { decoded += '>';  i += 4; continue; }
                if (title.compare(i, 6, "&quot;") == 0) { decoded += '"';  i += 6; continue; }
                if (title.compare(i, 5, "&#39;") == 0)  { decoded += '\''; i += 5; continue; }
                if (title.compare(i, 6, "&nbsp;") == 0) { decoded += ' ';  i += 6; continue; }
            }
            decoded += title[i++];
        }
        title.swap(decoded);
    }
    
    std::string result;
    bool last_was_space = false;
    for (char c : title) {
        if (isspace((unsigned char)c)) {
            if (!last_was_space) {
                result += ' ';
                last_was_space = true;
            }
        } else {
            result += c;
            last_was_space = false;
        }
    }
    
    while (!result.empty() && result.front() == ' ') result.erase(result.begin());
    while (!result.empty() && result.back() == ' ') result.pop_back();
    
    if (result.size() > 200) result = result.substr(0, 200) + "...";
    
    return result;
}

static bool basename_looks_interesting(const std::string &val)
{
    static const char *kPrefixes[] = {
        "manifest", "asset-manifest", "package", "version", "site"
    };
    std::string path = val;
    size_t qpos = path.find('?');
    if (qpos != std::string::npos) path = path.substr(0, qpos);
    size_t slash = path.find_last_of('/');
    std::string base = (slash == std::string::npos) ? path : path.substr(slash + 1);
    std::string lower = base;
    for (char &c : lower) c = (char)tolower((unsigned char)c);

    if (lower.size() < 5 || lower.compare(lower.size() - 5, 5, ".json") != 0)
        return false;
    for (auto *pfx : kPrefixes) {
        size_t plen = std::strlen(pfx);
        if (lower.compare(0, plen, pfx) != 0) continue;
        if (lower.size() == plen + 5) return true;             
        char sep = lower[plen];
        if (sep == '-' || sep == '.' || sep == '_') return true;
    }
    return false;
}

static bool path_looks_interesting(const std::string &lower_val)
{
    static const char *kSubstrs[] = {
        "/version", "/api/version", "/status", "/health"
    };
    for (auto *kw : kSubstrs)
        if (lower_val.find(kw) != std::string::npos) return true;
    return false;
}

static void scan_link_rel_manifest(const std::string &html, std::vector<std::string> &out,
                                   size_t cap)
{
    size_t pos = 0;
    while (out.size() < cap) {
        size_t lt = html.find("<link", pos);
        if (lt == std::string::npos) break;
        size_t gt = html.find('>', lt);
        if (gt == std::string::npos) break;
        gt = std::min(gt, lt + 500);
        std::string tag = html.substr(lt, gt - lt);
        pos = lt + 5;

        std::string tag_lc = tag;
        for (char &c : tag_lc) c = (char)tolower((unsigned char)c);
        if (tag_lc.find("rel=\"manifest\"") == std::string::npos &&
            tag_lc.find("rel='manifest'") == std::string::npos)
            continue;

        size_t hpos = tag_lc.find("href=");
        if (hpos == std::string::npos) continue;
        size_t qpos = hpos + 5;
        if (qpos >= tag.size() || (tag[qpos] != '"' && tag[qpos] != '\'')) continue;
        char quote = tag[qpos];
        size_t end = tag.find(quote, qpos + 1);
        if (end == std::string::npos) continue;
        std::string val = tag.substr(qpos + 1, end - qpos - 1);

        if (val.empty() || val[0] == '#') continue;
        if (val.rfind("http://", 0) == 0 || val.rfind("https://", 0) == 0 ||
            val.rfind("//", 0) == 0) continue;

        if (std::find(out.begin(), out.end(), val) == out.end())
            out.push_back(val);
    }
}

static std::vector<std::string> extract_asset_paths(const std::vector<u8> &resp)
{
    std::vector<std::string> out;
    const size_t limit = std::min(resp.size(), (size_t)65536);
    std::string html(resp.begin(), resp.begin() + (std::ptrdiff_t)limit);
    const size_t kCap = 12;
    scan_link_rel_manifest(html, out, kCap);
    auto scan_attr = [&](const char *attr) {
        size_t pos = 0;
        const size_t attr_len = std::strlen(attr);
        while (out.size() < kCap) {
            size_t apos = html.find(attr, pos);
            if (apos == std::string::npos) break;
            size_t qpos = apos + attr_len;
            if (qpos >= html.size() || html[qpos] != '"') { pos = apos + attr_len; continue; }
            size_t end = html.find('"', qpos + 1);
            if (end == std::string::npos) break;
            std::string val = html.substr(qpos + 1, end - qpos - 1);
            pos = end + 1;

            if (val.empty() || val[0] == '#') continue;
            if (val.rfind("http://", 0) == 0 || val.rfind("https://", 0) == 0 ||
                val.rfind("//", 0) == 0) continue;
            if (std::find(out.begin(), out.end(), val) != out.end()) continue;

            std::string lower = val;
            for (char &c : lower) c = (char)tolower((unsigned char)c);

            if (basename_looks_interesting(val) || path_looks_interesting(lower))
                out.push_back(val);
        }
    };

    scan_attr("href=");
    scan_attr("src=");
    return out;
}

static std::string extract_report_to_group(const std::vector<u8> &resp)
{
    std::string raw = extract_header(resp, "Report-To");
    if (raw.empty()) return "";
    size_t pos = raw.find("\"group\"");
    if (pos == std::string::npos) return "";
    pos = raw.find(':', pos);
    if (pos == std::string::npos) return "";
    pos = raw.find('"', pos);
    if (pos == std::string::npos) return "";
    size_t end = raw.find('"', pos + 1);
    if (end == std::string::npos) return "";
    return raw.substr(pos + 1, end - pos - 1);
}

static std::string extract_coop_report_to(const std::vector<u8> &resp)
{
    std::string raw = extract_header(resp, "Cross-Origin-Opener-Policy-Report-Only");
    if (raw.empty()) return "";
    size_t pos = raw.find("report-to=");
    if (pos == std::string::npos) return "";
    pos += strlen("report-to=");
    if (pos >= raw.size()) return "";
    if (raw[pos] == '"') {
        size_t end = raw.find('"', pos + 1);
        if (end == std::string::npos) return "";
        return raw.substr(pos + 1, end - pos - 1);
    }
    size_t end = raw.find_first_of("; \t", pos);
    return (end == std::string::npos) ? raw.substr(pos) : raw.substr(pos, end - pos);
}

struct HttpFingerprint {
    std::string phase;
    int         status_code  = 0;
    std::string status_line;
    std::string server;
    std::string osd_name;
    std::string powered_by;
    std::string title; 
    std::string via;
    std::string x_generator;
    std::string location;
    std::string redirect_url;
    bool        is_redirect  = false;
    bool        is_4xx       = false;
    bool        is_ssl       = false;
    std::string raw_snippet;
    TlsCertInfo tls_cert;

    std::map<std::string, std::string> raw_headers;

    std::vector<std::string> duplicate_headers;
    std::string               tamper_hint;

    std::vector<ts::Finding> term_findings;

    std::string x_amz_cf_pop;
    std::string x_amz_cf_id;
    std::string x_cache;
    std::string cf_ray;
    std::string cf_cache_status;
    std::string x_served_by;
    std::string x_cache_hits;
    std::string x_cache_lookup;
    std::string akamai_cache_key;
    std::string x_amz_request_id;
    std::string x_amz_id_2;
    std::string x_amz_version_id;
    std::string x_amz_sse;
    std::string x_amz_bucket_region;
    std::string x_amzn_request_id;
    std::string x_amzn_error_type;
    std::string x_via;
    std::string x_forwarded_for;
    std::string x_forwarded_proto;
    std::string x_real_ip;
    std::string x_haproxy_server_state;
    std::string x_varnish;
    std::string x_cacheable;
    std::string x_cache_status;
    std::string x_cache_expiry;
    std::string age;
    std::string x_drupal_cache;
    std::string x_drupal_dynamic_cache;
    std::string x_magento_cache_debug;
    std::string x_wordpress_cache;
    std::string x_prestashop_cache;
    std::string www_authenticate;
    std::string x_content_type_options;
    std::string strict_transport_security;
    std::string report_to_group;
    std::string coop_report_to_group;
    std::string x_newrelic_app_data;
    std::string x_request_id;
    std::string server_timing;
    std::string x_cloud_trace_context;
    std::string x_cdn;
    std::string x_edge_location;
    std::string x_edge_connect;
    std::string x_edgeconnect_config;
    std::string x_edgeconnect_method;
    std::string x_cache_key;
    std::string x_timer;
    std::string x_host;
    std::string x_backend;
    std::string x_backend_server;
    std::string x_orig_cache;
    std::string x_proxy_cache;
    std::string x_amz_storage_class;
    std::string x_amz_delete_marker;
    std::string x_amz_expiration;
    std::string x_amz_replication_status;
    std::string x_amz_request_charged;
    std::string x_google_cache_control;
    std::string x_google_cache_hit;
    std::string x_google_load_balancer;
    std::string x_google_backend;
    std::string x_google_appengine_app;
    std::string x_google_appengine_country;
    std::string x_guploader;
    std::string x_gcs_bucket;
    std::string x_gcs_object_generation;
    std::string x_ms_edge_ref;
    std::string x_ms_request_id;
    std::string x_ms_client_request_id;
    std::string x_ms_correlation_request_id;
    std::string x_azure_ref;
    std::string x_azure_request_id;
    std::string x_msedge_ref;
    std::string x_lb_node;
    std::string x_lb_tag;
    std::string x_lb_instance;
    std::string x_lb_server;
    std::string x_lb_backend;
    std::string x_proxy_id;
    std::string x_proxy_server;
    std::string x_proxy_backend;
    std::string x_haproxy_node;
    std::string x_haproxy_backend;
    std::string x_haproxy_config;
    std::string x_nginx_cache_status;
    std::string x_nginx_proxy;
    std::string x_cache_id;
    std::string x_cache_ttl;
    std::string x_cache_time;
    std::string x_cache_request;
    std::string x_cache_response;
    std::string x_cache_info;
    std::string x_squid_error;
    std::string x_squid_request_id;
    std::string x_varnish_cache;
    std::string x_varnish_age;
    std::string x_varnish_backend;
    std::string x_varnish_session;
    std::string x_varnish_hit;
    std::string x_varnish_ttl;
    std::string x_auth_token;
    std::string x_auth_request_redirect;
    std::string x_auth_request_url;
    std::string x_auth_user;
    std::string x_auth_user_groups;
    std::string x_auth_service;
    std::string x_csrf_token;
    std::string x_csrf_param;
    std::string x_csrf_header;
    std::string x_debug;
    std::string x_debug_token;
    std::string x_debug_token_link;
    std::string x_drupal_route;
    std::string x_drupal_ajax_token;
    std::string x_wordpress_theme;
    std::string x_wordpress_plugin;
    std::string x_magento_store;
    std::string x_magento_theme;
    std::string x_magento_layout;
    std::string x_prestashop_store;
    std::string x_prestashop_theme;
    std::string x_response_time;
    std::string x_execution_time;
    std::string x_process_time;
    std::string x_generator_duration;
    std::string x_powered_by_duration;
    std::string x_ratelimit_limit;
    std::string x_ratelimit_remaining;
    std::string x_ratelimit_reset;
    std::string x_ratelimit_retry_after;
    std::string x_ratelimit_resource;
    std::string x_mailer;
    std::string x_php_script;
    std::string x_php_origin;
    std::string x_object_version;
    std::string x_object_delete_marker;
    std::string x_object_expiry;
    std::string x_object_storage_class;
    std::string x_bucket_location;
    std::string x_bucket_versioning;

    std::string x_jenkins;
    std::string x_hudson;
    std::string x_teamcity_node_id;
    std::string x_gitlab_meta;
    std::string x_harness_account;

    std::string meta_generator;
    std::string meta_software;
    std::string meta_author;
    std::string meta_developer;
    std::string meta_framework;
    std::string meta_cms;
    std::string meta_powered_by;
    std::string meta_built_with;
    std::string meta_created_by;
    std::string meta_application_name;
    std::string meta_progid;
    std::string meta_msapplication_config;
    std::string meta_msapplication_tile_image;
    std::string meta_msapplication_tile_color;
    std::string meta_apple_title;
    std::string meta_apple_capable;
    std::vector<std::string> html_comments;   
    std::vector<std::string> link_platform_paths; 
    std::vector<std::string> js_globals;   
    std::string body_platform_hint;        
    std::vector<std::string> spa_locations;

    void print(std::ostream &out,
               std::set<std::string> *seen_keys = nullptr,
               const std::string    &title_override = "",
               const std::set<std::string> *shown_values = nullptr) const {
        auto emit = [&](const std::string &label, const std::string &val) {
	    if (val.empty()) return;
	    if (seen_keys && seen_keys->count(label)) return;
	    if (shown_values) {
		std::string lv = val;
		for (char &c : lv) c = (char)tolower((unsigned char)c);
		if (shown_values->count(lv)) return;
	    }
	    if (seen_keys) seen_keys->insert(label);

	    std::string clean;
	    clean.reserve(val.size());
	    bool in_ws = false;
	    for (unsigned char c : val) {
		if (c == '\r' || c == '\n' || c == '\t' || c == ' ') {
		    if (!in_ws) { clean += ' '; in_ws = true; }
		} else { clean += (char)c; in_ws = false; }
	    }
	    while (!clean.empty() && clean.front() == ' ') clean.erase(clean.begin());
	    while (!clean.empty() && clean.back()  == ' ') clean.pop_back();

	    static constexpr size_t VAL_MAX = 80;
	    if (clean.size() > VAL_MAX) clean = clean.substr(0, VAL_MAX - 3) + "...";
	    ts::sanitize_inplace(clean);

	    out << "|  " << std::left << std::setw(13) << label << ": " << "\033[32m" << clean << "\033[0m" << "\n";
	};

        emit("Server",       server);
        emit("osd-name",     osd_name);
        emit("X-Powered-By", powered_by);
        emit("Report-To",    report_to_group);
        emit("COOP-Report",  coop_report_to_group);
        if (!title_override.empty())
            emit("Title", title_override);
        else
            emit("Title", title);
        {
            std::string via_display = via;
            auto sp = via_display.find(' ');
            if (sp != std::string::npos)
                via_display = via_display.substr(sp + 1);
            while (!via_display.empty() && via_display.front() == ' ')
                via_display.erase(via_display.begin());
            {
                std::string lower = via_display;
                for (char &c : lower) c = (char)tolower((unsigned char)c);
                if (lower.find("cloudfront") != std::string::npos)
                    via_display = "CloudFront";
            }
            emit("Proxy", via_display);
        }
        emit("X-Generator",  x_generator);
        if (!redirect_url.empty() && redirect_url != location)
            emit("Redirect->", redirect_url);

        emit("X-Amz-Cf-Pop",           x_amz_cf_pop);
        emit("X-Amz-Cf-Id",            x_amz_cf_id);
        emit("X-Cache",                x_cache);
        emit("CF-Ray",                 cf_ray);
        emit("CF-Cache-Status",        cf_cache_status);
        emit("X-Served-By",            x_served_by);
        emit("X-Cache-Hits",           x_cache_hits);
        emit("X-Cache-Lookup",         x_cache_lookup);
        emit("Akamai-X-Get-Cache-Key", akamai_cache_key);
        emit("X-Amz-Request-Id",       x_amz_request_id);
        emit("X-Amz-Id-2",             x_amz_id_2);
        emit("x-amz-version-id",       x_amz_version_id);
        emit("X-Amz-SSE",              x_amz_sse);
        emit("X-Amz-Bucket-Region",    x_amz_bucket_region);
        emit("X-Amzn-RequestId",       x_amzn_request_id);
        emit("X-Amzn-Error-Type",      x_amzn_error_type);
        emit("X-Via",                  x_via);
        emit("X-Forwarded-For",        x_forwarded_for);
        emit("X-Forwarded-Proto",      x_forwarded_proto);
        emit("X-Real-IP",              x_real_ip);
        emit("X-Haproxy-Server-State", x_haproxy_server_state);
        emit("X-Varnish",              x_varnish);
        emit("X-Cacheable",            x_cacheable);
        emit("X-Cache-Status",         x_cache_status);
        emit("X-Cache-Expiry",         x_cache_expiry);
        emit("Age",                    age);
        emit("X-Drupal-Cache",         x_drupal_cache);
        emit("X-Drupal-Dynamic-Cache", x_drupal_dynamic_cache);
        emit("X-Magento-Cache-Debug",  x_magento_cache_debug);
        emit("X-WordPress-Cache",      x_wordpress_cache);
        emit("X-Prestashop-Cache",     x_prestashop_cache);
        emit("WWW-Authenticate",       www_authenticate);
        emit("X-NewRelic-App-Data",    x_newrelic_app_data);
        emit("X-Request-Id",           x_request_id);
        emit("Server-Timing",          server_timing);
        emit("X-Cloud-Trace-Context",  x_cloud_trace_context);
        emit("X-CDN",                  x_cdn);
        emit("X-Edge-Location",        x_edge_location);
        emit("X-Edge-Connect",         x_edge_connect);
        emit("X-EdgeConnect-Config",   x_edgeconnect_config);
        emit("X-EdgeConnect-Method",   x_edgeconnect_method);
        emit("X-Cache-Key",            x_cache_key);
        emit("X-Timer",                x_timer);
        emit("X-Host",                 x_host);
        emit("X-Backend",              x_backend);
        emit("X-Backend-Server",       x_backend_server);
        emit("X-Orig-Cache",           x_orig_cache);
        emit("X-Proxy-Cache",          x_proxy_cache);
        emit("X-Amz-Storage-Class",    x_amz_storage_class);
        emit("X-Amz-Delete-Marker",    x_amz_delete_marker);
        emit("X-Amz-Expiration",       x_amz_expiration);
        emit("X-Amz-Replication",      x_amz_replication_status);
        emit("X-Amz-Req-Charged",      x_amz_request_charged);
        emit("X-Google-Cache-Control", x_google_cache_control);
        emit("X-Google-Cache-Hit",     x_google_cache_hit);
        emit("X-Google-LB",            x_google_load_balancer);
        emit("X-Google-Backend",       x_google_backend);
        emit("X-GAE-App",              x_google_appengine_app);
        emit("X-GAE-Country",          x_google_appengine_country);
        emit("X-GUploader",            x_guploader);
        emit("X-GCS-Bucket",           x_gcs_bucket);
        emit("X-GCS-Object-Gen",       x_gcs_object_generation);
        emit("X-MS-Edge-Ref",          x_ms_edge_ref);
        emit("X-MS-RequestId",         x_ms_request_id);
        emit("X-MS-Client-RequestId",  x_ms_client_request_id);
        emit("X-MS-Correlation-ReqId", x_ms_correlation_request_id);
        emit("X-Azure-Ref",            x_azure_ref);
        emit("X-Azure-RequestId",      x_azure_request_id);
        emit("X-MSEdge-Ref",           x_msedge_ref);
        emit("X-LB-Node",              x_lb_node);
        emit("X-LB-Tag",               x_lb_tag);
        emit("X-LB-Instance",          x_lb_instance);
        emit("X-LB-Server",            x_lb_server);
        emit("X-LB-Backend",           x_lb_backend);
        emit("X-Proxy-Id",             x_proxy_id);
        emit("X-Proxy-Server",         x_proxy_server);
        emit("X-Proxy-Backend",        x_proxy_backend);
        emit("X-HAProxy-Node",         x_haproxy_node);
        emit("X-HAProxy-Backend",      x_haproxy_backend);
        emit("X-HAProxy-Config",       x_haproxy_config);
        emit("X-Nginx-Cache-Status",   x_nginx_cache_status);
        emit("X-Nginx-Proxy",          x_nginx_proxy);
        emit("X-Cache-Id",             x_cache_id);
        emit("X-Cache-TTL",            x_cache_ttl);
        emit("X-Cache-Time",           x_cache_time);
        emit("X-Cache-Request",        x_cache_request);
        emit("X-Cache-Response",       x_cache_response);
        emit("X-Cache-Info",           x_cache_info);
        emit("X-Squid-Error",          x_squid_error);
        emit("X-Squid-Request-Id",     x_squid_request_id);
        emit("X-Varnish-Cache",        x_varnish_cache);
        emit("X-Varnish-Age",          x_varnish_age);
        emit("X-Varnish-Backend",      x_varnish_backend);
        emit("X-Varnish-Session",      x_varnish_session);
        emit("X-Varnish-Hit",          x_varnish_hit);
        emit("X-Varnish-TTL",          x_varnish_ttl);
        emit("X-Auth-Token",           x_auth_token);
        emit("X-Auth-Req-Redirect",    x_auth_request_redirect);
        emit("X-Auth-Req-URL",         x_auth_request_url);
        emit("X-Auth-User",            x_auth_user);
        emit("X-Auth-User-Groups",     x_auth_user_groups);
        emit("X-Auth-Service",         x_auth_service);
        emit("X-CSRF-Token",           x_csrf_token);
        emit("X-CSRF-Param",           x_csrf_param);
        emit("X-CSRF-Header",          x_csrf_header);
        emit("X-Debug",                x_debug);
        emit("X-Debug-Token",          x_debug_token);
        emit("X-Debug-Token-Link",     x_debug_token_link);
        emit("X-Drupal-Route",         x_drupal_route);
        emit("X-Drupal-Ajax-Token",    x_drupal_ajax_token);
        emit("X-WordPress-Theme",      x_wordpress_theme);
        emit("X-WordPress-Plugin",     x_wordpress_plugin);
        emit("X-Magento-Store",        x_magento_store);
        emit("X-Magento-Theme",        x_magento_theme);
        emit("X-Magento-Layout",       x_magento_layout);
        emit("X-Prestashop-Store",     x_prestashop_store);
        emit("X-Prestashop-Theme",     x_prestashop_theme);
        emit("X-Response-Time",        x_response_time);
        emit("X-Execution-Time",       x_execution_time);
        emit("X-Process-Time",         x_process_time);
        emit("X-Generator-Duration",   x_generator_duration);
        emit("X-Powered-By-Duration",  x_powered_by_duration);
        emit("X-RateLimit-Limit",      x_ratelimit_limit);
        emit("X-RateLimit-Remaining",  x_ratelimit_remaining);
        emit("X-RateLimit-Reset",      x_ratelimit_reset);
        emit("X-RateLimit-Retry-After",x_ratelimit_retry_after);
        emit("X-RateLimit-Resource",   x_ratelimit_resource);
        emit("X-Mailer",               x_mailer);
        emit("X-PHP-Script",           x_php_script);
        emit("X-PHP-Origin",           x_php_origin);
        emit("X-Object-Version",       x_object_version);
        emit("X-Object-Delete-Marker", x_object_delete_marker);
        emit("X-Object-Expiry",        x_object_expiry);
        emit("X-Object-Storage-Class", x_object_storage_class);
        emit("X-Bucket-Location",      x_bucket_location);
        emit("X-Bucket-Versioning",    x_bucket_versioning);
        emit("X-Jenkins",             x_jenkins);
        emit("X-Hudson",              x_hudson);
        emit("X-TeamCity-NodeId",     x_teamcity_node_id);
        emit("X-Gitlab-Meta",         x_gitlab_meta);
        emit("X-Harness-Account",     x_harness_account);
        emit("meta:generator",      meta_generator);
        emit("meta:software",       meta_software);
        emit("meta:author",         meta_author);
        emit("meta:developer",      meta_developer);
        emit("meta:framework",      meta_framework);
        emit("meta:cms",            meta_cms);
        emit("meta:powered-by",     meta_powered_by);
        emit("meta:built-with",     meta_built_with);
        emit("meta:created-by",     meta_created_by);
        emit("meta:app-name",       meta_application_name);
        emit("meta:progid",         meta_progid);
        emit("meta:ms-config",      meta_msapplication_config);
        emit("meta:ms-tile-img",    meta_msapplication_tile_image);
        emit("meta:ms-tile-color",  meta_msapplication_tile_color);
        emit("meta:apple-title",    meta_apple_title);
        emit("meta:apple-capable",  meta_apple_capable);
        if (!body_platform_hint.empty())
            emit("Body Platform", "[" + body_platform_hint + "]");
        if (!tamper_hint.empty())
            emit("TAMPER?", "[" + tamper_hint + "]");
        for (size_t di = 0; di < duplicate_headers.size() && di < 5; ++di) {
            emit("Dup Header", duplicate_headers[di]);
        }
        for (size_t si = 0; si < spa_locations.size() && si < 5; ++si) {
            emit("SPA-Location", spa_locations[si]);
        }
	if (!html_comments.empty()) {
	    for (const auto &c : html_comments) {
		if (seen_keys && seen_keys->count("html_comment:" + c)) continue;
		if (seen_keys) seen_keys->insert("html_comment:" + c);
		std::string val = c.size() > 42 ? c.substr(0, 39) + "..." : c;
		ts::sanitize_inplace(val);
		out << std::left << std::setw(13) << "HTML-Comment" << val << "\n";
	    }
	}

	if (!link_platform_paths.empty()) {
	    for (const auto &lp : link_platform_paths) {
		if (seen_keys && seen_keys->count("link_path:" + lp)) continue;
		if (seen_keys) seen_keys->insert("link_path:" + lp);
		std::string val = lp.size() > 42 ? lp.substr(0, 39) + "..." : lp;
		ts::sanitize_inplace(val);
		out << std::left << std::setw(13) << "Link-Path" << val << "\n";
	    }
	}

	if (!js_globals.empty()) {
	    for (const auto &g : js_globals) {
		if (seen_keys && seen_keys->count("js_global:" + g)) continue;
		if (seen_keys) seen_keys->insert("js_global:" + g);
		std::string val = g.size() > 42 ? g.substr(0, 39) + "..." : g;
		out << std::left << std::setw(13) << "JS-Global" << val << "\n";
	    }
	}

        tls_cert.print(out);
    }
};

std::string g_signature_conf_path = "/usr/share/shiv/signatures.conf";

struct PathSigEntry { std::string needle; std::string label; };
struct AttrSigEntry { std::string attr;   std::string label; };

struct IdentityHeaderSpec { std::string header; std::string label; bool bare; };

struct PlatformRule {
    enum class Kind {
        PathContains,
        JsGlobalEq,
        CommentContains,
        MetaGeneratorContains,
        FieldAnyNonEmpty,
        BodyContains,
        HeaderValueContains
    };
    Kind        kind;
    std::string arg;
    std::string header;
    int         weight = 1;
};

struct SuppressRule {
    std::string trigger_platform;
    int         trigger_min_score = 0;
    std::string suppressed_platform;
};

class PlatformSignatureSet {
public:
    std::vector<std::string>                         js_globals;
    std::vector<PathSigEntry>                         path_sigs;
    std::vector<AttrSigEntry>                         attr_sigs;
    std::map<std::string, std::vector<PlatformRule>>  platform_rules;
    std::vector<std::string>                          meta_hint_platforms;
    std::vector<SuppressRule>                          suppress_rules;
    std::vector<IdentityHeaderSpec>                    identity_headers;
    std::shared_ptr<ts::TermSet>                       terms;

    static PlatformSignatureSet loadFromFile(const std::string &path);
};

namespace platform_sig_detail {

static inline std::string trim(const std::string &s)
{
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

static inline std::vector<std::string> split_pipe(const std::string &line)
{
    std::vector<std::string> parts;
    size_t start = 0;
    while (true) {
        size_t p = line.find('|', start);
        if (p == std::string::npos) { parts.push_back(line.substr(start)); break; }
        parts.push_back(line.substr(start, p - start));
        start = p + 1;
    }
    return parts;
}

static inline std::vector<std::string> split_comma(const std::string &s)
{
    std::vector<std::string> parts;
    size_t start = 0;
    while (true) {
        size_t p = s.find(',', start);
        if (p == std::string::npos) { parts.push_back(trim(s.substr(start))); break; }
        parts.push_back(trim(s.substr(start, p - start)));
        start = p + 1;
    }
    return parts;
}

}

PlatformSignatureSet PlatformSignatureSet::loadFromFile(const std::string &path)
{
    using namespace platform_sig_detail;

    ts::MappedFile mf;
    {
        std::string merr;
        if (!mf.open(path, ts::kMaxSigFileBytes, &merr))
            throw std::runtime_error(merr);
    }
    const std::string_view whole = mf.view();
    const uint64_t src_hash = ts::hash64(whole.data(), whole.size());

    PlatformSignatureSet sigs;
    sigs.terms = std::make_shared<ts::TermSet>();
    const bool terms_cached = sigs.terms->load_cache_any(path, src_hash, whole.size());
    bool terms_added = false;
    size_t terms_skipped = 0;

    std::string section;
    std::string current_platform;

    std::string raw_line;
    size_t lineno = 0;
    size_t cursor = 0;
    while (cursor < whole.size()) {
        const void *nlp = std::memchr(whole.data() + cursor, '\n', whole.size() - cursor);
        const size_t eol = nlp ? (size_t)(static_cast<const char *>(nlp) - whole.data()) : whole.size();
        std::string_view lv = whole.substr(cursor, eol - cursor);
        cursor = nlp ? eol + 1 : whole.size();
        ++lineno;
        if (lv.size() > 8192)
            throw std::runtime_error(path + ":" + std::to_string(lineno) + ": line longer than 8192 bytes");
        if (section == "terms" && ts::trim_sv(lv).substr(0, 1) != "[") {
            std::string_view t = ts::trim_sv(lv);
            if (t.empty() || t[0] == '#') continue;
            if (terms_cached) continue;
            std::string terr;
            if (!sigs.terms->add_line(t, &terr)) {
                if (++terms_skipped <= 10)
                    std::cerr << "[web-fp] " << path << ":" << lineno << ": skipped bad [terms] entry: "
                              << ts::sanitized(terr) << "\n";
                continue;
            }
            terms_added = true;
            continue;
        }
        raw_line.assign(lv.data(), lv.size());
        if (!raw_line.empty() && raw_line.back() == '\r') raw_line.pop_back();
        std::string line = raw_line;
        while (!line.empty() && (line.back() == ' ' || line.back() == '\t')) line.pop_back();
        std::string check = trim(line);
        if (check.empty() || check[0] == '#') continue;

        if (check.front() == '[' && check.back() == ']') {
            section = check.substr(1, check.size() - 2);
            current_platform.clear();
            static const std::string kPlatformPrefix = "platform.";
            if (section.rfind(kPlatformPrefix, 0) == 0) {
                current_platform = section.substr(kPlatformPrefix.size());
                sigs.platform_rules.emplace(current_platform, std::vector<PlatformRule>{});
            }
            continue;
        }

        if (section == "jsglobals") {
            sigs.js_globals.push_back(check);
        }
        else if (section == "paths") {
            auto f = split_pipe(line);
            if (f.size() != 2) {
                throw std::runtime_error(path + ":" + std::to_string(lineno) +
                                          ": [paths] entry needs 'needle|label'");
            }
            sigs.path_sigs.push_back({ trim(f[0]), trim(f[1]) });
        }
        else if (section == "attrs") {
            auto f = split_pipe(line);
            if (f.size() != 2) {
                throw std::runtime_error(path + ":" + std::to_string(lineno) +
                                          ": [attrs] entry needs 'attr|label'");
            }
            sigs.attr_sigs.push_back({ f[0], trim(f[1]) });
        }
        else if (section == "meta_hint_platforms") {
            sigs.meta_hint_platforms.push_back(check);
        }
        else if (section == "identity_headers") {
            auto f = split_pipe(line);
            if (f.size() != 3) {
                throw std::runtime_error(path + ":" + std::to_string(lineno) +
                                          ": [identity_headers] entry needs 'header|label|bare'");
            }
            IdentityHeaderSpec spec;
            spec.header = trim(f[0]);
            spec.label  = trim(f[1]);
            std::string bare_str = trim(f[2]);
            for (char &c : bare_str) c = (char)tolower((unsigned char)c);
            if (bare_str == "true" || bare_str == "1")       spec.bare = true;
            else if (bare_str == "false" || bare_str == "0") spec.bare = false;
            else {
                throw std::runtime_error(path + ":" + std::to_string(lineno) +
                                          ": [identity_headers] bare flag must be true/false");
            }
            sigs.identity_headers.push_back(std::move(spec));
        }
        else if (section == "suppress") {
            auto f = split_pipe(line);
            if (f.size() != 2) {
                throw std::runtime_error(path + ":" + std::to_string(lineno) +
                                          ": [suppress] entry needs 'Platform>=N|SuppressedPlatform'");
            }
            size_t ge = f[0].find(">=");
            if (ge == std::string::npos) {
                throw std::runtime_error(path + ":" + std::to_string(lineno) +
                                          ": [suppress] trigger must look like 'Platform>=N'");
            }
            SuppressRule r;
            r.trigger_platform    = trim(f[0].substr(0, ge));
            {
	        const std::string num = trim(f[0].substr(ge + 2));
	        char *endp = nullptr;
	        long v = std::strtol(num.c_str(), &endp, 10);
	        if (endp == num.c_str() || *endp != '\0') {
		    throw std::runtime_error(path + ":" + std::to_string(lineno) +
		                              ": [suppress] score must be a valid integer");
	        }
	        r.trigger_min_score = static_cast<int>(v);
	    }
            r.suppressed_platform = trim(f[1]);
            sigs.suppress_rules.push_back(std::move(r));
        }
        else if (!current_platform.empty()) {
            auto f = split_pipe(line);
            if (f.size() != 3) {
                throw std::runtime_error(path + ":" + std::to_string(lineno) +
                                          ": platform rule needs 'kind|arg|weight'");
            }
            std::string kind_str = trim(f[0]);
            PlatformRule rule;
            rule.arg    = f[1];
            {
	        const std::string num = trim(f[2]);
	        char *endp = nullptr;
	        long v = std::strtol(num.c_str(), &endp, 10);
	        if (endp == num.c_str() || *endp != '\0') {
		    throw std::runtime_error(path + ":" + std::to_string(lineno) +
		                              ": platform rule weight must be a valid integer");
	        }
	        rule.weight = static_cast<int>(v);
	    }

            if      (kind_str == "path_contains")           rule.kind = PlatformRule::Kind::PathContains;
            else if (kind_str == "jsglobal_eq")              rule.kind = PlatformRule::Kind::JsGlobalEq;
            else if (kind_str == "comment_contains")         rule.kind = PlatformRule::Kind::CommentContains;
            else if (kind_str == "meta_generator_contains")  rule.kind = PlatformRule::Kind::MetaGeneratorContains;
            else if (kind_str == "field_any_nonempty")       rule.kind = PlatformRule::Kind::FieldAnyNonEmpty;
            else if (kind_str == "body_contains") {
                rule.kind = PlatformRule::Kind::BodyContains;
                for (char &c : rule.arg) c = (char)tolower((unsigned char)c);
            }
            else if (kind_str == "header_contains") {
                rule.kind = PlatformRule::Kind::HeaderValueContains;
                size_t eq = rule.arg.find('=');
                if (eq == std::string::npos) {
                    throw std::runtime_error(path + ":" + std::to_string(lineno) +
                                              ": header_contains arg must be 'Header=needle'");
                }
                rule.header = trim(rule.arg.substr(0, eq));
                rule.arg    = trim(rule.arg.substr(eq + 1));
                for (char &c : rule.header) { c = (char)tolower((unsigned char)c); if (c == '_') c = '-'; }
                for (char &c : rule.arg)    c = (char)tolower((unsigned char)c);
                if (rule.header.empty() || rule.arg.empty()) {
		    throw std::runtime_error(path + ":" + std::to_string(lineno) +
				              ": header_contains needs both a header name and a needle");
		}
            }
            else {
                throw std::runtime_error(path + ":" + std::to_string(lineno) +
                                          ": unknown rule kind '" + kind_str + "'");
            }
            sigs.platform_rules[current_platform].push_back(std::move(rule));
        }
    }

    if (terms_skipped > 10)
        std::cerr << "[web-fp] " << path << ": " << (terms_skipped - 10) << " more bad [terms] entries skipped\n";

    if (!terms_cached) {
        std::string berr;
        if (terms_added) {
            if (!sigs.terms->build(&berr))
                throw std::runtime_error(path + ": [terms] " + berr);
            if (terms_skipped == 0)
                (void)sigs.terms->save_cache_any(path, src_hash, whole.size());
        }
    }

    return sigs;
}

static const PlatformSignatureSet &platform_signatures()
{
    static const PlatformSignatureSet sigs = [] {
        try {
            return PlatformSignatureSet::loadFromFile(g_signature_conf_path);
        } catch (const std::exception &e) {
            std::cerr << "[web-fp] failed to load signatures.conf: " << e.what()
                      << " -- platform/CMS detection disabled for this run\n";
            return PlatformSignatureSet{};
        }
    }();
    return sigs;
}

static std::vector<std::string> extract_spa_locations(const std::string &body);

static void extract_html_body_signals(const std::vector<u8> &resp,
                                      HttpFingerprint        &fp)
{
    size_t body_start = 0;
    const size_t limit = std::min(resp.size(), (size_t)MAX_RESPONSE);

    for (size_t i = 0; i + 3 < limit; ++i) {
        if (resp[i]=='\r' && resp[i+1]=='\n' && resp[i+2]=='\r' && resp[i+3]=='\n') {
            body_start = i + 4;
            break;
        }
    }
    if (body_start == 0) {
        for (size_t i = 0; i + 1 < limit; ++i) {
            if (resp[i]=='\n' && resp[i+1]=='\n') {
                body_start = i + 2;
                break;
            }
        }
    }

    std::string body(resp.begin() + (std::ptrdiff_t)body_start,
                     resp.begin() + (std::ptrdiff_t)limit);

    std::string lbody = body;
    for (char &c : lbody) c = (char)tolower((unsigned char)c);

    {
        auto get_attr = [](const std::string &tag, const std::string &attr_lc) -> std::string {
            std::string ltag = tag;
            for (char &c : ltag) c = (char)tolower((unsigned char)c);

            size_t pos = 0;
            while (pos < ltag.size()) {
                size_t ap = ltag.find(attr_lc, pos);
                if (ap == std::string::npos) break;
                if (ap > 0 && !isspace((unsigned char)ltag[ap - 1])) { pos = ap + 1; continue; }
                size_t after = ap + attr_lc.size();
                while (after < ltag.size() && ltag[after] == ' ') ++after;
                if (after >= ltag.size() || ltag[after] != '=') { pos = ap + 1; continue; }
                ++after;
                while (after < ltag.size() && ltag[after] == ' ') ++after;
                if (after >= ltag.size()) break;
                char q = ltag[after];
                if (q == '"' || q == '\'') {
                    ++after;
                    size_t vend = tag.find(q, after);
                    if (vend == std::string::npos) vend = tag.size();
                    std::string v = tag.substr(after, vend - after);
                    while (!v.empty() && isspace((unsigned char)v.front())) v.erase(v.begin());
                    while (!v.empty() && isspace((unsigned char)v.back()))  v.pop_back();
                    return v;
                } else {
                    size_t vend = after;
                    while (vend < tag.size() && !isspace((unsigned char)tag[vend]) &&
                           tag[vend] != '>' && tag[vend] != '"' && tag[vend] != '\'') ++vend;
                    std::string v = tag.substr(after, vend - after);
                    while (!v.empty() && isspace((unsigned char)v.front())) v.erase(v.begin());
                    while (!v.empty() && isspace((unsigned char)v.back()))  v.pop_back();
                    return v;
                }
            }
            return "";
        };

        size_t scan_pos = 0;
        while (scan_pos < body.size()) {
            size_t mp = std::string::npos;
            for (size_t k = scan_pos; k + 5 <= body.size(); ++k) {
                if (tolower((unsigned char)body[k])   == '<' &&
                    tolower((unsigned char)body[k+1]) == 'm' &&
                    tolower((unsigned char)body[k+2]) == 'e' &&
                    tolower((unsigned char)body[k+3]) == 't' &&
                    tolower((unsigned char)body[k+4]) == 'a' &&
                    (isspace((unsigned char)body[k+5]) || body[k+5] == '>')) {
                    mp = k; break;
                }
            }
            if (mp == std::string::npos) break;

            size_t ge = body.find('>', mp);
            if (ge == std::string::npos || ge - mp > 500) { scan_pos = mp + 5; continue; }
            scan_pos = ge + 1;

            std::string tag = body.substr(mp, ge - mp + 1);
            std::string name_val    = get_attr(tag, "name");
            std::string content_val = get_attr(tag, "content");

            if (name_val.empty() || content_val.empty()) continue;

            std::string lname = name_val;
            for (char &c : lname) c = (char)tolower((unsigned char)c);

            if (lname == "generator")                  fp.meta_generator            = content_val;
            else if (lname == "software")              fp.meta_software             = content_val;
            else if (lname == "author")                fp.meta_author               = content_val;
            else if (lname == "developer")             fp.meta_developer            = content_val;
            else if (lname == "framework")             fp.meta_framework            = content_val;
            else if (lname == "cms")                   fp.meta_cms                  = content_val;
            else if (lname == "powered-by")            fp.meta_powered_by           = content_val;
            else if (lname == "built-with")            fp.meta_built_with           = content_val;
            else if (lname == "created-by")            fp.meta_created_by           = content_val;
            else if (lname == "application-name")      fp.meta_application_name     = content_val;
            else if (lname == "progid")                fp.meta_progid               = content_val;
            else if (lname == "msapplication-config")  fp.meta_msapplication_config = content_val;
            else if (lname == "msapplication-tileimage")
                                                       fp.meta_msapplication_tile_image  = content_val;
            else if (lname == "msapplication-tilecolor")
                                                       fp.meta_msapplication_tile_color  = content_val;
            else if (lname == "apple-mobile-web-app-title")
                                                       fp.meta_apple_title          = content_val;
            else if (lname == "apple-mobile-web-app-capable")
                                                       fp.meta_apple_capable        = content_val;
        }
    }

    {
        static const std::vector<std::string> kw = {
            "generated by", "built with", "powered by", "created with",
            "wordpress", "drupal", "magento", "joomla", "prestashop",
            "static generated", "generator:", "this site is", "wix.com",
            "shopify", "squarespace", "ghost", "typo3", "opencart"
        };

        size_t cpos = 0;
        while (cpos < body.size()) {
            size_t cs = body.find("<!--", cpos);
            if (cs == std::string::npos) break;
            size_t ce = body.find("-->", cs + 4);
            if (ce == std::string::npos) break;
            size_t inner_len = ce - (cs + 4);
            if (inner_len <= 300) {
                std::string inner = body.substr(cs + 4, inner_len);
                while (!inner.empty() && isspace((unsigned char)inner.front())) inner.erase(inner.begin());
                while (!inner.empty() && isspace((unsigned char)inner.back()))  inner.pop_back();
                if (!inner.empty()) {
                    std::string lower_inner = inner;
                    for (char &c : lower_inner) c = (char)tolower((unsigned char)c);
                    for (const auto &k : kw) {
                        if (lower_inner.find(k) != std::string::npos) {
                            std::string cleaned;
                            bool ws = false;
                            for (char c : inner) {
                                if (isspace((unsigned char)c)) { if (!ws) { cleaned += ' '; ws = true; } }
                                else                           { cleaned += c; ws = false; }
                            }
                            if (fp.html_comments.size() < 32) fp.html_comments.push_back(cleaned);
                            break;
                        }
                    }
                }
            }
            cpos = ce + 3;
        }
        std::sort(fp.html_comments.begin(), fp.html_comments.end());
        fp.html_comments.erase(std::unique(fp.html_comments.begin(), fp.html_comments.end()),
                               fp.html_comments.end());
    }

    {
       
        size_t scan_p = 0;
        while (scan_p < body.size()) {
            size_t ptag = std::string::npos;
            for (size_t k = scan_p; k + 2 <= body.size(); ++k) {
                if ((body[k] == '<' || body[k] == '<') &&
                    tolower((unsigned char)body[k]) == '<' &&
                    tolower((unsigned char)body[k+1]) == 'p' &&
                    (isspace((unsigned char)body[k+2]) || body[k+2] == '>')) {
                    ptag = k; break;
                }
            }
            if (ptag == std::string::npos) break;
            size_t pgt = body.find('>', ptag);
            if (pgt == std::string::npos || pgt - ptag > 300) { scan_p = ptag + 2; continue; }
            std::string open_tag = body.substr(ptag, pgt - ptag + 1);
            std::string open_lc = open_tag;
            for (char &c : open_lc) c = (char)tolower((unsigned char)c);
            if (open_lc.find("class=") != std::string::npos &&
                open_lc.find("command") != std::string::npos)
            {
                size_t content_start = pgt + 1;
                size_t close_pos = std::string::npos;
                for (size_t k = content_start; k + 3 <= body.size(); ++k) {
                    if (body[k] == '<' &&
                        tolower((unsigned char)body[k+1]) == '/' &&
                        tolower((unsigned char)body[k+2]) == 'p' &&
                        (body[k+3] == '>' || isspace((unsigned char)body[k+3]))) {
                        close_pos = k; break;
                    }
                }
                size_t text_end = (close_pos != std::string::npos)
                                ? close_pos : std::min(content_start + 200, body.size());
                std::string text = body.substr(content_start, text_end - content_start);
                std::string plain;
                bool in_tag = false;
                for (char c : text) {
                    if      (c == '<') in_tag = true;
                    else if (c == '>') in_tag = false;
                    else if (!in_tag) plain += c;
                }
                std::string clean_text;
                bool ws2 = false;
                for (char c : plain) {
                    if (isspace((unsigned char)c)) { if (!ws2) { clean_text += ' '; ws2 = true; } }
                    else                           { clean_text += c; ws2 = false; }
                }
                while (!clean_text.empty() && clean_text.front() == ' ') clean_text.erase(clean_text.begin());
                while (!clean_text.empty() && clean_text.back()  == ' ') clean_text.pop_back();
                if (!clean_text.empty() && clean_text.size() <= 200) {
                    std::string entry = "[p.command] " + clean_text;
                    bool dup = false;
                    for (const auto &e : fp.html_comments) if (e == entry) { dup = true; break; }
                    if (!dup && fp.html_comments.size() < 32) fp.html_comments.push_back(entry);
                }
                scan_p = (close_pos != std::string::npos) ? close_pos + 4 : pgt + 1;
            } else {
                scan_p = pgt + 1;
            }
        }
    }

    {
        const auto &sigs = platform_signatures();

        size_t hpos = 0;
        while (hpos < lbody.size()) {
            size_t hp = lbody.find("href=", hpos);
            if (hp == std::string::npos) break;
            hpos = hp + 5;
            if (hpos >= lbody.size()) break;
            char q = lbody[hpos];
            if (q != '"' && q != '\'') continue;
            ++hpos;
            size_t val_end = lbody.find(q, hpos);
            if (val_end == std::string::npos || val_end - hpos > 300) continue;
            std::string href_val = lbody.substr(hpos, val_end - hpos);
            std::string href_orig = body.substr(hpos, val_end - hpos);
            hpos = val_end + 1;

            for (const auto &sig : sigs.path_sigs) {
                if (href_val.find(sig.needle) != std::string::npos) {
                    std::string entry = "[" + sig.label + "] " + href_orig;
                    bool dup = false;
                    for (const auto &existing : fp.link_platform_paths)
                        if (existing == entry) { dup = true; break; }
                    if (!dup && fp.link_platform_paths.size() < 32) fp.link_platform_paths.push_back(entry);
                }
            }
        }
    }

    {
        const auto &sigs = platform_signatures();

        std::vector<std::string> script_blocks;
        {
            size_t spos = 0;
            while (spos < body.size()) {
                size_t tag_start = std::string::npos;
                for (size_t k = spos; k + 7 <= body.size(); ++k) {
                    if (tolower((unsigned char)body[k])   == '<' &&
                        tolower((unsigned char)body[k+1]) == 's' &&
                        tolower((unsigned char)body[k+2]) == 'c' &&
                        tolower((unsigned char)body[k+3]) == 'r' &&
                        tolower((unsigned char)body[k+4]) == 'i' &&
                        tolower((unsigned char)body[k+5]) == 'p' &&
                        tolower((unsigned char)body[k+6]) == 't' &&
                        (isspace((unsigned char)body[k+7]) || body[k+7] == '>')) {
                        tag_start = k; break;
                    }
                }
                if (tag_start == std::string::npos) break;
                size_t tag_gt = body.find('>', tag_start);
                if (tag_gt == std::string::npos) break;
                size_t content_start = tag_gt + 1;

                size_t close_pos = std::string::npos;
                for (size_t k = content_start; k + 9 <= body.size(); ++k) {
                    if (body[k] == '<' &&
                        tolower((unsigned char)body[k+1]) == '/' &&
                        tolower((unsigned char)body[k+2]) == 's' &&
                        tolower((unsigned char)body[k+3]) == 'c' &&
                        tolower((unsigned char)body[k+4]) == 'r' &&
                        tolower((unsigned char)body[k+5]) == 'i' &&
                        tolower((unsigned char)body[k+6]) == 'p' &&
                        tolower((unsigned char)body[k+7]) == 't' &&
                        (body[k+8] == '>' || isspace((unsigned char)body[k+8]))) {
                        close_pos = k; break;
                    }
                }
                if (close_pos == std::string::npos) break;

                size_t block_len = close_pos - content_start;
                if (block_len > 0 && block_len <= 8000)
                    script_blocks.push_back(body.substr(content_start, block_len));

                size_t close_gt = body.find('>', close_pos);
                spos = (close_gt != std::string::npos) ? close_gt + 1 : close_pos + 9;
            }
        }

        for (const auto &block : script_blocks) {
            for (const auto &gname : sigs.js_globals) {
                bool found = (block.find("window." + gname) != std::string::npos ||
                              block.find("var "    + gname) != std::string::npos);
                if (found) {
                    std::string label = "window." + gname;
                    bool dup = false;
                    for (const auto &e : fp.js_globals)
                        if (e == label) { dup = true; break; }
                    if (!dup) fp.js_globals.push_back(label);
                }
            }
        }
    }

    {
        const auto &sigs = platform_signatures();

        for (const auto &sig : sigs.attr_sigs) {
            if (sig.label.empty()) continue;
            std::string la = sig.attr;
            for (char &c : la) c = (char)tolower((unsigned char)c);
            if (lbody.find(la) != std::string::npos) {
                std::string entry = "attr:" + sig.label;
                bool dup = false;
                for (const auto &e : fp.js_globals)
                    if (e == entry) { dup = true; break; }
                if (!dup) fp.js_globals.push_back(entry);
            }
        }
    }

    {
        const auto &sigs = platform_signatures();

        std::map<std::string, int> scores;
        auto bump = [&](const std::string &platform, int weight) { scores[platform] += weight; };

        for (const auto &[platform, rules] : sigs.platform_rules) {
            for (const auto &rule : rules) {
                switch (rule.kind) {
                    case PlatformRule::Kind::PathContains:
                        for (const auto &lp : fp.link_platform_paths)
                            if (lp.find(rule.arg) != std::string::npos) { bump(platform, rule.weight); break; }
                        break;

                    case PlatformRule::Kind::JsGlobalEq:
                        for (const auto &g : fp.js_globals)
                            if (g == rule.arg) { bump(platform, rule.weight); break; }
                        break;

                    case PlatformRule::Kind::CommentContains:
                        for (const auto &c : fp.html_comments)
                            if (c.find(rule.arg) != std::string::npos) { bump(platform, rule.weight); break; }
                        break;

                    case PlatformRule::Kind::MetaGeneratorContains:
                        if (fp.meta_generator.find(rule.arg) != std::string::npos)
                            bump(platform, rule.weight);
                        break;

                    case PlatformRule::Kind::FieldAnyNonEmpty: {
                        bool any = false;
                        for (auto fname : platform_sig_detail::split_comma(rule.arg)) {
                            for (char &c : fname) {
                                c = (char)tolower((unsigned char)c);
                                if (c == '_') c = '-';
                            }
                            auto it = fp.raw_headers.find(fname);
                            if (it != fp.raw_headers.end() && !it->second.empty()) { any = true; break; }
                        }
                        if (any) bump(platform, rule.weight);
                        break;
                    }

                    case PlatformRule::Kind::BodyContains:
                        if (lbody.find(rule.arg) != std::string::npos)
                            bump(platform, rule.weight);
                        break;

                    case PlatformRule::Kind::HeaderValueContains: {
                        auto it = fp.raw_headers.find(rule.header);
                        if (it != fp.raw_headers.end()) {
                            std::string lv = it->second;
                            for (char &c : lv) c = (char)tolower((unsigned char)c);
                            if (lv.find(rule.arg) != std::string::npos)
                                bump(platform, rule.weight);
                        }
                        break;
                    }
                }
            }
        }

        std::map<std::string, int> structural_scores = scores;

        auto gen_hint = [&](const std::string &val, const std::string &platform, int w) {
            if (!val.empty()) {
                std::string lv = val;
                for (char &c : lv) c = (char)tolower((unsigned char)c);
                std::string lp = platform;
                for (char &c : lp) c = (char)tolower((unsigned char)c);
                if (lv.find(lp) != std::string::npos) bump(platform, w);
            }
        };
        for (const std::string &platform : sigs.meta_hint_platforms) {
            gen_hint(fp.meta_generator,  platform, 2);
            gen_hint(fp.meta_cms,        platform, 2);
            gen_hint(fp.meta_framework,  platform, 2);
            gen_hint(fp.meta_powered_by, platform, 1);
            gen_hint(fp.meta_built_with, platform, 1);
        }

        for (const auto &sr : sigs.suppress_rules) {
            auto it = scores.find(sr.trigger_platform);
            if (it != scores.end() && it->second >= sr.trigger_min_score)
                scores[sr.suppressed_platform] = 0;
            auto sit = structural_scores.find(sr.trigger_platform);
            if (sit != structural_scores.end() && sit->second >= sr.trigger_min_score)
                structural_scores[sr.suppressed_platform] = 0;
        }

        std::string best;
        int best_score = 1;
        bool any_qualified = false;
        for (const auto &[name, score] : scores) {
            if (score > best_score) { best_score = score; best = name; any_qualified = true; }
        }

        std::vector<std::string> tied;
        if (any_qualified) {
            for (const auto &[name, score] : scores)
                if (score == best_score && !name.empty()) tied.push_back(name);
        }

        if (tied.size() == 1)
            fp.body_platform_hint = tied[0] + " (score=" + std::to_string(best_score) + ")";
        else if (tied.size() > 1) {
            fp.body_platform_hint = "";
            for (size_t i = 0; i < tied.size(); ++i) {
                if (i) fp.body_platform_hint += " / ";
                fp.body_platform_hint += tied[i];
            }
            fp.body_platform_hint += " (tied, score=" + std::to_string(best_score) + ")";
        }

        std::string claimed;
        {
            std::string lgen = fp.meta_generator;
            for (char &c : lgen) c = (char)tolower((unsigned char)c);
            for (const std::string &platform : sigs.meta_hint_platforms) {
                std::string lp = platform;
                for (char &c : lp) c = (char)tolower((unsigned char)c);
                if (!lp.empty() && lgen.find(lp) != std::string::npos) { claimed = platform; break; }
            }
        }

        std::string structural_top;
        int structural_top_score = 1;
        for (const auto &[name, score] : structural_scores) {
            if (score > structural_top_score) { structural_top_score = score; structural_top = name; }
        }

        if (!claimed.empty() && !structural_top.empty()) {
            std::string lc = claimed, ls = structural_top;
            for (char &c : lc) c = (char)tolower((unsigned char)c);
            for (char &c : ls) c = (char)tolower((unsigned char)c);
            int claimed_structural_score = 0;
            for (const auto &[name, score] : structural_scores) {
                std::string ln = name;
                for (char &c : ln) c = (char)tolower((unsigned char)c);
                if (ln == lc) { claimed_structural_score = score; break; }
            }
            if (lc != ls && structural_top_score >= 3 && claimed_structural_score <= 1) {
                fp.tamper_hint = "meta:generator claims '" + claimed + "' but structural evidence "
                                  "(paths/JS/comments/body/headers) points to '" + structural_top +
                                  "' (structural score " + std::to_string(structural_top_score) +
                                  " vs " + std::to_string(claimed_structural_score) + " for " + claimed + ")";
            }
        }
    }
    if (!fp.is_redirect) fp.spa_locations = extract_spa_locations(body);
}

static std::vector<u8> dechunk_body(const u8 *body_ptr, size_t body_len)
{
    std::vector<u8> out;
    out.reserve(body_len);

    size_t pos = 0;
    while (pos < body_len) {
        size_t line_end = pos;
        while (line_end + 1 < body_len &&
               !(body_ptr[line_end] == '\r' && body_ptr[line_end + 1] == '\n'))
            ++line_end;
        if (line_end + 1 >= body_len) break;

        size_t size_str_len = line_end - pos;
        std::string size_field(reinterpret_cast<const char *>(body_ptr + pos), size_str_len);
        size_t semi = size_field.find(';');
        if (semi != std::string::npos) size_field.resize(semi);

        while (!size_field.empty() && isspace((unsigned char)size_field.back()))
            size_field.pop_back();

        size_t chunk_size = 0;
        {
            size_t i = 0;
            while (i < size_field.size() && (size_field[i] == ' ' || size_field[i] == '\t')) ++i;
            size_t digits = 0;
            bool   bad    = false;
            for (; i < size_field.size(); ++i, ++digits) {
                unsigned char c = (unsigned char)size_field[i];
                unsigned d;
                if      (c >= '0' && c <= '9') d = c - '0';
                else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
                else { bad = true; break; }
                if (chunk_size > ((size_t)-1 >> 4)) { bad = true; break; }
                chunk_size = (chunk_size << 4) | d;
            }
            if (bad || digits == 0) break;
        }

        size_t data_start = line_end + 2;

        if (chunk_size == 0) break;

        if (chunk_size > body_len - data_start) {
            size_t avail = body_len - data_start;
            out.insert(out.end(), body_ptr + data_start, body_ptr + data_start + avail);
            break;
        }

        out.insert(out.end(), body_ptr + data_start, body_ptr + data_start + chunk_size);

        pos = data_start + chunk_size;
        if (pos + 1 < body_len && body_ptr[pos] == '\r' && body_ptr[pos + 1] == '\n')
            pos += 2;
    }

    return out;
}

static constexpr size_t MAX_DECOMPRESSED_BODY = 4u * 1024u * 1024u;

static bool inflate_capped(const u8 *in_ptr, size_t in_len, int wbits,
                           std::vector<u8> &out)
{
    z_stream zs{};
    if (inflateInit2(&zs, wbits) != Z_OK) return false;
    zs.next_in  = const_cast<Bytef *>(in_ptr);
    zs.avail_in = (uInt)in_len;

    out.clear();
    out.resize(std::min(std::max(in_len * 4, (size_t)65536), MAX_DECOMPRESSED_BODY));
    zs.next_out  = out.data();
    zs.avail_out = (uInt)out.size();

    bool ok = false;
    for (;;) {
        if (zs.avail_out == 0) {
            size_t old = out.size();
            if (old >= MAX_DECOMPRESSED_BODY) { ok = true; break; }
            size_t grown = std::min(old * 2, MAX_DECOMPRESSED_BODY);
            out.resize(grown);
            zs.next_out  = out.data() + old;
            zs.avail_out = (uInt)(grown - old);
        }
        int ret = inflate(&zs, Z_SYNC_FLUSH);
        if (ret == Z_OK) continue;
        ok = (ret == Z_STREAM_END || ret == Z_BUF_ERROR);
        break;
    }
    out.resize((size_t)zs.total_out);
    inflateEnd(&zs);
    return ok && !out.empty();
}

#ifdef HAVE_ZSTD
static bool zstd_decode_capped(const u8 *in_ptr, size_t in_len, std::vector<u8> &out)
{
    ZSTD_DCtx *dctx = ZSTD_createDCtx();
    if (!dctx) return false;
    ZSTD_DCtx_setParameter(dctx, ZSTD_d_windowLogMax, 23);

    out.clear();
    out.resize(std::min(std::max(in_len * 8, (size_t)131072), MAX_DECOMPRESSED_BODY));
    size_t out_pos = 0;
    ZSTD_inBuffer zin{in_ptr, in_len, 0};
    bool ok = true;
    for (;;) {
        ZSTD_outBuffer zout{out.data(), out.size(), out_pos};
        size_t r = ZSTD_decompressStream(dctx, &zout, &zin);
        if (ZSTD_isError(r)) {
            fprintf(stderr, "  [decompress] zstd error: %s\n", ZSTD_getErrorName(r));
            ok = false;
            break;
        }
        out_pos = zout.pos;
        if (r == 0) break;
        if (out_pos < out.size()) break;
        if (out.size() >= MAX_DECOMPRESSED_BODY) break;
        out.resize(std::min(out.size() * 2, MAX_DECOMPRESSED_BODY));
    }
    ZSTD_freeDCtx(dctx);
    out.resize(out_pos);
    return ok && !out.empty();
}
#endif

static std::vector<u8> decompress_body(const std::vector<u8> &resp)
{
    size_t hdr_end = 0;
    for (size_t i = 0; i + 3 < resp.size(); ++i) {
        if (resp[i]=='\r' && resp[i+1]=='\n' && resp[i+2]=='\r' && resp[i+3]=='\n') {
            hdr_end = i + 4;
            break;
        }
    }
    if (hdr_end == 0) {
        for (size_t i = 0; i + 1 < resp.size(); ++i) {
            if (resp[i]=='\n' && resp[i+1]=='\n') { hdr_end = i + 2; break; }
        }
    }
    if (hdr_end == 0 || hdr_end >= resp.size()) return resp;

    std::string ce = extract_header(resp, "Content-Encoding");

    std::string te = extract_header(resp, "Transfer-Encoding");
    for (char &c : te) c = (char)tolower((unsigned char)c);

    const u8 *raw_body_ptr = resp.data() + hdr_end;
    size_t    raw_body_len = resp.size() - hdr_end;

    std::vector<u8> dechunked_storage;
    const u8 *body_ptr = raw_body_ptr;
    size_t    body_len = raw_body_len;

    if (te.find("chunked") != std::string::npos) {
        dechunked_storage = dechunk_body(raw_body_ptr, raw_body_len);
        body_ptr = dechunked_storage.data();
        body_len = dechunked_storage.size();
    }

    if (ce.empty()) {
        if (te.find("chunked") != std::string::npos) {
            std::vector<u8> out;
            out.reserve(hdr_end + body_len);
            out.insert(out.end(), resp.begin(), resp.begin() + (std::ptrdiff_t)hdr_end);
            out.insert(out.end(), body_ptr, body_ptr + body_len);
            return out;
        }
        return resp;
    }

    for (char &c : ce) c = (char)tolower((unsigned char)c);

    std::vector<u8> decompressed;
    bool success = false;

    if (ce.find("gzip") != std::string::npos ||
        ce.find("deflate") != std::string::npos)
    {
        int wbits = (ce.find("gzip") != std::string::npos) ? 15 + 16
                                                            : 15 + 32;
        success = inflate_capped(body_ptr, body_len, wbits, decompressed);
        if (!success) {
            success = inflate_capped(body_ptr, body_len, -15, decompressed);
        }
    }

#ifdef HAVE_BROTLI
    else if (ce.find("br") != std::string::npos)
    {
        size_t decoded_size = std::min<size_t>(body_len * 6 > 131072 ? body_len * 6 : 131072, MAX_DECOMPRESSED_BODY);
        decompressed.resize(decoded_size);
        BrotliDecoderResult bret = BrotliDecoderDecompress(
            body_len, body_ptr,
            &decoded_size, decompressed.data());
        if (bret == BROTLI_DECODER_RESULT_SUCCESS) {
            decompressed.resize(decoded_size);
            success = !decompressed.empty();
        } else {
            decoded_size = std::min<size_t>(body_len * 20 > 524288 ? body_len * 20 : 524288, MAX_DECOMPRESSED_BODY);
            decompressed.resize(decoded_size);
            bret = BrotliDecoderDecompress(
                body_len, body_ptr,
                &decoded_size, decompressed.data());
            if (bret == BROTLI_DECODER_RESULT_SUCCESS) {
                decompressed.resize(decoded_size);
                success = !decompressed.empty();
            }
        }
        if (!success) {
            BrotliDecoderState *bst = BrotliDecoderCreateInstance(nullptr, nullptr, nullptr);
            if (bst) {
                std::vector<u8> partial;
                std::vector<u8> chunk(65536);
                size_t avail_in = body_len;
                const uint8_t *next_in = body_ptr;
                for (;;) {
                    size_t avail_out = chunk.size();
                    uint8_t *next_out = chunk.data();
                    BrotliDecoderResult sr = BrotliDecoderDecompressStream(
                        bst, &avail_in, &next_in, &avail_out, &next_out, nullptr);
                    partial.insert(partial.end(), chunk.data(), chunk.data() + (chunk.size() - avail_out));
                    if (partial.size() >= MAX_DECOMPRESSED_BODY) {
                        partial.resize(MAX_DECOMPRESSED_BODY);
                        break;
                    }
                    if (sr == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT || avail_out == 0) continue;
                    break;
                }
                BrotliDecoderDestroyInstance(bst);
                if (!partial.empty()) {
                    decompressed = std::move(partial);
                    success = true;
                }
            }
        }
    }
#else
    else if (ce.find("br") != std::string::npos)
    {
        fprintf(stderr, "  [decompress] br encoding detected but Brotli not compiled in"
                        " — body will be undecompressed\n");
        std::vector<u8> out;
        out.reserve(hdr_end + body_len);
        out.insert(out.end(), resp.begin(), resp.begin() + (std::ptrdiff_t)hdr_end);
        out.insert(out.end(), body_ptr, body_ptr + body_len);
        return out;
    }
#endif

#ifdef HAVE_ZSTD
    else if (ce.find("zstd") != std::string::npos)
    {
        success = zstd_decode_capped(body_ptr, body_len, decompressed);
    }
#else
    else if (ce.find("zstd") != std::string::npos)
    {
        fprintf(stderr, "  [decompress] zstd encoding detected but libzstd not compiled in"
                        " — body will be undecompressed\n");
        std::vector<u8> out;
        out.reserve(hdr_end + body_len);
        out.insert(out.end(), resp.begin(), resp.begin() + (std::ptrdiff_t)hdr_end);
        out.insert(out.end(), body_ptr, body_ptr + body_len);
        return out;
    }
#endif

    if (!success || decompressed.empty()) {
        std::vector<u8> out;
        out.reserve(hdr_end + body_len);
        out.insert(out.end(), resp.begin(), resp.begin() + (std::ptrdiff_t)hdr_end);
        out.insert(out.end(), body_ptr, body_ptr + body_len);
        return out;
    }

    std::vector<u8> out;
    out.reserve(hdr_end + decompressed.size());
    out.insert(out.end(), resp.begin(), resp.begin() + (std::ptrdiff_t)hdr_end);
    out.insert(out.end(), decompressed.begin(), decompressed.end());
    return out;
}

static HttpFingerprint make_http_fingerprint(const std::vector<u8> &resp,
                                             const std::string     &phase,
                                             bool                   is_ssl,
                                             const TlsCertInfo     &cert_info = TlsCertInfo{})
{

    std::vector<u8> decompressed_tmp;
    try {
        decompressed_tmp = decompress_body(resp);
    } catch (const std::exception &e) {
        fprintf(stderr, "  [decompress] %s -- using raw response\n", e.what());
        decompressed_tmp = resp;
    }
    const std::vector<u8> &decompressed_buf = decompressed_tmp;
    const std::vector<u8> &effective       = decompressed_buf;

    HttpFingerprint fp;
    fp.phase       = phase;
    fp.is_ssl      = is_ssl;
    fp.status_code = extract_status_code(effective);
    fp.status_line = extract_status_line(effective);
    fp.server      = extract_header(effective, "Server");
    fp.osd_name    = extract_header(effective, "osd-name");
    fp.powered_by  = extract_header(effective, "X-Powered-By");
    fp.title       = extract_title(effective);
    fp.via         = extract_header(effective, "Via");
    fp.x_generator = extract_header(effective, "X-Generator");
    fp.location    = extract_header(effective, "Location");
    fp.raw_headers = collect_all_headers(effective, &fp.duplicate_headers);

    fp.x_amz_cf_pop              = extract_header(effective, "X-Amz-Cf-Pop");
    fp.x_amz_cf_id               = extract_header(effective, "X-Amz-Cf-Id");
    fp.x_cache                   = extract_header(effective, "X-Cache");
    fp.cf_ray                    = extract_header(effective, "CF-Ray");
    fp.cf_cache_status           = extract_header(effective, "CF-Cache-Status");
    fp.x_served_by               = extract_header(effective, "X-Served-By");
    fp.x_cache_hits              = extract_header(effective, "X-Cache-Hits");
    fp.x_cache_lookup            = extract_header(effective, "X-Cache-Lookup");
    fp.akamai_cache_key          = extract_header(effective, "Akamai-X-Get-Cache-Key");
    fp.x_amz_request_id          = extract_header(effective, "X-Amz-Request-Id");
    fp.x_amz_id_2                = extract_header(effective, "X-Amz-Id-2");
    fp.x_amz_version_id          = extract_header(effective, "x-amz-version-id");
    fp.x_amz_sse                 = extract_header(effective, "X-Amz-Server-Side-Encryption");
    fp.x_amz_bucket_region       = extract_header(effective, "X-Amz-Bucket-Region");
    fp.x_amzn_request_id         = extract_header(effective, "X-Amzn-RequestId");
    fp.x_amzn_error_type         = extract_header(effective, "X-Amzn-Error-Type");
    fp.x_via                     = extract_header(effective, "X-Via");
    fp.x_forwarded_for           = extract_header(effective, "X-Forwarded-For");
    fp.x_forwarded_proto         = extract_header(effective, "X-Forwarded-Proto");
    fp.x_real_ip                 = extract_header(effective, "X-Real-IP");
    fp.x_haproxy_server_state    = extract_header(effective, "X-Haproxy-Server-State");
    fp.x_varnish                 = extract_header(effective, "X-Varnish");
    fp.x_cacheable               = extract_header(effective, "X-Cacheable");
    fp.x_cache_status            = extract_header(effective, "X-Cache-Status");
    fp.x_cache_expiry            = extract_header(effective, "X-Cache-Expiry");
    fp.age                       = extract_header(effective, "Age");
    fp.x_drupal_cache            = extract_header(effective, "X-Drupal-Cache");
    fp.x_drupal_dynamic_cache    = extract_header(effective, "X-Drupal-Dynamic-Cache");
    fp.x_magento_cache_debug     = extract_header(effective, "X-Magento-Cache-Debug");
    fp.x_wordpress_cache         = extract_header(effective, "X-WordPress-Cache");
    fp.x_prestashop_cache        = extract_header(effective, "X-Prestashop-Cache");
    fp.www_authenticate          = extract_header(effective, "WWW-Authenticate");
    fp.x_content_type_options    = extract_header(effective, "X-Content-Type-Options");
    fp.strict_transport_security = extract_header(effective, "Strict-Transport-Security");
    fp.report_to_group           = extract_report_to_group(effective);
    fp.coop_report_to_group      = extract_coop_report_to(effective);
    fp.x_newrelic_app_data       = extract_header(effective, "X-NewRelic-App-Data");
    fp.x_request_id              = extract_header(effective, "X-Request-Id");
    fp.server_timing             = extract_header(effective, "Server-Timing");
    fp.x_cloud_trace_context     = extract_header(effective, "X-Cloud-Trace-Context");
    fp.x_cdn                     = extract_header(effective, "X-CDN");
    fp.x_edge_location           = extract_header(effective, "X-Edge-Location");
    fp.x_edge_connect            = extract_header(effective, "X-Edge-Connect");
    fp.x_edgeconnect_config      = extract_header(effective, "X-EdgeConnect-Config");
    fp.x_edgeconnect_method      = extract_header(effective, "X-EdgeConnect-Method");
    fp.x_cache_key               = extract_header(effective, "X-Cache-Key");
    fp.x_timer                   = extract_header(effective, "X-Timer");
    fp.x_host                    = extract_header(effective, "X-Host");
    fp.x_backend                 = extract_header(effective, "X-Backend");
    fp.x_backend_server          = extract_header(effective, "X-Backend-Server");
    fp.x_orig_cache              = extract_header(effective, "X-Orig-Cache");
    fp.x_proxy_cache             = extract_header(effective, "X-Proxy-Cache");
    fp.x_amz_storage_class       = extract_header(effective, "X-Amz-Storage-Class");
    fp.x_amz_delete_marker       = extract_header(effective, "X-Amz-Delete-Marker");
    fp.x_amz_expiration          = extract_header(effective, "X-Amz-Expiration");
    fp.x_amz_replication_status  = extract_header(effective, "X-Amz-Replication-Status");
    fp.x_amz_request_charged     = extract_header(effective, "X-Amz-Request-Charged");
    fp.x_google_cache_control    = extract_header(effective, "X-Google-Cache-Control");
    fp.x_google_cache_hit        = extract_header(effective, "X-Google-Cache-Hit");
    fp.x_google_load_balancer    = extract_header(effective, "X-Google-Load-Balancer");
    fp.x_google_backend          = extract_header(effective, "X-Google-Backend");
    fp.x_google_appengine_app    = extract_header(effective, "X-Google-AppEngine-App");
    fp.x_google_appengine_country= extract_header(effective, "X-Google-AppEngine-Country");
    fp.x_guploader               = extract_header(effective, "X-GUploader");
    fp.x_gcs_bucket              = extract_header(effective, "X-GCS-Bucket");
    fp.x_gcs_object_generation   = extract_header(effective, "X-GCS-Object-Generation");
    fp.x_ms_edge_ref             = extract_header(effective, "X-MS-Edge-Ref");
    fp.x_ms_request_id           = extract_header(effective, "X-MS-RequestId");
    fp.x_ms_client_request_id    = extract_header(effective, "X-MS-Client-RequestId");
    fp.x_ms_correlation_request_id = extract_header(effective, "X-MS-Correlation-RequestId");
    fp.x_azure_ref               = extract_header(effective, "X-Azure-Ref");
    fp.x_azure_request_id        = extract_header(effective, "X-Azure-RequestId");
    fp.x_msedge_ref              = extract_header(effective, "X-MSEdge-Ref");
    fp.x_lb_node                 = extract_header(effective, "X-LB-Node");
    fp.x_lb_tag                  = extract_header(effective, "X-LB-Tag");
    fp.x_lb_instance             = extract_header(effective, "X-LB-Instance");
    fp.x_lb_server               = extract_header(effective, "X-LB-Server");
    fp.x_lb_backend              = extract_header(effective, "X-LB-Backend");
    fp.x_proxy_id                = extract_header(effective, "X-Proxy-Id");
    fp.x_proxy_server            = extract_header(effective, "X-Proxy-Server");
    fp.x_proxy_backend           = extract_header(effective, "X-Proxy-Backend");
    fp.x_haproxy_node            = extract_header(effective, "X-HAProxy-Node");
    fp.x_haproxy_backend         = extract_header(effective, "X-HAProxy-Backend");
    fp.x_haproxy_config          = extract_header(effective, "X-HAProxy-Config");
    fp.x_nginx_cache_status      = extract_header(effective, "X-Nginx-Cache-Status");
    fp.x_nginx_proxy             = extract_header(effective, "X-Nginx-Proxy");
    fp.x_cache_id                = extract_header(effective, "X-Cache-Id");
    fp.x_cache_ttl               = extract_header(effective, "X-Cache-TTL");
    fp.x_cache_time              = extract_header(effective, "X-Cache-Time");
    fp.x_cache_request           = extract_header(effective, "X-Cache-Request");
    fp.x_cache_response          = extract_header(effective, "X-Cache-Response");
    fp.x_cache_info              = extract_header(effective, "X-Cache-Info");
    fp.x_squid_error             = extract_header(effective, "X-Squid-Error");
    fp.x_squid_request_id        = extract_header(effective, "X-Squid-Request-Id");
    fp.x_varnish_cache           = extract_header(effective, "X-Varnish-Cache");
    fp.x_varnish_age             = extract_header(effective, "X-Varnish-Age");
    fp.x_varnish_backend         = extract_header(effective, "X-Varnish-Backend");
    fp.x_varnish_session         = extract_header(effective, "X-Varnish-Session");
    fp.x_varnish_hit             = extract_header(effective, "X-Varnish-Hit");
    fp.x_varnish_ttl             = extract_header(effective, "X-Varnish-TTL");
    fp.x_auth_token              = extract_header(effective, "X-Auth-Token");
    fp.x_auth_request_redirect   = extract_header(effective, "X-Auth-Request-Redirect");
    fp.x_auth_request_url        = extract_header(effective, "X-Auth-Request-URL");
    fp.x_auth_user               = extract_header(effective, "X-Auth-User");
    fp.x_auth_user_groups        = extract_header(effective, "X-Auth-User-Groups");
    fp.x_auth_service            = extract_header(effective, "X-Auth-Service");
    fp.x_csrf_token              = extract_header(effective, "X-CSRF-Token");
    fp.x_csrf_param              = extract_header(effective, "X-CSRF-Param");
    fp.x_csrf_header             = extract_header(effective, "X-CSRF-Header");
    fp.x_debug                   = extract_header(effective, "X-Debug");
    fp.x_debug_token             = extract_header(effective, "X-Debug-Token");
    fp.x_debug_token_link        = extract_header(effective, "X-Debug-Token-Link");
    fp.x_drupal_route            = extract_header(effective, "X-Drupal-Route");
    fp.x_drupal_ajax_token       = extract_header(effective, "X-Drupal-Ajax-Token");
    fp.x_wordpress_theme         = extract_header(effective, "X-WordPress-Theme");
    fp.x_wordpress_plugin        = extract_header(effective, "X-WordPress-Plugin");
    fp.x_magento_store           = extract_header(effective, "X-Magento-Store");
    fp.x_magento_theme           = extract_header(effective, "X-Magento-Theme");
    fp.x_magento_layout          = extract_header(effective, "X-Magento-Layout");
    fp.x_prestashop_store        = extract_header(effective, "X-Prestashop-Store");
    fp.x_prestashop_theme        = extract_header(effective, "X-Prestashop-Theme");
    fp.x_response_time           = extract_header(effective, "X-Response-Time");
    fp.x_execution_time          = extract_header(effective, "X-Execution-Time");
    fp.x_process_time            = extract_header(effective, "X-Process-Time");
    fp.x_generator_duration      = extract_header(effective, "X-Generator-Duration");
    fp.x_powered_by_duration     = extract_header(effective, "X-Powered-By-Duration");
    fp.x_ratelimit_limit         = extract_header(effective, "X-RateLimit-Limit");
    fp.x_ratelimit_remaining     = extract_header(effective, "X-RateLimit-Remaining");
    fp.x_ratelimit_reset         = extract_header(effective, "X-RateLimit-Reset");
    fp.x_ratelimit_retry_after   = extract_header(effective, "X-RateLimit-Retry-After");
    fp.x_ratelimit_resource      = extract_header(effective, "X-RateLimit-Resource");
    fp.x_mailer                  = extract_header(effective, "X-Mailer");
    fp.x_php_script              = extract_header(effective, "X-PHP-Script");
    fp.x_php_origin              = extract_header(effective, "X-PHP-Origin");
    fp.x_object_version          = extract_header(effective, "X-Object-Version");
    fp.x_object_delete_marker    = extract_header(effective, "X-Object-Delete-Marker");
    fp.x_object_expiry           = extract_header(effective, "X-Object-Expiry");
    fp.x_object_storage_class    = extract_header(effective, "X-Object-Storage-Class");
    fp.x_bucket_location         = extract_header(effective, "X-Bucket-Location");
    fp.x_bucket_versioning       = extract_header(effective, "X-Bucket-Versioning");
    fp.x_jenkins                 = extract_header(effective, "X-Jenkins");
    fp.x_hudson                  = extract_header(effective, "X-Hudson");
    fp.x_teamcity_node_id        = extract_header(effective, "X-TeamCity-Node-Id");
    fp.x_gitlab_meta             = extract_header(effective, "X-Gitlab-Meta");
    fp.x_harness_account         = extract_header(effective, "x-harness-account");
    fp.is_redirect = (fp.status_code >= 300 && fp.status_code < 400);
    fp.is_4xx      = (fp.status_code >= 400 && fp.status_code < 500);
    fp.tls_cert    = cert_info;

    size_t snip = std::min(effective.size(), (size_t)200);
    for (size_t i = 0; i < snip; ++i) {
        unsigned char c = effective[i];
        fp.raw_snippet += (c >= 32 && c < 127) ? (char)c : '.';
    }

    extract_html_body_signals(effective, fp);

    {
        static const ts::TermSet empty_terms;
        const auto &sigs_for_terms = platform_signatures();
        const ts::TermSet &term_set = (sigs_for_terms.terms && !sigs_for_terms.terms->empty()) ? *sigs_for_terms.terms : empty_terms;
        fp.term_findings = ts::scan(term_set, effective.data(), effective.size());
    }
    return fp;
}

static HttpFingerprint merge_http_fingerprints(
    const std::vector<HttpFingerprint> &fps)
{
    if (fps.empty()) return {};
    if (fps.size() == 1) return fps[0];
    auto merge_field = [](const std::vector<HttpFingerprint> &src,
                          std::string HttpFingerprint::*field) -> std::string {
        std::vector<std::string> seen_lc;
        std::vector<std::string> ordered;

        for (const auto &fp : src) {
            const std::string &val = fp.*field;
            if (val.empty()) continue;

            std::string clean;
            clean.reserve(val.size());
            bool ws = false;
            for (unsigned char c : val) {
                if (c == '\r' || c == '\n' || c == '\t' || c == ' ') {
                    if (!ws) { clean += ' '; ws = true; }
                } else { clean += (char)c; ws = false; }
            }
            while (!clean.empty() && clean.front() == ' ') clean.erase(clean.begin());
            while (!clean.empty() && clean.back()  == ' ') clean.pop_back();
            if (clean.empty()) continue;

            std::string lc = clean;
            for (char &c : lc) c = (char)tolower((unsigned char)c);
            bool dup = false;
            for (const auto &s : seen_lc) if (s == lc) { dup = true; break; }
            if (!dup) { seen_lc.push_back(lc); ordered.push_back(clean); }
        }

        if (ordered.empty()) return "";
        std::string result = ordered[0];
        for (size_t i = 1; i < ordered.size(); ++i) result += " | " + ordered[i];
        return result;
    };

    auto merge_vec = [](const std::vector<HttpFingerprint> &src,
                        std::vector<std::string> HttpFingerprint::*field)
        -> std::vector<std::string>
    {
        std::vector<std::string> result;
        for (const auto &fp : src) {
            for (const auto &v : fp.*field) {
                bool dup = false;
                std::string lv = v;
                for (char &c : lv) c = (char)tolower((unsigned char)c);
                for (const auto &r : result) {
                    std::string lr = r;
                    for (char &c : lr) c = (char)tolower((unsigned char)c);
                    if (lr == lv) { dup = true; break; }
                }
                if (!dup) result.push_back(v);
            }
        }
        return result;
    };

    HttpFingerprint merged;
    merged.phase = "merged";

    merged.server         = merge_field(fps, &HttpFingerprint::server);
    merged.osd_name       = merge_field(fps, &HttpFingerprint::osd_name);
    merged.powered_by     = merge_field(fps, &HttpFingerprint::powered_by);

    {
        auto is_redirect_title = [](const std::string &t) -> bool {
            if (t.size() < 13) return false;
            static const char kRedirPrefix[] = "redirecting to";
            for (size_t i = 0; i < sizeof(kRedirPrefix) - 1 && i < t.size(); ++i) {
                if ((char)tolower((unsigned char)t[i]) != kRedirPrefix[i])
                    return false;
            }
            return true;
        };

        std::string best_title;
        std::string last_any_title;
        for (const auto &fp : fps) {
            if (fp.title.empty()) continue;
            last_any_title = fp.title;
            if (!is_redirect_title(fp.title))
                best_title = fp.title;
        }
        merged.title = best_title.empty() ? last_any_title : best_title;
    }
    merged.via            = merge_field(fps, &HttpFingerprint::via);
    merged.x_generator    = merge_field(fps, &HttpFingerprint::x_generator);
    for (const auto &fp : fps) {
        if (!fp.location.empty())     merged.location     = fp.location;
        if (!fp.redirect_url.empty()) merged.redirect_url = fp.redirect_url;
    }
    merged.x_amz_cf_pop              = merge_field(fps, &HttpFingerprint::x_amz_cf_pop);
    merged.x_amz_cf_id               = merge_field(fps, &HttpFingerprint::x_amz_cf_id);
    merged.x_cache                   = merge_field(fps, &HttpFingerprint::x_cache);
    merged.cf_ray                    = merge_field(fps, &HttpFingerprint::cf_ray);
    merged.cf_cache_status           = merge_field(fps, &HttpFingerprint::cf_cache_status);
    merged.x_served_by               = merge_field(fps, &HttpFingerprint::x_served_by);
    merged.x_cache_hits              = merge_field(fps, &HttpFingerprint::x_cache_hits);
    merged.x_cache_lookup            = merge_field(fps, &HttpFingerprint::x_cache_lookup);
    merged.akamai_cache_key          = merge_field(fps, &HttpFingerprint::akamai_cache_key);
    merged.x_amz_request_id         = merge_field(fps, &HttpFingerprint::x_amz_request_id);
    merged.x_amz_id_2                = merge_field(fps, &HttpFingerprint::x_amz_id_2);
    merged.x_amz_version_id         = merge_field(fps, &HttpFingerprint::x_amz_version_id);
    merged.x_amz_sse                 = merge_field(fps, &HttpFingerprint::x_amz_sse);
    merged.x_amz_bucket_region       = merge_field(fps, &HttpFingerprint::x_amz_bucket_region);
    merged.x_amzn_request_id        = merge_field(fps, &HttpFingerprint::x_amzn_request_id);
    merged.x_amzn_error_type        = merge_field(fps, &HttpFingerprint::x_amzn_error_type);
    merged.x_via                     = merge_field(fps, &HttpFingerprint::x_via);
    merged.x_forwarded_for           = merge_field(fps, &HttpFingerprint::x_forwarded_for);
    merged.x_forwarded_proto         = merge_field(fps, &HttpFingerprint::x_forwarded_proto);
    merged.x_real_ip                 = merge_field(fps, &HttpFingerprint::x_real_ip);
    merged.x_haproxy_server_state    = merge_field(fps, &HttpFingerprint::x_haproxy_server_state);
    merged.x_varnish                 = merge_field(fps, &HttpFingerprint::x_varnish);
    merged.x_cacheable               = merge_field(fps, &HttpFingerprint::x_cacheable);
    merged.x_cache_status            = merge_field(fps, &HttpFingerprint::x_cache_status);
    merged.x_cache_expiry            = merge_field(fps, &HttpFingerprint::x_cache_expiry);
    merged.age                       = merge_field(fps, &HttpFingerprint::age);
    merged.x_drupal_cache            = merge_field(fps, &HttpFingerprint::x_drupal_cache);
    merged.x_drupal_dynamic_cache    = merge_field(fps, &HttpFingerprint::x_drupal_dynamic_cache);
    merged.x_magento_cache_debug     = merge_field(fps, &HttpFingerprint::x_magento_cache_debug);
    merged.x_wordpress_cache         = merge_field(fps, &HttpFingerprint::x_wordpress_cache);
    merged.x_prestashop_cache        = merge_field(fps, &HttpFingerprint::x_prestashop_cache);
    merged.www_authenticate          = merge_field(fps, &HttpFingerprint::www_authenticate);
    merged.x_content_type_options    = merge_field(fps, &HttpFingerprint::x_content_type_options);
    merged.strict_transport_security = merge_field(fps, &HttpFingerprint::strict_transport_security);
    merged.report_to_group           = merge_field(fps, &HttpFingerprint::report_to_group);
    merged.coop_report_to_group      = merge_field(fps, &HttpFingerprint::coop_report_to_group);
    merged.x_newrelic_app_data       = merge_field(fps, &HttpFingerprint::x_newrelic_app_data);
    merged.x_request_id              = merge_field(fps, &HttpFingerprint::x_request_id);
    merged.server_timing             = merge_field(fps, &HttpFingerprint::server_timing);
    merged.x_cloud_trace_context     = merge_field(fps, &HttpFingerprint::x_cloud_trace_context);
    merged.x_cdn                     = merge_field(fps, &HttpFingerprint::x_cdn);
    merged.x_edge_location           = merge_field(fps, &HttpFingerprint::x_edge_location);
    merged.x_edge_connect            = merge_field(fps, &HttpFingerprint::x_edge_connect);
    merged.x_edgeconnect_config      = merge_field(fps, &HttpFingerprint::x_edgeconnect_config);
    merged.x_edgeconnect_method      = merge_field(fps, &HttpFingerprint::x_edgeconnect_method);
    merged.x_cache_key               = merge_field(fps, &HttpFingerprint::x_cache_key);
    merged.x_timer                   = merge_field(fps, &HttpFingerprint::x_timer);
    merged.x_host                    = merge_field(fps, &HttpFingerprint::x_host);
    merged.x_backend                 = merge_field(fps, &HttpFingerprint::x_backend);
    merged.x_backend_server         = merge_field(fps, &HttpFingerprint::x_backend_server);
    merged.x_orig_cache              = merge_field(fps, &HttpFingerprint::x_orig_cache);
    merged.x_proxy_cache             = merge_field(fps, &HttpFingerprint::x_proxy_cache);
    merged.x_amz_storage_class       = merge_field(fps, &HttpFingerprint::x_amz_storage_class);
    merged.x_amz_delete_marker       = merge_field(fps, &HttpFingerprint::x_amz_delete_marker);
    merged.x_amz_expiration          = merge_field(fps, &HttpFingerprint::x_amz_expiration);
    merged.x_amz_replication_status  = merge_field(fps, &HttpFingerprint::x_amz_replication_status);
    merged.x_amz_request_charged    = merge_field(fps, &HttpFingerprint::x_amz_request_charged);
    merged.x_google_cache_control    = merge_field(fps, &HttpFingerprint::x_google_cache_control);
    merged.x_google_cache_hit        = merge_field(fps, &HttpFingerprint::x_google_cache_hit);
    merged.x_google_load_balancer    = merge_field(fps, &HttpFingerprint::x_google_load_balancer);
    merged.x_google_backend          = merge_field(fps, &HttpFingerprint::x_google_backend);
    merged.x_google_appengine_app    = merge_field(fps, &HttpFingerprint::x_google_appengine_app);
    merged.x_google_appengine_country= merge_field(fps, &HttpFingerprint::x_google_appengine_country);
    merged.x_guploader               = merge_field(fps, &HttpFingerprint::x_guploader);
    merged.x_gcs_bucket              = merge_field(fps, &HttpFingerprint::x_gcs_bucket);
    merged.x_gcs_object_generation   = merge_field(fps, &HttpFingerprint::x_gcs_object_generation);
    merged.x_ms_edge_ref             = merge_field(fps, &HttpFingerprint::x_ms_edge_ref);
    merged.x_ms_request_id           = merge_field(fps, &HttpFingerprint::x_ms_request_id);
    merged.x_ms_client_request_id    = merge_field(fps, &HttpFingerprint::x_ms_client_request_id);
    merged.x_ms_correlation_request_id = merge_field(fps, &HttpFingerprint::x_ms_correlation_request_id);
    merged.x_azure_ref               = merge_field(fps, &HttpFingerprint::x_azure_ref);
    merged.x_azure_request_id        = merge_field(fps, &HttpFingerprint::x_azure_request_id);
    merged.x_msedge_ref              = merge_field(fps, &HttpFingerprint::x_msedge_ref);
    merged.x_lb_node                 = merge_field(fps, &HttpFingerprint::x_lb_node);
    merged.x_lb_tag                  = merge_field(fps, &HttpFingerprint::x_lb_tag);
    merged.x_lb_instance             = merge_field(fps, &HttpFingerprint::x_lb_instance);
    merged.x_lb_server               = merge_field(fps, &HttpFingerprint::x_lb_server);
    merged.x_lb_backend              = merge_field(fps, &HttpFingerprint::x_lb_backend);
    merged.x_proxy_id                = merge_field(fps, &HttpFingerprint::x_proxy_id);
    merged.x_proxy_server            = merge_field(fps, &HttpFingerprint::x_proxy_server);
    merged.x_proxy_backend           = merge_field(fps, &HttpFingerprint::x_proxy_backend);
    merged.x_haproxy_node            = merge_field(fps, &HttpFingerprint::x_haproxy_node);
    merged.x_haproxy_backend         = merge_field(fps, &HttpFingerprint::x_haproxy_backend);
    merged.x_haproxy_config          = merge_field(fps, &HttpFingerprint::x_haproxy_config);
    merged.x_nginx_cache_status      = merge_field(fps, &HttpFingerprint::x_nginx_cache_status);
    merged.x_nginx_proxy             = merge_field(fps, &HttpFingerprint::x_nginx_proxy);
    merged.x_cache_id                = merge_field(fps, &HttpFingerprint::x_cache_id);
    merged.x_cache_ttl               = merge_field(fps, &HttpFingerprint::x_cache_ttl);
    merged.x_cache_time              = merge_field(fps, &HttpFingerprint::x_cache_time);
    merged.x_cache_request           = merge_field(fps, &HttpFingerprint::x_cache_request);
    merged.x_cache_response          = merge_field(fps, &HttpFingerprint::x_cache_response);
    merged.x_cache_info              = merge_field(fps, &HttpFingerprint::x_cache_info);
    merged.x_squid_error             = merge_field(fps, &HttpFingerprint::x_squid_error);
    merged.x_squid_request_id        = merge_field(fps, &HttpFingerprint::x_squid_request_id);
    merged.x_varnish_cache           = merge_field(fps, &HttpFingerprint::x_varnish_cache);
    merged.x_varnish_age             = merge_field(fps, &HttpFingerprint::x_varnish_age);
    merged.x_varnish_backend         = merge_field(fps, &HttpFingerprint::x_varnish_backend);
    merged.x_varnish_session         = merge_field(fps, &HttpFingerprint::x_varnish_session);
    merged.x_varnish_hit             = merge_field(fps, &HttpFingerprint::x_varnish_hit);
    merged.x_varnish_ttl             = merge_field(fps, &HttpFingerprint::x_varnish_ttl);
    merged.x_auth_token              = merge_field(fps, &HttpFingerprint::x_auth_token);
    merged.x_auth_request_redirect   = merge_field(fps, &HttpFingerprint::x_auth_request_redirect);
    merged.x_auth_request_url        = merge_field(fps, &HttpFingerprint::x_auth_request_url);
    merged.x_auth_user               = merge_field(fps, &HttpFingerprint::x_auth_user);
    merged.x_auth_user_groups        = merge_field(fps, &HttpFingerprint::x_auth_user_groups);
    merged.x_auth_service            = merge_field(fps, &HttpFingerprint::x_auth_service);
    merged.x_csrf_token              = merge_field(fps, &HttpFingerprint::x_csrf_token);
    merged.x_csrf_param              = merge_field(fps, &HttpFingerprint::x_csrf_param);
    merged.x_csrf_header             = merge_field(fps, &HttpFingerprint::x_csrf_header);
    merged.x_debug                   = merge_field(fps, &HttpFingerprint::x_debug);
    merged.x_debug_token             = merge_field(fps, &HttpFingerprint::x_debug_token);
    merged.x_debug_token_link        = merge_field(fps, &HttpFingerprint::x_debug_token_link);
    merged.x_drupal_route            = merge_field(fps, &HttpFingerprint::x_drupal_route);
    merged.x_drupal_ajax_token       = merge_field(fps, &HttpFingerprint::x_drupal_ajax_token);
    merged.x_wordpress_theme         = merge_field(fps, &HttpFingerprint::x_wordpress_theme);
    merged.x_wordpress_plugin        = merge_field(fps, &HttpFingerprint::x_wordpress_plugin);
    merged.x_magento_store           = merge_field(fps, &HttpFingerprint::x_magento_store);
    merged.x_magento_theme           = merge_field(fps, &HttpFingerprint::x_magento_theme);
    merged.x_magento_layout          = merge_field(fps, &HttpFingerprint::x_magento_layout);
    merged.x_prestashop_store        = merge_field(fps, &HttpFingerprint::x_prestashop_store);
    merged.x_prestashop_theme        = merge_field(fps, &HttpFingerprint::x_prestashop_theme);
    merged.x_response_time           = merge_field(fps, &HttpFingerprint::x_response_time);
    merged.x_execution_time          = merge_field(fps, &HttpFingerprint::x_execution_time);
    merged.x_process_time            = merge_field(fps, &HttpFingerprint::x_process_time);
    merged.x_generator_duration      = merge_field(fps, &HttpFingerprint::x_generator_duration);
    merged.x_powered_by_duration     = merge_field(fps, &HttpFingerprint::x_powered_by_duration);
    merged.x_ratelimit_limit         = merge_field(fps, &HttpFingerprint::x_ratelimit_limit);
    merged.x_ratelimit_remaining     = merge_field(fps, &HttpFingerprint::x_ratelimit_remaining);
    merged.x_ratelimit_reset         = merge_field(fps, &HttpFingerprint::x_ratelimit_reset);
    merged.x_ratelimit_retry_after   = merge_field(fps, &HttpFingerprint::x_ratelimit_retry_after);
    merged.x_ratelimit_resource      = merge_field(fps, &HttpFingerprint::x_ratelimit_resource);
    merged.x_mailer                  = merge_field(fps, &HttpFingerprint::x_mailer);
    merged.x_php_script              = merge_field(fps, &HttpFingerprint::x_php_script);
    merged.x_php_origin              = merge_field(fps, &HttpFingerprint::x_php_origin);
    merged.x_object_version         = merge_field(fps, &HttpFingerprint::x_object_version);
    merged.x_object_delete_marker    = merge_field(fps, &HttpFingerprint::x_object_delete_marker);
    merged.x_object_expiry           = merge_field(fps, &HttpFingerprint::x_object_expiry);
    merged.x_object_storage_class    = merge_field(fps, &HttpFingerprint::x_object_storage_class);
    merged.x_bucket_location         = merge_field(fps, &HttpFingerprint::x_bucket_location);
    merged.x_bucket_versioning       = merge_field(fps, &HttpFingerprint::x_bucket_versioning);
    merged.x_jenkins                 = merge_field(fps, &HttpFingerprint::x_jenkins);
    merged.x_hudson                  = merge_field(fps, &HttpFingerprint::x_hudson);
    merged.x_teamcity_node_id        = merge_field(fps, &HttpFingerprint::x_teamcity_node_id);
    merged.x_gitlab_meta             = merge_field(fps, &HttpFingerprint::x_gitlab_meta);
    merged.x_harness_account         = merge_field(fps, &HttpFingerprint::x_harness_account);
    merged.meta_generator            = merge_field(fps, &HttpFingerprint::meta_generator);
    merged.meta_software             = merge_field(fps, &HttpFingerprint::meta_software);
    merged.meta_author               = merge_field(fps, &HttpFingerprint::meta_author);
    merged.meta_developer            = merge_field(fps, &HttpFingerprint::meta_developer);
    merged.meta_framework            = merge_field(fps, &HttpFingerprint::meta_framework);
    merged.meta_cms                  = merge_field(fps, &HttpFingerprint::meta_cms);
    merged.meta_powered_by           = merge_field(fps, &HttpFingerprint::meta_powered_by);
    merged.meta_built_with           = merge_field(fps, &HttpFingerprint::meta_built_with);
    merged.meta_created_by           = merge_field(fps, &HttpFingerprint::meta_created_by);
    merged.meta_application_name     = merge_field(fps, &HttpFingerprint::meta_application_name);
    merged.meta_progid               = merge_field(fps, &HttpFingerprint::meta_progid);
    merged.meta_msapplication_config = merge_field(fps, &HttpFingerprint::meta_msapplication_config);
    merged.meta_msapplication_tile_image  = merge_field(fps, &HttpFingerprint::meta_msapplication_tile_image);
    merged.meta_msapplication_tile_color  = merge_field(fps, &HttpFingerprint::meta_msapplication_tile_color);
    merged.meta_apple_title          = merge_field(fps, &HttpFingerprint::meta_apple_title);
    merged.meta_apple_capable        = merge_field(fps, &HttpFingerprint::meta_apple_capable);
    merged.body_platform_hint        = merge_field(fps, &HttpFingerprint::body_platform_hint);
    merged.duplicate_headers         = merge_vec(fps, &HttpFingerprint::duplicate_headers);
    merged.tamper_hint               = merge_field(fps, &HttpFingerprint::tamper_hint);
    for (const auto &f : fps) ts::merge_findings(merged.term_findings, f.term_findings);

    merged.html_comments       = merge_vec(fps, &HttpFingerprint::html_comments);
    merged.link_platform_paths = merge_vec(fps, &HttpFingerprint::link_platform_paths);
    merged.js_globals          = merge_vec(fps, &HttpFingerprint::js_globals);
    merged.spa_locations       = merge_vec(fps, &HttpFingerprint::spa_locations);

    merged.is_ssl = false;
    for (const auto &fp : fps) {
        if (fp.is_ssl) {
            merged.is_ssl = true;
            if (!merged.tls_cert.populated && fp.tls_cert.populated)
                merged.tls_cert = fp.tls_cert;
        }
    }
    const HttpFingerprint *status_fp = &fps.back();
    for (auto it = fps.rbegin(); it != fps.rend(); ++it) {
        if (it->phase.rfind("invalid-method", 0) != 0) { status_fp = &*it; break; }
    }
    merged.status_code = status_fp->status_code;
    merged.status_line = status_fp->status_line;
    merged.is_redirect = status_fp->is_redirect;
    merged.is_4xx      = status_fp->is_4xx;

    return merged;
}

static constexpr size_t kMaxSlots = 10;
struct MetaFieldSpec {
    std::string HttpFingerprint::*field;
    const char                    *label;
    bool                            bare;
};

static const MetaFieldSpec kMetaIdentityFields[] = {
    { &HttpFingerprint::meta_generator,        "meta:generator",   true  },
    { &HttpFingerprint::meta_cms,              "meta:cms",         true  },
    { &HttpFingerprint::meta_framework,        "meta:framework",   true  },
    { &HttpFingerprint::meta_software,         "meta:software",    true  },
    { &HttpFingerprint::meta_powered_by,       "meta:powered-by",  true  },
    { &HttpFingerprint::meta_built_with,       "meta:built-with",  true  },
    { &HttpFingerprint::meta_created_by,       "meta:created-by",  true  },
    { &HttpFingerprint::meta_application_name, "app-name",         true  },
    { &HttpFingerprint::meta_author,           "Author",           false },
    { &HttpFingerprint::meta_developer,        "Developer",        false },
};

static constexpr size_t kUnmatchedDumpBytes = 1024;

static bool is_tftp_reply(const u8 *d, size_t n)
{
    if (n < 4 || d[0] != 0) return false;
    if (d[1] == 3) return d[2] == 0 && d[3] == 1 && n <= 4 + 65464;
    if (d[1] == 5) return d[2] == 0 && d[3] <= 8 && d[n - 1] == 0;
    if (d[1] == 6) return d[n - 1] == 0;
    return false;
}

static std::string escape_response(const std::vector<u8> &data, size_t limit)
{
    std::string out;
    const size_t n = std::min(data.size(), limit);
    for (size_t i = 0; i < n; ++i) {
        const u8 c = data[i];
        if      (c == '\r') out += "\\r";
        else if (c == '\n') out += "\\n";
        else if (c == '\t') out += "\\t";
        else if (c == '\0') {
            out += (i + 1 < n && isdigit(data[i + 1])) ? "\\x00" : "\\0";
        } else if (c == ' ') out += "\\x20";
        else if (c < 0x21 || c >= 0x7f) {
            char b[5]; snprintf(b, sizeof(b), "\\x%02x", c); out += b;
        } else {
            if (strchr("\\?\"[]().*+$^|{}", c)) out += '\\';
            out += (char)c;
        }
    }
    return out;
}

static std::string decode_tftp_reply(const std::vector<u8> &d)
{
    if (!is_tftp_reply(d.data(), d.size())) return "";
    if (d[1] == 3) return "TFTP DATA, block 1, " + std::to_string(d.size() - 4) + " data bytes";
    if (d[1] == 6) return "TFTP OACK (option acknowledgement)";
    std::string msg(d.begin() + 4, d.end() - 1);
    return "TFTP ERROR, code " + std::to_string((int)d[3]) + ", message \"" + vlog::clean(msg) + "\"";
}

static void print_unmatched_response(std::ostream &out, const std::vector<u8> &data,
                                     int port, int proto, bool is_ssl,
                                     const std::string &probe_name, int reply_port)
{
    if (data.empty()) return;
    const size_t shown = std::min(data.size(), kUnmatchedDumpBytes);
    const char  *pname = proto == IPPROTO_UDP ? "UDP" : "TCP";
    const std::string probe = probe_name.empty() ? std::string("unnamed") : vlog::clean(probe_name);

    out << "\n1 service unrecognized despite returning data. Use the data below to identify it\n"
        << "or to write a new match line.\n";
    out << "  Port       : " << port << "/" << (proto == IPPROTO_UDP ? "udp" : "tcp")
        << (is_ssl ? " (TLS)" : "") << "\n";
    out << "  Probe      : " << probe << "\n";
    if (proto == IPPROTO_UDP && reply_port > 0)
        out << "  Reply port : " << reply_port << "\n";
    out << "  Length     : " << data.size() << " bytes";
    if (shown < data.size()) out << " (first " << shown << " shown, use the save option for all)";
    out << "\n";

    const std::string tftp = (proto == IPPROTO_UDP) ? decode_tftp_reply(data) : std::string();
    if (!tftp.empty()) out << "  Decoded    : " << tftp << "\n";

    char head[32];
    std::string sf = "SF-Port" + std::to_string(port) + "-" + pname + ":" +
                     (is_ssl ? "T=SSL" : "") + "%r(" + probe + ",";
    snprintf(head, sizeof(head), "%zX", data.size());
    sf += head;
    sf += ",\"" + escape_response(data, shown) + "\");";

    out << "\n  Fingerprint:\n";
    static constexpr size_t kWrap = 74;
    for (size_t i = 0; i < sf.size(); ) {
        const size_t room = i == 0 ? kWrap : kWrap - 3;
        out << "  " << (i == 0 ? "" : "SF:") << sf.substr(i, room) << "\n";
        i += room;
    }

    out << "\n  Hex dump:\n";
    for (size_t off = 0; off < shown; off += 16) {
        char b[16];
        snprintf(b, sizeof(b), "  %04zx  ", off);
        std::string line = b, text;
        for (size_t k = 0; k < 16; ++k) {
            if (off + k < shown) {
                const u8 c = data[off + k];
                snprintf(b, sizeof(b), "%02x ", c);
                line += b;
                text += (c >= 32 && c < 127) ? (char)c : '.';
            } else {
                line += "   ";
            }
            if (k == 7) line += ' ';
        }
        out << line << " |" << text << "|\n";
    }

    std::vector<std::string> strings;
    std::string run;
    for (size_t i = 0; i <= shown && strings.size() < 20; ++i) {
        const u8 c = i < shown ? data[i] : 0;
        if (c >= 32 && c < 127) { run += (char)c; continue; }
        if (run.size() >= 4) strings.push_back(run);
        run.clear();
    }
    if (!strings.empty()) {
        out << "\n  Readable strings:\n";
        for (const auto &s : strings) out << "    " << s << "\n";
    }
    out << "\n";
}

static bool print_result(const ScanResult                  &result,
                         const std::string                 &method_label,
                         const std::vector<HttpFingerprint> &http_fps,
                         bool                                confirmed_websocket)
{
    (void)method_label; 

    const std::string bar(60, '=');
    std::vector<HttpFingerprint> effective_fps;
    if (http_fps.size() > 1) {
        effective_fps.push_back(merge_http_fingerprints(http_fps));
    } else {
        effective_fps = http_fps;
    }
    std::string fp_title;
    {
        auto is_redirect_title = [](const std::string &t) -> bool {
            static const char kPfx[] = "redirecting to";
            for (size_t i = 0; i < sizeof(kPfx) - 1 && i < t.size(); ++i)
                if ((char)tolower((unsigned char)t[i]) != kPfx[i]) return false;
            return t.size() >= sizeof(kPfx) - 1;
        };

        std::string last_any;
        const std::vector<HttpFingerprint> &scan_fps =
            (http_fps.size() > 1) ? http_fps : effective_fps;

        for (const auto &fp : scan_fps) {
            if (fp.title.empty()) continue;
            last_any = fp.title;
            if (!is_redirect_title(fp.title))
                fp_title = fp.title;
        }
        if (fp_title.empty()) fp_title = last_any;

        if (!fp_title.empty()) {
            size_t pipe = fp_title.find('|');
            if (pipe != std::string::npos)
                fp_title = fp_title.substr(0, pipe);
            size_t s = fp_title.find_first_not_of(" \t");
            size_t e = fp_title.find_last_not_of(" \t");
            fp_title = (s == std::string::npos) ? "" : fp_title.substr(s, e - s + 1);
            if (fp_title.size() > 50) fp_title = "";
        }
    }

    std::string display_version = result.version;
    std::string display_extra   = result.extrainfo;
    if (display_version.empty() && !display_extra.empty()) {
        display_version = display_extra;
        display_extra.clear();
    }

    auto clean_field = [](const std::string& s) -> std::string {
        std::string cleaned;
        cleaned.reserve(s.size());

        bool in_whitespace = false;
        for (char c : s) {
            if (c == '\r' || c == '\n' || c == '\t' || c == ' ') {
                if (!in_whitespace) {
                    cleaned += ' ';
                    in_whitespace = true;
                }
            } else {
                cleaned += c;
                in_whitespace = false;
            }
        }

        size_t start = cleaned.find_first_not_of(" \t");
        if (start == std::string::npos) return "";
        size_t end = cleaned.find_last_not_of(" \t");
        cleaned = cleaned.substr(start, end - start + 1);

        ts::sanitize_inplace(cleaned);
        return cleaned;
    };

    auto strip_version_label = [](std::string s) -> std::string {
        std::string lower = s;
        for (char &c : lower) c = (char)tolower((unsigned char)c);
        if (lower.rfind("version:", 0) == 0)      s = s.substr(8);
        else if (lower.rfind("version ", 0) == 0) s = s.substr(7);
        size_t p = s.find_first_not_of(' ');
        return (p == std::string::npos) ? "" : s.substr(p);
    };

    std::string clean_product = clean_field(result.product);
    std::string clean_version = clean_field(display_version);
    std::string clean_extra   = clean_field(display_extra);
    std::string clean_service = clean_field(result.service);

    auto alnum_lc = [](const std::string &s) -> std::string {
        std::string r;
        r.reserve(s.size());
        for (unsigned char c : s)
            if (isalnum(c)) r += (char)tolower(c);
        return r;
    };

    auto has_version_token = [](const std::string &s) -> bool {
        for (char c : s) if (isdigit((unsigned char)c)) return true;
        return false;
    };

    auto is_subsumed = [&](const std::string &a, const std::string &b) -> bool {
        if (a.empty() || b.empty()) return false;
        std::string al = alnum_lc(a), bl = alnum_lc(b);
        if (al == bl) return true;
        if (al.size() <= bl.size()) return bl.find(al) != std::string::npos;
        return al.find(bl) != std::string::npos;
    };

    auto better_candidate = [&](const std::string &a, const std::string &b) -> const std::string & {
        bool av = has_version_token(a), bv = has_version_token(b);
        if (av && !bv) return a;
        if (bv && !av) return b;
        return (a.size() >= b.size()) ? a : b;
    };

    std::string fp_server, fp_osd, fp_powered_by, fp_x_generator, fp_via;
    std::string fp_report_to;
    std::string fp_meta_generator, fp_meta_cms, fp_meta_framework,
                fp_meta_software, fp_meta_powered_by, fp_meta_built_with,
                fp_meta_app_name, fp_meta_created_by;

    for (const auto &fp : effective_fps) {
        if (fp_server.empty()           && !fp.server.empty())
            fp_server           = clean_field(fp.server);
        if (fp_osd.empty()              && !fp.osd_name.empty())
            fp_osd              = clean_field(fp.osd_name);
        if (fp_powered_by.empty()       && !fp.powered_by.empty())
            fp_powered_by       = clean_field(fp.powered_by);
        if (fp_x_generator.empty()      && !fp.x_generator.empty())
            fp_x_generator      = clean_field(fp.x_generator);
        if (fp_via.empty()              && !fp.via.empty())
            fp_via              = clean_field(fp.via);
        if (fp_report_to.empty()        && !fp.report_to_group.empty())
            fp_report_to        = clean_field(fp.report_to_group);
        if (fp_report_to.empty()        && !fp.coop_report_to_group.empty())
            fp_report_to        = clean_field(fp.coop_report_to_group);
        if (fp_meta_generator.empty()   && !fp.meta_generator.empty())
            fp_meta_generator   = clean_field(fp.meta_generator);
        if (fp_meta_cms.empty()         && !fp.meta_cms.empty())
            fp_meta_cms         = clean_field(fp.meta_cms);
        if (fp_meta_framework.empty()   && !fp.meta_framework.empty())
            fp_meta_framework   = clean_field(fp.meta_framework);
        if (fp_meta_software.empty()    && !fp.meta_software.empty())
            fp_meta_software    = clean_field(fp.meta_software);
        if (fp_meta_powered_by.empty()  && !fp.meta_powered_by.empty())
            fp_meta_powered_by  = clean_field(fp.meta_powered_by);
        if (fp_meta_built_with.empty()  && !fp.meta_built_with.empty())
            fp_meta_built_with  = clean_field(fp.meta_built_with);
        if (fp_meta_app_name.empty()    && !fp.meta_application_name.empty())
            fp_meta_app_name    = clean_field(fp.meta_application_name);
        if (fp_meta_created_by.empty()  && !fp.meta_created_by.empty())
            fp_meta_created_by  = clean_field(fp.meta_created_by);
    }
    struct GenericCandidate { std::string raw; std::string display; std::string label; };
    std::vector<GenericCandidate> generic_candidates;

    for (const auto &spec : platform_signatures().identity_headers) {
        std::string header_lc = spec.header;
        for (char &c : header_lc) c = (char)tolower((unsigned char)c);

        std::string raw;
        for (const auto &fp : effective_fps) {
            auto it = fp.raw_headers.find(header_lc);
            if (it != fp.raw_headers.end() && !it->second.empty()) {
                raw = clean_field(it->second);
                break;
            }
        }
        if (raw.empty()) continue;
        std::string display = spec.bare ? raw : (spec.label + ": " + raw);
        generic_candidates.push_back({ raw, display, spec.label });
    }

    for (const auto &spec : kMetaIdentityFields) {
        std::string raw;
        for (const auto &fp : effective_fps) {
            const std::string &val = fp.*(spec.field);
            if (!val.empty()) { raw = clean_field(val); break; }
        }
        if (raw.empty()) continue;
        std::string display = spec.bare ? raw : (std::string(spec.label) + ": " + raw);
        generic_candidates.push_back({ raw, display, spec.label });
    }

    {
        std::string hint, meta_gen, meta_cms, meta_fw, meta_pb, meta_bw;
        for (const auto &fp : effective_fps) {
            if (hint.empty()     && !fp.body_platform_hint.empty()) hint     = clean_field(fp.body_platform_hint);
            if (meta_gen.empty() && !fp.meta_generator.empty())     meta_gen = fp.meta_generator;
            if (meta_cms.empty() && !fp.meta_cms.empty())           meta_cms = fp.meta_cms;
            if (meta_fw.empty()  && !fp.meta_framework.empty())     meta_fw  = fp.meta_framework;
            if (meta_pb.empty()  && !fp.meta_powered_by.empty())    meta_pb  = fp.meta_powered_by;
            if (meta_bw.empty()  && !fp.meta_built_with.empty())    meta_bw  = fp.meta_built_with;
        }
        if (!hint.empty()) {
            std::string already = meta_gen + " " + meta_cms + " " + meta_fw + " " + meta_pb + " " + meta_bw;
            for (char &c : already) c = (char)tolower((unsigned char)c);

            std::string names = hint;
            size_t paren = names.find(" (");
            if (paren != std::string::npos) names = names.substr(0, paren);

            bool any_new = false;
            size_t start = 0;
            while (start <= names.size()) {
                size_t sep = names.find(" / ", start);
                std::string one = (sep == std::string::npos) ? names.substr(start)
                                                               : names.substr(start, sep - start);
                std::string lone = one;
                for (char &c : lone) c = (char)tolower((unsigned char)c);
                if (!lone.empty() && already.find(lone) == std::string::npos) any_new = true;
                if (sep == std::string::npos) break;
                start = sep + 3;
            }

            if (any_new) generic_candidates.push_back({ names, names, "Platform" });
        }
    }

    {
        std::string platform_names_key;
        for (const auto &fp : effective_fps) {
            std::string h = fp.body_platform_hint;
            size_t paren = h.find(" (");
            if (paren != std::string::npos) h.resize(paren);
            for (unsigned char c : h) if (isalnum(c)) platform_names_key += (char)tolower(c);
            platform_names_key += '|';
        }
        auto alnum_key = [](const std::string &v) {
            std::string k;
            for (unsigned char c : v) if (isalnum(c)) k += (char)tolower(c);
            return k;
        };
        std::vector<ts::Finding> all;
        for (const auto &fp : effective_fps) ts::merge_findings(all, fp.term_findings);
        for (auto &f : all) {
            if (f.generic && f.version.empty()) continue;
            if (!f.generic && f.score < 3 && f.version.empty()) continue;
            std::string pk = alnum_key(f.product);
            if (pk.size() >= 3 && platform_names_key.find(pk) != std::string::npos) f.confidence = 3;
            std::string raw = ts::sanitized(f.display());
            std::string d = raw + " (" + ts::conf_name(f.confidence) + ")";
            generic_candidates.push_back({ raw, d, "Term" });
        }
    }

    auto extract_tech_version = [](const std::string &raw) -> std::string {
        if (raw.empty()) return raw;

        size_t s = 0, e = raw.size();
        while (s < e && isspace((unsigned char)raw[s])) ++s;
        while (e > s && isspace((unsigned char)raw[e-1])) --e;
        std::string val = raw.substr(s, e - s);
        ts::sanitize_inplace(val);
        if (val.empty()) return val;
        auto looks_clean = [](const std::string &v) -> bool {
            if (v.empty()) return true;
            if (v.size() > 60) return false;
            unsigned char fc = (unsigned char)v.front();
            if (!isalnum(fc)) return false;
            for (unsigned char c : v) {
                if (c == ',' || c == '&' || c == '?' || c == '!'
                    || c == 0xE2
                    || c == '|')
                    return false;
            }
            size_t run = 0;
            for (unsigned char c : v) {
                if (isalpha(c)) { ++run; if (run >= 25) return false; }
                else run = 0;
            }
            return true;
        };
        if (looks_clean(val)) return val;

        std::vector<std::string> tokens;
        {
            std::string tok;
            for (size_t i = 0; i <= val.size(); ++i) {
                char c = (i < val.size()) ? val[i] : '\0';
                if (i == val.size() || c == ' ' || c == '\t' || c == '/') {
                    if (!tok.empty()) { tokens.push_back(tok); tok.clear(); }
                } else {
                    tok += c;
                }
            }
        }

        auto is_version_tok = [](const std::string &t) -> bool {
            if (t.empty() || !isdigit((unsigned char)t[0])) return false;
            bool has_dot = false;
            for (char c : t) {
                if (c == '.' || c == '-' || isalnum((unsigned char)c)) {
                    if (c == '.') has_dot = true;
                } else return false;
            }
            return has_dot;
        };
        auto is_tech_tok = [](const std::string &t) -> std::pair<bool, std::string> {
            std::string s = t;
            while (!s.empty() && (s.back() == '!' || s.back() == ':' || s.back() == ';'))
                s.pop_back();
            if (s.empty() || s.size() > 30) return { false, "" };
            bool has_letter = false;
            for (char c : s) {
                if (isalpha((unsigned char)c)) { has_letter = true; }
                else if (!isdigit((unsigned char)c) && c != '-' && c != '_' && c != '.') return { false, "" };
            }
            return { has_letter, s };
        };

        for (size_t i = 0; i < tokens.size(); ++i) {
            if (is_version_tok(tokens[i])) {
                if (i > 0) {
                    auto [ok, tech] = is_tech_tok(tokens[i-1]);
                    if (ok) {
                        return tech + " " + tokens[i];
                    }
                }
                return tokens[i];
            }
        }

        if (val.size() <= 60) {
            bool has_sentence_punct = false;
            for (unsigned char c : val) {
                if (c == ',' || c == '&' || c == '?' || c == '!' || c == 0xE2)
                { has_sentence_punct = true; break; }
            }
            if (!has_sentence_punct) return val;
        }
        return "";
    };

    std::string pv, pv_label;
    {
        std::string ver_part = !clean_version.empty() ? clean_version
                                                        : strip_version_label(clean_extra);
        if (!clean_product.empty() && !ver_part.empty()) {
            pv       = clean_product + ": " + ver_part;
            pv_label = "version";
        } else if (!clean_product.empty()) {
            pv       = clean_product;
            pv_label = "product";
        } else if (!ver_part.empty()) {
            pv       = ver_part;
            pv_label = "version";
        } else if (!clean_extra.empty()) {
            pv       = clean_extra;
            pv_label = "extra";
        }
    }

    std::string slot1, slot1_label;
    std::string pv_leftover;
    {
        if (!fp_server.empty() && !pv.empty()) {
            const std::string &winner = better_candidate(pv, fp_server);
            if (&winner == &fp_server) {
                slot1       = fp_server;
                slot1_label = "server";
                if (!is_subsumed(pv, fp_server)) pv_leftover = pv;
            } else {
                slot1       = pv;
                slot1_label = pv_label;
                if (!is_subsumed(fp_server, pv)) pv_leftover = fp_server;
            }
        } else if (!fp_server.empty()) {
            slot1       = fp_server;
            slot1_label = "server";
        } else if (!pv.empty()) {
            slot1       = pv;
            slot1_label = pv_label;
        }

        if (slot1.empty() && !fp_osd.empty()) {
            slot1 = fp_osd;
            slot1_label = "osd-name";
        }
    }

    struct LabeledCandidate { std::string value; std::string label; };

    std::vector<LabeledCandidate> app_candidates_labeled;
    app_candidates_labeled.push_back({ fp_meta_app_name,  "app-name"       });
    app_candidates_labeled.push_back({ fp_powered_by,     "X-Powered-By"   });
    app_candidates_labeled.push_back({ fp_x_generator,    "X-Generator"    });
    app_candidates_labeled.push_back({ fp_meta_generator, "meta:generator" });
    app_candidates_labeled.push_back({ fp_meta_cms,       "meta:cms"       });
    app_candidates_labeled.push_back({ fp_meta_framework, "meta:framework" });
    app_candidates_labeled.push_back({ fp_meta_software,  "meta:software"  });
    app_candidates_labeled.push_back({ fp_meta_powered_by,"meta:powered-by"});
    app_candidates_labeled.push_back({ fp_meta_built_with,"meta:built-with"});
    app_candidates_labeled.push_back({ fp_meta_created_by,"meta:created-by"});
    app_candidates_labeled.push_back({ fp_title,          "title"          });

    std::vector<LabeledCandidate> app_winners;
    for (const auto &cand : app_candidates_labeled) {
        if (cand.value.empty()) continue;
        bool merged = false;
        for (auto &w : app_winners) {
            if (is_subsumed(cand.value, w.value) || is_subsumed(w.value, cand.value)) {
                if (&better_candidate(w.value, cand.value) == &cand.value) {
                    w.value = cand.value;
                    w.label = cand.label;
                }
                merged = true;
                break;
            }
        }
        if (!merged) app_winners.push_back(cand);
    }

    {
        size_t non_title_count = 0;
        bool   have_versioned  = false;
        for (const auto &w : app_winners) {
            if (w.label == "title") continue;
            ++non_title_count;
            if (has_version_token(w.value)) have_versioned = true;
        }
        if (have_versioned || non_title_count >= 3) {
            app_winners.erase(
                std::remove_if(app_winners.begin(), app_winners.end(),
                                [](const LabeledCandidate &w) { return w.label == "title"; }),
                app_winners.end());
        }
    }

    std::string slot2, slot2_label;
    size_t slot2_idx = std::string::npos;
    for (size_t i = 0; i < app_winners.size(); ++i) {
        if (!is_subsumed(app_winners[i].value, slot1)) {
            slot2       = app_winners[i].value;
            slot2_label = app_winners[i].label;
            slot2_idx   = i;
            break;
        }
    }

    std::string fp_asset_server, fp_asset_title;
    for (const auto &fp : http_fps) {
        if (fp.phase.rfind("asset-follow", 0) != 0) continue;
        if (fp_asset_server.empty() && !fp.server.empty()) fp_asset_server = clean_field(fp.server);
        if (fp_asset_title.empty()  && !fp.title.empty())  fp_asset_title  = clean_field(fp.title);
    }

    struct LabeledExtra { std::string value; std::string label; };
    std::vector<LabeledExtra> extra_candidates;

    if (!fp_server.empty() && !is_subsumed(fp_server, slot1))
        extra_candidates.push_back({ fp_server, "server" });
    if (!pv_leftover.empty() && !is_subsumed(pv_leftover, slot1))
        extra_candidates.push_back({ pv_leftover, pv_label.empty() ? "version" : pv_label });
    if (!fp_asset_server.empty() && !is_subsumed(fp_asset_server, fp_server)
        && !is_subsumed(fp_asset_server, slot1))
        extra_candidates.push_back({ fp_asset_server, "server (asset)" });
    if (!fp_asset_title.empty() && !is_subsumed(fp_asset_title, slot2)
        && !is_subsumed(fp_asset_title, slot1))
        extra_candidates.push_back({ fp_asset_title, "title (asset)" });
    if (!fp_via.empty())
        extra_candidates.push_back({ "Proxy: " + fp_via, "Proxy" });
    if (!fp_report_to.empty() && !is_subsumed(fp_report_to, fp_via))
        extra_candidates.push_back({ "Proxy: " + fp_report_to, "Proxy" });
    for (size_t i = 0; i < app_winners.size(); ++i) {
        if (i == slot2_idx) continue;
        extra_candidates.push_back({ app_winners[i].value, app_winners[i].label });
    }
    for (const auto &gc : generic_candidates) {
        bool dup = is_subsumed(gc.raw, slot1) || (!slot2.empty() && is_subsumed(gc.raw, slot2));
        if (!dup) {
            for (const auto &ec : extra_candidates) {
                if (is_subsumed(gc.raw, ec.value)) { dup = true; break; }
            }
        }
        if (!dup) extra_candidates.push_back({ gc.display, gc.label });
    }

    std::vector<std::string> filled_slots;
    {
        for (const auto &ec : extra_candidates) {
            if (filled_slots.size() + 2 >= kMaxSlots) break;
            if (ec.value.empty()) continue;
            if (is_subsumed(ec.value, slot1)) continue;
            if (!slot2.empty() && is_subsumed(ec.value, slot2)) continue;
            bool dup = false;
            for (const auto &prior : filled_slots)
                if (is_subsumed(ec.value, prior)) { dup = true; break; }
            if (dup) continue;
            filled_slots.push_back(ec.value);
        }
    }

    auto apply_per_segment = [&](const std::string &val,
                                 std::function<std::string(const std::string &)> fn)
        -> std::string
    {
        const std::string pipe_sep = " | ";
        if (val.find(pipe_sep) == std::string::npos)
            return fn(val);

        std::string result;
        size_t pos = 0;
        while (pos <= val.size()) {
            size_t next = val.find(pipe_sep, pos);
            std::string seg = (next == std::string::npos)
                              ? val.substr(pos)
                              : val.substr(pos, next - pos);
            std::string extracted = fn(seg);
            if (!extracted.empty()) {
                if (!result.empty()) result += " & ";
                result += extracted;
            }
            if (next == std::string::npos) break;
            pos = next + pipe_sep.size();
        }
        return result.empty() ? val : result;
    };
    auto needs_cleaning = [](const std::string &label) {
        return label == "server" || label == "osd-name";
    };
    if (!slot1.empty() && needs_cleaning(slot1_label))
        slot1 = apply_per_segment(slot1, extract_tech_version);
    if (!slot2.empty())
        slot2 = apply_per_segment(slot2, extract_tech_version);

    std::vector<std::string> out_parts;
    if (!slot1.empty()) out_parts.push_back(slot1);
    if (!slot2.empty()) out_parts.push_back(slot2);
    for (const auto &v : filled_slots) out_parts.push_back(v);
    if (out_parts.size() > kMaxSlots) out_parts.resize(kMaxSlots);
    {
        std::string tamper_note;
        for (const auto &fp : effective_fps) {
            if (!fp.tamper_hint.empty()) { tamper_note = fp.tamper_hint; break; }
        }
        size_t dup_count = 0;
        for (const auto &fp : effective_fps) dup_count += fp.duplicate_headers.size();

        std::string marker;
        if (!tamper_note.empty()) marker = "TAMPER? " + tamper_note;
        if (dup_count > 0) {
            if (!marker.empty()) marker += "; ";
            marker += std::to_string(dup_count) + " duplicate header"
                      + (dup_count == 1 ? "" : "s") + " w/ conflicting values";
        }
        if (!marker.empty()) out_parts.push_back("[" + marker + "]");
    }

    if (confirmed_websocket) {
        std::cout << "\033[32mwebsocket\033[0m\n";
    } else if (!out_parts.empty()) {
        for (size_t i = 0; i < out_parts.size(); ++i) {
            if (i) std::cout << " | ";
            std::cout << "\033[32m" << ts::sanitized(out_parts[i]) << "\033[0m";
        }
        bool redirect_followed = method_label.find("redirect") != std::string::npos;
        size_t real_fps = 0;
        for (const auto &f : http_fps)
            if (f.phase.rfind("invalid-method", 0) != 0) ++real_fps;
        bool multi_hop = real_fps > 1;
        if (redirect_followed || multi_hop)
            std::cout << "  (need attention)";
        std::cout << "\n";
    } else if (!clean_service.empty()) {
        std::cout << clean_service << "\n";
    } else {
        std::cout << "?\n";
    }
    const bool identified = confirmed_websocket || !out_parts.empty() ||
                            result.state == ProbeState::FINISHED_HARDMATCHED ||
                            result.state == ProbeState::FINISHED_EXCLUDED ||
                            result.state == ProbeState::FINISHED_TCPWRAPPED;

    {
        bool has_version = !clean_version.empty();
        bool has_server  = false;
        bool has_title   = !fp_title.empty();
        bool has_tls_fp  = false;
        TlsCertInfo best_cert;
        int  best_status = 0;

        for (const auto &fp : effective_fps) {
            if (!fp.server.empty())    has_server  = true;
            if (fp.is_ssl && fp.tls_cert.populated) {
                has_tls_fp  = true;
                if (!best_cert.populated) {
                    best_cert   = fp.tls_cert;
                    best_status = fp.status_code;
                }
            }
        }

        bool no_info = !has_version && !has_server && !has_title;

        if (no_info && has_tls_fp && best_cert.populated &&
            !best_cert.subject.empty() &&
            (best_status == 404 || best_status == 0 || best_status == 200))
        {

            std::string cn;
            const std::string &subj = best_cert.subject;
            size_t cn_pos = subj.find("CN=");
            if (cn_pos == std::string::npos) {
                std::string lsubj = subj;
                for (char &c : lsubj) c = (char)tolower((unsigned char)c);
                cn_pos = lsubj.find("cn=");
            }
            if (cn_pos != std::string::npos) {
                size_t val_start = cn_pos + 3;
                size_t val_end = val_start;
                while (val_end < subj.size()) {
                    if (subj[val_end] == '\\') { val_end += 2; continue; }
                    if (subj[val_end] == ',')  break;
                    ++val_end;
                }
                cn = subj.substr(val_start, val_end - val_start);
                while (!cn.empty() && isspace((unsigned char)cn.front())) cn.erase(cn.begin());
                while (!cn.empty() && isspace((unsigned char)cn.back()))  cn.pop_back();
            }

            if (!cn.empty()) {
                std::cout << ts::sanitized(cn) << "  [TLS cert fallback]\n";
                if (best_cert.subject != cn)
                    std::cout << "Cert Subject : "
                              << ts::sanitized(best_cert.subject.substr(0, 52))
                              << (best_cert.subject.size() > 52 ? "..." : "")
                              << "\n";
                if (!best_cert.tls_version.empty())
                    std::cout << "TLS Ver : " << ts::sanitized(best_cert.tls_version) << "\n";
            }
        }
    }

    return identified;
}

static std::map<std::string, std::string> g_dns_cache;
static std::mutex                         g_dns_cache_mu;

static std::string resolve_host(const std::string &host)
{
    std::string norm;
    if (normalize_ip_string(host, norm)) return norm;

    {
        std::lock_guard<std::mutex> lk(g_dns_cache_mu);
        auto it = g_dns_cache.find(host);
        if (it != g_dns_cache.end()) return it->second;
    }

    std::string result;
    if (resolve_domain_to_ip(host, result)) {
        std::lock_guard<std::mutex> lk(g_dns_cache_mu);
        if (g_dns_cache.size() >= 4096) g_dns_cache.clear();
        g_dns_cache[host] = result;
        return result;
    }
    return host;
}

static bool is_ip_literal(const std::string &s)
{
    return get_ip_version(s.c_str()) != 0;
}

static bool is_lan_ip(const std::string &s)
{
    int ver = get_ip_version(s.c_str());

    if (ver == 4) {
        struct in_addr addr{};
        inet_pton(AF_INET, s.c_str(), &addr);
        uint32_t ip = ntohl(addr.s_addr);

        return ((ip & 0xFF000000) == 0x0A000000) ||
               ((ip & 0xFFF00000) == 0xAC100000) ||
               ((ip & 0xFFFF0000) == 0xC0A80000) ||
               ((ip & 0xFFFF0000) == 0xA9FE0000) ||
               ((ip & 0xFF000000) == 0x7F000000);
    }

    if (ver == 6) {
        struct in6_addr a6{};
        inet_pton(AF_INET6, s.c_str(), &a6);
        const uint8_t *b = a6.s6_addr;

        if ((b[0] & 0xFE) == 0xFC) return true;
        if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;

        static const uint8_t loopback6[16] = {0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1};
        return memcmp(b, loopback6, 16) == 0;
    }

    return false;
}

static bool is_internal_v4(uint32_t ip)
{
    return (ip & 0xFF000000u) == 0x00000000u ||
           (ip & 0xFF000000u) == 0x0A000000u ||
           (ip & 0xFFC00000u) == 0x64400000u ||
           (ip & 0xFF000000u) == 0x7F000000u ||
           (ip & 0xFFFF0000u) == 0xA9FE0000u ||
           (ip & 0xFFF00000u) == 0xAC100000u ||
           (ip & 0xFFFFFF00u) == 0xC0000000u ||
           (ip & 0xFFFF0000u) == 0xC0A80000u ||
           (ip & 0xFFFE0000u) == 0xC6120000u ||
           (ip & 0xF0000000u) == 0xE0000000u ||
           (ip & 0xF0000000u) == 0xF0000000u;
}

static bool is_blocked_redirect_target(const std::string &s)
{
    int ver = get_ip_version(s.c_str());

    if (ver == 4) {
        struct in_addr addr{};
        if (inet_pton(AF_INET, s.c_str(), &addr) != 1) return true;
        return is_internal_v4(ntohl(addr.s_addr));
    }

    if (ver == 6) {
        struct in6_addr a6{};
        if (inet_pton(AF_INET6, s.c_str(), &a6) != 1) return true;
        const uint8_t *b = a6.s6_addr;

        static const uint8_t zeros10[10] = {0,0,0,0,0,0,0,0,0,0};
        if (memcmp(b, zeros10, 10) == 0 && b[10] == 0xFF && b[11] == 0xFF)
            return is_internal_v4((uint32_t(b[12]) << 24) | (uint32_t(b[13]) << 16) |
                                  (uint32_t(b[14]) << 8)  |  uint32_t(b[15]));

        static const uint8_t nat64[12] = {0,0x64,0xFF,0x9B,0,0,0,0,0,0,0,0};
        if (memcmp(b, nat64, 12) == 0)
            return is_internal_v4((uint32_t(b[12]) << 24) | (uint32_t(b[13]) << 16) |
                                  (uint32_t(b[14]) << 8)  |  uint32_t(b[15]));

        static const uint8_t zeros15[15] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
        if (memcmp(b, zeros15, 15) == 0 && (b[15] == 0 || b[15] == 1)) return true;
        if ((b[0] & 0xFE) == 0xFC) return true;
        if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;
        if (b[0] == 0xFE && (b[1] & 0xC0) == 0xC0) return true;
        if (b[0] == 0xFF) return true;
        return false;
    }

    return false;
}

static std::string resolve_ip_to_domain(const std::string &ip)
{
    std::string cached;
    if (ptr_cache_lookup(ip, cached)) return cached;
    if (custom_dns_configured()) {
        std::string domain;
        bool ok = resolve_ptr_via_configured_dns(ip, domain);
        ptr_cache_store(ip, ok ? domain : "");
        return ok ? domain : "";
    }
    struct sockaddr_storage ss{};
    socklen_t ss_len = 0;
    make_sockaddr_from_ip(ip, 0, ss, ss_len);
    if (ss_len == 0) return ""; 
    auto prom = std::make_shared<std::promise<std::string>>();
    std::future<std::string> fut = prom->get_future();
    std::string ip_copy = ip;

    try {
    std::thread([prom, ss, ss_len, ip_copy]() mutable {
        char host[NI_MAXHOST] = {};
        int rc = getnameinfo(reinterpret_cast<const struct sockaddr *>(&ss),
                             ss_len, host, sizeof(host), nullptr, 0, NI_NAMEREQD);
        std::string result = (rc == 0) ? host : "";
        if (!result.empty() && result.back() == '.') result.pop_back();
        if (result == ip_copy) result.clear();
        if (!result.empty()) {
            bool all_numdot = true;
            for (char c : result)
                if (!isdigit((unsigned char)c) && c != '.') { all_numdot = false; break; }
            if (all_numdot) result.clear();
        }
        try {
            prom->set_value(result);
        } catch (const std::future_error &) {
        }
    }).detach();
    } catch (const std::system_error &) {
        return "";
    }

    if (fut.wait_for(std::chrono::seconds(2)) == std::future_status::timeout) {
        fprintf(stderr, "[Host] Reverse-DNS for %s timed out (2s) -- skipping PTR lookup\n",
                ip.c_str());
        return "";
    }
    std::string result = fut.get();
    ptr_cache_store(ip, result);
    return result;
}

static int connect_with_timeout(const std::string &ip, int port,
                                int connect_timeout_sec)
{
    struct sockaddr_storage addr_storage{};
    socklen_t addr_len = 0;
    int family = make_sockaddr_from_ip(ip, (uint16_t)port, addr_storage, addr_len);
    if (addr_len == 0) return -1;
    int fd = ::socket(family, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    {
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    }
#ifdef TCP_NODELAY
    {
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
#endif

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) { close(fd); return -1; }
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) { close(fd); return -1; }

    int rc = ::connect(fd, reinterpret_cast<struct sockaddr *>(&addr_storage), addr_len);
    if (rc < 0 && errno != EINPROGRESS) {
        int e = errno; close(fd); errno = e; return -1;
    }

    if (rc != 0) {
        struct pollfd pfd{ fd, POLLOUT, 0 };
        int timeout_ms = connect_timeout_sec * 1000;
        int ret;
        do {
            ret = ::poll(&pfd, 1, timeout_ms);
        } while (ret < 0 && errno == EINTR);

        if (ret <= 0) {
            int e = (ret == 0) ? ETIMEDOUT : errno;
            close(fd); errno = e; return -1;
        }
        int err = 0; socklen_t elen = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 || err != 0) {
            int e = (err != 0) ? err : errno;
            close(fd); errno = e; return -1;
        }
    }

    if (fcntl(fd, F_SETFL, flags) < 0) { close(fd); return -1; }
    return fd;
}

static void set_io_timeouts(int fd, int timeout_sec)
{
    struct timeval tv{ timeout_sec, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static bool buffer_tail_has_html_close(const std::vector<u8> &data)
{
    static constexpr const char *kNeedles[] = { "</html>", "</body>" };
    size_t tail_start = data.size() > 64 ? data.size() - 64 : 0;
    const u8 *base = data.data() + tail_start;
    size_t    len  = data.size() - tail_start;

    for (const char *needle : kNeedles) {
        size_t nlen = strlen(needle);
        if (nlen > len) continue;
        for (size_t i = 0; i + nlen <= len; ++i) {
            bool match = true;
            for (size_t k = 0; k < nlen; ++k) {
                if ((char)tolower((unsigned char)base[i + k]) != needle[k]) {
                    match = false; break;
                }
            }
            if (match) return true;
        }
    }
    return false;
}

struct ReactorTuning {
    size_t      max_response_bytes = 0;
    std::string ciphers_tls12;
    std::string ciphersuites_tls13;
    int         min_connect_ms = 0;
};
static thread_local ReactorTuning g_tuning;
struct LastTcpCapture { bool eof_no_data = false; long elapsed_ms = -1;
                        bool connect_failed = false; int connect_errno = 0; };
static thread_local LastTcpCapture g_last_tcp;
static bool last_connect_blocked() {
    return g_last_tcp.connect_failed &&
           (g_last_tcp.connect_errno == ETIMEDOUT ||
            g_last_tcp.connect_errno == EHOSTUNREACH ||
            g_last_tcp.connect_errno == ENETUNREACH);
}

static std::vector<u8> capture_tcp(const std::string &ip, int port,
                                   int timeout_sec,
                                   const std::vector<u8> *payload,
                                   bool verbose,
                                   int connect_timeout_sec = 0,
                                   async_io::SourcePort src_port = {})
{
    if (connect_timeout_sec <= 0)
        connect_timeout_sec = std::min(3, timeout_sec);

    auto op = std::make_shared<async_io::Operation>();
    op->ip   = ip;
    op->port = port;
    op->proto = async_io::Proto::TCP;
    if (payload) op->send_payload = *payload;
    op->timeouts.connect_sec    = connect_timeout_sec;
    op->timeouts.first_byte_sec = timeout_sec;
    op->max_response_bytes = g_tuning.max_response_bytes ? g_tuning.max_response_bytes : (size_t)MAX_RESPONSE;
    op->timeouts.min_connect_ms = g_tuning.min_connect_ms;
    op->src_port = src_port;

    const auto cap_t0 = std::chrono::steady_clock::now();
    auto data = async_io::run_blocking(async_io::shared_reactor(), op);
    g_last_tcp.elapsed_ms = (long)std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - cap_t0).count();
    g_last_tcp.eof_no_data = data.empty() && op->result.load() == async_io::OpResult::SUCCESS;
    g_last_tcp.connect_failed = (op->result.load() == async_io::OpResult::CONNECT_FAILED);
    g_last_tcp.connect_errno  = g_last_tcp.connect_failed ? op->last_errno : 0;

    if (verbose) {
        auto r = op->result.load();
        if (r == async_io::OpResult::CONNECT_FAILED) {
            std::string hint;
            if (src_port.mode == async_io::SourcePort::Mode::FIXED) {
                if (op->last_errno == EACCES)
                    hint = " — no permission to bind that source port (need root/CAP_NET_BIND_SERVICE)";
                else if (op->last_errno == EADDRINUSE)
                    hint = " — source port already in use by another connection";
            }
            vlog::fail(verbose, "tcp connect failed (timeout=" + std::to_string(connect_timeout_sec) +
                       "s): " + strerror(op->last_errno) + hint, 2);
        } else if (payload && !payload->empty()) {
            vlog::line(verbose, "tcp: sent " + std::to_string(payload->size()) + " bytes", 2);
        }
    }
    return data;
}

struct TlsConfig {
    std::string ca_file;
    std::string ca_path;
    bool        verify_peer = false;

    std::string client_cert;
    std::string client_key;

    std::string sni_name;

    bool has_client_cert() const { return !client_cert.empty() && !client_key.empty(); }
};

static thread_local bool        g_verbose = false;
static thread_local TlsConfig   g_tls_config;
static thread_local std::string g_hostname;
static thread_local std::string g_target_path = "/";
static thread_local int         g_tls_dead_port = -1;
static thread_local int         g_last_tls_alert = -1;
static thread_local async_io::TlsTrace g_last_tls_trace;

static const char *tls_alert_name(int a)
{
    switch (a) {
        case 0:   return "close_notify";
        case 10:  return "unexpected_message";
        case 20:  return "bad_record_mac";
        case 22:  return "record_overflow";
        case 40:  return "handshake_failure";
        case 42:  return "bad_certificate";
        case 43:  return "unsupported_certificate";
        case 44:  return "certificate_revoked";
        case 45:  return "certificate_expired";
        case 46:  return "certificate_unknown";
        case 47:  return "illegal_parameter";
        case 48:  return "unknown_ca";
        case 49:  return "access_denied";
        case 50:  return "decode_error";
        case 51:  return "decrypt_error";
        case 70:  return "protocol_version";
        case 71:  return "insufficient_security";
        case 80:  return "internal_error";
        case 86:  return "inappropriate_fallback";
        case 90:  return "user_canceled";
        case 100: return "no_renegotiation";
        case 109: return "missing_extension";
        case 110: return "unsupported_extension";
        case 112: return "unrecognized_name";
        case 116: return "certificate_required";
        case 120: return "no_application_protocol";
        default:  return "unknown_alert";
    }
}

static const char *tls_alert_hint(int a)
{
    switch (a) {
        case 80:  return "server internal error";
        case 40:  return "no common cipher/version";
        case 70:  return "TLS version not supported";
        case 71:  return "security level too low";
        case 112: return "SNI name not recognised";
        case 116:
        case 42: case 48: case 49:
                  return "client certificate required";
        default:  return "alert sent by server";
    }
}

static const char *tls_hs_name(unsigned char t)
{
    switch (t) {
        case 1:  return "ClientHello";
        case 2:  return "ServerHello";
        case 4:  return "NewSessionTicket";
        case 8:  return "EncryptedExtensions";
        case 11: return "Certificate";
        case 12: return "ServerKeyExchange";
        case 13: return "CertificateRequest";
        case 14: return "ServerHelloDone";
        case 15: return "CertificateVerify";
        case 20: return "Finished";
        default: return "HandshakeMsg";
    }
}

static std::string tls_err_reason(const std::string &e)
{
    size_t p = e.rfind(':');
    std::string r = (p == std::string::npos) ? e : e.substr(p + 1);
    while (!r.empty() && r.front() == ' ') r.erase(r.begin());
    return r;
}

static bool tls_suite_is_ephemeral(const std::string &c)
{
    return c.rfind("ECDHE", 0) == 0 || c.rfind("DHE", 0) == 0 || c.rfind("EDH", 0) == 0 ||
           c.rfind("ADH", 0) == 0   || c.rfind("AECDH", 0) == 0;
}

static std::string tls_diagnose(const async_io::TlsTrace &t)
{
    const bool got_sh = t.saw(2);
    const std::string where = t.hs_recv.empty()
        ? std::string("before ServerHello")
        : std::string("after ") + tls_hs_name(t.hs_recv.back());
    std::string suite;
    if (got_sh && !t.cipher_name.empty())
        suite = " (" + (t.version.empty() ? std::string() : t.version + " ") + t.cipher_name + ")";

    if (t.alert_recv >= 0) {
        std::string why;
        switch (t.alert_recv) {
            case 80:
                if (!got_sh)
                    why = "server failed handling our ClientHello";
                else if (tls_suite_is_ephemeral(t.cipher_name) && !t.saw(12))
                    why = "server could not build ServerKeyExchange";
                else
                    why = "server-side fault " + where;
                break;
            case 40:  why = got_sh ? "server rejected the negotiated parameters"
                                   : "no common cipher/version/group"; break;
            case 86:  why = "downgrade (fallback) rejected"; break;
            case 120: why = "no common ALPN protocol";       break;
            default:  why = tls_alert_hint(t.alert_recv);    break;
        }
        return std::string("server alert ") + tls_alert_name(t.alert_recv) + "(" +
               std::to_string(t.alert_recv) + ") " + where + " | " + why + suite;
    }
    for (const auto &e : t.err_queue)
        if (tls_err_reason(e).find("unexpected eof") != std::string::npos)
            return "connection closed " + where + " | no alert, server/middlebox hung up";
    if (t.alert_sent >= 0) {
        std::string r = t.err_queue.empty() ? std::string("local check failed")
                                            : tls_err_reason(t.err_queue.front());
        return std::string("we aborted (") + tls_alert_name(t.alert_sent) + ") " + where + " | " + r + suite;
    }
    if (t.sys_errno == ETIMEDOUT || t.ssl_error == SSL_ERROR_WANT_READ || t.ssl_error == SSL_ERROR_WANT_WRITE)
        return "handshake timed out " + where + " | server stalled or packets dropped";
    if (t.ssl_error == SSL_ERROR_SYSCALL) {
        if (t.sys_errno == 0 || t.sys_errno == EAGAIN || t.sys_errno == EWOULDBLOCK)
            return "connection closed " + where + " | no alert, server/middlebox hung up";
        if (t.sys_errno == ECONNRESET)
            return "connection reset " + where + " | no alert, RST from server/firewall";
        return "socket error " + where + " | " + strerror(t.sys_errno);
    }
    if (t.ssl_error == SSL_ERROR_ZERO_RETURN)
        return "server sent close_notify " + where;
    if (!t.err_queue.empty()) {
        std::string r = tls_err_reason(t.err_queue.back());
        if (r.find("unexpected eof") != std::string::npos)
            return "connection closed " + where + " | no alert, server/middlebox hung up";
        std::string hint;
        if (r.find("wrong version number") != std::string::npos ||
            r.find("packet length too long") != std::string::npos ||
            r.find("record layer failure") != std::string::npos)
            hint = " | likely not a TLS service";
        return "TLS error " + where + " | " + r + hint;
    }
    return "handshake failed " + where;
}

static void tls_trace_verbose(bool verbose, const async_io::TlsTrace &t)
{
    if (!verbose || !t.valid) return;
    auto names = [](const async_io::Bytes &v) {
        std::string s;
        for (unsigned char m : v) { if (!s.empty()) s += " > "; s += tls_hs_name(m); }
        return s.empty() ? std::string("(nothing)") : s;
    };
    vlog::kv(verbose, "srv sent",  names(t.hs_recv), 3);
    vlog::kv(verbose, "we sent",   names(t.hs_sent), 3);
    if (t.alert_recv >= 0)
        vlog::kv(verbose, "srv alert", std::string(tls_alert_name(t.alert_recv)) + "(" +
                 std::to_string(t.alert_recv) + ") " + (t.alert_recv_level == 2 ? "fatal" : "warning"), 3);
    if (t.alert_sent >= 0)
        vlog::kv(verbose, "our alert", std::string(tls_alert_name(t.alert_sent)) + "(" +
                 std::to_string(t.alert_sent) + ")", 3);
    if (!t.cipher_name.empty())
        vlog::kv(verbose, "suite", t.version + " " + t.cipher_name, 3);
    vlog::kv(verbose, "ssl_error", std::to_string(t.ssl_error) +
             (t.sys_errno ? std::string(" errno=") + strerror(t.sys_errno) : std::string()), 3);
    vlog::kv(verbose, "bytes", "in=" + std::to_string(t.bytes_in) + " out=" + std::to_string(t.bytes_out), 3);
    for (const auto &e : t.err_queue) vlog::kv(verbose, "error", e, 3);
    if (t.cert_seen) {
        vlog::kv(verbose, "cert",        t.cert_subject, 3);
        vlog::kv(verbose, "cert issuer", t.cert_issuer + (t.cert_self_signed ? " (self-signed)" : ""), 3);
        vlog::kv(verbose, "cert key",    t.cert_key + " " + t.cert_sigalg, 3);
    }
    vlog::kv(verbose, "diagnosis", tls_diagnose(t), 3);
}
static TlsConfig snapshot_tls_config() { return g_tls_config; }
static std::mutex g_stdout_mu;

enum class NoteKind { ISSUE, INFO };
struct VersionNote { std::string ip; int port; NoteKind kind; std::string text; };
static std::mutex               g_note_mu;
static std::vector<VersionNote> g_notes;

static void add_version_note(const std::string &ip, int port, NoteKind kind, std::string text)
{
    std::lock_guard<std::mutex> lk(g_note_mu);
    for (const auto &n : g_notes)
        if (n.ip == ip && n.port == port && n.kind == kind && n.text == text) return;
    g_notes.push_back({ip, port, kind, std::move(text)});
}

static bool has_version_issue(const std::string &ip, int port)
{
    std::lock_guard<std::mutex> lk(g_note_mu);
    for (const auto &n : g_notes)
        if (n.ip == ip && n.port == port && n.kind == NoteKind::ISSUE) return true;
    return false;
}

static void record_tls_fault(const std::string &ip, int port)
{
    if (g_tls_dead_port != port) return;
    const async_io::TlsTrace &tr = g_last_tls_trace;
    std::string t;
    if (tr.valid) {
        t = "TLS failed | " + tls_diagnose(tr);
    } else if (g_last_tls_alert >= 0) {
        t = std::string("TLS handshake rejected from server side | ") +
            tls_alert_name(g_last_tls_alert) + "(" + std::to_string(g_last_tls_alert) + ") | " +
            tls_alert_hint(g_last_tls_alert);
    } else {
        t = "TLS handshake failed | no TLS alert received | connection closed or reset";
    }
    add_version_note(ip, port, NoteKind::ISSUE, ts::sanitized(t));

    if (tr.valid && tr.cert_seen) {
        std::string c = "cert seen before failure | CN=" + tr.cert_subject;
        if (tr.cert_self_signed)          c += " | self-signed";
        else if (!tr.cert_issuer.empty()) c += " | issuer CN=" + tr.cert_issuer;
        if (!tr.cert_key.empty())         c += " | " + tr.cert_key;
        if (!tr.cert_sigalg.empty())      c += " " + tr.cert_sigalg;
        add_version_note(ip, port, NoteKind::INFO, ts::sanitized(c));
    }
}

static void record_http_issue(const std::string &ip, int port, int code)
{
    const char *why = nullptr;
    switch (code) {
        case 421: why = "Host/SNI not accepted by this vhost";   break;
        case 429: why = "rate limited by server";                break;
        case 500: why = "server internal error";                 break;
        case 501: break;
        case 502: why = "bad gateway (upstream failing)";        break;
        case 503: why = "service unavailable";                   break;
        case 504: why = "gateway timeout (upstream slow or down)"; break;
        default:  if (code >= 500 && code < 600) why = "server error"; break;
    }
    if (!why) return;
    add_version_note(ip, port, NoteKind::ISSUE, "HTTP " + std::to_string(code) + " | " + why);
}

static void record_tls_info(const std::string &ip, int port, const std::vector<HttpFingerprint> &fps)
{
    for (const auto &fp : fps) {
        if (!fp.is_ssl || !fp.tls_cert.populated) continue;
        const TlsCertInfo &c = fp.tls_cert;
        std::string t = c.tls_version.empty() ? std::string("TLS") : c.tls_version;
        if (c.verify_ok)
            t += " | certificate trusted";
        else
            t += " | certificate not trusted: " + (c.verify_error.empty() ? std::string("verification failed")
                                                                          : c.verify_error);
        add_version_note(ip, port, NoteKind::INFO, std::move(t));
        return;                                                  
    }
}

void flush_version_reasons()
{
    std::vector<VersionNote> notes;
    {
        std::lock_guard<std::mutex> lk(g_note_mu);
        notes.swap(g_notes);
    }
    if (notes.empty()) return;

    std::stable_sort(notes.begin(), notes.end(), [](const VersionNote &a, const VersionNote &b) {
        return a.ip != b.ip ? a.ip < b.ip : a.port < b.port;
    });
    bool multi_ip = false;
    for (const auto &n : notes) if (n.ip != notes.front().ip) { multi_ip = true; break; }

    const bool color = isatty(fileno(stdout)) != 0;
    const char *Y = color ? "\x1b[33m" : "";
    const char *R = color ? "\x1b[0m"  : "";

    std::lock_guard<std::mutex> lk(g_stdout_mu);
    auto print_section = [&](NoteKind kind, const char *title, const char *col, const char *reset) {
        bool any = false;
        for (const auto &n : notes) {
            if (n.kind != kind) continue;
            if (!any) { std::cout << "\n" << title << "\n"; any = true; }
            std::string label = multi_ip ? n.ip + ":" + std::to_string(n.port) : std::to_string(n.port);
            std::cout << std::left << std::setw(7) << label << ": " << col << n.text << reset << "\n";
        }
    };
    print_section(NoteKind::ISSUE, "[Issues/Reasons]", Y, R);
    print_section(NoteKind::INFO,  "[Info]",           "", "");
    std::cout.flush();
}
static struct ReasonsAtExit { ~ReasonsAtExit() { flush_version_reasons(); } } g_reasons_at_exit;    
static std::mutex g_srcport443_mu;
static std::vector<u8> capture_ssl(const std::string &ip, int port,
                                   int timeout_sec,
                                   const std::vector<u8> *payload,
                                   bool verbose,
                                   TlsCertInfo *cert_out = nullptr,
                                   int connect_timeout_sec = 0,
                                   const std::string &sni_override = "")
{
    if (connect_timeout_sec <= 0)
        connect_timeout_sec = std::min(3, timeout_sec);
    if (port == g_tls_dead_port) {
        vlog::line(verbose, "ssl: skipped (TLS already failed on this port)", 2);
        return {};
    }

    static std::once_flag ssl_init_once;
    std::call_once(ssl_init_once, [] {
        COMPAT_SSL_library_init();
        COMPAT_SSL_load_error_strings();
        COMPAT_OpenSSL_add_all_algorithms();
    });

    auto op = std::make_shared<async_io::Operation>();
    op->ip    = ip;
    op->port  = port;
    op->proto = async_io::Proto::TLS;
    if (payload) op->send_payload = *payload;
    op->timeouts.connect_sec    = connect_timeout_sec;
    op->timeouts.first_byte_sec = timeout_sec;
    const TlsConfig tls_cfg = snapshot_tls_config();
    op->max_response_bytes = g_tuning.max_response_bytes ? g_tuning.max_response_bytes : (size_t)MAX_RESPONSE;
    op->timeouts.min_connect_ms = g_tuning.min_connect_ms;
    op->tls.cipher_list_tls12  = g_tuning.ciphers_tls12;
    op->tls.ciphersuites_tls13 = g_tuning.ciphersuites_tls13;
    op->tls.verify_peer  = tls_cfg.verify_peer;
    op->tls.ca_file       = tls_cfg.ca_file;
    op->tls.ca_path       = tls_cfg.ca_path;
    op->tls.client_cert   = tls_cfg.client_cert;
    op->tls.client_key    = tls_cfg.client_key;
    op->tls.sni = !sni_override.empty()    ? sni_override
                : !tls_cfg.sni_name.empty() ? tls_cfg.sni_name
                                            : std::string();   

    struct CertState {
        std::mutex  mu;
        TlsCertInfo info;
        bool        got = false;
    };
    auto cert_state = std::make_shared<CertState>();
    op->on_complete = [cert_state](async_io::Operation &o) {
        if (o.ssl_handle) {
            TlsCertInfo tmp = extract_tls_cert_info(o.ssl_handle);
            std::lock_guard<std::mutex> lk(cert_state->mu);
            cert_state->info = std::move(tmp);
            cert_state->got  = true;
        }
    };

    auto data = async_io::run_blocking(async_io::shared_reactor(), op);
    g_last_tcp.connect_failed = (op->result.load() == async_io::OpResult::CONNECT_FAILED);
    g_last_tcp.connect_errno  = g_last_tcp.connect_failed ? op->last_errno : 0;
    if (op->result.load() == async_io::OpResult::TLS_FAILED && op->trace.valid) {
        g_last_tls_trace = op->trace;
        g_last_tls_alert = op->trace.alert_recv;
    }

    TlsCertInfo cert_info;
    bool        got_cert = false;
    {
        std::lock_guard<std::mutex> lk(cert_state->mu);
        if (cert_state->got) { cert_info = cert_state->info; got_cert = true; }
    }

    if (got_cert) {
        if (verbose) cert_info.print(std::cerr);
        if (cert_out) *cert_out = cert_info;
    }

    if (verbose) {
        auto r = op->result.load();
        switch (r) {
            case async_io::OpResult::CONNECT_FAILED:
                vlog::fail(verbose, "ssl connect failed (timeout=" + std::to_string(connect_timeout_sec) +
                           "s): " + strerror(op->last_errno), 2);
                break;
            case async_io::OpResult::TLS_FAILED: {
                std::string err_cat = "unknown";
                switch (op->last_ssl_error) {
                    case SSL_ERROR_SYSCALL:     err_cat = "syscall/IO error";         break;
                    case SSL_ERROR_SSL:         err_cat = "SSL protocol error";       break;
                    case SSL_ERROR_ZERO_RETURN: err_cat = "connection closed cleanly"; break;
                    case SSL_ERROR_WANT_READ:   err_cat = "want-read (timeout?)";     break;
                    case SSL_ERROR_WANT_WRITE:  err_cat = "want-write (timeout?)";    break;
                    default:                    err_cat = "other";                     break;
                }
                vlog::fail(verbose, "ssl handshake failed on " + ip + ":" + std::to_string(port), 2);
                vlog::line(verbose, err_cat + " (SSL_get_error=" + std::to_string(op->last_ssl_error) + ")", 3);
                tls_trace_verbose(verbose, op->trace);
                break;
            }
            default:
                if (payload && !payload->empty())
                    vlog::line(verbose, "ssl: sent " + std::to_string(payload->size()) + " bytes", 2);
                break;
        }
    } else {
        ERR_clear_error();
    }

    return data;
}

static bool ssl_port_check(const std::string &ip, int port,
                            int connect_timeout_sec, bool verbose,
                            TlsCertInfo *cert_out = nullptr)
{
    TlsCertInfo cert;
    int check_timeout = std::clamp(connect_timeout_sec > 0 ? connect_timeout_sec : 3, 1, 5);

    auto r = capture_ssl(ip, port, check_timeout, nullptr,
                         verbose, &cert, check_timeout);

    bool tls_ok = cert.populated;
    if (cert_out) *cert_out = cert;

    if (tls_ok) vlog::ok(verbose, "port " + std::to_string(port) + ": TLS confirmed", 2);
    else        vlog::fail(verbose, "port " + std::to_string(port) + ": TLS handshake did not complete", 2);

    return tls_ok;
}

static std::vector<u8> capture_ssl_permissive(const std::string &ip, int port,
                                              int timeout_sec,
                                              const std::vector<u8> *payload,
                                              bool verbose,
                                              TlsCertInfo *cert_out = nullptr,
                                              int connect_timeout_sec = 0,
                                              const std::string &sni_override = "")
{
    if (snapshot_tls_config().verify_peer) {
        vlog::line(verbose, "ssl-permissive: refused because --tls-verify is enabled", 2);
        return {};
    }
    if (connect_timeout_sec <= 0)
        connect_timeout_sec = std::min(3, timeout_sec);
    if (port == g_tls_dead_port) {
        vlog::line(verbose, "ssl-permissive: skipped (TLS already failed on this port)", 2);
        return {};
    }

    static std::once_flag ssl_init_once;
    std::call_once(ssl_init_once, [] {
        COMPAT_SSL_library_init();
        COMPAT_SSL_load_error_strings();
        COMPAT_OpenSSL_add_all_algorithms();
    });

    int fd = connect_with_timeout(ip, port, connect_timeout_sec);
    if (fd < 0) {
        vlog::fail(verbose, "ssl-permissive connect failed (timeout=" +
                   std::to_string(connect_timeout_sec) + "s): " + strerror(errno), 2);
        return {};
    }
    set_io_timeouts(fd, timeout_sec);

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) { close(fd); return {}; }

    SSL_CTX_set_min_proto_version(ctx, 0);
#ifdef TLS1_3_VERSION
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
#endif

    if (SSL_CTX_set_cipher_list(ctx, "ALL:@SECLEVEL=0") != 1) {
        vlog::warn(verbose, "ssl-permissive: ALL:@SECLEVEL=0 rejected, trying DEFAULT", 2);
        SSL_CTX_set_cipher_list(ctx, "DEFAULT");
    }

    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);

    vlog::line(verbose, "ssl-permissive: attempting on " + ip + ":" + std::to_string(port) +
               " (all versions, all ciphers, no cert validation)", 2);

    async_io::TlsTrace trace;
    SSL *ssl = SSL_new(ctx);
    if (!ssl) { SSL_CTX_free(ctx); close(fd); return {}; }
    SSL_set_fd(ssl, fd);
    async_io::tls_trace_attach(ssl, &trace);

    const TlsConfig tls_cfg = snapshot_tls_config();
    const std::string sni = !sni_override.empty()    ? sni_override
                           : !tls_cfg.sni_name.empty() ? tls_cfg.sni_name
                                                        : ip;
    if (!sni.empty() && !is_ip_literal(sni))
        SSL_set_tlsext_host_name(ssl, sni.c_str());

    {
        int nb_flags = fcntl(fd, F_GETFL, 0);
        if (nb_flags >= 0) fcntl(fd, F_SETFL, nb_flags | O_NONBLOCK);
    }
    auto wait_fd = [&](short ev, std::chrono::steady_clock::time_point dl) -> bool {
        for (;;) {
            if (terminate_flag) return false;
            auto now = std::chrono::steady_clock::now();
            if (now >= dl) return false;
            long long left = std::chrono::duration_cast<std::chrono::milliseconds>(dl - now).count();
            struct pollfd pfd{ fd, ev, 0 };
            int pr = ::poll(&pfd, 1, (int)std::min<long long>(left + 1, 100));
            if (pr > 0) return true;
            if (pr < 0 && errno != EINTR) return false;
        }
    };

    int ssl_err = 0;
    int hs_errno = 0;
    bool hs_ok = false;
    {
        const auto hs_deadline = std::chrono::steady_clock::now() +
                                 std::chrono::seconds(std::max(3, timeout_sec));
        for (;;) {
            ERR_clear_error();
            errno = 0;
            int hs_rc = SSL_connect(ssl);
            hs_errno = errno;
            if (hs_rc == 1) { hs_ok = true; break; }
            ssl_err = SSL_get_error(ssl, hs_rc);
            if (ssl_err == SSL_ERROR_WANT_READ  && wait_fd(POLLIN,  hs_deadline)) continue;
            if (ssl_err == SSL_ERROR_WANT_WRITE && wait_fd(POLLOUT, hs_deadline)) continue;
            break;
        }
    }
    if (!hs_ok) {
        async_io::tls_trace_snapshot(ssl, trace, ssl_err,
                                     ssl_err == SSL_ERROR_SYSCALL ? hs_errno : 0);
        g_last_tls_trace = trace;
        g_last_tls_alert = trace.alert_recv;
        const std::vector<std::string> &err_lines = trace.err_queue;
        if (verbose) {
            vlog::fail(verbose, "ssl-permissive handshake failed on " + ip + ":" +
                       std::to_string(port) + " (even with permissive settings)", 2);
            std::string err_cat = "unknown";
            switch (ssl_err) {
                case SSL_ERROR_SYSCALL:     err_cat = "syscall/IO error";   break;
                case SSL_ERROR_SSL:         err_cat = "SSL protocol error"; break;
                case SSL_ERROR_ZERO_RETURN: err_cat = "closed cleanly";     break;
                default:                    err_cat = "other";             break;
            }
            vlog::line(verbose, err_cat + " (" + std::to_string(ssl_err) + ")", 3);
            for (const auto &l : err_lines) vlog::line(verbose, l, 3);
            if (g_last_tls_alert >= 0)
                vlog::line(verbose, std::string("alert was sent by the PEER: ") +
                           tls_alert_name(g_last_tls_alert) + " (" +
                           std::to_string(g_last_tls_alert) + ")", 3);
            tls_trace_verbose(verbose, trace);
        }
        SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
        return {};
    }
    TlsCertInfo cert_info = extract_tls_cert_info(ssl);
    if (verbose) {
        cert_info.print(std::cerr);
        vlog::ok(verbose, "ssl-permissive handshake OK — version: " + cert_info.tls_version +
                  " | cipher: " + cert_info.cipher, 2);
    }
    if (cert_out) *cert_out = cert_info;

    bool send_ok = true;
    if (payload && !payload->empty()) {
        size_t off = 0;
        const auto wr_deadline = std::chrono::steady_clock::now() +
                                 std::chrono::seconds(std::max(1, timeout_sec));
        while (off < payload->size()) {
            ERR_clear_error();
            int w = SSL_write(ssl, payload->data() + off, (int)(payload->size() - off));
            if (w > 0) { off += (size_t)w; continue; }
            int we = SSL_get_error(ssl, w);
            if (we == SSL_ERROR_WANT_WRITE && wait_fd(POLLOUT, wr_deadline)) continue;
            if (we == SSL_ERROR_WANT_READ  && wait_fd(POLLIN,  wr_deadline)) continue;
            send_ok = false;
            break;
        }
        if (!send_ok) vlog::fail(verbose, "ssl-permissive: send failed", 2);
    }

    const int idle_timeout_sec = std::max(1, std::max(2, timeout_sec / 2));
    const auto read_start = std::chrono::steady_clock::now();
    const auto read_cap   = read_start + std::chrono::seconds(std::max(2, timeout_sec) * 3);
    auto wait_deadline    = std::min(read_start + std::chrono::seconds(std::max(1, timeout_sec)), read_cap);

    std::vector<u8> data;
    char buf[CHUNK];
    while (send_ok && (int)data.size() < MAX_RESPONSE) {
        int want = std::min<int>((int)sizeof(buf), MAX_RESPONSE - (int)data.size());
        ERR_clear_error();
        int n = SSL_read(ssl, buf, want);
        if (n > 0) {
            data.insert(data.end(), buf, buf + n);
            wait_deadline = std::min(std::chrono::steady_clock::now() +
                                     std::chrono::seconds(idle_timeout_sec), read_cap);
            continue;
        }
        int re = SSL_get_error(ssl, n);
        if (re == SSL_ERROR_WANT_READ  && wait_fd(POLLIN,  wait_deadline)) continue;
        if (re == SSL_ERROR_WANT_WRITE && wait_fd(POLLOUT, wait_deadline)) continue;
        break;
    }
    ERR_clear_error();
    if (SSL_in_init(ssl) == 0) SSL_shutdown(ssl);
    SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
    return data;
}

struct TlsNegotiation { bool ok = false; bool permissive = false; bool connect_failed = false; };

static TlsNegotiation negotiate_tls(const std::string &ip, int port,
                                    int connect_timeout_sec, bool verbose)
{
    TlsNegotiation n;
    g_last_tls_alert = -1;
    g_last_tls_trace = async_io::TlsTrace{};
    const int to = std::clamp(connect_timeout_sec > 0 ? connect_timeout_sec : 3, 1, 5);
    auto attempt = [&](bool permissive) -> bool {
        TlsCertInfo c;
        if (permissive) capture_ssl_permissive(ip, port, to, nullptr, verbose, &c, to);
        else            capture_ssl(ip, port, to, nullptr, verbose, &c, to);
        return c.populated || !c.tls_version.empty();
    };
    if (attempt(false)) { n.ok = true; return n; }
    if (last_connect_blocked()) { n.connect_failed = true; return n; }
    if (attempt(true))  { n.ok = true; n.permissive = true; return n; }
    return n;
}

static std::vector<u8> capture_mqtt(const std::string &ip, int port,
                                    int timeout_sec, bool verbose,
                                    int connect_timeout_sec = 0)
{
    if (connect_timeout_sec <= 0)
        connect_timeout_sec = std::min(3, timeout_sec);

    int fd = connect_with_timeout(ip, port, connect_timeout_sec);
    if (fd < 0) { vlog::fail(verbose, "mqtt connect failed", 2); return {}; }

    set_io_timeouts(fd, timeout_sec);

    std::vector<u8> collected;
    const char CLIENT_ID[] = "scan_probe";
    const int  cid_len     = (int)strlen(CLIENT_ID);

    u8 connect_pkt[64]; int ci = 0;
    connect_pkt[ci++] = 0x10; connect_pkt[ci++] = (u8)(12 + cid_len);
    connect_pkt[ci++] = 0x00; connect_pkt[ci++] = 0x04;
    connect_pkt[ci++] = 'M';  connect_pkt[ci++] = 'Q';
    connect_pkt[ci++] = 'T';  connect_pkt[ci++] = 'T';
    connect_pkt[ci++] = 0x04; connect_pkt[ci++] = 0x02;
    connect_pkt[ci++] = 0x00; connect_pkt[ci++] = 0x3c;
    connect_pkt[ci++] = 0x00; connect_pkt[ci++] = (u8)cid_len;
    memcpy(connect_pkt + ci, CLIENT_ID, cid_len); ci += cid_len;
    ::send(fd, connect_pkt, ci, MSG_NOSIGNAL);

    u8 connack[4] = {};
    ssize_t got = ::recv(fd, connack, 4, MSG_WAITALL);
    if (got < 4) {
        const size_t have = got > 0 ? static_cast<size_t>(got) : 0;
        vlog::fail(verbose, "mqtt incomplete CONNACK (" + std::to_string(have) + " bytes)", 2);
        collected.insert(collected.end(), connack, connack + have);
        close(fd); return collected;
    }
    collected.insert(collected.end(), connack, connack + 4);
    if (connack[3] != 0) {
        vlog::fail(verbose, "mqtt broker requires auth (rc=" + std::to_string(connack[3]) + ")", 2);
        close(fd); return collected;
    }
    vlog::ok(verbose, "mqtt CONNACK OK", 2);

    const char TOPIC[] = "$SYS/broker/version"; const int tlen = (int)strlen(TOPIC);
    int rem = 2 + 2 + tlen + 1;
    u8 sub_pkt[64]; int si = 0;
    sub_pkt[si++] = 0x82; sub_pkt[si++] = (u8)rem;
    sub_pkt[si++] = 0x00; sub_pkt[si++] = 0x01;
    sub_pkt[si++] = 0x00; sub_pkt[si++] = (u8)tlen;
    memcpy(sub_pkt + si, TOPIC, tlen); si += tlen; sub_pkt[si++] = 0x00;
    ::send(fd, sub_pkt, si, MSG_NOSIGNAL);

    char buf[CHUNK];
    const auto mqtt_deadline = std::chrono::steady_clock::now() +
                               std::chrono::seconds(std::max(2, timeout_sec) * 2);
    while ((int)collected.size() < MAX_RESPONSE && !terminate_flag &&
           std::chrono::steady_clock::now() < mqtt_deadline) {
        ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        collected.insert(collected.end(), buf, buf + n);
    }
    close(fd);
    return collected;
}

struct ProbeFileInfo {
    std::set<int>                  ssl_ports;
    std::map<int, std::vector<u8>> tcp_ports;
    std::map<int, std::vector<u8>> udp_ports;
    bool has_tcp(int p) const { return tcp_ports.count(p) > 0; }
    bool has_udp(int p) const { return udp_ports.count(p) > 0; }
};

static std::vector<u8> unescape_probe_string(const std::string &raw)
{
    std::vector<u8> result; result.reserve(raw.size());
    size_t i = 0;
    while (i < raw.size()) {
        if (raw[i] == '\\' && i + 1 < raw.size()) {
            char c = raw[i + 1];
            if      (c == 'r')  { result.push_back(0x0d); i += 2; }
            else if (c == 'n')  { result.push_back(0x0a); i += 2; }
            else if (c == 't')  { result.push_back(0x09); i += 2; }
            else if (c == '0')  { result.push_back(0x00); i += 2; }
            else if (c == 'x' && i + 3 < raw.size()) {
                std::string hex = raw.substr(i + 2, 2);
                result.push_back((u8)strtol(hex.c_str(), nullptr, 16)); i += 4;
            } else if (isdigit((unsigned char)c)) {
                std::string oct_str; size_t j = i + 1;
                while (j < raw.size() && isdigit((unsigned char)raw[j]) && oct_str.size() < 3)
                    oct_str += raw[j++];
                result.push_back((u8)strtol(oct_str.c_str(), nullptr, 8)); i = j;
            } else if (c == '\\') { result.push_back('\\'); i += 2; }
            else                  { result.push_back((u8)c); i += 2; }
        } else {
            result.push_back((u8)raw[i++]);
        }
    }
    return result;
}

static void substitute_probe_vars(std::vector<u8> &payload,
                                   const std::string &host,
                                   int port)
{
    std::string s(payload.begin(), payload.end());
    auto replace_all = [&](const std::string &from, const std::string &to) {
        size_t pos = 0;
        while ((pos = s.find(from, pos)) != std::string::npos) {
            s.replace(pos, from.size(), to);
            pos += to.size();
        }
    };
    replace_all("%H", host);
    replace_all("%P", std::to_string(port));
    payload.assign(s.begin(), s.end());
}

struct UdpProbe {
    std::string     name;
    std::vector<u8> payload;
    bool            builtin = false;
};

struct UdpCapture {
    std::vector<u8> data;
    std::string     probe_name;
    int             reply_port       = 0;
    bool            port_unreachable = false;
    bool            icmp_filtered    = false;
};

static constexpr size_t kMaxUdpProbes    = 8;
static constexpr int    kUdpStaggerMs    = 150;
static constexpr size_t kUdpMaxDatagram  = 65535;
static const char      *kBuiltinTftpName = "builtin-tftp-rrq";

static bool is_tftp_request(const std::vector<u8> &p)
{
    if (p.size() < 6 || p[0] != 0 || (p[1] != 1 && p[1] != 2) || p.back() != 0) return false;
    std::string s(p.begin() + 2, p.end());
    for (char &c : s) c = (char)tolower((unsigned char)c);
    return s.find(std::string("\0octet\0", 7)) != std::string::npos ||
           s.find(std::string("\0netascii\0", 10)) != std::string::npos;
}

static int sockaddr_port(const struct sockaddr_storage &a)
{
    if (a.ss_family == AF_INET)
        return ntohs(reinterpret_cast<const struct sockaddr_in &>(a).sin_port);
    return ntohs(reinterpret_cast<const struct sockaddr_in6 &>(a).sin6_port);
}

static bool same_host_addr(const struct sockaddr_storage &a, const struct sockaddr_storage &b)
{
    if (a.ss_family != b.ss_family) return false;
    if (a.ss_family == AF_INET)
        return reinterpret_cast<const struct sockaddr_in &>(a).sin_addr.s_addr ==
               reinterpret_cast<const struct sockaddr_in &>(b).sin_addr.s_addr;
    return std::memcmp(&reinterpret_cast<const struct sockaddr_in6 &>(a).sin6_addr,
                       &reinterpret_cast<const struct sockaddr_in6 &>(b).sin6_addr,
                       sizeof(struct in6_addr)) == 0;
}

static void drain_udp_errors(int fd, UdpCapture &out)
{
    for (;;) {
        char data[512];
        alignas(struct cmsghdr) char ctrl[512];
        struct sockaddr_storage name{};
        struct iovec  iov{ data, sizeof(data) };
        struct msghdr msg{};
        msg.msg_name       = &name;
        msg.msg_namelen    = sizeof(name);
        msg.msg_iov        = &iov;
        msg.msg_iovlen     = 1;
        msg.msg_control    = ctrl;
        msg.msg_controllen = sizeof(ctrl);
        if (::recvmsg(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT) < 0) break;

        for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
            const bool v4 = c->cmsg_level == IPPROTO_IP   && c->cmsg_type == IP_RECVERR;
            const bool v6 = c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_RECVERR;
            if (!v4 && !v6) continue;
            struct sock_extended_err ee;
            std::memcpy(&ee, CMSG_DATA(c), sizeof(ee));
            if (ee.ee_origin != SO_EE_ORIGIN_ICMP && ee.ee_origin != SO_EE_ORIGIN_ICMP6) continue;
            const bool unreachable =
                (ee.ee_origin == SO_EE_ORIGIN_ICMP  && ee.ee_type == 3 && ee.ee_code == 3) ||
                (ee.ee_origin == SO_EE_ORIGIN_ICMP6 && ee.ee_type == 1 && ee.ee_code == 4);
            if (unreachable) out.port_unreachable = true;
            else             out.icmp_filtered    = true;
        }
    }
    int       so_err = 0;
    socklen_t len    = sizeof(so_err);
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len);
}

static std::vector<UdpProbe> build_udp_probes(const AllProbes &probes, int port, int intensity,
                                              const std::string &host)
{
    std::vector<UdpProbe> list;
    auto add = [&](const std::string &name, std::vector<u8> payload, bool builtin) {
        if (list.size() >= kMaxUdpProbes) return;
        if (!builtin) substitute_probe_vars(payload, host, port);
        for (const auto &e : list) if (e.payload == payload) return;
        list.push_back({ name, std::move(payload), builtin });
    };

    if (port == 69) {
        static const char rrq[] = "\0\1shiv-probe\0octet";
        add(kBuiltinTftpName, std::vector<u8>(rrq, rrq + sizeof(rrq)), true);
    }

    std::vector<ServiceProbe *> listed, others;
    for (ServiceProbe *sp : probes.probes) {
        if (sp->getProtocol() != IPPROTO_UDP) continue;
        if (sp->portIsProbable(ServiceTunnel::NONE, (u16)port) ||
            sp->portIsProbable(ServiceTunnel::SSL,  (u16)port))
            listed.push_back(sp);
        else if (sp->getRarity() <= intensity)
            others.push_back(sp);
    }
    auto by_rarity = [](ServiceProbe *a, ServiceProbe *b) { return a->getRarity() < b->getRarity(); };
    std::stable_sort(listed.begin(), listed.end(), by_rarity);
    std::stable_sort(others.begin(), others.end(), by_rarity);

    for (const auto *group : { &listed, &others }) {
        for (ServiceProbe *sp : *group) {
            int len = 0;
            const u8 *ps = sp->getProbeString(&len);
            if (!ps || len <= 0 || len > 65000) continue;
            add(sp->getName(), std::vector<u8>(ps, ps + len), false);
        }
    }

    if (list.empty()) list.push_back({ "builtin-wake", std::vector<u8>{ '\n' }, true });
    return list;
}

static UdpCapture capture_udp(const std::string &ip, int port, int timeout_sec,
                              const std::vector<UdpProbe> &probes, bool verbose)
{
    UdpCapture out;
    struct sockaddr_storage dst{};
    socklen_t dst_len = 0;
    const int family = make_sockaddr_from_ip(ip, (uint16_t)port, dst, dst_len);
    if (dst_len == 0 || probes.empty()) return out;

    struct Sock {
        int fd   = -1;
        int sent = 0;
        ~Sock() { if (fd >= 0) ::close(fd); }
    };
    const size_t count = std::min(probes.size(), kMaxUdpProbes);
    std::vector<Sock>          socks(count);
    std::vector<struct pollfd> pfds(count, pollfd{ -1, POLLIN, 0 });
    std::vector<u8>            buf(kUdpMaxDatagram);

    using clock = std::chrono::steady_clock;
    const auto start    = clock::now();
    const int  total_ms = std::max(std::max(1, timeout_sec) * 1000,
                                   (int)count * kUdpStaggerMs * 2 + 2000);
    const auto deadline = start + std::chrono::milliseconds(total_ms);
    const auto resend   = start + std::chrono::milliseconds(total_ms / 2);

    auto send_probe = [&](size_t i) {
        Sock &s = socks[i];
        ++s.sent;
        if (s.fd < 0) {
            s.fd = ::socket(family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
            if (s.fd < 0) {
                vlog::fail(verbose, std::string("udp socket failed: ") + strerror(errno), 2);
                return;
            }
            const int one = 1;
            if (family == AF_INET6) setsockopt(s.fd, IPPROTO_IPV6, IPV6_RECVERR, &one, sizeof(one));
            else                    setsockopt(s.fd, IPPROTO_IP,   IP_RECVERR,   &one, sizeof(one));
            pfds[i].fd = s.fd;
        }
        const UdpProbe &p = probes[i];
        vlog::line(verbose, "udp probe '" + p.name + "' attempt " + std::to_string(s.sent) +
                   ": sending " + std::to_string(p.payload.size()) + " bytes", 2);
        ssize_t w;
        do {
            w = ::sendto(s.fd, p.payload.data(), p.payload.size(), MSG_NOSIGNAL,
                         reinterpret_cast<const struct sockaddr *>(&dst), dst_len);
        } while (w < 0 && errno == EINTR);
        if (w < 0) {
            const int e = errno;
            drain_udp_errors(s.fd, out);
            if (e == ECONNREFUSED) out.port_unreachable = true;
            vlog::fail(verbose, "udp send failed: " + std::string(strerror(e)), 2);
        }
    };

    size_t next_first = 0, next_again = 0;

    while (!terminate_flag) {
        auto now = clock::now();
        if (now >= deadline) break;

        if (next_first < count &&
            now >= start + std::chrono::milliseconds((int)next_first * kUdpStaggerMs)) {
            send_probe(next_first++);
            continue;
        }
        if (next_first == count && next_again < count &&
            now >= resend + std::chrono::milliseconds((int)next_again * kUdpStaggerMs)) {
            send_probe(next_again++);
            continue;
        }

        auto wake = deadline;
        if (next_first < count)
            wake = std::min(wake, start + std::chrono::milliseconds((int)next_first * kUdpStaggerMs));
        else if (next_again < count)
            wake = std::min(wake, resend + std::chrono::milliseconds((int)next_again * kUdpStaggerMs));

        const long long wait_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(wake - now).count() + 1;
        const int pr = ::poll(pfds.data(), pfds.size(), (int)std::clamp<long long>(wait_ms, 1, 100));
        if (pr < 0 && errno != EINTR) break;
        if (pr <= 0) continue;

        for (size_t i = 0; i < count; ++i) {
            const short ev = pfds[i].revents;
            if (!ev) continue;
            if (ev & POLLERR) drain_udp_errors(socks[i].fd, out);
            if (!(ev & POLLIN)) continue;

            for (int burst = 0; burst < 16; ++burst) {
                struct sockaddr_storage from{};
                socklen_t from_len = sizeof(from);
                const ssize_t n = ::recvfrom(socks[i].fd, buf.data(), buf.size(), MSG_DONTWAIT,
                                             reinterpret_cast<struct sockaddr *>(&from), &from_len);
                if (n < 0) break;
                if (n == 0 || !same_host_addr(from, dst)) continue;

                const int  from_port = sockaddr_port(from);
                const bool tftp = is_tftp_request(probes[i].payload) &&
                                  is_tftp_reply(buf.data(), (size_t)n);
                if (from_port != port && !tftp) {
                    vlog::line(verbose, "udp: ignored " + std::to_string(n) +
                               " bytes from unexpected source port " + std::to_string(from_port), 2);
                    continue;
                }

                if (tftp && (buf[1] == 3 || buf[1] == 6)) {
                    static const char abort_pkt[] = "\0\5\0\0abort";
                    ::sendto(socks[i].fd, abort_pkt, sizeof(abort_pkt), MSG_NOSIGNAL,
                             reinterpret_cast<const struct sockaddr *>(&from), from_len);
                }

                out.data.assign(buf.begin(), buf.begin() + n);
                out.probe_name       = probes[i].builtin ? std::string() : probes[i].name;
                out.reply_port       = from_port;
                out.port_unreachable = false;
                out.icmp_filtered    = false;
                vlog::ok(verbose, "udp probe '" + probes[i].name + "' got " + std::to_string(n) +
                         " bytes from source port " + std::to_string(from_port), 2);
                return out;
            }
        }

        if (out.port_unreachable) break;
    }

    if (out.port_unreachable)   vlog::fail(verbose, "udp: ICMP port unreachable", 2);
    else if (out.icmp_filtered) vlog::fail(verbose, "udp: ICMP unreachable (filtered)", 2);
    else                        vlog::fail(verbose, "udp: no accepted response", 2);
    return out;
}

static std::optional<int> safe_stoi(const std::string &s) {
    try {
        size_t pos = 0;
        int v = std::stoi(s, &pos);
        if (pos != s.size()) return std::nullopt;
        return v;
    } catch (const std::exception &) {
        return std::nullopt;
    }
}

static std::vector<int> expand_port_list(const std::string &token)
{
    std::vector<int> ports;
    std::istringstream ss(token);
    std::string part;
    while (std::getline(ss, part, ',')) {
        while (!part.empty() && isspace((unsigned char)part.front())) part.erase(part.begin());
        while (!part.empty() && isspace((unsigned char)part.back()))  part.pop_back();
        auto dash = part.find('-');
        if (dash != std::string::npos) {
            auto lo = safe_stoi(part.substr(0, dash));
            auto hi = safe_stoi(part.substr(dash + 1));
            if (!lo || !hi) {
                fprintf(stderr, "[!] expand_port_list: skipping malformed range '%s'\n", part.c_str());
                continue;
            }
            for (int p = *lo; p <= *hi; ++p) ports.push_back(p);
        } else if (!part.empty()) {
            auto v = safe_stoi(part);
            if (!v) {
                fprintf(stderr, "[!] expand_port_list: skipping malformed port '%s'\n", part.c_str());
                continue;
            }
            ports.push_back(*v);
        }
    }
    return ports;
}

static ProbeFileInfo build_probe_file_info(const AllProbes &probes)
{
    ProbeFileInfo info;
    auto add = [&](ServiceProbe *sp) {
        if (!sp) return;
        int len = 0;
        const u8 *ps = sp->getProbeString(&len);
        std::vector<u8> payload;
        if (ps && len > 0 && len <= MAX_RESPONSE) payload.assign(ps, ps + len);
        const int proto = sp->getProtocol();
        auto &table = (proto == IPPROTO_UDP) ? info.udp_ports : info.tcp_ports;
        if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) return;
        for (auto it = sp->probablePortsBegin(); it != sp->probablePortsEnd(); ++it)
            if (!table.count((int)*it)) table[(int)*it] = payload;
        if (proto == IPPROTO_TCP) {
            for (auto it = sp->probableSslPortsBegin(); it != sp->probableSslPortsEnd(); ++it) {
                info.ssl_ports.insert((int)*it);
                if (!info.tcp_ports.count((int)*it)) info.tcp_ports[(int)*it] = payload;
            }
        }
    };
    add(probes.nullProbe);
    for (ServiceProbe *sp : probes.probes) add(sp);
    return info;
}

enum class ScanMethod { MQTT, SSL, TCP, UDP, FALLBACK };
struct MethodDecision { ScanMethod method; const std::vector<u8> *payload; };

static MethodDecision decide_method(int port, const ProbeFileInfo &info, bool force_udp)
{
    if (force_udp) {
        auto it = info.udp_ports.find(port);
        return { ScanMethod::UDP, it != info.udp_ports.end() ? &it->second : nullptr };
    }
    if (port == 1883) return { ScanMethod::MQTT, nullptr };
    if (info.ssl_ports.count(port)) {
        auto it = info.tcp_ports.find(port);
        return { ScanMethod::SSL, it != info.tcp_ports.end() ? &it->second : nullptr };
    }
    if (info.has_tcp(port)) {
        auto it = info.tcp_ports.find(port);
        return { ScanMethod::TCP, it != info.tcp_ports.end() ? &it->second : nullptr };
    }
    if (info.has_udp(port)) {
        auto it = info.udp_ports.find(port);
        return { ScanMethod::UDP, it != info.udp_ports.end() ? &it->second : nullptr };
    }
    return { ScanMethod::FALLBACK, nullptr };
}

static std::string bracket_if_ipv6(const std::string &host)
{
    if (!host.empty() && host.front() == '[') return host;
    if (get_ip_version(host.c_str()) == 6) return "[" + host + "]";
    return host;
}

static bool response_is_http_error(const std::vector<u8> &r)
{
    if (r.size() < 12) return false;
    if (r[0]!='H'||r[1]!='T'||r[2]!='T'||r[3]!='P'||r[4]!='/') return false;
    int code = (r[9]-'0')*100 + (r[10]-'0')*10 + (r[11]-'0');
    return (code >= 400 && code <= 599);
}

static const std::vector<std::string> kIpHostFallbacks = {
    "google.com", "azure.com", "microsoft.com"
};

static std::string make_host_header(const std::string &ip, int port, bool is_ssl,
                                    const std::string &override_host = "")
{
    const std::string &raw_host = !override_host.empty() ? override_host
                                : (!g_hostname.empty()   ? g_hostname : ip);
    std::string host = bracket_if_ipv6(raw_host);
    bool default_port = (is_ssl && port == 443) || (!is_ssl && port == 80);
    return default_port ? host : (host + ":" + std::to_string(port));
}
static const char *kDefaultUserAgent =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36";

static const char *accept_encoding_value()
{
    return "gzip, deflate"
#ifdef HAVE_BROTLI
           ", br"
#endif
#ifdef HAVE_ZSTD
           ", zstd"
#endif
        ;
}

static std::string sanitize_request_target(const std::string &path)
{
    std::string out;
    out.reserve(path.size() + 1);
    if (path.empty() || path[0] != '/') out += '/';
    static const char hex[] = "0123456789ABCDEF";
    for (unsigned char c : path) {
        if (c <= 0x20 || c >= 0x7f) { out += '%'; out += hex[c >> 4]; out += hex[c & 15]; }
        else out += (char)c;
    }
    return out;
}

static std::string make_get_request(const std::string &path, const std::string &ip,
                                    int port, bool is_ssl,
                                    const std::string &host_override = "")
{
    return "GET " + sanitize_request_target(path) + " HTTP/1.1\r\n"
           "Host: " + make_host_header(ip, port, is_ssl, host_override) + "\r\n"
           "User-Agent: " + kDefaultUserAgent + "\r\n"
           "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n"
           "Accept-Language: en-US,en;q=0.5\r\n"
           "Accept-Encoding: " + accept_encoding_value() + "\r\n"
           "Connection: close\r\n\r\n";
}

static std::string make_method_request(const std::string &method, const std::string &target,
                                       const std::string &version, const std::string &ip,
                                       int port, bool is_ssl)
{
    return method + " " + target + " " + version + "\r\n"
           "Host: " + make_host_header(ip, port, is_ssl) + "\r\n"
           "User-Agent: " + kDefaultUserAgent + "\r\n"
           "Accept: */*\r\n"
           "Connection: close\r\n\r\n";
}

static HttpFingerprint follow_http_asset(const std::string &ip, int port,
                                         const std::string &path, bool is_ssl,
                                         int timeout_sec, bool verbose)
{
    std::string req = make_get_request(path, ip, port, is_ssl);
    std::vector<u8> payload(req.begin(), req.end());
    std::vector<u8> resp;
    if (is_ssl) {
        TlsCertInfo unused_cert;
        resp = capture_ssl(ip, port, timeout_sec, &payload, verbose, &unused_cert);
    } else {
        resp = capture_tcp(ip, port, timeout_sec, &payload, verbose);
    }
    if (resp.empty()) return HttpFingerprint{};
    return make_http_fingerprint(resp, "asset-follow:" + path, is_ssl);
}

static bool confirm_websocket_upgrade(const std::string &ip, int port,
                                      bool is_ssl, int timeout_sec, bool verbose)
{
    vlog::line(verbose, "websocket-confirm: status suggested possible upgrade -- "
               "sending Upgrade probe to " + ip + ":" + std::to_string(port) +
               (is_ssl ? "  (ssl)" : "  (plain)"), 1);

    std::string req = "GET / HTTP/1.1\r\n"
                       "Host: " + make_host_header(ip, port, is_ssl) + "\r\n"
                       "Connection: Upgrade\r\n"
                       "Upgrade: websocket\r\n"
                       "Sec-WebSocket-Version: 13\r\n"
                       "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    std::vector<u8> payload(req.begin(), req.end());

    std::vector<u8> resp;
    if (is_ssl) {
        TlsCertInfo unused_cert;
        resp = capture_ssl(ip, port, timeout_sec, &payload, verbose, &unused_cert);
    } else {
        resp = capture_tcp(ip, port, timeout_sec, &payload, verbose);
    }

    if (resp.empty()) {
        vlog::fail(verbose, "websocket-confirm: no response to Upgrade probe", 2);
        return false;
    }

    int code = extract_status_code(resp);
    vlog::line(verbose, "websocket-confirm: got status " + std::to_string(code), 2);
    if (code != 101) {
        vlog::fail(verbose, "websocket-confirm: status != 101 -- not a websocket upgrade", 2);
        return false;
    }

    std::string conn = extract_header(resp, "Connection");
    std::string upg  = extract_header(resp, "Upgrade");
    vlog::kv(verbose, "Connection", conn.empty() ? "(missing)" : conn, 2);
    vlog::kv(verbose, "Upgrade",    upg.empty()  ? "(missing)" : upg,  2);

    std::string conn_lc = conn, upg_lc = upg;
    for (auto &c : conn_lc) c = (char)tolower((unsigned char)c);
    for (auto &c : upg_lc)  c = (char)tolower((unsigned char)c);

    bool ok = conn_lc.find("upgrade")   != std::string::npos
           && upg_lc.find("websocket") != std::string::npos;

    if (ok) vlog::ok(verbose,   "websocket-confirm: Connection/Upgrade headers match -- confirmed", 2);
    else    vlog::fail(verbose, "websocket-confirm: 101 but headers don't confirm websocket -- rejecting", 2);

    return ok;
}

static std::vector<u8> capture_http_get(const std::string &ip, int port,
                                        int timeout_sec, bool verbose)
{

    std::vector<std::string> candidates;
    if (!g_hostname.empty() && (!is_ip_literal(g_hostname) || is_lan_ip(ip))) {
        candidates.push_back(g_hostname);
    } else {
        candidates = kIpHostFallbacks;
        candidates.push_back(ip);
    }

    for (size_t ci = 0; ci < candidates.size(); ++ci) {
        const std::string &host_cand = candidates[ci];
        std::string req = make_get_request("/", ip, port, false, host_cand);
        std::vector<u8> payload(req.begin(), req.end());
        vlog::line(verbose, "http-get: GET / -> " + ip + ":" + std::to_string(port) +
                   "  Host: " + host_cand, 2);
        auto r = capture_tcp(ip, port, timeout_sec, &payload, verbose);
        if (r.empty()) {
            vlog::fail(verbose, "http-get Host:" + host_cand + " -> no TCP response", 2);
            continue;
        }
        int code = extract_status_code(r);
        if (code == 400 && ci + 1 < candidates.size()) {
            vlog::line(verbose, "http-get Host:" + host_cand +
                       " got 400 Bad Request — trying next fallback host", 2);
            continue;
        }
        return r;
    }
    return {};
}

static bool looks_like_tls_record(const std::vector<u8> &resp) {
    if (resp.size() < 5) return false;
    u8 content_type = resp[0];
    u8 ver_major     = resp[1];
    u8 ver_minor     = resp[2];
    if (content_type < 0x14 || content_type > 0x18) return false;
    if (ver_major != 0x03) return false;
    if (ver_minor > 0x04) return false;
    return true;
}

static bool is_redirect(const std::vector<u8> &resp) {
    if (resp.size() < 12) return false;
    std::string s(resp.begin(), resp.begin() + std::min(resp.size(), (size_t)20));
    static const std::regex re(R"(HTTP/[12][. ]\d*\s+3\d\d)");
    std::smatch m;
    return std::regex_search(s, m, re);
}

static std::string extract_location(const std::vector<u8> &resp) {
    const size_t hard_cap = std::min(resp.size(), (size_t)8192);
    size_t header_end = hard_cap;
    for (size_t i = 0; i + 3 < hard_cap; ++i) {
        if (resp[i]=='\r' && resp[i+1]=='\n' && resp[i+2]=='\r' && resp[i+3]=='\n') {
            header_end = i + 4;
            break;
        }
    }

    std::string s(resp.begin(), resp.begin() + (std::ptrdiff_t)header_end);
    static const std::regex re(R"((?:^|\n)[Ll]ocation:\s*([^\r\n]+))", std::regex::icase);
    std::smatch m;
    if (std::regex_search(s, m, re)) {
        std::string loc = m[1].str();
        while (!loc.empty() && (loc.back() == '\r' || loc.back() == '\n' || loc.back() == ' '))
            loc.pop_back();
        return loc;
    }
    return "";
}

static std::vector<std::string> extract_spa_locations(const std::string &body)
{
    std::vector<std::string> results;
    const size_t limit = std::min<size_t>(body.size(), 65536);
    const char *s = body.data();
    const size_t kMaxUrl = 2048;

    auto lc = [](char c) { return static_cast<char>(tolower(static_cast<unsigned char>(c))); };
    auto starts_ci = [&](size_t pos, const char *lit) {
        size_t n = strlen(lit);
        if (pos + n > limit) return false;
        for (size_t i = 0; i < n; ++i)
            if (lc(s[pos + i]) != lit[i]) return false;
        return true;
    };
    auto skip_ws = [&](size_t p) {
        while (p < limit && isspace(static_cast<unsigned char>(s[p]))) ++p;
        return p;
    };
    auto is_quote = [](char c) { return c == '"' || c == '\'' || c == '`'; };
    auto read_quoted = [&](size_t p, std::string &out) {
        if (p >= limit || !is_quote(s[p])) return false;
        char q = s[p];
        size_t e = p + 1;
        while (e < limit && s[e] != q && e - p <= kMaxUrl) ++e;
        if (e >= limit || s[e] != q || e == p + 1) return false;
        out.assign(s + p + 1, e - p - 1);
        return true;
    };
    auto add = [&](std::string url) {
        while (!url.empty() && isspace(static_cast<unsigned char>(url.front()))) url.erase(url.begin());
        while (!url.empty() && isspace(static_cast<unsigned char>(url.back()))) url.pop_back();
        if (url.empty()) return false;
        if (url.find("javascript:") == 0) return false;
        if (url.find("data:") == 0) return false;
        if (url.find("mailto:") == 0) return false;
        if (url.find("${") != std::string::npos) return false;
        bool has_slash_or_dot = false;
        for (char c : url) {
            if (c == '/' || c == '.') { has_slash_or_dot = true; break; }
        }
        if (!has_slash_or_dot) return false;
        for (const auto &r : results) if (r == url) return false;
        results.push_back(std::move(url));
        return results.size() >= 20;
    };

    for (size_t i = 0; i + 8 <= limit; ++i) {
        if (!starts_ci(i, "location")) continue;
        size_t after = i + 8;
        std::string url;
        if (starts_ci(after, ".replace(") || starts_ci(after, ".assign(")) {
            size_t p = after + (starts_ci(after, ".replace(") ? 9 : 8);
            if (read_quoted(skip_ws(p), url) && add(url)) return results;
            continue;
        }
        if (starts_ci(after, ".href")) after += 5;
        else if (starts_ci(after, ".pathname")) after += 9;
        size_t p = skip_ws(after);
        if (p < limit && s[p] == '=' && !(p + 1 < limit && s[p + 1] == '=')) {
            if (read_quoted(skip_ws(p + 1), url) && add(url)) return results;
        }
    }

    for (size_t i = 0; i + 5 <= limit; ++i) {
        if (!starts_ci(i, "<meta")) continue;
        size_t start = i + 5;
        for (size_t j = start; j < limit && s[j] != '>' && j - start <= 200; ++j) {
            if (!starts_ci(j, "url")) continue;
            size_t p = skip_ws(j + 3);
            if (p >= limit || s[p] != '=') continue;
            p = skip_ws(p + 1);
            size_t e = p;
            while (e < limit && !isspace(static_cast<unsigned char>(s[e])) &&
                   s[e] != '\'' && s[e] != '"' && s[e] != '>') ++e;
            if (e > p && e - p <= kMaxUrl && add(std::string(s + p, e - p))) return results;
            break;
        }
    }

    static const char *kPrefixes[] = { "web", "admin", "dashboard", "ui", "app", "home", "login", "index" };
    static const char *kExts[] = { ".html", ".htm", ".php", ".jsp", ".js", ".json", ".asp", ".aspx" };
    for (size_t i = 0; i + 2 < limit; ++i) {
        if (!is_quote(s[i]) || s[i + 1] != '/') continue;
        bool pref = false;
        for (const char *pf : kPrefixes) if (starts_ci(i + 2, pf)) { pref = true; break; }
        if (!pref) continue;
        size_t e = i + 2;
        while (e < limit && !is_quote(s[e]) && e - i <= 100) ++e;
        if (e >= limit || !is_quote(s[e])) continue;
        std::string cand(s + i + 1, e - i - 1);
        std::string lcand = cand;
        for (char &c : lcand) c = lc(c);
        bool ext_ok = false;
        for (const char *x : kExts) {
            size_t xl = strlen(x);
            if (lcand.size() > xl && lcand.compare(lcand.size() - xl, xl, x) == 0) { ext_ok = true; break; }
        }
        if (ext_ok && add(cand)) return results;
    }
    return results;
}

struct ParsedUrl {
    std::string scheme;  
    std::string host;     
    int         port = 0;  
    std::string path;      
    std::string host_hdr;  
    std::string raw_host;
    std::string sni;
};

static ParsedUrl parse_redirect_url(const std::string &loc,
                                    const std::string &cur_ip,
                                    int                cur_port,
                                    const std::string &cur_scheme)
{
    ParsedUrl out;

    if (!loc.empty() && loc[0] == '/') {
        out.scheme   = cur_scheme;
        out.host     = cur_ip;
        out.port     = cur_port;
        out.path     = loc;
        out.host_hdr = cur_ip + ":" + std::to_string(cur_port);
        out.raw_host = cur_ip;
        out.sni      = cur_ip;
        return out;
    }
    static const std::regex url_re(
        R"(^(https?)://([^\s/:?#]+)(?::(\d+))?((?:/[^\s]*)?)$)",
        std::regex::icase);
    std::smatch m;
    if (loc.size() > 2048 || !std::regex_match(loc, m, url_re)) {
        out.scheme   = cur_scheme;
        out.host     = cur_ip;
        out.port     = cur_port;
        out.path     = "/";
        out.host_hdr = cur_ip + ":" + std::to_string(cur_port);
        out.raw_host = cur_ip;
        out.sni      = cur_ip;
        return out;
    }

    out.scheme = m[1].str();
    for (char &c : out.scheme) c = (char)tolower((unsigned char)c);

    std::string raw_host = m[2].str();
    out.host = resolve_host(raw_host);

    if (m[3].matched && !m[3].str().empty()) {
        const std::string ps = m[3].str();
        long pv = ps.size() <= 5 ? std::strtol(ps.c_str(), nullptr, 10) : 0;
        if (pv < 1 || pv > 65535) {
            out.host.clear();
            out.port = 0;
            out.path = "/";
            return out;
        }
        out.port = (int)pv;
    } else {
        out.port = (out.scheme == "https") ? 443 : 80;
    }

    out.path = m[4].str().empty() ? "/" : m[4].str();
    bool is_default_port = (out.scheme == "https" && out.port == 443) ||
                           (out.scheme == "http"  && out.port == 80);
    out.host_hdr = is_default_port ? raw_host : (raw_host + ":" + std::to_string(out.port));
    out.raw_host = raw_host;
    out.sni      = raw_host;

    return out;
}

static std::vector<u8> follow_redirects_fp(
    const std::string              &origin_ip,
    int                             origin_port,
    int                             timeout_sec,
    bool                            verbose,
    std::vector<u8>                 first_resp,
    std::vector<HttpFingerprint>   &http_fps_out,
    bool                            initial_is_ssl,
    int                             max_hops = 8)
{
    std::vector<u8> cur      = std::move(first_resp);
    std::string     cur_ip   = origin_ip;
    int             cur_port = origin_port;
    std::string     cur_scheme = initial_is_ssl ? "https" : "http";
    std::string     cur_sni  = !g_tls_config.sni_name.empty()
                                   ? g_tls_config.sni_name
                                   : origin_ip;

    for (int hop = 0; hop < max_hops && is_redirect(cur); ++hop) {
        std::string loc = extract_location(cur);
        if (loc.empty()) {
            vlog::fail(verbose, "redirect hop " + std::to_string(hop + 1) + ": no Location header, stopping", 2);
            break;
        }

        bool src_ssl = (cur_scheme == "https");
        std::string phase_src = (src_ssl ? "ssl-" : "") +
                                std::string("redirect-src-hop") + std::to_string(hop + 1);
        HttpFingerprint fp_src = make_http_fingerprint(cur, phase_src, src_ssl);
        fp_src.redirect_url = loc;
        http_fps_out.push_back(fp_src);

        ParsedUrl dst = parse_redirect_url(loc, cur_ip, cur_port, cur_scheme);
        bool dst_ssl  = (dst.scheme == "https");

        if (!dst.sni.empty() && dst.sni == cur_ip)
            dst.sni = cur_sni;

        if (dst.host.empty() || dst.port <= 0) {
            vlog::fail(verbose, "redirect hop " + std::to_string(hop + 1) + ": unusable target, stopping", 2);
            break;
        }
        if (dst.host != cur_ip && is_blocked_redirect_target(dst.host) && !is_lan_ip(origin_ip)) {
            vlog::fail(verbose, "redirect hop " + std::to_string(hop + 1) + ": refusing redirect to internal address " +
                       dst.host, 2);
            break;
        }
        vlog::line(verbose, "redirect hop " + std::to_string(hop + 1) + ": " + loc + " -> " +
                   dst.scheme + "://" + dst.host + ":" + std::to_string(dst.port) + dst.path +
                   "  (SNI: " + dst.sni + ")", 2);

        if (dst.scheme != cur_scheme || dst.host != cur_ip || dst.port != cur_port)
            vlog::line(verbose, "scheme/host/port change: [" + cur_scheme + " " + cur_ip + ":" +
                       std::to_string(cur_port) + "] -> [" + dst.scheme + " " + dst.host + ":" +
                       std::to_string(dst.port) + "]", 3);

        std::string req = "GET " + sanitize_request_target(dst.path) + " HTTP/1.1\r\n"
                          "Host: " + dst.host_hdr + "\r\n"
                          "User-Agent: Mozilla/5.0\r\n"
                          "Accept: */*\r\n"
                          "Connection: close\r\n\r\n";
        std::vector<u8> payload(req.begin(), req.end());
        std::vector<u8> next;
        TlsCertInfo cert_info;
        if (dst_ssl) {
            next = capture_ssl(dst.host, dst.port, timeout_sec, &payload, verbose,
                               &cert_info, 0, dst.sni);
        } else {
            next = capture_tcp(dst.host, dst.port, timeout_sec, &payload, verbose);
        }

        if (next.empty()) {
            vlog::fail(verbose, "redirect hop " + std::to_string(hop + 1) + ": no response from " +
                       dst.host + ":" + std::to_string(dst.port) + ", stopping", 2);
            break;
        }

        std::string phase_dst = (dst_ssl ? "ssl-" : "") +
                                std::string("redirect-dst-hop") + std::to_string(hop + 1);
        HttpFingerprint fp_dst = make_http_fingerprint(next, phase_dst, dst_ssl, cert_info);
        http_fps_out.push_back(fp_dst);

        cur        = std::move(next);
        cur_ip     = dst.host;
        cur_port   = dst.port;
        cur_scheme = dst.scheme;
        cur_sni    = dst.sni;
    }
    return cur;
}

static std::vector<u8> follow_redirects_tcp_fp(
    const std::string &ip, int port, int timeout_sec, bool verbose,
    std::vector<u8> first_resp, std::vector<HttpFingerprint> &fps, int max_hops = 8)
{
    return follow_redirects_fp(ip, port, timeout_sec, verbose,
                               std::move(first_resp), fps, false, max_hops);
}

static std::vector<u8> follow_redirects_ssl_fp(
    const std::string &ip, int port, int timeout_sec, bool verbose,
    std::vector<u8> first_resp, std::vector<HttpFingerprint> &fps, int max_hops = 8)
{
    return follow_redirects_fp(ip, port, timeout_sec, verbose,
                               std::move(first_resp), fps, true, max_hops);
}

struct TwinFpResult {
    std::vector<u8> best_response;  
    bool            ssl_used = false; 
};

static TwinFpResult do_400_ssl_twin_fingerprint(
    const std::string            &ip,
    int                           port,
    int                           timeout_sec,
    bool                          verbose,
    const std::vector<u8>        &plain_4xx_resp,
    std::vector<HttpFingerprint> &http_fps_out)
{
    TwinFpResult result;

    HttpFingerprint fp_plain = make_http_fingerprint(plain_4xx_resp, "4xx-plain", false);
    http_fps_out.push_back(fp_plain);
    if (verbose) fp_plain.print(std::cerr);
    vlog::line(verbose, "twin-fp: plain HTTP returned " + std::to_string(fp_plain.status_code) +
               " — server likely requires SSL; retrying over TLS for twin fingerprint", 2);

    std::string req = make_get_request("/", ip, port, true);
    std::vector<u8> payload(req.begin(), req.end());
    TlsCertInfo cert_info;
    auto ssl_resp = capture_ssl(ip, port, timeout_sec, &payload, verbose, &cert_info);

    if (ssl_resp.empty()) {
        vlog::fail(verbose, "twin-fp: SSL retry returned no data; keeping 4xx response", 2);
        result.best_response = plain_4xx_resp;
        result.ssl_used      = false;
        return result;
    }

    HttpFingerprint fp_ssl = make_http_fingerprint(ssl_resp, "ssl-after-4xx", true,
                                                   cert_info);
    http_fps_out.push_back(fp_ssl);
    if (verbose) fp_ssl.print(std::cerr);

    if (fp_ssl.is_redirect) {
        vlog::line(verbose, "twin-fp: SSL response is a " + std::to_string(fp_ssl.status_code) +
                   " redirect — following with dual FP", 2);
        ssl_resp = follow_redirects_ssl_fp(ip, port, timeout_sec, verbose,
                                           std::move(ssl_resp), http_fps_out);
    }

    result.best_response = std::move(ssl_resp);
    result.ssl_used      = true;
    return result;
}

static std::vector<u8> try_source_port_443_fallback(const std::string &ip, int port,
                                                     int timeout_sec, bool verbose,
                                                     const std::vector<u8> &http_payload)
{
    async_io::SourcePort src443;
    src443.mode = async_io::SourcePort::Mode::FIXED;
    src443.port = 443;

    std::lock_guard<std::mutex> lock(g_srcport443_mu);
    vlog::line(verbose, "last resort: retrying with source port 443", 1);
    auto r = capture_tcp(ip, port, timeout_sec, &http_payload, verbose,
                         0, src443);
    if (r.empty()) {
        vlog::fail(verbose, "no response even with source port 443 — target likely down/filtered", 1);
    }
    return r;
}

static std::vector<u8> capture_fallback(const std::string            &ip,
                                        int                           port,
                                        int                           timeout_sec,
                                        bool                          verbose,
                                        std::string                  &method_out,
                                        std::vector<HttpFingerprint> &http_fps_out)
{
    const std::string &req_path = g_target_path.empty() ? "/" : g_target_path;
    std::string http_str = make_get_request(req_path, ip, port, false);
    std::vector<u8> http_payload(http_str.begin(), http_str.end());

    vlog::phase(verbose, "Fallback chain");
    vlog::line(verbose, "trying plain HTTP", 1);
    auto r = capture_tcp(ip, port, timeout_sec, &http_payload, verbose);
    if (!r.empty()) {
        vlog::ok(verbose, "got HTTP response: " + std::to_string(r.size()) + " bytes", 1);
        int code = extract_status_code(r);

        if (code >= 400 && code < 500) {
            auto twin = do_400_ssl_twin_fingerprint(ip, port, timeout_sec, verbose,
                                                    r, http_fps_out);
            if (twin.ssl_used) {
                method_out = "ssl-after-4xx";
                return twin.best_response;
            }
        }

        if (is_redirect(r)) {
            r = follow_redirects_tcp_fp(ip, port, timeout_sec, verbose,
                                        std::move(r), http_fps_out);
        } else {
            http_fps_out.push_back(make_http_fingerprint(r, "http-initial", false));
        }

        method_out = "http";
        return r;
    }
    vlog::fail(verbose, "no HTTP response", 1);

    vlog::line(verbose, "trying HTTPS fallback", 1);
    TlsCertInfo https_cert;
    r = capture_ssl(ip, port, timeout_sec, &http_payload, verbose, &https_cert);
    if (!r.empty()) {
        vlog::ok(verbose, "got HTTPS/SSL response: " + std::to_string(r.size()) + " bytes", 1);
        if (is_redirect(r)) {
            r = follow_redirects_ssl_fp(ip, port, timeout_sec, verbose,
                                        std::move(r), http_fps_out);
        } else {
            http_fps_out.push_back(make_http_fingerprint(r, "https-initial", true, https_cert));
        }
        method_out = "Default TLS";
        return r;
    }
    vlog::fail(verbose, "no HTTPS/SSL response", 1);
    r = try_source_port_443_fallback(ip, port, timeout_sec, verbose, http_payload);
    if (!r.empty()) {
        int code = extract_status_code(r);
        if (code >= 400 && code < 500) {
            auto twin = do_400_ssl_twin_fingerprint(ip, port, timeout_sec, verbose,
                                                    r, http_fps_out);
            if (twin.ssl_used) {
                method_out = "ssl-after-4xx/srcport443";
                return twin.best_response;
            }
        }
        if (is_redirect(r)) {
            r = follow_redirects_tcp_fp(ip, port, timeout_sec, verbose,
                                        std::move(r), http_fps_out);
        } else {
            http_fps_out.push_back(make_http_fingerprint(r, "http-srcport443", false));
        }
        method_out = "http/srcport443";
        return r;
    }

    method_out = "none";
    return {};
}

static bool follow_spa_location(const std::string &ip, int port, bool is_ssl,
                                int timeout_sec, bool verbose,
                                std::vector<HttpFingerprint> &fps)
{
    std::string loc;
    for (const auto &fp : fps) {
        if (!fp.is_redirect && !fp.spa_locations.empty()) { loc = fp.spa_locations[0]; break; }
    }
    if (loc.empty() || loc.size() > 2048) return false;
    if (loc[0] != '/' && loc.rfind("http://", 0) != 0 && loc.rfind("https://", 0) != 0 &&
        loc.rfind("HTTP://", 0) != 0 && loc.rfind("HTTPS://", 0) != 0)
        return false;

    ParsedUrl dst = parse_redirect_url(loc, ip, port, is_ssl ? "https" : "http");
    if (dst.host.empty() || dst.port <= 0) return false;
    if (dst.host != ip && is_blocked_redirect_target(dst.host) && !is_lan_ip(ip)) {
        vlog::fail(verbose, "spa-follow: refusing internal address " + dst.host, 2);
        return false;
    }
    const bool dst_ssl = (dst.scheme == "https");
    if (dst.host == ip && dst.port == port && dst_ssl == is_ssl && dst.path == "/") return false;

    vlog::line(verbose, "spa-follow: " + loc + " -> " + dst.scheme + "://" + dst.host + ":" +
               std::to_string(dst.port) + dst.path, 1);
    std::string req = "GET " + sanitize_request_target(dst.path) + " HTTP/1.1\r\n"
                      "Host: " + dst.host_hdr + "\r\n"
                      "User-Agent: " + std::string(kDefaultUserAgent) + "\r\n"
                      "Accept: */*\r\n"
                      "Connection: close\r\n\r\n";
    std::vector<u8> payload(req.begin(), req.end());
    std::vector<u8> resp;
    TlsCertInfo cert;
    if (dst_ssl) resp = capture_ssl(dst.host, dst.port, timeout_sec, &payload, verbose, &cert, 0, dst.sni);
    else         resp = capture_tcp(dst.host, dst.port, timeout_sec, &payload, verbose);
    if (resp.empty()) return false;
    fps.push_back(make_http_fingerprint(resp, std::string(dst_ssl ? "ssl-" : "") + "spa-follow", dst_ssl, cert));
    return true;
}

static bool fp_has_identity(const HttpFingerprint &fp)
{
    if (!fp.server.empty() || !fp.powered_by.empty() || !fp.x_generator.empty() ||
        !fp.osd_name.empty() || !fp.meta_generator.empty() || !fp.body_platform_hint.empty())
        return true;
    for (const auto &tf : fp.term_findings)
        if (tf.confidence >= 2) return true;
    for (const auto &spec : platform_signatures().identity_headers) {
        std::string h = spec.header;
        for (char &c : h) c = (char)tolower((unsigned char)c);
        auto it = fp.raw_headers.find(h);
        if (it != fp.raw_headers.end() && !it->second.empty()) return true;
    }
    return false;
}

static bool invalid_method_fallback(const std::string &ip, int port, bool is_ssl,
                                    int timeout_sec, bool verbose,
                                    std::vector<HttpFingerprint> &fps)
{
    struct P { const char *name, *method, *target, *version; };
    static const P kProbes[] = {
        { "HEAD",    "HEAD",    "/",         "HTTP/1.1" },
        { "OPTIONS", "OPTIONS", "*",         "HTTP/1.1" },
        { "TRACE",   "TRACE",   "/",         "HTTP/1.1" },
        { "INVALID", "FOO",     "/",         "HTTP/1.1" },
        { "BADVER",  "GET",     "/",         "HTTP/9.9" },
    };
    for (const auto &p : kProbes) {
        if (terminate_flag) break;
        std::string req = make_method_request(p.method, p.target, p.version, ip, port, is_ssl);
        std::vector<u8> payload(req.begin(), req.end());
        std::vector<u8> resp;
        TlsCertInfo cert;
        vlog::line(verbose, std::string("invalid-method fallback: ") + p.method + " " + p.target, 1);
        if (is_ssl) resp = capture_ssl(ip, port, timeout_sec, &payload, verbose, &cert);
        else        resp = capture_tcp(ip, port, timeout_sec, &payload, verbose);
        if (resp.size() < 5 || memcmp(resp.data(), "HTTP/", 5) != 0) continue;

        HttpFingerprint fp = make_http_fingerprint(resp, std::string("invalid-method-") + p.name,
                                                   is_ssl, cert);
        if (fp_has_identity(fp)) {
            vlog::ok(verbose, std::string("banner revealed by ") + p.method, 1);
            fps.push_back(std::move(fp));
            return true;
        }
    }
    return false;
}

struct Args {
    std::string target_raw;
    std::string ip;
    std::string hostname;
    std::string scheme;
    std::string path;
    uint16_t    port           = 0;
    int         timeout        = 3;
    int         connect_timeout = 0;
    int         intensity   = 7;
    bool        udp         = false;
    bool        force_raw   = false;
    bool        force_http  = false;
    bool        force_https = false;
    bool        verbose     = false;
    std::string save_file;
    std::string tls_ca_file;
    std::string tls_ca_path;
    std::string tls_cert;
    std::string tls_key;
    std::string tls_sni;
    bool        tls_verify = false;
    std::string host_override;
};

static int probe_read_timeout(const AllProbes &probes, int port,
                              int proto, int default_sec)
{
    int best_ms = 0;
    for (ServiceProbe *sp : probes.probes) {
        if (sp->getProtocol() != proto) continue;
        if (sp->portIsProbable(ServiceTunnel::NONE, (u16)port) ||
            sp->portIsProbable(ServiceTunnel::SSL,  (u16)port)) {
            int ms = sp->getTotalWaitMs();
            if (ms > best_ms) best_ms = ms;
        }
    }
    if (probes.nullProbe) {
        int ms = probes.nullProbe->getTotalWaitMs();
        if (ms > best_ms) best_ms = ms;
    }

    int probe_sec = (best_ms > 0) ? std::max(1, (best_ms + 999) / 1000) : 0;

    return std::max(default_sec, probe_sec);
}

enum class PortReach { REACHABLE, CLOSED, FILTERED };

static bool errno_means_blocked(int e) {
    return e == ETIMEDOUT || e == EHOSTUNREACH || e == ENETUNREACH;
}

static PortReach check_tcp_reachability(const std::string &ip, int port,
                                        int connect_timeout_sec, int read_timeout_sec,
                                        bool verbose)
{
    const int ct = connect_timeout_sec > 0 ? connect_timeout_sec : std::min(3, read_timeout_sec);

    int fd = connect_with_timeout(ip, port, ct);
    if (fd >= 0) {
        close(fd);
        vlog::ok(verbose, "check 1: TCP connect succeeded", 1);
        return PortReach::REACHABLE;
    }
    const int e1 = errno;
    if (e1 == ECONNREFUSED) {
        vlog::fail(verbose, "check 1: connection refused -> port closed", 1);
        return PortReach::CLOSED;
    }
    if (!errno_means_blocked(e1))
        return PortReach::REACHABLE;    
    vlog::fail(verbose, std::string("check 1: connect failed (") + strerror(e1) +
               "); trying one HTTP GET", 1);

    std::string req = make_get_request(g_target_path, ip, port,false);
    std::vector<u8> payload(req.begin(), req.end());
    capture_tcp(ip, port, std::clamp(read_timeout_sec, 1, 3), &payload, verbose, ct);

    if (!g_last_tcp.connect_failed) {
        vlog::ok(verbose, "check 2: connected -> not filtered", 1);
        return PortReach::REACHABLE;
    }
    if (g_last_tcp.connect_errno == ECONNREFUSED) return PortReach::CLOSED;
    if (errno_means_blocked(g_last_tcp.connect_errno)) {
        vlog::fail(verbose, "check 2: connect failed too -> port filtered", 1);
        return PortReach::FILTERED;
    }
    return PortReach::REACHABLE;
}

int run_version_probe(AllProbes &probes, const std::string &target_ip,
                       uint16_t target_port, const VersionDetectOptions &opts)
{
{
        static std::once_flag sigpipe_once;
        std::call_once(sigpipe_once, [] {
            struct sigaction sa{};
            sa.sa_handler = SIG_IGN;
            sigemptyset(&sa.sa_mask);
            sigaction(SIGPIPE, &sa, nullptr);
        });
    }
    if (opts.reactor_threads) {
        static std::once_flag reactor_cfg_once;
        std::call_once(reactor_cfg_once, [&] { async_io::configure_shared_reactor(opts.reactor_threads); });
    }
    Args args;
    args.hostname       = target_ip;
    args.port           = target_port;
    args.ip             = target_ip;
    const std::string &ip = args.ip;
    args.verbose        = opts.verbose;
    args.timeout        = opts.timeout_sec;
    args.connect_timeout = opts.connect_timeout_sec;
    args.intensity      = opts.intensity;
    args.udp            = opts.udp;
    args.force_raw      = opts.force_raw;
    args.force_http     = opts.force_http;
    args.force_https    = opts.force_https;
    args.tls_verify     = opts.tls_verify;
    args.save_file      = opts.save_file;
    args.tls_ca_file    = opts.tls_ca_file;
    args.tls_ca_path    = opts.tls_ca_path;
    args.tls_cert       = opts.tls_cert;
    args.tls_key        = opts.tls_key;
    args.tls_sni        = opts.tls_sni;
    args.host_override  = opts.host_override;
    args.path           = opts.request_path.empty() ? "/" : opts.request_path;
    if (args.path.front() != '/') args.path.insert(args.path.begin(), '/');
    for (char &c : args.path) if (c == '\r' || c == '\n' || c == ' ' || (unsigned char)c < 0x20) c = '_';
    args.target_raw     = target_ip + ":" + std::to_string(target_port);
    args.scheme         = opts.force_https ? "https" : opts.force_http ? "http" : "";
    std::string effective_host;
    {
        g_tuning.max_response_bytes  = opts.max_response_bytes;
        g_tuning.ciphers_tls12       = opts.tls_ciphers_tls12;
        g_tuning.ciphersuites_tls13  = opts.tls_ciphersuites_tls13;
        g_tuning.min_connect_ms      = opts.min_connect_ms;
        g_tls_config = TlsConfig{};
        g_tls_dead_port = -1;
        g_last_tcp = LastTcpCapture{};
        g_last_tls_alert = -1;
        g_last_tls_trace = async_io::TlsTrace{};
        g_verbose = args.verbose;

        g_tls_config.ca_file     = args.tls_ca_file;
        g_tls_config.ca_path     = args.tls_ca_path;
        g_tls_config.client_cert = args.tls_cert;
        g_tls_config.client_key  = args.tls_key;
        g_tls_config.verify_peer = args.tls_verify;
        vlog::phase(g_verbose, "Resolving host");
        if (!args.host_override.empty()) {
            effective_host = args.host_override;
            vlog::line(g_verbose, "--host override: using '" + effective_host + "' in Host: header");
        } else if (is_ip_literal(args.hostname)) {
            if (is_lan_ip(args.hostname)) {
                effective_host = args.hostname;
                vlog::line(g_verbose, "LAN IP " + args.hostname + ": skipping reverse-DNS, using IP directly");
            } else {
                std::string rdns = resolve_ip_to_domain(args.hostname);
                if (!rdns.empty()) {
                    effective_host = rdns;
                    vlog::ok(g_verbose, "reverse-DNS " + args.hostname + " -> '" + rdns + "'; using domain in Host: header");
                } else {
                    effective_host = args.hostname;
                    vlog::fail(g_verbose, "reverse-DNS for " + args.hostname + " failed; using IP in Host: header");
                }
            }
        } else {
            effective_host = args.hostname;
        }

        if (args.tls_verify) {
            g_tls_config.sni_name = !args.tls_sni.empty()       ? args.tls_sni
                                  : !args.host_override.empty() ? args.host_override
                                                               : args.hostname;
        } else {
            g_tls_config.sni_name = args.tls_sni.empty() ? effective_host : args.tls_sni;
        }

        g_hostname    = effective_host;
        g_target_path = args.path.empty() ? "/" : args.path;
    }

    vlog::phase(g_verbose, "Target");
    vlog::kv(g_verbose, "Target",   args.target_raw);
    vlog::kv(g_verbose, "Host",     args.hostname);
    vlog::kv(g_verbose, "Host Hdr", g_hostname);
    vlog::kv(g_verbose, "IP",       ip);
    vlog::kv(g_verbose, "Port",     std::to_string(args.port));
    vlog::kv(g_verbose, "Scheme",   args.scheme.empty() ? "auto-detect" : args.scheme);
    vlog::kv(g_verbose, "Path",     args.path);

    if (args.verbose) {
        vlog::phase(g_verbose, "TLS configuration");
        vlog::kv(g_verbose, "SNI",         g_tls_config.sni_name);
        vlog::kv(g_verbose, "CA file",     args.tls_ca_file.empty() ? "(system default)" : args.tls_ca_file);
        vlog::kv(g_verbose, "Verify peer", args.tls_verify ? "yes" : "no (info-only)");
        if (!args.tls_cert.empty())
            vlog::kv(g_verbose, "Client cert", args.tls_cert);
    }
    vlog::kv(g_verbose, "Timeouts", "connect=" + std::to_string(args.connect_timeout) + "s  read=" +
              std::to_string(args.timeout) + "s  idle=" + std::to_string(std::max(2, args.timeout / 2)) + "s");

    const ProbeFileInfo pfi = build_probe_file_info(probes);

    std::vector<u8>              response;
    std::string                  response_probe;
    int                          udp_reply_port = 0;
    bool                         udp_unreachable = false;
    long                         null_close_ms = -1;
    std::string                  method_label;
    int                          proto_int = IPPROTO_TCP;
    std::vector<HttpFingerprint> http_fps;

    if (args.udp) proto_int = IPPROTO_UDP;
    const int read_to = probe_read_timeout(probes, args.port, proto_int, args.timeout);
    vlog::kv(g_verbose, "Effective", "connect=" + std::to_string(args.connect_timeout) + "s  read=" +
              std::to_string(read_to) + "s (" + (read_to > args.timeout ? "probe-derived" : "user --timeout") +
              ")  idle=" + std::to_string(std::max(2, read_to / 2)) + "s");
    if (!args.udp) {
        vlog::phase(g_verbose, "Reachability");
        PortReach reach = check_tcp_reachability(ip, args.port, args.connect_timeout, read_to, g_verbose);
        if (reach != PortReach::REACHABLE) {
            std::lock_guard<std::mutex> lk(g_stdout_mu);
            add_version_note(ip, args.port, NoteKind::ISSUE,
                             reach == PortReach::CLOSED
                                 ? "port refused the connection during version detection | server side blocking"
                                 : "port stopped answering during version detection | server side blocking");
            record_tls_fault(ip, args.port);
            return 1;
        }
    }

    vlog::phase(g_verbose, "Capture");

    auto run_udp = [&]() {
        const std::string &probe_host = g_hostname.empty() ? ip : g_hostname;
        const auto list = build_udp_probes(probes, args.port, args.intensity, probe_host);
        UdpCapture cap  = capture_udp(ip, args.port, read_to, list, args.verbose);
        response        = std::move(cap.data);
        response_probe  = cap.probe_name;
        udp_reply_port  = cap.reply_port;
        udp_unreachable = cap.port_unreachable;
        if (response.empty() && cap.icmp_filtered)
            add_version_note(ip, args.port, NoteKind::ISSUE, "ICMP unreachable received | port filtered");
    };

    if (args.udp) {
        vlog::line(g_verbose, "capturing UDP response from " + ip + ":" + std::to_string(args.port), 1);
        run_udp();
        method_label = "udp";
        if (response.empty()) {
            vlog::fail(g_verbose, "udp: no response from " + ip + ":" + std::to_string(args.port), 1);
            if (udp_unreachable)
                add_version_note(ip, args.port, NoteKind::ISSUE, "ICMP port unreachable | port closed");
        }

    } else if (args.force_raw) {
        vlog::line(g_verbose, "capturing raw TCP banner from " + ip + ":" + std::to_string(args.port), 1);
        response = capture_tcp(ip, args.port, read_to, nullptr, args.verbose,
                               args.connect_timeout);
        method_label = "raw_tcp";

    } else if (args.force_http) {
        vlog::line(g_verbose, "capturing HTTP response from " + ip + ":" + std::to_string(args.port) +
                   "  path: " + g_target_path, 1);
        std::string hs = make_get_request(g_target_path, ip, args.port, false);
        std::vector<u8> payload(hs.begin(), hs.end());
        response = capture_tcp(ip, args.port, read_to, &payload, args.verbose,
                               args.connect_timeout);
        method_label = "http";

        if (!response.empty()) {
            int code = extract_status_code(response);

            if (code >= 400 && code < 500) {
                vlog::line(g_verbose, "force-http: got " + std::to_string(code) +
                           " -> attempting 400-SSL twin fingerprint", 1);
                auto twin = do_400_ssl_twin_fingerprint(ip, args.port, read_to,
                                                        args.verbose, response, http_fps);
                if (twin.ssl_used) {
                    response     = std::move(twin.best_response);
                    method_label = "ssl-after-4xx";
                }
            }
            else if (is_redirect(response)) {
                response = follow_redirects_tcp_fp(ip, args.port, read_to,
                                                   args.verbose, std::move(response),
                                                   http_fps);
                method_label = "http-redirect";
            } else {
                http_fps.push_back(make_http_fingerprint(response, "http-initial", false));
            }
        }

    } else if (args.force_https) {
        vlog::line(g_verbose, "capturing HTTPS response from " + ip + ":" + std::to_string(args.port) +
                   "  path: " + g_target_path, 1);
        std::string hs = make_get_request(g_target_path, ip, args.port, true);
        std::vector<u8> payload(hs.begin(), hs.end());
        TlsCertInfo https_cert;
        response = capture_ssl(ip, args.port, read_to, &payload, args.verbose,
                               &https_cert, args.connect_timeout);
        method_label = "https";

        if (!response.empty()) {
            if (is_redirect(response)) {
                response = follow_redirects_ssl_fp(ip, args.port, read_to,
                                                   args.verbose, std::move(response),
                                                   http_fps);
                method_label = "https-redirect";
            } else {
                http_fps.push_back(make_http_fingerprint(response, "https-initial", true, https_cert));
            }
        }

    } else {
        auto dec = decide_method(args.port, pfi, false);
        bool udp_fell_back_to_tcp = false;
        if (dec.method == ScanMethod::MQTT) {
            vlog::line(g_verbose, "probe file: port " + std::to_string(args.port) + " -> MQTT handshake", 1);
            response = capture_mqtt(ip, args.port, read_to, args.verbose,
                                    args.connect_timeout);
            method_label = "mqtt";
            goto capture_done;
        }

        if (dec.method == ScanMethod::UDP) {
            proto_int = IPPROTO_UDP;
            vlog::line(g_verbose, "auto-detected UDP for port " + std::to_string(args.port) +
                       " (probe file has no TCP entry)", 1);
            run_udp();
            if (!response.empty()) {
                method_label = "udp";
                goto capture_done;            
            }
            vlog::fail(g_verbose, "udp: no response from " + ip + ":" + std::to_string(args.port), 1);
            vlog::line(g_verbose, "udp silent -> trying TCP once on the same port", 1);
            {
                int tcp_fd = connect_with_timeout(ip, args.port,
                                                  args.connect_timeout > 0 ? args.connect_timeout : 3);
                if (tcp_fd < 0) {
                    vlog::fail(g_verbose, "tcp fallback: connect failed, giving up", 1);
                    goto capture_done;          
                }
                close(tcp_fd);
            }
            udp_fell_back_to_tcp = true;
            proto_int = IPPROTO_TCP;           
            method_label.clear();
        }
        bool is_ssl = false;
        if (dec.method == ScanMethod::SSL) {
            is_ssl = true;
            vlog::line(g_verbose, "port " + std::to_string(args.port) +
                       " is declared as sslports -- negotiating TLS once for this scan", 1);
            TlsNegotiation neg = negotiate_tls(ip, args.port, args.connect_timeout, args.verbose);
            if (neg.ok) {
                vlog::ok(g_verbose, std::string("TLS handshake OK") +
                         (neg.permissive ? " (permissive profile needed)" : ""), 2);
            } else if (!neg.connect_failed) {
                g_tls_dead_port = args.port;
                if (g_last_tls_trace.valid)
                    vlog::fail(g_verbose, "TLS handshake failed: " + tls_diagnose(g_last_tls_trace), 2);
                else if (g_last_tls_alert >= 0)
                    vlog::fail(g_verbose, std::string("TLS handshake rejected by the SERVER with alert ") +
                               tls_alert_name(g_last_tls_alert) + " (" + std::to_string(g_last_tls_alert) +
                               ") - " + tls_alert_hint(g_last_tls_alert), 2);
                else
                    vlog::fail(g_verbose, "peer accepted TCP but TLS handshake failed; no TLS alert was received "
                               "(connection closed/reset or non-TLS reply)", 2);
            }
        } else {
            {  
                int precheck_to = std::min(2, args.connect_timeout > 0 ? args.connect_timeout : 2);
                vlog::line(g_verbose, "port " + std::to_string(args.port) + " not declared as sslports -- "
                           "running diagnostic TLS pre-check (timeout=" + std::to_string(precheck_to) +
                           "s); real probing will still self-detect TLS if this is skipped", 1);
                if (ssl_port_check(ip, args.port, precheck_to, args.verbose)) {
                    vlog::ok(g_verbose, "TLS confirmed on port " + std::to_string(args.port) +
                             " despite not being in sslports; switching to SSL mode", 2);
                    is_ssl = true;
                }
            }
        }

        struct ProbeAttempt { std::string name; std::vector<u8> payload; };
        std::vector<ProbeAttempt> attempts;
        std::set<std::string>     seen;

        auto add_attempt = [&](const std::string &name, const u8 *ps, int pslen) {
            if (!seen.insert(name).second) return;
            ProbeAttempt pa; pa.name = name;
            if (ps && pslen > 0) pa.payload.assign(ps, ps + pslen);
            attempts.push_back(std::move(pa));
        };

        vlog::phase(g_verbose, "Probe planning");

        if (probes.nullProbe) {
            int plen = 0; const u8 *ps = probes.nullProbe->getProbeString(&plen);
            vlog::line(g_verbose, std::string("phase 1: adding NULL probe '") + probes.nullProbe->getName() + "'", 1);
            add_attempt(probes.nullProbe->getName(), ps, plen);
        }

        int phase2_count = 0;
        for (ServiceProbe *sp : probes.probes) {
            if (sp->getProtocol() != IPPROTO_TCP) continue;
            if (!sp->portIsProbable(is_ssl ? ServiceTunnel::SSL : ServiceTunnel::NONE,
                                    (u16)args.port)) continue;
            int plen = 0; const u8 *ps = sp->getProbeString(&plen);
            vlog::line(g_verbose, "phase 2: port " + std::to_string(args.port) + " explicit -> probe '" +
                       sp->getName() + "' (rarity " + std::to_string(sp->getRarity()) + ")", 1);
            add_attempt(sp->getName(), ps, plen);
            phase2_count++;
        }
        if (phase2_count == 0)
            vlog::line(g_verbose, "phase 2: no probes explicitly list port " + std::to_string(args.port), 1);

        int phase3_count = 0;
        for (ServiceProbe *sp : probes.probes) {
            if (sp->getProtocol() != IPPROTO_TCP) continue;
            if (sp->portIsProbable(is_ssl ? ServiceTunnel::SSL : ServiceTunnel::NONE,
                                   (u16)args.port)) continue;
            if (sp->getRarity() > args.intensity) continue;
            int plen = 0; const u8 *ps = sp->getProbeString(&plen);
            vlog::line(g_verbose, "phase 3: rarity " + std::to_string(sp->getRarity()) + " <= intensity " +
                       std::to_string(args.intensity) + " -> probe '" + sp->getName() + "'", 1);
            add_attempt(sp->getName(), ps, plen);
            phase3_count++;
        }
        vlog::line(g_verbose, "phase 3: added " + std::to_string(phase3_count) +
                   " non-explicit probes (intensity cap: " + std::to_string(args.intensity) + ")", 1);
        vlog::kv(g_verbose, "Queued", std::to_string(attempts.size()) + " probes for port " +
                  std::to_string(args.port));

        int  consecutive_blocked = 0;
        bool port_blocked        = false;
        if (is_ssl && g_tls_dead_port == args.port) {
            vlog::line(g_verbose, "TLS failed in every variant on this port: skipping " +
                       std::to_string(attempts.size()) + " TLS probes (handshake precedes payload, "
                       "so probe content cannot change the result)", 1);
            attempts.clear();
        }
        vlog::phase(g_verbose, "Probing");

        for (size_t attempt_idx = 0; attempt_idx < attempts.size() && !terminate_flag; ++attempt_idx) {
            const ProbeAttempt &pa = attempts[attempt_idx];

            vlog::line(g_verbose, "probe #" + std::to_string(attempt_idx) + ": " + pa.name +
                       "  (ssl: " + (is_ssl ? "yes" : "no") + ")", 1);

            if (pa.payload.empty()) {
                vlog::line(g_verbose, "payload: none (NULL banner grab)", 2);
            } else if (g_verbose) {
                std::string escaped;
                escaped.reserve(pa.payload.size());
                for (unsigned char c : pa.payload) {
                    if      (c == '\r') escaped += "\\r";
                    else if (c == '\n') escaped += "\\n";
                    else if (c == '\t') escaped += "\\t";
                    else if (c == '\\') escaped += "\\\\";
                    else if (c == '"')  escaped += "\\\"";
                    else if (c < 32 || c >= 127) {
                        char buf[6]; snprintf(buf, sizeof(buf), "\\x%02x", c);
                        escaped += buf;
                    } else escaped += (char)c;
                }
                vlog::line(g_verbose, "payload: " + std::to_string(pa.payload.size()) +
                           " bytes -- \"" + escaped + "\"", 2);
            }
            std::vector<u8> substituted_payload;
            const std::vector<u8> *pl = nullptr;

            if (!pa.payload.empty()) {
                substituted_payload = pa.payload;
                const std::string &probe_host = g_hostname.empty() ? ip : g_hostname;
                substitute_probe_vars(substituted_payload, probe_host, args.port);

                {
                    std::string s(substituted_payload.begin(), substituted_payload.end());
                    bool is_http_req = (s.size() >= 4 &&
                        (s.rfind("GET ",  0) == 0 ||
                         s.rfind("HEAD ", 0) == 0 ||
                         s.rfind("POST ", 0) == 0) &&
                        (s.find("HTTP/1.1") != std::string::npos ||
                         s.find("HTTP/1.0") != std::string::npos));

                    if (is_http_req) {
                        std::string sl = s;
                        for (char &c : sl) c = (char)tolower((unsigned char)c);
                        bool has_host = sl.find("\r\nhost:") != std::string::npos ||
                                        sl.rfind("host:", 0) == 0;

                        if (!has_host) {
                            std::string host_val = make_host_header(ip, args.port, is_ssl);
                            size_t term = s.find("\r\n\r\n");
                            if (term != std::string::npos) {
                                s = s.substr(0, term) +
                                    "\r\nHost: " + host_val +
                                    s.substr(term);
                                vlog::line(g_verbose, "probe-fixup: injected Host: " + host_val +
                                           " into HTTP probe (was missing)", 2);
                            }
                        }

                        {
                            std::string sl2 = s;
                            for (char &c : sl2) c = (char)tolower((unsigned char)c);
                            bool has_ua = sl2.find("\r\nuser-agent:") != std::string::npos ||
                                         sl2.rfind("user-agent:", 0) == 0;
                            if (!has_ua) {
                                size_t term2 = s.find("\r\n\r\n");
                                if (term2 != std::string::npos) {
                                    s = s.substr(0, term2) +
                                        "\r\nUser-Agent: " + std::string(kDefaultUserAgent) +
                                        s.substr(term2);
                                    vlog::line(g_verbose, "probe-fixup: injected User-Agent "
                                               "into HTTP probe (was missing)", 2);
                                }
                            }
                        }

                        substituted_payload.assign(s.begin(), s.end());
                    }
                }

                pl = &substituted_payload;
            }

            std::vector<u8> r;
            TlsCertInfo probe_cert;
            const int probe_first_byte_to = 3;
            if (is_ssl) {
                r = capture_ssl(ip, args.port, probe_first_byte_to, pl, args.verbose,
                                &probe_cert, args.connect_timeout);
                if (r.empty() && !terminate_flag && !last_connect_blocked()) {
                    vlog::line(args.verbose, "probe #" + std::to_string(attempt_idx) +
                               ": strict SSL returned empty; retrying with permissive SSL", 2);
                    TlsCertInfo perm_cert2;
                    r = capture_ssl_permissive(ip, args.port, probe_first_byte_to, pl,
                                               args.verbose, &perm_cert2,
                                               args.connect_timeout);
                    if (!r.empty() && !perm_cert2.tls_version.empty())
                        probe_cert = perm_cert2;
                }
            } else {
                r = capture_tcp(ip, args.port, probe_first_byte_to, pl, args.verbose,
                                args.connect_timeout);
            }
            if (r.empty() && last_connect_blocked()) {
                if (++consecutive_blocked >= 2) {
                    vlog::fail(g_verbose, "2 consecutive connect timeouts -> port filtered; aborting remaining probes", 1);
                    port_blocked = true;
                    add_version_note(ip, args.port, NoteKind::ISSUE,
                                     "port stopped answering during version detection | repeated connect timeouts (scan said open)");
                    break;
                }
            } else {
                consecutive_blocked = 0;
            }
            if (!r.empty() && pl && !terminate_flag && r.size() >= 12 &&
                std::memcmp(r.data(), "HTTP/1.", 7) == 0 && r[9] == '5') {
                std::string rq(pl->begin(), pl->end());
                size_t eol  = rq.find("\r\n");
                size_t term = rq.find("\r\n\r\n");
                if (eol != std::string::npos && term != std::string::npos && eol >= 9 &&
                    rq.compare(eol - 9, 9, " HTTP/1.0") == 0 &&
                    (rq.rfind("GET ", 0) == 0 || rq.rfind("HEAD ", 0) == 0)) {
                    rq[eol - 1] = '1';
                    std::string lq = rq;
                    for (char &c : lq) c = (char)tolower((unsigned char)c);
                    auto add_hdr = [&](const std::string &h) {
                        size_t t = rq.find("\r\n\r\n");
                        if (t != std::string::npos) rq.insert(t, "\r\n" + h);
                    };
                    if (lq.find("\r\naccept:") == std::string::npos)     add_hdr("Accept: */*");
                    if (lq.find("\r\nconnection:") == std::string::npos) add_hdr("Connection: close");
                    std::vector<u8> rq_bytes(rq.begin(), rq.end());
                    std::vector<u8> r2 = is_ssl
                        ? capture_ssl(ip, args.port, probe_first_byte_to, &rq_bytes, args.verbose,
                                      &probe_cert, args.connect_timeout)
                        : capture_tcp(ip, args.port, probe_first_byte_to, &rq_bytes, args.verbose,
                                      args.connect_timeout);
                    bool r2_5xx = r2.size() >= 12 && std::memcmp(r2.data(), "HTTP/1.", 7) == 0 &&
                                  r2[9] == '5';
                    if (!r2.empty() && !r2_5xx) {
                        vlog::line(g_verbose, "probe-fixup: HTTP/1.0 got 5xx, retried as HTTP/1.1 -> "
                                   + std::to_string(r2.size()) + " bytes, using retry", 2);
                        r = std::move(r2);
                    }
                }
            }
            if (!is_ssl && pa.payload.empty() && r.empty() && g_last_tcp.eof_no_data)
                null_close_ms = g_last_tcp.elapsed_ms;

            bool switched_to_ssl_midstream = false;
            if (!r.empty()) {
                if (!is_ssl && looks_like_tls_record(r)) {
                    char tls_hdr[16];
                    snprintf(tls_hdr, sizeof(tls_hdr), "0x%02x 0x%02x 0x%02x", r[0], r[1], r[2]);
                    vlog::line(g_verbose, "probe #" + std::to_string(attempt_idx) + " '" + pa.name +
                               "' got " + std::to_string(r.size()) + " byte(s) that look like a raw TLS "
                               "record (" + tls_hdr + ") on a plaintext attempt -- port is actually TLS; "
                               "switching to SSL and retrying this probe instead of accepting it", 2);

                    is_ssl = true;
                    switched_to_ssl_midstream = true;

                    TlsCertInfo retry_cert;
                    std::vector<u8> r_ssl = capture_ssl(ip, args.port, probe_first_byte_to, pl,
                                                        args.verbose, &retry_cert,
                                                        args.connect_timeout);
                    if (r_ssl.empty() && !terminate_flag) {
                        TlsCertInfo retry_perm_cert;
                        r_ssl = capture_ssl_permissive(ip, args.port, probe_first_byte_to, pl,
                                                       args.verbose, &retry_perm_cert,
                                                       args.connect_timeout);
                    }

                    if (r_ssl.empty()) {
                        vlog::fail(g_verbose, "probe #" + std::to_string(attempt_idx) +
                                   ": SSL retry also produced nothing usable; discarding the "
                                   "TLS-alert bytes and trying next probe over SSL", 2);
                        continue;
                    }
                    r = std::move(r_ssl);
                }
                bool is_null_probe = pa.payload.empty();
                if (is_null_probe) {
                    int null_code = extract_status_code(r);
                    bool looks_http = (r.size() >= 5 &&
                                       r[0]=='H' && r[1]=='T' && r[2]=='T' &&
                                       r[3]=='P' && r[4]=='/');
                    if (looks_http && null_code != 0 && null_code != 200) {
                        vlog::line(g_verbose, "probe #" + std::to_string(attempt_idx) + ": NULL probe got HTTP " +
                                   std::to_string(null_code) + " (not 200) on port " + std::to_string(args.port) +
                                   " -- web port, NULL probe incompatible; skipping to next probe", 2);
                        continue;
                    }
                }

                if (args.port == 9100 && pa.name == "hp-pjl" && response_is_http_error(r)) {
                    vlog::line(g_verbose, "port 9100: hp-pjl got HTTP error -- likely HTTP service, "
                               "not a printer; retrying with HTTP GET", 2);
                    auto hr = capture_http_get(ip, args.port, read_to, args.verbose);
                    if (!hr.empty()) {
                        vlog::ok(g_verbose, "port 9100: HTTP GET succeeded (" + std::to_string(hr.size()) +
                                 " bytes)", 2);
                        response     = std::move(hr);
                        method_label = "http/port9100-fallback";
                        goto capture_done;
                    }
                    vlog::fail(g_verbose, "port 9100: HTTP GET also failed, keeping hp-pjl response", 2);
                }
                bool probe_is_http_req = false;
                if (!pa.payload.empty() && pa.payload.size() >= 4) {
                    std::string ps_start(pa.payload.begin(),
                                         pa.payload.begin() + std::min(pa.payload.size(), (size_t)5));
                    probe_is_http_req = (ps_start.rfind("GET /", 0) == 0 ||
                                        ps_start.rfind("HEAD ", 0) == 0 ||
                                        ps_start.rfind("POST ", 0) == 0);
                }
                if (!probe_is_http_req && (!is_ssl || switched_to_ssl_midstream)) {
                    int non_http_code = extract_status_code(r);
                    bool looks_http_resp = (r.size() >= 5 &&
                                            r[0]=='H' && r[1]=='T' && r[2]=='T' &&
                                            r[3]=='P' && r[4]=='/');
                    if (looks_http_resp && non_http_code == 400) {
                        vlog::line(g_verbose, "probe #" + std::to_string(attempt_idx) + ": non-HTTP probe '" +
                                   pa.name + "' got HTTP 400 Bad Request -> server is likely HTTP; "
                                   "falling back to GET / HTTP/1.1", 2);

                        const std::string &probe_host = g_hostname.empty() ? ip : g_hostname;
                        std::string get_req = "GET " + sanitize_request_target(g_target_path) + " HTTP/1.1\r\n"
                                             "Host: " + probe_host + "\r\n"
                                             "User-Agent: " + std::string(kDefaultUserAgent) + "\r\n"
                                             "Accept: */*\r\n"
                                             "Connection: close\r\n\r\n";
                        std::vector<u8> get_payload(get_req.begin(), get_req.end());

                        std::vector<u8> hr;
                        TlsCertInfo fallback_cert;
                        if (is_ssl) {
                            hr = capture_ssl(ip, args.port, read_to, &get_payload, args.verbose,
                                             &fallback_cert, args.connect_timeout);
                        } else {
                            hr = capture_tcp(ip, args.port, read_to, &get_payload, args.verbose,
                                             args.connect_timeout);
                        }
                        if (!hr.empty()) {
                            int hr_code = extract_status_code(hr);
                            vlog::ok(g_verbose, "probe #" + std::to_string(attempt_idx) + ": HTTP GET fallback got " +
                                     std::to_string(hr_code) + " (" + std::to_string(hr.size()) +
                                     " bytes) -- using this response", 2);
                            if (is_redirect(hr)) {
                                hr = is_ssl
                                    ? follow_redirects_ssl_fp(ip, args.port, read_to,
                                                              args.verbose, std::move(hr),
                                                              http_fps)
                                    : follow_redirects_tcp_fp(ip, args.port, read_to,
                                                              args.verbose, std::move(hr),
                                                              http_fps);
                                method_label = std::string(is_ssl ? "http-get-fallback-ssl-redirect/"
                                                                  : "http-get-fallback-redirect/") + pa.name;
                            } else {
                                http_fps.push_back(
                                    make_http_fingerprint(hr, "http-get-fallback", is_ssl));
                                method_label = std::string(is_ssl ? "http-get-fallback-ssl/"
                                                                  : "http-get-fallback/") + pa.name;
                            }
                            response = std::move(hr);
                            goto capture_done;
                        }
                        vlog::fail(g_verbose, "probe #" + std::to_string(attempt_idx) +
                                   ": HTTP GET fallback also got no response; keeping original 400", 2);
                    }
                }

                if (probe_is_http_req) {
                    int code = extract_status_code(r);
                    if (code >= 400 && code < 500) {
                        if (!is_ssl) {
                        vlog::line(g_verbose, "probe #" + std::to_string(attempt_idx) + ": HTTP probe '" +
                                   pa.name + "' got " + std::to_string(code) + " -> trying 400-SSL twin FP", 2);
                        auto twin = do_400_ssl_twin_fingerprint(ip, args.port, read_to,
                                                                args.verbose, r, http_fps);
                        if (twin.ssl_used) {
                            response     = std::move(twin.best_response);
                            method_label = "ssl-after-4xx/" + pa.name;
                            goto capture_done;
                        }
                        vlog::line(g_verbose, "probe #" + std::to_string(attempt_idx) + ": SSL failed; probe may "
                                   "have sent Host-less request -> retrying with proper Host: header GET", 2);
                        auto hr = capture_http_get(ip, args.port, read_to, args.verbose);
                        if (!hr.empty()) {
                            int hr_code = extract_status_code(hr);
                            vlog::ok(g_verbose, "probe #" + std::to_string(attempt_idx) + ": Host-header retry got " +
                                     std::to_string(hr_code) + " (" + std::to_string(hr.size()) +
                                     " bytes) -- using this response", 2);
                            if (is_redirect(hr)) {
                                hr = follow_redirects_tcp_fp(ip, args.port, read_to,
                                                             args.verbose, std::move(hr),
                                                             http_fps);
                                method_label = "http-host-retry-redirect/" + pa.name;
                            } else {
                                http_fps.push_back(
                                    make_http_fingerprint(hr, "http-host-retry", false));
                                method_label = "http-host-retry/" + pa.name;
                            }
                            response = std::move(hr);
                            goto capture_done;
                        }
                        vlog::fail(g_verbose, "probe #" + std::to_string(attempt_idx) +
                                   ": Host-header retry also got no response; keeping original 400", 2);
                        } else {
                            vlog::line(g_verbose, "probe #" + std::to_string(attempt_idx) + ": HTTP probe '" +
                                       pa.name + "' got " + std::to_string(code) + " over SSL; probe may "
                                       "have sent Host-less request -> retrying with proper Host: header GET "
                                       "over SSL", 2);
                            std::string get_req_ssl = make_get_request(g_target_path, ip, args.port, is_ssl);
                            std::vector<u8> get_payload_ssl(get_req_ssl.begin(), get_req_ssl.end());

                            TlsCertInfo ssl_retry_cert;
                            std::vector<u8> hr = capture_ssl(ip, args.port, read_to, &get_payload_ssl,
                                                             args.verbose, &ssl_retry_cert,
                                                             args.connect_timeout);
                            if (hr.empty() && !terminate_flag) {
                                TlsCertInfo ssl_retry_perm_cert;
                                hr = capture_ssl_permissive(ip, args.port, read_to, &get_payload_ssl,
                                                            args.verbose, &ssl_retry_perm_cert,
                                                            args.connect_timeout);
                            }
                            if (!hr.empty()) {
                                int hr_code = extract_status_code(hr);
                                vlog::ok(g_verbose, "probe #" + std::to_string(attempt_idx) +
                                         ": SSL Host-header retry got " + std::to_string(hr_code) +
                                         " (" + std::to_string(hr.size()) + " bytes) -- using this response", 2);
                                if (is_redirect(hr)) {
                                    hr = follow_redirects_ssl_fp(ip, args.port, read_to,
                                                                 args.verbose, std::move(hr),
                                                                 http_fps);
                                    method_label = "http-host-retry-ssl-redirect/" + pa.name;
                                } else {
                                    http_fps.push_back(
                                        make_http_fingerprint(hr, "http-host-retry-ssl", true));
                                    method_label = "http-host-retry-ssl/" + pa.name;
                                }
                                response = std::move(hr);
                                goto capture_done;
                            }
                            vlog::fail(g_verbose, "probe #" + std::to_string(attempt_idx) +
                                       ": SSL Host-header retry also got no response; keeping original " +
                                       std::to_string(code), 2);
                        }
                    }

                    if (is_redirect(r)) {
                        if (is_ssl) {
                            vlog::line(g_verbose, "probe #" + std::to_string(attempt_idx) + ": SSL HTTP probe '" +
                                       pa.name + "' got redirect -> SSL dual FP follow", 2);
                            r = follow_redirects_ssl_fp(ip, args.port, args.timeout,
                                                        args.verbose, std::move(r), http_fps);
                            method_label = "ssl-redirect/" + pa.name;
                        } else {
                            vlog::line(g_verbose, "probe #" + std::to_string(attempt_idx) + ": HTTP probe '" +
                                       pa.name + "' got redirect -> dual FP follow", 2);
                            r = follow_redirects_tcp_fp(ip, args.port, read_to,
                                                        args.verbose, std::move(r), http_fps);
                            method_label = "http-redirect/" + pa.name;
                        }
                        response = std::move(r);
                        goto capture_done;
                    }
                }

                vlog::ok(g_verbose, "probe #" + std::to_string(attempt_idx) + " '" + pa.name + "' got " +
                         std::to_string(r.size()) + " bytes -- using this response", 1);
                response     = std::move(r);
                response_probe = pa.name;
                method_label = is_ssl ? "ssl/" + pa.name : pa.name;
                goto capture_done;
            }
            vlog::fail(g_verbose, "probe #" + std::to_string(attempt_idx) + " '" + pa.name + "' -> no response", 1);
        }

        if (response.empty() && !terminate_flag && !udp_fell_back_to_tcp && !port_blocked) {
            vlog::line(g_verbose, "all probes exhausted, trying fallback chain", 1);
            response = capture_fallback(ip, args.port, args.timeout, args.verbose,
                                        method_label, http_fps);
        }
    }

    capture_done:
    if (response.empty()) {
        if (!args.udp && null_close_ms >= 0) {
            MatchContext mctx;
            mctx.closed_without_data = true;
            mctx.elapsed_ms = null_close_ms;
            ProbeEngine wrap_engine(&probes, args.intensity);
            ScanResult wr = wrap_engine.matchResponse((u16)args.port, IPPROTO_TCP, ServiceTunnel::NONE,
                                                      nullptr, 0, mctx);
            if (wr.state == ProbeState::FINISHED_TCPWRAPPED) {
                std::lock_guard<std::mutex> lk(g_stdout_mu);
                std::cout << std::left << std::setw(7) << target_port << ": tcpwrapped\n";
                return 0;
            }
        }
        {
            std::lock_guard<std::mutex> lk(g_stdout_mu);
            fprintf(stdout, "%-7d: No response\n", args.port);
        }
        if (g_tls_dead_port == args.port)
                record_tls_fault(ip, args.port);
            else if (!has_version_issue(ip, args.port))
                add_version_note(ip, args.port, NoteKind::ISSUE, "no response to any version probe");
        return 1;
    }

    bool final_ssl = (method_label.rfind("ssl/", 0)          == 0 ||
                      method_label == "https"                      ||
                      method_label == "https-redirect"             ||
                      method_label == "Default TLS"                ||
                      method_label == "ssl-after-4xx"              ||
                      method_label.rfind("ssl-after-4xx/", 0) == 0 ||
                      method_label.rfind("ssl-redirect/", 0)  == 0 ||
                      method_label.rfind("http-host-retry-ssl/", 0)          == 0 ||
                      method_label.rfind("http-host-retry-ssl-redirect/", 0) == 0 ||
                      method_label.rfind("http-get-fallback-ssl/", 0)          == 0 ||
                      method_label.rfind("http-get-fallback-ssl-redirect/", 0) == 0);

    if (g_verbose) {
        vlog::section(g_verbose, "Capture summary");
        vlog::kv(g_verbose, "Bytes",     std::to_string(response.size()));
        vlog::kv(g_verbose, "Port",      std::to_string(args.port));
        vlog::kv(g_verbose, "Probe",     method_label);
        vlog::kv(g_verbose, "Transport",
                 (proto_int == IPPROTO_UDP) ? (final_ssl ? "DTLS" : "plain UDP")
                                            : (final_ssl ? "TLS/SSL" : "plain TCP"));
        vlog::kv(g_verbose, "HTTP FPs",  std::to_string(http_fps.size()));

        fprintf(stderr, "\n%s%sResponse hex (%zu bytes)%s\n", vlog::GRAY(), vlog::BOLD(),
                response.size(), vlog::RESET());
        for (size_t i = 0; i < response.size(); i++) {
            fprintf(stderr, "%02x", response[i]);
            if ((i + 1) % 4 == 0) fprintf(stderr, " ");
            if ((i + 1) % 32 == 0) fprintf(stderr, "\n");
        }
        if (response.size() % 32 != 0) fprintf(stderr, "\n");
    }

    if (!args.save_file.empty()) {
        std::ofstream ofs(args.save_file, std::ios::binary);
        if (ofs)
            ofs.write(reinterpret_cast<const char *>(response.data()),
                      (std::streamsize)response.size());
        vlog::ok(g_verbose, "saved " + std::to_string(response.size()) + " bytes to " + args.save_file, 1);
    }

    if (args.verbose) {
        std::string hex_preview;
        for (size_t i = 0; i < std::min(response.size(), (size_t)50); ++i) {
            char buf[4]; snprintf(buf, sizeof(buf), "%02x ", response[i]);
            hex_preview += buf;
        }
        vlog::line(g_verbose, "first 50 bytes (hex): " + hex_preview, 1);

        std::string ascii_preview;
        for (size_t i = 0; i < std::min(response.size(), (size_t)200); ++i) {
            unsigned char c = response[i];
            ascii_preview += (c >= 32 && c < 127) ? (char)c : '.';
        }
        vlog::line(g_verbose, "first 200 bytes (ascii): " + ascii_preview, 1);
    }

    ServiceTunnel tunnel = final_ssl ? ServiceTunnel::SSL : ServiceTunnel::NONE;

    ProbeEngine engine(&probes, args.intensity);

    if (args.port >= 9100 && args.port <= 9107 &&
        probes.isExcluded((u16)args.port, proto_int)) {
        engine.setIgnoreExclude(true);
        vlog::line(g_verbose, "overriding Exclude for port " + std::to_string(args.port), 1);
    }

    MatchContext match_ctx;
    if (!response_probe.empty()) match_ctx.probe_name = response_probe.c_str();
    ScanResult result = engine.matchResponse(
        (u16)args.port, proto_int, tunnel,
        response.data(), (int)response.size(), match_ctx);

    const bool is_udp = proto_int == IPPROTO_UDP;
    const bool is_http_bytes = response.size() >= 5 && memcmp(response.data(), "HTTP/", 5) == 0;
    if (http_fps.empty() && !response.empty() && (!is_udp || is_http_bytes)) {
        HttpFingerprint fp = make_http_fingerprint(response, "final-response", final_ssl);
        if (!fp.title.empty())
            vlog::line(args.verbose, "fallback fingerprint title: " + fp.title, 1);
        http_fps.push_back(fp);
    }
    if (!is_udp && !response.empty()) {
        auto asset_candidates = extract_asset_paths(response);
        size_t followed = 0;
        for (const auto &cand : asset_candidates) {
             if (followed >= 4 || terminate_flag) break;
            HttpFingerprint afp = follow_http_asset(ip, args.port, cand,
                                                    final_ssl, read_to, args.verbose);
            ++followed;
            if (!afp.title.empty() || !afp.server.empty()) {
                vlog::line(args.verbose, "asset-follow " + cand +
                           " -> title='" + afp.title + "' server='" + afp.server + "'", 1);
                http_fps.push_back(afp);
            }
        }
    }

    if (!is_udp && !response.empty() && !terminate_flag)
        follow_spa_location(ip, args.port, final_ssl, read_to, args.verbose, http_fps);

        bool confirmed_websocket = false;
    for (const auto &fp : http_fps) {
        if (!is_udp && (fp.status_code == 101 || fp.status_code == 501)) {
            confirmed_websocket =
                confirm_websocket_upgrade(ip, args.port, final_ssl, read_to, args.verbose);
            break;
        }
    }
    if (!confirmed_websocket && !is_udp && !terminate_flag &&
        response.size() >= 5 && memcmp(response.data(), "HTTP/", 5) == 0 &&
        result.product.empty() && result.version.empty())
    {
        bool have_identity = false;
        for (const auto &fp : http_fps) if (fp_has_identity(fp)) { have_identity = true; break; }
        if (!have_identity)
            invalid_method_fallback(ip, args.port, final_ssl, read_to, args.verbose, http_fps);
    }

    {
        std::lock_guard<std::mutex> lk(g_stdout_mu);
        std::cout << std::left << std::setw(7) << target_port << ": ";
        const bool identified = print_result(result, method_label, http_fps, confirmed_websocket);
        if (!identified)
            print_unmatched_response(std::cout, response, args.port, proto_int, final_ssl,
                                     response_probe.empty() ? method_label : response_probe,
                                     udp_reply_port);
        std::cout.flush();
        record_tls_fault(ip, args.port);
        record_http_issue(ip, args.port, extract_status_code(response));
        record_tls_info(ip, args.port, http_fps);
    }
    return 0;
}
