#include "dns_enum.hpp"
#include "handler.hpp"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <cstring>
#include <cstdio>
#include <random>
#include <algorithm>
#include <fstream>
#include <sstream>
#include <regex>
#include <iostream>
#include <thread>
#include <iomanip>
#include <map>
#include <atomic>
#include <netdb.h>
#include <curl/curl.h>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>

using json = nlohmann::json;

extern std::atomic<bool> terminate_flag;

static inline bool dns_enum_interrupted() {
    return terminate_flag.load(std::memory_order_relaxed);
}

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
    const std::string magenta = "\033[35m";
}

namespace {

#pragma pack(push, 1)
struct DnsHdr {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
};
#pragma pack(pop)

void encode_name(const std::string& host, std::vector<uint8_t>& out) {
    size_t start = 0;
    std::string h = host;
    if (!h.empty() && h.back() == '.') h.pop_back();
    while (start < h.size()) {
        size_t dot = h.find('.', start);
        size_t len = (dot == std::string::npos) ? h.size() - start : dot - start;
        if (len > 63) len = 63;
        out.push_back(static_cast<uint8_t>(len));
        for (size_t i = 0; i < len; ++i) out.push_back(static_cast<uint8_t>(h[start + i]));
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    out.push_back(0);
}

std::vector<uint8_t> build_query(uint16_t txn_id, const std::string& host, DnsRRType qtype,
                                  bool edns0 = true) {
    std::vector<uint8_t> pkt;
    pkt.reserve(host.size() + 43);
    DnsHdr hdr{};
    hdr.id = htons(txn_id);
    hdr.flags = htons(0x0100);
    hdr.qdcount = htons(1);
    hdr.arcount = htons(edns0 ? 1 : 0);
    const auto* hp = reinterpret_cast<const uint8_t*>(&hdr);
    pkt.insert(pkt.end(), hp, hp + sizeof(hdr));
    encode_name(host, pkt);
    uint16_t qt = htons(static_cast<uint16_t>(qtype));
    uint16_t qc = htons(1);
    const auto* qtp = reinterpret_cast<const uint8_t*>(&qt);
    const auto* qcp = reinterpret_cast<const uint8_t*>(&qc);
    pkt.insert(pkt.end(), qtp, qtp + 2);
    pkt.insert(pkt.end(), qcp, qcp + 2);

    if (edns0) {
        pkt.push_back(0x00);
        uint16_t opt_type = htons(41);
        uint16_t udp_size = htons(4096);
        const auto* otp = reinterpret_cast<const uint8_t*>(&opt_type);
        const auto* usp = reinterpret_cast<const uint8_t*>(&udp_size);
        pkt.insert(pkt.end(), otp, otp + 2);
        pkt.insert(pkt.end(), usp, usp + 2);
        uint8_t ttl4[4] = {0, 0, 0, 0};
        pkt.insert(pkt.end(), ttl4, ttl4 + 4);
        uint16_t rdlen = 0;
        const auto* rdp = reinterpret_cast<const uint8_t*>(&rdlen);
        pkt.insert(pkt.end(), rdp, rdp + 2);
    }
    return pkt;
}

size_t skip_name(const uint8_t* buf, size_t len, size_t pos) {
    while (pos < len) {
        uint8_t b = buf[pos];
        if (b == 0) return pos + 1;
        if ((b & 0xC0) == 0xC0) return pos + 2;
        pos += 1 + b;
    }
    return pos;
}

size_t decode_name(const uint8_t* buf, size_t len, size_t pos, std::string& out) {
    out.clear();
    size_t original_pos = pos;
    bool jumped = false;
    size_t hops = 0;
    while (pos < len) {
        uint8_t b = buf[pos];
        if (b == 0) { pos += 1; break; }
        if ((b & 0xC0) == 0xC0) {
            if (pos + 1 >= len) return original_pos;
            size_t target = (static_cast<size_t>(b & 0x3F) << 8) | buf[pos + 1];
            if (!jumped) { original_pos = pos + 2; jumped = true; }
            pos = target;
            if (++hops > 128) return original_pos;
            continue;
        }
        size_t label_len = b;
        pos += 1;
        if (pos + label_len > len) return original_pos;
        if (!out.empty()) out.push_back('.');
        out.append(reinterpret_cast<const char*>(buf + pos), label_len);
        pos += label_len;
    }
    return jumped ? original_pos : pos;
}

std::string to_hex(const uint8_t* p, size_t n) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(digits[(p[i] >> 4) & 0xF]);
        out.push_back(digits[p[i] & 0xF]);
    }
    return out;
}

std::string sha256_hex28(const std::string& input) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    EVP_DigestUpdate(ctx, input.data(), input.size());
    EVP_DigestFinal_ex(ctx, digest, &digest_len);
    EVP_MD_CTX_free(ctx);
    return to_hex(digest, 28);
}

const std::vector<std::string>& builtin_email_locals() {
    static const std::vector<std::string> list = {
        "postmaster", "admin", "administrator", "webmaster", "info",
        "abuse", "support", "security", "contact", "hostmaster",
    };
    return list;
}

std::string render_rdata(const uint8_t* buf, size_t len, size_t rpos, uint16_t rtype, uint16_t rdlen) {
    switch (rtype) {
        case 1: {
            if (rdlen != 4) return "";
            char out[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, buf + rpos, out, sizeof(out));
            return out;
        }
        case 28: {
            if (rdlen != 16) return "";
            char out[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, buf + rpos, out, sizeof(out));
            return out;
        }
        case 2: case 5: case 12: {
            std::string name;
            decode_name(buf, len, rpos, name);
            return name;
        }
        case 15: {
            if (rdlen < 3) return "";
            uint16_t pref; memcpy(&pref, buf + rpos, 2); pref = ntohs(pref);
            std::string name;
            decode_name(buf, len, rpos + 2, name);
            return std::to_string(pref) + " " + name;
        }
        case 16: {
            std::string out;
            size_t p = rpos, end = rpos + rdlen;
            while (p < end && p < len) {
                uint8_t slen = buf[p++];
                if (p + slen > len) break;
                out.append(reinterpret_cast<const char*>(buf + p), slen);
                p += slen;
            }
            return out;
        }
        case 6: {
            std::string mname, rname;
            size_t p = decode_name(buf, len, rpos, mname);
            p = decode_name(buf, len, p, rname);
            if (p + 20 > len) return mname + " " + rname;
            uint32_t serial, refresh, retry, expire, minimum;
            memcpy(&serial, buf + p, 4);  serial  = ntohl(serial);  p += 4;
            memcpy(&refresh, buf + p, 4); refresh = ntohl(refresh); p += 4;
            memcpy(&retry, buf + p, 4);   retry   = ntohl(retry);   p += 4;
            memcpy(&expire, buf + p, 4);  expire  = ntohl(expire);  p += 4;
            memcpy(&minimum, buf + p, 4); minimum = ntohl(minimum);
            std::ostringstream ss;
            ss << mname << " " << rname << " " << serial << " " << refresh
               << " " << retry << " " << expire << " " << minimum;
            return ss.str();
        }
        case 33: {
            if (rdlen < 7) return "";
            uint16_t prio, weight, port;
            memcpy(&prio, buf + rpos, 2);   prio = ntohs(prio);
            memcpy(&weight, buf + rpos + 2, 2); weight = ntohs(weight);
            memcpy(&port, buf + rpos + 4, 2);   port = ntohs(port);
            std::string target;
            decode_name(buf, len, rpos + 6, target);
            std::ostringstream ss;
            ss << prio << " " << weight << " " << port << " " << target;
            return ss.str();
        }
        case 257: {
            if (rdlen < 2) return "";
            uint8_t flags = buf[rpos];
            uint8_t tag_len = buf[rpos + 1];
            if (2u + tag_len > rdlen) return "";
            std::string tag(reinterpret_cast<const char*>(buf + rpos + 2), tag_len);
            size_t val_off = rpos + 2 + tag_len;
            size_t val_len = rdlen - 2 - tag_len;
            std::string value(reinterpret_cast<const char*>(buf + val_off), val_len);
            std::ostringstream ss;
            ss << (int)flags << " " << tag << " \"" << value << "\"";
            return ss.str();
        }
        case 52: {
            if (rdlen < 3) return "";
            uint8_t usage = buf[rpos], sel = buf[rpos + 1], mtype = buf[rpos + 2];
            std::string data_hex = to_hex(buf + rpos + 3, rdlen - 3);
            std::ostringstream ss;
            ss << (int)usage << " " << (int)sel << " " << (int)mtype << " " << data_hex;
            return ss.str();
        }
        case 47: {
            std::string next;
            size_t p = decode_name(buf, len, rpos, next);
            size_t bitmap_len = (p < rpos + rdlen) ? (rpos + rdlen - p) : 0;
            return next + "  <bitmap " + std::to_string(bitmap_len) + "B>";
        }
        case 48:
            return "<dnskey present, " + std::to_string(rdlen) + "B>";
        case 43:
            return "<ds present, " + std::to_string(rdlen) + "B>";
        case 46:
            return "<rrsig present>";
            
        case 13: {
            size_t p = rpos, end = rpos + rdlen;
            std::string cpu, os;
            if (p < end) { uint8_t l = buf[p++]; if (p + l <= len) { cpu.assign((const char*)buf + p, l); p += l; } }
            if (p < end) { uint8_t l = buf[p++]; if (p + l <= len) { os.assign((const char*)buf + p, l); p += l; } }
            return "\"" + cpu + "\" \"" + os + "\"";
        }
        case 39: {
            std::string name;
            decode_name(buf, len, rpos, name);
            return name;
        }
        case 44: {
            if (rdlen < 2) return "";
            uint8_t algo = buf[rpos], fptype = buf[rpos + 1];
            std::string fp_hex = to_hex(buf + rpos + 2, rdlen - 2);
            std::ostringstream ss;
            ss << (int)algo << " " << (int)fptype << " " << fp_hex;
            return ss.str();
        }
        case 51:
            return "<nsec3param present, " + std::to_string(rdlen) + "B>";
        case 59:
            return "<cds present, " + std::to_string(rdlen) + "B>";
        case 60:
            return "<cdnskey present, " + std::to_string(rdlen) + "B>";
        case 61:
            return "<openpgpkey present, " + std::to_string(rdlen) + "B>";
        case 53:
            return "<smimea present, " + std::to_string(rdlen) + "B>";
        case 64:
        case 65: {
            if (rdlen < 2) return "";
            uint16_t prio; memcpy(&prio, buf + rpos, 2); prio = ntohs(prio);
            std::string target;
            size_t p = decode_name(buf, len, rpos + 2, target);
            size_t param_len = (p < rpos + rdlen) ? (rpos + rdlen - p) : 0;
            std::ostringstream ss;
            ss << prio << " " << (target.empty() ? "." : target) << "  <params " << param_len << "B>";
            return ss.str();
        }
        default:
            return "<type " + std::to_string(rtype) + ", " + std::to_string(rdlen) + "B>";
    }
}

void parse_message(const uint8_t* buf, size_t len, std::vector<DnsRecord>& out,
                    const std::string& source_tag, bool include_authority = false) {
    if (len < sizeof(DnsHdr)) return;
    DnsHdr hdr{};
    memcpy(&hdr, buf, sizeof(hdr));
    uint16_t qd = ntohs(hdr.qdcount);
    uint16_t an = ntohs(hdr.ancount);
    uint16_t ns = ntohs(hdr.nscount);

    size_t pos = sizeof(DnsHdr);
    for (uint16_t i = 0; i < qd; ++i) {
        pos = skip_name(buf, len, pos);
        pos += 4;
        if (pos > len) return;
    }

    uint16_t total = an + (include_authority ? ns : 0);
    uint16_t seen_an = 0;
    for (uint16_t i = 0; i < an + ns; ++i) {
        if (i >= an && !include_authority) break;
        std::string owner;
        pos = decode_name(buf, len, pos, owner);
        if (pos + 10 > len) return;
        uint16_t rtype, rclass, rdlen;
        uint32_t ttl;
        memcpy(&rtype, buf + pos, 2);  rtype = ntohs(rtype);  pos += 2;
        memcpy(&rclass, buf + pos, 2); rclass = ntohs(rclass); pos += 2;
        memcpy(&ttl, buf + pos, 4);    ttl = ntohl(ttl);       pos += 4;
        memcpy(&rdlen, buf + pos, 2);  rdlen = ntohs(rdlen);   pos += 2;
        if (pos + rdlen > len) return;

        if (rclass == 1) {
            DnsRecord rec;
            rec.type = static_cast<DnsRRType>(rtype);
            rec.name = owner;
            rec.ttl = ttl;
            rec.value = render_rdata(buf, len, pos, rtype, rdlen);
            rec.source = source_tag;
            out.push_back(std::move(rec));
        }
        pos += rdlen;
        if (i < an) ++seen_an;
    }
    (void)total; (void)seen_an;
}

int make_udp_socket(int family) {
    int fd = socket(family, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    return fd;
}

bool send_to_server(int fd, int family, const std::string& server,
                     const std::vector<uint8_t>& pkt, uint16_t port = 53) {
    sockaddr_storage ss{};
    socklen_t slen;
    if (family == AF_INET) {
        auto* a = reinterpret_cast<sockaddr_in*>(&ss);
        a->sin_family = AF_INET;
        a->sin_port = htons(port);
        if (inet_pton(AF_INET, server.c_str(), &a->sin_addr) != 1) return false;
        slen = sizeof(*a);
    } else {
        auto* a = reinterpret_cast<sockaddr_in6*>(&ss);
        a->sin6_family = AF_INET6;
        a->sin6_port = htons(port);
        if (inet_pton(AF_INET6, server.c_str(), &a->sin6_addr) != 1) return false;
        slen = sizeof(*a);
    }
    return sendto(fd, pkt.data(), pkt.size(), 0, reinterpret_cast<sockaddr*>(&ss), slen) >= 0;
}

int family_of(const std::string& ip) {
    struct in_addr a4; struct in6_addr a6;
    if (inet_pton(AF_INET, ip.c_str(), &a4) == 1) return AF_INET;
    if (inet_pton(AF_INET6, ip.c_str(), &a6) == 1) return AF_INET6;
    return -1;
}

std::vector<std::string> system_resolvers() {
    std::vector<std::string> out;
    std::ifstream f("/etc/resolv.conf");
    std::string line;
    while (f && std::getline(f, line)) {
        if (line.rfind("nameserver", 0) == 0) {
            std::istringstream ss(line);
            std::string tok, ip;
            ss >> tok >> ip;
            if (!ip.empty()) out.push_back(ip);
        }
    }
    if (out.empty()) { out.push_back("1.1.1.1"); out.push_back("8.8.8.8"); }
    return out;
}

std::vector<std::string> active_server_list() {
    if (!g_dns_servers.empty()) return g_dns_servers;
    return system_resolvers();
}

bool fill_sockaddr(int fam, const std::string& ip, uint16_t port,
                    sockaddr_storage& ss, socklen_t& slen) {
    std::memset(&ss, 0, sizeof(ss));
    if (fam == AF_INET) {
        auto* a = reinterpret_cast<sockaddr_in*>(&ss);
        a->sin_family = AF_INET;
        a->sin_port = htons(port);
        if (inet_pton(AF_INET, ip.c_str(), &a->sin_addr) != 1) return false;
        slen = sizeof(*a);
    } else if (fam == AF_INET6) {
        auto* a = reinterpret_cast<sockaddr_in6*>(&ss);
        a->sin6_family = AF_INET6;
        a->sin6_port = htons(port);
        if (inet_pton(AF_INET6, ip.c_str(), &a->sin6_addr) != 1) return false;
        slen = sizeof(*a);
    } else {
        return false;
    }
    return true;
}

bool wait_fd(int fd, short events, std::chrono::steady_clock::time_point deadline) {
    for (;;) {
        if (dns_enum_interrupted()) return false;
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        long long left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count() + 1;
        pollfd p{fd, events, 0};
        int pr = poll(&p, 1, static_cast<int>(std::min<long long>(left, 250)));
        if (pr < 0) { if (errno == EINTR) continue; return false; }
        if (pr > 0) return true;
    }
}

bool tcp_read_full(int fd, uint8_t* dst, size_t n, std::chrono::steady_clock::time_point deadline) {
    size_t got = 0;
    while (got < n) {
        if (!wait_fd(fd, POLLIN, deadline)) return false;
        ssize_t r = recv(fd, dst + got, n - got, 0);
        if (r > 0) { got += static_cast<size_t>(r); continue; }
        if (r == 0) return false;
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
        return false;
    }
    return true;
}

int tcp_connect_timeout(int fam, const std::string& ip, uint16_t port, int timeout_ms) {
    sockaddr_storage ss{};
    socklen_t slen = 0;
    if (!fill_sockaddr(fam, ip, port, ss, slen)) return -1;
    int fd = socket(fam, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    int rc = connect(fd, reinterpret_cast<sockaddr*>(&ss), slen);
    if (rc < 0) {
        if (errno != EINPROGRESS) { close(fd); return -1; }
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        if (!wait_fd(fd, POLLOUT, deadline)) { close(fd); return -1; }
        int soerr = 0; socklen_t soerrlen = sizeof(soerr);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &soerrlen) != 0 || soerr != 0) { close(fd); return -1; }
    }
    return fd;
}

bool tcp_dns_exchange(int fam, const std::string& server, const std::vector<uint8_t>& query,
                       int timeout_ms, std::vector<uint8_t>& reply) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    int fd = tcp_connect_timeout(fam, server, 53, timeout_ms);
    if (fd < 0) return false;

    bool ok = false;
    do {
        std::vector<uint8_t> framed;
        framed.reserve(query.size() + 2);
        framed.push_back(static_cast<uint8_t>((query.size() >> 8) & 0xFF));
        framed.push_back(static_cast<uint8_t>(query.size() & 0xFF));
        framed.insert(framed.end(), query.begin(), query.end());

        size_t sent = 0;
        bool send_ok = true;
        while (sent < framed.size()) {
            ssize_t w = send(fd, framed.data() + sent, framed.size() - sent, MSG_NOSIGNAL);
            if (w > 0) { sent += static_cast<size_t>(w); continue; }
            if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                if (!wait_fd(fd, POLLOUT, deadline)) { send_ok = false; break; }
                continue;
            }
            send_ok = false;
            break;
        }
        if (!send_ok) break;

        uint8_t lenbuf[2];
        if (!tcp_read_full(fd, lenbuf, 2, deadline)) break;
        size_t rlen = (static_cast<size_t>(lenbuf[0]) << 8) | lenbuf[1];
        if (rlen == 0) break;
        reply.assign(rlen, 0);
        if (!tcp_read_full(fd, reply.data(), rlen, deadline)) break;
        ok = true;
    } while (false);

    close(fd);
    return ok;
}

} 

bool dns_query_generic(const std::string& qname, DnsRRType qtype,
                        const std::vector<std::string>& servers,
                        int timeout_ms, int retries,
                        std::vector<DnsRecord>& out_records,
                        std::string* used_server) {
    if (servers.empty() || dns_enum_interrupted()) return false;
    std::mt19937 rng(std::random_device{}());

    for (int attempt = 0; attempt <= retries; ++attempt) {
        if (dns_enum_interrupted()) return false;
        for (const auto& srv : servers) {
            if (dns_enum_interrupted()) return false;
            int fam = family_of(srv);
            if (fam < 0) continue;
            int fd = make_udp_socket(fam);
            if (fd < 0) continue;

            uint16_t txn = static_cast<uint16_t>(rng());
            auto pkt = build_query(txn, qname, qtype, true);
            if (!send_to_server(fd, fam, srv, pkt)) { close(fd); continue; }

            pollfd pfd{fd, POLLIN, 0};
            int pr = poll(&pfd, 1, timeout_ms);
            if (pr <= 0) { close(fd); continue; }

            uint8_t buf[4096];
            ssize_t n = recv(fd, buf, sizeof(buf), 0);
            close(fd);
            if (n < static_cast<ssize_t>(sizeof(DnsHdr))) continue;

            DnsHdr hdr{};
            memcpy(&hdr, buf, sizeof(hdr));
            if (ntohs(hdr.id) != txn) continue;
            bool truncated = (ntohs(hdr.flags) & 0x0200) != 0;

            std::vector<DnsRecord> recs;
            parse_message(buf, static_cast<size_t>(n), recs, "active:" + srv);

            if (truncated) {
                std::vector<uint8_t> tcp_reply;
                if (tcp_dns_exchange(fam, srv, pkt, timeout_ms, tcp_reply)) {
                    std::vector<DnsRecord> full;
                    parse_message(tcp_reply.data(), tcp_reply.size(), full, "active-tcp:" + srv);
                    recs = std::move(full);
                }
            }

            if (!recs.empty() || (ntohs(hdr.flags) & 0x000F) == 3) {
                out_records = std::move(recs);
                if (used_server) *used_server = srv;
                return true;
            }
        }
    }
    return false;
}

std::vector<AsyncDnsResult> dns_query_batch(const std::vector<AsyncDnsJob>& jobs,
                                             const std::vector<std::string>& servers,
                                             int timeout_ms, int concurrency,
                                             bool use_edns0) {
    using clock = std::chrono::steady_clock;
    std::vector<AsyncDnsResult> out;
    if (servers.empty() || jobs.empty()) return out;
    if (concurrency < 1) concurrency = 1;
    if (timeout_ms < 1) timeout_ms = 1;
    out.reserve(jobs.size());
    const auto per_job_timeout = std::chrono::milliseconds(timeout_ms);

    struct InFlight {
        int fd;
        int family;
        size_t job_idx;
        uint16_t txn;
        std::string server;
        std::vector<uint8_t> raw_query;
        clock::time_point deadline;
    };
    std::unordered_map<int, std::vector<int>> free_sockets;
    int total_open = 0;
    std::vector<InFlight> inflight;
    inflight.reserve(static_cast<size_t>(concurrency));

    auto drain_socket = [](int fd) {
        uint8_t junk[4096];
        while (recv(fd, junk, sizeof(junk), 0) >= 0) {}
    };
    auto acquire_socket = [&](int fam) -> int {
        auto it = free_sockets.find(fam);
        if (it != free_sockets.end() && !it->second.empty()) {
            int fd = it->second.back();
            it->second.pop_back();
            drain_socket(fd);
            return fd;
        }
        if (total_open >= concurrency) return -1;
        int fd = make_udp_socket(fam);
        if (fd >= 0) ++total_open;
        return fd;
    };
    auto release_socket = [&](int fam, int fd) { free_sockets[fam].push_back(fd); };
    auto discard_socket = [&](int fd) { close(fd); --total_open; };

    size_t next_job = 0;
    std::mt19937 rng(std::random_device{}());
    size_t server_rr = 0;
    out.resize(jobs.size());
    for (size_t i = 0; i < jobs.size(); ++i) {
        out[i].tag = jobs[i].tag;
        out[i].qname = jobs[i].qname;
        out[i].qtype = jobs[i].qtype;
    }

    auto launch_one = [&]() -> bool {
        while (next_job < jobs.size()) {
            size_t idx = next_job++;
            const auto& job = jobs[idx];
            size_t start = server_rr++;
            for (size_t attempt = 0; attempt < servers.size(); ++attempt) {
                const auto& srv = servers[(start + attempt) % servers.size()];
                int fam = family_of(srv);
                if (fam < 0) continue;
                int fd = acquire_socket(fam);
                if (fd < 0) {
                    if (inflight.empty()) continue;
                    --next_job;
                    return false;
                }
                uint16_t txn = static_cast<uint16_t>(rng());
                auto pkt = build_query(txn, job.qname, job.qtype, use_edns0);
                if (!send_to_server(fd, fam, srv, pkt)) { release_socket(fam, fd); continue; }
                inflight.push_back({fd, fam, idx, txn, srv, std::move(pkt), clock::now() + per_job_timeout});
                return true;
            }
        }
        return false;
    };

    while (static_cast<int>(inflight.size()) < concurrency && !dns_enum_interrupted() && launch_one()) {}

    enum : uint8_t { Pending = 0, Completed = 1, Failed = 2 };

    while (!inflight.empty() && !dns_enum_interrupted()) {
        std::vector<pollfd> pfds;
        pfds.reserve(inflight.size());
        auto nearest = inflight.front().deadline;
        for (auto& f : inflight) {
            pfds.push_back({f.fd, POLLIN, 0});
            if (f.deadline < nearest) nearest = f.deadline;
        }
        long long wait_ms = std::chrono::duration_cast<std::chrono::milliseconds>(nearest - clock::now()).count();
        if (wait_ms < 0) wait_ms = 0;
        if (wait_ms > 250) wait_ms = 250;
        int pr = poll(pfds.data(), pfds.size(), static_cast<int>(wait_ms));
        if (pr < 0) {
            if (errno != EINTR) break;
            pr = 0;
        }

        std::vector<uint8_t> state(inflight.size(), Pending);
        std::vector<size_t> needs_tcp;

        if (pr > 0) {
            for (size_t i = 0; i < pfds.size(); ++i) {
                if (!(pfds[i].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL))) continue;
                auto& f = inflight[i];
                for (;;) {
                    uint8_t buf[4096];
                    ssize_t n = recv(f.fd, buf, sizeof(buf), 0);
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        if (errno != EAGAIN && errno != EWOULDBLOCK) state[i] = Failed;
                        break;
                    }
                    if (n < static_cast<ssize_t>(sizeof(DnsHdr))) continue;
                    DnsHdr hdr{};
                    memcpy(&hdr, buf, sizeof(hdr));
                    if (ntohs(hdr.id) != f.txn) continue;

                    bool truncated = (ntohs(hdr.flags) & 0x0200) != 0;
                    size_t idx = f.job_idx;
                    std::vector<DnsRecord> recs;
                    parse_message(buf, static_cast<size_t>(n), recs, "active:" + f.server);
                    bool nxdomain = (ntohs(hdr.flags) & 0x000F) == 3;
                    if (truncated && !recs.empty()) {
                        needs_tcp.push_back(i);
                    }
                    if (!recs.empty() || nxdomain) {
                        out[idx].records = std::move(recs);
                        out[idx].answered = true;
                    }
                    state[i] = Completed;
                    break;
                }
            }
        }

        for (size_t i : needs_tcp) {
            auto& f = inflight[i];
            auto t_start = clock::now();
            std::vector<uint8_t> tcp_reply;
            if (tcp_dns_exchange(f.family, f.server, f.raw_query, timeout_ms, tcp_reply)) {
                std::vector<DnsRecord> recs;
                parse_message(tcp_reply.data(), tcp_reply.size(), recs, "active-tcp:" + f.server);
                if (!recs.empty()) out[f.job_idx].records = std::move(recs);
            }
            auto stalled = clock::now() - t_start;
            for (size_t k = 0; k < inflight.size(); ++k)
                if (state[k] == Pending) inflight[k].deadline += stalled;
        }

        auto now = clock::now();
        for (size_t i = 0; i < inflight.size(); ++i)
            if (state[i] == Pending && inflight[i].deadline <= now) state[i] = Failed;

        for (size_t k = inflight.size(); k-- > 0;) {
            if (state[k] == Pending) continue;
            if (state[k] == Completed) release_socket(inflight[k].family, inflight[k].fd);
            else                       discard_socket(inflight[k].fd);
            inflight.erase(inflight.begin() + static_cast<std::ptrdiff_t>(k));
        }
        while (static_cast<int>(inflight.size()) < concurrency && !dns_enum_interrupted() && launch_one()) {}
    }

    for (auto& f : inflight) close(f.fd);
    inflight.clear();

    for (auto& [fam, fds] : free_sockets) for (int fd : fds) close(fd);
    return out;
}

namespace {

ZoneTransferAttempt try_axfr(const std::string& domain, const std::string& ns_host,
                              const std::string& ns_ip, int timeout_ms,
                              std::vector<DnsRecord>& out_records) {
    ZoneTransferAttempt att;
    att.ns_host = ns_host;
    att.ns_ip = ns_ip;

    int fam = family_of(ns_ip);
    if (fam < 0) { att.error = "unresolvable NS"; return att; }

    int fd = socket(fam, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) { att.error = "socket() failed"; return att; }

    sockaddr_storage ss{}; socklen_t slen;
    if (fam == AF_INET) {
        auto* a = reinterpret_cast<sockaddr_in*>(&ss);
        a->sin_family = AF_INET; a->sin_port = htons(53);
        inet_pton(AF_INET, ns_ip.c_str(), &a->sin_addr);
        slen = sizeof(*a);
    } else {
        auto* a = reinterpret_cast<sockaddr_in6*>(&ss);
        a->sin6_family = AF_INET6; a->sin6_port = htons(53);
        inet_pton(AF_INET6, ns_ip.c_str(), &a->sin6_addr);
        slen = sizeof(*a);
    }

    int rc = connect(fd, reinterpret_cast<sockaddr*>(&ss), slen);
    if (rc < 0 && errno != EINPROGRESS) { close(fd); att.error = "connect failed"; return att; }
    pollfd wfd{fd, POLLOUT, 0};
    if (poll(&wfd, 1, timeout_ms) <= 0) { close(fd); att.error = "connect timeout"; return att; }
    int soerr = 0; socklen_t soerrlen = sizeof(soerr);
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &soerrlen);
    if (soerr != 0) { close(fd); att.error = "connect refused/error"; return att; }

    uint16_t txn = static_cast<uint16_t>(std::random_device{}());
    auto pkt = build_query(txn, domain, DnsRRType::AXFR, false);
    uint16_t plen = htons(static_cast<uint16_t>(pkt.size()));
    std::vector<uint8_t> framed;
    framed.insert(framed.end(), reinterpret_cast<uint8_t*>(&plen), reinterpret_cast<uint8_t*>(&plen) + 2);
    framed.insert(framed.end(), pkt.begin(), pkt.end());
    if (send(fd, framed.data(), framed.size(), 0) < 0) { close(fd); att.error = "send failed"; return att; }

    size_t soa_seen = 0;
    constexpr size_t kAxfrMaxRecords = 200000;
    bool capped = false;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms * 3);
    while (std::chrono::steady_clock::now() < deadline) {
        if (dns_enum_interrupted()) break;
        pollfd pfd{fd, POLLIN, 0};
        int remaining_ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count());
        if (remaining_ms <= 0) break;
        int pr = poll(&pfd, 1, remaining_ms);
        if (pr <= 0) break;

        uint8_t lenbuf[2];
        if (!tcp_read_full(fd, lenbuf, 2, deadline)) break;
        uint16_t rlen = static_cast<uint16_t>((lenbuf[0] << 8) | lenbuf[1]);
        if (rlen == 0) break;
        std::vector<uint8_t> rbuf(rlen);
        if (!tcp_read_full(fd, rbuf.data(), rlen, deadline)) break;

        std::vector<DnsRecord> recs;
        parse_message(rbuf.data(), rbuf.size(), recs, "axfr:" + ns_host);
        if (recs.empty()) break;
        for (auto& r : recs) {
            if (r.type == DnsRRType::SOA) ++soa_seen;
            if (out_records.size() >= kAxfrMaxRecords) { capped = true; break; }
            out_records.push_back(std::move(r));
        }
        att.succeeded = true;
        if (capped) { att.error = "record cap reached; zone truncated"; break; }
        if (soa_seen >= 2) break;
    }
    close(fd);

    if (att.succeeded) {
        att.records_pulled = out_records.size();
    } else if (att.error.empty()) {
        att.error = "refused or empty zone";
    }
    return att;
}

}

namespace {

const std::vector<std::string>& builtin_subdomain_wordlist() {
    static const std::vector<std::string> list = {
        "www","mail","ftp","localhost","webmail","smtp","pop","ns1","ns2","ns3","ns4",
        "webdisk","autodiscover","autoconfig","m","imap","test","ns","blog","pop3","dev",
        "www2","admin","forum","news","vpn","ns5","mail2","new","mysql","old","www1",
        "beta","dns","dns1","dns2","staging","shop","sql","secure","demo","cp","calendar",
        "wiki","web","media","email","images","img","static","cdn","api","api-dev","api-staging",
        "app","apps","mobile","gateway","gw","portal","auth","sso","login","id","idp",
        "dashboard","console","status","status-page","monitor","monitoring","grafana","kibana",
        "prometheus","jenkins","ci","git","gitlab","github","svn","repo","docker","registry",
        "k8s","kube","kubernetes","internal","intranet","corp","extranet","partner","partners",
        "vpn1","vpn2","remote","office","proxy","cache","backup","backups","db","db1","db2",
        "redis","elastic","es","search","files","file","upload","uploads","download","downloads",
        "assets","cdn1","cdn2","edge","origin","direct","legacy","archive","docs","support",
        "help","kb","tickets","chat","irc","voip","sip","meet","zoom","stream","video","tv",
        "ns0","mx","mx1","mx2","smtp1","smtp2","relay","alerts","exchange","owa","lync","skype",
        "sharepoint","confluence","jira","bugzilla","wordpress","cms","preprod","pre-prod",
        "sandbox","uat","qa","test1","test2","dev1","dev2","local","lab","labs","research",
    };
    return list;
}

std::vector<std::string> mutate_label(const std::string& label) {
    static const std::vector<std::string> env_prefixes = {"dev-", "stage-", "staging-", "uat-", "qa-", "test-", "int-"};
    static const std::vector<std::string> env_suffixes = {"-dev", "-stage", "-staging", "-uat", "-qa", "-test", "-int", "-old", "-new", "-bak"};
    std::vector<std::string> out;
    for (auto& p : env_prefixes) out.push_back(p + label);
    for (auto& s : env_suffixes) out.push_back(label + s);
    for (int i = 1; i <= 3; ++i) out.push_back(label + std::to_string(i));
    return out;
}

} 

namespace {

const std::vector<std::string>& builtin_dkim_selectors() {
    static const std::vector<std::string> list = {
        "default","dkim","mail","smtp","s1","s2","s3","s4",
        "k1","k2","key1","key2","dkim1","dkim2","dkim01","dkim02","google","googleapps",
        "selector1","selector2",
        "google2","google3",
        "k1","mandrill","mte1","mte2",
        "sendgrid","s1sendgrid","s2sendgrid","em1","em2","em3","em4","em5","em6","em7","em8","em9","em10",
        "amazonses",
        "mg","mailo","k1mailgun","krs",
        "mailjet","mailjet1","mailjet2",
        "zoho","zmail",
        "pm","20161025",
        "protonmail","protonmail2","protonmail3",
        "fm1","fm2","fm3",
        "everlytickey1","everlytickey2",
        "hs1","hs2",
        "dkim-klaviyo","kl","kl2","kl3",
        "scph0220","scph0119","scph0221",
        "salesforce","et","exacttarget",
        "mkto","m1",
        "mimecast","mimecast1","mimecast2",
        "cm","icontact","aweber","activecampaign","getresponse",
        "zendesk1","zendesk2","freshdesk","intercom",
        "litmus","cctld",
        "braze","iterable","customerio",
    };
    return list;
}

const std::vector<std::string>& builtin_srv_services() {
    static const std::vector<std::string> list = {
        "_ldap._tcp", "_ldap._tcp.dc._msdcs", "_kerberos._tcp", "_kerberos._udp",
        "_kerberos-master._tcp", "_kpasswd._tcp", "_kpasswd._udp", "_gc._tcp", "_autodiscover._tcp",
        "_submission._tcp", "_submissions._tcp", "_imap._tcp", "_imaps._tcp",
        "_pop3._tcp", "_pop3s._tcp", "_smtps._tcp",
        "_sip._tcp", "_sip._udp", "_sips._tcp", "_stun._udp", "_stuns._tcp",
        "_turn._udp", "_turns._tcp", "_xmpp-client._tcp", "_xmpp-server._tcp",
        "_jabber._tcp", "_matrix._tcp", "_matrix-fed._tcp",
        "_caldav._tcp", "_caldavs._tcp", "_carddav._tcp", "_carddavs._tcp",
        "_ftp._tcp", "_ftps._tcp", "_nfs._tcp", "_rsync._tcp", "_smb._tcp", "_afpovertcp._tcp",
        "_consul._tcp", "_etcd-client._tcp", "_etcd-server._tcp", "_puppet._tcp",
        "_mongodb._tcp", "_elasticsearch._tcp", "_couchdb._tcp",
        "_minecraft._tcp", "_teamspeak._udp", "_wss._tcp",
    };
    return list;
}

std::string first_txt(const std::vector<DnsRecord>& recs) {
    for (const auto& r : recs) if (r.type == DnsRRType::TXT) return r.value;
    return "";
}

} 

bool http_get(const std::string& url, std::string& out, long timeout_ms, long* http_code);
bool http_get_any_status(const std::string& url, std::string& out, long timeout_ms, long* http_code);

namespace {

std::vector<AsyncDnsResult> batch_with_retry(const std::vector<AsyncDnsJob>& jobs,
                                              const std::vector<std::string>& servers,
                                              int timeout_ms, int retries, int concurrency,
                                              bool use_edns0) {
    auto results = dns_query_batch(jobs, servers, timeout_ms, concurrency, use_edns0);
    for (int attempt = 0; attempt < retries; ++attempt) {
        std::vector<AsyncDnsJob> leftover;
        std::vector<size_t> leftover_idx;
        for (size_t i = 0; i < results.size(); ++i) {
            if (!results[i].answered) {
                leftover.push_back(jobs[i]);
                leftover_idx.push_back(i);
            }
        }
        if (leftover.empty()) break;
        auto retry_results = dns_query_batch(leftover, servers, timeout_ms, concurrency, use_edns0);
        for (size_t i = 0; i < retry_results.size(); ++i)
            if (retry_results[i].answered) results[leftover_idx[i]] = std::move(retry_results[i]);
    }
    return results;
}

void collect_email_security_batched(const std::string& domain, const std::vector<std::string>& servers,
                                     int timeout_ms, int retries, int concurrency,
                                     const std::vector<std::string>& extra_selectors,
                                     bool use_edns0, EmailSecurityPosture& out) {
    std::vector<AsyncDnsJob> jobs = {
        {domain, DnsRRType::TXT, "spf"},
        {"_dmarc." + domain, DnsRRType::TXT, "dmarc"},
        {"default._bimi." + domain, DnsRRType::TXT, "bimi"},
        {"_mta-sts." + domain, DnsRRType::TXT, "mtasts"},
        {"_smtp._tls." + domain, DnsRRType::TXT, "tlsrpt"},
        {domain, DnsRRType::MX, "mx"},
    };
    std::vector<std::string> selectors = builtin_dkim_selectors();
    selectors.insert(selectors.end(), extra_selectors.begin(), extra_selectors.end());
    for (auto& sel : selectors) jobs.push_back({sel + "._domainkey." + domain, DnsRRType::TXT, "dkim:" + sel});

    auto results = batch_with_retry(jobs, servers, timeout_ms, retries, concurrency, use_edns0);
    for (auto& r : results) {
        if (!r.answered) continue;
        if (r.tag == "spf") {
            for (auto& rec : r.records)
                if (rec.type == DnsRRType::TXT && rec.value.rfind("v=spf1", 0) == 0) {
                    out.has_spf = true; out.spf_record = rec.value; break;
                }
        } else if (r.tag == "dmarc") {
            std::string v = first_txt(r.records);
            if (!v.empty()) { out.has_dmarc = true; out.dmarc_record = v; }
        } else if (r.tag == "bimi") {
            std::string v = first_txt(r.records);
            if (!v.empty()) { out.has_bimi = true; out.bimi_record = v; }
        } else if (r.tag == "mtasts") {
            std::string v = first_txt(r.records);
            if (!v.empty()) { out.has_mta_sts_dns = true; out.mta_sts_dns_record = v; }
        } else if (r.tag == "tlsrpt") {
            std::string v = first_txt(r.records);
            if (!v.empty()) { out.has_tls_rpt = true; out.tls_rpt_record = v; }
        } else if (r.tag == "mx") {
            for (auto& rec : r.records) if (rec.type == DnsRRType::MX) out.mx_hosts.push_back(rec.value);
        } else if (r.tag.rfind("dkim:", 0) == 0) {
            std::string v = first_txt(r.records);
            if (!v.empty() && v.find("v=DKIM1") != std::string::npos)
                out.dkim_selectors_found.emplace_back(r.tag.substr(5), v);
        }
    }
}

void collect_dnssec_batched(const std::string& domain, const std::vector<std::string>& servers,
                             int timeout_ms, int retries, int concurrency, bool use_edns0,
                             DnssecPosture& out) {
    std::vector<AsyncDnsJob> jobs = {
        {domain, DnsRRType::DNSKEY, "dnskey"},
        {domain, DnsRRType::RRSIG, "rrsig"},
        {domain, DnsRRType::DS, "ds"},
        {domain, DnsRRType::NSEC3PARAM, "nsec3param"},
        {domain, DnsRRType::CDS, "cds"},
        {domain, DnsRRType::CDNSKEY, "cdnskey"},
    };
    auto results = batch_with_retry(jobs, servers, timeout_ms, retries, concurrency, use_edns0);
    for (auto& r : results) {
        if (!r.answered) continue;
        if (r.tag == "dnskey") {
            for (auto& rec : r.records) if (rec.type == DnsRRType::DNSKEY) { out.dnskey_present = true; ++out.dnskey_count; }
        } else if (r.tag == "rrsig") {
            for (auto& rec : r.records) if (rec.type == DnsRRType::RRSIG) { out.rrsig_seen = true; break; }
        } else if (r.tag == "ds") {
            for (auto& rec : r.records) if (rec.type == DnsRRType::DS) { out.ds_present_at_parent = true; break; }
        } else if (r.tag == "nsec3param") {
            for (auto& rec : r.records) if (rec.type == DnsRRType::NSEC3PARAM) { out.nsec3param_present = true; break; }
        } else if (r.tag == "cds") {
            for (auto& rec : r.records) if (rec.type == DnsRRType::CDS) { out.cds_present = true; break; }
        } else if (r.tag == "cdnskey") {
            for (auto& rec : r.records) if (rec.type == DnsRRType::CDNSKEY) { out.cdnskey_present = true; break; }
        }
    }
}

void collect_srv_batched(const std::string& domain, const std::vector<std::string>& servers,
                          int timeout_ms, int retries, int concurrency, bool use_edns0,
                          std::vector<SrvFinding>& out) {
    std::vector<AsyncDnsJob> jobs;
    for (auto& svc : builtin_srv_services())
        jobs.push_back({svc + "." + domain, DnsRRType::SRV, svc});
    auto results = batch_with_retry(jobs, servers, timeout_ms, retries, concurrency, use_edns0);
    for (auto& r : results) {
        if (!r.answered) continue;
        for (auto& rec : r.records) {
            if (rec.type != DnsRRType::SRV) continue;
            std::istringstream ss(rec.value);
            SrvFinding f;
            int prio = 0, weight = 0, port = 0;
            if (ss >> prio >> weight >> port >> f.target) {
                f.service = r.tag;
                f.priority = static_cast<uint16_t>(prio);
                f.weight = static_cast<uint16_t>(weight);
                f.port = static_cast<uint16_t>(port);
                out.push_back(std::move(f));
            }
        }
    }
}

void collect_tlsa_batched(const std::string& domain, const std::vector<int>& ports,
                           const std::vector<std::string>& servers,
                           int timeout_ms, int retries, int concurrency, bool use_edns0,
                           std::vector<TlsaFinding>& out) {
    std::vector<AsyncDnsJob> jobs;
    for (int port : ports) {
        std::string svc = "_" + std::to_string(port) + "._tcp";
        jobs.push_back({svc + "." + domain, DnsRRType::TLSA, svc});
    }
    auto results = batch_with_retry(jobs, servers, timeout_ms, retries, concurrency, use_edns0);
    for (auto& r : results) {
        if (!r.answered) continue;
        for (auto& rec : r.records) {
            if (rec.type != DnsRRType::TLSA) continue;
            std::istringstream ss(rec.value);
            TlsaFinding f;
            int usage = 0, sel = 0, mtype = 0;
            if (ss >> usage >> sel >> mtype >> f.data_hex) {
                f.service = r.tag;
                f.cert_usage = static_cast<uint8_t>(usage);
                f.selector = static_cast<uint8_t>(sel);
                f.matching_type = static_cast<uint8_t>(mtype);
                out.push_back(std::move(f));
            }
        }
    }
}

void collect_sshfp_batched(const std::string& domain, const std::vector<std::string>& servers,
                            int timeout_ms, int retries, int concurrency, bool use_edns0,
                            std::vector<SshfpFinding>& out) {
    std::vector<AsyncDnsJob> jobs = {{domain, DnsRRType::SSHFP, "sshfp"}};
    auto results = batch_with_retry(jobs, servers, timeout_ms, retries, concurrency, use_edns0);
    for (auto& r : results) {
        if (!r.answered) continue;
        for (auto& rec : r.records) {
            if (rec.type != DnsRRType::SSHFP) continue;
            std::istringstream ss(rec.value);
            SshfpFinding f;
            int algo = 0, fptype = 0;
            if (ss >> algo >> fptype >> f.fingerprint_hex) {
                f.algorithm = static_cast<uint8_t>(algo);
                f.fp_type = static_cast<uint8_t>(fptype);
                out.push_back(std::move(f));
            }
        }
    }
}

void collect_email_crypto_batched(const std::string& domain, const std::vector<std::string>& locals,
                                   const std::vector<std::string>& servers,
                                   int timeout_ms, int retries, int concurrency, bool use_edns0,
                                   std::vector<DnsRecord>& out_records) {
    std::vector<AsyncDnsJob> jobs;
    for (auto& local : locals) {
        std::string hash = sha256_hex28(local);
        jobs.push_back({hash + "._openpgpkey." + domain, DnsRRType::OPENPGPKEY, "openpgpkey:" + local});
        jobs.push_back({hash + "._smimecert." + domain, DnsRRType::SMIMEA, "smimea:" + local});
    }
    auto results = batch_with_retry(jobs, servers, timeout_ms, retries, concurrency, use_edns0);
    for (auto& r : results) {
        if (!r.answered) continue;
        for (auto& rec : r.records) {
            if (rec.type != DnsRRType::OPENPGPKEY && rec.type != DnsRRType::SMIMEA) continue;
            DnsRecord tagged = rec;
            tagged.source = "active:" + r.tag;
            out_records.push_back(std::move(tagged));
        }
    }
}

NsecWalkResult run_nsec_walk(const std::string& domain, const std::vector<std::string>& servers,
                              int timeout_ms, int max_steps) {
    NsecWalkResult res;
    res.attempted = true;
    std::string current = domain;
    std::unordered_set<std::string> seen;
    for (int step = 0; step < max_steps; ++step) {
        std::vector<DnsRecord> recs;
        if (!dns_query_generic(current, DnsRRType::NSEC, servers, timeout_ms, 1, recs)) break;
        std::string next_name;
        bool found = false;
        for (auto& r : recs) {
            if (r.type != DnsRRType::NSEC) continue;
            size_t sep = r.value.find("  <bitmap");
            next_name = (sep == std::string::npos) ? r.value : r.value.substr(0, sep);
            found = true;
            break;
        }
        if (!found || next_name.empty()) break;
        res.zone_signed = true;
        if (next_name == domain && step > 0) { res.wrapped = true; break; }
        if (seen.count(next_name)) break;
        seen.insert(next_name);
        res.names_from_bitmap_gaps.push_back(next_name);
        current = next_name;
    }
    if (!res.zone_signed) res.note = "no NSEC observed — zone may be unsigned or use NSEC3 opt-out";
    else if (!res.wrapped) res.note = "walk stopped before completing a full loop (max_steps or a break in the chain)";
    return res;
}

const std::vector<std::pair<std::string, std::pair<std::string, std::string>>>& takeover_fingerprints() {
    static const std::vector<std::pair<std::string, std::pair<std::string, std::string>>> list = {
        {".s3.amazonaws.com",       {"AWS S3", "NoSuchBucket"}},
        {".s3-website",             {"AWS S3 (website)", "NoSuchBucket"}},
        {".github.io",              {"GitHub Pages", "There isn't a GitHub Pages site here"}},
        {".herokuapp.com",          {"Heroku", "no-such-app"}},
        {".herokudns.com",          {"Heroku", "no-such-app"}},
        {".azurewebsites.net",      {"Azure App Service", "404 Web Site not found"}},
        {".trafficmanager.net",     {"Azure Traffic Manager", "unavailable"}},
        {".cloudapp.net",           {"Azure Cloud Service", "unavailable"}},
        {".netlify.app",            {"Netlify", "Not Found - Request ID"}},
        {".surge.sh",               {"Surge.sh", "project not found"}},
        {".fastly.net",             {"Fastly", "Fastly error: unknown domain"}},
        {".pantheonsite.io",        {"Pantheon", "The gods are wise"}},
        {".zendesk.com",            {"Zendesk", "Help Center Closed"}},
        {".statuspage.io",          {"Statuspage", "You are being"}},
        {".ghost.io",               {"Ghost(Pro)", "The thing you were looking for is no longer here"}},
        {".bitbucket.io",           {"Bitbucket Pages", "Repository not found"}},
        {".unbouncepages.com",      {"Unbounce", "The requested URL was not found"}},
        {".webflow.io",             {"Webflow", "The page you are looking for doesn't exist"}},
        {".wpengine.com",           {"WP Engine", "The site you were looking for couldn't be found"}},
    };
    return list;
}

std::vector<std::string> chase_cname_chain(const std::string& host, const std::vector<std::string>& servers,
                                            int timeout_ms, int max_hops = 8) {
    std::vector<std::string> chain;
    std::string current = host;
    std::unordered_set<std::string> seen;
    for (int i = 0; i < max_hops; ++i) {
        if (seen.count(current)) break;
        seen.insert(current);
        std::vector<DnsRecord> recs;
        if (!dns_query_generic(current, DnsRRType::CNAME, servers, timeout_ms, 1, recs)) break;
        std::string target;
        for (auto& r : recs) if (r.type == DnsRRType::CNAME) { target = r.value; break; }
        if (target.empty()) break;
        chain.push_back(target);
        current = target;
    }
    return chain;
}

void check_takeovers(const std::unordered_map<std::string, DiscoveredHost>& hosts,
                      const std::vector<std::string>& servers, int timeout_ms,
                      std::vector<TakeoverFinding>& out) {
    for (auto& [name, h] : hosts) {
        if (dns_enum_interrupted()) break;
        auto chain = chase_cname_chain(name, servers, timeout_ms);
        if (chain.empty()) continue;
        const std::string& final_target = chain.back();
        std::string lower = final_target;
        std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
        for (auto& [suffix, info] : takeover_fingerprints()) {
            bool matched = lower.size() >= suffix.size() &&
                           lower.compare(lower.size() - suffix.size(), suffix.size(), suffix) == 0;
            if (!matched && suffix == ".s3-website") {
                static const std::string aws = ".amazonaws.com";
                matched = lower.size() > aws.size() &&
                          lower.compare(lower.size() - aws.size(), aws.size(), aws) == 0 &&
                          lower.find(".s3-website") != std::string::npos;
            }
            if (!matched) continue;

            TakeoverFinding f;
            f.hostname = name;
            f.cname_chain = chain;
            f.matched_service = info.first;

            std::string body;
            long code = 0;
            bool got = http_get_any_status("https://" + name + "/", body, 4000, &code);
            if (!got) got = http_get_any_status("http://" + name + "/", body, 4000, &code);
            if (got && body.find(info.second) != std::string::npos) {
                f.http_confirmed = true;
                f.fingerprint_snippet = info.second;
            }
            out.push_back(std::move(f));
            break;
        }
    }
}

std::string reverse_arpa_v4(const std::string& ip) {
    struct in_addr a{};
    if (inet_pton(AF_INET, ip.c_str(), &a) != 1) return "";
    const uint8_t* b = reinterpret_cast<const uint8_t*>(&a.s_addr);
    std::ostringstream ss;
    ss << (int)b[3] << "." << (int)b[2] << "." << (int)b[1] << "." << (int)b[0] << ".in-addr.arpa";
    return ss.str();
}

std::string reverse_arpa_v6(const std::string& ip) {
    struct in6_addr a{};
    if (inet_pton(AF_INET6, ip.c_str(), &a) != 1) return "";
    std::ostringstream ss;
    for (int i = 15; i >= 0; --i) {
        uint8_t byte = a.s6_addr[i];
        ss << std::hex << (byte & 0xF) << "." << ((byte >> 4) & 0xF) << ".";
    }
    ss << "ip6.arpa";
    return ss.str();
}

void run_ptr_sweep(const std::unordered_set<std::string>& ips, bool sweep_prefix,
                    size_t max_hosts, const std::vector<std::string>& servers,
                    int timeout_ms, int concurrency, bool use_edns0, PtrSweepResult& out) {
    out.attempted = true;
    std::vector<AsyncDnsJob> jobs;
    std::unordered_set<std::string> queried_ips;

    for (auto& ip : ips) {
        std::string arpa = (family_of(ip) == AF_INET) ? reverse_arpa_v4(ip) : reverse_arpa_v6(ip);
        if (arpa.empty() || queried_ips.count(ip)) continue;
        queried_ips.insert(ip);
        jobs.push_back({arpa, DnsRRType::PTR, ip});
    }

    if (sweep_prefix) {
        std::unordered_set<std::string> bases_done;
        for (auto& ip : ips) {
            if (family_of(ip) != AF_INET) continue;
            size_t last_dot = ip.rfind('.');
            if (last_dot == std::string::npos) continue;
            std::string base = ip.substr(0, last_dot + 1);
            if (bases_done.count(base)) continue;
            bases_done.insert(base);
            out.prefix_swept += (out.prefix_swept.empty() ? "" : ", ") + (base + "0/24");
            for (int i = 0; i < 256 && jobs.size() < max_hosts; ++i) {
                std::string cand = base + std::to_string(i);
                if (queried_ips.count(cand)) continue;
                queried_ips.insert(cand);
                jobs.push_back({reverse_arpa_v4(cand), DnsRRType::PTR, cand});
            }
        }
    }

    out.hosts_checked = jobs.size();
    if (jobs.empty()) return;
    auto results = dns_query_batch(jobs, servers, timeout_ms, concurrency, use_edns0);
    for (auto& r : results) {
        if (!r.answered) continue;
        for (auto& rec : r.records) {
            if (rec.type == DnsRRType::PTR && !rec.value.empty()) {
                out.ptrs.emplace_back(r.tag, rec.value);
                break;
            }
        }
    }
}

}

namespace {

size_t curl_write_cb(void* contents, size_t size, size_t nmemb, std::string* s) {
    size_t n = size * nmemb;
    if (size != 0 && n / size != nmemb) return 0;
    try { s->append(static_cast<char*>(contents), n); } catch (...) { return 0; }
    return n;
}

int curl_abort_cb(void*, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
    return dns_enum_interrupted() ? 1 : 0;
}

void curl_apply_abort_on_interrupt(CURL* eh) {
    curl_easy_setopt(eh, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(eh, CURLOPT_XFERINFOFUNCTION, curl_abort_cb);
}

void curl_restrict_protocols(CURL* h) {
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(h, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(h, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
#else
    curl_easy_setopt(h, CURLOPT_PROTOCOLS, static_cast<long>(CURLPROTO_HTTP | CURLPROTO_HTTPS));
    curl_easy_setopt(h, CURLOPT_REDIR_PROTOCOLS, static_cast<long>(CURLPROTO_HTTP | CURLPROTO_HTTPS));
#endif
}

} 

static bool http_get_impl(const std::string& url, std::string& out, long timeout_ms, long* http_code, bool any_status) {
    if (dns_enum_interrupted()) return false;
    CURL* curl = curl_easy_init();
    if (!curl) return false;
    out.clear();
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &out);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, timeout_ms);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 5L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "shiv-dns-enum/1.0");
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_apply_abort_on_interrupt(curl);
    curl_restrict_protocols(curl);
    CURLcode rc = curl_easy_perform(curl);
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    curl_easy_cleanup(curl);
    if (http_code) *http_code = code;
    return rc == CURLE_OK && (any_status || (code >= 200 && code < 400));
}

bool http_get(const std::string& url, std::string& out, long timeout_ms, long* http_code) {
    return http_get_impl(url, out, timeout_ms, http_code, false);
}

bool http_get_any_status(const std::string& url, std::string& out, long timeout_ms, long* http_code) {
    return http_get_impl(url, out, timeout_ms, http_code, true);
}

namespace {

bool looks_like_block_or_ratelimit(long http_code, const std::string& body, std::string& reason) {
    if (http_code == 429) { reason = "HTTP 429 Too Many Requests"; return true; }
    if (http_code == 403) { reason = "HTTP 403 Forbidden (often quota/IP block)"; return true; }
    if (http_code == 503) { reason = "HTTP 503 (often upstream rate-limiting)"; return true; }
    static const std::vector<std::string> needles = {
        "unusual traffic", "recaptcha", "captcha", "rateLimitExceeded",
        "dailyLimitExceeded", "quotaExceeded", "Too Many Requests",
        "Access Denied", "blocked due to", "automated queries",
    };
    for (auto& n : needles) {
        if (body.find(n) != std::string::npos) { reason = "response body matched block signature: \"" + n + "\""; return true; }
    }
    return false;
}

struct ParallelFetchRequest { std::string tag; std::string url; };
struct ParallelFetchResult  { std::string tag; std::string url; std::string body; long http_code = 0; bool ok = false; };

std::vector<ParallelFetchResult> parallel_http_get(const std::vector<ParallelFetchRequest>& reqs,
                                                    long timeout_ms, int concurrency) {
    std::vector<ParallelFetchResult> results(reqs.size());
    for (size_t i = 0; i < reqs.size(); ++i) { results[i].tag = reqs[i].tag; results[i].url = reqs[i].url; }
    if (reqs.empty() || dns_enum_interrupted()) return results;

    CURLM* multi = curl_multi_init();
    if (!multi) return results;

    std::vector<std::string> bodies(reqs.size());
    std::vector<CURL*> handles(reqs.size(), nullptr);
    size_t next = 0;
    int still_running = 0;

    auto add_handle = [&](size_t idx) {
        CURL* eh = curl_easy_init();
        if (!eh) return;
        curl_easy_setopt(eh, CURLOPT_URL, reqs[idx].url.c_str());
        curl_easy_setopt(eh, CURLOPT_WRITEFUNCTION, curl_write_cb);
        curl_easy_setopt(eh, CURLOPT_WRITEDATA, &bodies[idx]);
        curl_easy_setopt(eh, CURLOPT_TIMEOUT_MS, timeout_ms);
        curl_easy_setopt(eh, CURLOPT_FOLLOWLOCATION, 1L);
        curl_easy_setopt(eh, CURLOPT_MAXREDIRS, 5L);
        curl_easy_setopt(eh, CURLOPT_USERAGENT, "shiv-dns-enum/1.0");
        curl_easy_setopt(eh, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_apply_abort_on_interrupt(eh);
        curl_restrict_protocols(eh);
        curl_easy_setopt(eh, CURLOPT_PRIVATE, reinterpret_cast<void*>(idx));
        handles[idx] = eh;
        curl_multi_add_handle(multi, eh);
    };

    for (; next < reqs.size() && static_cast<int>(next) < concurrency; ++next) add_handle(next);

    curl_multi_perform(multi, &still_running);
    while ((still_running > 0 || next < reqs.size()) && !dns_enum_interrupted()) {
        int numfds = 0;
        curl_multi_wait(multi, nullptr, 0, 200, &numfds);
        curl_multi_perform(multi, &still_running);

        int msgs_left = 0;
        CURLMsg* msg;
        while ((msg = curl_multi_info_read(multi, &msgs_left)) != nullptr) {
            if (msg->msg != CURLMSG_DONE) continue;
            CURL* eh = msg->easy_handle;
            void* privptr = nullptr;
            curl_easy_getinfo(eh, CURLINFO_PRIVATE, &privptr);
            size_t idx = reinterpret_cast<size_t>(privptr);
            long code = 0;
            curl_easy_getinfo(eh, CURLINFO_RESPONSE_CODE, &code);
            results[idx].body = std::move(bodies[idx]);
            results[idx].http_code = code;
            results[idx].ok = (msg->data.result == CURLE_OK && code >= 200 && code < 400);
            curl_multi_remove_handle(multi, eh);
            curl_easy_cleanup(eh);
            handles[idx] = nullptr;

            if (next < reqs.size()) { add_handle(next); ++next; ++still_running; }
        }
    }

    for (auto* eh : handles) if (eh) { curl_multi_remove_handle(multi, eh); curl_easy_cleanup(eh); }
    curl_multi_cleanup(multi);
    return results;
}

std::string url_encode(const std::string& s) {
    CURL* c = curl_easy_init();
    if (!c) return s;
    char* out = curl_easy_escape(c, s.c_str(), static_cast<int>(s.size()));
    std::string r = out ? out : s;
    if (out) curl_free(out);
    curl_easy_cleanup(c);
    return r;
}

bool host_in_scope(const std::string& h, const std::string& domain_in) {
    if (domain_in.empty() || h.size() < domain_in.size()) return false;
    std::string domain = domain_in;
    std::transform(domain.begin(), domain.end(), domain.begin(), ::tolower);
    if (h.compare(h.size() - domain.size(), domain.size(), domain) != 0) return false;
    return h.size() == domain.size() || h[h.size() - domain.size() - 1] == '.';
}

bool valid_domain_name(const std::string& d) {
    if (d.empty() || d.size() > 253) return false;
    for (unsigned char c : d)
        if (!(std::isalnum(c) || c == '.' || c == '-' || c == '_')) return false;
    return d.front() != '.' && d.front() != '-';
}

std::string json_get_string(const json& obj, const char* key) {
    if (!obj.is_object()) return "";
    auto it = obj.find(key);
    if (it == obj.end() || !it->is_string()) return "";
    return it->get<std::string>();
}

std::string add_host_if_domain_suffix(const std::string& raw, const std::string& domain,
                                       std::unordered_map<std::string, DiscoveredHost>& hosts,
                                       DiscoverySource src) {
    std::string h = raw;
    if (!h.empty() && h.back() == '.') h.pop_back();
    std::transform(h.begin(), h.end(), h.begin(), ::tolower);
    if (!host_in_scope(h, domain)) return "";
    auto& rec = hosts[h];
    rec.hostname = h;
    rec.sources.insert(src);
    return h;
}

void parse_crtsh(const std::string& domain, const std::string& body,
                  std::unordered_map<std::string, DiscoveredHost>& hosts, size_t& found) {
    json j = json::parse(body, nullptr, false);
    if (j.is_discarded() || !j.is_array()) return;
    for (auto& entry : j) {
        if (!entry.contains("name_value")) continue;
        std::istringstream ss(entry["name_value"].get<std::string>());
        std::string line;
        while (std::getline(ss, line)) {
            if (line.empty()) continue;
            if (line[0] == '*') line = line.substr(2);
            if (!add_host_if_domain_suffix(line, domain, hosts, DiscoverySource::PassiveCertLog).empty()) ++found;
        }
    }
}

void parse_certspotter(const std::string& domain, const std::string& body,
                        std::unordered_map<std::string, DiscoveredHost>& hosts, size_t& found) {
    json j = json::parse(body, nullptr, false);
    if (j.is_discarded() || !j.is_array()) return;
    for (auto& entry : j) {
        if (!entry.contains("dns_names")) continue;
        for (auto& n : entry["dns_names"]) {
            if (!n.is_string()) continue;
            std::string name = n.get<std::string>();
            if (name.rfind("*.", 0) == 0) name = name.substr(2);
            if (!add_host_if_domain_suffix(name, domain, hosts, DiscoverySource::PassiveCertspotter).empty()) ++found;
        }
    }
}

void parse_wayback(const std::string& domain, const std::string& body, size_t sample_cap,
                    std::unordered_map<std::string, DiscoveredHost>& hosts,
                    std::vector<std::string>& sample_out, size_t& found) {
    static const std::regex host_re(R"(^[a-zA-Z]+://([^/:\s]+))");
    std::istringstream ss(body);
    std::string line;
    while (std::getline(ss, line)) {
        if (line.empty()) continue;
        std::smatch m;
        if (!std::regex_search(line, m, host_re)) continue;
        if (!add_host_if_domain_suffix(m[1].str(), domain, hosts, DiscoverySource::PassiveWayback).empty()) {
            ++found;
            if (sample_out.size() < sample_cap) sample_out.push_back(line);
        }
    }
}

WhoisRdapInfo parse_rdap(const std::string& url, const std::string& body) {
    WhoisRdapInfo info;
    json j = json::parse(body, nullptr, false);
    if (j.is_discarded()) return info;
    info.found = true;
    info.raw_source_url = url;
    if (j.contains("events") && j["events"].is_array()) {
        for (auto& ev : j["events"]) {
            std::string action = ev.value("eventAction", "");
            std::string date = ev.value("eventDate", "");
            if (action == "registration") info.created = date;
            else if (action == "last changed") info.updated = date;
            else if (action == "expiration") info.expires = date;
        }
    }
    if (j.contains("status") && j["status"].is_array())
        for (auto& s : j["status"]) info.statuses.push_back(s.get<std::string>());
    if (j.contains("nameservers") && j["nameservers"].is_array())
        for (auto& ns : j["nameservers"])
            if (ns.contains("ldhName")) info.nameservers.push_back(ns["ldhName"].get<std::string>());
    if (j.contains("entities") && j["entities"].is_array()) {
        for (auto& e : j["entities"]) {
            if (!e.contains("roles")) continue;
            bool is_registrar = false;
            for (auto& r : e["roles"]) if (r.get<std::string>() == "registrar") is_registrar = true;
            if (!is_registrar) continue;
            if (e.contains("vcardArray") && e["vcardArray"].is_array() && e["vcardArray"].size() > 1) {
                for (auto& field : e["vcardArray"][1]) {
                    if (field.is_array() && field.size() > 3 && field[0] == "fn")
                        info.registrar = field[3].get<std::string>();
                }
            }
        }
    }
    return info;
}

void parse_hackertarget(const std::string& domain, const std::string& body,
                         std::unordered_map<std::string, DiscoveredHost>& hosts, size_t& found) {
    std::istringstream ss(body);
    std::string line;
    while (std::getline(ss, line)) {
        size_t comma = line.find(',');
        if (comma == std::string::npos) continue;
        std::string host = line.substr(0, comma);
        std::string ip = line.substr(comma + 1);
        auto added = add_host_if_domain_suffix(host, domain, hosts, DiscoverySource::PassiveHackertarget);
        if (!added.empty()) {
            ++found;
            if (family_of(ip) >= 0) hosts[added].ips.insert(ip);
        }
    }
}

void parse_rapiddns(const std::string& domain, const std::string& body,
                     std::unordered_map<std::string, DiscoveredHost>& hosts, size_t& found) {
    std::istringstream ss(body);
    std::string line;
    bool first = true;
    while (std::getline(ss, line)) {
        if (first) { first = false; continue; }
        size_t comma = line.find(',');
        std::string host = (comma == std::string::npos) ? line : line.substr(0, comma);
        if (!add_host_if_domain_suffix(host, domain, hosts, DiscoverySource::PassiveRapidDns).empty()) ++found;
    }
}

void parse_otx(const std::string& domain, const std::string& body,
               std::unordered_map<std::string, DiscoveredHost>& hosts, size_t& found) {
    json j = json::parse(body, nullptr, false);
    if (j.is_discarded() || !j.contains("passive_dns") || !j["passive_dns"].is_array()) return;
    for (auto& e : j["passive_dns"]) {
        if (!e.contains("hostname")) continue;
        std::string host = e["hostname"].get<std::string>();
        auto added = add_host_if_domain_suffix(host, domain, hosts, DiscoverySource::PassiveOtx);
        if (!added.empty()) {
            ++found;
            if (e.contains("address")) {
                std::string ip = e["address"].get<std::string>();
                if (family_of(ip) >= 0) hosts[added].ips.insert(ip);
            }
        }
    }
}

void parse_urlscan(const std::string& domain, const std::string& body,
                    std::unordered_map<std::string, DiscoveredHost>& hosts, size_t& found) {
    json j = json::parse(body, nullptr, false);
    if (j.is_discarded() || !j.contains("results") || !j["results"].is_array()) return;
    for (auto& e : j["results"]) {
        if (e.contains("page") && e["page"].contains("domain")) {
            std::string host = e["page"]["domain"].get<std::string>();
            if (!add_host_if_domain_suffix(host, domain, hosts, DiscoverySource::PassiveUrlscan).empty()) ++found;
        }
    }
}

bool is_subdomain_discovery_dork(const std::string& rendered_query) {
    return rendered_query.rfind("site:*.", 0) == 0 || rendered_query.find(" -site:www.") != std::string::npos;
}

std::vector<std::string> build_dork_queries(const std::string& domain,
                                             const std::vector<std::string>& extra_templates,
                                             int max_queries) {
    std::vector<std::string> templates = {
        "site:*.{domain} -site:www.{domain}",
        "site:*.{domain} -inurl:www",
        "site:{domain}",
        "site:{domain} -www",
        "site:{domain} intitle:\"index of\"",
        "site:{domain} inurl:login",
        "site:{domain} inurl:admin",
        "site:{domain} inurl:portal",
        "site:{domain} inurl:dashboard",
        "site:{domain} ext:sql | ext:env | ext:log | ext:bak | ext:swp | ext:old",
        "site:{domain} inurl:wp-config | inurl:.htpasswd | inurl:.git",
        "site:{domain} inurl:api | inurl:swagger | inurl:graphql",
        "site:{domain} filetype:pdf",
        "site:{domain} filetype:xls | filetype:xlsx | filetype:csv",
        "site:{domain} filetype:doc | filetype:docx",
        "site:{domain} intext:\"internal use only\" | intext:\"confidential\"",
        "site:s3.amazonaws.com {domain}",
        "site:blob.core.windows.net {domain}",
        "site:storage.googleapis.com {domain}",
        "site:pastebin.com {domain}",
        "site:github.com {domain}",
        "site:gitlab.com {domain}",
        "site:trello.com {domain}",
        "site:docs.google.com {domain}",
        "site:stackoverflow.com {domain}",
        "site:{domain} inurl:careers | inurl:jobs",
    };
    templates.insert(templates.end(), extra_templates.begin(), extra_templates.end());

    std::vector<std::string> out;
    for (auto& t : templates) {
        if (static_cast<int>(out.size()) >= max_queries) break;
        std::string q = t;
        size_t pos;
        while ((pos = q.find("{domain}")) != std::string::npos) q.replace(pos, 8, domain);
        out.push_back(q);
    }
    return out;
}

std::string extract_host_from_url(const std::string& url) {
    size_t scheme = url.find("://");
    size_t start = (scheme == std::string::npos) ? 0 : scheme + 3;
    size_t end = url.find_first_of("/:?#", start);
    std::string host = (end == std::string::npos) ? url.substr(start) : url.substr(start, end - start);
    std::transform(host.begin(), host.end(), host.begin(), ::tolower);
    return host;
}

void extract_hosts_from_dork_hits(const std::string& domain, const std::vector<DorkHit>& hits,
                                   std::unordered_map<std::string, DiscoveredHost>& hosts, size_t& found) {
    static const std::regex host_in_text_re(R"(([a-zA-Z0-9][a-zA-Z0-9\-]*\.)+[a-zA-Z]{2,})");
    for (auto& hit : hits) {
        if (!hit.url.empty()) {
            std::string host = extract_host_from_url(hit.url);
            if (!host.empty() && !add_host_if_domain_suffix(host, domain, hosts, DiscoverySource::PassiveDork).empty())
                ++found;
        }
        if (is_subdomain_discovery_dork(hit.query)) {
            for (const std::string* text : {&hit.title, &hit.snippet}) {
                auto begin = std::sregex_iterator(text->begin(), text->end(), host_in_text_re);
                auto end = std::sregex_iterator();
                for (auto it = begin; it != end; ++it) {
                    if (!add_host_if_domain_suffix(it->str(), domain, hosts, DiscoverySource::PassiveDork).empty())
                        ++found;
                }
            }
        }
    }
}

std::vector<AsnInfo> passive_asn_lookup_bulk(const std::vector<std::string>& ips, int timeout_ms) {
    std::vector<AsnInfo> out;
    if (ips.empty() || dns_enum_interrupted()) return out;

    int fam = AF_INET;
    for (auto& ip : ips) if (family_of(ip) == AF_INET6) { fam = AF_INET6; break; }

    struct addrinfo hints{}, *res = nullptr;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo("whois.cymru.com", "43", &hints, &res) != 0 || !res) return out;

    int fd = -1;
    for (auto* p = res; p; p = p->ai_next) {
        fd = socket(p->ai_family, SOCK_STREAM, 0);
        if (fd < 0) continue;
        struct timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        close(fd); fd = -1;
    }
    freeaddrinfo(res);
    (void)fam;
    if (fd < 0) return out;

    std::string query = "begin\nverbose\n";
    for (auto& ip : ips) query += ip + "\n";
    query += "end\n";
    if (send(fd, query.data(), query.size(), 0) < 0) { close(fd); return out; }

    constexpr size_t kMaxWhoisResponse = 8u * 1024 * 1024;
    const auto whois_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    std::string resp;
    char buf[4096];
    ssize_t n;
    while ((n = recv(fd, buf, sizeof(buf), 0)) > 0) {
        resp.append(buf, static_cast<size_t>(n));
        if (resp.size() > kMaxWhoisResponse || std::chrono::steady_clock::now() > whois_deadline ||
            dns_enum_interrupted()) break;
    }
    close(fd);

    std::istringstream ss(resp);
    std::string line;
    bool header_skipped = false;
    while (std::getline(ss, line)) {
        if (line.rfind("Bulk mode", 0) == 0) continue;
        if (line.find('|') == std::string::npos) continue;
        if (!header_skipped) { header_skipped = true; continue; }
        std::vector<std::string> fields;
        std::stringstream fs(line);
        std::string field;
        while (std::getline(fs, field, '|')) {
            size_t b = field.find_first_not_of(' ');
            size_t e = field.find_last_not_of(' ');
            fields.push_back(b == std::string::npos ? "" : field.substr(b, e - b + 1));
        }
        if (fields.size() >= 7) {
            AsnInfo info;
            info.asn = fields[0]; info.ip = fields[1]; info.prefix = fields[2];
            info.country = fields[3]; info.registry = fields[4];
            info.allocated = fields[5]; info.as_name = fields[6];
            out.push_back(std::move(info));
        }
    }
    return out;
}

std::vector<AsnInfo> passive_asn_ripestat(const std::vector<std::string>& ips, int timeout_ms, int concurrency) {
    std::vector<AsnInfo> out;
    if (ips.empty()) return out;
    std::vector<ParallelFetchRequest> reqs;
    for (auto& ip : ips)
        reqs.push_back({ip, "https://stat.ripe.net/data/network-info/data.json?resource=" + url_encode(ip)});
    auto results = parallel_http_get(reqs, timeout_ms, concurrency);
    for (auto& r : results) {
        if (!r.ok) continue;
        json j = json::parse(r.body, nullptr, false);
        if (j.is_discarded() || !j.contains("data")) continue;
        const json& data = j["data"];
        if (!data.is_object()) continue;
        AsnInfo info;
        info.ip = r.tag;
        info.source = "ripestat";
        info.prefix = json_get_string(data, "prefix");
        if (data.contains("asns") && data["asns"].is_array() && !data["asns"].empty()) {
            const json& a0 = data["asns"][0];
            if (a0.is_string()) info.asn = a0.get<std::string>();
            else if (a0.is_number_integer()) info.asn = std::to_string(a0.get<long long>());
        }
        if (info.asn.empty() && info.prefix.empty()) continue;
        out.push_back(std::move(info));
    }
    return out;
}

std::unordered_map<std::string, std::string> ripestat_as_holders(const std::vector<std::string>& asns,
                                                                    int timeout_ms, int concurrency) {
    std::unordered_map<std::string, std::string> out;
    std::unordered_set<std::string> seen;
    std::vector<ParallelFetchRequest> reqs;
    for (auto& asn_field : asns) {
        std::string asn = asn_field;
        size_t sp = asn.find_first_of(" ,");
        if (sp != std::string::npos) asn = asn.substr(0, sp);
        if (asn.empty() || seen.count(asn)) continue;
        seen.insert(asn);
        reqs.push_back({asn, "https://stat.ripe.net/data/as-overview/data.json?resource=AS" + asn});
    }
    if (reqs.empty()) return out;
    auto results = parallel_http_get(reqs, timeout_ms, concurrency);
    for (auto& r : results) {
        if (!r.ok) continue;
        json j = json::parse(r.body, nullptr, false);
        if (j.is_discarded() || !j.contains("data")) continue;
        std::string holder = json_get_string(j["data"], "holder");
        if (!holder.empty()) out[r.tag] = holder;
    }
    return out;
}

std::vector<BgpSiblingPrefix> passive_bgp_siblings(const std::vector<std::string>& asns, int timeout_ms) {
    std::vector<BgpSiblingPrefix> out;
    std::unordered_set<std::string> seen_asn;
    std::vector<ParallelFetchRequest> reqs;
    for (auto& asn_field : asns) {
        std::string asn = asn_field;
        size_t sp = asn.find_first_of(" ,");
        if (sp != std::string::npos) asn = asn.substr(0, sp);
        if (asn.empty() || seen_asn.count(asn)) continue;
        seen_asn.insert(asn);
        reqs.push_back({asn, "https://api.bgpview.io/asn/" + asn + "/prefixes"});
    }
    if (reqs.empty()) return out;
    auto results = parallel_http_get(reqs, timeout_ms, 8);
    for (auto& r : results) {
        if (!r.ok) continue;
        json j = json::parse(r.body, nullptr, false);
        if (j.is_discarded() || !j.contains("data")) continue;
        auto& data = j["data"];
        for (const char* key : {"ipv4_prefixes", "ipv6_prefixes"}) {
            if (!data.contains(key) || !data[key].is_array()) continue;
            for (auto& p : data[key]) {
                if (!p.is_object()) continue;
                BgpSiblingPrefix bp;
                bp.asn = r.tag;
                bp.prefix = json_get_string(p, "prefix");
                bp.description = json_get_string(p, "description");
                if (!bp.prefix.empty()) out.push_back(std::move(bp));
            }
        }
    }
    return out;
}

}

void run_google_dork(const std::string& domain, const DnsEnumOptions& opts,
                      std::vector<DorkHit>& hits, std::vector<DorkQueryStatus>& statuses,
                      PassiveSourceStatus& source_status) {
    source_status.source_name = "google_dork";
    if (!opts.google_dork) { source_status.detail = "disabled (opts.google_dork = false)"; return; }
    if (opts.google_api_key.empty() || opts.google_cx.empty()) {
        source_status.detail = "google_dork enabled but google_api_key/google_cx not configured "
                                "(get a free-tier key+cx at https://programmablesearchengine.google.com/)";
        return;
    }

    auto queries = build_dork_queries(domain, opts.extra_dork_templates, opts.dork_max_queries_per_run);
    std::vector<ParallelFetchRequest> reqs;
    for (auto& q : queries) {
        std::string url = "https://www.googleapis.com/customsearch/v1?key=" + opts.google_api_key +
                           "&cx=" + opts.google_cx + "&num=" + std::to_string(opts.dork_results_per_query) +
                           "&q=" + url_encode(q);
        reqs.push_back({q, url});
    }
    if (reqs.empty()) return;

    auto results = parallel_http_get(reqs, opts.passive_timeout_ms, opts.passive_concurrency);

    size_t blocked_count = 0;
    for (auto& r : results) {
        DorkQueryStatus qs;
        qs.query = r.tag;
        qs.http_status = r.http_code;

        std::string reason;
        if (looks_like_block_or_ratelimit(r.http_code, r.body, reason)) {
            qs.blocked = true;
            qs.block_reason = reason;
            ++blocked_count;
            statuses.push_back(std::move(qs));
            continue;
        }

        json j = json::parse(r.body, nullptr, false);
        if (!j.is_discarded() && j.contains("error")) {
            qs.blocked = true;
            qs.block_reason = j["error"].value("message", "unspecified API error");
            ++blocked_count;
            statuses.push_back(std::move(qs));
            continue;
        }

        if (!j.is_discarded() && j.contains("items") && j["items"].is_array()) {
            for (auto& item : j["items"]) {
                DorkHit hit;
                hit.query = r.tag;
                hit.title = item.value("title", "");
                hit.url = item.value("link", "");
                hit.snippet = item.value("snippet", "");
                hits.push_back(std::move(hit));
                ++qs.result_count;
            }
        }
        statuses.push_back(std::move(qs));
    }

    source_status.ok = blocked_count < results.size();
    source_status.rate_limited = blocked_count > 0;
    source_status.items_found = hits.size();
    source_status.detail = blocked_count > 0
        ? (std::to_string(blocked_count) + "/" + std::to_string(results.size()) + " dork queries blocked/rate-limited")
        : "ok";
}

namespace {

void brute_force_batched(const std::string& domain, const std::vector<std::string>& words,
                          const std::vector<std::string>& servers, int timeout_ms, int concurrency,
                          bool use_edns0, DiscoverySource tag_as,
                          std::unordered_map<std::string, DiscoveredHost>& hosts) {
    if (servers.empty() || words.empty()) return;
    std::vector<AsyncDnsJob> jobs;
    jobs.reserve(words.size() * 2);
    for (auto& w : words) {
        std::string fqdn = w + "." + domain;
        jobs.push_back({fqdn, DnsRRType::A, fqdn});
        jobs.push_back({fqdn, DnsRRType::AAAA, fqdn});
    }
    auto results = dns_query_batch(jobs, servers, timeout_ms, concurrency, use_edns0);
    for (auto& r : results) {
        if (!r.answered || r.records.empty()) continue;
        bool has_addr = false, has_cname = false;
        for (auto& rec : r.records) {
            if (rec.type == DnsRRType::A || rec.type == DnsRRType::AAAA) has_addr = true;
            else if (rec.type == DnsRRType::CNAME) has_cname = true;
        }
        if (!has_addr && !has_cname) continue;
        auto& host = hosts[r.tag];
        host.hostname = r.tag;
        host.sources.insert(tag_as);
        for (auto& rec : r.records)
            if (rec.type == DnsRRType::A || rec.type == DnsRRType::AAAA) host.ips.insert(rec.value);
    }
}

void run_mutation_pass(const std::string& domain, std::unordered_map<std::string, DiscoveredHost>& hosts,
                        const std::vector<std::string>& servers, int timeout_ms, int concurrency,
                        bool use_edns0, size_t max_candidates) {
    std::unordered_set<std::string> seed_labels;
    for (auto& [name, h] : hosts) {
        if (name.size() <= domain.size() + 1) continue;
        std::string label = name.substr(0, name.size() - domain.size() - 1);
        if (label.find('.') != std::string::npos) continue;
        seed_labels.insert(label);
    }
    if (seed_labels.empty()) return;

    std::unordered_set<std::string> candidates;
    for (auto& label : seed_labels) {
        for (auto& m : mutate_label(label)) {
            if (candidates.size() >= max_candidates) break;
            std::string fqdn = m + "." + domain;
            if (!hosts.count(fqdn)) candidates.insert(fqdn);
        }
        if (candidates.size() >= max_candidates) break;
    }
    if (candidates.empty()) return;

    std::vector<AsyncDnsJob> jobs;
    jobs.reserve(candidates.size() * 2);
    for (auto& fqdn : candidates) {
        jobs.push_back({fqdn, DnsRRType::A, fqdn});
        jobs.push_back({fqdn, DnsRRType::AAAA, fqdn});
    }
    auto results = dns_query_batch(jobs, servers, timeout_ms, concurrency, use_edns0);
    for (auto& r : results) {
        if (!r.answered || r.records.empty()) continue;
        bool has_addr = false, has_cname = false;
        for (auto& rec : r.records) {
            if (rec.type == DnsRRType::A || rec.type == DnsRRType::AAAA) has_addr = true;
            else if (rec.type == DnsRRType::CNAME) has_cname = true;
        }
        if (!has_addr && !has_cname) continue;
        auto& host = hosts[r.tag];
        host.hostname = r.tag;
        host.sources.insert(DiscoverySource::ActiveMutatedBruteForce);
        for (auto& rec : r.records)
            if (rec.type == DnsRRType::A || rec.type == DnsRRType::AAAA) host.ips.insert(rec.value);
    }
}

}

DnsEnumResult run_dns_enum(const std::string& domain, const DnsEnumOptions& opts) {
    DnsEnumResult result;
    result.domain = domain;
    if (!valid_domain_name(domain)) {
        std::cerr << "[dns_enum] refusing to run: invalid domain name\n";
        return result;
    }
    auto servers = active_server_list();
    bool dork_usable = opts.google_dork && !opts.google_api_key.empty() && !opts.google_cx.empty();
    bool skip_active_subdomain_enum = opts.prefer_dork_for_subdomains && dork_usable;

    if (opts.do_active) {
        auto t0 = std::chrono::steady_clock::now();

        {
            std::vector<AsyncDnsJob> jobs;
            for (DnsRRType t : {DnsRRType::A, DnsRRType::AAAA, DnsRRType::NS, DnsRRType::MX,
                                 DnsRRType::TXT, DnsRRType::SOA, DnsRRType::CAA,
                                 DnsRRType::HINFO, DnsRRType::DNAME, DnsRRType::HTTPS,
                                 DnsRRType::SVCB})
                jobs.push_back({domain, t, dns_rrtype_name(t)});
            auto results = batch_with_retry(jobs, servers, opts.timeout_ms, opts.retries,
                                             opts.active_concurrency, opts.use_edns0);
            for (auto& r : results)
                if (r.answered)
                    result.records.insert(result.records.end(), r.records.begin(), r.records.end());
        }

        {
            std::mt19937 rng(std::random_device{}());
            std::string probe = "shiv-wc-" + std::to_string(rng()) + "." + domain;
            std::vector<DnsRecord> recs;
            if (dns_query_generic(probe, DnsRRType::A, servers, opts.timeout_ms, opts.retries, recs)) {
                for (auto& r : recs) {
                    if (r.type == DnsRRType::A) {
                        result.wildcard_dns = true;
                        result.wildcard_ip_sample = r.value;
                        break;
                    }
                }
                if (!result.wildcard_dns)
                    for (auto& r : recs)
                        if (r.type == DnsRRType::CNAME) {
                            result.wildcard_dns = true;
                            result.wildcard_ip_sample = "CNAME " + r.value;
                            break;
                        }
            }
        }

        if (opts.attempt_axfr && !dns_enum_interrupted()) {
            std::vector<std::string> ns_names;
            for (auto& r : result.records) if (r.type == DnsRRType::NS) ns_names.push_back(r.value);

            std::unordered_map<std::string, std::string> ns_ip;
            if (!ns_names.empty()) {
                std::vector<AsyncDnsJob> ns_jobs;
                for (auto& ns : ns_names) ns_jobs.push_back({ns, DnsRRType::A, ns});
                auto ns_results = dns_query_batch(ns_jobs, servers, opts.timeout_ms,
                                                   opts.active_concurrency, opts.use_edns0);
                for (auto& r : ns_results)
                    for (auto& rec : r.records)
                        if (rec.type == DnsRRType::A) { ns_ip[r.tag] = rec.value; break; }
            }

            for (auto& ns_name : ns_names) {
                if (dns_enum_interrupted()) break;
                auto it = ns_ip.find(ns_name);
                if (it == ns_ip.end() || it->second.empty()) continue;

                std::vector<DnsRecord> zone_recs;
                auto att = try_axfr(domain, ns_name, it->second, opts.timeout_ms, zone_recs);
                result.axfr_attempts.push_back(att);
                if (att.succeeded) {
                    result.records.insert(result.records.end(), zone_recs.begin(), zone_recs.end());
                    for (auto& r : zone_recs) {
                        if (r.name.empty()) continue;
                        std::string h = r.name;
                        if (!h.empty() && h.back() == '.') h.pop_back();
                        std::transform(h.begin(), h.end(), h.begin(), ::tolower);
                        if (!host_in_scope(h, domain)) continue;
                        auto& dh = result.hosts[h];
                        dh.hostname = h;
                        dh.sources.insert(DiscoverySource::ActiveZoneTransfer);
                        if (r.type == DnsRRType::A || r.type == DnsRRType::AAAA) dh.ips.insert(r.value);
                    }
                }
            }
        }
        if (!skip_active_subdomain_enum && !dns_enum_interrupted() &&
            (!result.wildcard_dns || opts.skip_wildcard_filter)) {
            std::vector<std::string> words = builtin_subdomain_wordlist();
            if (!opts.wordlist_file.empty()) {
                std::ifstream f(opts.wordlist_file);
                std::string line;
                while (f && std::getline(f, line)) {
                    if (!line.empty()) words.push_back(line);
                }
            }
            brute_force_batched(domain, words, servers, opts.timeout_ms, opts.brute_concurrency,
                                 opts.use_edns0, DiscoverySource::ActiveBruteForce, result.hosts);

            if (result.wildcard_dns && !opts.skip_wildcard_filter) {
                for (auto& [name, h] : result.hosts) {
                    if (h.ips.count(result.wildcard_ip_sample))
                        h.wildcard_suspect = true;
                }
            }
        }

        if (!dns_enum_interrupted()) {
            collect_email_security_batched(domain, servers, opts.timeout_ms, opts.retries,
                                            opts.active_concurrency, opts.extra_dkim_selectors,
                                            opts.use_edns0, result.mail_security);
            collect_dnssec_batched(domain, servers, opts.timeout_ms, opts.retries,
                                    opts.active_concurrency, opts.use_edns0, result.dnssec);
            if (opts.query_srv)
                collect_srv_batched(domain, servers, opts.timeout_ms, opts.retries,
                                     opts.active_concurrency, opts.use_edns0, result.srv_findings);
            if (opts.query_tlsa)
                collect_tlsa_batched(domain, opts.tlsa_ports, servers, opts.timeout_ms, opts.retries,
                                      opts.active_concurrency, opts.use_edns0, result.tlsa_findings);
            if (opts.query_sshfp)
                collect_sshfp_batched(domain, servers, opts.timeout_ms, opts.retries,
                                       opts.active_concurrency, opts.use_edns0, result.sshfp_findings);

            if (opts.query_email_crypto) {
                std::vector<std::string> locals = builtin_email_locals();
                locals.insert(locals.end(), opts.extra_email_locals.begin(), opts.extra_email_locals.end());
                collect_email_crypto_batched(domain, locals, servers, opts.timeout_ms, opts.retries,
                                              opts.active_concurrency, opts.use_edns0, result.records);
            }

            if (opts.nsec_walk && result.dnssec.dnskey_present)
                result.nsec_walk = run_nsec_walk(domain, servers, opts.timeout_ms, opts.nsec_walk_max_steps);
        }

        result.active_duration = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0);
    }

    if (opts.do_passive && !dns_enum_interrupted()) {
        auto t0 = std::chrono::steady_clock::now();

        std::vector<ParallelFetchRequest> reqs;
        if (opts.query_crtsh)
            reqs.push_back({"crtsh", "https://crt.sh/?q=%25." + domain + "&output=json"});
        if (opts.query_certspotter)
            reqs.push_back({"certspotter", "https://api.certspotter.com/v1/issuances?domain=" + domain +
                                            "&include_subdomains=true&expand=dns_names"});
        if (opts.query_wayback)
            reqs.push_back({"wayback", "http://web.archive.org/cdx/search/cdx?url=*." + domain +
                                        "&output=text&fl=original&collapse=urlkey&limit=5000"});
        if (opts.query_rdap)
            reqs.push_back({"rdap", "https://rdap.org/domain/" + domain});
        if (opts.query_hackertarget)
            reqs.push_back({"hackertarget", "https://api.hackertarget.com/hostsearch/?q=" + domain});
        if (opts.query_rapiddns)
            reqs.push_back({"rapiddns", "https://rapiddns.io/subdomain/" + domain + "?full=1&down=1"});
        if (opts.query_otx)
            reqs.push_back({"otx", "https://otx.alienvault.com/api/v1/indicators/domain/" + domain + "/passive_dns"});
        if (opts.query_urlscan)
            reqs.push_back({"urlscan", "https://urlscan.io/api/v1/search/?q=domain:" + domain});

        auto fetched = parallel_http_get(reqs, opts.passive_timeout_ms, opts.passive_concurrency);

        for (auto& r : fetched) {
            PassiveSourceStatus st;
            st.source_name = r.tag;
            std::string reason;
            if (looks_like_block_or_ratelimit(r.http_code, r.body, reason)) {
                st.rate_limited = true; st.detail = reason;
                result.passive_source_status.push_back(std::move(st));
                continue;
            }
            if (!r.ok) {
                st.detail = "request failed (http " + std::to_string(r.http_code) + ")";
                result.passive_source_status.push_back(std::move(st));
                continue;
            }

            size_t found = 0;
            try {
                if (r.tag == "crtsh") parse_crtsh(domain, r.body, result.hosts, found);
                else if (r.tag == "certspotter") parse_certspotter(domain, r.body, result.hosts, found);
                else if (r.tag == "wayback") parse_wayback(domain, r.body, opts.wayback_sample_cap,
                                                             result.hosts, result.wayback_urls_sample, found);
                else if (r.tag == "rdap") { result.domain_whois = parse_rdap(r.url, r.body); found = result.domain_whois.found ? 1 : 0; }
                else if (r.tag == "hackertarget") parse_hackertarget(domain, r.body, result.hosts, found);
                else if (r.tag == "rapiddns") parse_rapiddns(domain, r.body, result.hosts, found);
                else if (r.tag == "otx") parse_otx(domain, r.body, result.hosts, found);
                else if (r.tag == "urlscan") parse_urlscan(domain, r.body, result.hosts, found);
            } catch (...) {  }

            st.ok = true;
            st.items_found = found;
            st.detail = "ok";
            result.passive_source_status.push_back(std::move(st));
        }
        if (opts.query_asn && !dns_enum_interrupted()) {
            std::unordered_set<std::string> unique_ips;
            for (auto& [name, h] : result.hosts) for (auto& ip : h.ips) unique_ips.insert(ip);
            for (auto& r : result.records)
                if (r.type == DnsRRType::A || r.type == DnsRRType::AAAA) unique_ips.insert(r.value);

            std::vector<std::string> ip_list(unique_ips.begin(), unique_ips.end());
            result.asn_lookups = passive_asn_lookup_bulk(ip_list, opts.passive_timeout_ms);

            PassiveSourceStatus st;
            st.source_name = "team_cymru_asn";
            st.ok = !result.asn_lookups.empty();
            st.items_found = result.asn_lookups.size();
            st.detail = st.ok ? "ok" : "no results (empty IP set or lookup failed)";
            result.passive_source_status.push_back(st);

            if (opts.query_ripestat) {
                std::unordered_set<std::string> covered;
                for (auto& a : result.asn_lookups) covered.insert(a.ip);
                std::vector<std::string> missing;
                for (auto& ip : ip_list) if (!covered.count(ip)) missing.push_back(ip);

                PassiveSourceStatus rst;
                rst.source_name = "ripestat_asn";
                auto filled = passive_asn_ripestat(missing, opts.passive_timeout_ms, opts.passive_concurrency);
                for (auto& f : filled) result.asn_lookups.push_back(std::move(f));
                rst.items_found = filled.size();

                std::vector<std::string> asns_needing_names;
                for (auto& a : result.asn_lookups) if (!a.asn.empty() && a.as_name.empty()) asns_needing_names.push_back(a.asn);
                auto holders = ripestat_as_holders(asns_needing_names, opts.passive_timeout_ms, opts.passive_concurrency);
                size_t enriched = 0;
                for (auto& a : result.asn_lookups) {
                    auto it = holders.find(a.asn);
                    if (it != holders.end() && a.as_name.empty()) { a.as_name = it->second; ++enriched; }
                }

                rst.ok = !filled.empty() || enriched > 0;
                rst.detail = std::to_string(filled.size()) + " gap-filled IP(s), " +
                             std::to_string(enriched) + " AS name(s) enriched";
                result.passive_source_status.push_back(rst);
            }

            if (opts.query_bgp_siblings && !result.asn_lookups.empty()) {
                std::vector<std::string> asns;
                for (auto& a : result.asn_lookups) if (!a.asn.empty()) asns.push_back(a.asn);
                result.sibling_prefixes = passive_bgp_siblings(asns, opts.passive_timeout_ms);
            }
        }

        if (!dns_enum_interrupted()) {
            PassiveSourceStatus dork_status;
            run_google_dork(domain, opts, result.dork_hits, result.dork_query_status, dork_status);
            if (opts.google_dork) {
                if (opts.dork_discover_subdomains && !result.dork_hits.empty()) {
                    size_t dork_hosts_found = 0;
                    extract_hosts_from_dork_hits(domain, result.dork_hits, result.hosts, dork_hosts_found);
                    dork_status.detail += "  (" + std::to_string(dork_hosts_found) + " subdomain(s) extracted)";
                }
                result.passive_source_status.push_back(dork_status);
            }
        }

        result.passive_duration = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0);
    }
    if (opts.do_active && !dns_enum_interrupted()) {
        {
            std::vector<AsyncDnsJob> resolve_jobs;
            resolve_jobs.reserve(result.hosts.size() * 2);
            for (auto& [name, h] : result.hosts) {
                if (!h.ips.empty()) continue;
                resolve_jobs.push_back({name, DnsRRType::A, name});
                resolve_jobs.push_back({name, DnsRRType::AAAA, name});
            }
            if (!resolve_jobs.empty()) {
                auto resolved = dns_query_batch(resolve_jobs, servers, opts.timeout_ms,
                                                 opts.active_concurrency, opts.use_edns0);

                std::unordered_set<std::string> got_authoritative_reply;
                std::unordered_set<std::string> has_cname;
                for (auto& res : resolved) {
                    auto it = result.hosts.find(res.tag);
                    if (it == result.hosts.end()) continue;
                    for (auto& rec : res.records) {
                        if (rec.type == DnsRRType::A || rec.type == DnsRRType::AAAA)
                            it->second.ips.insert(rec.value);
                        else if (rec.type == DnsRRType::CNAME)
                            has_cname.insert(res.tag);
                    }
                    if (res.answered) got_authoritative_reply.insert(res.tag);
                }

                for (auto& tag : got_authoritative_reply) {
                    auto it = result.hosts.find(tag);
                    if (it != result.hosts.end() && it->second.ips.empty() && !has_cname.count(tag))
                        result.hosts.erase(it);
                }
            }
        }

        if (!skip_active_subdomain_enum && opts.mutate_wordlist && !dns_enum_interrupted() &&
            (!result.wildcard_dns || opts.skip_wildcard_filter))
            run_mutation_pass(domain, result.hosts, servers, opts.timeout_ms, opts.active_concurrency,
                               opts.use_edns0, opts.mutation_max_candidates);

        if (opts.check_takeovers && !dns_enum_interrupted())
            check_takeovers(result.hosts, servers, opts.timeout_ms, result.takeover_findings);

        if ((opts.ptr_sweep_self || opts.ptr_sweep_prefix) && !dns_enum_interrupted()) {
            std::unordered_set<std::string> all_ips;
            for (auto& [name, h] : result.hosts) for (auto& ip : h.ips) all_ips.insert(ip);
            for (auto& r : result.records)
                if (r.type == DnsRRType::A || r.type == DnsRRType::AAAA) all_ips.insert(r.value);
            run_ptr_sweep(all_ips, opts.ptr_sweep_prefix, opts.ptr_sweep_max_hosts, servers,
                          opts.timeout_ms, opts.active_concurrency, opts.use_edns0, result.ptr_sweep);
        }
    }

    return result;
}

const char* dns_rrtype_name(DnsRRType t) {
    switch (t) {
        case DnsRRType::A: return "A";
        case DnsRRType::NS: return "NS";
        case DnsRRType::CNAME: return "CNAME";
        case DnsRRType::SOA: return "SOA";
        case DnsRRType::PTR: return "PTR";
        case DnsRRType::MX: return "MX";
        case DnsRRType::TXT: return "TXT";
        case DnsRRType::AAAA: return "AAAA";
        case DnsRRType::SRV: return "SRV";
        case DnsRRType::NAPTR: return "NAPTR";
        case DnsRRType::DS: return "DS";
        case DnsRRType::RRSIG: return "RRSIG";
        case DnsRRType::NSEC: return "NSEC";
        case DnsRRType::NSEC3: return "NSEC3";
        case DnsRRType::DNSKEY: return "DNSKEY";
        case DnsRRType::TLSA: return "TLSA";
        case DnsRRType::CAA: return "CAA";
        case DnsRRType::AXFR: return "AXFR";
        case DnsRRType::OPT: return "OPT";
        case DnsRRType::HINFO: return "HINFO";
        case DnsRRType::DNAME: return "DNAME";
        case DnsRRType::SSHFP: return "SSHFP";
        case DnsRRType::NSEC3PARAM: return "NSEC3PARAM";
        case DnsRRType::CDS: return "CDS";
        case DnsRRType::CDNSKEY: return "CDNSKEY";
        case DnsRRType::OPENPGPKEY: return "OPENPGPKEY";
        case DnsRRType::SMIMEA: return "SMIMEA";
        case DnsRRType::SVCB: return "SVCB";
        case DnsRRType::HTTPS: return "HTTPS";
        default: return "ANY";
    }
}

namespace {

std::string sanitize_echo(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c < 0x20 || c == 0x7F) { out += '?'; continue; }
        if (c == 0xC2 && i + 1 < s.size()) {
            unsigned char d = static_cast<unsigned char>(s[i + 1]);
            if (d >= 0x80 && d <= 0x9F) { out += '?'; ++i; continue; }
        }
        out += static_cast<char>(c);
    }
    return out;
}

}

namespace {

std::string report_date_only(const std::string& iso) {
    auto pos = iso.find('T');
    return pos == std::string::npos ? iso : iso.substr(0, pos);
}

std::string report_thousands(long long v) {
    std::string s = std::to_string(v);
    bool neg = !s.empty() && s[0] == '-';
    std::string digits = neg ? s.substr(1) : s;
    std::string out;
    int cnt = 0;
    for (auto it = digits.rbegin(); it != digits.rend(); ++it) {
        if (cnt && cnt % 3 == 0) out.push_back(',');
        out.push_back(*it);
        ++cnt;
    }
    std::reverse(out.begin(), out.end());
    return (neg ? "-" : "") + out;
}

void report_section(const std::string& title) {
    std::cout << "\n" << color::bold << color::green << title << color::reset << "\n"
               << std::string(72, '-') << "\n";
}

void report_columns(const std::vector<std::string>& names_in, const std::string& fg = "",
                     size_t max_cols = 4, size_t gap = 2, size_t width_cap = 30) {
    if (names_in.empty()) return;
    std::vector<std::string> names;
    names.reserve(names_in.size());
    for (auto& n : names_in) names.push_back(sanitize_echo(n));
    size_t cols = std::max<size_t>(1, std::min(max_cols, names.size()));

    std::vector<size_t> col_width(cols, 0);
    for (size_t i = 0; i < names.size(); ++i)
        col_width[i % cols] = std::max(col_width[i % cols], std::min(names[i].size(), width_cap));

    for (size_t i = 0; i < names.size(); ++i) {
        size_t c = i % cols;
        if (fg.empty()) std::cout << names[i];
        else std::cout << fg << names[i] << color::reset;
        bool last_in_row = (c + 1 == cols) || (i + 1 == names.size());
        if (!last_in_row) {
            size_t pad = names[i].size() < col_width[c] ? (col_width[c] - names[i].size()) : 0;
            std::cout << std::string(pad + gap, ' ');
        }
        if ((i + 1) % cols == 0) std::cout << "\n";
    }
    if (names.size() % cols != 0) std::cout << "\n";
}

int report_mx_priority(const std::string& value) {
    try { return std::stoi(value); } catch (...) { return 0; }
}

}

namespace {

void run_stage2_followups(DnsEnumResult& r, const DnsEnumOptions& opts,
                           const std::unordered_set<std::string>& hosts_before) {
    if (!opts.do_active || dns_enum_interrupted()) return;

    std::unordered_map<std::string, DiscoveredHost> fresh;
    for (auto& [name, h] : r.hosts)
        if (!hosts_before.count(name)) fresh.emplace(name, h);
    if (fresh.empty()) return;

    auto servers = active_server_list();
    if (opts.check_takeovers)
        check_takeovers(fresh, servers, opts.timeout_ms, r.takeover_findings);

    if ((opts.ptr_sweep_self || opts.ptr_sweep_prefix) && !dns_enum_interrupted()) {
        std::unordered_set<std::string> known_ips;
        for (auto& [name, h] : r.hosts)
            if (hosts_before.count(name)) for (auto& ip : h.ips) known_ips.insert(ip);
        for (auto& rec : r.records)
            if (rec.type == DnsRRType::A || rec.type == DnsRRType::AAAA) known_ips.insert(rec.value);

        std::unordered_set<std::string> new_ips;
        for (auto& [name, h] : fresh)
            for (auto& ip : h.ips) if (!known_ips.count(ip)) new_ips.insert(ip);

        if (!new_ips.empty()) {
            PtrSweepResult extra;
            run_ptr_sweep(new_ips, opts.ptr_sweep_prefix, opts.ptr_sweep_max_hosts, servers,
                          opts.timeout_ms, opts.active_concurrency, opts.use_edns0, extra);
            r.ptr_sweep.attempted = true;
            r.ptr_sweep.hosts_checked += extra.hosts_checked;
            if (!extra.prefix_swept.empty())
                r.ptr_sweep.prefix_swept += (r.ptr_sweep.prefix_swept.empty() ? "" : ", ") + extra.prefix_swept;
            r.ptr_sweep.ptrs.insert(r.ptr_sweep.ptrs.end(), extra.ptrs.begin(), extra.ptrs.end());
        }
    }
}

}

void print_dns_enum_result(const DnsEnumResult& r_in, const DnsEnumOptions& opts) {
    DnsEnumResult r = r_in;
    if (opts.run_stage2 && !r.stage2.attempted && !dns_enum_interrupted()) {
        std::unordered_set<std::string> hosts_before;
        for (auto& [name, h] : r.hosts) hosts_before.insert(name);
        r.stage2 = run_stage2_subdomain_enum(r.domain, opts.stage2_timeout_ms, &r.hosts,
                                              opts.active_concurrency, opts.use_edns0,
                                              opts.retries);
        run_stage2_followups(r, opts, hosts_before);
    }

    auto flag = [](bool b) { return b ? (color::green + "Yes" + color::reset)
                                       : (color::red + "No" + color::reset); };

    std::cout << "\n" << color::bold << color::cyan << "DNS ENUMERATION: " << color::reset
               << color::white << r.domain << color::reset << "\n";

    report_section("APEX RECORDS");
    std::vector<std::string> ns_names;
    std::vector<std::string> mx_values;
    for (auto& rec : r.records) {
        if (rec.source.rfind("axfr", 0) == 0) continue;
        if (rec.type == DnsRRType::NS) { ns_names.push_back(rec.value); continue; }
        if (rec.type == DnsRRType::MX) { mx_values.push_back(rec.value); continue; }
    }
    std::sort(ns_names.begin(), ns_names.end());
    ns_names.erase(std::unique(ns_names.begin(), ns_names.end()), ns_names.end());
    std::sort(mx_values.begin(), mx_values.end(), [](const std::string& a, const std::string& b) {
        int pa = report_mx_priority(a), pb = report_mx_priority(b);
        return pa != pb ? pa < pb : a < b;
    });

    for (auto& rec : r.records) {
        if (rec.source.rfind("axfr", 0) == 0) continue;
        if (rec.type == DnsRRType::NS || rec.type == DnsRRType::MX) continue;
        std::cout << color::yellow << std::left << std::setw(8) << dns_rrtype_name(rec.type)
                   << color::reset << ": " << sanitize_echo(rec.value);
        if (rec.type == DnsRRType::A || rec.type == DnsRRType::AAAA)
            std::cout << color::dim << " (ttl=" << rec.ttl << ")" << color::reset;
        std::cout << "\n";
    }
    if (!ns_names.empty()) {
        std::cout << color::yellow << std::left << std::setw(8) << "NS" << color::reset << ": ";
        for (size_t i = 0; i < ns_names.size(); ++i) std::cout << (i ? ", " : "") << sanitize_echo(ns_names[i]);
        std::cout << "\n";
    }
    if (!mx_values.empty()) {
        std::cout << color::yellow << std::left << std::setw(8) << "MX" << color::reset << ": ";
        for (size_t i = 0; i < mx_values.size(); ++i) std::cout << (i ? ", " : "") << sanitize_echo(mx_values[i]);
        std::cout << "\n";
    }

    if (r.wildcard_dns) {
        std::cout << "\n" << color::bold << color::yellow << "WILDCARD DETECTED: " << color::reset
                   << "*." << r.domain << " -> " << sanitize_echo(r.wildcard_ip_sample) << "\n";
    }

    report_section("EMAIL SECURITY");
    std::cout << "SPF      : " << flag(r.mail_security.has_spf);
    if (r.mail_security.has_spf) {
        std::string low = r.mail_security.spf_record;
        std::transform(low.begin(), low.end(), low.begin(), ::tolower);
        if (low.find("google") != std::string::npos) std::cout << color::dim << " (includes Google)" << color::reset;
    }
    std::cout << "\nDMARC    : " << flag(r.mail_security.has_dmarc)
               << "\nDKIM     : ";
    if (r.mail_security.dkim_selectors_found.empty()) {
        std::cout << color::red << "No" << color::reset;
    } else {
        bool first = true;
        for (auto& [sel, val] : r.mail_security.dkim_selectors_found) { std::cout << (first ? "" : ", ") << sel; first = false; }
    }
    std::cout << "\nBIMI     : " << flag(r.mail_security.has_bimi)
               << "\nMTA-STS  : " << flag(r.mail_security.has_mta_sts_dns)
               << "\nTLS-RPT  : " << flag(r.mail_security.has_tls_rpt) << "\n";

    report_section("DNSSEC");
    std::cout << "DNSKEY   : " << flag(r.dnssec.dnskey_present)
               << "\nRRSIG    : " << flag(r.dnssec.rrsig_seen)
               << "\nDS       : " << flag(r.dnssec.ds_present_at_parent) << "\n";
    if (r.dnssec.nsec3param_present) std::cout << "NSEC3    : " << flag(true) << "\n";
    if (r.dnssec.cds_present || r.dnssec.cdnskey_present)
        std::cout << "ROLLOVER : CDS/CDNSKEY published\n";
    if (r.nsec_walk.attempted && r.nsec_walk.zone_signed && !r.nsec_walk.names_from_bitmap_gaps.empty())
        std::cout << "NSEC walk: " << r.nsec_walk.names_from_bitmap_gaps.size() << " name(s) discovered"
                   << (r.nsec_walk.wrapped ? " (full loop)" : "") << "\n";

    if (r.domain_whois.found) {
        report_section("WHOIS");
        std::cout << "Registrar   " << sanitize_echo(r.domain_whois.registrar) << "\n"
                   << "Created     " << sanitize_echo(report_date_only(r.domain_whois.created)) << "\n"
                   << "Updated     " << sanitize_echo(report_date_only(r.domain_whois.updated)) << "\n"
                   << "Expires     " << sanitize_echo(report_date_only(r.domain_whois.expires)) << "\n";
    }

    if (!r.asn_lookups.empty()) {
        std::map<std::string, std::string> asn_name;
        std::map<std::string, std::vector<const AsnInfo*>> by_asn;
        for (auto& a : r.asn_lookups) {
            by_asn[a.asn].push_back(&a);
            if (!asn_name.count(a.asn)) asn_name[a.asn] = a.as_name;
        }
        for (auto& [asn, items] : by_asn) {
            report_section("INFRASTRUCTURE (AS" + sanitize_echo(asn) + (asn_name[asn].empty() ? "" : (" - " + sanitize_echo(asn_name[asn]))) + ")");
            for (auto* a : items) {
                std::cout << sanitize_echo(a->ip) << std::string(a->ip.size() < 16 ? 16 - a->ip.size() : 2, ' ');
                if (!a->prefix.empty()) {
                    std::cout << "(" << sanitize_echo(a->prefix);
                    if (!a->country.empty()) std::cout << ", " << sanitize_echo(a->country);
                    std::cout << ")";
                }
                std::cout << "\n";
            }
        }
        if (!r.sibling_prefixes.empty()) {
            std::cout << color::dim << "Sibling prefixes: ";
            for (size_t i = 0; i < r.sibling_prefixes.size(); ++i)
                std::cout << (i ? ", " : "") << "AS" << sanitize_echo(r.sibling_prefixes[i].asn) << " " << sanitize_echo(r.sibling_prefixes[i].prefix);
            std::cout << color::reset << "\n";
        }
    }

    report_section("SUBDOMAINS (" + std::to_string(r.hosts.size()) + " unique)");
    {
        std::map<std::string, std::vector<std::string>> by_ip;
        std::vector<std::string> unresolved;
        for (auto& [name, h] : r.hosts) {
            if (h.ips.empty()) { unresolved.push_back(name); continue; }
            for (auto& ip : h.ips) by_ip[ip].push_back(name);
        }
        std::vector<std::pair<std::string, std::vector<std::string>>> groups(by_ip.begin(), by_ip.end());
        std::sort(groups.begin(), groups.end(), [](auto& a, auto& b) {
            return a.second.size() != b.second.size() ? a.second.size() > b.second.size() : a.first < b.first;
        });
        for (auto& [ip, names] : groups) {
            std::sort(names.begin(), names.end());
            std::cout << color::bold << "IP: " << color::reset << color::cyan << sanitize_echo(ip) << color::reset
                       << " (" << names.size() << (names.size() == 1 ? " host)" : " hosts)") << "\n";
            report_columns(names, color::yellow);
            std::cout << "\n";
        }
        if (!unresolved.empty()) {
            std::sort(unresolved.begin(), unresolved.end());
            std::cout << color::dim << "Unresolved (" << unresolved.size()
                       << (unresolved.size() == 1 ? " host):" : " hosts):") << color::reset << "\n";
            report_columns(unresolved, color::yellow);
        }
    }

    if (!r.takeover_findings.empty()) {
        report_section("POSSIBLE SUBDOMAIN TAKEOVERS");
        for (auto& f : r.takeover_findings) {
            std::cout << color::red << color::bold << sanitize_echo(f.hostname) << color::reset
                       << " -> " << sanitize_echo(f.matched_service)
                       << (f.http_confirmed ? (color::red + "  [HTTP-CONFIRMED]" + color::reset)
                                             : (color::dim + "  [unconfirmed]" + color::reset)) << "\n";
            std::cout << "  chain: ";
            for (size_t i = 0; i < f.cname_chain.size(); ++i) std::cout << (i ? " -> " : "") << sanitize_echo(f.cname_chain[i]);
            std::cout << "\n";
        }
    }

    if (!r.srv_findings.empty() || !r.tlsa_findings.empty() || !r.sshfp_findings.empty()) {
        report_section("SERVICE RECORDS");
        for (auto& s : r.srv_findings)
            std::cout << "SRV   " << sanitize_echo(s.service) << " -> " << sanitize_echo(s.target) << ":" << s.port
                       << color::dim << " (prio=" << s.priority << ")" << color::reset << "\n";
        for (auto& t : r.tlsa_findings)
            std::cout << "TLSA  " << sanitize_echo(t.service) << " usage=" << (int)t.cert_usage << "\n";
        for (auto& f : r.sshfp_findings)
            std::cout << "SSHFP algo=" << (int)f.algorithm << " " << f.fingerprint_hex << "\n";
    }

    if (!r.dork_hits.empty()) {
        report_section("GOOGLE DORK HITS");
        for (auto& h : r.dork_hits) std::cout << "[" << sanitize_echo(h.query) << "] " << sanitize_echo(h.title) << " - " << sanitize_echo(h.url) << "\n";
    }

    if (!r.axfr_attempts.empty()) {
        report_section("ZONE TRANSFER (AXFR)");
        size_t succeeded = 0;
        for (auto& a : r.axfr_attempts) if (a.succeeded) ++succeeded;
        if (succeeded == 0) {
            std::cout << "All " << r.axfr_attempts.size() << " nameserver(s) refused or returned empty zone\n";
        } else {
            for (auto& a : r.axfr_attempts) {
                if (a.succeeded)
                    std::cout << color::red << color::bold << "SUCCEEDED" << color::reset << " against "
                               << sanitize_echo(a.ns_host) << " (" << sanitize_echo(a.ns_ip) << ") - " << a.records_pulled
                               << " records pulled. Full zone contents exposed.\n";
                else
                    std::cout << color::green << "refused" << color::reset << "  " << sanitize_echo(a.ns_host)
                               << " (" << sanitize_echo(a.ns_ip) << ")\n";
            }
        }
    }

    if (!r.ptr_sweep.ptrs.empty() && opts.verbose) {
        report_section("REVERSE PTR SWEEP");
        for (auto& [ip, name] : r.ptr_sweep.ptrs) std::cout << sanitize_echo(ip) << " -> " << sanitize_echo(name) << "\n";
    }

    report_section("STATISTICS");
    std::unordered_set<std::string> unique_ips;
    for (auto& [name, h] : r.hosts) for (auto& ip : h.ips) unique_ips.insert(ip);
    std::cout << std::left << std::setw(18) << "Total Subdomains" << ": " << r.hosts.size() << "\n"
               << std::left << std::setw(18) << "Unique IPs" << ": " << unique_ips.size() << "\n";

    std::vector<std::string> src_parts;
    std::vector<std::string> issue_parts;
    for (auto& s : r.passive_source_status) {
        if (s.ok && s.items_found > 0) src_parts.push_back(s.source_name + "(" + std::to_string(s.items_found) + ")");
        if (!s.ok || s.rate_limited) issue_parts.push_back(s.source_name + ": " + s.detail);
    }
    if (!src_parts.empty()) {
        std::cout << std::left << std::setw(18) << "Sources" << ": ";
        for (size_t i = 0; i < src_parts.size(); ++i) std::cout << (i ? ", " : "") << src_parts[i];
        std::cout << "\n";
    }
    if (!issue_parts.empty()) {
        std::cout << std::left << std::setw(18) << "Passive issues" << ": " << color::dim;
        for (size_t i = 0; i < issue_parts.size(); ++i) std::cout << (i ? ", " : "") << issue_parts[i];
        std::cout << color::reset << "\n";
    }
    std::cout << std::left << std::setw(18) << "Active Phase" << ": " << r.active_duration.count() << "ms\n"
               << std::left << std::setw(18) << "Passive Phase" << ": " << report_thousands(r.passive_duration.count()) << "ms\n";

    if (opts.run_stage2)
        print_stage2_subdomain_result(r.stage2, false);
}

bool save_dns_enum_result(const DnsEnumResult& r, const std::string& path) {
    if (path.empty()) return false;
    json j;
    j["domain"] = r.domain;
    j["wildcard_dns"] = r.wildcard_dns;
    j["wildcard_ip_sample"] = r.wildcard_ip_sample;

    j["records"] = json::array();
    for (auto& rec : r.records)
        j["records"].push_back({{"type", dns_rrtype_name(rec.type)}, {"name", rec.name},
                                 {"value", rec.value}, {"ttl", rec.ttl}, {"source", rec.source}});

    j["axfr_attempts"] = json::array();
    for (auto& a : r.axfr_attempts)
        j["axfr_attempts"].push_back({{"ns_host", a.ns_host}, {"ns_ip", a.ns_ip},
                                       {"succeeded", a.succeeded}, {"records_pulled", a.records_pulled},
                                       {"error", a.error}});

    j["hosts"] = json::array();
    for (auto& [name, h] : r.hosts) {
        json hj;
        hj["hostname"] = h.hostname;
        hj["ips"] = h.ips;
        hj["wildcard_suspect"] = h.wildcard_suspect;
        json srcs = json::array();
        for (auto s : h.sources) {
            switch (s) {
                case DiscoverySource::ActiveBruteForce: srcs.push_back("active_bruteforce"); break;
                case DiscoverySource::ActiveMutatedBruteForce: srcs.push_back("active_mutated_bruteforce"); break;
                case DiscoverySource::ActiveZoneTransfer: srcs.push_back("active_axfr"); break;
                case DiscoverySource::ActiveRecordChain: srcs.push_back("active_record_chain"); break;
                case DiscoverySource::ActiveSrv: srcs.push_back("active_srv"); break;
                case DiscoverySource::ActivePtrSweep: srcs.push_back("active_ptr_sweep"); break;
                case DiscoverySource::ActiveNsecWalk: srcs.push_back("active_nsec_walk"); break;
                case DiscoverySource::PassiveCertLog: srcs.push_back("passive_crtsh"); break;
                case DiscoverySource::PassiveCertspotter: srcs.push_back("passive_certspotter"); break;
                case DiscoverySource::PassiveWayback: srcs.push_back("passive_wayback"); break;
                case DiscoverySource::PassiveRdap: srcs.push_back("passive_rdap"); break;
                case DiscoverySource::PassiveHackertarget: srcs.push_back("passive_hackertarget"); break;
                case DiscoverySource::PassiveRapidDns: srcs.push_back("passive_rapiddns"); break;
                case DiscoverySource::PassiveOtx: srcs.push_back("passive_otx"); break;
                case DiscoverySource::PassiveUrlscan: srcs.push_back("passive_urlscan"); break;
                case DiscoverySource::PassiveDork: srcs.push_back("passive_dork"); break;
                case DiscoverySource::PassiveRipestat: srcs.push_back("passive_ripestat"); break;
                case DiscoverySource::PassiveThcIp: srcs.push_back("passive_thc_ip"); break;
                case DiscoverySource::PassiveSubdomainCenter: srcs.push_back("passive_subdomain_center"); break;
                case DiscoverySource::PassiveDomainee: srcs.push_back("passive_domainee"); break;
            }
        }
        hj["sources"] = srcs;
        j["hosts"].push_back(hj);
    }

    j["srv_findings"] = json::array();
    for (auto& s : r.srv_findings)
        j["srv_findings"].push_back({{"service", s.service}, {"target", s.target}, {"port", s.port},
                                      {"priority", s.priority}, {"weight", s.weight}});

    j["tlsa_findings"] = json::array();
    for (auto& t : r.tlsa_findings)
        j["tlsa_findings"].push_back({{"service", t.service}, {"cert_usage", t.cert_usage},
                                       {"selector", t.selector}, {"matching_type", t.matching_type},
                                       {"data_hex", t.data_hex}});
                                       
    j["sshfp_findings"] = json::array();
    for (auto& f : r.sshfp_findings)
        j["sshfp_findings"].push_back({{"algorithm", f.algorithm}, {"fp_type", f.fp_type},
                                        {"fingerprint_hex", f.fingerprint_hex}});

    j["takeover_findings"] = json::array();
    for (auto& f : r.takeover_findings)
        j["takeover_findings"].push_back({{"hostname", f.hostname}, {"cname_chain", f.cname_chain},
                                           {"matched_service", f.matched_service},
                                           {"http_confirmed", f.http_confirmed},
                                           {"fingerprint_snippet", f.fingerprint_snippet}});

    j["mail_security"] = {
        {"spf", {{"present", r.mail_security.has_spf}, {"record", r.mail_security.spf_record}}},
        {"dmarc", {{"present", r.mail_security.has_dmarc}, {"record", r.mail_security.dmarc_record}}},
        {"bimi", {{"present", r.mail_security.has_bimi}, {"record", r.mail_security.bimi_record}}},
        {"mta_sts_dns", {{"present", r.mail_security.has_mta_sts_dns}, {"record", r.mail_security.mta_sts_dns_record}}},
        {"tls_rpt", {{"present", r.mail_security.has_tls_rpt}, {"record", r.mail_security.tls_rpt_record}}},
        {"mx_hosts", r.mail_security.mx_hosts},
    };
    json dkim = json::array();
    for (auto& [sel, val] : r.mail_security.dkim_selectors_found)
        dkim.push_back({{"selector", sel}, {"record", val}});
    j["mail_security"]["dkim_selectors_found"] = dkim;

    j["dnssec"] = {{"dnskey_present", r.dnssec.dnskey_present}, {"dnskey_count", r.dnssec.dnskey_count},
                    {"rrsig_seen", r.dnssec.rrsig_seen}, {"ds_present_at_parent", r.dnssec.ds_present_at_parent},
                    {"nsec3param_present", r.dnssec.nsec3param_present},
                    {"cds_present", r.dnssec.cds_present}, {"cdnskey_present", r.dnssec.cdnskey_present}};
    j["nsec_walk"] = {{"attempted", r.nsec_walk.attempted}, {"zone_signed", r.nsec_walk.zone_signed},
                       {"wrapped", r.nsec_walk.wrapped}, {"names", r.nsec_walk.names_from_bitmap_gaps},
                       {"note", r.nsec_walk.note}};

    j["whois"] = {{"found", r.domain_whois.found}, {"registrar", r.domain_whois.registrar},
                   {"created", r.domain_whois.created}, {"updated", r.domain_whois.updated},
                   {"expires", r.domain_whois.expires}, {"statuses", r.domain_whois.statuses},
                   {"nameservers", r.domain_whois.nameservers}};

    j["asn_lookups"] = json::array();
    for (auto& a : r.asn_lookups)
        j["asn_lookups"].push_back({{"ip", a.ip}, {"asn", a.asn}, {"as_name", a.as_name},
                                     {"prefix", a.prefix}, {"country", a.country},
                                     {"registry", a.registry}, {"allocated", a.allocated},
                                     {"source", a.source}});

    j["sibling_prefixes"] = json::array();
    for (auto& p : r.sibling_prefixes)
        j["sibling_prefixes"].push_back({{"asn", p.asn}, {"prefix", p.prefix}, {"description", p.description}});

    j["ptr_sweep"] = {{"attempted", r.ptr_sweep.attempted}, {"prefix_swept", r.ptr_sweep.prefix_swept},
                       {"hosts_checked", r.ptr_sweep.hosts_checked}};
    json ptr_list = json::array();
    for (auto& [ip, name] : r.ptr_sweep.ptrs) ptr_list.push_back({{"ip", ip}, {"ptr", name}});
    j["ptr_sweep"]["results"] = ptr_list;

    j["dork_hits"] = json::array();
    for (auto& h : r.dork_hits)
        j["dork_hits"].push_back({{"query", h.query}, {"title", h.title}, {"url", h.url}, {"snippet", h.snippet}});
    j["dork_query_status"] = json::array();
    for (auto& s : r.dork_query_status)
        j["dork_query_status"].push_back({{"query", s.query}, {"http_status", s.http_status},
                                           {"blocked", s.blocked}, {"block_reason", s.block_reason},
                                           {"result_count", s.result_count}});

    j["passive_source_status"] = json::array();
    for (auto& s : r.passive_source_status)
        j["passive_source_status"].push_back({{"source", s.source_name}, {"ok", s.ok},
                                                {"rate_limited", s.rate_limited}, {"detail", s.detail},
                                                {"items_found", s.items_found}});

    j["wayback_sample"] = r.wayback_urls_sample;
    j["timing_ms"] = {{"active", r.active_duration.count()}, {"passive", r.passive_duration.count()},
                       {"stage2", r.stage2.duration.count()}};

    j["stage2"] = {{"attempted", r.stage2.attempted}, {"hostnames", r.stage2.hostnames}};
    json stage2_status = json::array();
    for (auto& s : r.stage2.source_status)
        stage2_status.push_back({{"source", s.source_name}, {"ok", s.ok},
                                  {"detail", s.detail}, {"items_found", s.items_found}});
    j["stage2"]["source_status"] = stage2_status;

    std::string text;
    try {
        text = j.dump(2, ' ', false, json::error_handler_t::replace);
    } catch (const std::exception&) {
        return false;
    }
    std::ofstream out(path);
    if (!out) return false;
    out << text;
    return true;
}

namespace {

struct Stage2FetchResult {
    bool ok = false;
    long http_code = 0;
    std::string body;
    std::string error;
};

Stage2FetchResult stage2_http_get(const std::string& url,
                                   const std::vector<std::pair<std::string, std::string>>& headers,
                                   long timeout_ms) {
    Stage2FetchResult out;
    if (dns_enum_interrupted()) { out.error = "interrupted"; return out; }
    CURL* curl = curl_easy_init();
    if (!curl) { out.error = "curl_easy_init failed"; return out; }

    curl_slist* hdr_list = nullptr;
    for (auto& [k, v] : headers) {
        std::string line = k + ": " + v;
        hdr_list = curl_slist_append(hdr_list, line.c_str());
    }

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &out.body);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, timeout_ms);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 5L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "shiv-dns-enum/1.0");
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_apply_abort_on_interrupt(curl);
    curl_restrict_protocols(curl);
    if (hdr_list) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdr_list);

    CURLcode rc = curl_easy_perform(curl);
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    out.http_code = code;
    out.ok = (rc == CURLE_OK && code >= 200 && code < 400);
    if (rc != CURLE_OK) out.error = curl_easy_strerror(rc);
    else if (!out.ok) out.error = "http " + std::to_string(code);

    if (hdr_list) curl_slist_free_all(hdr_list);
    curl_easy_cleanup(curl);
    return out;
}

std::vector<std::string> stage2_parse_thcip(const std::string& body) {
    std::vector<std::string> out;
    std::istringstream ss(body);
    std::string line;
    while (std::getline(ss, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
            line.pop_back();
        if (line.empty()) continue;
        if (line.rfind(";;", 0) == 0) continue;
        out.push_back(line);
    }
    return out;
}

std::vector<std::string> stage2_parse_subdomain_center(const std::string& body) {
    std::vector<std::string> out;
    json j = json::parse(body, nullptr, false);
    if (j.is_discarded() || !j.is_array()) return out;
    for (auto& e : j) if (e.is_string()) out.push_back(e.get<std::string>());
    return out;
}

std::vector<std::string> stage2_parse_domainee(const std::string& body) {
    std::vector<std::string> out;
    json j = json::parse(body, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return out;
    auto ok = j.find("ok");
    if (ok == j.end() || !ok->is_boolean() || !ok->get<bool>()) return out;
    auto data = j.find("data");
    if (data == j.end() || !data->is_object()) return out;
    auto subs = data->find("subdomains");
    if (subs == data->end() || !subs->is_array()) return out;
    for (const auto& e : *subs) {
        std::string host = json_get_string(e, "host");
        if (!host.empty()) out.push_back(std::move(host));
    }
    return out;
}

std::string stage2_normalize(std::string h) {
    while (!h.empty() && h.back() == '.') h.pop_back();
    std::transform(h.begin(), h.end(), h.begin(), ::tolower);
    return h;
}

bool stage2_in_scope(const std::string& normalized, const std::string& domain) {
    return host_in_scope(normalized, domain);
}

}

Stage2SubdomainResult run_stage2_subdomain_enum(const std::string& domain, int timeout_ms,
                                                 std::unordered_map<std::string, DiscoveredHost>* merge_into,
                                                 int resolve_concurrency, bool use_edns0, int retries) {
    Stage2SubdomainResult result;
    result.attempted = true;
    if (!valid_domain_name(domain)) return result;
    auto t0 = std::chrono::steady_clock::now();

    struct SourceDef {
        std::string name;
        std::string url;
        std::vector<std::pair<std::string, std::string>> headers;
        std::vector<std::string> (*parser)(const std::string&);
        DiscoverySource tag;
    };
    const std::vector<SourceDef> sources = {
        {"thc.org", "https://ip.thc.org/sb/" + domain, {}, stage2_parse_thcip, DiscoverySource::PassiveThcIp},
        {"subdomain.center", "https://api.subdomain.center/?domain=" + domain,
         {{"Referer", "https://www.subdomain.center/"}, {"Origin", "https://www.subdomain.center"}},
         stage2_parse_subdomain_center, DiscoverySource::PassiveSubdomainCenter},
        {"domainee.dev", "https://api.domainee.dev/v1/tools/subdomain-finder?domain=" + domain, {},
         stage2_parse_domainee, DiscoverySource::PassiveDomainee},
    };

    std::unordered_set<std::string> seen;
    for (auto& src : sources) {
        if (dns_enum_interrupted()) break;
        Stage2SourceStatus st;
        st.source_name = src.name;

        auto r = stage2_http_get(src.url, src.headers, timeout_ms);
        if (!r.ok) {
            st.detail = !r.error.empty() ? r.error : ("http " + std::to_string(r.http_code));
            result.source_status.push_back(std::move(st));
            continue;
        }

        std::vector<std::string> found;
        try {
            found = src.parser(r.body);
        } catch (const std::exception&) {
            st.detail = "unexpected response format";
            result.source_status.push_back(std::move(st));
            continue;
        }
        size_t added = 0;
        for (auto& raw : found) {
            std::string norm = stage2_normalize(raw);
            if (norm.empty() || !stage2_in_scope(norm, domain)) continue;

            if (seen.insert(norm).second) {
                result.hostnames.push_back(norm);
                ++added;
            }
            if (merge_into) {
                auto& dh = (*merge_into)[norm];
                dh.hostname = norm;
                dh.sources.insert(src.tag);
            }
        }

        st.ok = true;
        st.items_found = added;
        st.detail = "ok";
        result.source_status.push_back(std::move(st));
    }

    std::sort(result.hostnames.begin(), result.hostnames.end());
    result.duration = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0);

    if (!result.hostnames.empty() && !dns_enum_interrupted()) {
        auto t1 = std::chrono::steady_clock::now();
        auto servers = active_server_list();

        std::vector<AsyncDnsJob> resolve_jobs;
        resolve_jobs.reserve(result.hostnames.size() * 2);
        for (auto& name : result.hostnames) {
            resolve_jobs.push_back({name, DnsRRType::A, name});
            resolve_jobs.push_back({name, DnsRRType::AAAA, name});
        }

        auto resolved = batch_with_retry(resolve_jobs, servers, timeout_ms,
                                          retries, resolve_concurrency, use_edns0);

        std::unordered_set<std::string> got_authoritative_reply;
        std::unordered_set<std::string> has_cname;
        for (auto& r : resolved) {
            if (r.answered) got_authoritative_reply.insert(r.tag);
            for (auto& rec : r.records) {
                if (rec.type == DnsRRType::A || rec.type == DnsRRType::AAAA)
                    result.host_ips[r.tag].insert(rec.value);
                else if (rec.type == DnsRRType::CNAME)
                    has_cname.insert(r.tag);
            }
        }

        std::vector<std::string> survivors;
        std::unordered_set<std::string> confirmed_dead;
        survivors.reserve(result.hostnames.size());
        for (auto& name : result.hostnames) {
            bool has_addr = result.host_ips.count(name) && !result.host_ips[name].empty();
            if (has_addr) {
                survivors.push_back(name);
            } else if (has_cname.count(name)) {
                survivors.push_back(name);
            } else if (!got_authoritative_reply.count(name)) {
                result.unresolved.push_back(name);
                survivors.push_back(name);
            } else {
                confirmed_dead.insert(name);
            }
        }
        result.hostnames = std::move(survivors);
        std::sort(result.unresolved.begin(), result.unresolved.end());

        if (merge_into) {
            for (auto& name : result.hostnames) {
                auto it = merge_into->find(name);
                if (it == merge_into->end()) continue;
                auto ips_it = result.host_ips.find(name);
                if (ips_it != result.host_ips.end())
                    it->second.ips.insert(ips_it->second.begin(), ips_it->second.end());
            }
            for (auto& name : confirmed_dead) {
                auto it = merge_into->find(name);
                if (it != merge_into->end() && it->second.ips.empty())
                    merge_into->erase(it);
            }
        }

        result.resolve_duration = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t1);
    }

    return result;
}

void print_stage2_subdomain_result(const Stage2SubdomainResult& r, bool show_subdomain_list) {
    report_section("STAGE 2: PASSIVE SUBDOMAIN SOURCES (thc.org / subdomain.center / domainee.dev)");

    for (auto& s : r.source_status) {
        std::cout << (s.ok ? color::green : color::red) << std::left << std::setw(20) << s.source_name
                   << color::reset << ": ";
        if (s.ok) std::cout << s.items_found << " new host(s)\n";
        else      std::cout << color::dim << s.detail << color::reset << "\n";
    }

    if (show_subdomain_list) {
        std::cout << "\n" << color::bold << r.hostnames.size() << color::reset
                   << " unique in-scope subdomain(s) from stage 2";
        if (!r.host_ips.empty()) {
            size_t resolved_count = 0;
            for (auto& name : r.hostnames) if (r.host_ips.count(name)) ++resolved_count;
            std::cout << " (" << resolved_count << " resolved)";
        }
        std::cout << ":\n";

        std::map<std::string, std::vector<std::string>> by_ip;
        for (auto& name : r.hostnames) {
            auto it = r.host_ips.find(name);
            if (it == r.host_ips.end()) continue;
            for (auto& ip : it->second) by_ip[ip].push_back(name);
        }
        std::vector<std::pair<std::string, std::vector<std::string>>> groups(by_ip.begin(), by_ip.end());
        std::sort(groups.begin(), groups.end(), [](auto& a, auto& b) {
            return a.second.size() != b.second.size() ? a.second.size() > b.second.size() : a.first < b.first;
        });
        for (auto& [ip, names] : groups) {
            std::sort(names.begin(), names.end());
            std::cout << color::bold << "IP: " << color::reset << color::cyan << sanitize_echo(ip) << color::reset
                       << " (" << names.size() << (names.size() == 1 ? " host)" : " hosts)") << "\n";
            report_columns(names, color::yellow);
            std::cout << "\n";
        }
        if (!r.unresolved.empty()) {
            std::cout << color::dim << "Unresolved (" << r.unresolved.size()
                       << (r.unresolved.size() == 1 ? " host):" : " hosts):") << color::reset << "\n";
            report_columns(r.unresolved, color::yellow);
        }
    }

    std::cout << "\n" << std::left << std::setw(18) << "Stage 2 Fetch" << ": "
               << r.duration.count() << "ms\n";
    if (r.resolve_duration.count() > 0)
        std::cout << std::left << std::setw(18) << "Stage 2 Resolve" << ": "
                   << r.resolve_duration.count() << "ms\n";
}

DnsEnumResult run_dns_enum_two_stage(const std::string& domain, const DnsEnumOptions& opts) {
    DnsEnumResult result = run_dns_enum(domain, opts);

    if (opts.run_stage2 && !dns_enum_interrupted()) {
        std::unordered_set<std::string> hosts_before;
        for (auto& [name, h] : result.hosts) hosts_before.insert(name);
        result.stage2 = run_stage2_subdomain_enum(domain, opts.stage2_timeout_ms, &result.hosts,
                                                   opts.active_concurrency, opts.use_edns0,
                                                   opts.retries);
        run_stage2_followups(result, opts, hosts_before);
    }

    if (opts.verbose)
        print_dns_enum_result(result, opts);

    if (!opts.save_json_file.empty())
        save_dns_enum_result(result, opts.save_json_file);

    return result;
}
