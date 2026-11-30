#pragma once
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>      

namespace binproto {

struct Decoded {
    const char *service = nullptr;   
    char product[64]    = {0};
    char version[64]    = {0};
    char extrainfo[96]  = {0};
};

struct Ctx {
    const uint8_t *d;     
    size_t         n;     
    uint16_t       port;
    int            proto;  
};

static inline uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static inline uint16_t be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }

template <size_t N>
static inline void setf(char (&dst)[N], const char *s) {          
    snprintf(dst, N, "%s", s);
}
template <size_t N, typename... A>
static inline void setf(char (&dst)[N], const char *fmt, A... a) { 
    snprintf(dst, N, fmt, a...);
}

static bool dec_rpc(const Ctx &c, Decoded &o) {
    const uint8_t *p = c.d; size_t n = c.n;
    if (c.proto == IPPROTO_TCP) {
        if (n < 4) return false;
        uint32_t rm = be32(p);
        if (!(rm & 0x80000000u) || (size_t)(rm & 0x7fffffffu) + 4 != n) return false;
        p += 4; n -= 4;
    }
    if (n < 24) return false;
    if (be32(p + 4) != 1) return false;                 
    uint32_t reply_stat = be32(p + 8);
    if (reply_stat > 1) return false;                   
    const uint32_t xid = be32(p);
    constexpr uint32_t RPCCHECK_XID = 0x72fe1d13u;     

    if (reply_stat == 1) {                           
        o.service = "rpc";
        setf(o.extrainfo, "ONC RPC (request denied)");
        return true;
    }
    uint32_t vlen = be32(p + 16);
    if (be32(p + 12) > 6 || vlen > 400) return false;   
    size_t pos = 20 + (((size_t)vlen + 3) & ~(size_t)3);
    if (pos + 4 > n) return false;
    uint32_t acc = be32(p + pos);
    if (acc == 2 && pos + 12 <= n) {
        uint32_t lo = be32(p + pos + 4), hi = be32(p + pos + 8);
        if (lo > hi || hi > 1000) return false;
        if (xid == RPCCHECK_XID) {
            o.service = "rpcbind";
            setf(o.product, "rpcbind");
            setf(o.version, "%u-%u (RPC #100000)", lo, hi);
        } else {
            o.service = "rpc";
            setf(o.extrainfo, "ONC RPC, program versions %u-%u", lo, hi);
        }
        return true;
    }
    if (acc == 1) {                                    
        o.service = "rpc";
        setf(o.extrainfo, "ONC RPC (program unavailable)");
        return true;
    }
    if (acc == 0 || acc == 3 || acc == 4 || acc == 5) { 
        o.service = "rpc";
        setf(o.extrainfo, "ONC RPC");
        return true;
    }
    return false;
}

static bool dec_dns(const Ctx &c, Decoded &o) {
    const uint8_t *p = c.d; size_t n = c.n;
    if (c.proto == IPPROTO_TCP) {                       
        if (n < 14 || be16(p) + 2u != n) return false;
        p += 2; n -= 2;
    }
    if (n < 12) return false;
    uint8_t b2 = p[2], b3 = p[3];
    if (!(b2 & 0x80)) return false;                     
    if (((b2 >> 3) & 0xf) > 5) return false;            
    if ((b3 & 0x70) != 0) return false;                
    uint8_t rcode = b3 & 0xf;
    if (rcode > 10) return false;
    if (be16(p + 4) > 8 || be16(p + 6) > 64) return false;
    static const char *rn[] = {"NOERROR","FORMERR","SERVFAIL","NXDOMAIN","NOTIMP","REFUSED",
                               "YXDOMAIN","YXRRSET","NXRRSET","NOTAUTH","NOTZONE"};
    o.service = "domain";
    setf(o.extrainfo, "DNS response, rcode %s, recursion %s", rn[rcode],
         (b3 & 0x80) ? "available" : "not available");
    return true;
}

static bool dec_ntp(const Ctx &c, Decoded &o) {
    if (c.proto != IPPROTO_UDP || c.n < 48) return false;
    uint8_t vn = (c.d[0] >> 3) & 7, mode = c.d[0] & 7, stratum = c.d[1];
    if (vn < 1 || vn > 4) return false;
    if (mode != 4 && mode != 5) return false;           
    if (stratum > 16) return false;
    o.service = "ntp";
    setf(o.product, "NTP");
    setf(o.version, "v%u", vn);
    setf(o.extrainfo, "stratum %u", stratum);
    return true;
}

static bool ber_len(const uint8_t *p, size_t n, size_t &hdr, size_t &len) {
    if (n < 1) return false;
    if (p[0] < 0x80) { hdr = 1; len = p[0]; return true; }
    size_t k = p[0] & 0x7f;
    if (k == 0 || k > 2 || n < 1 + k) return false;
    len = 0; for (size_t i = 0; i < k; i++) len = (len << 8) | p[1 + i];
    hdr = 1 + k; return true;
}
static bool dec_snmp(const Ctx &c, Decoded &o) {
    if (c.proto != IPPROTO_UDP || c.n < 7 || c.d[0] != 0x30) return false;
    size_t h, l;
    if (!ber_len(c.d + 1, c.n - 1, h, l) || 1 + h + l != c.n) return false;
    const uint8_t *p = c.d + 1 + h; size_t n = l;
    if (n < 3 || p[0] != 0x02 || p[1] != 0x01) return false;   
    uint8_t ver = p[2];
    if (ver != 0 && ver != 1 && ver != 3) return false;
    p += 3; n -= 3;
    if (ver == 3) {                                            
        if (n < 2 || p[0] != 0x30) return false;
        o.service = "snmp";
        setf(o.version, "SNMPv3");
        return true;
    }
    if (n < 2 || p[0] != 0x04) return false;                   
    size_t ch, cl;
    if (!ber_len(p + 1, n - 1, ch, cl) || 1 + ch + cl >= n) return false;
    uint8_t pdu = p[1 + ch + cl];
    if (pdu != 0xA2) return false;                             
    o.service = "snmp";
    setf(o.version, ver == 0 ? "SNMPv1" : "SNMPv2c");
    return true;
}

struct Row {
    bool (*fn)(const Ctx &, Decoded &);
    uint16_t ports[4];
    bool     strict_ports;
};
static const Row kDecoders[] = {
    { dec_rpc,  {111, 2049, 0, 0}, false },
    { dec_snmp, {161, 162, 0, 0},  false },
    { dec_ntp,  {123, 0, 0, 0},    false },
    { dec_dns,  {53, 5353, 5355, 0}, true },    
};

static inline bool on_port(const Row &r, uint16_t port) {
    for (uint16_t q : r.ports) if (q && q == port) return true;
    return false;
}

static inline bool decode(int proto, uint16_t port, const uint8_t *data, size_t len, Decoded &out) {
    if (!data || len == 0) return false;
    Ctx c{data, len, port, proto};
    for (int pass = 0; pass < 2; pass++) {            
        for (const Row &r : kDecoders) {
            bool hit = on_port(r, port);
            if (pass == 0 && !hit) continue;
            if (pass == 1 && (hit || r.strict_ports)) continue;
            Decoded d;
            if (r.fn(c, d)) { out = d; return true; }
        }
    }
    return false;
}

} 
