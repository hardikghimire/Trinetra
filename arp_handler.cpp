#include "utils.hpp"
#include <netinet/ip6.h>
#include <linux/filter.h>
#include "public_db.hpp"
#include "scan.hpp"
#include "anomaly_analysis.hpp"
#include <queue>
#include <stdexcept>
#include <netinet/ip_icmp.h>
#include <unordered_set>
#include <array>
#include <curl/curl.h>
#include <functional>
#include <nlohmann/json.hpp>
#include <cmath>
#include <bitset>
#include <shared_mutex>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>
#include <dirent.h>
#include <linux/if_vlan.h>
#include <linux/sockios.h>

#ifdef __AVX2__
#include <immintrin.h>
#else
#include <emmintrin.h>
#endif

#include "arp_handler.hpp"

bool set_static_arp_entry(const char* ifname, const uint8_t ip_bytes[4], const uint8_t mac[6]) {
    if (!ifname || !ip_bytes || !mac) return false;
    if (ifname[0] == '\0' || strnlen(ifname, IFNAMSIZ) >= IFNAMSIZ) {
        std::cerr << "set_static_arp_entry: invalid interface name\n";
        return false;
    }

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) {
        std::cerr << "set_static_arp_entry: socket() failed: " << strerror(errno) << "\n";
        return false;
    }

    struct arpreq req{};
    auto* pa = reinterpret_cast<sockaddr_in*>(&req.arp_pa);
    pa->sin_family = AF_INET;
    memcpy(&pa->sin_addr, ip_bytes, 4);

    req.arp_ha.sa_family = ARPHRD_ETHER;
    memcpy(req.arp_ha.sa_data, mac, 6);
    req.arp_flags = ATF_COM | ATF_PERM;

    std::strncpy(req.arp_dev, ifname, sizeof(req.arp_dev) - 1);
    req.arp_dev[sizeof(req.arp_dev) - 1] = '\0';

    bool ok = (ioctl(s, SIOCSARP, &req) == 0);
    if (!ok) {
        const int saved_errno = errno;
        char ip_str[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, ip_bytes, ip_str, sizeof(ip_str));
        std::cerr << "set_static_arp_entry: failed to pin " << ip_str
                  << " -> " << format_mac(mac) << " on " << ifname
                  << ": " << strerror(saved_errno)
                  << " (need root/CAP_NET_ADMIN)\n";
    }
    close(s);
    return ok;
}

void delete_static_arp_entry(const char* ifname, const uint8_t ip_bytes[4]) {
    if (!ifname || !ip_bytes) return;
    if (ifname[0] == '\0' || strnlen(ifname, IFNAMSIZ) >= IFNAMSIZ) return;

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return;

    struct arpreq req{};
    auto* pa = reinterpret_cast<sockaddr_in*>(&req.arp_pa);
    pa->sin_family = AF_INET;
    memcpy(&pa->sin_addr, ip_bytes, 4);

    std::strncpy(req.arp_dev, ifname, sizeof(req.arp_dev) - 1);
    req.arp_dev[sizeof(req.arp_dev) - 1] = '\0';
    ioctl(s, SIOCDARP, &req);
    close(s);
}

namespace {

struct ArpPacketLayout {
    size_t eth_hdr_len;
    size_t packet_size;
};

ArpPacketLayout compute_arp_layout(const EthArpOptions& eth_opts) {
    const size_t vlan_bytes  = eth_opts.vlan_ids.size() * 4;
    const size_t eth_hdr_len = 12 + vlan_bytes + 2;
    const size_t packet_size = eth_hdr_len + sizeof(arp_header) + eth_opts.padding_size;
    return { eth_hdr_len, packet_size };
}

void build_arp_template(uint8_t* eth_ptr, const ArpPacketLayout& layout,
                         uint8_t* src_mac, uint8_t* src_ip,
                         const EthArpOptions& eth_opts) {
    memset(eth_ptr, 0xFF, 6);
    memcpy(eth_ptr + 6, eth_opts.use_custom_src_mac ? eth_opts.custom_src_mac : src_mac, 6);

    size_t off = 12;
    for (uint16_t vid : eth_opts.vlan_ids) {
        uint16_t tpid = htons(0x8100);
        uint16_t tci  = htons(vid & 0x0FFF);
        memcpy(eth_ptr + off, &tpid, 2); off += 2;
        memcpy(eth_ptr + off, &tci,  2); off += 2;
    }
    uint16_t final_ethertype = htons(eth_opts.use_custom_ethertype ? eth_opts.custom_ethertype : ETH_P_ARP);
    memcpy(eth_ptr + off, &final_ethertype, 2);

    auto* arp = reinterpret_cast<arp_header*>(eth_ptr + layout.eth_hdr_len);
    arp->htype  = htons(1);
    arp->ptype  = htons(ETH_P_IP);
    arp->hlen   = 6;
    arp->plen   = 4;
    arp->opcode = htons((eth_opts.arp_mode == ArpOpMode::REPLY) ? 2 : 1);
    memcpy(arp->src_mac, src_mac, 6);
    memcpy(arp->src_ip, src_ip, 4);
    if (eth_opts.arp_mode == ArpOpMode::GRATUITOUS) {
        memcpy(arp->dst_ip, src_ip, 4);
    }
}

sockaddr_ll make_broadcast_sockaddr(int ifindex) {
    sockaddr_ll sa{};
    sa.sll_family   = AF_PACKET;
    sa.sll_protocol = htons(ETH_P_ARP);
    sa.sll_ifindex  = ifindex;
    sa.sll_halen    = ETH_ALEN;
    memset(sa.sll_addr, 0xFF, ETH_ALEN);
    return sa;
}

constexpr size_t kMaxArpFrame  = 9018;
constexpr size_t kChunkBytes   = 8u * 1024 * 1024;

static_assert(sizeof(arp_header) == 28, "arp_header must match the 28-byte wire format");

enum class CqeKind : uint64_t { Send = 0xA1, Recv = 0xA2, Retransmit = 0xA3, Cancel = 0xA4 };

std::atomic<uint64_t> g_arp_epoch{0};

uint64_t next_epoch() {
    return (g_arp_epoch.fetch_add(1, std::memory_order_relaxed) + 1) & 0xFFFFFFFFFFULL;
}

constexpr uint64_t make_tag(CqeKind kind, uint64_t epoch, uint64_t index = 0) {
    return (static_cast<uint64_t>(kind) << 56) | (epoch << 16) | (index & 0xFFFFULL);
}

constexpr bool tag_is(uint64_t ud, CqeKind kind, uint64_t epoch) {
    return (ud >> 16) == (make_tag(kind, epoch) >> 16);
}

using SteadyPoint = std::chrono::steady_clock::time_point;

thread_local std::unordered_map<uint32_t, SteadyPoint> tl_arp_sent_at;

std::vector<int> collect_rx_ifindexes(int sock, const char* ifname, unsigned ifindex,
                                      const std::vector<uint16_t>& vlan_ids) {
    constexpr size_t kMaxRxInterfaces = 64;
    std::vector<int> accepted{static_cast<int>(ifindex)};
    std::vector<std::string> pending{ifname};

    for (size_t q = 0; q < pending.size(); ++q) {
        const std::string path = "/sys/class/net/" + pending[q];
        DIR* dir = opendir(path.c_str());
        if (!dir) continue;
        while (const dirent* entry = readdir(dir)) {
            if (accepted.size() >= kMaxRxInterfaces) break;
            if (std::strncmp(entry->d_name, "upper_", 6) != 0) continue;
            const char* upper = entry->d_name + 6;
            if (strnlen(upper, IFNAMSIZ) >= IFNAMSIZ) continue;
            const int idx = static_cast<int>(if_nametoindex(upper));
            if (idx == 0 || std::find(accepted.begin(), accepted.end(), idx) != accepted.end()) continue;

            struct vlan_ioctl_args vlan{};
            vlan.cmd = GET_VLAN_VID_CMD;
            std::strncpy(vlan.device1, upper, sizeof(vlan.device1) - 1);
            if (ioctl(sock, SIOCGIFVLAN, &vlan) == 0 &&
                std::none_of(vlan_ids.begin(), vlan_ids.end(),
                             [&](uint16_t id) { return (id & 0x0FFF) == vlan.u.VID; }))
                continue;

            accepted.push_back(idx);
            pending.emplace_back(upper);
        }
        closedir(dir);
    }
    return accepted;
}

void neutralise_unsubmitted(struct io_uring* ring) {
    if (!ring) return;
    if (ring->flags & IORING_SETUP_SQPOLL) return;
    const unsigned pending = io_uring_sq_ready(ring);
    for (unsigned i = 0; i < pending; ++i) {
        const unsigned idx = (ring->sq.sqe_tail - pending + i) & ring->sq.ring_mask;
        struct io_uring_sqe* s = &ring->sq.sqes[idx];
        const __u64 ud = s->user_data;
        io_uring_prep_nop(s);
        s->user_data = ud;
    }
}

int submit_or_neutralise(struct io_uring* ring) {
    int accepted = 0;
    for (int attempt = 0; attempt < 5; ++attempt) {
        const int r = io_uring_submit(ring);
        if (r >= 0) {
            accepted += r;
            if (io_uring_sq_ready(ring) == 0) return accepted;
            continue;
        }
        if (r != -EINTR && r != -EAGAIN && r != -EBUSY) {
            std::cerr << "arp: io_uring_submit failed: " << strerror(-r) << "\n";
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1 << attempt));
    }
    neutralise_unsubmitted(ring);
    return accepted;
}

size_t retransmit_arp_requests_uring(struct io_uring* ring, int sock,
                                      const sockaddr_ll& sa,
                                      const ArpPacketLayout& layout,
                                      const std::vector<uint8_t>& packet_template,
                                      const std::vector<uint8_t*>& unresolved_IPs,
                                      std::vector<std::unique_ptr<uint8_t[]>>& pkt_pool,
                                      ArpOpMode arp_mode,
                                      uint64_t tag) {
    if (unresolved_IPs.empty() || !ring) return 0;

    size_t prepared = 0;
    for (uint8_t* target_ip : unresolved_IPs) {
        if (!target_ip) continue;
        if (target_ip[0] == 0 && target_ip[1] == 0 && target_ip[2] == 0 && target_ip[3] == 0) continue;

        auto pkt = std::make_unique<uint8_t[]>(layout.packet_size);
        memcpy(pkt.get(), packet_template.data(), layout.packet_size);
        if (arp_mode != ArpOpMode::GRATUITOUS)
            memcpy(pkt.get() + layout.eth_hdr_len + offsetof(arp_header, dst_ip), target_ip, 4);

        struct io_uring_sqe* sqe = io_uring_get_sqe(ring);
        if (!sqe) {
            submit_or_neutralise(ring);
            sqe = io_uring_get_sqe(ring);
            if (!sqe) break;
        }

        uint8_t* data = pkt.get();
        pkt_pool.push_back(std::move(pkt));

        io_uring_prep_sendto(sqe, sock, data, layout.packet_size, 0,
                              reinterpret_cast<const sockaddr*>(&sa), sizeof(sa));
        io_uring_sqe_set_data64(sqe, tag);
        ++prepared;
    }

    submit_or_neutralise(ring);
    return prepared;
}

}

bool send_arp_request(int sock, struct io_uring* ring, const char* ifname,
                      uint8_t* src_mac, uint8_t* src_ip,
                      const std::vector<uint8_t*>& target_IPs,
                      const EthArpOptions& eth_opts) {
    if (sock < 0 || !src_mac || !src_ip || !ifname || !ring || target_IPs.empty()) {
        std::cerr << "send_arp_request: Invalid parameters\n";
        return false;
    }

    bool all_zero_mac = true;
    for (int i = 0; i < 6; i++) {
        if (src_mac[i] != 0) { all_zero_mac = false; break; }
    }
    if (all_zero_mac) {
        std::cerr << "send_arp_request: Invalid source MAC (all zeros)\n";
        return false;
    }

    bool all_zero_ip = true;
    for (int i = 0; i < 4; i++) {
        if (src_ip[i] != 0) { all_zero_ip = false; break; }
    }
    if (all_zero_ip) {
        std::cerr << "send_arp_request: Invalid source IP (all zeros)\n";
        return false;
    }

    if (ring->flags & IORING_SETUP_SQPOLL) {
        std::cerr << "send_arp_request: SQPOLL rings are not supported\n";
        return false;
    }

    if (eth_opts.vlan_ids.size() > 2) {
        std::cerr << "send_arp_request: at most 2 VLAN tags are supported\n";
        return false;
    }

    int ifindex = if_nametoindex(ifname);
    if (!ifindex) {
        std::cerr << "send_arp_request: Invalid interface name: " << ifname << "\n";
        return false;
    }

    for (size_t i = 0; i < target_IPs.size(); ++i) {
        if (!target_IPs[i]) {
            std::cerr << "send_arp_request: target_IPs[" << i << "] is null\n";
            return false;
        }
    }

    const ArpPacketLayout layout = compute_arp_layout(eth_opts);
    if (layout.packet_size > kMaxArpFrame) {
        std::cerr << "send_arp_request: frame of " << layout.packet_size
                  << " bytes exceeds the " << kMaxArpFrame << "-byte limit (reduce the padding size)\n";
        return false;
    }

    static thread_local sockaddr_ll sa;
    sa = make_broadcast_sockaddr(ifindex);

    std::vector<uint8_t> packet_template(layout.packet_size, 0);
    build_arp_template(packet_template.data(), layout, src_mac, src_ip, eth_opts);

    static thread_local std::mt19937 pad_rng{std::random_device{}()};

    const size_t total_packets = target_IPs.size();
    const size_t per_chunk = std::min({total_packets,
                                       std::max<size_t>(1, kChunkBytes / layout.packet_size),
                                       static_cast<size_t>(ring->sq.ring_entries)});

    std::vector<uint8_t> packets(per_chunk * layout.packet_size);

    size_t total_ok = 0;

    auto drain = [&](uint64_t tag, size_t expected) -> bool {
        size_t processed = 0;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (processed < expected) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) return false;
            const auto remaining_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
            struct __kernel_timespec ts = {
                .tv_sec  = remaining_ms / 1000,
                .tv_nsec = (remaining_ms % 1000) * 1000000LL
            };
            io_uring_cqe* cqe = nullptr;
            const int ret = io_uring_wait_cqe_timeout(ring, &cqe, &ts);
            if (ret == -ETIME || ret == -EINTR) continue;
            if (ret < 0) {
                std::cerr << "send_arp_request: wait_cqe error: " << strerror(-ret) << "\n";
                return false;
            }
            unsigned head, n = 0;
            io_uring_for_each_cqe(ring, head, cqe) {
                ++n;
                if (cqe->user_data != tag) continue;
                ++processed;
                if (cqe->res < 0)
                    std::cerr << "send_arp_request: ARP send failed: " << strerror(-cqe->res) << "\n";
                else if (cqe->res > 0)
                    ++total_ok;
            }
            io_uring_cq_advance(ring, n);
        }
        return true;
    };

    tl_arp_sent_at.clear();

    bool stop = false;
    for (size_t base = 0; base < total_packets && !terminate_flag && !stop; base += per_chunk) {
        const size_t n = std::min(per_chunk, total_packets - base);
        const uint64_t tag = make_tag(CqeKind::Send, next_epoch());
        size_t prepared = 0;
        std::vector<uint32_t> unstamped;
        unstamped.reserve(n);

        auto flush = [&]() {
            const auto stamp = std::chrono::steady_clock::now();
            for (uint32_t ip : unstamped) tl_arp_sent_at[ip] = stamp;
            unstamped.clear();
            submit_or_neutralise(ring);
        };

        for (size_t k = 0; k < n && !terminate_flag; ++k) {
            const uint8_t* tip = target_IPs[base + k];
            if (tip[0] == 0 && tip[1] == 0 && tip[2] == 0 && tip[3] == 0) {
                std::cerr << "send_arp_request: Skipping packet with zero target IP\n";
                continue;
            }

            struct io_uring_sqe* sqe = io_uring_get_sqe(ring);
            if (!sqe) {
                flush();
                sqe = io_uring_get_sqe(ring);
                if (!sqe) {
                    std::cerr << "send_arp_request: SQE ring saturated, "
                              << (total_packets - base - k) << " target(s) skipped this call\n";
                    stop = true;
                    break;
                }
            }

            uint8_t* pkt_ptr = packets.data() + prepared * layout.packet_size;
            memcpy(pkt_ptr, packet_template.data(), layout.packet_size);
            if (eth_opts.arp_mode != ArpOpMode::GRATUITOUS)
                memcpy(pkt_ptr + layout.eth_hdr_len + offsetof(arp_header, dst_ip), tip, 4);
            if (eth_opts.padding_size > 0 && eth_opts.random_padding) {
                uint8_t* pad = pkt_ptr + layout.eth_hdr_len + sizeof(arp_header);
                for (uint16_t p = 0; p < eth_opts.padding_size; p++) pad[p] = static_cast<uint8_t>(pad_rng());
            }

            io_uring_prep_sendto(sqe, sock, pkt_ptr, layout.packet_size, 0,
                                 reinterpret_cast<const sockaddr*>(&sa), sizeof(sa));
            io_uring_sqe_set_data64(sqe, tag);
            ++prepared;

            uint32_t ip;
            memcpy(&ip, tip, 4);
            unstamped.push_back(ip);
        }

        flush();

        const size_t unsent   = std::min<size_t>(io_uring_sq_ready(ring), prepared);
        const size_t expected = prepared - unsent;

        if (!drain(tag, expected)) {
            std::cerr << "send_arp_request: send completions did not arrive in time -- "
                         "leaking the packet buffer to stay memory-safe\n";
            [[maybe_unused]] auto* leaked = new std::vector<uint8_t>(std::move(packets));
            return total_ok > 0;
        }
    }

    return total_ok > 0;
}

bool receive_arp_reply(int sock, struct io_uring* ring,
                      const std::vector<uint8_t*>& target_IPs,std::vector<uint8_t*>& macs,
                      const EthArpOptions& eth_opts, int initial_rtt_ms,
                      const char* ifname, uint8_t* src_mac, uint8_t* src_ip,
                      int max_retries, int min_round_timeout_ms, int max_round_timeout_ms,
                      std::vector<double>* out_rtt_ms) {
    if (sock < 0 || !ring || !ifname || !src_mac || !src_ip || target_IPs.empty() ||
        macs.size() != target_IPs.size())
        return false;
    if ((ring->flags & IORING_SETUP_SQPOLL) || eth_opts.vlan_ids.size() > 2)
        return false;
    const unsigned ifindex = if_nametoindex(ifname);
    if (ifindex == 0) return false;
    const std::vector<int> rx_ifindexes =
        collect_rx_ifindexes(sock, ifname, ifindex, eth_opts.vlan_ids);
    for (size_t i = 0; i < macs.size(); ++i) {
        if (!macs[i]) return false;
        memset(macs[i], 0, 6);
    }
    for (size_t i = 0; i < target_IPs.size(); ++i) {
        if (!target_IPs[i]) return false;
    }

    {
        int rcvbuf = 4 * 1024 * 1024;
        if (setsockopt(sock, SOL_SOCKET, SO_RCVBUFFORCE, &rcvbuf, sizeof(rcvbuf)) < 0)
            setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    }

    const size_t total_targets = target_IPs.size();
    if (out_rtt_ms) out_rtt_ms->assign(total_targets, 0.0);
    std::vector<bool> resolved(total_targets, false);
    std::vector<bool> conflict_reported(total_targets, false);
    std::vector<bool> retransmitted(total_targets, false);
    size_t total_resolved = 0;
    if (initial_rtt_ms <= 0) initial_rtt_ms = 100;
    if (max_retries < 0) max_retries = 0;
    if (min_round_timeout_ms <= 0) min_round_timeout_ms = 20;
    if (max_round_timeout_ms < min_round_timeout_ms) max_round_timeout_ms = min_round_timeout_ms;

    double ewma_rtt_ms = static_cast<double>(initial_rtt_ms);
    auto compute_round_timeout = [&]() -> int {
        double t = ewma_rtt_ms * 3.0;
        if (t < min_round_timeout_ms) t = min_round_timeout_ms;
        if (t > max_round_timeout_ms) t = max_round_timeout_ms;
        return static_cast<int>(t);
    };

    const SteadyPoint call_start = std::chrono::steady_clock::now();
    std::vector<SteadyPoint> first_sent(total_targets, call_start);

    std::unordered_map<uint32_t, size_t> ip_to_index;
    ip_to_index.reserve(total_targets);
    std::vector<size_t> dup_of(total_targets, SIZE_MAX);
    size_t unique_targets = 0;
    for (size_t i = 0; i < total_targets; ++i) {
        uint32_t ip_val;
        memcpy(&ip_val, target_IPs[i], 4);
        auto ins = ip_to_index.emplace(ip_val, i);
        if (ins.second) ++unique_targets;
        else            dup_of[i] = ins.first->second;
        const auto sent = tl_arp_sent_at.find(ip_val);
        if (sent != tl_arp_sent_at.end()) first_sent[i] = sent->second;
    }
    tl_arp_sent_at.clear();

    uint32_t our_ip_val;
    memcpy(&our_ip_val, src_ip, 4);
    auto reply_is_for_us = [&](const arp_header& a) -> bool {
        uint32_t dst_ip_rx;
        memcpy(&dst_ip_rx, a.dst_ip, 4);
        if (dst_ip_rx != our_ip_val) return false;
        if (memcmp(a.dst_mac, src_mac, 6) == 0) return true;
        return eth_opts.use_custom_src_mac &&
               memcmp(a.dst_mac, eth_opts.custom_src_mac, 6) == 0;
    };
    const size_t MIN_PACKET_SIZE = ETH_HLEN + sizeof(arp_header);
    const size_t MAX_PACKET_SIZE = 1500;
    const size_t POOL_SIZE = std::min<size_t>(64, std::max<size_t>(total_targets, 8));
    struct RecvSlot {
        std::unique_ptr<uint8_t[]> buf;
        struct iovec  iov{};
        struct msghdr msg{};
        sockaddr_ll   from{};
        bool in_flight = false;
    };
    std::vector<RecvSlot> pool(POOL_SIZE);

    const uint64_t epoch      = next_epoch();
    const uint64_t retx_tag   = make_tag(CqeKind::Retransmit, epoch);
    const uint64_t cancel_tag = make_tag(CqeKind::Cancel, epoch);

    auto arm_slot = [&](size_t idx) -> bool {
        RecvSlot& s = pool[idx];
        if (!s.buf) s.buf = std::make_unique<uint8_t[]>(MAX_PACKET_SIZE);
        s.iov.iov_base = s.buf.get();
        s.iov.iov_len  = MAX_PACKET_SIZE;
        s.msg = {};
        s.from = {};
        s.msg.msg_name    = &s.from;
        s.msg.msg_namelen = sizeof(s.from);
        s.msg.msg_iov    = &s.iov;
        s.msg.msg_iovlen = 1;
        struct io_uring_sqe* sqe = io_uring_get_sqe(ring);
        if (!sqe) return false;
        io_uring_prep_recvmsg(sqe, sock, &s.msg, 0);
        io_uring_sqe_set_data64(sqe, make_tag(CqeKind::Recv, epoch, idx));
        s.in_flight = true;
        return true;
    };

    size_t armed = 0;
    for (size_t i = 0; i < POOL_SIZE; ++i) {
        if (arm_slot(i)) ++armed; else break;
    }
    if (armed == 0) return false;

    if (submit_or_neutralise(ring) == 0) return false;

    const ArpPacketLayout retransmit_layout = compute_arp_layout(eth_opts);
    const bool can_retransmit = (retransmit_layout.packet_size <= kMaxArpFrame);

    static thread_local sockaddr_ll retransmit_sa;
    if (can_retransmit) retransmit_sa = make_broadcast_sockaddr(static_cast<int>(ifindex));
    std::vector<uint8_t> retransmit_template;
    if (can_retransmit) {
        retransmit_template.assign(retransmit_layout.packet_size, 0);
        build_arp_template(retransmit_template.data(), retransmit_layout, src_mac, src_ip, eth_opts);
    }

    std::vector<std::unique_ptr<uint8_t[]>> retransmit_pkt_pool;
    size_t pending_retransmit_sends = 0;

    int attempts_used = 0;
    auto round_start = std::chrono::steady_clock::now();
    int  round_timeout_ms = compute_round_timeout();

    constexpr int kConflictGraceMs = 40;
    bool in_grace = false;
    auto grace_end = std::chrono::steady_clock::now();
    while (!terminate_flag) {
        if (total_resolved >= unique_targets) {
            const auto t_now = std::chrono::steady_clock::now();
            if (!in_grace) { in_grace = true; grace_end = t_now + std::chrono::milliseconds(kConflictGraceMs); }
            else if (t_now >= grace_end) break;
        }
        auto current_time = std::chrono::steady_clock::now();
        auto elapsed_in_round_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            current_time - round_start).count();

        if (elapsed_in_round_ms >= round_timeout_ms) {
            if (attempts_used >= max_retries) break;
            if (can_retransmit) {
                std::vector<uint8_t*> unresolved_ips;
                unresolved_ips.reserve(unique_targets - total_resolved);
                for (size_t i = 0; i < total_targets; ++i) {
                    if (dup_of[i] == SIZE_MAX && !resolved[i]) {
                        unresolved_ips.push_back(target_IPs[i]);
                        retransmitted[i] = true;
                    }
                }
                pending_retransmit_sends += retransmit_arp_requests_uring(
                    ring, sock, retransmit_sa, retransmit_layout, retransmit_template,
                    unresolved_ips, retransmit_pkt_pool, eth_opts.arp_mode, retx_tag);
            }
            attempts_used++;
            round_start = current_time;
            round_timeout_ms = compute_round_timeout();
            continue;
        }

        int remaining_ms = std::max(1, round_timeout_ms - static_cast<int>(elapsed_in_round_ms));
        if (in_grace) {
            const auto gr = std::chrono::duration_cast<std::chrono::milliseconds>(
                grace_end - std::chrono::steady_clock::now()).count();
            remaining_ms = std::min<int>(remaining_ms, std::max<int>(1, static_cast<int>(gr)));
        }
        struct __kernel_timespec timeout_ts = {
            .tv_sec  = remaining_ms / 1000,
            .tv_nsec = (remaining_ms % 1000) * 1000000
        };
        struct io_uring_cqe *cqe = nullptr;
        int ret = io_uring_wait_cqe_timeout(ring, &cqe, &timeout_ts);
        if (ret == -ETIME) continue;
        if (ret == -EINTR) continue;
        if (ret != 0) break;
        const auto rx_time = std::chrono::steady_clock::now();
        unsigned head;
        unsigned cqe_count = 0;
        io_uring_for_each_cqe(ring, head, cqe) {
            cqe_count++;
            const uint64_t ud = cqe->user_data;
            int bytes_received = cqe->res;
            if (ud == retx_tag) {
                if (pending_retransmit_sends > 0) pending_retransmit_sends--;
                continue;
            }
            if (!tag_is(ud, CqeKind::Recv, epoch)) continue;
            const size_t slot_idx = static_cast<size_t>(ud & 0xFFFFULL);
            if (slot_idx >= pool.size() || !pool[slot_idx].in_flight) continue;
            RecvSlot& s = pool[slot_idx];
            s.in_flight = false;

            const bool from_our_iface =
                s.msg.msg_namelen >= offsetof(sockaddr_ll, sll_addr) &&
                std::find(rx_ifindexes.begin(), rx_ifindexes.end(),
                          s.from.sll_ifindex) != rx_ifindexes.end() &&
                s.from.sll_pkttype != PACKET_OUTGOING;

            if (from_our_iface
                && bytes_received >= static_cast<ssize_t>(MIN_PACKET_SIZE)
                && bytes_received <= static_cast<ssize_t>(MAX_PACKET_SIZE)) {
                uint8_t* received_buffer = s.buf.get();
                size_t rx_off = 12;
                uint16_t rx_ethertype;
                memcpy(&rx_ethertype, received_buffer + rx_off, 2);
                rx_ethertype = ntohs(rx_ethertype);
                for (int tag_i = 0;
                     tag_i < 2 && rx_ethertype == 0x8100 &&
                     rx_off + 6 <= static_cast<size_t>(bytes_received);
                     tag_i++) {
                    rx_off += 4;
                    memcpy(&rx_ethertype, received_buffer + rx_off, 2);
                    rx_ethertype = ntohs(rx_ethertype);
                }
                rx_off += 2;
                if (rx_ethertype == ETH_P_ARP &&
                    rx_off + sizeof(arp_header) <= static_cast<size_t>(bytes_received)) {
                    arp_header arp_copy;
                    memcpy(&arp_copy, received_buffer + rx_off, sizeof(arp_copy));
                    const arp_header* arp = &arp_copy;

                    const bool eth_matches_sender = memcmp(received_buffer + 6, arp->src_mac, 6) == 0;
                    const bool from_ourselves     = memcmp(arp->src_mac, src_mac, 6) == 0 ||
                                                    (eth_opts.use_custom_src_mac &&
                                                     memcmp(arp->src_mac, eth_opts.custom_src_mac, 6) == 0);
                    if (ntohs(arp->opcode) == 2 && arp->hlen == 6 && arp->plen == 4 &&
                        ntohs(arp->htype) == 1 && ntohs(arp->ptype) == ETH_P_IP &&
                        eth_matches_sender && !from_ourselves &&
                        reply_is_for_us(*arp)) {
                        uint32_t src_ip_rx;
                        memcpy(&src_ip_rx, arp->src_ip, 4);
                        auto it = ip_to_index.find(src_ip_rx);
                        if (it != ip_to_index.end()) {
                            const bool sender_is_unicast = (arp->src_mac[0] & 0x01) == 0;
                            bool sender_is_zero = true;
                            for (int k = 0; k < 6; ++k) {
                                if (arp->src_mac[k] != 0) { sender_is_zero = false; break; }
                            }
                            if (sender_is_unicast && !sender_is_zero) {
                                if (!resolved[it->second]) {
                                    memcpy(macs[it->second], arp->src_mac, 6);
                                    resolved[it->second] = true;
                                    total_resolved++;
                                    double sample_ms = static_cast<double>(
                                        std::chrono::duration_cast<std::chrono::microseconds>(
                                            rx_time - first_sent[it->second]).count()) / 1000.0;
                                    if (sample_ms < 0.0) sample_ms = 0.0;
                                    if (!retransmitted[it->second])
                                        ewma_rtt_ms = (ewma_rtt_ms * 0.75) + (sample_ms * 0.25);
                                    if (out_rtt_ms) (*out_rtt_ms)[it->second] = sample_ms;
                                } else if (!conflict_reported[it->second] &&
                                           memcmp(macs[it->second], arp->src_mac, 6) != 0) {
                                    conflict_reported[it->second] = true;
                                    char conflict_ip[INET_ADDRSTRLEN] = {0};
                                    inet_ntop(AF_INET, target_IPs[it->second], conflict_ip, sizeof(conflict_ip));
                                    std::cerr << "[arp] WARNING: conflicting reply for " << conflict_ip
                                              << ": kept " << format_mac(macs[it->second])
                                              << ", also answered by " << format_mac(arp->src_mac)
                                              << " (possible ARP spoofing or duplicate IP)\n";
                                }
                            }
                        }
                    }
                }
            }
        }
        io_uring_cq_advance(ring, cqe_count);

        if (total_resolved < unique_targets || in_grace) {
            for (size_t si = 0; si < pool.size(); ++si)
                if (!pool[si].in_flight) arm_slot(si);
        }
        submit_or_neutralise(ring);
    }
    {
        size_t pending_recvs = 0;
        for (const RecvSlot& s : pool) if (s.in_flight) ++pending_recvs;
        size_t pending_cancels = 0;

        for (size_t i = 0; i < pool.size(); ++i) {
            if (!pool[i].in_flight) continue;
            struct io_uring_sqe* sqe = io_uring_get_sqe(ring);
            if (!sqe) {
                submit_or_neutralise(ring);
                sqe = io_uring_get_sqe(ring);
                if (!sqe) break;
            }
            io_uring_prep_cancel64(sqe, make_tag(CqeKind::Recv, epoch, i), 0);
            io_uring_sqe_set_data64(sqe, cancel_tag);
            ++pending_cancels;
        }
        submit_or_neutralise(ring);

        const auto drain_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
        while (pending_recvs > 0 || pending_cancels > 0 || pending_retransmit_sends > 0) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= drain_deadline) break;
            if (io_uring_sq_ready(ring) > 0) submit_or_neutralise(ring);
            const long long remaining_ms = std::max<long long>(1,
                std::chrono::duration_cast<std::chrono::milliseconds>(drain_deadline - now).count());
            struct __kernel_timespec drain_ts = {
                .tv_sec  = remaining_ms / 1000,
                .tv_nsec = (remaining_ms % 1000) * 1000000LL
            };
            struct io_uring_cqe* cqe = nullptr;
            int ret = io_uring_wait_cqe_timeout(ring, &cqe, &drain_ts);
            if (ret == -EINTR) continue;
            if (ret != 0) break;
            unsigned head;
            unsigned n = 0;
            io_uring_for_each_cqe(ring, head, cqe) {
                ++n;
                const uint64_t ud = cqe->user_data;
                if (ud == retx_tag) {
                    if (pending_retransmit_sends > 0) --pending_retransmit_sends;
                } else if (ud == cancel_tag) {
                    if (pending_cancels > 0) --pending_cancels;
                } else if (tag_is(ud, CqeKind::Recv, epoch)) {
                    const size_t idx = static_cast<size_t>(ud & 0xFFFFULL);
                    if (idx < pool.size() && pool[idx].in_flight) {
                        pool[idx].in_flight = false;
                        if (pending_recvs > 0) --pending_recvs;
                    }
                }
            }
            io_uring_cq_advance(ring, n);
        }

        if (pending_recvs > 0) {
            std::cerr << "receive_arp_reply: " << pending_recvs
                      << " recv request(s) did not cancel in time; leaking their buffers to stay memory-safe\n";
            [[maybe_unused]] auto* leaked = new std::vector<RecvSlot>(std::move(pool));
        }
        if (pending_retransmit_sends > 0) {
            std::cerr << "receive_arp_reply: " << pending_retransmit_sends
                      << " retransmit send(s) still in flight; leaking their buffers to stay memory-safe\n";
            [[maybe_unused]] auto* leaked_tx =
                new std::vector<std::unique_ptr<uint8_t[]>>(std::move(retransmit_pkt_pool));
        }
    }

    neutralise_unsubmitted(ring);

    for (size_t i = 0; i < total_targets; ++i) {
        if (dup_of[i] == SIZE_MAX && conflict_reported[i] && resolved[i]) {
            memset(macs[i], 0, 6);
            if (out_rtt_ms) (*out_rtt_ms)[i] = 0.0;
            resolved[i] = false;
            --total_resolved;
        }
    }

    for (size_t i = 0; i < total_targets; ++i) {
        if (dup_of[i] == SIZE_MAX) continue;
        const size_t f = dup_of[i];
        memcpy(macs[i], macs[f], 6);
        if (out_rtt_ms) (*out_rtt_ms)[i] = (*out_rtt_ms)[f];
    }
    return total_resolved > 0;
}
