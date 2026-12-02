#include "utils.hpp"
#include <netinet/ip6.h>
#include <linux/filter.h>   
#include "public_db.hpp"
#include "scan.hpp"
#include "debug.hpp"
#include "handler.hpp"
#include "anomaly_analysis.hpp"
#include <queue>
#include <stdexcept>
#include <netinet/ip_icmp.h>
#include <netinet/udp.h>
#include <unordered_set>
#include <array>
#include <curl/curl.h>
#include <functional>
#include <nlohmann/json.hpp>
#include <cmath>
#include <bitset>
#include <array>
#include <shared_mutex>
#include <bitset>
#include <linux/net_tstamp.h>
#include <linux/errqueue.h>
#include "arp_handler.hpp"
#include "os_detect.hpp"

double estimate_scan_duration_ms(size_t batch_probe_volume,
                                  const RateConfig&       rate_cfg,
                                  const JitterConfig&     jitter_cfg,
                                  const BatchDelayConfig& batch_delay_cfg,
                                  int initial_rtt_ms)
{
    double per_packet_us = 0.0;

    if (rate_cfg.enabled && rate_cfg.max_packets > 0 && !rate_cfg.dynamic_mode) {
        per_packet_us = static_cast<double>(rate_cfg.window_us) /
                        static_cast<double>(rate_cfg.max_packets);
    }

    if (jitter_cfg.enabled) {
        per_packet_us += static_cast<double>(jitter_cfg.delay_us);
    }
    if (batch_delay_cfg.enabled && !batch_delay_cfg.dynamic_mode) {
        uint64_t bd_us = batch_delay_cfg.range_mode
            ? batch_delay_cfg.max_us
            : batch_delay_cfg.delay_us;
        per_packet_us += static_cast<double>(bd_us);
    }

    double duration_ms = (static_cast<double>(batch_probe_volume) * per_packet_us) / 1000.0;
    duration_ms += static_cast<double>(initial_rtt_ms);

    return duration_ms;
}

#ifdef __AVX2__
#include <immintrin.h>  
#else
#include <emmintrin.h>  

#ifndef IORING_FEAT_MIN_TIMEOUT
#define IORING_FEAT_MIN_TIMEOUT (1U << 15)
#endif
#endif

static std::atomic<uint32_t> g_enetunreach_streak{0};
static constexpr uint32_t    kEnetUnreachFatalStreak = 8;

static inline bool tx_res_means_disconnect(int res) noexcept {
    if (res == -ENETDOWN || res == -ENONET) return true;
    if (res == -ENETUNREACH)
        return g_enetunreach_streak.fetch_add(1, std::memory_order_relaxed) + 1
               >= kEnetUnreachFatalStreak;
    if (res >= 0) g_enetunreach_streak.store(0, std::memory_order_relaxed);
    return false;
}

void reset_network_disconnect_flag() {
    g_enetunreach_streak.store(0, std::memory_order_relaxed);
    if (network_disconnect_flag.exchange(false)) {
        std::lock_guard<std::mutex> lock(cout_mutex);
        std::cerr << "[INFO] Network disconnect flag reset for new target\n";
    }
}

inline int64_t steady_minus_system_offset_ns() {
    static const int64_t offset_ns = [] {
        int64_t best_gap_ns = std::numeric_limits<int64_t>::max();
        int64_t best_offset_ns = 0;
        for (int i = 0; i < 8; ++i) {
            auto s1  = std::chrono::steady_clock::now();
            auto sys = std::chrono::system_clock::now();
            auto s2  = std::chrono::steady_clock::now();
            int64_t gap_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(s2 - s1).count();
            if (gap_ns < best_gap_ns) {
                best_gap_ns = gap_ns;
                int64_t s_mid_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                        s1.time_since_epoch()).count() + gap_ns / 2;
                int64_t sys_ns   = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                        sys.time_since_epoch()).count();
                best_offset_ns = s_mid_ns - sys_ns;
            }
        }
        return best_offset_ns;
    }();
    return offset_ns;
}

inline std::chrono::steady_clock::time_point steady_from_system(
        std::chrono::system_clock::time_point system_tp) {
    int64_t system_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                             system_tp.time_since_epoch()).count();
    int64_t steady_ns = system_ns + steady_minus_system_offset_ns();
    return std::chrono::steady_clock::time_point(
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(
            std::chrono::nanoseconds(steady_ns)));
}

namespace color {
    const std::string reset   = "\033[0m";
    const std::string bold    = "\033[1m";
    const std::string cyan    = "\033[96m";
    const std::string blue    = "\033[94m";
    const std::string yellow  = "\033[93m";
    const std::string green   = "\033[92m";
    const std::string white   = "\033[97m";
    const std::string dim     = "\033[90m";
    const std::string red     = "\033[91m";
    const std::string green_yellow = "\033[38;5;154m";
    const std::string orange = "\033[38;5;214m";
}

extern std::unordered_map<std::string, std::vector<std::string>> g_not_scanned_map;
CongestionTuneConfig g_cong_tune; 
std::atomic<bool> terminate_flag(false);
std::atomic<int> filtered_ports_printed_count(0);
std::atomic<size_t> total_packets_sent(0);
std::atomic<uint64_t> g_confirmed_tx_count(0);
std::atomic<uint64_t> g_confirmed_reply_count(0);
std::mutex cout_mutex;
std::mutex sent_debug_mutex;
std::atomic<uint32_t> g_tx_ts_seq_v4{0};
std::atomic<uint32_t> g_tx_ts_seq_v6{0};
std::atomic<bool> g_tx_ts_desync{false};   // set when user/kernel TX timestamp IDs may differ
std::atomic<uint64_t> g_precise_tx_hits{0};  
std::vector<SentPacketDetails> sent_debug_log;
thread_local std::string* tl_port_output_buf = nullptr;
std::atomic<bool> recv_error_logged(false);
std::atomic<bool> network_disconnect_flag(false);  
std::atomic<bool> g_send_fixed_file_active(false);
using json = nlohmann::json;

thread_local moodycamel::ConcurrentQueue<char*> PacketBufferPool::buffer_queue;
thread_local std::vector<char> PacketBufferPool::slab;
thread_local char* PacketBufferPool::slab_start = nullptr;
thread_local char* PacketBufferPool::slab_end = nullptr;
thread_local size_t PacketBufferPool::slab_buffers = 0;
thread_local bool   PacketBufferPool::slab_failed  = false;
const size_t PacketBufferPool::buffer_size;

PacketBufferPool::PacketBufferPool(size_t ports, size_t num_threads, size_t batch_size) :
    max_buffers(get_max_buffer_count(ports, num_threads, batch_size)) {
}

void PacketBufferPool::initialize_for_worker_thread() {
    initialize_thread_local_buffers();
}

char* PacketBufferPool::acquire() {
    initialize_thread_local_buffers();

    char* buffer = nullptr;
    if (buffer_queue.try_dequeue(buffer)) {
        return buffer;
    }

    return nullptr;
}

void PacketBufferPool::release(char* buffer) {
    if (buffer == nullptr || slab_start == nullptr || slab_end == nullptr) {
        return;
    }

    if (buffer >= slab_start && buffer < slab_end) {
        ptrdiff_t offset = buffer - slab_start;
        if ((offset % static_cast<ptrdiff_t>(buffer_size)) == 0) {
            buffer_queue.enqueue(buffer);
        }
    }
}

// Used when the kernel may still hold pointers into this thread's slab:
// the memory is deliberately leaked and this thread gets no further buffers.
void PacketBufferPool::abandon_slab() {
    [[maybe_unused]] auto* leaked = new std::vector<char>(std::move(slab));
    slab.clear();
    char* p = nullptr;
    while (buffer_queue.try_dequeue(p)) {}
    slab_start   = nullptr;
    slab_end     = nullptr;
    slab_buffers = 0;
    slab_failed  = true;
}

size_t PacketBufferPool::get_hardware_concurrency_or_default(size_t default_threads) {
    size_t hw_threads = std::thread::hardware_concurrency();
    return (hw_threads == 0) ? default_threads : hw_threads;
}

size_t PacketBufferPool::get_buffer_count(size_t ports, size_t num_threads, size_t batch_size) {
    num_threads = (num_threads == 0) ? get_hardware_concurrency_or_default() : num_threads;
    const size_t MIN_BUFFERS_PER_THREAD = 256;
    const size_t MAX_BUFFERS_PER_THREAD = 512;
    double scale_factor = std::log2(ports + 1);
    size_t buffers_based_on_ports = static_cast<size_t>(scale_factor * 20);
    size_t buffers_per_thread = std::clamp(
        buffers_based_on_ports / num_threads,
        MIN_BUFFERS_PER_THREAD,
        MAX_BUFFERS_PER_THREAD
    );
    size_t min_required = std::min(ports / num_threads + 1, size_t(128));
    buffers_per_thread = std::max(buffers_per_thread, min_required);
    size_t effective_batch = std::min(batch_size, ports);
    buffers_per_thread = std::max(buffers_per_thread, effective_batch * 2);
    return buffers_per_thread * num_threads;
}

size_t PacketBufferPool::get_max_buffer_count(size_t ports, size_t num_threads, size_t batch_size) {
    size_t base_count = get_buffer_count(ports, num_threads, batch_size);
    size_t max_count  = static_cast<size_t>(base_count * g_cong_tune.buf_peak_factor);
    constexpr size_t HARD_MAX = hard_max_buffers;          
    return std::max(base_count, std::min(max_count, HARD_MAX));
}

void PacketBufferPool::initialize_thread_local_buffers() {
    if (!slab.empty() || slab_failed) {
        return;
    }

    const size_t requested = max_buffers.load(std::memory_order_acquire);
    size_t want = requested;
    while (want > 0) {
        try {
            slab.resize(want * buffer_size);
            break;
        } catch (const std::bad_alloc&) {
            std::vector<char>().swap(slab);
            want /= 2;
        }
    }

    if (slab.empty()) {
        slab_failed  = true;
        slab_buffers = 0;
        slab_start   = nullptr;
        slab_end     = nullptr;
        std::cerr << "[BufferPool] allocation of " << (requested * buffer_size) / (1024 * 1024)
                  << " MiB failed on this thread; no packet buffers available\n";
        return;
    }
    if (want < requested) {
        std::cerr << "[BufferPool] low memory: running with " << want << " of "
                  << requested << " buffers on this thread\n";
    }

    slab_buffers = want;
    slab_start   = slab.data();
    slab_end     = slab_start + slab.size();

    for (size_t i = 0; i < want; ++i) {
        buffer_queue.enqueue(slab_start + (i * buffer_size));
    }
}

void PacketBufferPool::raise_capacity(size_t buffers) {
    buffers = std::min(buffers, hard_max_buffers);
    size_t current = max_buffers.load(std::memory_order_acquire);
    while (buffers > current &&
           !max_buffers.compare_exchange_weak(current, buffers, std::memory_order_acq_rel)) {
    }
}

std::atomic<int> g_precheck_policy{static_cast<int>(PrecheckPolicy::AUTO_FIX)};

uint64_t query_available_memory_bytes() {
    uint64_t avail = 0;
    {
        std::ifstream meminfo("/proc/meminfo");
        std::string key, rest;
        uint64_t kb = 0;
        while (meminfo >> key >> kb) {
            std::getline(meminfo, rest);
            if (key == "MemAvailable:") {
                avail = kb * 1024ULL;
                break;
            }
        }
    }
    struct rlimit rl{};
    if (getrlimit(RLIMIT_AS, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
        const uint64_t cap = static_cast<uint64_t>(rl.rlim_cur);
        avail = avail ? std::min(avail, cap) : cap;
    }
    return avail;
}

static size_t precheck_required_buffers(size_t chunk, size_t frags) {
    const size_t peak = chunk * std::max<size_t>(1, frags);
    return peak + std::max<size_t>(8, peak / 8);
}

static std::string precheck_fmt_bytes(uint64_t bytes) {
    char buf[48];
    if (bytes >= (1ULL << 30))
        snprintf(buf, sizeof(buf), "%.2f GiB", static_cast<double>(bytes) / static_cast<double>(1ULL << 30));
    else
        snprintf(buf, sizeof(buf), "%.1f MiB", static_cast<double>(bytes) / static_cast<double>(1ULL << 20));
    return std::string(buf);
}

PrecheckReport run_scan_precheck(const PrecheckInput& in) {
    PrecheckReport rep;
    auto add = [&rep](const char* name, PrecheckSeverity sev, uint64_t required, uint64_t available,
                      const char* unit, std::string detail, std::string remedy) {
        PrecheckItem item;
        item.name      = name;
        item.severity  = sev;
        item.required  = required;
        item.available = available;
        item.unit      = unit;
        item.detail    = std::move(detail);
        item.remedy    = std::move(remedy);
        if (sev > rep.worst) rep.worst = sev;
        rep.items.push_back(std::move(item));
    };

    const size_t senders = std::max<size_t>(1, in.concurrent_senders);
    const size_t ports   = std::max<size_t>(1, in.ports);
    const size_t ring    = in.send_ring_entries;

    size_t frags = 1;
    if (in.has_v4) frags = std::max(frags, estimate_fragments_per_packet(in.opts, in.scan_type, false));
    if (in.has_v6) frags = std::max(frags, estimate_fragments_per_packet(in.opts, in.scan_type, true));
    rep.frags_per_packet = frags;

    size_t batch = in.batch_size;
    if (batch == 0) {
        batch = std::min<size_t>(ports, 256);
        if (in.auto_fix) {
            rep.batch_adjusted = true;
            add("Batch", PrecheckSeverity::WARN, 0, 0, "probes",
                "batch size was 0, which breaks the port split; using " + std::to_string(batch),
                "pass a batch size of at least 1");
        } else {
            add("Batch", PrecheckSeverity::FATAL, 0, 0, "probes",
                "batch size is 0, which breaks the port split",
                "pass a batch size of at least 1");
        }
    } else {
        const size_t nb = (ports + batch - 1) / batch;
        add("Batch", PrecheckSeverity::OK, batch, 0, "probes",
            std::to_string(ports) + " ports in " + std::to_string(nb) + " batch(es) per target", "");
    }

    size_t eff   = std::min(batch, ports);
    size_t chunk = ring ? std::min(eff, ring) : eff;
    if (ring) {
        const size_t chunks = (eff + chunk - 1) / chunk;
        add("SendRing", PrecheckSeverity::OK, chunk, ring, "entries",
            "batch sent in " + std::to_string(chunks) + " chunk(s) of at most " + std::to_string(chunk), "");
    }

    const uint64_t mem_avail = query_available_memory_bytes();
    rep.available_memory_bytes = mem_avail;

    size_t pool     = in.pool_buffers;
    size_t peak     = chunk * frags;
    size_t required = precheck_required_buffers(chunk, frags);
    const std::string frag_note = frags > 1
        ? " (" + std::to_string(frags) + " fragments per packet, original and fragment buffers are held together)"
        : std::string();

    if (required <= pool) {
        add("BufferPool", PrecheckSeverity::OK, required, pool, "buffers",
            "chunk of " + std::to_string(chunk) + " probes" + frag_note, "");
    } else if (peak <= pool) {
        add("BufferPool", PrecheckSeverity::WARN, required, pool, "buffers",
            "peak " + std::to_string(peak) + " fits but the headroom for in-flight buffers does not" + frag_note,
            "raise the pool size or lower the batch size");
    } else if (!in.auto_fix) {
        add("BufferPool", PrecheckSeverity::FATAL, required, pool, "buffers",
            "peak demand " + std::to_string(peak) + " exceeds the pool, so every chunk will be dropped" + frag_note,
            "lower the batch size or reduce fragmentation");
    } else {
        const uint64_t budget = mem_avail ? (mem_avail / 2) / senders : UINT64_MAX;
        const bool over_hard  = required > PacketBufferPool::hard_max_buffers;
        const bool fits_mem   = PacketBufferPool::slab_bytes_for(required) <= budget;
        if (!over_hard && fits_mem) {
            add("BufferPool", PrecheckSeverity::WARN, required, pool, "buffers",
                "pool grown from " + std::to_string(pool) + " to " + std::to_string(required) + " buffers" + frag_note, "");
            pool = required;
            rep.pool_adjusted = true;
        } else {
            size_t c = chunk;
            while (c > 1 && precheck_required_buffers(c, frags) > pool)
                c = std::min(c - 1, c - c / 8);
            if (c * frags <= pool) {
                const size_t old_batch = batch;
                batch = c;
                eff   = std::min(batch, ports);
                chunk = c;
                peak  = chunk * frags;
                required = precheck_required_buffers(chunk, frags);
                rep.batch_adjusted = true;
                add("BufferPool", PrecheckSeverity::WARN, required, pool, "buffers",
                    "batch lowered from " + std::to_string(old_batch) + " to " + std::to_string(batch) +
                    (over_hard ? "; the required pool would exceed the " + std::to_string(PacketBufferPool::hard_max_buffers) + " buffer limit" : "; not enough free memory to grow the pool") + frag_note,
                    "");
            } else {
                add("BufferPool", PrecheckSeverity::FATAL, required, pool, "buffers",
                    "a single probe needs " + std::to_string(frags) + " buffers and the pool cannot grow" + frag_note,
                    "reduce fragmentation or free memory");
            }
        }
    }

    rep.effective_pool_buffers = pool;
    rep.peak_buffers           = peak;
    rep.required_buffers       = required;

    const uint64_t slab  = PacketBufferPool::slab_bytes_for(pool);
    const uint64_t state = static_cast<uint64_t>(ports) * PRECHECK_PER_PORT_STATE_BYTES;
    const uint64_t total = (slab + state) * senders;
    rep.slab_bytes_per_sender = slab;
    rep.total_memory_bytes    = total;
    {
        const std::string mem_detail = std::to_string(senders) + " sender(s) x (" +
            precheck_fmt_bytes(slab) + " pool + " + precheck_fmt_bytes(state) + " port state) = " +
            precheck_fmt_bytes(total);
        if (mem_avail == 0) {
            add("Memory", PrecheckSeverity::OK, total, 0, "bytes",
                mem_detail + "; free memory unknown, check skipped", "");
        } else if (total * 100 > mem_avail * 95) {
            add("Memory", PrecheckSeverity::FATAL, total, mem_avail, "bytes",
                mem_detail + " exceeds 95% of available memory (" + precheck_fmt_bytes(mem_avail) + ")",
                "reduce worker threads or the batch size, or free memory");
        } else if (total * 10 > mem_avail * 6) {
            add("Memory", PrecheckSeverity::WARN, total, mem_avail, "bytes",
                mem_detail + " exceeds 60% of available memory (" + precheck_fmt_bytes(mem_avail) + ")",
                "reduce worker threads or the batch size");
        } else {
            add("Memory", PrecheckSeverity::OK, total, mem_avail, "bytes",
                mem_detail + " of " + precheck_fmt_bytes(mem_avail) + " available", "");
        }
    }

    {
        const size_t qcap = GlobalRecvCtx::TARGET_QUEUE_CAP;
        if (eff > qcap) {
            add("RxQueue", PrecheckSeverity::WARN, eff, qcap, "packets",
                "up to " + std::to_string(eff) + " replies can arrive in one burst and the per-target queue holds " +
                std::to_string(qcap) + "; overflow is dropped before it is processed",
                "use a batch size of " + std::to_string(qcap) + " or less");
        } else {
            add("RxQueue", PrecheckSeverity::OK, eff, qcap, "packets", "reply burst fits the per-target queue", "");
        }
    }

    {
        const uint64_t rcv   = in.user_rcvbuf_size > 0 ? static_cast<uint64_t>(in.user_rcvbuf_size)
                                                       : PRECHECK_DEFAULT_RCVBUF_BYTES;
        const uint64_t cap   = rcv / PRECHECK_RX_SKB_TRUESIZE;
        const uint64_t burst = static_cast<uint64_t>(eff) * senders;
        if (burst > cap) {
            add("RxSocket", PrecheckSeverity::WARN, burst, cap, "packets",
                "a reply burst from all senders can exceed the kernel receive buffer (" + precheck_fmt_bytes(rcv) + ")",
                "raise the receive buffer or lower the batch size");
        } else {
            add("RxSocket", PrecheckSeverity::OK, burst, cap, "packets",
                "kernel receive buffer is " + precheck_fmt_bytes(rcv), "");
        }
    }

    rep.effective_batch_size = rep.batch_adjusted ? batch : in.batch_size;
    return rep;
}

void print_precheck_report(const PrecheckReport& r, bool verbose) {
    if (r.items.empty()) return;
    if (!verbose && r.worst == PrecheckSeverity::OK) return;

    std::lock_guard<std::mutex> lock(cout_mutex);
    std::cout << "\nPrecheck\n";
    for (const auto& it : r.items) {
        if (!verbose && it.severity == PrecheckSeverity::OK) continue;
        const char* tag = "OK";
        const std::string* col = &color::green;
        if (it.severity == PrecheckSeverity::WARN)  { tag = "WARN"; col = &color::yellow; }
        if (it.severity == PrecheckSeverity::FATAL) { tag = "FAIL"; col = &color::red; }
        std::cout << "  -> " << *col << std::left << std::setw(5) << tag << color::reset
                  << std::setw(11) << it.name << std::right;
        if (it.available > 0)
            std::cout << "| need " << it.required << " / have " << it.available << " " << it.unit;
        std::cout << "\n";
        if (!it.detail.empty())
            std::cout << "                     " << it.detail << "\n";
        if (!it.remedy.empty() && it.severity != PrecheckSeverity::OK)
            std::cout << "                     fix: " << it.remedy << "\n";
    }
    std::cout << "  -> plan  : batch=" << r.effective_batch_size
              << " pool=" << r.effective_pool_buffers
              << " fragments/packet=" << r.frags_per_packet
              << " peak=" << r.peak_buffers
              << " memory=" << precheck_fmt_bytes(r.total_memory_bytes) << "\n";
}

static void print_output_unlocked(PrintOutputType type,
                 const std::string& ip, uint16_t port, const std::string& state, const std::string& service,
                 const std::string& scan_name, uint16_t window_size, size_t port_count,
                 size_t open_count, size_t closed_count, size_t filtered_count, size_t host_count,
                 const std::string& mac_address, const std::string& vendor, double elapsed_seconds,
                 const std::string& not_shown_message, bool print_timestamp, bool show_service)
{

    auto format_time = []() -> std::string {
        time_t now = time(nullptr);
        struct tm t;
        localtime_r(&now, &t);
        char buf[100];
        strftime(buf, sizeof(buf), "%a %b %d %H:%M:%S %Y", &t);
        return std::string(buf);
    };

    auto raw_state = [](const std::string& s) -> std::string {
        if (s == "open")       return "open";
        if (s == "closed")     return "closed";
        if (s == "filtered")   return "filtered";
        if (s == "confused")   return "confused";
        if (s == "unfiltered") return "unfiltered";
        return s;
    };

    auto colored_state = [&](const std::string& s) -> std::string {
        if (s == "open")       return color::green      + "open"        + color::reset;
        if (s == "closed")     return color::red        + "closed"      + color::reset;
        if (s == "filtered")   return color::yellow     + "filtered"    + color::reset;
        if (s == "confused")   return color::yellow     + "confused"    + color::reset;
        if (s == "unfiltered") return color::green_yellow + "unfiltered" + color::reset;
        if (s == "confused") return color::yellow + "confused" + color::reset;
        return s;
    };
   
    auto print_port_line = [&](const std::string& port_str,
                               const std::string& st,
                               const std::string& svc,
                               const std::string& extra) {
        const int PORT_W  = 10;

        std::string raw = raw_state(st);
        std::string col = colored_state(st);
        const int STATE_W = (raw == "confused") ? 10 : ((raw == "unfiltered") ? 13 : 10);

        std::string port_num = std::to_string(port);
	std::string colored_port = color::yellow + port_num + color::reset + l4_suffix();
	std::cout << std::left << colored_port << std::string(PORT_W > (int)port_str.size() ? PORT_W - port_str.size() : 0, ' ');

        std::cout << col;
        int pad = STATE_W - static_cast<int>(raw.size());
        if (pad > 0) std::cout << std::string(pad, ' ');

        std::cout << svc;
        if (!extra.empty()) std::cout << "  " << color::dim << extra << color::reset;
        std::cout << "\n";
    };

    switch (type) {

        case PrintOutputType::OVERALL_HEADER: {
            if (print_timestamp) {
                std::cout << "\n" << "Starting " << color::bold << "Shiv" << color::reset
                          << " (" << color::yellow << scan_name << color::reset << ") at "
                          << format_time();
            }
            break;
        }

        case PrintOutputType::SCAN_HEADER: {
            if (print_timestamp) {
                std::cout << "\n" << "Starting " << color::bold << "Shiv" << color::reset
                          << " (" << color::yellow << scan_name << color::reset << ") at "
                          << format_time();
            }
            break;
        }

        case PrintOutputType::HOST_HEADER: {
            if (!ip.empty()) {
                std::string hostname = reverse_dns_lookup(ip);
                std::cout << "\n" << color::bold << "Shiv scan report for ";
                if (!hostname.empty() && hostname != ip
                    && hostname != "_gateway" && hostname != "gateway") {
                    std::cout << color::cyan << hostname << color::reset
                              << color::bold << " (" << ip << ")";
                } else if (hostname == "_gateway" || hostname == "gateway") {
                    std::cout << color::cyan << ip << color::reset
                              << color::bold << " (_gateway)";
                } else {
                    std::cout << color::cyan << ip << color::reset;
                }

                std::string provider_label;
                if (lookup_ip_provider(ip, provider_label)) {
                    std::cout << color::reset << " | " << color::white << "["
                              << color::yellow << provider_label << color::white << "]"
                              << color::reset;
                }
                std::cout << color::reset << "\n";

                auto ns_it = g_not_scanned_map.find(ip);
                if (ns_it != g_not_scanned_map.end() && !ns_it->second.empty()) {
                    std::cout << "Not Scanned : ";
                    for (size_t i = 0; i < ns_it->second.size(); ++i) {
                        std::cout << color::green << ns_it->second[i] << color::reset;
                        if (i + 1 < ns_it->second.size()) std::cout << ", ";
                    }
                    std::cout << "\n";
                    g_not_scanned_map.erase(ns_it);
                }
                std::cout << "\n";
            }
            break;
        }

        case PrintOutputType::PORT_TABLE_HEADER: {
            std::cout << color::bold
                      << std::left << std::setw(10) << "PORT"
                      << std::setw(10) << "STATE"
                      << "SERVICE"
                      << color::reset << "\n";
            break;
        }

        case PrintOutputType::PORT_RESULT: {
            std::string port_str = std::to_string(port) + l4_suffix();
            std::string extra;

	    if (state == "unfiltered") {
	        extra = "ACK";
	    } else if (state == "confused") {
	    } else if (window_size > 0) {
	        extra = "WINDOW:" + std::to_string(window_size);
	    }

	    if (state == "open" || state == "confused" || state == "unfiltered" || show_service) {
		print_port_line(port_str, state, service, extra);
	    }
            break;
        }

        case PrintOutputType::PORT_RESULT_CUSTOM: {
            std::string port_str = std::to_string(port) + l4_suffix();
            std::string extra;

            if (state == "confused") {
                extra = scan_name;
            } else if (scan_name == "WINDOW" && window_size > 0) {
                extra = "WINDOW:" + std::to_string(window_size);
            } else if (state == "closed"
                       && scan_name != "SYN"
                       && scan_name != "ACK"
                       && scan_name != "WINDOW") {
                extra = scan_name;
            } else if (!not_shown_message.empty()) {
                extra = not_shown_message;
            }

            print_port_line(port_str, state, service, extra);
            break;
        }

        case PrintOutputType::SCAN_SUMMARY: {
            break;
        }

        case PrintOutputType::SCAN_TIMING: {
            std::cout << std::left << std::setw(15) << "Duration"
                      << ": ";
            if (elapsed_seconds < 0.001) {
                std::cout << std::fixed << std::setprecision(0)
                          << elapsed_seconds * 1e6 << "us\n";
            } else if (elapsed_seconds < 1.0) {
                std::cout << std::fixed << std::setprecision(0)
                          << elapsed_seconds * 1000.0 << "ms\n";
            } else {
                std::cout << std::fixed << std::setprecision(2)
                          << elapsed_seconds << "s\n";
            }
            break;
        }
        case PrintOutputType::CPU_TIME: {
            std::cout << std::left << std::setw(15) << "CPU Time"
                      << ": ";
            if (elapsed_seconds < 0.001) {
                std::cout << std::fixed << std::setprecision(0)
                          << elapsed_seconds * 1e6 << "us\n";
            } else if (elapsed_seconds < 1.0) {
                std::cout << std::fixed << std::setprecision(0)
                          << elapsed_seconds * 1000.0 << "ms\n";
            } else {
                std::cout << std::fixed << std::setprecision(2)
                          << elapsed_seconds << "s\n";
            }
            break;
        }

        case PrintOutputType::RTT_INFO: {
            std::cout << std::left << std::setw(15) << "RTT"
                      << ": ";
            if (elapsed_seconds > 0.0) {
                std::cout << std::fixed << std::setprecision(3)
                          << elapsed_seconds / 1000.0 << "s\n";
            } else {
                std::cout << color::dim << "N/A" << color::reset << "\n";
            }
            break;
        }

        case PrintOutputType::MAC_ADDRESS: {
	    if (!mac_address.empty()) {
		std::string v = vendor;
		while (!v.empty() && (v.back() == '\n' || v.back() == '\r' || v.back() == ' '))
		    v.pop_back();

		std::cout << std::left << std::setw(15) << "MAC Address"
                          << ": " << mac_address;
		if (!v.empty() && v != "unknown")
		    std::cout << " (" << color::green << v << color::reset << ")";
		std::cout << "\n";
	    }
	    break;
	}

        case PrintOutputType::OVERALL_COMPLETION: {
            size_t total_ports_scanned = open_count + closed_count + filtered_count;
            double response_rate = total_ports_scanned > 0
                ? (static_cast<double>(open_count + closed_count) / total_ports_scanned) * 100
                : 0.0;

            std::cout << std::left << std::setw(25) << "Duration"
                      << ": " << std::fixed << std::setprecision(2)
                      << elapsed_seconds << "s\n";
            std::cout << std::left << std::setw(25) << "Response rate"
                      << ": " << open_count + closed_count << "/"
                      << total_ports_scanned << " ports ("
                      << std::fixed << std::setprecision(1) << response_rate << "%)\n";
            break;
        }

        case PrintOutputType::THREAD_SUMMARY: {
            std::cout << "\n" << color::bold << scan_name << color::reset
                      << " done: " << host_count
                      << " IP address" << (host_count != 1 ? "es" : "")
                      << " scanned"
                      << "  |  " << color::green << open_count << " open"  << color::reset
                      << "  " << color::red << closed_count << " closed" << color::reset
                      << "  " << color::yellow << filtered_count << " filtered" << color::reset
                      << "\n\n";
            break;
        }

        case PrintOutputType::MULTI_IP_SEPARATOR: {
            std::cout << "\n" << color::dim
                      << std::string(50, '-')
                      << color::reset << "\n";
            break;
        }

        case PrintOutputType::DOWN_HOSTS_SUMMARY: {
            if (open_count > 0) {
                if (host_count > 1) {
                    std::cout << color::yellow
                              << "Note: " << open_count
                              << " host(s) appear to be down (no ARP response)"
                              << color::reset << "\n";
                } else {
                    std::cout << color::red
                              << "Note: Host appears to be down (no ARP response)"
                              << color::reset << "\n";
                }
            }
            break;
        }
        case PrintOutputType::NOT_SHOWN_MESSAGE: {
	    if (!not_shown_message.empty()) {
		std::string msg = not_shown_message;
		std::string from_reset = "(reset)";
		std::string to_reset   = color::red + "(reset)" + color::reset;
		size_t pos = msg.find(from_reset);
		if (pos != std::string::npos)
		    msg.replace(pos, from_reset.size(), to_reset);
		std::string from_pu = "(port-unreachable)";
		std::string to_pu   = color::red + "(port-unreachable)" + color::reset;
		pos = msg.find(from_pu);
		if (pos != std::string::npos)
		    msg.replace(pos, from_pu.size(), to_pu);
		std::string from_noresp = "(no response)";
		std::string to_noresp   = color::yellow + "(no response)" + color::reset;
		pos = msg.find(from_noresp);
		if (pos != std::string::npos)
		    msg.replace(pos, from_noresp.size(), to_noresp);

		std::cout << std::left << std::setw(15) << "Not shown"
			  << ": " << msg << "\n";
	    }
	    break;
	}

        case PrintOutputType::INTERRUPTION_MESSAGE: {
            std::cout << "\n" << color::red
                      << "Scan interrupted by user."
                      << color::reset << "\n";
            break;
        }

        case PrintOutputType::HOST_STATUS: {
            break;
        }
    }

    std::cout << std::flush;
}

void print_output(PrintOutputType type,
                 const std::string& ip, uint16_t port, const std::string& state, const std::string& service,
                 const std::string& scan_name, uint16_t window_size, size_t port_count,
                 size_t open_count, size_t closed_count, size_t filtered_count, size_t host_count,
                 const std::string& mac_address, const std::string& vendor, double elapsed_seconds,
                 const std::string& not_shown_message, bool print_timestamp, bool show_service)
{
    std::lock_guard<std::mutex> lock(cout_mutex);
    print_output_unlocked(type, ip, port, state, service, scan_name, window_size,
                          port_count, open_count, closed_count, filtered_count,
                          host_count, mac_address, vendor, elapsed_seconds,
                          not_shown_message, print_timestamp, show_service);
}

std::string capture_output(PrintOutputType type,
    const std::string& ip, uint16_t port,
    const std::string& state, const std::string& service,
    const std::string& scan_name, uint16_t window_size,
    size_t port_count, size_t open_count, size_t closed_count,
    size_t filtered_count, size_t host_count,
    const std::string& mac_address, const std::string& vendor,
    double elapsed_seconds, const std::string& not_shown_message,
    bool print_timestamp, bool show_service)
{
    std::ostringstream oss;
    {
        std::lock_guard<std::mutex> lock(cout_mutex);
        struct RdbufGuard {
            std::streambuf* old;
            explicit RdbufGuard(std::streambuf* b) : old(std::cout.rdbuf(b)) {}
            ~RdbufGuard() { std::cout.rdbuf(old); }
        } guard(oss.rdbuf());
        print_output_unlocked(type, ip, port, state, service, scan_name, window_size,
                              port_count, open_count, closed_count, filtered_count,
                              host_count, mac_address, vendor, elapsed_seconds,
                              not_shown_message, print_timestamp, show_service);
    }
    return oss.str();
    
}

static size_t state_term_width() {
    struct winsize ws{};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col >= 20 && ws.ws_col <= 1000)
        return ws.ws_col;
    if (const char* c = std::getenv("COLUMNS")) {
        char* end = nullptr;
        long v = std::strtol(c, &end, 10);
        if (end != c && v >= 20 && v <= 1000) return static_cast<size_t>(v);
    }
    return 80;
}

static void emit_state_block(std::ostringstream& out, const char* label,
                             const std::string& col, std::vector<uint16_t> ports) {
    if (ports.empty()) return;
    std::sort(ports.begin(), ports.end());
    ports.erase(std::unique(ports.begin(), ports.end()), ports.end());

    constexpr size_t INLINE_MAX = 10;
    constexpr size_t LABEL_W    = 15;
    const size_t     label_len  = strlen(label);
    out << '\n' << col << label << color::reset
        << std::string(label_len < LABEL_W ? LABEL_W - label_len : 1, ' ') << ": ";

    if (ports.size() <= INLINE_MAX) {
        for (size_t i = 0; i < ports.size(); ++i) {
            if (i) out << ", ";
            out << ports[i];
        }
        out << '\n';
        return;
    }

    out << ports.size() << " ports\n";
    constexpr size_t gap = 2, indent = 2;
    const size_t digits = std::to_string(ports.back()).size();
    const size_t width  = state_term_width();
    size_t cols = (width > indent + digits) ? (width - indent + gap) / (digits + gap) : 1;
    if (cols < 1) cols = 1;
    for (size_t i = 0; i < ports.size(); ++i) {
        if (i % cols == 0) out << std::string(indent, ' ');
        out << std::right << std::setw(static_cast<int>(digits)) << ports[i];
        out << ((((i + 1) % cols == 0) || (i + 1 == ports.size())) ? "\n" : std::string(gap, ' '));
    }
}

void print_state_ports(RecPross& result, ScanType scan_type) {
    const uint8_t mask = g_state_mask.load(std::memory_order_relaxed);
    if (mask == 0) return;
    auto take = [](std::vector<uint16_t>& v) { std::vector<uint16_t> t; t.swap(v); return t; };
    std::vector<uint16_t> closed     = take(result.closed_list);
    std::vector<uint16_t> unfiltered = take(result.unfiltered_list);

    const bool rst_scan = PacketTask::expects_rst_response(scan_type);
    std::ostringstream out;
    const bool udp = (scan_type == ScanType::UDP);
    if (mask & STATE_CLOSED)                                  
        emit_state_block(out, "closed", color::red, std::move(closed));
    if ((mask & STATE_FILTERED) && !rst_scan)
        emit_state_block(out, "filtered", color::yellow, result.filtered_ports);
    if ((mask & STATE_UNFILTERED) && scan_type == ScanType::ACK)
        emit_state_block(out, "unfiltered", color::green_yellow, std::move(unfiltered));
    if (mask & STATE_CONFUSED) {
        if (udp)
            emit_state_block(out, "confused", color::yellow, result.open_filtered_ports);
        else if (rst_scan || !(mask & STATE_FILTERED))
            emit_state_block(out, "confused", color::yellow, result.filtered_ports);
    }

    const std::string text = out.str();
    if (text.empty()) return;
    std::lock_guard<std::mutex> lock(cout_mutex);
    std::cout << text << std::flush;
}

uint32_t get_local_ip(const char *remote_ip) {
    static std::unordered_map<uint32_t, uint32_t> local_ip_cache;
    static std::shared_mutex cache_mutex;

    struct in_addr addr{};
    if (inet_pton(AF_INET, remote_ip, &addr) <= 0) return 0;

    uint32_t subnet_key = ntohl(addr.s_addr) >> 8;

    {
        std::shared_lock<std::shared_mutex> lock(cache_mutex);
        auto it = local_ip_cache.find(subnet_key);
        if (it != local_ip_cache.end()) return it->second;
    }

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) return 0;
    struct SocketGuard {
        int fd;
        ~SocketGuard() { if (fd >= 0) close(fd); }
    } guard{sock};
    if (!bind_socket_to_iface(sock)) return 0;  
    sockaddr_in remote = {.sin_family = AF_INET, .sin_port = htons(9)};
    remote.sin_addr = addr;
    if (connect(sock, (sockaddr*)&remote, sizeof(remote)) < 0) return 0;
    sockaddr_in local{};
    socklen_t len = sizeof(local);
    uint32_t result = getsockname(sock, (sockaddr*)&local, &len) == 0
                      ? local.sin_addr.s_addr : 0;

    std::unique_lock<std::shared_mutex> lock(cache_mutex);
    local_ip_cache[subnet_key] = result;
    return result;
}

static size_t build_hop_by_hop_header(uint8_t* buf, size_t cap,
                                       uint8_t next_header,
                                       const Ipv6ExtHeaderOptions& o) {
    if (!o.use_hop_opts) return 0;
    size_t pos = 2;

    switch (o.hop_kind) {
        case HopOptKind::ALERT:
            if (pos + 4 <= cap) {
                buf[pos++] = IP6OPT_ROUTER_ALERT_T;
                buf[pos++] = 2;
                uint16_t v = htons(static_cast<uint16_t>(o.hop_value));
                memcpy(buf + pos, &v, 2); pos += 2;
            }
            break;
        case HopOptKind::JUMBO:
            if (pos + 6 <= cap) {
                buf[pos++] = IP6OPT_JUMBO_T;
                buf[pos++] = 4;
                uint32_t v = htonl(o.hop_value);
                memcpy(buf + pos, &v, 4); pos += 4;
            }
            break;
        case HopOptKind::PAD: {
            uint32_t remaining = o.hop_value;
            while (remaining > 0 && pos + 2 <= cap) {
                if (remaining == 1) { buf[pos++] = IP6OPT_PAD1_T; break; }
                size_t chunk = std::min<size_t>(remaining - 2, std::min<size_t>(255, cap - pos - 2));
                buf[pos++] = IP6OPT_PADN_T;
                buf[pos++] = static_cast<uint8_t>(chunk);
                memset(buf + pos, 0, chunk); pos += chunk;
                remaining -= static_cast<uint32_t>(chunk + 2);
            }
            break;
        }
        case HopOptKind::UNKNOWN:
            if (pos + 2 <= cap) {
                buf[pos++] = o.hop_unknown_type;
                buf[pos++] = 0;
            }
            break;
        default: break;
    }

    while (pos % 8 != 0) {
        size_t need = 8 - (pos % 8);
        if (need == 1) { buf[pos++] = IP6OPT_PAD1_T; }
        else {
            size_t data = need - 2;
            buf[pos++] = IP6OPT_PADN_T;
            buf[pos++] = static_cast<uint8_t>(data);
            memset(buf + pos, 0, data); pos += data;
        }
    }

    buf[0] = next_header;
    buf[1] = static_cast<uint8_t>((pos / 8) - 1);
    return pos;
}

static size_t build_dest_options_header(uint8_t* buf, size_t cap,
                                         uint8_t next_header,
                                         const Ipv6ExtHeaderOptions& o) {
    if (!o.use_dest_opts) return 0;
    size_t pos = 2;

    switch (o.dest_kind) {
        case DestOptKind::HOME:
            if (pos + 18 <= cap) {
                buf[pos++] = IP6OPT_HOME_ADDRESS_T;
                buf[pos++] = 16;
                struct in6_addr a = o.dest_home_addr_set ? o.dest_home_addr : in6_addr{};
                memcpy(buf + pos, &a, 16); pos += 16;
            }
            break;
        case DestOptKind::TUNNEL:
            if (pos + 3 <= cap) {
                buf[pos++] = IP6OPT_TUNNEL_LIMIT_T;
                buf[pos++] = 1;
                buf[pos++] = static_cast<uint8_t>(o.dest_value);
            }
            break;
        case DestOptKind::PAD: {
            uint32_t remaining = o.dest_value;
            while (remaining > 0 && pos + 2 <= cap) {
                if (remaining == 1) { buf[pos++] = IP6OPT_PAD1_T; break; }
                size_t chunk = std::min<size_t>(remaining - 2, std::min<size_t>(255, cap - pos - 2));
                buf[pos++] = IP6OPT_PADN_T;
                buf[pos++] = static_cast<uint8_t>(chunk);
                memset(buf + pos, 0, chunk); pos += chunk;
                remaining -= static_cast<uint32_t>(chunk + 2);
            }
            break;
        }
        case DestOptKind::MALFORMED:
            if (pos + 6 <= cap) {
                buf[pos++] = 0x8E;
                buf[pos++] = 40;
                memset(buf + pos, 0xAA, 4); pos += 4;
            }
            break;
        case DestOptKind::UNKNOWN:
            if (pos + 2 <= cap) {
                buf[pos++] = o.dest_unknown_type;
                buf[pos++] = 0;
            }
            break;
        default: break;
    }

    while (pos % 8 != 0) {
        size_t need = 8 - (pos % 8);
        if (need == 1) { buf[pos++] = IP6OPT_PAD1_T; }
        else {
            size_t data = need - 2;
            buf[pos++] = IP6OPT_PADN_T;
            buf[pos++] = static_cast<uint8_t>(data);
            memset(buf + pos, 0, data); pos += data;
        }
    }

    buf[0] = next_header;
    buf[1] = static_cast<uint8_t>((pos / 8) - 1);
    return pos;
}

static size_t build_routing_header(uint8_t* buf, size_t cap,
                                    uint8_t next_header,
                                    const Ipv6ExtHeaderOptions& o) {
    if (!o.use_route_hdr) return 0;
    size_t pos = 4;
    uint8_t routing_type  = 0;
    uint8_t segments_left = 0;

    switch (o.route_kind) {
        case RouteHdrType::TYPE0: {
            routing_type = IP6_ROUTE_TYPE0;
            uint32_t n = std::min(o.route_segments, IP6_ROUTE_SEG_MAX);
            segments_left = static_cast<uint8_t>(n);
            if (pos + 4 <= cap) { memset(buf + pos, 0, 4); pos += 4; }
            for (uint32_t i = 0; i < n && pos + 16 <= cap; ++i) {
                memset(buf + pos, 0, 16); pos += 16;
            }
            break;
        }
        case RouteHdrType::TYPE2: {
            routing_type  = IP6_ROUTE_TYPE2;
            segments_left = 1;
            if (pos + 4 <= cap)  { memset(buf + pos, 0, 4);  pos += 4; }
            if (pos + 16 <= cap) { memset(buf + pos, 0, 16); pos += 16; }
            break;
        }
        case RouteHdrType::SRH: {
            routing_type = IP6_ROUTE_SRH;
            uint32_t n = std::min(o.route_segments, IP6_ROUTE_SEG_MAX);
            uint8_t last_entry = (n > 0) ? static_cast<uint8_t>(n - 1) : 0;
            segments_left = static_cast<uint8_t>(n);
            if (pos + 4 <= cap) {
                buf[pos++] = last_entry;
                buf[pos++] = 0;
                buf[pos++] = 0; buf[pos++] = 0;
            }
            for (uint32_t i = 0; i < n && pos + 16 <= cap; ++i) {
                memset(buf + pos, 0, 16); pos += 16;
            }
            break;
        }
        case RouteHdrType::INVALID:
            routing_type  = o.route_raw_type;
            segments_left = static_cast<uint8_t>(std::min(o.route_segments, IP6_ROUTE_SEG_MAX));
            break;
        default: break;
    }

    while (pos % 8 != 0 && pos < cap) buf[pos++] = 0;

    buf[0] = next_header;
    buf[1] = static_cast<uint8_t>((pos / 8) - 1);
    buf[2] = routing_type;
    buf[3] = segments_left;
    return pos;
}

static size_t build_ah_header(uint8_t* buf, size_t cap,
                               uint8_t next_header,
                               const Ipv6ExtHeaderOptions& o,
                               std::mt19937& rng) {
    if (!o.use_ah) return 0;

    size_t icv_len = (o.ah_mode == AhMode::NOICV) ? 0 : 12;
    size_t total = 12 + icv_len;
    if (total > cap) return 0;
    if (total % 8 != 0) {
        size_t pad = 8 - (total % 8);
        if (total + pad > cap) return 0;
        total += pad;
    }

    size_t pos = 0;
    buf[pos++] = next_header;

    uint8_t payload_len = static_cast<uint8_t>((total / 4) - 2);
    if (o.ah_mode == AhMode::BADLEN) payload_len = static_cast<uint8_t>(payload_len + 5);
    buf[pos++] = payload_len;
    buf[pos++] = 0; buf[pos++] = 0;

    uint32_t spi = 0x1000u + (rng() & 0xFFFFu);
    if (o.ah_mode == AhMode::BADSPI) spi = 0;
    uint32_t spi_n = htonl(spi);
    memcpy(buf + pos, &spi_n, 4); pos += 4;

    uint32_t seq = (o.ah_mode == AhMode::SEQ0) ? 0 : 1;
    uint32_t seq_n = htonl(seq);
    memcpy(buf + pos, &seq_n, 4); pos += 4;

    for (size_t i = 0; i < icv_len && pos < cap; ++i)
        buf[pos++] = static_cast<uint8_t>(rng());

    while (pos < total && pos < cap) buf[pos++] = 0;
    return pos;
}

static size_t build_esp_header(uint8_t* buf, size_t cap,
                                const Ipv6ExtHeaderOptions& o,
                                std::mt19937& rng,
                                uint8_t inner_proto = IPPROTO_TCP) {
    if (!o.use_esp) return 0;

    size_t iv_len = 8;
    if (o.esp_mode == EspMode::NOIV)      iv_len = 0;
    if (o.esp_mode == EspMode::MALFORMED) iv_len = 3;

    size_t total = 8 + iv_len + 2;
    if (total > cap) return 0;

    size_t pos = 0;
    uint32_t spi = 0x2000u + (rng() & 0xFFFFu);
    if (o.esp_mode == EspMode::BADSPI) spi = 0;
    uint32_t spi_n = htonl(spi);
    memcpy(buf + pos, &spi_n, 4); pos += 4;
    uint32_t seq_n = htonl(1);
    memcpy(buf + pos, &seq_n, 4); pos += 4;

    for (size_t i = 0; i < iv_len && pos < cap; ++i)
        buf[pos++] = static_cast<uint8_t>(rng());

    buf[pos++] = (o.esp_mode == EspMode::BADPAD) ? 0x2A : 0x00;
    buf[pos++] = inner_proto;

    if (o.esp_mode == EspMode::MALFORMED)
        pos = std::max<size_t>(pos - 2, 8);

    return pos;
}

static inline std::string ip4_to_string(const in_addr& a) {
    char b[INET_ADDRSTRLEN];
    return inet_ntop(AF_INET, &a, b, sizeof b) ? std::string(b) : std::string("?");
}

static inline uint32_t probe_ack_advance(ScanType t) {
    const uint8_t f = PacketTask::get_flags_for_scan_type(t);
    return (f & (TH_SYN | TH_FIN)) ? 1u : 0u;
}

size_t estimate_ipv6_ext_bytes(const TcpBuildOptions& opts) {
    const Ipv6ExtHeaderOptions& v6ext = opts.ipv6_ext_opts;
    if (!(v6ext.use_hop_opts || v6ext.use_dest_opts || v6ext.use_route_hdr ||
          v6ext.use_ah || v6ext.use_esp))
        return 0;
    std::mt19937 rng(0);
    uint8_t buf[IP6_EXT_HDR_CAP];
    struct Hdr { size_t len; uint8_t proto; };
    std::vector<Hdr> hdrs;
    auto add = [&](size_t len, uint8_t proto) { if (len) hdrs.push_back({len, proto}); };
    add(build_hop_by_hop_header(buf, IP6_EXT_HDR_CAP, IPPROTO_TCP, v6ext),   IPPROTO_HOPOPTS);
    add(build_dest_options_header(buf, IP6_EXT_HDR_CAP, IPPROTO_TCP, v6ext), IPPROTO_DSTOPTS);
    add(build_routing_header(buf, IP6_EXT_HDR_CAP, IPPROTO_TCP, v6ext),      IPPROTO_ROUTING);
    add(build_ah_header(buf, IP6_EXT_HDR_CAP, IPPROTO_TCP, v6ext, rng),      IPPROTO_AH);
    add(build_esp_header(buf, IP6_EXT_HDR_CAP, v6ext, rng),                  IPPROTO_ESP);

    constexpr size_t CHAIN_EXTRA_BUFS = 8;
    size_t total = 0;
    for (const auto& h : hdrs) total += h.len;
    if (v6ext.chain_mode == ChainMode::DUP) {
        for (const auto& h : hdrs) {
            if (h.proto != v6ext.chain_dup_target) continue;
            total += std::min<size_t>(v6ext.chain_dup_count - 1, CHAIN_EXTRA_BUFS) * h.len;
            break;
        }
    }
    if (v6ext.chain_mode == ChainMode::UNKNOWN) total += 8;
    return total;
}
static inline uint32_t inet_sum16(const void* p, size_t n, uint32_t sum) {
    const uint8_t* b = static_cast<const uint8_t*>(p);
    for (; n >= 2; n -= 2, b += 2) { uint16_t w; std::memcpy(&w, b, 2); sum += w; }
    if (n) { uint16_t w = 0; std::memcpy(&w, b, 1); sum += w; }
    return sum;
}
static inline uint16_t inet_fold(uint32_t sum) {
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<uint16_t>(~sum);
}
static std::string udp_bytes(std::initializer_list<unsigned> v) {
    std::string s;
    s.reserve(v.size());
    for (unsigned b : v) s.push_back(static_cast<char>(b & 0xFFu));
    return s;
}

static const std::unordered_map<uint16_t, std::string>& udp_probe_table() {
    static const std::unordered_map<uint16_t, std::string> table = [] {
        std::unordered_map<uint16_t, std::string> t;
        t.reserve(512);
        auto put = [&t](std::initializer_list<uint16_t> ports, const std::string& payload) {
            for (uint16_t p : ports) t[p] = payload;
        };
        auto be32 = [](std::string& s, uint32_t v) {
            s.push_back(static_cast<char>(v >> 24)); s.push_back(static_cast<char>(v >> 16));
            s.push_back(static_cast<char>(v >> 8));  s.push_back(static_cast<char>(v));
        };
        auto rpc_null = [&](uint32_t prog, uint32_t vers) {
            std::string s = udp_bytes({0x53,0x48,0x49,0x56});        
            be32(s, 0); be32(s, 2); be32(s, prog); be32(s, vers); be32(s, 0);
            for (int i = 0; i < 4; ++i) be32(s, 0);                   
            return s;
        };
        put({53},   udp_bytes({0x5A,0x17, 0x10,0x00, 0,0, 0,0, 0,0, 0,0}));
        put({69},   udp_bytes({0,1}) + "shiv-probe" + std::string(1, '\0') + "octet" + std::string(1, '\0'));
        put({123},  [] { std::string s(48, '\0'); s[0] = 0x1B;
                         const unsigned x[8] = {0xE7,0x7A,0x31,0x5B, 0x53,0x48,0x49,0x56};
                         for (int i = 0; i < 8; ++i) s[40 + i] = static_cast<char>(x[i]);
                         return s; }());
        put({137},  std::string("\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20", 13) + "CK" +
                    std::string(30, 'A') + std::string("\x00\x00\x21\x00\x01", 5));
        put({161, 3401},
                    std::string("\x30\x29\x02\x01\x00\x04\x06public\xa0\x1c\x02\x04\x00\x00\x00\x01"
                                "\x02\x01\x00\x02\x01\x00\x30\x0e\x30\x0c\x06\x08\x2b\x06\x01\x02"
                                "\x01\x01\x01\x00\x05\x00", 43));
        put({520},  [] { std::string s(24, '\0'); s[0] = 1; s[1] = 1; s[23] = 16; return s; }());
        put({623},  udp_bytes({0x06,0x00,0xFF,0x06, 0x00,0x00,0x11,0xBE, 0x80,0x00,0x00,0x00}));
        put({1194}, udp_bytes({0x38, 1,2,3,4,5,6,7,8, 0, 0,0,0,0}));
        put({1434}, udp_bytes({0x02}));
        put({1900}, std::string("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                                "MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"));
        put({5060}, std::string("OPTIONS sip:nm SIP/2.0\r\nVia: SIP/2.0/UDP nm;branch=foo\r\n"
                                "From: <sip:nm@nm>;tag=root\r\nTo: <sip:nm2@nm2>\r\nCall-ID: 50000\r\n"
                                "CSeq: 42 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n"
                                "Contact: <sip:nm@nm>\r\nAccept: application/sdp\r\n\r\n"));
        put({5353}, udp_bytes({0,0, 0,0, 0,1, 0,0, 0,0, 0,0}) + udp_bytes({9}) + "_services" + udp_bytes({7}) +
                    "_dns-sd" + udp_bytes({4}) + "_udp" + udp_bytes({5}) + "local" + udp_bytes({0, 0,12, 0x80,1}));
        put({7},     udp_bytes({0x0D,0x0A,0x0D,0x0A}));                            
        put({80},    std::string("GET / HTTP/1.0\r\n\r\n"));
        put({177},   udp_bytes({0,1, 0,2, 0,1, 0}));                                
        put({626},   std::string("SNQUERY: 127.0.0.1:AAAAAA:xsvr"));                
        put({3283},  udp_bytes({0x00,0x14,0x00,0x01,0x03}));                         
        put({5351},  udp_bytes({0,0}));                                             
        put({5632},  std::string("NQ"));                                             
        put({10080}, std::string("Amanda 2.6 REQ HANDLE 000-65637373 SEQ 954568800\nSERVICE noop\n"));
        put({27015}, udp_bytes({0xFF,0xFF,0xFF,0xFF,0x54}) + "Source Engine Query" + udp_bytes({0}));   
        put({27444, 34555}, std::string("png l44adsl"));                             
        put({31337}, udp_bytes({0xCE,0x63,0xD1,0xD2,0x16,0xE7,0x13,0xCF,0x39,0xA5,0xA5,0x86,
                                0xB2,0x75,0x4B,0x99,0xAA,0x32,0x58}));               
        put({4666, 4672}, udp_bytes({0xE3,0x96,0x01,0x00,0xAA,0x55}));               
        put({67}, [] {
            std::string s(236, '\0');
            s[0] = 1; s[1] = 1; s[2] = 6; s[3] = 0;                                 
            s[4] = 0x53; s[5] = 0x48; s[6] = 0x49; s[7] = 0x56;                     
            s[10] = static_cast<char>(0x80);                                         
            const unsigned mac[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
            for (int i = 0; i < 6; ++i) s[28 + i] = static_cast<char>(mac[i]);      
            s += udp_bytes({0x63,0x82,0x53,0x63,                                    
                            53,1,1,                                                  
                            55,4,1,3,6,15,                                         
                            255});
            return s;
        }());
        put({389}, udp_bytes({0x30,0x84,0,0,0,0x2D, 0x02,0x01,0x07,
                              0x63,0x84,0,0,0,0x24, 0x04,0x00, 0x0A,0x01,0x00, 0x0A,0x01,0x00,
                              0x02,0x01,0x00, 0x02,0x01,0x64, 0x01,0x01,0x00, 0x87,0x0B}) +
                   "objectClass" + udp_bytes({0x30,0x84,0,0,0,0}));
        put({427}, udp_bytes({0x02,0x01, 0x00,0x00,0x36, 0x20,0x00, 0x00,0x00,0x00, 0x00,0x01,
                              0x00,0x02}) + "en" +
                   udp_bytes({0x00,0x00, 0x00,0x15}) + "service:service-agent" +
                   udp_bytes({0x00,0x07}) + "default" + udp_bytes({0x00,0x00, 0x00,0x00}));
        put({443}, [] {
            std::string s = udp_bytes({0x16, 0xFE,0xFF, 0x00,0x00, 0,0,0,0,0,0, 0x00,0x38,      
                                       0x01, 0x00,0x00,0x2C, 0x00,0x00, 0,0,0, 0x00,0x00,0x2C,  
                                       0xFE,0xFD});                                              
            s += udp_bytes({0x53,0x48,0x49,0x56});                                              
            s += std::string(28, '\x5A');                                                        
            s += udp_bytes({0x00,                                                                
                            0x00,                                                              
                            0x00,0x04, 0xC0,0x2F, 0x00,0x2F,                                    
                            0x01, 0x00});                                                      
            return s;
        }());
        const std::string ike = udp_bytes({
            1,2,3,4,5,6,7,8,  0,0,0,0,0,0,0,0,  0x01, 0x10, 0x02, 0x00,  0,0,0,0,  0,0,0,0x50,
            0x00,0x00,0x00,0x34, 0,0,0,1, 0,0,0,1,
            0x00,0x00,0x00,0x28, 0x01,0x01,0x00,0x01,
            0x00,0x00,0x00,0x20, 0x01,0x01,0x00,0x00,
            0x80,0x01,0x00,0x05, 0x80,0x02,0x00,0x02, 0x80,0x03,0x00,0x01,
            0x80,0x04,0x00,0x02, 0x80,0x0B,0x00,0x01, 0x80,0x0C,0x0E,0x10});
        put({500},  ike);
        put({4500}, udp_bytes({0,0,0,0}) + ike);
        const std::string radius = udp_bytes({0x01, 0x53, 0x00,0x1A,
                                              0x53,0x48,0x49,0x56,0x52,0x41,0x44,0x49,
                                              0x55,0x53,0x50,0x52,0x4F,0x42,0x45,0x31,
                                              0x01,0x06, 0x73,0x68,0x69,0x76});
        put({1645, 1812}, radius);
        put({1701}, udp_bytes({0xC8,0x02, 0x00,0x38, 0,0, 0,0, 0,0, 0,0,
                               0x80,0x08, 0,0, 0,0, 0,1,
                               0x80,0x08, 0,0, 0,2, 1,0,
                               0x80,0x0A, 0,0, 0,3, 0,0,0,3,
                               0x80,0x0A, 0,0, 0,7, 0x73,0x68,0x69,0x76,
                               0x80,0x08, 0,0, 0,9, 0,1}));

        put({111},   rpc_null(100000, 2));                    
        put({2049},  rpc_null(100003, 3));                      
        put({4045},  rpc_null(100021, 4));                      
        put({17185}, rpc_null(0x55555555u, 1));                 
        const std::string msrpc = udp_bytes({
            0x04, 0x07, 0x00, 0x00, 0x10,0x00,0x00, 0x00,                               
            0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,                                           
            0x08,0x83,0xAF,0xE1, 0x1F,0x5D, 0xC9,0x11, 0x91,0xA4, 0x08,0x00,0x2B,0x14,0xA0,0xFA,
            0x53,0x48,0x49,0x56, 0x50,0x52, 0x4F,0x42, 0x45,0x30, 0x01,0x02,0x03,0x04,0x05,0x06, 
            0,0,0,0,                                                                       
            0x03,0x00,0x00,0x00,                                                           
            0,0,0,0,                                                                      
            0x00,0x00,                                                                    
            0xFF,0xFF, 0xFF,0xFF,                                                          
            0x00,0x00,                                                                    
            0x00,0x00,                                                                      
            0x00, 0x00});                                                                  
        static const uint16_t kMsRpcPorts[] = {
            135,1025,1026,1027,1028,1029,1030,1031,1032,1033,1034,1035,1036,1037,1038,1039,
            1040,1041,1042,1043,1044,1045,1046,1047,1048,1049,1050,1051,1053,1054,1055,1056,
            1057,1058,1059,1060,1064,1065,1066,1067,1068,1069,1070,1072,1080,1081,1087,1088,
            1090,1100,1101,1105,1124,1194
        };
        for (uint16_t p : kMsRpcPorts) t[p] = msrpc;
        const std::string rpc_dyn = rpc_null(100000, 2);
        static const uint16_t kRpcDynPorts[] = {
            32768,32769,32770,32771,32772,32773,32774,32775,32776,32777,32778,32779,32780,32798,32815,32818,
            32931,33030,33249,33281,33354,33355,33459,33717,33744,33866,33872,34038,34079,34125,34358,34422,
            34433,34555,34570,34577,34578,34579,34580,34758,34796,34855,34861,34862,34892,35438,35702,35777,
            35794,36108,36206,36384,36458,36489,36669,36778,36893,36945,37144,37212,37393,37444,37602,37761,
            37783,37813,37843,38037,38063,38293,38412,38498,38615,39213,39217,39632,39683,39714,39723,39888,
            40019,40116,40441,40539,40622,40708,40711,40724,40732,40805,40847,40866,40915,41058,41081,41308,
            41370,41446,41524,41638,41702,41774,41896,41967,41971,42056,42172,42313,42431,42434,42508,42557,
            42577,42627,42639,43094,43195,43370,43514,43686,43824,43967,44101,44160,44179,44185,44190,44253,
            44334,44508,44923,44946,44968,45247,45380,45441,45685,45722,45818,45928,46093,46532,46836,47624,
            47765,47772,47808,47915,47981,48078,48189,48255,48455,48489,48761,49152,49153,49154,49155,49156,
            49157,49158,49159,49160,49161,49162,49163,49165,49166,49167,49168,49169,49170,49171,49172,49173,
            49174,49175,49176,49177,49178,49179,49180,49181,49182,49184,49185,49186,49187,49188,49189,49190,
            49191,49192,49193,49194,49195,49196,49197,49198,49199,49200,49201,49202,49204,49205,49207,49208,
            49209,49210,49211,49212,49213,49214,49215,49216,49220,49222,49226,49259,49262,49306,49350,49360,
            49393,49396,49503,49640,49968,50099,50164,50497,50612,50708,50919,51255,51456,51554,51586,51690,
            51717,51905,51972,52144,52225,52503,53006,53037,53571,53589,53838,54094,54114,54281,54321,54711,
            54807,54925,55043,55544,55587,56141,57172,57409,57410,57813,57843,57958,57977,58002,58075,58178,
            58419,58631,58640,58797,59193,59207,59765,59846,60172,60381,60423,61024,61142,61319,61322,61370,
            61412,61481,61550,61685,61961,62154,62287,62575,62677,62699,62958,63420,63555,64080,64481,64513,
            64590,64727,65024
        };
        for (uint16_t p : kRpcDynPorts) t[p] = rpc_dyn;

        return t;
    }();
    return table;
}

static const std::string& udp_probe_payload(uint16_t port) {
    static const std::string kEmpty;
    const auto& t = udp_probe_table();
    auto it = t.find(port);
    return it == t.end() ? kEmpty : it->second;
}
size_t udp_probe_payload_size(uint16_t port) { return udp_probe_payload(port).size(); }
const std::string& udp_probe_payload_bytes(uint16_t port) { return udp_probe_payload(port); }
size_t udp_probe_payload_max_size() {
    static const size_t m = [] {
        size_t mx = 0;
        for (const auto& kv : udp_probe_table()) mx = std::max(mx, kv.second.size());
        return mx;
    }();
    return m;
}

static bool udp_validate_reply(uint16_t port, const std::string& probe, const uint8_t* p, size_t n) {
    auto u16 = [&](size_t o) -> unsigned { return (static_cast<unsigned>(p[o]) << 8) | p[o + 1]; };
    switch (port) {
    case 53: {                                             
        if (n < 12 || probe.size() < 2) return false;
        if (p[0] != static_cast<uint8_t>(probe[0]) || p[1] != static_cast<uint8_t>(probe[1])) return false;
        const unsigned flags = u16(2);
        if (!(flags & 0x8000u)) return false;               
        if (((flags >> 11) & 0xFu) > 5) return false;       
        if ((flags & 0xFu) > 10) return false;              
        const unsigned qd = u16(4), an = u16(6), ns = u16(8), ar = u16(10);
        if (qd > 1) return false;
        if (!(flags & 0x0200u)) {                          
            const size_t need = static_cast<size_t>(qd) * 5 + (static_cast<size_t>(an) + ns + ar) * 11;
            if (need > n - 12) return false;
        }
        return true;
    }
    case 123: {                                             
        if (n < 48 || n > 1024) return false;
        const unsigned mode = p[0] & 7u, vn = (p[0] >> 3) & 7u;
        if (mode != 4 || vn < 1 || vn > 4) return false;
        if (p[1] > 16) return false;                        
        if (probe.size() >= 48 && std::memcmp(p + 24, probe.data() + 40, 8) != 0) return false;
        return true;
    }
    case 137: {                                           
        if (n < 12 || probe.size() < 2) return false;
        if (p[0] != static_cast<uint8_t>(probe[0]) || p[1] != static_cast<uint8_t>(probe[1])) return false;
        const unsigned flags = u16(2);
        if (!(flags & 0x8000u) || ((flags >> 11) & 0xFu) != 0) return false;
        const unsigned rcode = flags & 0xFu, qd = u16(4), an = u16(6);
        if (qd != 0) return false;
        if (an == 0) return rcode != 0;                    
        if (an != 1) return false;
        if (n < 13) return false;
        size_t pos = 12;
        if (p[pos] == 0x20) {
            if (pos + 34 > n || p[pos + 33] != 0) return false;
            pos += 34;
        } else if ((p[pos] & 0xC0) == 0xC0) {
            pos += 2;
        } else {
            return false;
        }
        if (pos + 11 > n) return false;
        if (u16(pos) != 0x0021 || u16(pos + 2) != 0x0001) return false;
        const size_t rdlen = u16(pos + 8);
        pos += 10;
        if (rdlen < 1 || pos + rdlen > n) return false;
        return rdlen >= 1 + static_cast<size_t>(p[pos]) * 18;
    }
    case 161: {
        auto rd = [&](size_t& pos, size_t end, uint8_t& tag, size_t& len) -> bool {
            if (pos + 2 > end) return false;
            tag = p[pos++];
            const uint8_t l = p[pos++];
            if (l & 0x80) {
                const size_t nb = l & 0x7F;
                if (nb == 0 || nb > 2 || pos + nb > end) return false;
                len = 0;
                for (size_t i = 0; i < nb; ++i) len = (len << 8) | p[pos++];
            } else {
                len = l;
            }
            return pos + len <= end;
        };
        size_t pos = 0, end = n, len = 0;
        uint8_t tag = 0;
        if (!rd(pos, end, tag, len) || tag != 0x30) return false;
        end = pos + len;                                    
        if (!rd(pos, end, tag, len) || tag != 0x02 || len != 1 || p[pos] != 0) return false;   
        pos += len;
        if (!rd(pos, end, tag, len) || tag != 0x04) return false;                             
        pos += len;
        if (!rd(pos, end, tag, len) || tag != 0xA2) return false;                              
        end = pos + len;
        if (!rd(pos, end, tag, len) || tag != 0x02 || len < 1 || len > 4) return false;        
        unsigned long rid = 0;
        for (size_t i = 0; i < len; ++i) rid = (rid << 8) | p[pos + i];
        if (rid != 1) return false;                        
        pos += len;
        if (!rd(pos, end, tag, len) || tag != 0x02 || len != 1 || p[pos] > 18) return false;   
        pos += len;
        if (!rd(pos, end, tag, len) || tag != 0x02 || len < 1 || len > 2) return false;        
        pos += len;
        if (!rd(pos, end, tag, len) || tag != 0x30) return false;                              
        return true;
    }
    case 1900: {                                           
        if (n < 15 || n > 2048) return false;
        std::string s(reinterpret_cast<const char*>(p), n);
        if (s.compare(0, 7, "HTTP/1.") != 0 || (s[7] != '0' && s[7] != '1') || s[8] != ' ' ||
            s.compare(9, 3, "200") != 0) return false;
        for (unsigned char c : s)
            if ((c < 0x20 && c != '\t' && c != '\r' && c != '\n') || c == 0x7F) return false;
        std::string low = s;
        for (char& c : low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return low.find("\r\nst:") != std::string::npos || low.find("\r\nusn:") != std::string::npos ||
               low.find("\r\nlocation:") != std::string::npos;
    }
    default:
        return true;
    }
}

static size_t build_ipv4_options(const TcpBuildOptions& o, uint8_t* out, size_t cap) {
    size_t n = 0;
    if (o.use_ip_router_alert && n + 4 <= cap) {
        out[n++] = 0x94; out[n++] = 0x04; out[n++] = 0x00; out[n++] = 0x00;
    }
    if (o.use_ip_security && n + 11 <= cap) {
        out[n++] = 0x82; out[n++] = 0x0B; out[n++] = o.ip_security_classification;
        for (int i = 0; i < 8; ++i) out[n++] = 0x00;
    }
    while (n % 4 != 0 && n < cap) out[n++] = 0x01;
    return n;
}

struct UdpExtEntry { uint8_t* buf; size_t len; uint8_t proto; };

static bool build_udp_ipv6_ext(const TcpBuildOptions& opts, std::mt19937& rng,
                               uint8_t* out, size_t cap,
                               size_t& out_len, uint8_t& first_proto) {
    const Ipv6ExtHeaderOptions& v6ext = opts.ipv6_ext_opts;
    out_len = 0;
    first_proto = IPPROTO_UDP;

    constexpr size_t EXTRA = 8;
    uint8_t hop[IP6_EXT_HDR_CAP], dst[IP6_EXT_HDR_CAP], rt[IP6_EXT_HDR_CAP];
    uint8_t ah[IP6_EXT_HDR_CAP],  esp[IP6_EXT_HDR_CAP];
    uint8_t extra[EXTRA][IP6_EXT_HDR_CAP];
    size_t extra_used = 0, n = 0;

    std::vector<UdpExtEntry> e;
    e.reserve(12);
    if ((n = build_hop_by_hop_header(hop, IP6_EXT_HDR_CAP, IPPROTO_UDP, v6ext)))   e.push_back({hop, n, IPPROTO_HOPOPTS});
    if ((n = build_dest_options_header(dst, IP6_EXT_HDR_CAP, IPPROTO_UDP, v6ext))) e.push_back({dst, n, IPPROTO_DSTOPTS});
    if ((n = build_routing_header(rt, IP6_EXT_HDR_CAP, IPPROTO_UDP, v6ext)))       e.push_back({rt,  n, IPPROTO_ROUTING});
    if ((n = build_ah_header(ah, IP6_EXT_HDR_CAP, IPPROTO_UDP, v6ext, rng)))       e.push_back({ah,  n, IPPROTO_AH});
    if ((n = build_esp_header(esp, IP6_EXT_HDR_CAP, v6ext, rng, IPPROTO_UDP)))     e.push_back({esp, n, IPPROTO_ESP});

    if (v6ext.chain_mode == ChainMode::DUP && v6ext.chain_dup_count > 1) {
        for (size_t i = 0; i < e.size(); ++i) {
            if (e[i].proto != v6ext.chain_dup_target) continue;
            size_t want = std::min<size_t>(v6ext.chain_dup_count - 1, EXTRA - extra_used);
            std::vector<UdpExtEntry> dups;
            for (size_t d = 0; d < want; ++d) {
                uint8_t* slot = extra[extra_used++];
                memcpy(slot, e[i].buf, e[i].len);
                dups.push_back({slot, e[i].len, e[i].proto});
            }
            e.insert(e.begin() + i + 1, dups.begin(), dups.end());
            break;
        }
    }
    if (v6ext.chain_mode == ChainMode::UNKNOWN && extra_used < EXTRA) {
        uint8_t* slot = extra[extra_used++];
        slot[0] = IPPROTO_UDP;
        slot[1] = 0;
        memset(slot + 2, 0, 6);
        e.push_back({slot, 8, v6ext.chain_unknown_value});
    }

    if (v6ext.chain_mode == ChainMode::RAND && e.size() > 1) {
        std::shuffle(e.begin(), e.end(), rng);
    } else if (v6ext.chain_mode == ChainMode::REVERSE) {
        std::reverse(e.begin(), e.end());
    } else if (v6ext.chain_mode == ChainMode::CUSTOM) {
        std::vector<UdpExtEntry> re;
        re.reserve(e.size());
        std::vector<bool> placed(e.size(), false);
        for (uint8_t proto : v6ext.chain_custom_order)
            for (size_t i = 0; i < e.size(); ++i)
                if (!placed[i] && e[i].proto == proto) { re.push_back(e[i]); placed[i] = true; }
        for (size_t i = 0; i < e.size(); ++i)
            if (!placed[i]) re.push_back(e[i]);
        e.swap(re);
    }

    const size_t cn = e.size();
    for (size_t i = 0; i + 1 < cn; ++i)
        if (e[i].proto != IPPROTO_ESP) e[i].buf[0] = e[i + 1].proto;

    auto mark_no_next = [](UdpExtEntry& c) { if (c.proto != IPPROTO_ESP) c.buf[0] = IP6_NO_NEXT_HEADER; };
    switch (v6ext.stop_mode) {
        case StopMode::FIRST: if (cn > 0) mark_no_next(e[0]); break;
        case StopMode::HOP:
            for (size_t i = 0; i < cn; ++i) if (e[i].proto == IPPROTO_HOPOPTS) { mark_no_next(e[i]); break; }
            break;
        case StopMode::ROUTE:
            for (size_t i = 0; i < cn; ++i) if (e[i].proto == IPPROTO_ROUTING) { mark_no_next(e[i]); break; }
            break;
        case StopMode::DEST: {
            uint32_t seen = 0;
            for (size_t i = 0; i < cn; ++i) {
                if (e[i].proto != IPPROTO_DSTOPTS) continue;
                if (++seen == v6ext.stop_dest_n) { mark_no_next(e[i]); break; }
            }
            break;
        }
        case StopMode::ALL: for (size_t i = 0; i < cn; ++i) mark_no_next(e[i]); break;
        default: break;
    }

    size_t total = 0;
    for (auto& x : e) total += x.len;
    if (total > cap) return false;
    size_t off = 0;
    for (auto& x : e) { memcpy(out + off, x.buf, x.len); off += x.len; }
    out_len = total;
    first_proto = cn ? e[0].proto : static_cast<uint8_t>(IPPROTO_UDP);
    return true;
}

static uint16_t udp_partial_badsum(const std::string& type, uint16_t correct,
                                   const PacketTask& task, uint16_t dport_host,
                                   std::mt19937& rng) {
    auto bit = [](unsigned n) { return static_cast<uint16_t>(1u << (n % 16)); };
    uint16_t r = correct;
    if      (type == "lower")       r = (correct & 0xFF00) | ((correct ^ 0x00FF) & 0x00FF);
    else if (type == "upper")       r = (correct & 0x00FF) | ((correct ^ 0xFF00) & 0xFF00);
    else if (type == "bitflip")     r = correct ^ bit(rng());
    else if (type == "middle")      r = correct ^ 0x0FF0;
    else if (type == "swap")        r = static_cast<uint16_t>((correct << 8) | (correct >> 8));
    else if (type == "incremental") r = static_cast<uint16_t>(correct - 0x0100);
    else if (type == "pattern") {
        static thread_local uint8_t idx = 0;
        static const uint16_t pat[] = {0xC3C3, 0x9696, 0x5A5A, 0xA5A5, 0x3C3C, 0x6969};
        r = correct ^ pat[idx++ % std::size(pat)];
    }
    else if (type == "null")            r = 0x0000;
    else if (type == "msb")             r = correct ^ 0x8000;
    else if (type == "lsb3")            r = correct ^ (rng() & 0x0007);
    else if (type == "rfc1141")         r = correct ^ 0x1000;
    else if (type == "seq-tied")        r = correct ^ ((task.seq >> 16) & 0xFFFF);
    else if (type == "port-tied")       r = correct ^ (task.src_port ^ dport_host);
    else if (type == "timestamp-lie")   r = correct ^ ((task.custom_timestamp >> 16) & 0xFF);
    else if (type == "ones-complement") r = static_cast<uint16_t>(~correct);
    else if (type == "walking-bit") {
        static thread_local uint8_t b = 0;
        r = correct ^ bit(b++);
    }
    else if (type == "entropy")         r = static_cast<uint16_t>(rng() & 0xFFFF);
    else if (type == "valid-ish")       r = static_cast<uint16_t>(correct + 1);
    else if (type == "carry-break") {
        uint32_t s = static_cast<uint32_t>(correct) + 0xFFFFu;
        s = (s & 0xFFFF) + (s >> 16);
        r = static_cast<uint16_t>(s & 0xFFFF);
    }
    else if (type == "goodbye")         r = correct ^ 0xFFFF;
    else                                r = correct ^ bit(rng());
    if (r == correct) r ^= 1;
    if (r == 0) r = (correct == 0xFFFF) ? 0x0001 : 0xFFFF;
    return r;
}

static bool build_udp_packet(const PacketTask& task, char* buf, size_t cap, uint32_t src_ip,
                             std::mt19937& rng, uint16_t ip_id, uint8_t ttl, uint8_t dscp,
                             uint16_t ip_flags, const TcpBuildOptions& opts,
                             size_t& len_out, uint16_t& effective_frag_out,
                             const uint8_t* src_ip6,
                             bool debug_send = false) {
    if (!buf || (task.is_ipv6 && !src_ip6)) return false;
    const bool v6 = task.is_ipv6;

    std::string rnd;
    const std::string* pl = &udp_probe_payload(task.dest_port);
    if (opts.use_custom_data && !opts.custom_data.empty()) {
        pl = &opts.custom_data;
    } else if (opts.generate_random_data && opts.data_length > 0) {
        rnd.resize(opts.data_length);
        for (auto& c : rnd) c = static_cast<char>(rng());
        pl = &rnd;
    }

    uint8_t ip4opt[40];
    size_t  ip4opt_len = 0;
    uint8_t ext_chain[IP6_EXT_HDR_CAP * 13];
    size_t  ext_len = 0;
    uint8_t first_proto = IPPROTO_UDP;
    size_t  l3;
    const bool frag = opts.use_fragmentation || opts.mtu_size > 0;
    effective_frag_out = 0;
    if (v6) {
        if (!build_udp_ipv6_ext(opts, rng, ext_chain, sizeof ext_chain, ext_len, first_proto)) return false;
        if (frag && ext_len > 0) return false;
        l3 = sizeof(struct ip6_hdr) + ext_len + (frag ? sizeof(struct ip6_frag) : 0);
    } else {
        ip4opt_len = build_ipv4_options(opts, ip4opt, sizeof ip4opt);
        l3 = sizeof(struct ip) + ip4opt_len;
    }

    std::string adjusted;
    if (opts.packet_length_config.enabled) {
        const size_t natural = l3 + 8 + pl->size();
        const size_t target  = opts.packet_length_config.target_len;
        const size_t minpkt  = l3 + 8;
        const size_t maxpkt  = std::min<size_t>(cap, v6 ? (sizeof(struct ip6_hdr) + 65535) : 65535);
        if (target > natural) {
            const size_t nt = std::min(target, maxpkt);
            if (nt > natural) { adjusted = *pl; adjusted.resize(nt - minpkt, '\0'); pl = &adjusted; }
        } else if (target < natural && target >= minpkt) {
            adjusted.assign(*pl, 0, target - minpkt);
            pl = &adjusted;
        }
    }

    const size_t udp_len = 8 + pl->size();
    const size_t total   = l3 + udp_len;
    if (udp_len > 65535 || total > cap || (!v6 && total > 65535)) return false;

    std::memset(buf, 0, l3 + 8);
    char* u = buf + l3;
    const uint16_t sport = htons(task.src_port);
    const uint16_t dport = v6 ? task.dest6.sin6_port : task.dest.sin_port;
    const uint16_t ul    = htons(static_cast<uint16_t>(udp_len));
    std::memcpy(u, &sport, 2);
    std::memcpy(u + 2, &dport, 2);
    std::memcpy(u + 4, &ul, 2);
    if (!pl->empty()) std::memcpy(u + 8, pl->data(), pl->size());

    const uint8_t tos = opts.use_ip_tos ? opts.custom_ip_tos_byte : static_cast<uint8_t>(dscp << 2);
    uint32_t sum = 0;
    uint32_t flow_label = 0;
    if (v6) {
        struct ip6_hdr* ip6h = reinterpret_cast<struct ip6_hdr*>(buf);
        const Ipv6ExtHeaderOptions& v6ext = opts.ipv6_ext_opts;
        if (v6ext.use_flow_label) {
            static thread_local uint32_t inc_flow_counter = 0;
            switch (v6ext.flow_mode) {
                case FlowLabelMode::FIXED:     flow_label = v6ext.flow_value & IP6_FLOW_LABEL_MAX; break;
                case FlowLabelMode::RANDOM:    flow_label = static_cast<uint32_t>(rng()) & IP6_FLOW_LABEL_MAX; break;
                case FlowLabelMode::INCREMENT: flow_label = (++inc_flow_counter) & IP6_FLOW_LABEL_MAX; break;
                default: break;
            }
        } else if (task.has_ip_id_token) {
            flow_label = 0x80000u | task.ip_id_token;
        }
        ip6h->ip6_flow = htonl((6u << 28) | (static_cast<uint32_t>(tos) << 20) | flow_label);
        ip6h->ip6_plen = htons(static_cast<uint16_t>(total - sizeof(struct ip6_hdr)));
        ip6h->ip6_nxt  = frag ? IPPROTO_FRAGMENT : first_proto;
        ip6h->ip6_hlim = ttl;
        std::memcpy(&ip6h->ip6_src, src_ip6, 16);
        ip6h->ip6_dst = task.dest6.sin6_addr;
        if (ext_len) {
            std::memcpy(buf + sizeof(struct ip6_hdr), ext_chain, ext_len);
        } else if (frag) {
            struct ip6_frag* fh = reinterpret_cast<struct ip6_frag*>(buf + sizeof(struct ip6_hdr));
            fh->ip6f_nxt      = first_proto;
            fh->ip6f_reserved = 0;
            fh->ip6f_offlg    = htons(IP6F_MORE_FRAG);
            fh->ip6f_ident    = htonl(static_cast<uint32_t>(rng()));

            uint16_t raw_step;
            if (opts.mtu_size > 0) {
                raw_step = static_cast<uint16_t>(opts.mtu_size - sizeof(struct ip6_hdr) - sizeof(struct ip6_frag));
                raw_step = static_cast<uint16_t>((raw_step / 8) * 8);
                if (raw_step < 8) raw_step = 8;
            } else {
                raw_step = opts.frag_size;
                raw_step = static_cast<uint16_t>((raw_step / 8) * 8);
                if (raw_step < 8) raw_step = 8;
            }
            effective_frag_out = raw_step;
        }
        const uint32_t l32 = htonl(static_cast<uint32_t>(udp_len)), nh = htonl(IPPROTO_UDP);
        sum = inet_sum16(src_ip6, 16, 0);
        sum = inet_sum16(&task.dest6.sin6_addr, 16, sum);
        sum = inet_sum16(&l32, 4, sum);
        sum = inet_sum16(&nh, 4, sum);
    } else {
        struct ip* iph = reinterpret_cast<struct ip*>(buf);
        iph->ip_v = 4;
        iph->ip_hl = static_cast<uint8_t>(l3 / 4);
        iph->ip_tos = tos;
        iph->ip_len = htons(static_cast<uint16_t>(total));
        iph->ip_id  = htons(ip_id);
        if (frag) {
            uint16_t raw_step;
            if (opts.mtu_size > 0) {
                raw_step = static_cast<uint16_t>(opts.mtu_size - 20);
                raw_step = static_cast<uint16_t>((raw_step / 8) * 8);
                if (raw_step < 8) raw_step = 8;
            } else {
                raw_step = opts.frag_size;
                raw_step = static_cast<uint16_t>((raw_step / 2) * 2);
                if (raw_step < 2) raw_step = 2;
            }
            effective_frag_out = raw_step;
            iph->ip_off = htons(IP_MF);
        } else {
            iph->ip_off = htons(ip_flags);
        }
        iph->ip_ttl = ttl;
        iph->ip_p   = IPPROTO_UDP;
        iph->ip_src.s_addr = src_ip;
        iph->ip_dst = task.dest.sin_addr;
        if (ip4opt_len) std::memcpy(buf + sizeof(struct ip), ip4opt, ip4opt_len);
        const uint16_t proto = htons(IPPROTO_UDP);
        sum = inet_sum16(&src_ip, 4, 0);
        sum = inet_sum16(&task.dest.sin_addr.s_addr, 4, sum);
        sum = inet_sum16(&proto, 2, sum);
        sum = inet_sum16(&ul, 2, sum);
    }

    sum = inet_sum16(u, udp_len, sum);
    uint16_t ck = inet_fold(sum);
    if (ck == 0) ck = 0xFFFF;
    const uint16_t good_ck = ck;
    if (opts.use_badsum) {
        if (opts.badsum_value_set) {
            ck = htons(opts.custom_badsum_value);
        } else {
            uint16_t bad = static_cast<uint16_t>(~good_ck);
            if (bad == 0 || bad == good_ck) bad = static_cast<uint16_t>(good_ck ^ 0x5555);
            ck = bad;
        }
    } else if (opts.use_partial_badsum) {
        ck = htons(udp_partial_badsum(opts.partial_badsum_type, ntohs(good_ck),
                                      task, ntohs(dport), rng));
    }
    std::memcpy(u + 6, &ck, 2);

    if (debug_send) {
        SentPacketDetails sd;
        sd.is_udp         = true;
        sd.is_ipv6        = v6;
        sd.src_port       = task.src_port;
        sd.dst_port       = ntohs(dport);
        sd.dst_ip         = v6 ? format_ipv6(reinterpret_cast<const uint8_t*>(&task.dest6.sin6_addr))
                               : ip4_to_string(task.dest.sin_addr);
        sd.ttl            = ttl;
        sd.ip_header_len  = static_cast<uint8_t>(l3);
        sd.udp_length     = static_cast<uint16_t>(udp_len);
        sd.checksum       = ntohs(ck);
        sd.checksum_mode  = opts.use_badsum ? "badsum"
                          : opts.use_partial_badsum ? ("partial-badsum:" + opts.partial_badsum_type)
                          : "normal";
        sd.payload_len    = static_cast<uint16_t>(pl->size());
        sd.payload_preview.assign(pl->begin(), pl->begin() + std::min<size_t>(pl->size(), 16));
        sd.total_packet_len = total;
        sd.packet_length_adjusted = opts.packet_length_config.enabled;
        sd.packet_length_target   = opts.packet_length_config.target_len;
        if (v6) {
            sd.ip_total_length = static_cast<uint16_t>(total - sizeof(struct ip6_hdr));
            sd.traffic_class   = tos;
            sd.next_header     = reinterpret_cast<const struct ip6_hdr*>(buf)->ip6_nxt;
            sd.flow_label      = flow_label;
        } else {
            sd.ip_id           = ip_id;
            sd.ip_total_length = static_cast<uint16_t>(total);
            sd.ip_tos          = tos;
            sd.df_flag         = (ip_flags & IP_DF) != 0;
            sd.mf_flag         = frag ? true : (ip_flags & IP_MF) != 0;
            sd.ip_frag_off_raw = frag ? 0 : (ip_flags & 0x1FFF);
        }
        sd.fragmented = frag;
        sd.frag_step  = effective_frag_out;
        std::lock_guard<std::mutex> lock(sent_debug_mutex);
        sent_debug_log.push_back(std::move(sd));
    }

    len_out = total;
    return true;
}

bool build_packet(const PacketTask& task, char* packet_buffer, size_t buffer_size,
                  uint32_t src_ip, std::mt19937& rng, uint16_t ip_id, uint16_t win_size,
                  uint8_t ttl, uint8_t dscp, uint16_t ip_flags,
                  const TcpBuildOptions& opts,
                  size_t& packet_len_out, uint16_t& effective_frag_out,
                  bool debug_send = false,
                  const uint8_t* src_ip6 = nullptr) {

    const bool&        use_ip_tos              = opts.use_ip_tos;
    const uint8_t&     custom_ip_tos_byte      = opts.custom_ip_tos_byte;
    const bool&        use_manual_tcp_checksum = opts.use_manual_tcp_checksum;
    const uint16_t&    manual_tcp_checksum     = opts.manual_tcp_checksum;
    const uint8_t&     window_scale            = opts.window_scale;
    const uint16_t&    mss_value               = opts.mss_value;
    const uint32_t     timestamp_val           = opts.use_custom_tsval ? opts.timestamp_val
                                                                       : task.timestamp_val;
    const uint32_t&    timestamp_ecr_custom    = opts.timestamp_ecr_custom;
    const uint16_t&    nops_count              = opts.nops_count;
    const bool&        sack_permitted          = opts.sack_permitted;
    const std::string& custom_data             = opts.custom_data;
    const uint16_t&    data_length             = opts.data_length;
    const bool&        use_custom_data         = opts.use_custom_data;
    const bool&        generate_random_data    = opts.generate_random_data;
    const bool&        use_badsum              = opts.use_badsum;
    const uint16_t&    custom_badsum_value     = opts.custom_badsum_value;
    const bool&        badsum_value_set        = opts.badsum_value_set;
    const bool&        use_partial_badsum      = opts.use_partial_badsum;
    const std::string& partial_badsum_type     = opts.partial_badsum_type;
    const bool&        use_tfo_cookie          = opts.use_tfo_cookie;
    const bool&        tfo_cookie_as_hex       = opts.tfo_cookie_as_hex;
    const bool&        tfo_cookie_random       = opts.tfo_cookie_random;
    const std::string& tfo_cookie_str          = opts.tfo_cookie_str;
    const uint64_t&    tfo_cookie_num          = opts.tfo_cookie_num;
    const size_t&      tfo_cookie_length       = opts.tfo_cookie_length;
    const bool&        use_fragmentation       = opts.use_fragmentation;
    const uint16_t&    frag_size               = opts.frag_size;
    const uint16_t&    mtu_size                = opts.mtu_size;
    const PacketLengthConfig& packet_length_config = opts.packet_length_config;
    const bool&    use_tcp_mptcp              = opts.use_tcp_mptcp;
    const bool&    use_tcp_ao                 = opts.use_tcp_ao;
    const uint8_t& tcp_ao_keyid               = opts.tcp_ao_keyid;
    const uint8_t& tcp_ao_rnextkeyid          = opts.tcp_ao_rnextkeyid;
    const uint8_t& tcp_ao_mac_len             = opts.tcp_ao_mac_len;
    const bool&    use_ip_router_alert        = opts.use_ip_router_alert;
    const bool&    use_ip_security            = opts.use_ip_security;
    const uint8_t& ip_security_classification = opts.ip_security_classification;
    const Ipv6ExtHeaderOptions& v6ext = opts.ipv6_ext_opts;

    if (!packet_buffer || buffer_size == 0) {
        return false;
    }
    if (buffer_size < sizeof(struct ip) + sizeof(struct tcphdr)) {
        return false;
    }

    static const struct {
        uint8_t ip_base[20] = {
            0x45, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x40, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00
        };
        uint8_t tcp_base[20] = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x50, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00
        };
    } templates;

    struct ip      *iph  = nullptr;
    struct ip6_hdr *ip6h = nullptr;
    struct tcphdr  *tcph = nullptr;
    size_t ip_hdr_len;
    size_t v6_hop_hdr_len  = 0;
    size_t v6_dest_hdr_len = 0;

    uint8_t v6_first_ext_proto = IPPROTO_TCP;

    if (task.is_ipv6) {
        const bool v6_wants_ext = v6ext.use_hop_opts || v6ext.use_dest_opts ||
                                   v6ext.use_route_hdr || v6ext.use_ah || v6ext.use_esp;
        const bool v6_will_fragment = (use_fragmentation || mtu_size > 0 ||
                                        v6ext.force_atomic_fragment);

        if (v6_wants_ext && v6_will_fragment)
            return false;
        if (use_fragmentation && v6ext.force_atomic_fragment)
            return false;  

        uint8_t hop_hdr_buf[IP6_EXT_HDR_CAP];
        uint8_t dest_hdr_buf[IP6_EXT_HDR_CAP];
        uint8_t route_hdr_buf[IP6_EXT_HDR_CAP];
        uint8_t ah_hdr_buf[IP6_EXT_HDR_CAP];
        uint8_t esp_hdr_buf[IP6_EXT_HDR_CAP];
        static constexpr size_t IP6_CHAIN_EXTRA_BUFS = 8;
        uint8_t extra_hdr_bufs[IP6_CHAIN_EXTRA_BUFS][IP6_EXT_HDR_CAP];
        size_t  extra_bufs_used = 0;

        v6_hop_hdr_len         = build_hop_by_hop_header(hop_hdr_buf,   IP6_EXT_HDR_CAP, IPPROTO_TCP, v6ext);
        size_t v6_dest_len     = build_dest_options_header(dest_hdr_buf, IP6_EXT_HDR_CAP, IPPROTO_TCP, v6ext);
        size_t v6_route_len    = build_routing_header(route_hdr_buf, IP6_EXT_HDR_CAP, IPPROTO_TCP, v6ext);
        size_t v6_ah_len       = build_ah_header(ah_hdr_buf, IP6_EXT_HDR_CAP, IPPROTO_TCP, v6ext, rng);
        size_t v6_esp_len      = build_esp_header(esp_hdr_buf, IP6_EXT_HDR_CAP, v6ext, rng);
        v6_dest_hdr_len        = v6_dest_len;
        struct Chain { uint8_t* buf; size_t len; uint8_t proto; };
        std::vector<Chain> entries;
        entries.reserve(12);
        if (v6_hop_hdr_len) entries.push_back({hop_hdr_buf,   v6_hop_hdr_len, IPPROTO_HOPOPTS});
        if (v6_dest_len)    entries.push_back({dest_hdr_buf,  v6_dest_len,    IPPROTO_DSTOPTS});
        if (v6_route_len)   entries.push_back({route_hdr_buf, v6_route_len,   IPPROTO_ROUTING});
        if (v6_ah_len)      entries.push_back({ah_hdr_buf,    v6_ah_len,      IPPROTO_AH});
        if (v6_esp_len)     entries.push_back({esp_hdr_buf,   v6_esp_len,     IPPROTO_ESP});

        if (v6ext.chain_mode == ChainMode::DUP) {
            for (size_t i = 0; i < entries.size(); ++i) {
                if (entries[i].proto != v6ext.chain_dup_target) continue;
                size_t extra_needed = std::min<size_t>(v6ext.chain_dup_count - 1,
                                                          IP6_CHAIN_EXTRA_BUFS - extra_bufs_used);
                std::vector<Chain> dups;
                for (size_t d = 0; d < extra_needed; ++d) {
                    uint8_t* slot = extra_hdr_bufs[extra_bufs_used++];
                    memcpy(slot, entries[i].buf, entries[i].len);
                    dups.push_back({slot, entries[i].len, entries[i].proto});
                }
                entries.insert(entries.begin() + i + 1, dups.begin(), dups.end());
                break;
            }
        }
        if (v6ext.chain_mode == ChainMode::UNKNOWN && extra_bufs_used < IP6_CHAIN_EXTRA_BUFS) {
            uint8_t* slot = extra_hdr_bufs[extra_bufs_used++];
            slot[0] = IPPROTO_TCP;       
            slot[1] = 0;                 
            memset(slot + 2, 0, 6);
            entries.push_back({slot, 8, v6ext.chain_unknown_value});
        }

        if (v6ext.chain_mode == ChainMode::RAND && entries.size() > 1) {
            std::shuffle(entries.begin(), entries.end(), rng);
        } else if (v6ext.chain_mode == ChainMode::REVERSE) {
            std::reverse(entries.begin(), entries.end());
        } else if (v6ext.chain_mode == ChainMode::CUSTOM) {
            std::vector<Chain> reordered;
            reordered.reserve(entries.size());
            std::vector<bool> placed(entries.size(), false);
            for (uint8_t proto : v6ext.chain_custom_order) {
                for (size_t i = 0; i < entries.size(); ++i) {
                    if (!placed[i] && entries[i].proto == proto) {
                        reordered.push_back(entries[i]);
                        placed[i] = true;
                    }
                }
            }
            for (size_t i = 0; i < entries.size(); ++i)
                if (!placed[i]) reordered.push_back(entries[i]);
            entries.swap(reordered);
        }

        size_t chain_n = entries.size();
        for (size_t i = 0; i + 1 < chain_n; ++i)
            if (entries[i].proto != IPPROTO_ESP)
                entries[i].buf[0] = entries[i + 1].proto;

        auto mark_no_next = [](Chain& c) {
            if (c.proto != IPPROTO_ESP) c.buf[0] = IP6_NO_NEXT_HEADER;
        };
        switch (v6ext.stop_mode) {
            case StopMode::FIRST:
                if (chain_n > 0) mark_no_next(entries[0]);
                break;
            case StopMode::HOP:
                for (size_t i = 0; i < chain_n; ++i)
                    if (entries[i].proto == IPPROTO_HOPOPTS) { mark_no_next(entries[i]); break; }
                break;
            case StopMode::ROUTE:
                for (size_t i = 0; i < chain_n; ++i)
                    if (entries[i].proto == IPPROTO_ROUTING) { mark_no_next(entries[i]); break; }
                break;
            case StopMode::DEST: {
                uint32_t seen = 0;
                for (size_t i = 0; i < chain_n; ++i) {
                    if (entries[i].proto != IPPROTO_DSTOPTS) continue;
                    if (++seen == v6ext.stop_dest_n) { mark_no_next(entries[i]); break; }
                }
                break;
            }
            case StopMode::ALL:
                for (size_t i = 0; i < chain_n; ++i) mark_no_next(entries[i]);
                break;
            default: break;
        }

        v6_first_ext_proto = (chain_n > 0) ? entries[0].proto : IPPROTO_TCP;

        size_t v6_ext_total = 0;
        for (auto& e : entries) v6_ext_total += e.len;

        const size_t v6_frag_hdr_len = v6_will_fragment ? sizeof(struct ip6_frag) : 0;
        ip_hdr_len = sizeof(struct ip6_hdr) + v6_ext_total + v6_frag_hdr_len;
        if (buffer_size < ip_hdr_len + sizeof(struct tcphdr))
            return false;
        ip6h = reinterpret_cast<struct ip6_hdr*>(packet_buffer);
        memset(ip6h, 0, sizeof(struct ip6_hdr));

        size_t write_off = sizeof(struct ip6_hdr);
        for (size_t i = 0; i < chain_n; ++i) {
            memcpy(packet_buffer + write_off, entries[i].buf, entries[i].len);
            write_off += entries[i].len;
        }
        if (v6_frag_hdr_len)
            memset(packet_buffer + write_off, 0, v6_frag_hdr_len);

        tcph = reinterpret_cast<struct tcphdr*>(packet_buffer + ip_hdr_len);
        memset(tcph, 0, sizeof(struct tcphdr));
        tcph->th_off = 5;
    } else {
        static constexpr size_t IP_OPTIONS_CAP = 40;
        uint8_t ip_options[IP_OPTIONS_CAP];
        size_t  ip_opt_len = 0;

        if (use_ip_router_alert && ip_opt_len + 4 <= IP_OPTIONS_CAP) {
            ip_options[ip_opt_len++] = 0x94;
            ip_options[ip_opt_len++] = 0x04;
            ip_options[ip_opt_len++] = 0x00;
            ip_options[ip_opt_len++] = 0x00;
        }

        if (use_ip_security && ip_opt_len + 11 <= IP_OPTIONS_CAP) {
            ip_options[ip_opt_len++] = 0x82;
            ip_options[ip_opt_len++] = 0x0B;
            ip_options[ip_opt_len++] = ip_security_classification;
            for (int i = 0; i < 8; ++i)
                ip_options[ip_opt_len++] = 0x00;
        }

        while (ip_opt_len % 4 != 0 && ip_opt_len < IP_OPTIONS_CAP)
            ip_options[ip_opt_len++] = 0x01;

        ip_hdr_len = sizeof(struct ip) + ip_opt_len;

        if (buffer_size < ip_hdr_len + sizeof(struct tcphdr))
            return false;

        iph  = (struct ip *)packet_buffer;
        tcph = (struct tcphdr *)(packet_buffer + ip_hdr_len);
        memcpy(iph,  templates.ip_base,  sizeof(templates.ip_base));
        memcpy(tcph, templates.tcp_base, sizeof(templates.tcp_base));
        if (ip_opt_len > 0)
            memcpy(packet_buffer + sizeof(struct ip), ip_options, ip_opt_len);
        iph->ip_hl  = static_cast<uint8_t>(ip_hdr_len / 4);
        iph->ip_tos = use_ip_tos ? custom_ip_tos_byte : static_cast<uint8_t>(dscp << 2);
    }

    static constexpr size_t OPTIONS_STACK_CAP = 1024;
    uint8_t options[OPTIONS_STACK_CAP];
    size_t  opt_len = 0;

    size_t MAX_TCP_OPTIONS_SIZE = 40;
    bool intentional_malformed  = false;

    if (use_tfo_cookie && tfo_cookie_random && tfo_cookie_length > 100000) {
        intentional_malformed    = true;
        MAX_TCP_OPTIONS_SIZE     = std::min(static_cast<size_t>(1024),
                                            buffer_size - ip_hdr_len
                                                        - sizeof(struct tcphdr));
    }

    bool add_mss = true;
    if (add_mss && !(task.scan_type == ScanType::NULL_SCAN ||
                     task.scan_type == ScanType::XMAS)) {
        if (opt_len + 4 <= MAX_TCP_OPTIONS_SIZE) {
            options[opt_len++] = 0x02;
            options[opt_len++] = 0x04;
            options[opt_len++] = static_cast<uint8_t>(mss_value >> 8);
            options[opt_len++] = static_cast<uint8_t>(mss_value & 0xFF);
        }
    }

    bool add_ws = (window_scale > 0);
    if (add_ws && opt_len + 3 <= MAX_TCP_OPTIONS_SIZE) {
        options[opt_len++] = 0x03;
        options[opt_len++] = 0x03;
        options[opt_len++] = window_scale;
    }

    bool add_sack = sack_permitted;
    if (add_sack && opt_len + 2 <= MAX_TCP_OPTIONS_SIZE) {
        options[opt_len++] = 0x04;
        options[opt_len++] = 0x02;
    }

    bool add_ts = opts.use_custom_tsval || (timestamp_val != 0);
    if (add_ts && opt_len + 10 <= MAX_TCP_OPTIONS_SIZE) {
        options[opt_len++] = 0x08;
        options[opt_len++] = 0x0A;
        for (int i = 24; i >= 0; i -= 8)
            options[opt_len++] = static_cast<uint8_t>((timestamp_val      >> i) & 0xFF);
        for (int i = 24; i >= 0; i -= 8)
            options[opt_len++] = static_cast<uint8_t>((timestamp_ecr_custom >> i) & 0xFF);
    }
    
    bool add_mptcp = use_tcp_mptcp;
    if (add_mptcp && opt_len + 12 <= MAX_TCP_OPTIONS_SIZE && opt_len + 12 <= OPTIONS_STACK_CAP) {
        options[opt_len++] = 30;
        options[opt_len++] = 12;
        options[opt_len++] = 0x01;
        options[opt_len++] = 0x00;
        uint64_t sender_key = (static_cast<uint64_t>(rng()) << 32) | rng();
        for (int i = 56; i >= 0; i -= 8)
            options[opt_len++] = static_cast<uint8_t>((sender_key >> i) & 0xFF);
    }

    bool add_tcp_ao = use_tcp_ao;
    if (add_tcp_ao) {
        size_t ao_total = 4 + tcp_ao_mac_len;
        if (opt_len + ao_total <= MAX_TCP_OPTIONS_SIZE && opt_len + ao_total <= OPTIONS_STACK_CAP) {
            options[opt_len++] = 29;
            options[opt_len++] = static_cast<uint8_t>(ao_total);
            options[opt_len++] = tcp_ao_keyid;
            options[opt_len++] = tcp_ao_rnextkeyid;
            for (uint8_t i = 0; i < tcp_ao_mac_len; ++i)
                options[opt_len++] = static_cast<uint8_t>(rng());
        }
    }

    if (use_tfo_cookie && task.use_tfo_cookie) {

        uint8_t cookie_data[1024];
        size_t  cookie_len = 0;

        if (task.tfo_cookie_random) {
            size_t req_len = task.tfo_cookie_length;

            if (intentional_malformed && task.tfo_cookie_random &&
                tfo_cookie_length > 100000) {
                size_t actual_generation =
                    std::min(req_len, static_cast<size_t>(1000));
                actual_generation =
                    std::min(actual_generation,
                             std::min(MAX_TCP_OPTIONS_SIZE - opt_len - 3,
                                      OPTIONS_STACK_CAP));
                for (size_t i = 0; i < actual_generation; ++i)
    		    cookie_data[cookie_len++] = static_cast<uint8_t>(rng());
            } else {
                if (req_len == 0) req_len = 8;
                if (req_len > 253 && !intentional_malformed) req_len = 253;

                size_t space = MAX_TCP_OPTIONS_SIZE - opt_len - 3;
                space        = std::min(space, OPTIONS_STACK_CAP);
                req_len      = std::min(req_len, space);

                for (size_t i = 0; i < req_len; ++i)
                    cookie_data[cookie_len++] = static_cast<uint8_t>(rng());
            }

        } else if (task.tfo_cookie_as_hex && !task.tfo_cookie_str.empty()) {
            std::string hex_str = task.tfo_cookie_str;
            if (hex_str.find("0x") == 0 || hex_str.find("0X") == 0)
                hex_str = hex_str.substr(2);
            if (hex_str.length() % 2 != 0)
                hex_str = "0" + hex_str;

            size_t max_bytes = (MAX_TCP_OPTIONS_SIZE - opt_len - 3) / 2;
            max_bytes        = std::min(max_bytes, OPTIONS_STACK_CAP);
            size_t bytes_to_read = std::min(hex_str.length() / 2, max_bytes);

            for (size_t i = 0;
                 i < hex_str.length() && cookie_len < bytes_to_read;
                 i += 2) {
                std::string byte_str = hex_str.substr(i, 2);
                try {
                    cookie_data[cookie_len++] =
                        static_cast<uint8_t>(std::stoul(byte_str, nullptr, 16));
                } catch (...) {
                    cookie_data[cookie_len++] = 0;
                }
            }

        } else if (!task.tfo_cookie_str.empty()) {
            size_t max_len = std::min(MAX_TCP_OPTIONS_SIZE - opt_len - 3,
                                      OPTIONS_STACK_CAP);
            size_t str_len = std::min(task.tfo_cookie_str.length(), max_len);
            memcpy(cookie_data, task.tfo_cookie_str.data(), str_len);
            cookie_len = str_len;

        } else if (task.tfo_cookie_num > 0) {
            uint64_t num       = task.tfo_cookie_num;
            size_t   max_bytes = std::min(MAX_TCP_OPTIONS_SIZE - opt_len - 3,
                                          OPTIONS_STACK_CAP);
            size_t   bytes_needed = 0;
            uint64_t temp         = num;
            if (temp == 0) bytes_needed = 1;
            while (temp > 0) { bytes_needed++; temp >>= 8; }
            bytes_needed = std::min(bytes_needed, static_cast<size_t>(8));
            bytes_needed = std::min(bytes_needed, max_bytes);
            for (int i = static_cast<int>(bytes_needed) - 1; i >= 0; --i)
                cookie_data[cookie_len++] =
                    static_cast<uint8_t>((num >> (8 * (bytes_needed - 1 - i))) & 0xFF);

        } else {
            size_t max_bytes  = std::min(MAX_TCP_OPTIONS_SIZE - opt_len - 3,
                                         OPTIONS_STACK_CAP);
            size_t default_len = std::min(static_cast<size_t>(8), max_bytes);
            for (size_t i = 0; i < default_len; ++i)
    		cookie_data[cookie_len++] = static_cast<uint8_t>(rng());
        }

        if (cookie_len > 0) {
            if (intentional_malformed && task.tfo_cookie_random &&
                tfo_cookie_length > 100000) {
                uint8_t fake_length_byte2 =
                    static_cast<uint8_t>(tfo_cookie_length & 0xFF);
                if (opt_len + 3 <= MAX_TCP_OPTIONS_SIZE) {
                    options[opt_len++] = 34;
                    options[opt_len++] = fake_length_byte2;
                    options[opt_len++] = 0xF9;
                }
            } else {
                size_t total_option_size = 3 + cookie_len;
                if (opt_len + total_option_size <= MAX_TCP_OPTIONS_SIZE &&
                    opt_len + total_option_size <= OPTIONS_STACK_CAP) {
                    options[opt_len++] = 34;
                    options[opt_len++] = static_cast<uint8_t>(3 + cookie_len);
                    options[opt_len++] = 0xF9;
                    memcpy(options + opt_len, cookie_data, cookie_len);
                    opt_len += cookie_len;
                }
            }
        }
    }

    if (task.nops_count > 0) {
        size_t nops_to_add = task.nops_count;
        if (!intentional_malformed &&
            (opt_len + nops_to_add) > MAX_TCP_OPTIONS_SIZE)
            nops_to_add = MAX_TCP_OPTIONS_SIZE - opt_len;
        nops_to_add = std::min(nops_to_add, MAX_TCP_OPTIONS_SIZE - opt_len);
        nops_to_add = std::min(nops_to_add, OPTIONS_STACK_CAP - opt_len);
        for (size_t j = 0; j < nops_to_add; ++j)
            options[opt_len++] = 0x01;
    }

    if ((task.scan_type == ScanType::NULL_SCAN ||
         task.scan_type == ScanType::XMAS) && !task.use_tfo_cookie) {
        opt_len = 0;
    }

    if (!intentional_malformed) {
        while (opt_len % 4 != 0 && opt_len < MAX_TCP_OPTIONS_SIZE &&
               opt_len < OPTIONS_STACK_CAP)
            options[opt_len++] = 0x01;
    }

    if (intentional_malformed && opt_len <= 40) {
        size_t extra_bytes =
            std::min(static_cast<size_t>(100),
                     std::min(MAX_TCP_OPTIONS_SIZE - opt_len,
                              OPTIONS_STACK_CAP     - opt_len));
        for (size_t j = 0; j < extra_bytes; ++j)
            options[opt_len++] = 0xFF;
    }

    std::string payload;
    if (use_custom_data && !custom_data.empty()) {
        payload = custom_data;
    } else if (generate_random_data && data_length > 0) {
        payload.reserve(data_length);
        static const std::string chars =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
            "0123456789"
            "!@#$%^&*()_+-=[]{}|;:,.<>?/~`\"\\\n\r\t"
            "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"
            "\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f";
        for (uint16_t i = 0;
	     i < data_length &&
	     i < (buffer_size - sizeof(struct ip) - sizeof(struct tcphdr) - opt_len);
	     ++i)
	    payload += chars[rng() % chars.size()];
    } else if (!task.data.empty()) {
        payload = task.data;
    }

    size_t options_len      = opt_len;
    size_t data_len         = payload.length();
    size_t total_packet_len = ip_hdr_len + sizeof(struct tcphdr)
                        + options_len + data_len;

    if (total_packet_len > buffer_size) {
        if (!intentional_malformed) {
            return false;
        }
        const size_t fixed_len = ip_hdr_len + sizeof(struct tcphdr) + data_len;
        if (fixed_len >= buffer_size) {
            return false;
        }
        const size_t max_options = buffer_size - fixed_len;
        options_len      = std::min(options_len, max_options);
        total_packet_len = fixed_len + options_len;
    }

    packet_len_out = total_packet_len;

    if (task.is_ipv6) {
        ip6h->ip6_plen = htons(static_cast<uint16_t>(total_packet_len - sizeof(struct ip6_hdr)));
        uint8_t tclass = use_ip_tos ? custom_ip_tos_byte : static_cast<uint8_t>(dscp << 2);

        uint32_t flow_label = 0;
        if (v6ext.use_flow_label) {
            static thread_local uint32_t inc_flow_counter = 0;
            switch (v6ext.flow_mode) {
                case FlowLabelMode::FIXED:     flow_label = v6ext.flow_value & IP6_FLOW_LABEL_MAX; break;
                case FlowLabelMode::RANDOM:    flow_label = static_cast<uint32_t>(rng()) & IP6_FLOW_LABEL_MAX; break;
                case FlowLabelMode::INCREMENT: flow_label = (++inc_flow_counter) & IP6_FLOW_LABEL_MAX; break;
                default: break;
            }
        }
        uint32_t vtcfl = (6u << 28) | (static_cast<uint32_t>(tclass) << 20) | flow_label;
        ip6h->ip6_flow = htonl(vtcfl);
        ip6h->ip6_hlim = ttl;   
        effective_frag_out = 0;
        if (v6ext.force_atomic_fragment) {
            ip6h->ip6_nxt = IPPROTO_FRAGMENT;

            struct ip6_frag* fh = reinterpret_cast<struct ip6_frag*>(
                packet_buffer + sizeof(struct ip6_hdr));
            fh->ip6f_nxt      = v6_first_ext_proto;   
            fh->ip6f_reserved = 0;
            fh->ip6f_offlg    = 0;                     
            fh->ip6f_ident    = htonl(static_cast<uint32_t>(rng()));
        } else if (use_fragmentation || mtu_size > 0) {
            uint16_t raw_step;
            if (mtu_size > 0) {
                raw_step = static_cast<uint16_t>(mtu_size - sizeof(struct ip6_hdr) - sizeof(struct ip6_frag));
                raw_step = static_cast<uint16_t>((raw_step / 8) * 8);
                if (raw_step < 8) raw_step = 8;
            } else {
                raw_step = frag_size;
                raw_step = static_cast<uint16_t>((raw_step / 8) * 8);
                if (raw_step < 8) raw_step = 8;
            }
            effective_frag_out = raw_step;

            ip6h->ip6_nxt = IPPROTO_FRAGMENT;

            struct ip6_frag* fh = reinterpret_cast<struct ip6_frag*>(
                packet_buffer + sizeof(struct ip6_hdr));
            fh->ip6f_nxt      = IPPROTO_TCP;
            fh->ip6f_reserved = 0;
            fh->ip6f_offlg    = htons(IP6F_MORE_FRAG);          
            fh->ip6f_ident    = htonl(static_cast<uint32_t>(rng()));
        } else {
            ip6h->ip6_nxt = v6_first_ext_proto;   
        }

        if (src_ip6) memcpy(&ip6h->ip6_src, src_ip6, 16);
        memcpy(&ip6h->ip6_dst, &task.dest6.sin6_addr, 16);

        tcph->th_sport = htons(task.src_port);
        tcph->th_dport = task.dest6.sin6_port;
    } else {
    iph->ip_len    = htons(static_cast<uint16_t>(total_packet_len));
    iph->ip_id              = htons(ip_id);
    iph->ip_ttl             = ttl;
    effective_frag_out = 0;
    if (use_fragmentation || mtu_size > 0) {
        uint16_t raw_step;
        if (mtu_size > 0) {
            raw_step = static_cast<uint16_t>(mtu_size - 20);
            raw_step = static_cast<uint16_t>((raw_step / 8) * 8);
            if (raw_step < 8) raw_step = 8;
        } else {
            raw_step = frag_size;
            raw_step = static_cast<uint16_t>((raw_step / 2) * 2);
            if (raw_step < 2) raw_step = 2;
        }
        effective_frag_out = raw_step;
        iph->ip_off = htons(IP_MF);
    } else {
        iph->ip_off = htons(ip_flags); 
    }
    iph->ip_src.s_addr      = src_ip;
    iph->ip_dst.s_addr      = task.dest.sin_addr.s_addr;

    tcph->th_sport          = htons(task.src_port);
    tcph->th_dport          = task.dest.sin_port;
    }
    tcph->th_seq            = htonl(task.seq);
    tcph->th_ack            = htonl(task.ack);
    tcph->th_flags          = task.flags;

    uint16_t effective_win_size = win_size;
    if (win_size > 0 && task.scan_type != ScanType::WINDOW) {
        effective_win_size = win_size;
    } else if (task.scan_type == ScanType::WINDOW) {
        effective_win_size = 1024;
    } else {
        effective_win_size = 65535;
    }
    tcph->th_win = htons(effective_win_size);

    size_t tcp_header_size = sizeof(struct tcphdr) + options_len;
    tcph->th_off = tcp_header_size / 4;
    if (tcp_header_size / 4 > 15) {
        if (intentional_malformed) {
            tcph->th_off = 15;
        } else {
            tcph->th_off = 15;
        }
    }
    tcph->th_urp = 0;

    if (options_len > 0) {
        if (ip_hdr_len + sizeof(struct tcphdr) + options_len <= buffer_size)
            memcpy(packet_buffer + ip_hdr_len + sizeof(struct tcphdr),
                   options, options_len);
    }
    if (data_len > 0) {
        size_t payload_offset = ip_hdr_len + sizeof(struct tcphdr) + options_len;
        if (payload_offset + data_len <= buffer_size)
            memcpy(packet_buffer + payload_offset, payload.data(), data_len);
    }

    if (!use_manual_tcp_checksum) {
        size_t tcp_segment_len = sizeof(struct tcphdr) + options_len + data_len;
        uint32_t sum = 0;

        if (task.is_ipv6) {
            pseudo_hdr6 psh6{};
            memcpy(psh6.src, &ip6h->ip6_src, 16);
            memcpy(psh6.dst, &ip6h->ip6_dst, 16);
            psh6.tcp_len     = htonl(static_cast<uint32_t>(tcp_segment_len));
            psh6.zeros[0] = psh6.zeros[1] = psh6.zeros[2] = 0;
            psh6.next_header = IPPROTO_TCP;

            alignas(uint16_t) uint8_t aligned_psh6[sizeof(psh6)];
            memcpy(aligned_psh6, &psh6, sizeof(psh6));
            uint16_t *ptr16 = (uint16_t*)aligned_psh6;
            for (size_t j = 0; j < sizeof(psh6) / 2; ++j)
                sum += ptr16[j];

            ptr16 = (uint16_t*)tcph;
            size_t words = tcp_segment_len / 2;
            for (size_t j = 0; j < words; ++j)
                sum += ptr16[j];
            if (tcp_segment_len % 2) {
                uint16_t last_word = 0;
                memcpy(&last_word, reinterpret_cast<const uint8_t*>(tcph) + tcp_segment_len - 1, 1);
                sum += last_word;
            }
        } else {
        struct {
            uint32_t src; uint32_t dst; uint8_t zero; uint8_t protocol; uint16_t tcp_len;
        } __attribute__((packed)) psh = {
            .src      = src_ip,
            .dst      = task.dest.sin_addr.s_addr,
            .zero     = 0,
            .protocol = IPPROTO_TCP,
            .tcp_len  = htons(tcp_segment_len)
        };
        alignas(uint16_t) uint8_t aligned_psh[sizeof(psh)];
	memcpy(aligned_psh, &psh, sizeof(psh));
	uint16_t *ptr16 = (uint16_t*)aligned_psh;

	sum += ptr16[0]; sum += ptr16[1];
	sum += ptr16[2]; sum += ptr16[3];
	sum += ptr16[4]; sum += ptr16[5];
	ptr16       = (uint16_t*)tcph;
	size_t words = tcp_segment_len / 2;
	for (size_t j = 0; j < words; ++j)
    		sum += ptr16[j];
	if (tcp_segment_len % 2) {
	    uint16_t last_word = 0;
	    memcpy(&last_word, reinterpret_cast<const uint8_t*>(tcph) + tcp_segment_len - 1, 1);
	    sum += last_word;
	}
        }
	sum = (sum >> 16) + (sum & 0xFFFF);
	sum += (sum >> 16);
	tcph->th_sum = ~sum;
    } else {
        tcph->th_sum = manual_tcp_checksum;
    }

    if (use_badsum) {
        if (badsum_value_set)
            tcph->th_sum = htons(custom_badsum_value);
        else {
            static const uint16_t bad_patterns[] =
                {0x0000, 0xFFFF, 0x1234, 0x5678, 0x9ABC, 0xDEF0, 0xBEEF, 0xDEAD};
            std::uniform_int_distribution<size_t> dist(0, std::size(bad_patterns) - 1);
            tcph->th_sum = htons(bad_patterns[dist(rng)]);
        }
    } else if (use_partial_badsum) {
        uint16_t correct = ntohs(tcph->th_sum);
        uint16_t result  = correct;

        static thread_local std::mt19937 rnd(
            std::random_device{}() +
            std::hash<std::thread::id>{}(std::this_thread::get_id()));
        auto bit = [&](int n) { return uint16_t(1u << (n % 16)); };

        if      (partial_badsum_type == "lower")
            result = (correct & 0xFF00) | ((correct ^ 0x00FF) & 0x00FF);
        else if (partial_badsum_type == "upper")
            result = (correct & 0x00FF) | ((correct ^ 0xFF00) & 0xFF00);
        else if (partial_badsum_type == "bitflip")
            result = correct ^ bit(rnd());
        else if (partial_badsum_type == "middle")
            result = correct ^ 0x0FF0;
        else if (partial_badsum_type == "swap")
            result = (correct << 8) | (correct >> 8);
        else if (partial_badsum_type == "incremental")
            result = correct - 0x0100;
        else if (partial_badsum_type == "pattern") {
            static thread_local uint8_t idx = 0;
            static const uint16_t pat[] =
                {0xC3C3, 0x9696, 0x5A5A, 0xA5A5, 0x3C3C, 0x6969};
            result = correct ^ pat[idx++ % std::size(pat)];
        }
        else if (partial_badsum_type == "null")
            result = 0x0000;
        else if (partial_badsum_type == "msb")
            result = correct ^ 0x8000;
        else if (partial_badsum_type == "lsb3")
            result = correct ^ (rnd() & 0x0007);
        else if (partial_badsum_type == "rfc1141")
            result = correct ^ 0x1000;
        else if (partial_badsum_type == "seq-tied")
            result = correct ^ ((task.seq >> 16) & 0xFFFF);
        else if (partial_badsum_type == "port-tied")
            result = correct ^ (task.src_port ^ ntohs(task.dest.sin_port));
        else if (partial_badsum_type == "timestamp-lie")
            result = correct ^ ((task.custom_timestamp >> 16) & 0xFF);
        else if (partial_badsum_type == "ones-complement")
            result = ~correct;
        else if (partial_badsum_type == "walking-bit") {
            static thread_local uint8_t b = 0;
            result = correct ^ bit(b++);
        }
        else if (partial_badsum_type == "entropy") {
            std::uniform_int_distribution<uint16_t> dist(0, 0xFFFF);
            result = dist(rnd);
        }
        else if (partial_badsum_type == "valid-ish")
            result = correct + 1;
        else if (partial_badsum_type == "carry-break") {
            uint32_t s = correct + 0xFFFF;
            s = (s & 0xFFFF) + (s >> 16);
            result = s & 0xFFFF;  
        }
        else if (partial_badsum_type == "goodbye")
            result = correct ^ 0xFFFF;
        else
            result = correct ^ bit(rnd());

        tcph->th_sum = htons(result);
    }
    
    if (packet_length_config.enabled && !task.is_ipv6) {
        const size_t MIN_PKT = ip_hdr_len + sizeof(struct tcphdr);
        const size_t MAX_PKT = buffer_size;
        const size_t header_and_options_end =
            ip_hdr_len + sizeof(struct tcphdr) + options_len;

        const size_t target = packet_length_config.target_len;

        auto recompute_tcp_checksum = [&](size_t new_tcp_len) {
	    tcph->th_sum = 0;
	    struct { uint32_t s, d; uint8_t z, p; uint16_t l; }
		__attribute__((packed))
		psh2 = { src_ip, task.dest.sin_addr.s_addr,
		         0, IPPROTO_TCP,
		         htons(static_cast<uint16_t>(new_tcp_len)) };
	    uint32_t sum = 0;
	    uint8_t* raw = reinterpret_cast<uint8_t*>(&psh2);
	    for (size_t k = 0; k + 1 < sizeof(psh2); k += 2) {
		uint16_t w; memcpy(&w, raw + k, 2); sum += w;
	    }
	    uint8_t* tdata = reinterpret_cast<uint8_t*>(tcph);
	    for (size_t k = 0; k + 1 < new_tcp_len; k += 2) {
		uint16_t w; memcpy(&w, tdata + k, 2); sum += w;
	    }
	    if (new_tcp_len % 2) {
	        uint16_t last_word = 0;
	        memcpy(&last_word, tdata + new_tcp_len - 1, 1);
	        sum += last_word;
	    }
	    sum = (sum >> 16) + (sum & 0xFFFF);
	    sum += (sum >> 16);
	    tcph->th_sum = ~static_cast<uint16_t>(sum);
	};

        if (target > total_packet_len) {
            size_t new_total = std::min<size_t>(target, MAX_PKT);
            size_t pad = new_total - total_packet_len;
            if (pad > 0 && total_packet_len + pad <= buffer_size) {
                memset(packet_buffer + total_packet_len, 0x00, pad);
                total_packet_len += pad;
                packet_len_out    = total_packet_len;
                recompute_tcp_checksum(total_packet_len - ip_hdr_len);
                iph->ip_len = htons(static_cast<uint16_t>(total_packet_len));
            }

        } else if (target < total_packet_len && target >= MIN_PKT) {
            size_t new_total = target;
            if (new_total < header_and_options_end) {
                size_t new_tcp_header_len = new_total - ip_hdr_len;
                new_tcp_header_len = (new_tcp_header_len / 4) * 4;
                if (new_tcp_header_len < sizeof(struct tcphdr))
                    new_tcp_header_len = sizeof(struct tcphdr);
                new_total = ip_hdr_len + new_tcp_header_len;
                tcph->th_off = static_cast<uint8_t>(new_tcp_header_len / 4);
            }

            total_packet_len = new_total;
            packet_len_out   = total_packet_len;
            recompute_tcp_checksum(total_packet_len - ip_hdr_len);
            iph->ip_len = htons(static_cast<uint16_t>(total_packet_len));
        }

    }
    if (debug_send) {
        SentPacketDetails sd;
        if (task.is_ipv6) {
            sd.dst_ip   = format_ipv6(reinterpret_cast<const uint8_t*>(&task.dest6.sin6_addr));
            sd.dst_port = ntohs(task.dest6.sin6_port);
            sd.src_port = task.src_port;
            sd.is_ipv6           = true;
            sd.ip_id             = 0;
            sd.ip_total_length   = ntohs(ip6h->ip6_plen);
            sd.ip_header_len     = static_cast<uint8_t>(ip_hdr_len); 
            sd.ttl               = ip6h->ip6_hlim;
            sd.ip_tos            = 0;
            sd.df_flag           = false;
            sd.mf_flag           = false;
            sd.ip_frag_off_raw   = 0;
            sd.ip_checksum       = 0;
            uint32_t vtcfl        = ntohl(ip6h->ip6_flow);
            sd.traffic_class      = static_cast<uint8_t>((vtcfl >> 20) & 0xFF);
            sd.flow_label         = vtcfl & 0xFFFFF;
            sd.next_header        = ip6h->ip6_nxt;
        } else {
            sd.is_ipv6           = false;
        sd.dst_ip           = ip4_to_string(task.dest.sin_addr);
        sd.dst_port         = ntohs(task.dest.sin_port);
        sd.src_port         = task.src_port;

        sd.ip_id            = ntohs(iph->ip_id);
        sd.ip_total_length  = ntohs(iph->ip_len);
        sd.ip_header_len    = static_cast<uint8_t>(iph->ip_hl * 4);
        sd.ttl              = iph->ip_ttl;
        sd.ip_tos           = iph->ip_tos;
        sd.df_flag          = (ntohs(iph->ip_off) & IP_DF) != 0;
        sd.mf_flag          = (ntohs(iph->ip_off) & IP_MF) != 0;
        sd.ip_frag_off_raw  = ntohs(iph->ip_off) & 0x1FFF;
        sd.ip_checksum      = ntohs(iph->ip_sum);
        }

        sd.tcp_flags        = tcph->th_flags;
        sd.seq_num          = ntohl(tcph->th_seq);
        sd.ack_num          = ntohl(tcph->th_ack);
        sd.window_size      = ntohs(tcph->th_win);
        sd.tcp_header_len   = static_cast<uint8_t>(tcph->th_off * 4);
        sd.tcp_data_offset  = tcph->th_off;
        sd.tcp_urg_ptr      = ntohs(tcph->th_urp);
        sd.checksum         = ntohs(tcph->th_sum);
        sd.checksum_mode    = use_manual_tcp_checksum ? "manual"
                             : use_badsum              ? "badsum"
                             : use_partial_badsum       ? ("partial-badsum:" + partial_badsum_type)
                                                         : "normal";

        sd.options_len      = opt_len;
        sd.has_mss          = add_mss;         sd.mss_value    = mss_value;
        sd.has_window_scale = add_ws;          sd.window_scale = window_scale;
        sd.sack_permitted   = add_sack;
        sd.has_timestamp    = add_ts;          sd.tsval = timestamp_val; sd.tsecr = timestamp_ecr_custom;
        sd.has_mptcp        = add_mptcp;
        sd.has_tcp_ao       = add_tcp_ao;
        sd.has_tfo          = use_tfo_cookie && task.use_tfo_cookie;

        sd.payload_len      = static_cast<uint16_t>(data_len);
        {
            size_t off  = ip_hdr_len + sizeof(struct tcphdr) + opt_len;
            size_t show = std::min<size_t>(data_len, 16);
            if (off + show <= buffer_size)
                sd.payload_preview.assign(packet_buffer + off, packet_buffer + off + show);
        }

        sd.total_packet_len       = total_packet_len;
        sd.fragmented             = (effective_frag_out != 0);
        sd.frag_step               = effective_frag_out;
        sd.intentional_malformed  = intentional_malformed;
        sd.packet_length_adjusted = packet_length_config.enabled;
        sd.packet_length_target   = packet_length_config.target_len;
        {
            std::lock_guard<std::mutex> lock(sent_debug_mutex);
            sent_debug_log.push_back(std::move(sd));
        }
    }

    return true;
}

int send_tcp_packets(int sock, const std::span<PacketTask> tasks, uint32_t src_ip, 
                     std::mt19937 &rng, PacketBufferPool &pool, uint16_t win_size,struct io_uring *send_ring, size_t batch_size, uint8_t custom_ttl,uint8_t custom_dscp,
                     uint16_t custom_ip_flags,IpIdMode ip_id_mode, uint16_t fixed_ip_id,
                     const TcpBuildOptions& opts,
                     bool frag_out_of_order,bool frag_overlap, uint16_t frag_overlap_bytes,bool frag_zof,
                     std::function<void(const std::vector<uint16_t>&,const std::vector<uint16_t>&,bool,bool)> on_pre_submit,
                     uint64_t* out_bytes_sent, bool debug_send,
                     int sock6, const uint8_t* src_ip6, TxLossCounters* txloss) {

    const bool&        use_manual_tcp_checksum = opts.use_manual_tcp_checksum;
    const uint16_t&    manual_tcp_checksum     = opts.manual_tcp_checksum;
    const uint8_t&     window_scale            = opts.window_scale;
    const uint16_t&    mss_value               = opts.mss_value;
    const uint32_t&    timestamp_val           = opts.timestamp_val;
    const uint32_t&    timestamp_ecr_custom    = opts.timestamp_ecr_custom;
    const uint16_t&    nops_count              = opts.nops_count;
    const bool&        sack_permitted          = opts.sack_permitted;
    const std::string& custom_data             = opts.custom_data;
    const uint16_t&    data_length             = opts.data_length;
    const bool&        use_custom_data         = opts.use_custom_data;
    const bool&        generate_random_data    = opts.generate_random_data;
    const bool&        use_badsum              = opts.use_badsum;
    const uint16_t&    custom_badsum_value     = opts.custom_badsum_value;
    const bool&        badsum_value_set        = opts.badsum_value_set;
    const bool&        use_partial_badsum      = opts.use_partial_badsum;
    const std::string& partial_badsum_type     = opts.partial_badsum_type;
    const bool&        use_tfo_cookie          = opts.use_tfo_cookie;
    const bool&        tfo_cookie_as_hex       = opts.tfo_cookie_as_hex;
    const bool&        tfo_cookie_random       = opts.tfo_cookie_random;
    const std::string& tfo_cookie_str          = opts.tfo_cookie_str;
    const uint64_t&    tfo_cookie_num          = opts.tfo_cookie_num;
    const size_t&      tfo_cookie_length       = opts.tfo_cookie_length;
    const bool&        use_fragmentation       = opts.use_fragmentation;
    const uint16_t&    frag_size               = opts.frag_size;
    const uint16_t&    mtu_size                = opts.mtu_size;
    const bool&        use_ip_tos              = opts.use_ip_tos;
    const uint8_t&     custom_ip_tos_byte      = opts.custom_ip_tos_byte;
    const PacketLengthConfig& packet_length_config = opts.packet_length_config;
                     
    struct FragInfo {
        char*    buf;
        size_t   total_len;
        iovec    iov;
        msghdr   msg;
    };
    
    struct BatchFrag {
        char*    buf;
        size_t   total_len;
        iovec    iov;
        msghdr   msg;
        size_t   orig_pkt_idx;
    };

    auto ip_checksum = [](void* buf, size_t len) -> uint16_t {
        uint32_t sum = 0;
        auto* p = static_cast<uint16_t*>(buf);
        while (len > 1) { sum += *p++; len -= 2; }
        if (len) sum += *reinterpret_cast<uint8_t*>(p);
        while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
        return static_cast<uint16_t>(~sum);
    };
    
    struct ThreadLocalBuffers {
        std::vector<char*>          packets;
        std::vector<struct msghdr>  msgs;
        std::vector<struct iovec>   iovs;
        std::vector<size_t>         packet_lengths;
        std::vector<uint16_t>       frag_steps;
        std::vector<sockaddr_in6>   send_addrs6;
        std::vector<sockaddr_in>    send_addrs4;
        size_t                      max_capacity = 0;

        ThreadLocalBuffers() : max_capacity(0) {}

        void ensure_capacity(size_t required) {
            if (required <= max_capacity) return;
            packets.resize(required, nullptr);
            msgs.resize(required);
            iovs.resize(required);
            packet_lengths.resize(required, 0);
            frag_steps.resize(required, 0);
            send_addrs6.resize(required);
            send_addrs4.resize(required);
            max_capacity = required;
        }

        void clear() {
            for (size_t i = 0; i < packets.size(); ++i) {
                packets[i] = nullptr;
                frag_steps[i] = 0;
            }
        }

        ~ThreadLocalBuffers() {}
    };
    
    static thread_local ThreadLocalBuffers tls_buffers;
    
    if (tasks.empty()) {
        return 0;
    }
    
    const size_t num_packets = tasks.size();
    int total_sent = 0;
    uint64_t local_bytes_sent = 0;
    uint8_t ttl = custom_ttl;
    uint8_t dscp = custom_dscp;
    uint16_t ip_flags = custom_ip_flags;
    bool intentional_malformed = false;
    size_t original_cookie_length = tfo_cookie_length;
    
    if (use_tfo_cookie && tfo_cookie_random && tfo_cookie_length > 100000) {
        intentional_malformed = true;
        std::cout << "[FEATURE] Intentional malformed packet generation enabled (cookie_length=" 
                  << tfo_cookie_length << " > 100000)" << std::endl;
        std::cout << "[FEATURE] This will create TCP options exceeding maximum size" << std::endl;
    }
    
    std::uniform_int_distribution<uint16_t> ip_id_dist(1, 65535);
    
    tls_buffers.ensure_capacity(num_packets);
    tls_buffers.clear();
    
    char** packets = tls_buffers.packets.data();
    struct msghdr* msgs = tls_buffers.msgs.data();
    struct iovec* iovs = tls_buffers.iovs.data();
    size_t* packet_lengths = tls_buffers.packet_lengths.data();
    uint16_t* frag_steps  = tls_buffers.frag_steps.data();
    sockaddr_in6* send_addrs6 = tls_buffers.send_addrs6.data();
    sockaddr_in*  send_addrs4 = tls_buffers.send_addrs4.data();
    
    for (size_t i = 0; i < num_packets; ++i) {
        char *packet = pool.acquire();
        if (!packet) {
            if (debug_send) {
                std::lock_guard<std::mutex> lock(cout_mutex);
                std::cerr << "[DBG-TX1] buffer pool exhausted before build, idx="
                          << i << " batch=" << num_packets << "\n";
            }
            for (size_t j = 0; j < i; ++j) {
                if (packets[j]) { pool.release(packets[j]); packets[j] = nullptr; }
            }
            if (txloss)
                txloss->buffer_pool.fetch_add(num_packets, std::memory_order_relaxed);
            return -1;
        }
        packets[i] = packet;
        const PacketTask& task = tasks[i];
	static thread_local uint16_t seq_ip_id_counter = 0;

	uint16_t ip_id;
	switch (ip_id_mode) {
	    case IpIdMode::RANDOM:
		ip_id = ip_id_dist(rng);
		break;
	    case IpIdMode::SEQUENTIAL:
		ip_id = ++seq_ip_id_counter;         
		break;
	    case IpIdMode::ZERO:
		ip_id = 0;
		break;
	    case IpIdMode::FIXED:
		ip_id = fixed_ip_id;
		break;
	    case IpIdMode::IPROFILE: {
		static thread_local std::unordered_map<uint32_t, uint16_t> iprofile_counters;
		uint32_t dest_key = task.dest.sin_addr.s_addr;
		auto it = iprofile_counters.find(dest_key);
		if (it == iprofile_counters.end()) {
		    const uint8_t* dest_bytes = reinterpret_cast<const uint8_t*>(&dest_key);
		    uint32_t h = 2166136261u;
		    for (int _i = 0; _i < 4; ++_i)
			h = (h ^ dest_bytes[_i]) * 16777619u;
		    ip_id = static_cast<uint16_t>(h & 0xFFFF);
		    iprofile_counters.emplace(dest_key, ip_id);
		} else {
		    ip_id = static_cast<uint16_t>(it->second + 1);   
		    it->second = ip_id;
		}
		break;
	    }
	    case IpIdMode::TIME: {
		using namespace std::chrono;
		auto us = duration_cast<microseconds>(
		              system_clock::now().time_since_epoch()).count();
		ip_id = static_cast<uint16_t>(us >> 16);
		break;
	    }
	    default:
		ip_id = ip_id_dist(rng);             
		break;
	}
	if (task.scan_type == ScanType::UDP && task.has_ip_id_token && !task.is_ipv6)
            ip_id = task.ip_id_token;   
        uint16_t frag_step_i = 0;
        size_t packet_len = 0;
        const bool build_success = (task.scan_type == ScanType::UDP)
            ? build_udp_packet(task, packet, PacketBufferPool::buffer_size, src_ip, rng, ip_id,
                               ttl, dscp, ip_flags, opts, packet_len, frag_step_i, src_ip6, debug_send)
            : build_packet(
                task, packet, PacketBufferPool::buffer_size, src_ip, rng, ip_id, win_size, ttl, dscp, ip_flags,
                opts, packet_len, frag_step_i, debug_send, src_ip6);
        if (!build_success) {
            if (txloss)
                txloss->build_fail.fetch_add(num_packets, std::memory_order_relaxed);
            if (debug_send) {
                std::lock_guard<std::mutex> lock(cout_mutex);
                std::cerr << "[DBG-TX5] build_packet failed at idx=" << i
                          << " — dropping batch of " << num_packets << "\n";
            }
            pool.release(packet);
            packets[i] = nullptr;
            for (size_t j = 0; j < i; ++j) {
                if (packets[j]) {
                    pool.release(packets[j]);
                    packets[j] = nullptr;
                }
            }
            return -1;
        }
        packet_lengths[i] = packet_len;
        frag_steps[i] = frag_step_i;
        iovs[i].iov_base = packet;
        iovs[i].iov_len = packet_len;
        if (task.is_ipv6) {
            send_addrs6[i]              = task.dest6;
            send_addrs6[i].sin6_port    = 0;
            msgs[i].msg_name    = (void *)&send_addrs6[i];
            msgs[i].msg_namelen = sizeof(send_addrs6[i]);
        } else {
            send_addrs4[i]      = task.dest;
            msgs[i].msg_name    = (void *)&send_addrs4[i];
            msgs[i].msg_namelen = sizeof(send_addrs4[i]);
        }
        msgs[i].msg_iov = &iovs[i];
        msgs[i].msg_iovlen = 1;
        msgs[i].msg_control = nullptr;
        msgs[i].msg_controllen = 0;
        msgs[i].msg_flags = 0;
    }
    std::vector<BatchFrag> all_batch_frags;
    all_batch_frags.reserve(num_packets * 8);

    for (size_t i = 0; i < num_packets; ++i) {
        if (frag_steps[i] == 0) continue;

        const uint16_t step           = frag_steps[i];
        bool           first_frag     = true;
        bool           collect_failed = false;

        if (tasks[i].is_ipv6) {
            const size_t ip6_fixed_len = sizeof(struct ip6_hdr);
            const size_t frag_hdr_len  = sizeof(struct ip6_frag);
            const size_t data_total    = packet_lengths[i] - ip6_fixed_len - frag_hdr_len;
            size_t       data_off      = 0;

            const struct ip6_frag* orig_fh = reinterpret_cast<const struct ip6_frag*>(
                packets[i] + ip6_fixed_len);
            const uint8_t  frag_next_hdr = orig_fh->ip6f_nxt;
            const uint32_t frag_ident    = orig_fh->ip6f_ident;

            while (data_off < data_total && !terminate_flag) {
                size_t   src_off = data_off;
                uint16_t off_units;
                if (frag_overlap && !first_frag &&
                        frag_overlap_bytes > 0 &&
                        data_off >= frag_overlap_bytes) {
                    src_off   = data_off - frag_overlap_bytes;
                    off_units = static_cast<uint16_t>(src_off / 8);
                } else {
                    off_units = static_cast<uint16_t>(data_off / 8);
                }
                size_t chunk   = std::min(static_cast<size_t>(step), data_total - src_off);
                if (src_off + chunk > data_total) chunk = data_total - src_off;
                size_t advance = std::min(static_cast<size_t>(step), data_total - data_off);
                bool   is_last = (data_off + advance >= data_total);
                if (is_last) chunk = data_total - src_off;

                char* frag_buf = pool.acquire();
                if (!frag_buf) { collect_failed = true; break; }

                memcpy(frag_buf, packets[i], ip6_fixed_len);
                memcpy(frag_buf + ip6_fixed_len + frag_hdr_len,
                       packets[i] + ip6_fixed_len + frag_hdr_len + src_off, chunk);

                struct ip6_hdr* f6h = reinterpret_cast<struct ip6_hdr*>(frag_buf);
                f6h->ip6_plen = htons(static_cast<uint16_t>(frag_hdr_len + chunk));

                struct ip6_frag* fh = reinterpret_cast<struct ip6_frag*>(
                    frag_buf + ip6_fixed_len);
                fh->ip6f_nxt      = frag_next_hdr;
                fh->ip6f_reserved = 0;
                uint16_t off_mf   = static_cast<uint16_t>(off_units << 3);
                if (!is_last) off_mf |= IP6F_MORE_FRAG;
                fh->ip6f_offlg    = htons(off_mf);
                fh->ip6f_ident    = frag_ident;

                BatchFrag bf;
                bf.buf             = frag_buf;
                bf.total_len       = ip6_fixed_len + frag_hdr_len + chunk;
                bf.iov             = { frag_buf, bf.total_len };
                bf.msg             = {};
                bf.msg.msg_name    = const_cast<void*>(
                                         static_cast<const void*>(&send_addrs6[i]));
                bf.msg.msg_namelen = sizeof(send_addrs6[i]);
                bf.msg.msg_iov     = &bf.iov;
                bf.msg.msg_iovlen  = 1;
                bf.orig_pkt_idx    = i;
                all_batch_frags.push_back(bf);

                first_frag = false;
                data_off  += advance;
            }
        } else {
            const size_t ip_hlen    = static_cast<size_t>(
                                   reinterpret_cast<struct ip*>(packets[i])->ip_hl) * 4;
            const size_t data_total = packet_lengths[i] - ip_hlen;
            size_t       data_off   = 0;

            while (data_off < data_total && !terminate_flag) {
                size_t   src_off = data_off;
                uint16_t ip_off_units;
                if (frag_overlap && !first_frag &&
                        frag_overlap_bytes > 0 &&
                        data_off >= frag_overlap_bytes) {
                    src_off      = data_off - frag_overlap_bytes;
                    ip_off_units = static_cast<uint16_t>(src_off / 8);
                } else {
                    ip_off_units = static_cast<uint16_t>(data_off / 8);
                }
                size_t chunk   = std::min(static_cast<size_t>(step), data_total - src_off);
                if (src_off + chunk > data_total) chunk = data_total - src_off;
                size_t advance = std::min(static_cast<size_t>(step), data_total - data_off);
                bool   is_last = (data_off + advance >= data_total);
                if (is_last) chunk = data_total - src_off;

                char* frag_buf = pool.acquire();
                if (!frag_buf) { collect_failed = true; break; }

                memcpy(frag_buf, packets[i], ip_hlen);
                memcpy(frag_buf + ip_hlen, packets[i] + ip_hlen + src_off, chunk);

                struct ip* fiph = reinterpret_cast<struct ip*>(frag_buf);
                fiph->ip_len = htons(static_cast<uint16_t>(ip_hlen + chunk));
                uint16_t off_field = ip_off_units;
                if (!is_last) off_field |= static_cast<uint16_t>(IP_MF);
                fiph->ip_off = htons(off_field);
                fiph->ip_sum = 0;
                fiph->ip_sum = ip_checksum(frag_buf, ip_hlen);

                BatchFrag bf;
                bf.buf             = frag_buf;
                bf.total_len       = ip_hlen + chunk;
                bf.iov             = { frag_buf, ip_hlen + chunk };
                bf.msg             = {};
                bf.msg.msg_name    = static_cast<void*>(&send_addrs4[i]);
                bf.msg.msg_namelen = sizeof(send_addrs4[i]);
                bf.msg.msg_iov     = &bf.iov;
                bf.msg.msg_iovlen  = 1;
                bf.orig_pkt_idx    = i;
                all_batch_frags.push_back(bf);

                first_frag = false;
                data_off  += advance;
            }
        }

        pool.release(packets[i]);
        packets[i] = nullptr;

        if (collect_failed) {
            while (!all_batch_frags.empty() &&
                   all_batch_frags.back().orig_pkt_idx == i) {
                pool.release(all_batch_frags.back().buf);
                all_batch_frags.pop_back();
            }
            if (txloss)
                txloss->buffer_pool.fetch_add(1, std::memory_order_relaxed);
            if (debug_send) {
                std::lock_guard<std::mutex> lock(cout_mutex);
                std::cerr << "[DBG-TX1] pool exhausted mid-fragmentation, pkt idx="
                          << i << " dropped\n";
            }
        } else {
            size_t grp_end = all_batch_frags.size();
            size_t grp_start = grp_end;
            while (grp_start > 0 &&
                   all_batch_frags[grp_start - 1].orig_pkt_idx == i) {
                --grp_start;
            }
            size_t grp_size = grp_end - grp_start;

            if (grp_size > 1) {
                auto grp_begin = all_batch_frags.begin() + grp_start;
                auto grp_end_it = all_batch_frags.begin() + grp_end;

                if (frag_zof)
                    std::rotate(grp_begin, grp_begin + 1, grp_end_it);

                if (frag_out_of_order)
                    std::shuffle(grp_begin, grp_end_it, rng);
            }
        }
    }
    
    if (send_ring) {

        const unsigned ring_cap = send_ring->sq.ring_entries;
        const size_t   WINDOW   = std::min<size_t>(256 + (rng() % 769), ring_cap - 1);

        size_t next_pkt  = 0;
        int    in_flight = 0;
        auto reap_cqes = [&](bool block) {
            struct io_uring_cqe* cqes[64];
            while (in_flight > 0 && !terminate_flag) {
                unsigned n = io_uring_peek_batch_cqe(send_ring, cqes, 64);

                if (n == 0) {
                    if (!block) break;

                    struct io_uring_cqe* cqe = nullptr;
                    struct __kernel_timespec ts = {
                        .tv_sec  = 0,
                        .tv_nsec = 200 * 1000 * 1000
                    };
                    int ret = io_uring_wait_cqe_timeout(send_ring, &cqe, &ts);
                    if (ret == -ETIME || ret == -EINTR) break;
                    if (ret < 0) {
                        std::cerr << "[TX] io_uring_wait_cqe_timeout: "
                                  << strerror(-ret) << "\n";
                        break;
                    }
                    if (cqe) {
                        const int res = cqe->res;
                        char* buf = static_cast<char*>(io_uring_cqe_get_data(cqe));
                        io_uring_cqe_seen(send_ring, cqe);
                        in_flight--;
                        if (buf) pool.release(buf);

                        if (tx_res_means_disconnect(res)) {
                            if (!network_disconnect_flag.exchange(true)) {
                                std::lock_guard<std::mutex> lock(cout_mutex);
                                std::cerr << "\n[!] Network disconnected — exiting\n";
                            }
                            terminate_flag.store(true);
                            return;
                        }
                        if (res >= 0) {
                            total_sent++;
                            local_bytes_sent += static_cast<uint64_t>(res);
                        } else {
                            g_tx_ts_desync.store(true, std::memory_order_release);
                            if (txloss)
                                txloss->kernel_reject.fetch_add(1, std::memory_order_relaxed);
                            if (debug_send) {
                                std::lock_guard<std::mutex> lock(cout_mutex);
                                std::cerr << "[DBG-TX4] sendmsg rejected res=" << res
                                          << " (" << strerror(-res) << ")\n";
                            }
                        }
                    }
                    block = false;
                    continue;
                }

                bool disconnect = false;
                for (unsigned k = 0; k < n; ++k) {
                    struct io_uring_cqe* c = cqes[k];
                    const int res = c->res;
                    char* buf = static_cast<char*>(io_uring_cqe_get_data(c));
                    in_flight--;
                    if (buf) pool.release(buf);

                    if (tx_res_means_disconnect(res)) {
                        if (!network_disconnect_flag.exchange(true)) {
                            std::lock_guard<std::mutex> lock(cout_mutex);
                            std::cerr << "\n[!] Network disconnected — exiting\n";
                        }
                        terminate_flag.store(true);
                        disconnect = true;
                        continue;
                    }
                    if (res >= 0) {
                        total_sent++;
                        local_bytes_sent += static_cast<uint64_t>(res);
                    } else {
                        g_tx_ts_desync.store(true, std::memory_order_release);
                        if (txloss)
                            txloss->kernel_reject.fetch_add(1, std::memory_order_relaxed);
                        if (debug_send) {
                            std::lock_guard<std::mutex> lock(cout_mutex);
                            std::cerr << "[DBG-TX4] sendmsg rejected res=" << res
                                      << " (" << strerror(-res) << ")\n";
                        }
                    }
                }
                io_uring_cq_advance(send_ring, n);

                if (disconnect) return;
                block = false;
            }
        };
        // Returns only when the kernel holds no pointer into our buffers, or after
        // abandoning (leaking) that memory and stopping the scan.
        auto drain_send_ring = [&](bool frag) {
            if (in_flight <= 0) return;

            // Without SQPOLL we own the unconsumed SQEs: turn them into NOPs.
            if (!(send_ring->flags & IORING_SETUP_SQPOLL)) {
                const unsigned pending = io_uring_sq_ready(send_ring);
                for (unsigned k = 0; k < pending; ++k) {
                    const unsigned idx = (send_ring->sq.sqe_tail - pending + k)
                                         & send_ring->sq.ring_mask;
                    struct io_uring_sqe* s = &send_ring->sq.sqes[idx];
                    const __u64 ud = s->user_data;
                    io_uring_prep_nop(s);
                    s->flags = 0;
                    s->user_data = ud;
                }
            }

            const auto start = std::chrono::steady_clock::now();
            bool cancel_sent = false, cancel_pending = false;
            while (in_flight > 0 || cancel_pending) {
                const auto elapsed = std::chrono::steady_clock::now() - start;
                if (elapsed >= std::chrono::seconds(5)) break;

                if (!cancel_sent && in_flight > 0 && elapsed >= std::chrono::seconds(1)) {
                    if (struct io_uring_sqe* s = io_uring_get_sqe(send_ring)) {
                        io_uring_prep_cancel(s, nullptr, IORING_ASYNC_CANCEL_ANY);
                        io_uring_sqe_set_data(s, nullptr);   // sends never use null data
                        cancel_sent = cancel_pending = true;
                    }
                }
                // A failed submit is retried; completions are still reaped below.
                if (io_uring_sq_ready(send_ring) > 0) io_uring_submit(send_ring);

                struct io_uring_cqe* cqe = nullptr;
                struct __kernel_timespec ts = { .tv_sec = 0, .tv_nsec = 200'000'000 };
                const int ret = io_uring_wait_cqe_timeout(send_ring, &cqe, &ts);
                if (ret == -ETIME || ret == -EINTR) continue;
                if (ret < 0 || !cqe) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    continue;
                }
                const int res = cqe->res;
                char* buf = static_cast<char*>(io_uring_cqe_get_data(cqe));
                io_uring_cqe_seen(send_ring, cqe);
                if (!buf) { cancel_pending = false; continue; }
                in_flight--;
                pool.release(buf);
                if (res > 0) {
                    total_sent++;
                    local_bytes_sent += static_cast<uint64_t>(res);
                } else {
                    g_tx_ts_desync.store(true, std::memory_order_release);
                    if (txloss)
                        (res == 0 ? txloss->aborted : txloss->kernel_reject)
                            .fetch_add(1, std::memory_order_relaxed);
                }
            }
            if (in_flight <= 0) return;

            if (txloss)
                txloss->drain_timeout.fetch_add(static_cast<uint64_t>(in_flight),
                                                std::memory_order_relaxed);
            {
                std::lock_guard<std::mutex> lock(cout_mutex);
                std::cerr << "[TX] " << in_flight << (frag ? " fragment send(s)" : " send(s)")
                          << " never completed — leaking their memory and stopping the scan\n";
            }
            [[maybe_unused]] auto* l1 = new std::vector<struct msghdr>(std::move(tls_buffers.msgs));
            [[maybe_unused]] auto* l2 = new std::vector<struct iovec>(std::move(tls_buffers.iovs));
            [[maybe_unused]] auto* l3 = new std::vector<sockaddr_in>(std::move(tls_buffers.send_addrs4));
            [[maybe_unused]] auto* l4 = new std::vector<sockaddr_in6>(std::move(tls_buffers.send_addrs6));
            [[maybe_unused]] auto* l5 = new std::vector<BatchFrag>(std::move(all_batch_frags));
            all_batch_frags.clear();
            tls_buffers.max_capacity = 0;
            pool.abandon_slab();
            terminate_flag.store(true);
            in_flight = 0;
        };

        while ((next_pkt < num_packets || in_flight > 0) && !terminate_flag) {

            while (next_pkt < num_packets &&
                   in_flight < static_cast<int>(WINDOW) &&
                   !terminate_flag) {

                size_t pi = next_pkt;
                if (!packets[pi]) { next_pkt++; continue; }

                const uint16_t step = frag_steps[pi];

                if (step == 0) {
                    if (tasks[pi].is_ipv6 && sock6 < 0) {
                        if (debug_send) {
                            std::lock_guard<std::mutex> lock(cout_mutex);
                            std::cerr << "[DBG-TX9] IPv6 task with no sock6 — dropping idx="
                                      << pi << "\n";
                        }
                        if (txloss)
                            txloss->no_socket.fetch_add(1, std::memory_order_relaxed);
                        pool.release(packets[pi]);
                        packets[pi] = nullptr;
                        next_pkt++;
                        continue;
                    }

                    struct io_uring_sqe* sqe = io_uring_get_sqe(send_ring);
                    if (!sqe) {
                        if (debug_send) {
                            std::lock_guard<std::mutex> lock(cout_mutex);
                            std::cerr << "[DBG-TX2] SQ full at pkt idx=" << pi
                                      << " in_flight=" << in_flight
                                      << " WINDOW=" << WINDOW << "\n";
                        }
                        break;
                    }
                    if (on_pre_submit)
                        on_pre_submit({tasks[pi].src_port}, {tasks[pi].dest_port}, tasks[pi].is_ipv6, true);
                    if (tasks[pi].is_ipv6) {
                        if (g_send_fixed_file_active.load(std::memory_order_acquire)) {
                            io_uring_prep_sendmsg(sqe, SEND6_SOCK_FIXED_IDX, &msgs[pi], 0);
                            io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
                        } else {
                            io_uring_prep_sendmsg(sqe, sock6, &msgs[pi], 0);
                        }
                    } else if (g_send_fixed_file_active.load(std::memory_order_acquire)) {
                        io_uring_prep_sendmsg(sqe, SEND_SOCK_FIXED_IDX, &msgs[pi], 0);
                        io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
                    } else {
                        io_uring_prep_sendmsg(sqe, sock, &msgs[pi], 0);
                    }
                    io_uring_sqe_set_data(sqe, packets[pi]);
                    packets[pi] = nullptr;
                    in_flight++;
                    next_pkt++;

                } else {
                    next_pkt++;
                }
            }
            const bool will_block = (in_flight >= static_cast<int>(WINDOW)) || (next_pkt >= num_packets && in_flight > 0);
            if (io_uring_sq_ready(send_ring) > 0 || will_block) {
                if (will_block) {
                    struct io_uring_cqe* cqe = nullptr;
                    struct __kernel_timespec ts = { .tv_sec = 0, .tv_nsec = 200'000'000 };
                    int ret = io_uring_submit_and_wait_timeout(send_ring, &cqe, 1, &ts, nullptr);
                    if (ret < 0 && ret != -ETIME && ret != -EINTR) {
                        std::cerr << "[TX] io_uring_submit_and_wait_timeout: "
                                  << strerror(-ret) << "\n";
                        break;
                    }
                } else {
                    int submitted = io_uring_submit(send_ring);
                    if (submitted < 0) {
                        std::cerr << "[TX] io_uring_submit: "
                                  << strerror(-submitted) << "\n";
                        break;
                    }
                }
            }

            reap_cqes(false);
        }

        drain_send_ring(false);

        {
            size_t abandoned = 0;
            for (size_t i = 0; i < num_packets; ++i) {
                if (packets[i]) {
                    ++abandoned;
                    pool.release(packets[i]);
                    packets[i] = nullptr;
                }
            }
            if (txloss && abandoned)
                txloss->aborted.fetch_add(abandoned, std::memory_order_relaxed);
        }
        if (!all_batch_frags.empty()) {

            for (auto& bf : all_batch_frags)
                bf.msg.msg_iov = &bf.iov;
            size_t reg_prev_idx = SIZE_MAX;
            size_t frag_next = 0;
            const size_t frag_total = all_batch_frags.size();

            while ((frag_next < frag_total || in_flight > 0) && !terminate_flag) {

                while (frag_next < frag_total &&
                       in_flight < static_cast<int>(WINDOW) &&
                       !terminate_flag) {

                    BatchFrag& bf = all_batch_frags[frag_next];
                    const bool frag_is_v6 = tasks[bf.orig_pkt_idx].is_ipv6;

                    if (frag_is_v6 && sock6 < 0) {
                        if (debug_send) {
                            std::lock_guard<std::mutex> lock(cout_mutex);
                            std::cerr << "[DBG-TX9] IPv6 fragment with no sock6 — dropping\n";
                        }
                        if (txloss)
                            txloss->no_socket.fetch_add(1, std::memory_order_relaxed);
                        pool.release(bf.buf);
                        bf.buf = nullptr;
                        frag_next++;
                        continue;
                    }

                    struct io_uring_sqe* sqe = io_uring_get_sqe(send_ring);
                    if (!sqe) {
                        if (debug_send) {
                            std::lock_guard<std::mutex> lock(cout_mutex);
                            std::cerr << "[DBG-TX3] SQ full (frag path) idx=" << frag_next
                                      << " in_flight=" << in_flight << "\n";
                        }
                        break;
                    }
                    if (on_pre_submit) {
                        if (bf.orig_pkt_idx != reg_prev_idx) {
                            on_pre_submit({tasks[bf.orig_pkt_idx].src_port},
                                          {tasks[bf.orig_pkt_idx].dest_port},
                                          frag_is_v6, true);
                            reg_prev_idx = bf.orig_pkt_idx;
                        } else {
                            on_pre_submit({}, {}, frag_is_v6, true);
                        }
                    }

                    if (frag_is_v6) {
                        if (g_send_fixed_file_active.load(std::memory_order_acquire)) {
                            io_uring_prep_sendmsg(sqe, SEND6_SOCK_FIXED_IDX, &bf.msg, 0);
                            io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
                        } else {
                            io_uring_prep_sendmsg(sqe, sock6, &bf.msg, 0);
                        }
                    } else if (g_send_fixed_file_active.load(std::memory_order_acquire)) {
                        io_uring_prep_sendmsg(sqe, SEND_SOCK_FIXED_IDX, &bf.msg, 0);
                        io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
                    } else {
                        io_uring_prep_sendmsg(sqe, sock, &bf.msg, 0);
                    }
                    io_uring_sqe_set_data(sqe, bf.buf);
                    bf.buf = nullptr;
                    in_flight++;
                    frag_next++;
                }
            const bool will_block = (in_flight >= static_cast<int>(WINDOW)) || (frag_next >= frag_total && in_flight > 0);
            if (io_uring_sq_ready(send_ring) > 0 || will_block) {
                if (will_block) {
                    struct io_uring_cqe* cqe = nullptr;
                    struct __kernel_timespec ts = { .tv_sec = 0, .tv_nsec = 200'000'000 };
                    int ret = io_uring_submit_and_wait_timeout(send_ring, &cqe, 1, &ts, nullptr);
                    if (ret < 0 && ret != -ETIME && ret != -EINTR) {
                        std::cerr << "[TX-FRAG] io_uring_submit_and_wait_timeout: "
                                  << strerror(-ret) << "\n";
                        break;
                    }
                } else {
                    int submitted = io_uring_submit(send_ring);
                    if (submitted < 0) {
                        std::cerr << "[TX-FRAG] io_uring_submit: "
                                  << strerror(-submitted) << "\n";
                        break;
                    }
                }
            }

            reap_cqes(false);
        }

            drain_send_ring(true);
        }
        {
            size_t frag_abandoned = 0;
            for (auto& bf : all_batch_frags) {
                if (bf.buf) { ++frag_abandoned; pool.release(bf.buf); bf.buf = nullptr; }
            }
            if (txloss && frag_abandoned)
                txloss->aborted.fetch_add(frag_abandoned, std::memory_order_relaxed);
        }
        all_batch_frags.clear();
    } else {
    
        {
            std::lock_guard<std::mutex> lock(cout_mutex);
            std::cerr << "[TX] send_tcp_packets: send_ring is null — "
                         "an io_uring send context is required\n";
        }
        {
            size_t abandoned = 0;
            for (size_t i = 0; i < num_packets; ++i) {
                if (packets[i]) { ++abandoned; pool.release(packets[i]); packets[i] = nullptr; }
            }
            for (auto& bf : all_batch_frags) {
                if (bf.buf) { ++abandoned; pool.release(bf.buf); bf.buf = nullptr; }
            }
            if (txloss && abandoned)
                txloss->aborted.fetch_add(abandoned, std::memory_order_relaxed);
        }
        all_batch_frags.clear();
    }

    if (out_bytes_sent) *out_bytes_sent = local_bytes_sent;
    return total_sent;
}

struct PendingTxTs { int32_t pidx; uint32_t generation; };

static void drain_tx_errqueue(int sock, struct io_uring* ring, std::mutex& ring_mtx,
                               bool* sqe_pending,
                               char cmsg_bufs[][512], size_t cmsg_buf_len,
                               char data_bufs[][256], size_t data_buf_len,
                               struct iovec* iovs, struct msghdr* msgs,
                               struct sockaddr_storage* addrs,
                               std::mutex& map_mutex,
                               std::unordered_map<uint32_t, PendingTxTs>& id_map,
                               std::vector<std::atomic<uint64_t>>& tx_ts_table,
                               std::vector<std::atomic<bool>>& tx_ts_precise,
                               const std::vector<std::atomic<uint32_t>>& port_generation,std::atomic<size_t>& confirmed_count) {

    if (!ring || sock < 0) return;
    std::lock_guard<std::mutex> ring_lock(ring_mtx);

    for (;;) {
        bool submitted_any = false;
        for (size_t i = 0; i < GlobalSendCtx::kErrqBatchDepth; ++i) {
            if (sqe_pending[i]) continue;
            struct io_uring_sqe* sqe = io_uring_get_sqe(ring);
            if (!sqe) break;
            iovs[i].iov_base = data_bufs[i];
            iovs[i].iov_len  = data_buf_len;
            std::memset(&msgs[i], 0, sizeof(msgs[i]));
            msgs[i].msg_name       = &addrs[i];
            msgs[i].msg_namelen    = sizeof(addrs[i]);
            msgs[i].msg_iov        = &iovs[i];
            msgs[i].msg_iovlen     = 1;
            msgs[i].msg_control    = cmsg_bufs[i];
            msgs[i].msg_controllen = cmsg_buf_len;
            io_uring_prep_recvmsg(sqe, sock, &msgs[i], MSG_ERRQUEUE);
            io_uring_sqe_set_data64(sqe, static_cast<uint64_t>(i));
            sqe_pending[i] = true;
            submitted_any = true;
        }
        if (submitted_any) io_uring_submit(ring);

        bool got_any = false;
        struct io_uring_cqe* cqe = nullptr;
        while (io_uring_peek_cqe(ring, &cqe) == 0 && cqe) {
            size_t i   = static_cast<size_t>(io_uring_cqe_get_data64(cqe));
            int    res = cqe->res;
            io_uring_cqe_seen(ring, cqe);
            cqe = nullptr;
            if (i >= GlobalSendCtx::kErrqBatchDepth) continue;
            sqe_pending[i] = false;
            if (res < 0) {
                if (res != -EAGAIN) {
                    std::lock_guard<std::mutex> lock(cout_mutex);
                    std::cerr << "[DBG-TX6] errqueue recvmsg res=" << res << " (" << strerror(-res) << ")\n";
                }
                continue;
            }
            got_any = true;

            uint32_t seq = 0;
            bool have_seq = false;
            struct scm_timestamping* tss = nullptr;
            for (struct cmsghdr* c = CMSG_FIRSTHDR(&msgs[i]); c != nullptr; c = CMSG_NXTHDR(&msgs[i], c)) {
                if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_TIMESTAMPING) {
                    tss = reinterpret_cast<struct scm_timestamping*>(CMSG_DATA(c));
                } else if ((c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_RECVERR) ||
                           (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_RECVERR)) {
                    auto* ee = reinterpret_cast<struct sock_extended_err*>(CMSG_DATA(c));
                    if (ee->ee_errno == ENOMSG && ee->ee_origin == SO_EE_ORIGIN_TIMESTAMPING) {
                        seq = ee->ee_data;
                        have_seq = true;
                    }
                }
            }
            if (!have_seq || !tss || (tss->ts[0].tv_sec == 0 && tss->ts[0].tv_nsec == 0)) continue;
            if (g_tx_ts_desync.load(std::memory_order_acquire)) continue;  // IDs unreliable

            PendingTxTs pending{};
            {
                std::lock_guard<std::mutex> lk(map_mutex);
                auto it = id_map.find(seq);
                if (it == id_map.end()) continue;
                pending = it->second;
                id_map.erase(it);
            }
            if (pending.pidx < 0 || static_cast<size_t>(pending.pidx) >= port_generation.size()) continue;
            if (port_generation[pending.pidx].load(std::memory_order_relaxed) != pending.generation) continue;

            auto system_tp = std::chrono::system_clock::time_point(
                std::chrono::seconds(tss->ts[0].tv_sec) +
                std::chrono::nanoseconds(tss->ts[0].tv_nsec));
            auto steady_tp = steady_from_system(system_tp);
            uint64_t ts_us = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(steady_tp.time_since_epoch()).count());

            tx_ts_table[pending.pidx].store(ts_us, std::memory_order_release);
            tx_ts_precise[pending.pidx].store(true, std::memory_order_release);
            g_precise_tx_hits.fetch_add(1, std::memory_order_relaxed);
            confirmed_count.fetch_add(1, std::memory_order_relaxed);
        }

        if (!got_any) return;
    }
}

namespace {
struct RxScratch {
    static constexpr size_t BATCH    = 2048;
    static constexpr size_t MIXED    = 32;
    static constexpr size_t ICMP_CAP = 64;
    std::unique_ptr<RawPacket[]> batch   {new RawPacket[BATCH]};
    std::unique_ptr<RawPacket[]> mixed   {new RawPacket[MIXED]};
    std::unique_ptr<RawPacket[]> icmp    {new RawPacket[ICMP_CAP]};
    std::unique_ptr<RawPacket[]> icmpv6  {new RawPacket[ICMP_CAP]};
};
}

namespace {

constexpr size_t kMaxIcmpWarnings             = 64;
constexpr bool   kStrictQuotedSource          = true;
constexpr bool   kResolveAdminIcmpImmediately = true;

uint16_t icmp_quote_checksum(const uint8_t* p, size_t len) {
    uint32_t sum = 0;
    while (len > 1) {
        sum += (static_cast<uint32_t>(p[0]) << 8) | static_cast<uint32_t>(p[1]);
        p   += 2;
        len -= 2;
    }
    if (len) sum += static_cast<uint32_t>(p[0]) << 8;
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

bool icmp4_checksum_ok(const uint8_t* icmp, size_t len) {
    return icmp_quote_checksum(icmp, len) == 0;
}

uint16_t icmp_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t icmp_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8)  |  static_cast<uint32_t>(p[3]);
}

bool icmp6_locate_l4(const uint8_t* quoted, size_t avail, uint8_t want_proto, size_t& l4_off) {
    if (avail < sizeof(struct ip6_hdr)) return false;
    uint8_t nxt = quoted[6];
    size_t  off = sizeof(struct ip6_hdr);
    for (int hops = 0; hops < 8; ++hops) {
        if (nxt == want_proto) {
            if (off + 8 > avail) return false;
            l4_off = off;
            return true;
        }
        switch (nxt) {
            case IPPROTO_HOPOPTS:
            case IPPROTO_DSTOPTS:
            case IPPROTO_ROUTING: {
                if (off + 8 > avail) return false;
                const size_t hl = (static_cast<size_t>(quoted[off + 1]) + 1) * 8;
                if (off + hl > avail) return false;
                nxt  = quoted[off];
                off += hl;
                break;
            }
            case IPPROTO_FRAGMENT: {
                if (off + 8 > avail) return false;
                if ((icmp_be16(quoted + off + 2) & 0xFFF8u) != 0) return false;
                nxt  = quoted[off];
                off += 8;
                break;
            }
            case IPPROTO_AH: {
                if (off + 8 > avail) return false;
                const size_t hl = (static_cast<size_t>(quoted[off + 1]) + 2) * 4;
                if (off + hl > avail) return false;
                nxt  = quoted[off];
                off += hl;
                break;
            }
            default:
                return false;
        }
    }
    return false;
}

}

RecPross receive_response(const char *dest_ip, std::span<const int> ports, uint32_t local_ip,
                      std::mt19937 &rng, PacketBufferPool &pool, int send_sock, uint16_t source_port, uint32_t seq_num, uint16_t win_size, bool print_individual_closed_filtered, bool 
                      print_filtered_if_few,
                      struct io_uring *send_ring, bool fast_scan, size_t batch_size, ScanType scan_type,uint8_t custom_ttl, uint8_t custom_dscp,uint16_t custom_ip_flags, IpIdMode ip_id_mode, uint16_t fixed_ip_id,
                      const TcpBuildOptions& opts,
                      RTTTracker& shared_rtt_tracker, uint32_t shared_tsval_offset,
                      RetryBudgetState& retry_budget,
                      bool debug_rtt,bool debug_ttl,bool debug_demux,bool debug_strack,bool frag_out_of_order,bool frag_overlap, uint16_t frag_overlap_bytes,bool
                      frag_zof,const SportRangeConfig& sport_range_cfg,const GsportConfig& gsport_cfg,int initial_rtt_ms,int port_timeout_min_ms, int port_timeout_max_ms,RateConfig rate_config,JitterConfig 
                      jitter_config,BatchDelayConfig
                      batch_delay_config, GlobalRecvCtx* g_recv, GlobalSendCtx* g_send, struct io_uring* idle_ring_ptr,
                      RateLimiterState* rate_state,
                      BandwidthConfig bandwidth_config, BandwidthLimiterState* bandwidth_state,
                      uint64_t initial_dispatch_delay_us, bool debug_send,
                      int sock6, const uint8_t* src_ip6, bool want_full_details) {

    const bool&        use_manual_tcp_checksum = opts.use_manual_tcp_checksum;
    const uint16_t&    manual_tcp_checksum     = opts.manual_tcp_checksum;
    const uint8_t&     window_scale            = opts.window_scale;
    const uint16_t&    mss_value               = opts.mss_value;
    const uint32_t&    timestamp_val           = opts.timestamp_val;
    const uint32_t&    timestamp_ecr_custom    = opts.timestamp_ecr_custom;
    const uint16_t&    nops_count              = opts.nops_count;
    const bool&        sack_permitted          = opts.sack_permitted;
    const std::string& custom_data             = opts.custom_data;
    const uint16_t&    data_length             = opts.data_length;
    const bool&        use_custom_data         = opts.use_custom_data;
    const bool&        generate_random_data    = opts.generate_random_data;
    const bool&        use_badsum              = opts.use_badsum;
    const uint16_t&    custom_badsum_value     = opts.custom_badsum_value;
    const bool&        badsum_value_set        = opts.badsum_value_set;
    const bool&        use_partial_badsum      = opts.use_partial_badsum;
    const std::string& partial_badsum_type     = opts.partial_badsum_type;
    const bool&        use_tfo_cookie          = opts.use_tfo_cookie;
    const bool&        tfo_cookie_as_hex       = opts.tfo_cookie_as_hex;
    const bool&        tfo_cookie_random       = opts.tfo_cookie_random;
    const std::string& tfo_cookie_str          = opts.tfo_cookie_str;
    const uint64_t&    tfo_cookie_num          = opts.tfo_cookie_num;
    const size_t&      tfo_cookie_length       = opts.tfo_cookie_length;
    const bool&        use_fragmentation       = opts.use_fragmentation;
    const uint16_t&    frag_size               = opts.frag_size;
    const uint16_t&    mtu_size                = opts.mtu_size;
    const bool&        use_ip_tos              = opts.use_ip_tos;
    const uint8_t&     custom_ip_tos_byte      = opts.custom_ip_tos_byte;
    const PacketLengthConfig& packet_length_config = opts.packet_length_config;

    if (ports.empty() || terminate_flag) {
        return RecPross{};
    }
    const size_t num_packets = ports.size();
    RecPross result;
    if (!g_recv || !g_recv->valid) {
        std::lock_guard<std::mutex> lock(cout_mutex);
        std::cerr << "Receive context not initialised (g_recv invalid)\n";
        return result;
    }

    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    sockaddr_in6 dest6{};
    dest6.sin6_family = AF_INET6;
    bool target_is_ipv6 = (get_ip_version(dest_ip) == 6);
    if (target_is_ipv6) {
        if (inet_pton(AF_INET6, dest_ip, &dest6.sin6_addr) <= 0) {
            std::lock_guard<std::mutex> lock(cout_mutex);
            std::cerr << "Invalid IPv6 address: " << dest_ip << std::endl;
            return result;
        }
    } else if (inet_pton(AF_INET, dest_ip, &dest.sin_addr) <= 0) {
        std::lock_guard<std::mutex> lock(cout_mutex);
        std::cerr << "Invalid IP address: " << dest_ip << std::endl;
        return result;
    }
    DemuxDebugCounters            demux_counts;
    std::vector<DemuxDebugEntry>  demux_entries;

    auto demux_log = [&](const char* tag, uint16_t port, const std::string& detail,
                          uint16_t src_port, uint8_t flags, int attempt, uint8_t ttl,
                          bool is_icmp) {
        if (!debug_demux) return;
        demux_entries.push_back(DemuxDebugEntry{
            dest_ip, port, tag, detail, src_port, flags, attempt, ttl, is_icmp
        });
    };
    StrackCounters            strack_counts;
    std::vector<StrackEntry>  strack_entries;

    auto strack_log = [&](uint16_t port, StrackFinalState final_state,
                           int resolved_attempt, uint16_t src_port_used,
                           double rtt_ms, bool is_icmp, const PortState& ps) {
        if (!debug_strack) return;
        if (resolved_attempt >= 0 && resolved_attempt <= 5) {
            strack_counts.resolved_attempt[resolved_attempt]++;
        } else {
            strack_counts.unresolved++;
        }
        StrackEntry e{port, final_state, resolved_attempt, src_port_used, rtt_ms, is_icmp};
        e.attempts_sent         = ps.retry_count + 1;
        e.attempt_src_ports     = ps.used_src_ports;
        e.attempt_src_port_nums = ps.used_src_port_attempt;
        e.attempt_src_port_count= ps.used_src_port_count;
        strack_counts.total_ports_tracked++;
        strack_counts.total_packets_sent += e.attempts_sent;
        strack_entries.push_back(e);
    };

    auto demux_flags_str = [](uint8_t flags) -> std::string {
        std::string s;
        if (flags & TH_SYN) s += "SYN,";
        if (flags & TH_ACK) s += "ACK,";
        if (flags & TH_RST) s += "RST,";
        if (flags & TH_FIN) s += "FIN,";
        if (!s.empty()) s.pop_back();  
        return s.empty() ? "none" : s;
    };

    bool idle_ring_ok = (idle_ring_ptr != nullptr);
    auto* my_queue = target_is_ipv6
        ? g_recv->queue_for6(make_ipv6_key(dest6.sin6_addr))
        : g_recv->queue_for(dest.sin_addr.s_addr);
    if (!my_queue) {
        std::lock_guard<std::mutex> lock(cout_mutex);
        std::cerr << "[receive_response] no recv queue for " << dest_ip << "\n";
        return result;
    }
    
    {
        thread_local std::array<RawPacket, 64> _discard_buf;
        while (my_queue->try_dequeue_bulk(_discard_buf.data(), 64) > 0) {}
    }
    RTTTracker& global_rtt_tracker = shared_rtt_tracker;
    std::vector<int32_t> port_to_idx(65536, -1);
    std::vector<PortState>          port_states_arr(ports.size());
    std::vector<std::atomic<bool>>  port_final(ports.size());
    std::vector<std::atomic<bool>>  port_rtt_measured(ports.size());
    std::vector<uint16_t> idx_to_port(ports.size());

    size_t next_idx = 0;
    std::random_device _rd;
    const uint64_t sip_k0 = (static_cast<uint64_t>(_rd()) << 32) | _rd();
    const uint64_t sip_k1 = (static_cast<uint64_t>(_rd()) << 32) | _rd();
    uint8_t tok_ip[16] = {};
    const size_t tok_ip_len = target_is_ipv6 ? 16 : 4;
    if (target_is_ipv6) std::memcpy(tok_ip, &dest6.sin6_addr, 16);
    else                std::memcpy(tok_ip, &dest.sin_addr, 4);

    auto compute_token = [&](uint16_t port) -> uint32_t {
        auto rotl = [](uint64_t x, int b) { return (x << b) | (x >> (64 - b)); };
        uint64_t v0 = sip_k0 ^ 0x736f6d6570736575ULL;
        uint64_t v1 = sip_k1 ^ 0x646f72616e646f6dULL;
        uint64_t v2 = sip_k0 ^ 0x6c7967656e657261ULL;
        uint64_t v3 = sip_k1 ^ 0x7465646279746573ULL;
        auto sipround = [&]() {
            v0 += v1; v1 = rotl(v1, 13); v1 ^= v0; v0 = rotl(v0, 32);
            v2 += v3; v3 = rotl(v3, 16); v3 ^= v2;
            v0 += v3; v3 = rotl(v3, 21); v3 ^= v0;
            v2 += v1; v1 = rotl(v1, 17); v1 ^= v2; v2 = rotl(v2, 32);
        };
        uint8_t msg[18];
        std::memcpy(msg, tok_ip, tok_ip_len);
        msg[tok_ip_len]     = static_cast<uint8_t>(port & 0xff);
        msg[tok_ip_len + 1] = static_cast<uint8_t>(port >> 8);
        const size_t len = tok_ip_len + 2;
        size_t i = 0;
        for (; i + 8 <= len; i += 8) {
            uint64_t m; std::memcpy(&m, msg + i, 8);
            v3 ^= m; sipround(); v0 ^= m;
        }
        uint64_t b = static_cast<uint64_t>(len) << 56;
        for (size_t k = 0; i + k < len; ++k) b |= static_cast<uint64_t>(msg[i + k]) << (8 * k);
        v3 ^= b; sipround(); v0 ^= b;
        v2 ^= 0xff;
        sipround(); sipround(); sipround();
        const uint64_t h = v0 ^ v1 ^ v2 ^ v3;
        return static_cast<uint32_t>(h ^ (h >> 32));
    };
    const bool use_token = (seq_num == 0);
    const bool udp_scan = (scan_type == ScanType::UDP);
    const bool probe_has_ack = (PacketTask::get_flags_for_scan_type(scan_type) & TH_ACK) != 0;
    const uint32_t probe_payload_len =
        (use_custom_data && !custom_data.empty()) ? static_cast<uint32_t>(custom_data.size())
                                                  : (generate_random_data ? data_length : 0u);
    std::vector<std::atomic<uint64_t>> tx_ts_table(ports.size());
    const bool udp_user_payload = (use_custom_data && !custom_data.empty()) ||
                                  (generate_random_data && data_length > 0);
    const bool udp_validate = udp_scan && !udp_user_payload &&
                              !opts.packet_length_config.enabled;
    auto udp_custom_validatable = [&](uint16_t p) -> bool {
        if (!udp_scan || !use_custom_data || custom_data.empty() || opts.packet_length_config.enabled)
            return false;
        switch (p) {
            case 53: case 137: return custom_data.size() >= 12;
            case 123:          return custom_data.size() >= 48;
            default:           return false;
        }
    };
    const bool udp_idtok    = kUdpIpIdToken && udp_scan && !target_is_ipv6 &&
                              ip_id_mode == IpIdMode::RANDOM;   
    auto udp_ip_id_for = [&](uint16_t dport_, uint16_t sport_) -> uint16_t {
        const uint32_t t = compute_token(dport_);
        return static_cast<uint16_t>((t ^ (t >> 16) ^ (static_cast<uint32_t>(sport_) * 40503u)) & 0xFFFFu);
    };
    const bool udp_flowtok  = kUdpIpIdToken && udp_scan && target_is_ipv6 &&
                              !opts.ipv6_ext_opts.use_flow_label;
    auto udp_flow_for = [&](uint16_t dport_, uint16_t sport_) -> uint32_t {
        return 0x80000u | static_cast<uint32_t>(udp_ip_id_for(dport_, sport_));
    };
    auto udp_expected_silent = [&](uint16_t p) -> bool {
        return udp_scan && !udp_user_payload && udp_probe_payload_size(p) == 0;
    };
    auto udp_now_us = []() -> int64_t {
        return std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
    };
    for (auto& slot : tx_ts_table) slot.store(0, std::memory_order_relaxed);
    std::vector<std::atomic<uint64_t>> real_tx_ts_us(ports.size());
    for (auto& slot : real_tx_ts_us) slot.store(0, std::memory_order_relaxed);
    std::vector<std::atomic<bool>> replied_this_attempt(ports.size());
    for (auto& r : replied_this_attempt) r.store(false, std::memory_order_relaxed);
    std::vector<std::atomic<bool>> evidence_counted(ports.size());
    for (auto& e : evidence_counted) e.store(false, std::memory_order_relaxed);
    std::mutex tx_seq_map_mutex;
    std::unordered_map<uint32_t, PendingTxTs> id_to_pidx_v4;
    std::unordered_map<uint32_t, PendingTxTs> id_to_pidx_v6;
    std::vector<std::atomic<uint32_t>> port_generation(ports.size());
    for (auto& g : port_generation) g.store(0, std::memory_order_relaxed);
    std::vector<std::atomic<bool>> tx_ts_precise(ports.size());
    for (auto& p : tx_ts_precise) p.store(false, std::memory_order_relaxed);
    std::atomic<size_t> confirmed_tx_count{0};
    TxLossCounters txloss;
    const uint64_t rx_ovfl_v4_base    = g_recv ? g_recv->rx_kernel_ovfl_v4.load(std::memory_order_relaxed)    : 0;
    const uint64_t rx_ovfl_v6_base    = g_recv ? g_recv->rx_kernel_ovfl_v6.load(std::memory_order_relaxed)    : 0;
    const uint64_t rx_ovfl_icmp_base  = g_recv ? g_recv->rx_kernel_ovfl_icmp.load(std::memory_order_relaxed)  : 0;
    const uint64_t rx_ovfl_icmp6_base = g_recv ? g_recv->rx_kernel_ovfl_icmp6.load(std::memory_order_relaxed) : 0;
    const uint64_t rx_cqovf_base  = g_recv ? g_recv->rx_cq_overflow.load(std::memory_order_relaxed)  : 0;
    const uint64_t rx_trunc_base = g_recv ? g_recv->rx_truncated.load(std::memory_order_relaxed)    : 0;
    const uint64_t rx_starve_base = g_recv ? g_recv->rx_slot_starved.load(std::memory_order_relaxed) : 0;
    const uint64_t rx_qdrop_base = g_recv ? g_recv->rx_queue_drop.load(std::memory_order_relaxed) : 0;
    const uint64_t rx_enq_base   = g_recv ? g_recv->rx_enqueued.load(std::memory_order_relaxed)   : 0;
    const uint64_t rx_ign_base   = g_recv ? g_recv->rx_ignored.load(std::memory_order_relaxed)    : 0;
    std::vector<std::atomic<bool>> probe_outstanding(ports.size());
    for (auto& p : probe_outstanding) p.store(false, std::memory_order_relaxed);

    std::vector<uint16_t> active_ports;
    active_ports.reserve(ports.size());

    std::uniform_int_distribution<uint32_t> seq_dist(0, 4294967295U);
    const uint32_t target_tsval_offset = shared_tsval_offset;
    static const std::unordered_set<ScanType> no_retry_scan_types = {
        ScanType::FIN, ScanType::NULL_SCAN, ScanType::XMAS,
        ScanType::CWR, ScanType::ECE, ScanType::URG, ScanType::PSH, ScanType::HANUMAN
    };
    const bool skip_retries = no_retry_scan_types.count(scan_type) > 0;
    using TP = std::chrono::steady_clock::time_point;
    struct HeapEntry {
        TP       deadline;
        uint16_t port;
        bool     is_sentinel = false;
        bool operator>(const HeapEntry& o) const { return deadline > o.deadline; }
    };
    std::priority_queue<HeapEntry,
                        std::vector<HeapEntry>,
                        std::greater<HeapEntry>> deadline_heap;
    {
        std::vector<HeapEntry> backing;
        backing.reserve(ports.size());
        deadline_heap = std::priority_queue<HeapEntry,
                                            std::vector<HeapEntry>,
                                            std::greater<HeapEntry>>(
                            std::greater<HeapEntry>{}, std::move(backing));
    }
    std::chrono::steady_clock::time_point next_retry_dispatch_time =
        std::chrono::steady_clock::now();
    const int MIN_TIMEOUT_MS = port_timeout_min_ms;
    const int MAX_TIMEOUT_MS = port_timeout_max_ms;
    const auto phase1_deadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(MAX_TIMEOUT_MS);
    std::vector<uint16_t> gate_pending_ports;
    gate_pending_ports.reserve(ports.size());
    bool phase1_sentinel_armed = false;

    const auto& service_map = read_services_from_file("/usr/share/shiv/iana_services.txt", g_udp_mode.load(std::memory_order_relaxed));
    moodycamel::BlockingConcurrentQueue<PacketTask> packet_queue;
    std::atomic<size_t> local_packets_sent(0);
    const size_t total_ports_count = ports.size();
    std::string* const captured_output_buf = tl_port_output_buf;
    std::mt19937 sender_rng(rng() ^ static_cast<uint32_t>(
        std::chrono::steady_clock::now().time_since_epoch().count()));
    BandwidthLimiterState local_bandwidth_state;
    if (!bandwidth_state) local_bandwidth_state.configure(bandwidth_config);  
    BandwidthLimiterState& bws = bandwidth_state ? *bandwidth_state : local_bandwidth_state;
    const size_t bw_est = estimate_packet_wire_bytes(opts, scan_type, target_is_ipv6);
    auto bw_est_for = [&](uint16_t port) -> size_t {
        return udp_scan ? estimate_packet_wire_bytes(opts, scan_type, target_is_ipv6, port) : bw_est;
    };

    auto sender_thread_func = [&]() {
        std::vector<PacketTask> tasks_vec(batch_size);
        while (true) {
            size_t count = packet_queue.wait_dequeue_bulk(
                tasks_vec.data(), batch_size);
            bool shutdown_requested = false;
            size_t real_count = 0;
            for (size_t i = 0; i < count; ++i) {
                if (tasks_vec[i].is_poison) {
                    shutdown_requested = true;
                } else {
                    if (real_count != i) tasks_vec[real_count] = std::move(tasks_vec[i]);
                    ++real_count;
                }
            }
            count = real_count;
            if (count == 0) {
                if (shutdown_requested) break;
                continue;
            }
            struct io_uring* effective_ring = send_ring;
            auto on_pre_submit = [&](const std::vector<uint16_t>& src_ports,
                                     const std::vector<uint16_t>& dst_ports,
                                     bool is_ipv6, bool precise_eligible) {
                if (dst_ports.empty()) {
                    if (precise_eligible)
                        (is_ipv6 ? g_tx_ts_seq_v6 : g_tx_ts_seq_v4).fetch_add(1, std::memory_order_relaxed);
                    return;
                }
                auto ts = std::chrono::steady_clock::now();
                uint64_t ts_us = static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(
                        ts.time_since_epoch()).count());
                for (size_t i = 0; i < dst_ports.size(); ++i) {
                    int32_t pidx = port_to_idx[dst_ports[i]];
                    if (pidx >= 0) {
                        probe_outstanding[pidx].store(true, std::memory_order_release);
                        port_states_arr[pidx].syn_sent_time = ts;
                        real_tx_ts_us[pidx].store(ts_us, std::memory_order_release);
                        g_confirmed_tx_count.fetch_add(1, std::memory_order_relaxed);

                        if (precise_eligible) {
                            uint32_t seq = is_ipv6
                                ? g_tx_ts_seq_v6.fetch_add(1, std::memory_order_relaxed)
                                : g_tx_ts_seq_v4.fetch_add(1, std::memory_order_relaxed);
                            uint32_t gen = port_generation[pidx].load(std::memory_order_relaxed);
                            std::lock_guard<std::mutex> lk(tx_seq_map_mutex);
                            auto& map = is_ipv6 ? id_to_pidx_v6 : id_to_pidx_v4;
                            map[seq] = { pidx, gen };
                        }
                    }
                }
            };
            const size_t ring_cap    = effective_ring ? effective_ring->sq.ring_entries : count;
            const size_t chunk_limit = std::max<size_t>(1, std::min(count, ring_cap));

            for (size_t off = 0; off < count && !terminate_flag; off += chunk_limit) {
                const size_t chunk_count = std::min(chunk_limit, count - off);

                uint64_t bw_chunk_est = 0;
                if (bandwidth_config.enabled) {
                    uint64_t bw_unpaid_bytes = 0;
                    for (size_t k = 0; k < chunk_count; ++k) {
                        const uint64_t e = bw_est_for(tasks_vec[off + k].dest_port);
                        bw_chunk_est += e;
                        if (!tasks_vec[off + k].bw_prepaid) bw_unpaid_bytes += e;
                    }
                    if (bw_unpaid_bytes) bws.debit(bw_unpaid_bytes);
                }
                uint64_t chunk_bytes_sent = 0;
                int sent_count = send_tcp_packets(send_sock,
                    std::span<PacketTask>(tasks_vec.data() + off, chunk_count),
                    local_ip, sender_rng, pool, win_size,
                    effective_ring,
                    chunk_count, custom_ttl,custom_dscp,custom_ip_flags,
                    ip_id_mode, fixed_ip_id,
                    opts,
                    frag_out_of_order, frag_overlap, frag_overlap_bytes, frag_zof,
                    on_pre_submit, &chunk_bytes_sent, debug_send, sock6, src_ip6,
                    &txloss);

                if (bandwidth_config.enabled)
                    bws.settle(static_cast<int64_t>(chunk_bytes_sent) -
                               static_cast<int64_t>(bw_chunk_est));

                if (sent_count < 0) {
                    std::string msg = "Failed to send packet sub-batch (off=" +
                        std::to_string(off) + ", size=" + std::to_string(chunk_count) + ")\n";
                    if (captured_output_buf) {
                        *captured_output_buf += msg;
                    } else {
                        std::lock_guard<std::mutex> lock(cout_mutex);
                        std::cerr << msg;
                    }
                } else if (sent_count > 0) {
                    local_packets_sent.fetch_add(sent_count, std::memory_order_relaxed);
                }
            }
            if (shutdown_requested) break;
        }
    };
    std::thread sender_thread(sender_thread_func);
    auto shutdown_sender_thread = [&]() {
        if (sender_thread.joinable()) {
            PacketTask poison_pill;
            poison_pill.is_poison = true;
            packet_queue.enqueue(std::move(poison_pill));
            sender_thread.join();
        }
    };

    std::string scan_name_str;
    switch (scan_type) {
        case ScanType::FIN:      scan_name_str = "FIN";    break;
        case ScanType::NULL_SCAN: scan_name_str = "NULL";  break;
        case ScanType::XMAS:     scan_name_str = "XMAS";   break;
        case ScanType::MAIMON:   scan_name_str = "MAIMON"; break;
        default:                 scan_name_str = "";        break;
    }
    RateLimiterState local_rate_state;
    RateLimiterState& rs = rate_state ? *rate_state : local_rate_state;

    auto rate_reset_window = [&]() {
        rs.rate_window_sent  = 0;
        rs.rate_window_start = std::chrono::steady_clock::now();
        if (rate_config.enabled) {
        if (rate_config.dynamic_mode) {                              
		bool no_retries_yet = (retry_budget.ports_in_retry.load(std::memory_order_relaxed) == 0);
		if (rate_config.gate_by_retry && no_retries_yet) {
		    rs.rate_window_target = UINT32_MAX;   
		} else {
                    double ratio = std::clamp(
		        retry_budget.congestion_ratio.load(std::memory_order_relaxed), 0.0, 1.0);
		    if (ratio <= 0.0) {
			rs.rate_window_target = UINT32_MAX;
		    } else {
			double curved = cong_curve(ratio);
			uint32_t span = rate_config.max_packets - rate_config.min_packets;
			uint32_t cut  = std::min<uint32_t>(span, static_cast<uint32_t>(curved * span));
			rs.rate_window_target = rate_config.max_packets - cut;
		    }
		}
	    } else if (rate_config.min_packets < rate_config.max_packets) {
		rs.rate_pkt_dist      = std::uniform_int_distribution<uint32_t>(
		                         rate_config.min_packets, rate_config.max_packets);
		rs.rate_window_target = rs.rate_pkt_dist(rng);
	    } else {
		rs.rate_window_target = rate_config.max_packets;
	    }
	}
    };
    if (rate_config.enabled && !rs.initialized) {
        rate_reset_window();
        rs.initialized = true;
    }
    auto virtual_now = std::chrono::steady_clock::now();
    if (initial_dispatch_delay_us > 0)
        virtual_now += std::chrono::microseconds(initial_dispatch_delay_us);
    DeadlinePacer& dl_pacer = global_deadline_pacer();
    const bool dl_on = dl_pacer.active();
    size_t dl_sched_n = 0, dl_reserved_n = 0;  
    auto dl_credit_unsent = [&]() {
        if (!dl_on) return;
        if (dl_sched_n > dl_reserved_n) dl_pacer.credit(dl_sched_n - dl_reserved_n);
        dl_reserved_n = dl_sched_n;
    };
    auto dl_feed = [&]() {
        if (!dl_on) return;
        auto clamp_ms = [&](int ms) { return static_cast<uint64_t>(std::max(MIN_TIMEOUT_MS, std::min(ms, MAX_TIMEOUT_MS))); };
        const uint64_t rto0_us = clamp_ms(global_rtt_tracker.get_timeout_for_retry(0)) * 1000ULL;
        if (global_rtt_tracker.has_measurement.load(std::memory_order_relaxed))
            dl_pacer.set_rto_hint(rto0_us);
        const int cap = retry_budget.dynamic_max_retries.load(std::memory_order_relaxed);
        const double ratio  = std::clamp(retry_budget.congestion_ratio.load(std::memory_order_relaxed), 0.0, 1.0);
        const double curved = cong_curve(ratio);
        uint64_t tail = rto0_us;                                
        for (int r = 1; r <= cap; ++r) {                         
            const uint64_t to_us = clamp_ms(global_rtt_tracker.get_timeout_for_retry(r)) * 1000ULL;
            const uint64_t min_d = std::min<uint64_t>(
                std::max<uint64_t>(g_cong_tune.retry_delay_min_us, to_us / std::max<uint32_t>(1, g_cong_tune.rtt_floor_div)),
                g_cong_tune.retry_delay_max_us);
            const uint64_t dly = min_d + static_cast<uint64_t>(curved * static_cast<double>(g_cong_tune.retry_delay_max_us - min_d));
            tail += dly + to_us;
        }
        dl_pacer.set_retry_tail(tail);
    };
    auto dl_retry_stage_fits = [&](int next_retry) -> bool {
        if (!dl_on) return true;
        const int to = std::max(MIN_TIMEOUT_MS, std::min(global_rtt_tracker.get_timeout_for_retry(next_retry), MAX_TIMEOUT_MS));
        return dl_pacer.retry_fits(static_cast<uint64_t>(to) * 1000ULL + g_cong_tune.retry_delay_min_us);
    };
    auto live_retry_cap = [&]() -> int {
        return retry_budget.dynamic_max_retries.load(std::memory_order_relaxed);
    };
    auto port_retry_cap = [&](uint16_t port) -> int {
        const int base = live_retry_cap();
        if (!udp_scan) return base;
        if (retry_budget.udp_check_starvation(udp_now_us())) return 0;
        const bool silent_port   = udp_expected_silent(port);
        const bool host_has_icmp = retry_budget.udp_icmp_replies.load(std::memory_order_relaxed) > 0;
        if (host_has_icmp) return silent_port ? 0 : std::min(base, 2);
        return silent_port ? std::min(base, 1) : base;
    };

    for (int port : ports) {
        if (port <= 0 || port > 65535) continue;
        if (terminate_flag) break;
        if (rate_config.enabled) {
            if (rs.rate_window_sent >= rs.rate_window_target) {
                auto window_end = rs.rate_window_start
                                 + std::chrono::microseconds(rate_config.window_us);
                if (window_end > virtual_now) virtual_now = window_end;
                rate_reset_window();
                rs.rate_window_start = virtual_now;
            }
        }
        if (bandwidth_config.enabled) {
            auto bw_t = bws.reserve(bw_est_for(static_cast<uint16_t>(port)), std::max(virtual_now, std::chrono::steady_clock::now()));
            if (bw_t > virtual_now) virtual_now = bw_t;
        }

        auto now = std::chrono::steady_clock::now();

        dest.sin_port = htons(static_cast<uint16_t>(port));
        uint16_t src_port_val = sport_range_cfg.stage_is_range[0]
            ? fast_uniform_port(rng, sport_range_cfg.stage_min[0], sport_range_cfg.stage_max[0])
            : gsport_cfg.stage_is_set[0]
                ? gsport_cfg.stage_port[0]
                : (source_port > 0 ? source_port : fast_uniform_port(rng, 32768, 60999));
        uint32_t seq          = use_token
                                ? compute_token(static_cast<uint16_t>(port))
                                : (seq_num > 0 ? seq_num : seq_dist(rng));
        uint32_t tsval_offset = target_tsval_offset;
        int initial_timeout   = global_rtt_tracker.get_timeout_for_retry(0);
        initial_timeout = std::max(port_timeout_min_ms, std::min(initial_timeout, port_timeout_max_ms));
        port_to_idx[port]       = static_cast<int32_t>(next_idx);
        idx_to_port[next_idx]   = static_cast<uint16_t>(port);
        PortState& ps = port_states_arr[next_idx];
        ps.src_port               = src_port_val;
        ps.record_src_port(src_port_val, 0);
        ps.seq                    = seq;
        ps.ack_seq                = 0;
        ps.connection_established = false;
        ps.fin_sent               = false;
        ps.fin_ack_received       = false;
        ps.start_time             = now;
        ps.retry_count            = 0;
        ps.retries_cap            = g_cong_tune.min_retries;
        ps.timeout_ms             = initial_timeout;
        ps.syn_sent_time          = now;
        ps.tsval_offset           = tsval_offset;
        ps.sent_tsval             = generate_tcp_tsval() + tsval_offset;
        ps.ewma_rtt               = static_cast<double>(initial_timeout);
        ps.reported_state         = PortState::PortReportedState::None;
        ps.initial_send_deferred  = true;
        ps.dl_slot_ready          = false;

        port_final[next_idx].store(false, std::memory_order_relaxed);
        port_rtt_measured[next_idx].store(false, std::memory_order_relaxed);

        active_ports.push_back(static_cast<uint16_t>(port));
        ++next_idx;

        auto fire_time = virtual_now;
        if (jitter_config.enabled) {
            uint64_t sleep_us = 0;
            if (jitter_config.random_mode) {
                sleep_us = 900 + (rng() % 6101);
            } else {
                sleep_us = jitter_config.delay_us;
            }
            if (dl_on) {
                fire_time = virtual_now;
            } else {
                virtual_now += std::chrono::microseconds(sleep_us);
                fire_time = virtual_now;
            }
        }
        deadline_heap.push({std::max(fire_time, now), static_cast<uint16_t>(port)});
        ++dl_sched_n;

        if (rate_config.enabled) {
            rs.rate_window_sent++;
        }
    }

    auto extract_packet_details = [&](struct ip* iph, struct tcphdr* tcph,
                                   int bytes, const char* buffer,
                                   uint64_t cap_epoch_us,
                                   int64_t kernel_rx_us, int64_t tx_us,
                                   int retry_idx, double rtt,
                                   const PortState& pstate, uint8_t rx_hop_limit = 0) -> PacketDetails {
    PacketDetails details{};

    const bool is_v6_pkt = (iph == nullptr);
    const int  min_ip    = is_v6_pkt ? 0 : static_cast<int>(sizeof(struct ip));
    if (!tcph || bytes < min_ip + static_cast<int>(sizeof(struct tcphdr)))
        return details;

    const int iphdrlen = is_v6_pkt ? 0 : static_cast<int>(iph->ip_hl) * 4;
    if (!is_v6_pkt && (iphdrlen < min_ip || iphdrlen > bytes))
        return details;

    const char* packet_start = is_v6_pkt ? buffer : reinterpret_cast<const char*>(iph);
    const char* tcp_start    = reinterpret_cast<const char*>(tcph);
    details.ip_header_len = static_cast<uint8_t>(iphdrlen);
    details.raw_packet.assign(
        reinterpret_cast<const uint8_t*>(packet_start),
        reinterpret_cast<const uint8_t*>(packet_start) + bytes);

    if (tcp_start < packet_start ||
        tcp_start + static_cast<int>(sizeof(struct tcphdr)) > packet_start + bytes)
        return details;

    const int tcphdrlen = static_cast<int>(tcph->th_off) * 4;
    if (tcphdrlen < static_cast<int>(sizeof(struct tcphdr)) ||
        iphdrlen + tcphdrlen > bytes)
        return details;

    details.raw_packet.assign(
        reinterpret_cast<const uint8_t*>(buffer),
        reinterpret_cast<const uint8_t*>(buffer) + bytes);

    if (!is_v6_pkt) {
        details.ip_total_length  = ntohs(iph->ip_len);
        details.ip_header_len    = static_cast<uint8_t>(iphdrlen);
        details.ip_tos           = iph->ip_tos;
        details.ip_frag_off_raw  = ntohs(iph->ip_off);
    	details.ip_mf_flag       = (ntohs(iph->ip_off) & IP_MF) != 0;
    	details.ip_protocol      = iph->ip_p;
    	details.ip_checksum      = ntohs(iph->ip_sum);
    	details.ip_id            = ntohs(iph->ip_id);
    	details.ttl              = iph->ip_ttl;
    	details.df_flag          = (ntohs(iph->ip_off) & IP_DF) != 0;
    	details.has_df           = true;
    	details.ip_checksum_valid = true;

    	{
        	char buf[INET_ADDRSTRLEN];
        	inet_ntop(AF_INET, &iph->ip_src, buf, sizeof(buf));
        	details.src_ip = buf;
        	inet_ntop(AF_INET, &iph->ip_dst, buf, sizeof(buf));
        	details.dst_ip = buf;
    	}
    }
    else {
       details.ttl = rx_hop_limit;
       if (dest_ip)  details.src_ip = dest_ip;
       if (src_ip6)  details.dst_ip = format_ipv6(src_ip6);
    }

    details.tcp_header_len   = static_cast<uint8_t>(tcphdrlen);
    details.tcp_flags        = tcph->th_flags;
    details.seq_num          = ntohl(tcph->th_seq);
    details.ack_num          = ntohl(tcph->th_ack);
    details.window_size      = ntohs(tcph->th_win);
    details.checksum         = ntohs(tcph->th_sum);
    details.tcp_data_offset  = tcph->th_off;
    details.tcp_reserved_bits= 0;
    details.tcp_urg_ptr      = ntohs(tcph->th_urp);
    details.src_port         = ntohs(tcph->th_sport);
    details.dst_port         = ntohs(tcph->th_dport);
    details.port             = ntohs(tcph->th_sport);
    details.length           = static_cast<uint16_t>(bytes - iphdrlen - tcphdrlen);
    details.payload_len      = details.length;
    details.tcp_checksum_valid = true;

    details.has_window_scale = false;
    details.has_sack         = false;
    details.has_timestamp    = false;
    details.has_tfo          = false;
    details.has_payload      = false;
    details.has_nops         = false;
    details.has_eol          = false;
    details.has_unknown_options = false;
    details.sack_permitted   = false;
    details.nop_count        = 0;

    if (tcphdrlen > static_cast<int>(sizeof(struct tcphdr))) {
        const uint8_t* opt   = reinterpret_cast<const uint8_t*>(tcp_start + sizeof(struct tcphdr));
        const int      oplen = tcphdrlen - static_cast<int>(sizeof(struct tcphdr));
        details.tcp_options_raw.assign(opt, opt + oplen);

        int pos = 0;
        while (pos < oplen) {
            const uint8_t kind = opt[pos];

            if (kind == 0) {
                details.has_eol  = true;
                details.eol_offset = static_cast<uint8_t>(pos);
                details.tcp_option_layout += "EOL ";
                break;
            }
            if (kind == 1) {
                details.nop_count++;
                details.has_nops = true;
                details.tcp_option_layout += "NOP ";
                ++pos;
                continue;
            }
            if (pos + 1 >= oplen) break;
            const uint8_t olen = opt[pos + 1];
            if (olen < 2 || pos + olen > oplen) break;

            switch (kind) {
                case 2:
                    if (olen >= 4) {
                        details.has_mss  = true;
                        details.mss_value = static_cast<uint16_t>(
                            (opt[pos+2] << 8) | opt[pos+3]);
                        details.tcp_option_layout += "MSS ";
                    }
                    break;
                case 3:
                    if (olen >= 3) {
                        details.window_scale     = opt[pos+2];
                        details.has_window_scale = true;
                        details.tcp_option_layout += "WS ";
                    }
                    break;
                case 4:
                    details.sack_permitted = true;
                    details.has_sack       = true;
                    details.tcp_option_layout += "SACK-OK ";
                    break;
                case 5:
                    {
                        details.has_sack_blocks = true;
                        details.tcp_option_layout += "SACK ";
                        int blk_pos = pos + 2;
                        while (blk_pos + 8 <= pos + olen) {
                            uint32_t le = (static_cast<uint32_t>(opt[blk_pos])   << 24) |
                                          (static_cast<uint32_t>(opt[blk_pos+1]) << 16) |
                                          (static_cast<uint32_t>(opt[blk_pos+2]) <<  8) |
                                           static_cast<uint32_t>(opt[blk_pos+3]);
                            uint32_t re = (static_cast<uint32_t>(opt[blk_pos+4]) << 24) |
                                          (static_cast<uint32_t>(opt[blk_pos+5]) << 16) |
                                          (static_cast<uint32_t>(opt[blk_pos+6]) <<  8) |
                                           static_cast<uint32_t>(opt[blk_pos+7]);
                            details.sack_blocks.emplace_back(le, re);
                            blk_pos += 8;
                        }
                    }
                    break;
                case 8:
                    if (olen >= 10) {
                        details.tsval = (static_cast<uint32_t>(opt[pos+2]) << 24) |
                                        (static_cast<uint32_t>(opt[pos+3]) << 16) |
                                        (static_cast<uint32_t>(opt[pos+4]) <<  8) |
                                         static_cast<uint32_t>(opt[pos+5]);
                        details.tsecr = (static_cast<uint32_t>(opt[pos+6]) << 24) |
                                        (static_cast<uint32_t>(opt[pos+7]) << 16) |
                                        (static_cast<uint32_t>(opt[pos+8]) <<  8) |
                                         static_cast<uint32_t>(opt[pos+9]);
                        details.has_timestamp = true;
                        details.tcp_option_layout += "TS ";
                    }
                    break;
                case 34:
                    if (olen >= 3) {
                        const int cookie_len = static_cast<int>(olen) - 2;
                        if (cookie_len > 0) {
                            details.tfo_data.clear();
                            for (int i = 0; i < cookie_len; ++i) {
                                char hex[3];
                                std::snprintf(hex, sizeof(hex), "%02X",
                                    static_cast<unsigned int>(opt[pos+2+i]));
                                details.tfo_data += hex;
                                if (i + 1 < cookie_len) details.tfo_data += ":";
                            }
                            details.has_tfo = true;
                        }
                        details.tcp_option_layout += "TFO ";
                    }
                    break;
                default:
                    details.has_unknown_options = true;
                    details.unknown_option_kinds.push_back(kind);
                    details.tcp_option_layout += "UNK(" + std::to_string(kind) + ") ";
                    break;
            }
            pos += olen;
        }
        if (!details.tcp_option_layout.empty() && details.tcp_option_layout.back() == ' ')
            details.tcp_option_layout.pop_back();
    }

    if (details.length > 0) {
        const char* pl_start = tcp_start + tcphdrlen;
        const int   pl_avail = bytes - iphdrlen - tcphdrlen;
        details.tcp_payload_raw.assign(
            reinterpret_cast<const uint8_t*>(pl_start),
            reinterpret_cast<const uint8_t*>(pl_start) + pl_avail);
        const int preview = std::min(pl_avail, 64);
        if (preview > 0) {
            bool printable = true;
            for (int i = 0; i < preview; ++i) {
                unsigned char ch = static_cast<unsigned char>(pl_start[i]);
                if (!std::isprint(ch) && !std::isspace(ch)) { printable = false; break; }
            }
            if (printable) {
                details.payload.assign(pl_start, preview);
            } else {
                for (int i = 0; i < preview; ++i) {
                    char hex[3];
                    std::snprintf(hex, sizeof(hex), "%02X",
                        static_cast<unsigned int>(static_cast<unsigned char>(pl_start[i])));
                    details.payload += hex;
                    if (i + 1 < preview) details.payload += ":";
                }
            }
            details.has_payload = true;
        }
    }

    details.capture_epoch_us = cap_epoch_us;
    details.kernel_rx_ts_us  = kernel_rx_us;
    details.user_rx_ts_us    = static_cast<int64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    details.tx_ts_us         = tx_us;
    details.rtt_ms           = rtt;
    details.rtt_ewma_ms      = pstate.ewma_rtt;
    details.retry_index      = retry_idx;

    details.sent_ttl         = custom_ttl;
    details.sent_ws          = window_scale;
    details.sent_tsval       = pstate.sent_tsval;
    details.sent_flags       = PacketTask::get_flags_for_scan_type(scan_type);
    details.sent_mss         = mss_value;
    details.sent_seq         = pstate.seq;
    details.sent_ack         = pstate.ack_seq;
    details.sent_dscp        = custom_dscp;
    details.sent_ip_tos      = use_ip_tos ? custom_ip_tos_byte : 0;
    details.sent_df          = false;           
    details.sent_sack_permitted = sack_permitted;
    details.sent_window_size = win_size;

    if (details.ttl != 0) {
        const uint8_t r = details.ttl;
        uint8_t init = (r <= 64) ? 64 : (r <= 128 ? 128 : 255);
        details.hop_distance_est = static_cast<int>(init) - static_cast<int>(r);
    }

    return details;
};

    auto last_timeout_check = std::chrono::steady_clock::now();

    std::atomic<size_t> active_count(active_ports.size());
    retry_budget.active_ports.fetch_add(active_ports.size(), std::memory_order_relaxed); 
    std::atomic<size_t> ports_in_retry{0};
    auto abort_release_counters = [&]() {
        for (uint16_t p : active_ports) {
            const int32_t i = port_to_idx[p];
            if (i < 0) continue;
            if (port_final[i].exchange(true, std::memory_order_acq_rel)) continue;
            retry_budget.active_ports.fetch_sub(1, std::memory_order_relaxed);
            active_count.fetch_sub(1, std::memory_order_relaxed);
            PortState& s = port_states_arr[i];
            if (s.counted_in_retry) {
                s.counted_in_retry = false;
                ports_in_retry.fetch_sub(1, std::memory_order_relaxed);
                retry_budget.ports_in_retry.fetch_sub(1, std::memory_order_relaxed);
            }
        }
    };
    auto drain_tx_ts_now = [&]() {
        if (!g_send) return;
        if (!target_is_ipv6) {
            if (g_send->errq_ring_v4_valid)
                drain_tx_errqueue(send_sock, &g_send->errq_ring_v4, g_send->errq_v4_mtx,
                                   g_send->errq_v4_pending,
                                   g_send->errq_v4_cmsg_buf, sizeof(g_send->errq_v4_cmsg_buf[0]),
                                   g_send->errq_v4_data_buf, sizeof(g_send->errq_v4_data_buf[0]),
                                   g_send->errq_v4_iov, g_send->errq_v4_msg, g_send->errq_v4_addr,
                                   tx_seq_map_mutex, id_to_pidx_v4, tx_ts_table, tx_ts_precise,
                                   port_generation, confirmed_tx_count);
        } else if (sock6 >= 0 && g_send->errq_ring_v6_valid) {
            drain_tx_errqueue(sock6, &g_send->errq_ring_v6, g_send->errq_v6_mtx,
                               g_send->errq_v6_pending,
                               g_send->errq_v6_cmsg_buf, sizeof(g_send->errq_v6_cmsg_buf[0]),
                               g_send->errq_v6_data_buf, sizeof(g_send->errq_v6_data_buf[0]),
                               g_send->errq_v6_iov, g_send->errq_v6_msg, g_send->errq_v6_addr,
                               tx_seq_map_mutex, id_to_pidx_v6, tx_ts_table, tx_ts_precise,
                               port_generation, confirmed_tx_count);
        }
    };

    auto udp_resolve = [&](int32_t idx, uint16_t port, uint16_t sport, bool is_open, int64_t rx_us,
                           uint8_t icmp_type = 0, uint8_t icmp_code = 0,
                           IcmpPeer replier = IcmpPeer{}) {
        PortState& st = port_states_arr[idx];
        const int64_t arrival_us = (rx_us > 0) ? rx_us : udp_now_us();
        if (is_open) retry_budget.udp_data_replies.fetch_add(1, std::memory_order_relaxed);
        else         retry_budget.note_udp_icmp(arrival_us);
        const bool throttled = !is_open && retry_budget.udp_icmp_throttled.load(std::memory_order_relaxed);
        if (port_final[idx].load(std::memory_order_acquire)) return;
        if (st.reported_state != PortState::PortReportedState::None) return;
        const int  attempt = st.attempt_for_src_port(sport);
        const bool late    = attempt < st.retry_count;   
        if (!replied_this_attempt[idx].exchange(true, std::memory_order_acq_rel))
            g_confirmed_reply_count.fetch_add(1, std::memory_order_relaxed);
        if (!evidence_counted[idx].exchange(true, std::memory_order_acq_rel)) {
            if (is_open || (!throttled && !late))
                retry_budget.note_reply(attempt);
        }
        if (!port_rtt_measured[idx].load(std::memory_order_relaxed) && attempt == st.retry_count && !throttled) {
            if (!tx_ts_precise[idx].load(std::memory_order_acquire)) drain_tx_ts_now();
            uint64_t stored = tx_ts_precise[idx].load(std::memory_order_acquire)
                                  ? tx_ts_table[idx].load(std::memory_order_acquire) : 0;
            if (stored == 0)
                stored = real_tx_ts_us[idx].load(std::memory_order_acquire);
            if (stored != 0) {
                const auto tx_ref = std::chrono::steady_clock::time_point(
                    std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                        std::chrono::microseconds(stored)));
                const auto rx_time = (rx_us > 0)
                    ? steady_from_system(std::chrono::system_clock::time_point(
                          std::chrono::duration_cast<std::chrono::system_clock::duration>(
                              std::chrono::microseconds(rx_us))))
                    : std::chrono::steady_clock::now();
                const double rtt_ms =
                    std::chrono::duration_cast<std::chrono::microseconds>(rx_time - tx_ref).count() / 1000.0;
                if (rtt_ms > 0.0 && rtt_ms < 30000.0) {
                    const int ms = std::max(1, static_cast<int>(std::lround(rtt_ms)));
                    const bool was_measured =
                        global_rtt_tracker.has_measurement.load(std::memory_order_relaxed);
                    global_rtt_tracker.update(ms);
                    st.ewma_rtt = rtt_ms;
                    st.rtt_measured = true;
                    port_rtt_measured[idx].store(true, std::memory_order_relaxed);
                    if (!was_measured && !gate_pending_ports.empty()) {
                        const auto now = std::chrono::steady_clock::now();
                        for (uint16_t p : gate_pending_ports) deadline_heap.push({now, p});
                        gate_pending_ports.clear();
                    }
                }
            }
        }
        if (auto pd = result.packet_details.find(port); pd != result.packet_details.end()) {
            pd->second.rtt_ms      = st.rtt_measured ? st.ewma_rtt : 0.0;
            pd->second.rtt_ewma_ms = pd->second.rtt_ms;
        }

        st.final_state_determined = true;
        st.reported_state = is_open ? PortState::PortReportedState::Open
                                    : PortState::PortReportedState::Closed;
        if (is_open) {
            result.open_ports.push_back(port);
        } else {
            result.closed_ports++;
            if (state_wanted(STATE_CLOSED)) result.closed_list.push_back(port);
            result.icmp_filter_reasons[port] =
                RecPross::IcmpFilterInfo{ IcmpFilterReason::PortUnreachable, replier, icmp_type, icmp_code };
        }
        if (is_open || print_individual_closed_filtered) {
            const std::string svc = service_map.count(port) ? service_map.at(port) : "unknown";
            const char* stn = is_open ? "open" : "closed";
            if (tl_port_output_buf)
                *tl_port_output_buf += capture_output(PrintOutputType::PORT_RESULT, "", port, stn, svc,
                                          "UDP", 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
            else
                print_output(PrintOutputType::PORT_RESULT, "", port, stn, svc,
                             "UDP", 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
        }
        port_final[idx].store(true, std::memory_order_release);
        active_count.fetch_sub(1, std::memory_order_relaxed);
        retry_budget.active_ports.fetch_sub(1, std::memory_order_relaxed);
        tx_ts_table[idx].store(0, std::memory_order_release);
        probe_outstanding[idx].store(false, std::memory_order_release);
        if (st.counted_in_retry) {
            st.counted_in_retry = false;
            ports_in_retry.fetch_sub(1, std::memory_order_relaxed);
            retry_budget.ports_in_retry.fetch_sub(1, std::memory_order_relaxed);
        }
        strack_log(port, is_open ? StrackFinalState::Open : StrackFinalState::Closed,
                   attempt, sport, st.rtt_measured ? st.ewma_rtt : -1.0, !is_open, st);
    };

    auto udp_on_reply = [&](const RawPacket& rp) {
        const char* b = reinterpret_cast<const char*>(rp.data);
        const int   n = rp.len;
        const char* u = nullptr;
        const struct ip* iph4 = nullptr;
        int l4_avail = 0;
        if (rp.pkt_type == RawPacket::PktType::TCP6) {
            if (!target_is_ipv6 || n < static_cast<int>(sizeof(struct udphdr))) return;
            u = b; l4_avail = n;
        } else {
            if (target_is_ipv6 || n < static_cast<int>(sizeof(struct ip))) return;
            iph4 = reinterpret_cast<const struct ip*>(b);
            const int hl = iph4->ip_hl * 4;
            if (hl < static_cast<int>(sizeof(struct ip)) ||
                n < hl + static_cast<int>(sizeof(struct udphdr))) return;
            if (iph4->ip_p != IPPROTO_UDP || iph4->ip_dst.s_addr != local_ip ||
                iph4->ip_src.s_addr != dest.sin_addr.s_addr) return;
            u = b + hl; l4_avail = n - hl;
        }
        uint16_t sp = 0, dp = 0;
        std::memcpy(&sp, u, 2);
        std::memcpy(&dp, u + 2, 2);
        const uint16_t dport = ntohs(sp), our_sport = ntohs(dp);
        const uint8_t  rx_ttl = iph4 ? iph4->ip_ttl : 0;
        if (dport == 0) return;

        const int32_t idx = port_to_idx[dport];
        if (idx < 0) {
            if (debug_demux) {
                demux_counts.unknown_port++;
                demux_log("DROP unknown-port", dport, "udp reply for a port not in this scan",
                          our_sport, 0, -1, rx_ttl, false);
            }
            return;
        }
        if (!port_states_arr[idx].accepts_src_port(our_sport)) {
            if (debug_demux) {
                demux_counts.bad_src_port++;
                demux_log("DROP bad-src-port", dport,
                          "src_port=" + std::to_string(our_sport) + " was never used to probe this port",
                          our_sport, 0, port_states_arr[idx].attempt_for_src_port(our_sport), rx_ttl, false);
            }
            return;
        }
        if (udp_validate || udp_custom_validatable(dport)) {
            uint16_t ulen_n = 0;
            std::memcpy(&ulen_n, u + 4, 2);
            const int declared = static_cast<int>(ntohs(ulen_n));
            const int plen_v   = std::max(0, std::min(l4_avail, declared) - 8);
            const uint8_t* pl_v = reinterpret_cast<const uint8_t*>(u) + 8;
            const std::string probe_sent = udp_validate ? udp_probe_payload(dport) : std::string(custom_data);
            if (!udp_validate_reply(dport, probe_sent, pl_v, static_cast<size_t>(plen_v))) {
                if (debug_demux) {
                    demux_counts.bad_token++;
                    demux_log("DROP bad-payload", dport,
                              "udp reply failed the service header/ID/structure check",
                              our_sport, 0, port_states_arr[idx].attempt_for_src_port(our_sport), rx_ttl, false);
                }
                return;
            }
        }
        if (debug_demux) {
            demux_counts.matched++;
            const int a = port_states_arr[idx].attempt_for_src_port(our_sport);
            demux_log("MATCH", dport,
                      "idx=" + std::to_string(idx) + " attempt=" + std::to_string(a) +
                      " (retry_count now=" + std::to_string(port_states_arr[idx].retry_count) + ")" +
                      " ttl=" + std::to_string(rx_ttl),
                      our_sport, 0, a, rx_ttl, false);
        }

        if (want_full_details && !port_final[idx].load(std::memory_order_acquire)) {
            PacketDetails d{};
            d.is_udp = true;
            d.port = dport; d.src_port = dport; d.dst_port = our_sport;
            d.src_ip = dest_ip;
            if (iph4) {
                char ab[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &iph4->ip_dst, ab, sizeof(ab));
                d.dst_ip          = ab;
                d.ip_header_len   = static_cast<uint8_t>(iph4->ip_hl * 4);
                d.ip_total_length = ntohs(iph4->ip_len);
                d.ip_id           = ntohs(iph4->ip_id);
                d.ttl             = iph4->ip_ttl;
                d.ip_tos          = iph4->ip_tos;
                d.ip_protocol     = iph4->ip_p;
                d.ip_checksum     = ntohs(iph4->ip_sum);
                d.df_flag         = (ntohs(iph4->ip_off) & IP_DF) != 0;
                d.has_df          = true;
                d.ip_mf_flag      = (ntohs(iph4->ip_off) & IP_MF) != 0;
                d.ip_frag_off_raw = ntohs(iph4->ip_off);
                const uint8_t r = d.ttl;
                const uint8_t init = (r <= 64) ? 64 : (r <= 128 ? 128 : 255);
                d.hop_distance_est = static_cast<int>(init) - static_cast<int>(r);
            }
            uint16_t ulen = 0, uck = 0;
            std::memcpy(&ulen, u + 4, 2);
            std::memcpy(&uck,  u + 6, 2);
            d.udp_length = ntohs(ulen);
            d.checksum   = ntohs(uck);
            const int plen = std::max(0, std::min<int>(l4_avail, d.udp_length) - 8);
            d.payload_len = d.length = static_cast<uint16_t>(plen);
            if (plen > 0) {
                const uint8_t* pl = reinterpret_cast<const uint8_t*>(u) + 8;
                d.tcp_payload_raw.assign(pl, pl + plen);
                const int preview = std::min(plen, 64);
                bool printable = true;
                for (int i = 0; i < preview; ++i)
                    if (!std::isprint(pl[i]) && !std::isspace(pl[i])) { printable = false; break; }
                if (printable) d.payload.assign(reinterpret_cast<const char*>(pl), preview);
                else for (int i = 0; i < preview; ++i) {
                    char hx[3]; std::snprintf(hx, sizeof(hx), "%02X", pl[i]);
                    d.payload += hx;
                    if (i + 1 < preview) d.payload += ":";
                }
                d.has_payload = true;
            }
            d.raw_packet.assign(rp.data, rp.data + n);
            d.kernel_rx_ts_us  = rp.kernel_rx_us;
            d.capture_epoch_us = rp.kernel_rx_us > 0 ? static_cast<uint64_t>(rp.kernel_rx_us)
                : static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                      std::chrono::system_clock::now().time_since_epoch()).count());
            d.retry_index = port_states_arr[idx].attempt_for_src_port(our_sport);
            d.sent_ttl    = custom_ttl;
            result.packet_details[dport] = std::move(d);
        }
        if (result.received_ttl == 0 && rx_ttl != 0) result.received_ttl = rx_ttl;

        udp_resolve(idx, dport, our_sport, true, rp.kernel_rx_us);
    };
    bool needs_submit = false;
    constexpr int64_t IDLE_NO_DEADLINE_WAIT_NS = 250 * 1000 * 1000; 
    constexpr int64_t IDLE_WAIT_MIN_NS         = 2   * 1000 * 1000;
    constexpr int64_t DEADLINE_COALESCE_NS     = 3   * 1000 * 1000;
    auto adaptive_coalesce_ns = [&](size_t live) -> int64_t {
        if (live > 500) return 3'000'000;
        if (live > 200) return 5'000'000;
        if (live > 0)   return 20'000'000;
        return DEADLINE_COALESCE_NS;
    };
    auto next_jitter_drain_time = std::chrono::steady_clock::now();
    thread_local RxScratch rx_scratch;
    RawPacket* pkt_batch   = rx_scratch.batch.get();
    RawPacket* mixed       = rx_scratch.mixed.get();
    RawPacket* icmp_pkts   = rx_scratch.icmp.get();
    RawPacket* icmpv6_pkts = rx_scratch.icmpv6.get();
    uint64_t drain_budget_hits = 0;
    size_t   queue_hwm = 0;
    constexpr auto DRAIN_BUDGET = std::chrono::milliseconds(2);
    while (active_count.load(std::memory_order_relaxed) > 0 && !terminate_flag) {
        size_t got = 0;
        const auto drain_t0 = std::chrono::steady_clock::now();
        { const size_t d = my_queue->size_approx(); if (d > queue_hwm) queue_hwm = d; }
        do {

        if (g_send) {
            if (g_send->errq_ring_v4_valid)
                drain_tx_errqueue(send_sock, &g_send->errq_ring_v4, g_send->errq_v4_mtx,
                                   g_send->errq_v4_pending,
                                   g_send->errq_v4_cmsg_buf, sizeof(g_send->errq_v4_cmsg_buf[0]),
                                   g_send->errq_v4_data_buf, sizeof(g_send->errq_v4_data_buf[0]),
                                   g_send->errq_v4_iov, g_send->errq_v4_msg, g_send->errq_v4_addr,
                                   tx_seq_map_mutex, id_to_pidx_v4, tx_ts_table, tx_ts_precise, port_generation, confirmed_tx_count);
            if (sock6 >= 0 && g_send->errq_ring_v6_valid)
                drain_tx_errqueue(sock6, &g_send->errq_ring_v6, g_send->errq_v6_mtx,
                                   g_send->errq_v6_pending,
                                   g_send->errq_v6_cmsg_buf, sizeof(g_send->errq_v6_cmsg_buf[0]),
                                   g_send->errq_v6_data_buf, sizeof(g_send->errq_v6_data_buf[0]),
                                   g_send->errq_v6_iov, g_send->errq_v6_msg, g_send->errq_v6_addr,
                                   tx_seq_map_mutex, id_to_pidx_v6, tx_ts_table, tx_ts_precise, port_generation, confirmed_tx_count);
        }
        got = my_queue->try_dequeue_bulk(pkt_batch, 2048);
        while (got == 0 && active_count.load(std::memory_order_relaxed) > 0 && !terminate_flag) {
            int64_t wait_ns = IDLE_NO_DEADLINE_WAIT_NS;
            if (!deadline_heap.empty()) {
                auto now_wait = std::chrono::steady_clock::now();
                int64_t until_next_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                             deadline_heap.top().deadline - now_wait).count();
                
                int64_t grid_ns = adaptive_coalesce_ns(ports_in_retry.load(std::memory_order_relaxed));
                if (until_next_ns <= 0) break;
                int64_t bucketed_ns = ((until_next_ns / grid_ns) + 1) * grid_ns;

                wait_ns = std::max(bucketed_ns, IDLE_WAIT_MIN_NS);
            }
            if (idle_ring_ok) {
                struct __kernel_timespec ts = {
                    .tv_sec  = wait_ns / 1'000'000'000,
                    .tv_nsec = wait_ns % 1'000'000'000
                };
                struct io_uring_cqe* tcqe = nullptr;
                int idle_ret = io_uring_submit_and_wait_timeout(
                    idle_ring_ptr, &tcqe, 1, &ts, nullptr);
                if (idle_ret >= 0 && tcqe) io_uring_cqe_seen(idle_ring_ptr, tcqe);
            } else {
                struct __kernel_timespec ts = { .tv_sec = wait_ns / 1'000'000'000, .tv_nsec = wait_ns % 1'000'000'000 };
                clock_nanosleep(CLOCK_MONOTONIC, 0, reinterpret_cast<struct timespec*>(&ts), nullptr);
            }
            got = my_queue->try_dequeue_bulk(pkt_batch, 32);
            break;
        }
        size_t icmp_got = 0;
        size_t icmpv6_got = 0;

        for (size_t pi = 0; pi < got; ++pi) {
            RawPacket& rp   = pkt_batch[pi];
            if (rp.pkt_type == RawPacket::PktType::ICMP) {
                if (icmp_got < RxScratch::ICMP_CAP) icmp_pkts[icmp_got++] = std::move(rp);
                else my_queue->enqueue(std::move(rp));
                continue;
            }
            if (rp.pkt_type == RawPacket::PktType::ICMPV6) {
                if (icmpv6_got < RxScratch::ICMP_CAP) icmpv6_pkts[icmpv6_got++] = std::move(rp);
                else my_queue->enqueue(std::move(rp));
                continue;
            }
            if (udp_scan) {
                udp_on_reply(rp);
                continue;
            }
            int        bytes = rp.len;
            const char* buffer = reinterpret_cast<const char*>(rp.data);

            struct tcphdr* tcph = nullptr;
            struct ip*     iph_for_details = nullptr;
            uint16_t       dest_port = 0, our_sport = 0;
            uint8_t        ttl_for_debug = (rp.pkt_type == RawPacket::PktType::TCP6) ? rp.hop_limit : 0;
            bool           gate_passed = false;

            if (rp.pkt_type == RawPacket::PktType::TCP6) {
                if (bytes >= static_cast<int>(sizeof(struct tcphdr))) {
                    tcph      = (struct tcphdr*)buffer;
                    dest_port = ntohs(tcph->th_sport);
                    our_sport = ntohs(tcph->th_dport);
                    gate_passed = (dest_port != 0);
                }
            } else {
            struct ip*    iph    = (struct ip*)buffer;
            int           iphdrlen = iph->ip_hl * 4;

            if (iph->ip_dst.s_addr == local_ip &&
                iphdrlen >= static_cast<int>(sizeof(struct ip)) &&
                iphdrlen <= bytes &&
                iph->ip_p == IPPROTO_TCP &&
                bytes >= iphdrlen + static_cast<int>(sizeof(struct tcphdr))) {

                if (iph->ip_src.s_addr != dest.sin_addr.s_addr) continue;

                tcph      = (struct tcphdr*)(buffer + iphdrlen);
                dest_port = ntohs(tcph->th_sport);
                our_sport = ntohs(tcph->th_dport);
                ttl_for_debug = iph->ip_ttl;
                iph_for_details = iph;
                gate_passed = (dest_port != 0);
            }
            }

            if (gate_passed) {
                int32_t didx = port_to_idx[dest_port];
                if (__builtin_expect(didx < 0, 1)) {
                    if (debug_demux) {
                        demux_counts.unknown_port++;
                        demux_log("DROP unknown-port", dest_port,
                                   "not part of this scan, flags=" +
                                   demux_flags_str(tcph->th_flags),
                                   our_sport, tcph->th_flags, -1, ttl_for_debug, false);
                    }
                    continue;
                }
                if (__builtin_expect(!port_states_arr[didx].accepts_src_port(our_sport), 0)) {
                    if (debug_demux) {
                        demux_counts.bad_src_port++;
                        demux_log("DROP bad-src-port", dest_port,
                                   "src_port=" + std::to_string(our_sport) +
                                   " was never used to probe this port, flags=" +
                                   demux_flags_str(tcph->th_flags),
                                   our_sport, tcph->th_flags,
                                   port_states_arr[didx].attempt_for_src_port(our_sport), ttl_for_debug, false);
                    }
                    continue;
                }

                if (use_token) {
                    const uint8_t flags = tcph->th_flags;
                    if (flags & TH_ACK) {
                        const uint32_t ack_num      = ntohl(tcph->th_ack);
                        const uint32_t expected_ack = port_states_arr[didx].seq + probe_ack_advance(scan_type);
                        const bool fin_phase_ok =
                            port_states_arr[didx].connection_established &&
                            port_states_arr[didx].fin_sent &&
                            ack_num == expected_ack + 1;
                        if (ack_num != expected_ack &&
                            !fin_phase_ok &&
                            !(probe_payload_len && ack_num == expected_ack + probe_payload_len)) {
                            if (debug_demux) {
                                demux_counts.bad_token++;
                                demux_log("DROP bad-token", dest_port,
                                           "ACK mismatch ack=" + std::to_string(ack_num) +
                                           " expected=" + std::to_string(expected_ack) +
                                           " flags=" + demux_flags_str(flags),
                                           our_sport, flags,
                                           port_states_arr[didx].attempt_for_src_port(our_sport),
                                           ttl_for_debug, false);
                            }
                            continue;
                        }
                    } else if (flags & TH_RST) {
                        if (!probe_has_ack ||
                            ntohl(tcph->th_seq) != port_states_arr[didx].seq) {
                            if (debug_demux) {
                                demux_counts.bad_token++;
                                demux_log("DROP bad-token", dest_port,
                                           "bare RST failed seq check, flags=" +
                                           demux_flags_str(flags),
                                           our_sport, flags,
                                           port_states_arr[didx].attempt_for_src_port(our_sport),
                                           ttl_for_debug, false);
                            }
                            continue;
                        }
                    } else {
                        if (debug_demux) {
                            demux_counts.bad_token++;
                            demux_log("DROP bad-token", dest_port,
                                       "reply has neither ACK nor RST, flags=" +
                                       demux_flags_str(flags),
                                       our_sport, flags,
                                       port_states_arr[didx].attempt_for_src_port(our_sport),
                                       ttl_for_debug, false);
                        }
                        continue;
                    }
                }

                if (debug_demux) {
                    demux_counts.matched++;
                    int matched_attempt = port_states_arr[didx].attempt_for_src_port(our_sport);
                    demux_log("MATCH", dest_port,
                               "idx=" + std::to_string(didx) +
                               " attempt=" + std::to_string(matched_attempt) +
                               " (retry_count now=" + std::to_string(port_states_arr[didx].retry_count) + ")" +
                               " ttl=" + std::to_string(ttl_for_debug),
                               our_sport, tcph->th_flags,
                               matched_attempt, ttl_for_debug, false);
                }
                {
                    bool expected = false;
                    if (replied_this_attempt[didx].compare_exchange_strong(expected, true,
                            std::memory_order_acq_rel)) {
                        g_confirmed_reply_count.fetch_add(1, std::memory_order_relaxed);
                    }
                    if (!evidence_counted[didx].exchange(true, std::memory_order_acq_rel)) {
                        retry_budget.note_reply(
                            port_states_arr[didx].attempt_for_src_port(our_sport));
                    }
                }

                int64_t kernel_rx_us_val = rp.kernel_rx_us;
                int64_t tx_us_val        = 0;
                {
                    uint64_t stored = tx_ts_table[didx].load(std::memory_order_acquire);
                    if (stored != 0)
                        tx_us_val = static_cast<int64_t>(stored);
                }

                PortState& pstate_ref = port_states_arr[didx];
                double rtt_here = pstate_ref.rtt_measured ? pstate_ref.ewma_rtt : 0.0;

                uint64_t cap_epoch = (kernel_rx_us_val > 0)
                    ? static_cast<uint64_t>(kernel_rx_us_val)
                    : static_cast<uint64_t>(
                        std::chrono::duration_cast<std::chrono::microseconds>(
                            std::chrono::system_clock::now().time_since_epoch()).count());

                PacketDetails details{};
                if (want_full_details) {
                    details = extract_packet_details(
                        iph_for_details, tcph, bytes, buffer, cap_epoch,
                        kernel_rx_us_val, tx_us_val,
                        pstate_ref.retry_count, rtt_here, pstate_ref, rp.hop_limit);
                } else if (!iph_for_details &&
                           rp.pkt_type == RawPacket::PktType::TCP6 &&
                           bytes >= static_cast<int>(sizeof(struct tcphdr))) {
                    details.tcp_flags = tcph->th_flags;
                }
                result.packet_details[dest_port] = details;
                {
                    const uint8_t nf = details.tcp_flags;
                    const int new_rank = ((nf & (TH_SYN | TH_ACK)) == (TH_SYN | TH_ACK) && !(nf & TH_RST)) ? 2
                                       : (nf & TH_RST) ? 1 : 0;
                    auto od = result.osdetect_details.find(dest_port);
                    bool store = (od == result.osdetect_details.end());
                    if (!store) {
                        const uint8_t of = od->second.tcp_flags;
                        const int old_rank = ((of & (TH_SYN | TH_ACK)) == (TH_SYN | TH_ACK) && !(of & TH_RST)) ? 2
                                           : (of & TH_RST) ? 1 : 0;
                        store = new_rank > old_rank;
                    }
                    if (store) result.osdetect_details[dest_port] = details;
                }
                if (result.received_ttl == 0 && details.ttl != 0)
                    result.received_ttl = details.ttl;

                if (dest_port > 0 && !port_final[didx].load(std::memory_order_acquire)) {
                    PortState& state = port_states_arr[didx];

                    if (!port_rtt_measured[didx].load(std::memory_order_relaxed) &&
                        (tcph->th_flags & (TH_SYN | TH_ACK | TH_RST))) {

                        bool is_ipv6_pkt = (rp.pkt_type == RawPacket::PktType::TCP6);

                        if (!tx_ts_precise[didx].load(std::memory_order_acquire) && g_send) {
                            if (!is_ipv6_pkt && g_send->errq_ring_v4_valid) {
                                drain_tx_errqueue(send_sock, &g_send->errq_ring_v4, g_send->errq_v4_mtx,
                                                   g_send->errq_v4_pending,
                                                   g_send->errq_v4_cmsg_buf, sizeof(g_send->errq_v4_cmsg_buf[0]),
                                                   g_send->errq_v4_data_buf, sizeof(g_send->errq_v4_data_buf[0]),
                                                   g_send->errq_v4_iov, g_send->errq_v4_msg, g_send->errq_v4_addr,
                                                   tx_seq_map_mutex, id_to_pidx_v4, tx_ts_table, tx_ts_precise, port_generation, confirmed_tx_count);
                            } else if (is_ipv6_pkt && sock6 >= 0 && g_send->errq_ring_v6_valid) {
                                drain_tx_errqueue(sock6, &g_send->errq_ring_v6, g_send->errq_v6_mtx,
                                                   g_send->errq_v6_pending,
                                                   g_send->errq_v6_cmsg_buf, sizeof(g_send->errq_v6_cmsg_buf[0]),
                                                   g_send->errq_v6_data_buf, sizeof(g_send->errq_v6_data_buf[0]),
                                                   g_send->errq_v6_iov, g_send->errq_v6_msg, g_send->errq_v6_addr,
                                                   tx_seq_map_mutex, id_to_pidx_v6, tx_ts_table, tx_ts_precise, port_generation, confirmed_tx_count);
                            }
                        }
                        if (tx_ts_precise[didx].load(std::memory_order_acquire)) {
                            uint64_t stored = tx_ts_table[didx].load(std::memory_order_acquire);
                            if (stored != 0) {
                                std::chrono::steady_clock::time_point tx_ref =
                                    std::chrono::steady_clock::time_point(
                                        std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                                            std::chrono::microseconds(stored)));

                                std::chrono::steady_clock::time_point rx_time;
                                if (kernel_rx_us_val > 0) {
                                    auto tv_duration = std::chrono::microseconds(kernel_rx_us_val);
                                    auto system_rx = std::chrono::system_clock::time_point(
                                        std::chrono::duration_cast<std::chrono::system_clock::duration>(tv_duration));
                                    rx_time = steady_from_system(system_rx);
                                } else {
                                    rx_time = std::chrono::steady_clock::now();
                                }

                                auto rtt_us = std::chrono::duration_cast<std::chrono::microseconds>(rx_time - tx_ref).count();
                                double rtt_ms = rtt_us / 1000.0;
                                if (rtt_ms > 0.0 && rtt_ms < 30000.0) {
                                    int int_rtt_ms = static_cast<int>(std::lround(rtt_ms));
                                    if (int_rtt_ms < 1) int_rtt_ms = 1;
                                    bool was_measured = global_rtt_tracker.has_measurement.load(std::memory_order_relaxed);
                                    global_rtt_tracker.update(int_rtt_ms);
                                    state.ewma_rtt     = rtt_ms;
                                    state.rtt_measured = true;
                                    port_rtt_measured[didx].store(true, std::memory_order_relaxed);

                                    if (!was_measured && !gate_pending_ports.empty()) {
                                        auto release_now = std::chrono::steady_clock::now();
                                        for (uint16_t pending_port : gate_pending_ports) {
                                            deadline_heap.push({release_now, pending_port});
                                        }
                                        gate_pending_ports.clear();
                                    }
                                }
                            }
                        }
                    }

                    bool state_resolved = process_response(
                        state, dest_port, tcph, bytes, iph_for_details,
                        dest, packet_queue, scan_type, fast_scan, result,
                        service_map, std::chrono::steady_clock::now(), window_scale, mss_value,
                        timestamp_val, timestamp_ecr_custom, nops_count,
                        sack_permitted, custom_data, data_length,
                        use_custom_data, generate_random_data,
                        print_individual_closed_filtered,
                        use_badsum, custom_badsum_value, badsum_value_set,
                        use_partial_badsum, partial_badsum_type,
                        use_tfo_cookie, tfo_cookie_as_hex, tfo_cookie_random,
                        tfo_cookie_str, tfo_cookie_num, tfo_cookie_length, tl_port_output_buf,
                        target_is_ipv6 ? &dest6 : nullptr);

                    if (state_resolved && state.final_state_determined &&
                        !port_final[didx].exchange(true, std::memory_order_acq_rel)) {
                        active_count.fetch_sub(1, std::memory_order_relaxed);
                        retry_budget.active_ports.fetch_sub(1, std::memory_order_relaxed);
                        tx_ts_table[didx].store(0, std::memory_order_release);
                        probe_outstanding[didx].store(false, std::memory_order_release);
                        if (state.counted_in_retry) {
                            state.counted_in_retry = false;
                            ports_in_retry.fetch_sub(1, std::memory_order_relaxed);
                            retry_budget.ports_in_retry.fetch_sub(1, std::memory_order_relaxed);  
                        }
                        StrackFinalState sfs =
                            state.reported_state == PortState::PortReportedState::Open   ? StrackFinalState::Open   :
                            state.reported_state == PortState::PortReportedState::Closed ? StrackFinalState::Closed :
                                                                                            StrackFinalState::Filtered;
                        strack_log(dest_port, sfs,
                                   state.attempt_for_src_port(our_sport), our_sport,
                                   state.rtt_measured ? state.ewma_rtt : -1.0, false,state);
                    }
                }
            }
        }

        if (got == 0) {
            const size_t mixed_got = my_queue->try_dequeue_bulk(mixed, 32);
            for (size_t mi = 0; mi < mixed_got; ++mi) {
                if (mixed[mi].pkt_type == RawPacket::PktType::ICMP && icmp_got < RxScratch::ICMP_CAP) {
                    icmp_pkts[icmp_got++] = std::move(mixed[mi]);
                } else if (mixed[mi].pkt_type == RawPacket::PktType::ICMPV6) {
                    if (icmpv6_got < RxScratch::ICMP_CAP) {
                        icmpv6_pkts[icmpv6_got++] = std::move(mixed[mi]);
                    } else {
                        my_queue->enqueue(std::move(mixed[mi]));
                    }
                } else {
                    my_queue->enqueue(std::move(mixed[mi]));
                }
            }
        }

        const auto add_icmp_warning = [&](IcmpFilterReason wr, std::string wm, const IcmpPeer& who) {
            for (const auto& w : result.icmp_warnings) {
                if (std::get<0>(w) == wr && std::get<2>(w) == who) return;
            }
            if (result.icmp_warnings.size() >= kMaxIcmpWarnings) {
                ++result.icmp_warnings_dropped;
                return;
            }
            result.icmp_warnings.emplace_back(wr, std::move(wm), who);
        };
        const auto emit_icmp_fatal = [&](const std::string& msg) {
            if (tl_port_output_buf) {
                *tl_port_output_buf += msg;
            } else {
                std::lock_guard<std::mutex> lk(cout_mutex);
                std::cerr << msg;
            }
        };
        {
            for (size_t ip = 0; ip < icmp_got; ++ip) {
                const RawPacket& rp       = icmp_pkts[ip];
                const char*      icmp_buf = reinterpret_cast<const char*>(rp.data);
                const int        icmp_nb  = rp.len;

                if (icmp_nb < static_cast<int>(sizeof(struct ip))) continue;
                const struct ip* outer_iph    = reinterpret_cast<const struct ip*>(icmp_buf);
                const int        outer_iphlen = outer_iph->ip_hl * 4;
                if (outer_iph->ip_v != 4) continue;
                if (outer_iphlen < static_cast<int>(sizeof(struct ip))) continue;
                if (outer_iph->ip_p != IPPROTO_ICMP) continue;
                const int outer_total = static_cast<int>(ntohs(outer_iph->ip_len));
                if (outer_total > icmp_nb) continue;
                if (outer_total < outer_iphlen + static_cast<int>(sizeof(struct icmphdr))) continue;
                if (!icmp4_checksum_ok(rp.data + outer_iphlen,
                                       static_cast<size_t>(outer_total - outer_iphlen))) {
                    if (debug_demux) {
                        demux_counts.bad_token++;
                        demux_log("DROP bad-icmp-checksum", 0,
                                  "ICMP checksum does not verify (corrupted or forged)",
                                  0, 0, -1, outer_iph->ip_ttl, true);
                    }
                    continue;
                }

                const struct icmphdr* icmph = reinterpret_cast<const struct icmphdr*>(
                    icmp_buf + outer_iphlen);
                const uint8_t icmp_type = icmph->type;
                const uint8_t code      = icmph->code;
                if (icmp_type != 3 && icmp_type != 11 && icmp_type != 12 && icmp_type != 40) continue;

                sockaddr_in icmp_src{};
                icmp_src.sin_family      = AF_INET;
                icmp_src.sin_addr.s_addr = outer_iph->ip_src.s_addr;
                const IcmpPeer replier   = IcmpPeer::from_v4(outer_iph->ip_src);

                const int inner_off = outer_iphlen + static_cast<int>(sizeof(struct icmphdr));
                if (outer_total < inner_off + static_cast<int>(sizeof(struct ip)) + 8) continue;
                const struct ip* inner_iph    = reinterpret_cast<const struct ip*>(icmp_buf + inner_off);
                const int        inner_iphlen = inner_iph->ip_hl * 4;
                if (inner_iph->ip_v != 4) continue;
                if (inner_iphlen < static_cast<int>(sizeof(struct ip))) continue;
                if (outer_total < inner_off + inner_iphlen + 8) continue;
                if (inner_iph->ip_dst.s_addr != dest.sin_addr.s_addr) continue;
                if (kStrictQuotedSource && inner_iph->ip_src.s_addr != local_ip) continue;
                if (inner_iph->ip_p != (udp_scan ? IPPROTO_UDP : IPPROTO_TCP)) continue;
                const bool inner_first = (ntohs(inner_iph->ip_off) & IP_OFFMASK) == 0;

                uint16_t inner_src_port = 0;
                uint16_t blocked_port   = 0;
                int32_t  bidx           = -1;
                if (inner_first) {
                    const uint8_t* l4 = rp.data + inner_off + inner_iphlen;
                    inner_src_port    = icmp_be16(l4);
                    blocked_port      = icmp_be16(l4 + 2);
                    const uint32_t inner_seq = icmp_be32(l4 + 4);
                    if (blocked_port == 0) continue;
                    bidx = port_to_idx[blocked_port];
                    if (bidx < 0) {
                        if (debug_demux) {
                            demux_counts.unknown_port++;
                            demux_log("DROP unknown-port (icmp)", blocked_port,
                                       "not part of this scan, icmp_code=" + std::to_string(code),
                                       inner_src_port, 0, -1, outer_iph->ip_ttl, true);
                        }
                        continue;
                    }
                    const PortState& qstate = port_states_arr[bidx];
                    if (!qstate.accepts_src_port(inner_src_port)) {
                        if (debug_demux) {
                            demux_counts.bad_src_port++;
                            demux_log("DROP bad-src-port (icmp)", blocked_port,
                                       "embedded src_port=" + std::to_string(inner_src_port) +
                                       " was never used to probe this port, icmp_code=" +
                                       std::to_string(code),
                                       inner_src_port, 0, qstate.attempt_for_src_port(inner_src_port),
                                       outer_iph->ip_ttl, true);
                        }
                        continue;
                    }
                    if (udp_idtok && inner_iph->ip_p == IPPROTO_UDP &&
                        ntohs(inner_iph->ip_id) != udp_ip_id_for(blocked_port, inner_src_port)) {
                        if (debug_demux) {
                            demux_counts.bad_token++;
                            demux_log("DROP bad-token (icmp)", blocked_port,
                                       "embedded IP ID=" + std::to_string(ntohs(inner_iph->ip_id)) +
                                       " does not match our UDP probe token (spoofed, stale or NAT-rewritten ICMP), icmp_code=" +
                                       std::to_string(code),
                                       inner_src_port, 0, qstate.attempt_for_src_port(inner_src_port),
                                       outer_iph->ip_ttl, true);
                        }
                        continue;
                    }
                    if (udp_scan && !udp_idtok && !opts.packet_length_config.enabled) {
                        const uint32_t exp_ulen = 8u + (udp_user_payload
                            ? probe_payload_len
                            : static_cast<uint32_t>(udp_probe_payload_size(blocked_port)));
                        if (icmp_be16(l4 + 4) != exp_ulen) {
                            if (debug_demux) {
                                demux_counts.bad_token++;
                                demux_log("DROP bad-udp-len (icmp)", blocked_port,
                                           "quoted UDP length does not match our probe (spoofed or stale ICMP)",
                                           inner_src_port, 0, qstate.attempt_for_src_port(inner_src_port),
                                           outer_iph->ip_ttl, true);
                            }
                            continue;
                        }
                    }
                    if (!udp_scan && inner_seq != qstate.seq) {
                        if (debug_demux) {
                            demux_counts.bad_token++;
                            demux_log("DROP bad-token (icmp)", blocked_port,
                                       "embedded seq=" + std::to_string(inner_seq) +
                                       " expected=" + std::to_string(qstate.seq) +
                                       " (spoofed or stale ICMP), icmp_code=" + std::to_string(code),
                                       inner_src_port, 0, qstate.attempt_for_src_port(inner_src_port),
                                       outer_iph->ip_ttl, true);
                        }
                        continue;
                    }
                }

                if (icmp_type == 11) {
                    if (code == 0 || code == 1) {
                        add_icmp_warning(
                            code == 0 ? IcmpFilterReason::TtlExpired : IcmpFilterReason::FragReassemblyTimeout,
                            code == 0 ? std::string("TTL Expired in Transit (ICMP type 11 code 0)")
                                      : std::string("Fragment Reassembly Time Exceeded (ICMP type 11 code 1)"),
                            replier);
                    }
                    continue;
                }

                if (icmp_type == 12) {
                    add_icmp_warning(
                        IcmpFilterReason::ParamProblem,
                        "IP Parameter Problem at byte " +
                            std::to_string(static_cast<unsigned>(rp.data[outer_iphlen + 4])) +
                            " (ICMP type 12 code " + std::to_string(static_cast<unsigned>(code)) + ")",
                        replier);
                    continue;
                }

                if (icmp_type == 40) {
                    if (code == 0) {
                        add_icmp_warning(
                            IcmpFilterReason::BadSpi,
                            std::string("Bad SPI (Security Parameters Index) (ICMP type 40 code 0)"),
                            replier);
                    }
                    continue;
                }

                if (code == 4) {
                    const unsigned next_hop_mtu = icmp_be16(rp.data + outer_iphlen + 6);
                    std::string fm = "Fragmentation Needed, DF set (ICMP type 3 code 4)";
                    if (next_hop_mtu != 0) fm += ", next-hop MTU " + std::to_string(next_hop_mtu);
                    add_icmp_warning(IcmpFilterReason::FragNeeded, std::move(fm), replier);
                    continue;
                }

                if (!inner_first) continue;

                switch (code) {
                    case 2: case 5: case 6: case 7: case 8: case 14: {
                        const char* fm = "";
                        switch (code) {
                            case 2:  fm = "Protocol Unreachable (ICMP type 3 code 2)";          break;
                            case 5:  fm = "Source Route Failed (ICMP type 3 code 5)";            break;
                            case 6:  fm = "Destination Network Unknown (ICMP type 3 code 6)";   break;
                            case 7:  fm = "Destination Host Unknown (ICMP type 3 code 7)";      break;
                            case 8:  fm = "Source Host Isolated (ICMP type 3 code 8)";          break;
                            case 14: fm = "Host Precedence Violation (ICMP type 3 code 14)";    break;
                        }
                        emit_icmp_fatal(std::string("[ICMP FATAL] ") + fm +
                                        " from " + ip4_to_string(icmp_src.sin_addr) +
                                        " — aborting scan of " + std::string(dest_ip) + "\n");
                        dl_credit_unsent();
			shutdown_sender_thread();
			abort_release_counters();
			result.packets_sent   = local_packets_sent.load(std::memory_order_relaxed);
			result.aborted_fatal  = true;
			return result;
                    }
                    default: break;
                }

                if (code != 0 && code != 1 && code != 3 && code != 9 && code != 10 &&
                    code != 11 && code != 12 && code != 13 && code != 15) continue;

                PortState& state = port_states_arr[bidx];

                if (udp_scan && code == 3 && outer_iph->ip_src.s_addr == dest.sin_addr.s_addr) {
                    if (debug_demux) {
                        demux_counts.matched++;
                        demux_log("MATCH (icmp-port-unreach)", blocked_port,
                                  "idx=" + std::to_string(bidx) + " attempt=" +
                                  std::to_string(state.attempt_for_src_port(inner_src_port)),
                                  inner_src_port, 0, state.attempt_for_src_port(inner_src_port),
                                  outer_iph->ip_ttl, true);
                    }
                    if (want_full_details) {
                        PacketDetails d{};
                        d.is_udp = true; d.is_icmp_reply = true;
                        d.icmp_type = icmp_type; d.icmp_code = code;
                        d.port = blocked_port; d.src_port = blocked_port; d.dst_port = inner_src_port;
                        d.src_ip = ip4_to_string(outer_iph->ip_src);
                        d.dst_ip = ip4_to_string(outer_iph->ip_dst);
                        d.ip_header_len   = static_cast<uint8_t>(outer_iphlen);
                        d.ip_total_length = ntohs(outer_iph->ip_len);
                        d.ip_id = ntohs(outer_iph->ip_id);
                        d.ttl   = outer_iph->ip_ttl;
                        d.ip_protocol = outer_iph->ip_p;
                        d.raw_packet.assign(rp.data, rp.data + rp.len);
                        d.retry_index = state.attempt_for_src_port(inner_src_port);
                        d.sent_ttl = custom_ttl;
                        result.packet_details[blocked_port] = std::move(d);
                    }
                    if (result.received_ttl == 0) result.received_ttl = outer_iph->ip_ttl;
                    udp_resolve(bidx, blocked_port, inner_src_port, false, rp.kernel_rx_us, icmp_type, code, replier);
                    continue;
                }

                const bool admin_code   = (code == 9 || code == 10 || code == 13);
                const bool token_bound  = udp_scan ? udp_idtok : use_token;
                const bool resolve_now  = kResolveAdminIcmpImmediately && admin_code && token_bound;
                if (!resolve_now && !skip_retries &&
                    !global_rtt_tracker.should_mark_filtered(state.retry_count, port_retry_cap(blocked_port))) continue;
                if (state.reported_state != PortState::PortReportedState::None) continue;

                if (debug_demux) {
                    demux_counts.matched++;
                    int icmp_matched_attempt = state.attempt_for_src_port(inner_src_port);
                    demux_log("MATCH (icmp-filtered)", blocked_port,
                               "idx=" + std::to_string(bidx) +
                               " attempt=" + std::to_string(icmp_matched_attempt) +
                               " icmp_code=" + std::to_string(code),
                               inner_src_port, 0, icmp_matched_attempt, outer_iph->ip_ttl, true);
                }
                {
                    bool expected = false;
                    if (replied_this_attempt[bidx].compare_exchange_strong(expected, true,
                            std::memory_order_acq_rel)) {
                        g_confirmed_reply_count.fetch_add(1, std::memory_order_relaxed);
                    }
                }

                IcmpFilterReason reason   = IcmpFilterReason::None;
                const char*      code_str = "";
                switch (code) {
                    case 9:
                        reason   = IcmpFilterReason::NetAdminProhibited;
                        code_str = "ICMP type 3 code 9: net-admin-prohibited"
                                   " (ACL/router policy blocks subnet)";
                        break;
                    case 10:
                        reason   = IcmpFilterReason::HostAdminProhibited;
                        code_str = "ICMP type 3 code 10: host-admin-prohibited"
                                   " (host firewall/ACL denies this IP)";
                        break;
                    case 13:
                        reason   = IcmpFilterReason::CommAdminProhibited;
                        code_str = "ICMP type 3 code 13: comm-admin-prohibited"
                                   " (iptables REJECT / firewall policy)";
                        break;
                    case 0:
                        reason   = IcmpFilterReason::NetUnreachable;
                        code_str = "ICMP type 3 code 0: network unreachable"
                                   " (router has no route to subnet)";
                        break;
                    case 1:
                        reason   = IcmpFilterReason::HostUnreachable;
                        code_str = "ICMP type 3 code 1: host unreachable"
                                   " (router cannot reach host / ARP failed)";
                        break;
                    case 3:
                        reason   = IcmpFilterReason::PortUnreachable;
                        code_str = "ICMP type 3 code 3: port unreachable"
                                   " (nothing listening or firewall REJECT)";
                        break;
                    case 11:
                        reason   = IcmpFilterReason::TosNetUnreachable;
                        code_str = "ICMP type 3 code 11: network unreachable for TOS";
                        break;
                    case 12:
                        reason   = IcmpFilterReason::TosHostUnreachable;
                        code_str = "ICMP type 3 code 12: host unreachable for TOS";
                        break;
                    case 15:
                        reason   = IcmpFilterReason::PrecedenceCutoff;
                        code_str = "ICMP type 3 code 15: precedence cutoff in effect";
                        break;
                    default: break;
                }

                result.filtered_ports.push_back(blocked_port);
                result.icmp_filter_reasons[blocked_port] = { reason, replier, icmp_type, code };
                state.reported_state         = PortState::PortReportedState::Filtered;
                state.final_state_determined = true;
                port_final[bidx].store(true, std::memory_order_release);
                active_count.fetch_sub(1, std::memory_order_relaxed);
                retry_budget.active_ports.fetch_sub(1, std::memory_order_relaxed); 
                tx_ts_table[bidx].store(0, std::memory_order_release);
                probe_outstanding[bidx].store(false, std::memory_order_release);
                if (state.counted_in_retry) {
                    state.counted_in_retry = false;
                    ports_in_retry.fetch_sub(1, std::memory_order_relaxed);
                    retry_budget.ports_in_retry.fetch_sub(1, std::memory_order_relaxed);  
                }
                strack_log(blocked_port, StrackFinalState::Filtered,
                           state.attempt_for_src_port(inner_src_port), inner_src_port,
                           state.rtt_measured ? state.ewma_rtt : -1.0, true,state);

                if (print_individual_closed_filtered) {
                    if (tl_port_output_buf) {
                        *tl_port_output_buf +=
                            std::string("│   ├─ 🔴 Port ") +
                            std::to_string(blocked_port) +
                            std::string(l4_suffix()) + "  filtered  [" + code_str + "]\n";
                    }
                }
            }
        }
        {
            for (size_t i6 = 0; i6 < icmpv6_got; ++i6) {
                const RawPacket& rp6   = icmpv6_pkts[i6];
                const uint8_t*   i6buf = rp6.data;
                const int        i6nb  = rp6.len;

                constexpr int ICMP6_HDR_LEN = 8;
                if (i6nb < ICMP6_HDR_LEN) continue;

                const uint8_t i6_type = i6buf[0];
                const uint8_t i6_code = i6buf[1];
                if (i6_type < 1 || i6_type > 4) continue;
                if (!target_is_ipv6) continue;

                IcmpPeer replier6;
                if (rp6.src_family == AF_INET6) replier6 = IcmpPeer::from_v6_bytes(rp6.src_addr);

                if (i6nb < ICMP6_HDR_LEN + static_cast<int>(sizeof(struct ip6_hdr)) + 8) continue;

                const struct ip6_hdr* inner6 =
                    reinterpret_cast<const struct ip6_hdr*>(i6buf + ICMP6_HDR_LEN);
                if ((inner6->ip6_vfc >> 4) != 6) continue;
                if (std::memcmp(&inner6->ip6_dst, &dest6.sin6_addr,
                                sizeof(struct in6_addr)) != 0) continue;
                if (kStrictQuotedSource && src_ip6 &&
                    std::memcmp(&inner6->ip6_src, src_ip6, sizeof(struct in6_addr)) != 0) continue;

                size_t l4_off = 0;
                if (!icmp6_locate_l4(i6buf + ICMP6_HDR_LEN, static_cast<size_t>(i6nb - ICMP6_HDR_LEN),
                                     static_cast<uint8_t>(udp_scan ? IPPROTO_UDP : IPPROTO_TCP),
                                     l4_off)) continue;

                const uint8_t*  t6             = i6buf + ICMP6_HDR_LEN + l4_off;
                const uint16_t  inner6_src_port = icmp_be16(t6);
                const uint16_t  blocked6_port   = icmp_be16(t6 + 2);
                const uint32_t  inner6_seq      = icmp_be32(t6 + 4);

                if (blocked6_port == 0) continue;

                const int32_t b6idx = port_to_idx[blocked6_port];
                if (b6idx < 0) {
                    if (debug_demux) {
                        demux_counts.unknown_port++;
                        demux_log("DROP unknown-port (icmpv6)", blocked6_port,
                                   "not part of this scan, icmpv6_code=" +
                                   std::to_string(i6_code),
                                   inner6_src_port, 0, -1, 0, true);
                    }
                    continue;
                }
                PortState& state6 = port_states_arr[b6idx];
                if (!state6.accepts_src_port(inner6_src_port)) {
                    if (debug_demux) {
                        demux_counts.bad_src_port++;
                        demux_log("DROP bad-src-port (icmpv6)", blocked6_port,
                                   "embedded src_port=" + std::to_string(inner6_src_port) +
                                   " was never used to probe this port, icmpv6_code=" +
                                   std::to_string(i6_code),
                                   inner6_src_port, 0,
                                   state6.attempt_for_src_port(inner6_src_port), 0, true);
                    }
                    continue;
                }
                if (!udp_scan && inner6_seq != state6.seq) {
                    if (debug_demux) {
                        demux_counts.bad_token++;
                        demux_log("DROP bad-token (icmpv6)", blocked6_port,
                                   "embedded seq=" + std::to_string(inner6_seq) +
                                   " expected=" + std::to_string(state6.seq) +
                                   " (spoofed or stale ICMPv6), icmpv6_code=" +
                                   std::to_string(i6_code),
                                   inner6_src_port, 0,
                                   state6.attempt_for_src_port(inner6_src_port), 0, true);
                    }
                    continue;
                }
                if (udp_flowtok && (ntohl(inner6->ip6_flow) & 0xFFFFFu) !=
                                       udp_flow_for(blocked6_port, inner6_src_port)) {
                    if (debug_demux) {
                        demux_counts.bad_token++;
                        demux_log("DROP bad-token (icmpv6)", blocked6_port,
                                   "embedded flow label does not match our UDP probe token"
                                   " (spoofed, stale or rewritten ICMPv6), icmpv6_code=" +
                                   std::to_string(i6_code),
                                   inner6_src_port, 0,
                                   state6.attempt_for_src_port(inner6_src_port), 0, true);
                    }
                    continue;
                }
                if (udp_scan && !udp_flowtok && !opts.packet_length_config.enabled) {
                    const uint32_t exp_ulen6 = 8u + (udp_user_payload
                        ? probe_payload_len
                        : static_cast<uint32_t>(udp_probe_payload_size(blocked6_port)));
                    if (icmp_be16(t6 + 4) != exp_ulen6) {
                        if (debug_demux) {
                            demux_counts.bad_token++;
                            demux_log("DROP bad-udp-len (icmpv6)", blocked6_port,
                                       "quoted UDP length does not match our probe (spoofed or stale ICMPv6)",
                                       inner6_src_port, 0,
                                       state6.attempt_for_src_port(inner6_src_port), 0, true);
                        }
                        continue;
                    }
                }

                if (i6_type == 1 && i6_code == 0) {
                    emit_icmp_fatal("[ICMPv6 FATAL] Type 1 Code 0: No Route to Destination from " +
                                    replier6.str() + " — aborting scan of " +
                                    std::string(dest_ip) + "\n");
                    dl_credit_unsent();
                    shutdown_sender_thread();
                    return result;
                }

                if (i6_type == 2) {
                    const uint32_t pmtu = icmp_be32(i6buf + 4);
                    std::string pm = "Packet Too Big (ICMPv6 type 2 code 0)";
                    if (pmtu != 0) pm += ", next-hop MTU " + std::to_string(pmtu);
                    add_icmp_warning(IcmpFilterReason::FragNeeded, std::move(pm), replier6);
                    continue;
                }

                if (i6_type == 3) {
                    if (i6_code == 0 || i6_code == 1) {
                        add_icmp_warning(
                            i6_code == 0 ? IcmpFilterReason::TtlExpired : IcmpFilterReason::FragReassemblyTimeout,
                            i6_code == 0 ? std::string("Hop Limit Exceeded in Transit (ICMPv6 type 3 code 0)")
                                         : std::string("Fragment Reassembly Time Exceeded (ICMPv6 type 3 code 1)"),
                            replier6);
                    }
                    continue;
                }

                if (i6_type == 4) {
                    add_icmp_warning(
                        IcmpFilterReason::ParamProblem,
                        "IPv6 Parameter Problem at offset " + std::to_string(icmp_be32(i6buf + 4)) +
                            " (ICMPv6 type 4 code " + std::to_string(static_cast<unsigned>(i6_code)) + ")",
                        replier6);
                    continue;
                }

                if (i6_code != 1 && i6_code != 2 && i6_code != 3 && i6_code != 4 &&
                    i6_code != 5 && i6_code != 6) continue;

                if (udp_scan && i6_code == 4 && replier6.matches_v6(dest6.sin6_addr)) {
                    if (debug_demux) {
                        demux_counts.matched++;
                        demux_log("MATCH (icmpv6-port-unreach)", blocked6_port,
                                  "idx=" + std::to_string(b6idx) + " attempt=" +
                                  std::to_string(state6.attempt_for_src_port(inner6_src_port)),
                                  inner6_src_port, 0, state6.attempt_for_src_port(inner6_src_port), 0, true);
                    }
                    if (want_full_details) {
                        PacketDetails d{};
                        d.is_udp = true; d.is_icmp_reply = true;
                        d.icmp_type = i6_type; d.icmp_code = i6_code;
                        d.port = blocked6_port; d.src_port = blocked6_port; d.dst_port = inner6_src_port;
                        d.src_ip = dest_ip;
                        d.raw_packet.assign(rp6.data, rp6.data + rp6.len);
                        d.retry_index = state6.attempt_for_src_port(inner6_src_port);
                        d.sent_ttl = custom_ttl;
                        result.packet_details[blocked6_port] = std::move(d);
                    }
                    udp_resolve(b6idx, blocked6_port, inner6_src_port, false, rp6.kernel_rx_us, i6_type, i6_code, replier6);
                    continue;
                }

                const bool admin_code6  = (i6_code == 1 || i6_code == 5 || i6_code == 6);
                const bool token_bound6 = udp_scan ? udp_flowtok : use_token;
                const bool resolve_now6 = kResolveAdminIcmpImmediately && admin_code6 && token_bound6;
                if (!resolve_now6 && !skip_retries &&
                    !global_rtt_tracker.should_mark_filtered(state6.retry_count,
                                                             port_retry_cap(blocked6_port))) continue;
                if (state6.reported_state != PortState::PortReportedState::None) continue;

                if (debug_demux) {
                    demux_counts.matched++;
                    int icmp6_matched_attempt = state6.attempt_for_src_port(inner6_src_port);
                    demux_log("MATCH (icmpv6-filtered)", blocked6_port,
                               "idx=" + std::to_string(b6idx) +
                               " attempt=" + std::to_string(icmp6_matched_attempt) +
                               " icmpv6_code=" + std::to_string(i6_code),
                               inner6_src_port, 0, icmp6_matched_attempt, 0, true);
                }
                {
                    bool expected6 = false;
                    if (replied_this_attempt[b6idx].compare_exchange_strong(expected6, true,
                            std::memory_order_acq_rel)) {
                        g_confirmed_reply_count.fetch_add(1, std::memory_order_relaxed);
                    }
                }

                IcmpFilterReason reason6   = IcmpFilterReason::None;
                const char*      code6_str = "";
                switch (i6_code) {
                    case 1:
                        reason6   = IcmpFilterReason::CommAdminProhibited;
                        code6_str = "ICMPv6 type 1 code 1: comm-admin-prohibited"
                                    " (ip6tables REJECT / firewall policy)";
                        break;
                    case 2:
                        reason6   = IcmpFilterReason::BeyondScope;
                        code6_str = "ICMPv6 type 1 code 2: beyond scope of source address";
                        break;
                    case 3:
                        reason6   = IcmpFilterReason::AddrUnreachable;
                        code6_str = "ICMPv6 type 1 code 3: address unreachable";
                        break;
                    case 4:
                        reason6   = IcmpFilterReason::PortUnreachable;
                        code6_str = "ICMPv6 type 1 code 4: port unreachable"
                                    " (ip6tables REJECT / nothing listening)";
                        break;
                    case 5:
                        reason6   = IcmpFilterReason::HostAdminProhibited;
                        code6_str = "ICMPv6 type 1 code 5: source address failed"
                                    " ingress/egress policy";
                        break;
                    case 6:
                        reason6   = IcmpFilterReason::NetAdminProhibited;
                        code6_str = "ICMPv6 type 1 code 6: reject route to destination"
                                    " (ACL/router policy blocks subnet)";
                        break;
                    default: break;
                }

                result.filtered_ports.push_back(blocked6_port);
                result.icmp_filter_reasons[blocked6_port] = { reason6, replier6, i6_type, i6_code };
                state6.reported_state         = PortState::PortReportedState::Filtered;
                state6.final_state_determined = true;
                port_final[b6idx].store(true, std::memory_order_release);
                active_count.fetch_sub(1, std::memory_order_relaxed);
                retry_budget.active_ports.fetch_sub(1, std::memory_order_relaxed);
                tx_ts_table[b6idx].store(0, std::memory_order_release);
                probe_outstanding[b6idx].store(false, std::memory_order_release);
                if (state6.counted_in_retry) {
                    state6.counted_in_retry = false;
                    ports_in_retry.fetch_sub(1, std::memory_order_relaxed);
                    retry_budget.ports_in_retry.fetch_sub(1, std::memory_order_relaxed);
                }
                strack_log(blocked6_port, StrackFinalState::Filtered,
                           state6.attempt_for_src_port(inner6_src_port), inner6_src_port,
                           state6.rtt_measured ? state6.ewma_rtt : -1.0, true, state6);

                if (print_individual_closed_filtered) {
                    if (tl_port_output_buf) {
                        *tl_port_output_buf +=
                            std::string("│   ├─ 🔴 Port ") +
                            std::to_string(blocked6_port) +
                            std::string(l4_suffix()) + "  filtered  [" + code6_str + "]\n";
                    }
                }
            }
        }
        } while (got == 2048 && !terminate_flag &&
                 active_count.load(std::memory_order_relaxed) > 0 &&
                 (std::chrono::steady_clock::now() - drain_t0) < DRAIN_BUDGET);
        if (got == 2048 && (std::chrono::steady_clock::now() - drain_t0) >= DRAIN_BUDGET)
            ++drain_budget_hits;

        {
            auto now = std::chrono::steady_clock::now();
            constexpr auto JITTER_DRAIN_COALESCE = std::chrono::milliseconds(3);
            bool drain_gate_open = !jitter_config.enabled || now >= next_jitter_drain_time;
            if (jitter_config.enabled && drain_gate_open)
                next_jitter_drain_time = now + JITTER_DRAIN_COALESCE;
                
            std::vector<PacketTask> ready_batch;
            ready_batch.reserve(64);

            while (drain_gate_open && !deadline_heap.empty() &&
                   deadline_heap.top().deadline <= now) {

                HeapEntry entry = deadline_heap.top();
                deadline_heap.pop();

                if (entry.is_sentinel) {
                    for (uint16_t pending_port : gate_pending_ports) {
                        deadline_heap.push({now, pending_port});
                    }
                    gate_pending_ports.clear();
                    continue;
                }

                uint16_t port = entry.port;

                int32_t pidx = port_to_idx[port];
                if (pidx < 0) continue;
                if (port_final[pidx].load(std::memory_order_acquire)) continue;

                PortState& state = port_states_arr[pidx];
                if (state.connection_established) continue;

                if (state.initial_send_deferred) {
                    if (dl_on && !state.dl_slot_ready) {
                        dl_feed();
                        uint64_t slot_gap_us = 0;
                        const auto slot = dl_pacer.reserve(now, &slot_gap_us);
                        ++dl_reserved_n;
                        auto fire = slot;
                        if (jitter_config.enabled) {
                            const uint64_t jcap = slot_gap_us / 2;          
                            const uint64_t joff = jitter_config.random_mode
                                ? (jcap ? static_cast<uint64_t>(rng()) % (jcap + 1) : 0)
                                : std::min<uint64_t>(jitter_config.delay_us, jcap);
                            fire = slot + std::chrono::microseconds(joff);
                        }
                        if (fire > now) {
                            state.dl_slot_ready = true;
                            deadline_heap.push({fire, port});
                            continue;
                        }
                    }
                    state.initial_send_deferred = false;
                    state.sent_tsval = generate_tcp_tsval() + state.tsval_offset;
                    state.syn_sent_time = now;  
                    state.start_time    = now;

                    sockaddr_in single_dest = dest;
                    single_dest.sin_port = htons(port);
                    sockaddr_in6 single_dest6 = dest6;
                    single_dest6.sin6_port = htons(port);
                    uint8_t tcp_flags = PacketTask::get_flags_for_scan_type(scan_type);

                    if (target_is_ipv6) {
                        ready_batch.push_back(PacketTask(
                            single_dest6, state.src_port, state.seq, (use_token && probe_has_ack) ? state.seq : 0u, tcp_flags,
                            std::string(), state.syn_sent_time, state.sent_tsval, scan_type,
                            state.sent_tsval, 0, true, window_scale, mss_value, timestamp_val,
                            timestamp_ecr_custom, nops_count, sack_permitted, custom_data,
                            data_length, use_custom_data, generate_random_data, use_badsum,
                            custom_badsum_value, use_partial_badsum, partial_badsum_type,
                            use_tfo_cookie, tfo_cookie_as_hex, tfo_cookie_random,
                            tfo_cookie_str, tfo_cookie_num, tfo_cookie_length
                        ));
                    } else {
                    ready_batch.push_back(PacketTask(
                        single_dest, state.src_port,state.seq, (use_token && probe_has_ack) ? state.seq : 0u, tcp_flags,
                        std::string(), state.syn_sent_time, state.sent_tsval, scan_type,
                        state.sent_tsval, 0, true, window_scale, mss_value, timestamp_val,
                        timestamp_ecr_custom, nops_count, sack_permitted, custom_data,
                        data_length, use_custom_data, generate_random_data, use_badsum,
                        custom_badsum_value, use_partial_badsum, partial_badsum_type,
                        use_tfo_cookie, tfo_cookie_as_hex, tfo_cookie_random,
                        tfo_cookie_str, tfo_cookie_num, tfo_cookie_length
                    ));
                    }
                    ready_batch.back().bw_prepaid = true;
                    if (udp_idtok || udp_flowtok) {
                        ready_batch.back().ip_id_token     = udp_ip_id_for(port, state.src_port);
                        ready_batch.back().has_ip_id_token = true;
                    }
                    if (udp_scan) retry_budget.udp_probes_sent.fetch_add(1, std::memory_order_relaxed);

                    deadline_heap.push({now + std::chrono::milliseconds(state.timeout_ms), port});
                    continue; 
                }

                if (state.retry_send_deferred) {
                    state.retry_send_deferred = false;
                    state.sent_tsval = generate_tcp_tsval() + state.tsval_offset;
                    state.syn_sent_time = now;
                    tx_ts_table[pidx].store(0, std::memory_order_release);
                    tx_ts_precise[pidx].store(false, std::memory_order_release);
                    real_tx_ts_us[pidx].store(0, std::memory_order_release);
                    replied_this_attempt[pidx].store(false, std::memory_order_release);
                    probe_outstanding[pidx].store(false, std::memory_order_release);
                    port_generation[pidx].fetch_add(1, std::memory_order_relaxed);
                    sockaddr_in single_dest = dest;
                    single_dest.sin_port = htons(port);
                    sockaddr_in6 single_dest6 = dest6;
                    single_dest6.sin6_port = htons(port);
                    uint8_t tcp_flags = PacketTask::get_flags_for_scan_type(scan_type);

                    if (target_is_ipv6) {
                        ready_batch.push_back(PacketTask(
                            single_dest6, state.src_port,state.seq, (use_token && probe_has_ack) ? state.seq : 0u, tcp_flags,
                            std::string(), state.syn_sent_time, state.sent_tsval, scan_type,
                            state.sent_tsval, 0, true, window_scale, mss_value, timestamp_val,
                            timestamp_ecr_custom, nops_count, sack_permitted, custom_data,
                            data_length, use_custom_data, generate_random_data, use_badsum,
                            custom_badsum_value, use_partial_badsum, partial_badsum_type,
                            use_tfo_cookie, tfo_cookie_as_hex, tfo_cookie_random,
                            tfo_cookie_str, tfo_cookie_num, tfo_cookie_length
                        ));
                    } else {
                    ready_batch.push_back(PacketTask(
                        single_dest, state.src_port,state.seq, (use_token && probe_has_ack) ? state.seq : 0u, tcp_flags,
                        std::string(), state.syn_sent_time, state.sent_tsval, scan_type,
                        state.sent_tsval, 0, true, window_scale, mss_value, timestamp_val,
                        timestamp_ecr_custom, nops_count, sack_permitted, custom_data,
                        data_length, use_custom_data, generate_random_data, use_badsum,
                        custom_badsum_value, use_partial_badsum, partial_badsum_type,
                        use_tfo_cookie, tfo_cookie_as_hex, tfo_cookie_random,
                        tfo_cookie_str, tfo_cookie_num, tfo_cookie_length
                    ));
                    }
                    ready_batch.back().bw_prepaid = true;
                    if (udp_idtok || udp_flowtok) {
                        ready_batch.back().ip_id_token     = udp_ip_id_for(port, state.src_port);
                        ready_batch.back().has_ip_id_token = true;
                    }
                    if (rate_config.enabled) rs.rate_window_sent++;

                    int next_to = global_rtt_tracker.get_timeout_for_retry(state.retry_count);
                    next_to = std::max(MIN_TIMEOUT_MS, std::min(next_to, MAX_TIMEOUT_MS));
                    deadline_heap.push({now + std::chrono::milliseconds(next_to), port});

                } else if (!skip_retries && !global_rtt_tracker.should_mark_filtered(state.retry_count, port_retry_cap(port))
                           && dl_retry_stage_fits(state.retry_count + 1)) {

                    {
                        uint64_t real_us = real_tx_ts_us[pidx].load(std::memory_order_acquire);
                        int chk_timeout_ms = global_rtt_tracker.get_timeout_for_retry(state.retry_count);
                        chk_timeout_ms = std::max(MIN_TIMEOUT_MS, std::min(chk_timeout_ms, MAX_TIMEOUT_MS));
                        if (real_us == 0) {
                            const auto unsent_for    = now - state.syn_sent_time;
                            const auto give_up_after = std::chrono::milliseconds(
                                std::max(2000, chk_timeout_ms * 2));
                            if (unsent_for < give_up_after) {
                                deadline_heap.push({now + std::chrono::milliseconds(5), port});
                                continue;
                            }
                        }
                        auto real_tx_tp = std::chrono::steady_clock::time_point(
                            std::chrono::microseconds(static_cast<int64_t>(real_us)));
                        auto real_deadline = real_tx_tp + std::chrono::milliseconds(chk_timeout_ms);
                        if (real_deadline > now) {
                            deadline_heap.push({real_deadline, port});
                            continue;
                        }
                    }

                    if (state.retry_count == 0 &&
                        !global_rtt_tracker.has_measurement.load(std::memory_order_relaxed) &&
                        now < phase1_deadline) {
                        if (!phase1_sentinel_armed) {
                            phase1_sentinel_armed = true;
                            deadline_heap.push(HeapEntry{phase1_deadline, 0, true});
                        }
                        gate_pending_ports.push_back(port);
                        continue;
                    }
                    if (rate_config.enabled && rate_config.dynamic_mode &&
                        now >= rs.rate_window_start +
                               std::chrono::microseconds(rate_config.window_us)) {
                        rate_reset_window();
                    }
                    if (rate_config.enabled &&
                        rs.rate_window_sent >= rs.rate_window_target) {
                        auto window_end = rs.rate_window_start +
                            std::chrono::microseconds(rate_config.window_us);
                        if (window_end > now) {
                            deadline_heap.push({window_end, port});
                            continue; 
                        }
                        rate_reset_window();
                    }

                    state.retry_count++;
                    state.start_time    = now;
                    state.syn_sent_time = now;
                    state.sent_tsval    = generate_tcp_tsval() + state.tsval_offset;
                    state.retries_cap = port_retry_cap(port);
                    if (state.retry_count < 6 && sport_range_cfg.stage_is_range[state.retry_count]) {
                        state.src_port = pick_unique_ephemeral_port(rng,
                            sport_range_cfg.stage_min[state.retry_count],
                            sport_range_cfg.stage_max[state.retry_count],
                            state);
                    } else if (state.retry_count < 6 && gsport_cfg.stage_is_set[state.retry_count]) {
                        state.src_port = gsport_cfg.stage_port[state.retry_count];
                    } else {
                        state.src_port = pick_unique_ephemeral_port(rng, 32768, 60999, state);
                    }
                    state.record_src_port(state.src_port, state.retry_count);
                    size_t pir;
                    const bool udp_not_loss = udp_scan &&
                        (udp_expected_silent(port) ||
                         retry_budget.udp_icmp_throttled.load(std::memory_order_relaxed));
                    if (state.retry_count == 1 && !udp_not_loss) {
                        pir = ports_in_retry.fetch_add(1, std::memory_order_relaxed) + 1;
                        retry_budget.ports_in_retry.fetch_add(1, std::memory_order_relaxed);
                        state.counted_in_retry = true;
                    } else {
                        pir = ports_in_retry.load(std::memory_order_relaxed);
                    }
		    uint64_t timeout_us = static_cast<uint64_t>(
		        global_rtt_tracker.get_timeout_for_retry(state.retry_count)) * 1000ULL;
		    size_t global_active = retry_budget.active_ports.load(std::memory_order_relaxed);
                    double filtered_ratio = static_cast<double>(retry_budget.ports_in_retry.load(std::memory_order_relaxed)) /
		        static_cast<double>(global_active > 0 ? global_active : 1);

		    filtered_ratio = std::min(filtered_ratio, 1.0);
		    if (retry_budget.rescued_replies.load(std::memory_order_relaxed) == 0)
		        filtered_ratio = 0.0;
		    retry_budget.update_congestion(filtered_ratio);

		    const uint64_t MIN_DELAY_US = g_cong_tune.retry_delay_min_us;
		    const uint64_t MAX_DELAY_US = g_cong_tune.retry_delay_max_us;
		    uint64_t rtt_floor_us = timeout_us / std::max<uint32_t>(1, g_cong_tune.rtt_floor_div);
		    uint64_t min_delay_us = std::max(MIN_DELAY_US, rtt_floor_us);
		    min_delay_us = std::min(min_delay_us, MAX_DELAY_US);   

		    double   ratio_curved = cong_curve(filtered_ratio);
		    uint64_t delay_us = min_delay_us +
		        static_cast<uint64_t>(ratio_curved * (MAX_DELAY_US - min_delay_us));
                        const uint64_t max_delay_us = MAX_DELAY_US;
		    
                    state.retry_send_deferred = true;
                    if (pir <= 20) {
                        next_retry_dispatch_time = std::min(
                            next_retry_dispatch_time, now + std::chrono::milliseconds(20));
                    }

                    auto desired_time        = now + std::chrono::microseconds(delay_us);
                    auto staggered_time      = std::max(next_retry_dispatch_time, desired_time);
                    auto watermark_cap       = now + std::chrono::microseconds(max_delay_us);
                    auto dispatch_time       = std::min(staggered_time, watermark_cap);
                    next_retry_dispatch_time = dispatch_time;
                    auto send_time           = dispatch_time;
                    if (bandwidth_config.enabled)
                        send_time = std::max(send_time, bws.reserve(bw_est_for(port), dispatch_time));
                    deadline_heap.push({send_time, port});

                } else {
                   if (state.reported_state == PortState::PortReportedState::None) {
                        if (udp_scan) {
                            result.open_filtered_ports.push_back(port);
                            state.reported_state = PortState::PortReportedState::OpenFiltered;
                            demux_log("UDP confused", port,
                                      retry_budget.udp_icmp_throttled.load(std::memory_order_relaxed)
                                          ? std::string("no reply")
                                          : std::string("no UDP reply and no ICMP port-unreachable after ") +
                                            std::to_string(state.retry_count + 1) + " probe(s)",
                                      state.src_port, 0, state.retry_count, 0, false);
                        } else {
                            result.filtered_ports.push_back(port);
                            state.reported_state = PortState::PortReportedState::Filtered;
                        }
                        strack_log(port, StrackFinalState::Filtered, -1, 0, -1.0, false,state);
                    }
                    state.final_state_determined = true;
                    port_final[pidx].store(true, std::memory_order_release);
                    active_count.fetch_sub(1, std::memory_order_relaxed);
                    retry_budget.active_ports.fetch_sub(1, std::memory_order_relaxed);   
                    if (state.counted_in_retry) {
                        state.counted_in_retry = false;
                        ports_in_retry.fetch_sub(1, std::memory_order_relaxed);
                        retry_budget.ports_in_retry.fetch_sub(1, std::memory_order_relaxed);  
                    }
                }
            }
            if (!ready_batch.empty()) {
                packet_queue.enqueue_bulk(
                    std::make_move_iterator(ready_batch.begin()), ready_batch.size());
            }
        }

    }

    {
        PacketTask poison_pill;
        poison_pill.is_poison = true;
        packet_queue.enqueue(std::move(poison_pill));
    }
    if (sender_thread.joinable()) {
        sender_thread.join();
    }
     for (int port : ports) {
        if (port <= 0 || port > 65535) continue;
        int32_t fidx = port_to_idx[static_cast<uint16_t>(port)];
        if (fidx < 0) continue;
        PortState& state = port_states_arr[fidx];

        if (state.rtt_measured) {
            result.rtt_debug_entries.push_back({port, static_cast<double>(state.ewma_rtt)});
        }
    }
    result.learned_rtt_ms = global_rtt_tracker.has_measurement.load()
                    ? global_rtt_tracker.current_rtt_ms.load()
                    : 0;

    for (int spin = 0; spin < 5 && g_send; ++spin) {
        if (g_send->errq_ring_v4_valid)
            drain_tx_errqueue(send_sock, &g_send->errq_ring_v4, g_send->errq_v4_mtx,
                               g_send->errq_v4_pending,
                               g_send->errq_v4_cmsg_buf, sizeof(g_send->errq_v4_cmsg_buf[0]),
                               g_send->errq_v4_data_buf, sizeof(g_send->errq_v4_data_buf[0]),
                               g_send->errq_v4_iov, g_send->errq_v4_msg, g_send->errq_v4_addr,
                               tx_seq_map_mutex, id_to_pidx_v4, tx_ts_table, tx_ts_precise, port_generation, confirmed_tx_count);
        if (sock6 >= 0 && g_send->errq_ring_v6_valid)
            drain_tx_errqueue(sock6, &g_send->errq_ring_v6, g_send->errq_v6_mtx,
                               g_send->errq_v6_pending,
                               g_send->errq_v6_cmsg_buf, sizeof(g_send->errq_v6_cmsg_buf[0]),
                               g_send->errq_v6_data_buf, sizeof(g_send->errq_v6_data_buf[0]),
                               g_send->errq_v6_iov, g_send->errq_v6_msg, g_send->errq_v6_addr,
                               tx_seq_map_mutex, id_to_pidx_v6, tx_ts_table, tx_ts_precise, port_generation, confirmed_tx_count);
            std::this_thread::sleep_for(std::chrono::microseconds(200));
    }
    result.packets_sent = local_packets_sent.load(std::memory_order_relaxed);
    if (debug_send) {
        std::lock_guard<std::mutex> lk(tx_seq_map_mutex);
        std::cerr << "[DBG-FLUSH] unresolved v4=" << id_to_pidx_v4.size()
                  << " v6=" << id_to_pidx_v6.size() << "\n";
    }
    result.loss_buffer_pool   = txloss.buffer_pool.load(std::memory_order_relaxed);
    result.loss_build_fail    = txloss.build_fail.load(std::memory_order_relaxed);
    result.loss_kernel_reject = txloss.kernel_reject.load(std::memory_order_relaxed);
    result.loss_drain_timeout = txloss.drain_timeout.load(std::memory_order_relaxed);
    result.loss_no_socket     = txloss.no_socket.load(std::memory_order_relaxed);
    result.loss_aborted       = txloss.aborted.load(std::memory_order_relaxed);
    if (g_recv) {
        auto rx_delta = [](uint64_t now, uint64_t base) -> uint64_t {
            return now > base ? now - base : 0;
        };
        result.rx_kernel_ovfl  = rx_delta(g_recv->rx_kernel_ovfl_v4.load(std::memory_order_relaxed),    rx_ovfl_v4_base)
                                + rx_delta(g_recv->rx_kernel_ovfl_v6.load(std::memory_order_relaxed),    rx_ovfl_v6_base)
                                + rx_delta(g_recv->rx_kernel_ovfl_icmp.load(std::memory_order_relaxed),  rx_ovfl_icmp_base)
                                + rx_delta(g_recv->rx_kernel_ovfl_icmp6.load(std::memory_order_relaxed), rx_ovfl_icmp6_base);
        result.rx_cq_overflow  = rx_delta(g_recv->rx_cq_overflow.load(std::memory_order_relaxed),  rx_cqovf_base);
        result.rx_truncated    = rx_delta(g_recv->rx_truncated.load(std::memory_order_relaxed),    rx_trunc_base);
        result.rx_slot_starved = rx_delta(g_recv->rx_slot_starved.load(std::memory_order_relaxed), rx_starve_base);
        result.rx_queue_drop = rx_delta(g_recv->rx_queue_drop.load(std::memory_order_relaxed), rx_qdrop_base);
        result.rx_enqueued   = rx_delta(g_recv->rx_enqueued.load(std::memory_order_relaxed),   rx_enq_base);
        result.rx_ignored    = rx_delta(g_recv->rx_ignored.load(std::memory_order_relaxed),    rx_ign_base);
    }
    result.rx_drain_budget_hits = drain_budget_hits;
    result.rx_queue_hwm         = queue_hwm;
    if (debug_demux) {
        result.demux_counts += demux_counts;
        result.demux_debug_entries.insert(result.demux_debug_entries.end(),
            demux_entries.begin(), demux_entries.end());
    }
    if (debug_strack) {
        result.strack_counts += strack_counts;
        result.strack_entries.insert(result.strack_entries.end(),
            strack_entries.begin(), strack_entries.end());
    }

    return result;
}

void display_packet_details(const PacketDetails& d, bool debug_enabled) {
    if (!debug_enabled) return;

    auto yn = [](bool v) -> std::string {
        return v ? (color::green + "Yes" + color::reset)
                 : (color::red   + "No"  + color::reset);
    };
    auto set_notset = [](bool v) -> std::string {
        return v ? (color::green + "Set"     + color::reset)
                 : (color::red   + "Not Set" + color::reset);
    };
    auto hex16 = [](uint16_t v) -> std::string {
        std::ostringstream ss;
        ss << "0x" << std::hex << std::setw(4) << std::setfill('0') << v;
        return ss.str();
    };
    auto hex8 = [](uint8_t v) -> std::string {
        std::ostringstream ss;
        ss << "0x" << std::hex << std::setw(2) << std::setfill('0')
           << static_cast<unsigned>(v);
        return ss.str();
    };
    auto hex32 = [](uint32_t v) -> std::string {
        std::ostringstream ss;
        ss << "0x" << std::hex << std::setw(8) << std::setfill('0') << v;
        return ss.str();
    };

    auto tcp_flags_str = [](uint8_t flags) -> std::string {
        std::string s;
        if (flags & TH_FIN)  s += "FIN ";
        if (flags & TH_SYN)  s += "SYN ";
        if (flags & TH_RST)  s += "RST ";
        if (flags & TH_PUSH) s += "PSH ";
        if (flags & TH_ACK)  s += "ACK ";
        if (flags & TH_URG)  s += "URG ";
        if (flags & TH_ECE)  s += "ECE ";
        if (flags & TH_CWR)  s += "CWR ";
        if (s.empty()) s = "NONE";
        else if (!s.empty() && s.back() == ' ') s.pop_back();
        return s;
    };

    const bool syn_ack = ((d.tcp_flags & (TH_SYN | TH_ACK)) == (TH_SYN | TH_ACK));
    const bool rst_set = (d.tcp_flags & TH_RST) != 0;
    std::string state_text  = syn_ack && !rst_set ? "Open (SYN-ACK)"
                            : rst_set             ? "Closed (RST)"
                            :                       "Other TCP Response";
    std::string state_color = syn_ack && !rst_set ? color::green
                            : rst_set             ? color::red
                            :                       color::yellow;

    std::ostringstream oss;
    oss << "\n";
    oss << color::cyan << "╔══════════════════════════════════════════════════════\n";
    oss << color::cyan << "║ 📦 Packet Details for Port " << d.port << "/tcp"
              << color::reset << "\n";
    oss << color::cyan << "╚══════════════════════════════════════════════════════\n"
              << color::reset;

    oss << color::cyan << "🌐 Endpoints\n" << color::reset;
    oss << "Src IP:Port  : " << color::yellow << d.src_ip << ":" << d.src_port << color::reset << "\n";
    oss << "Dst IP:Port  : " << color::yellow << d.dst_ip << ":" << d.dst_port << color::reset << "\n";

    oss << color::cyan << "🔵 IP Header\n" << color::reset;
    oss << "IP ID        : " << color::yellow << d.ip_id         << color::reset << "\n";
    oss << "Total Length : " << color::yellow << d.ip_total_length << " B" << color::reset << "\n";
    oss << "Header Len   : " << color::yellow << static_cast<int>(d.ip_header_len) << " B" << color::reset << "\n";
    oss << "TTL          : " << color::yellow << static_cast<int>(d.ttl) << color::reset << "\n";
    oss << "Protocol     : " << color::yellow << static_cast<int>(d.ip_protocol) << color::reset << "\n";
    oss << "TOS          : " << color::yellow << hex8(d.ip_tos)  << color::reset << "\n";
    oss << "DF Flag      : " << set_notset(d.df_flag)            << "\n";
    oss << "MF Flag      : " << set_notset(d.ip_mf_flag)         << "\n";
    oss << "Frag Offset  : " << color::yellow << (d.ip_frag_off_raw & 0x1FFF) << color::reset << "\n";
    oss << "Checksum     : " << color::yellow << hex16(d.ip_checksum) << color::reset
              << "  valid=" << yn(d.ip_checksum_valid) << "\n";
    oss << "Hop Distance : " << color::yellow << d.hop_distance_est << " hops" << color::reset << "\n";

    oss << color::cyan << "🟢 TCP Header\n" << color::reset;
    oss << "Src Port     : " << color::yellow << d.src_port      << color::reset << "\n";
    oss << "Flags        : " << color::yellow << tcp_flags_str(d.tcp_flags)
              << " (" << hex8(d.tcp_flags) << ")" << color::reset << "\n";
    oss << "Seq Num      : " << color::yellow << d.seq_num       << color::reset << "\n";
    oss << "Ack Num      : " << color::yellow << d.ack_num       << color::reset << "\n";
    oss << "Window       : " << color::yellow << d.window_size   << color::reset << "\n";
    oss << "Header Len   : " << color::yellow << static_cast<int>(d.tcp_header_len) << " B" << color::reset << "\n";
    oss << "Data Offset  : " << color::yellow << static_cast<int>(d.tcp_data_offset) << color::reset << "\n";
    oss << "URG Ptr      : " << color::yellow << d.tcp_urg_ptr   << color::reset << "\n";
    oss << "Checksum     : " << color::yellow << hex16(d.checksum) << color::reset
              << "  valid=" << yn(d.tcp_checksum_valid) << "\n";

    oss << color::cyan << "⚙️  TCP Options\n" << color::reset;
    oss << "Layout       : " << color::yellow
              << (d.tcp_option_layout.empty() ? "(none)" : d.tcp_option_layout)
              << color::reset << "\n";
    oss << "MSS          : "
              << (d.has_mss ? color::yellow + std::to_string(d.mss_value) + color::reset
                            : color::dim + std::string("N/A") + color::reset) << "\n";
    oss << "Window Scale : "
              << (d.has_window_scale
                    ? color::yellow + std::to_string(static_cast<int>(d.window_scale)) + color::reset
                    : color::dim + std::string("N/A") + color::reset) << "\n";
    oss << "SACK-OK      : " << yn(d.sack_permitted) << "\n";
    oss << "SACK Blocks  : " << yn(d.has_sack_blocks);
    if (d.has_sack_blocks && !d.sack_blocks.empty()) {
        oss << "  [";
        for (size_t i = 0; i < d.sack_blocks.size(); ++i) {
            oss << d.sack_blocks[i].first << "-" << d.sack_blocks[i].second;
            if (i + 1 < d.sack_blocks.size()) oss << ", ";
        }
        oss << "]";
    }
    oss << "\n";
    oss << "Timestamp    : " << yn(d.has_timestamp)
              << "  TSval=" << color::yellow << d.tsval << color::reset
              << "  TSecr=" << color::yellow << d.tsecr << color::reset << "\n";
    oss << "TFO          : " << yn(d.has_tfo)
              << (d.has_tfo ? ("  data=" + color::yellow + d.tfo_data + color::reset) : "") << "\n";
    oss << "NOPs         : " << yn(d.has_nops) << "  count=" << d.nop_count << "\n";
    oss << "EOL          : " << yn(d.has_eol)
              << (d.has_eol ? "  offset=" + std::to_string(d.eol_offset) : "") << "\n";
    oss << "Unknown Opts : " << yn(d.has_unknown_options);
    if (d.has_unknown_options) {
        oss << "  kinds=[";
        for (size_t i = 0; i < d.unknown_option_kinds.size(); ++i) {
            oss << static_cast<int>(d.unknown_option_kinds[i]);
            if (i + 1 < d.unknown_option_kinds.size()) oss << ",";
        }
        oss << "]";
    }
    oss << "\n";

    oss << color::cyan << "📄 Payload\n" << color::reset;
    oss << "Length       : " << color::yellow << d.payload_len << " B" << color::reset << "\n";
    oss << "Has Payload  : " << yn(d.has_payload) << "\n";
    oss << "Preview      : ";
    if (d.payload.empty()) {
        oss << color::dim << "(empty)" << color::reset;
    } else {
        oss << color::yellow << d.payload.substr(0, 64)
                  << (d.payload.size() > 64 ? "..." : "") << color::reset;
    }
    oss << "\n";
    oss << "Raw Hex (first 16 B): ";
    {
        size_t show = std::min(d.tcp_payload_raw.size(), size_t(16));
        for (size_t i = 0; i < show; ++i) {
            oss << color::yellow;
            char hx[3]; std::snprintf(hx, sizeof(hx), "%02X", d.tcp_payload_raw[i]);
            oss << hx << (i+1 < show ? " " : "") << color::reset;
        }
        if (d.tcp_payload_raw.size() > 16) oss << " ...";
        oss << "\n";
    }

    oss << color::cyan << "⏱️  Timing\n" << color::reset;
    oss << "Capture Epoch   : " << color::yellow << d.capture_epoch_us << " µs" << color::reset << "\n";
    oss << "Kernel RX TS    : " << color::yellow << d.kernel_rx_ts_us  << " µs" << color::reset << "\n";
    oss << "User RX TS      : " << color::yellow << d.user_rx_ts_us    << " µs" << color::reset << "\n";
    oss << "TX TS           : " << color::yellow << d.tx_ts_us         << " µs" << color::reset << "\n";
    oss << "RTT             : " << color::yellow << std::fixed << std::setprecision(3) << d.rtt_ms   << " ms" << color::reset << "\n";
    oss << "RTT EWMA        : " << color::yellow << std::fixed << std::setprecision(3) << d.rtt_ewma_ms << " ms" << color::reset << "\n";
    oss << "RTT Jitter      : " << color::yellow << std::fixed << std::setprecision(3) << d.rtt_jitter_ms << " ms" << color::reset << "\n";
    oss << "RTT Outlier     : " << yn(d.rtt_outlier) << "\n";
    oss << "TTL Outlier     : " << yn(d.ttl_outlier) << "\n";

    oss << color::cyan << "🔬 Sent Probe\n" << color::reset;
    oss << "Retry Index  : " << color::yellow << d.retry_index << color::reset << "\n";
    oss << "Flags        : " << color::yellow << tcp_flags_str(d.sent_flags)
              << " (" << hex8(d.sent_flags) << ")" << color::reset << "\n";
    oss << "TTL          : " << color::yellow << static_cast<int>(d.sent_ttl) << color::reset << "\n";
    oss << "Window Scale : " << color::yellow << static_cast<int>(d.sent_ws)  << color::reset << "\n";
    oss << "TSval        : " << color::yellow << d.sent_tsval       << color::reset << "\n";
    oss << "MSS          : " << color::yellow << d.sent_mss         << color::reset << "\n";
    oss << "Seq          : " << color::yellow << d.sent_seq         << color::reset << "\n";
    oss << "Ack          : " << color::yellow << d.sent_ack         << color::reset << "\n";
    oss << "Window Size  : " << color::yellow << d.sent_window_size << color::reset << "\n";
    oss << "DSCP         : " << color::yellow << static_cast<int>(d.sent_dscp)   << color::reset << "\n";
    oss << "IP TOS       : " << color::yellow << hex8(d.sent_ip_tos) << color::reset << "\n";
    oss << "DF           : " << yn(d.sent_df)           << "\n";
    oss << "SACK-OK      : " << yn(d.sent_sack_permitted) << "\n";

    oss << color::cyan << "🏷️  Classification\n" << color::reset;
    oss << "Flow Hash    : " << color::yellow << hex32(d.flow_hash) << color::reset << "\n";
    oss << "Probe ID     : " << color::yellow << d.probe_id         << color::reset << "\n";
    oss << "Resp Index   : " << color::yellow << d.response_index   << color::reset << "\n";
    oss << "Duplicate    : " << yn(d.duplicate_response)           << "\n";
    oss << "Retransmit?  : " << yn(d.retransmission_suspect)       << "\n";
    oss << "Reason       : " << color::yellow
              << (d.classification_reason.empty() ? "(none)" : d.classification_reason)
              << color::reset << "\n";
    oss << "Anomaly Score: " << color::yellow << d.anomaly_score     << color::reset << "\n";
    oss << "Confidence   : " << color::yellow << std::fixed << std::setprecision(2)
              << d.anomaly_confidence << color::reset << "\n";
    oss << "Tags         : ";
    if (d.signature_tags.empty()) {
        oss << color::dim << "(none)" << color::reset;
    } else {
        for (size_t i = 0; i < d.signature_tags.size(); ++i) {
            oss << color::yellow << d.signature_tags[i] << color::reset;
            if (i + 1 < d.signature_tags.size()) oss << ", ";
        }
    }
    oss << "\n";

    oss << color::cyan << "🧮 Raw Packet (first 64 B)\n" << color::reset;
    {
        size_t show = std::min(d.raw_packet.size(), size_t(64));
        for (size_t i = 0; i < show; ++i) {
            if (i % 16 == 0) oss << "│   ";
            char hx[3]; std::snprintf(hx, sizeof(hx), "%02X", d.raw_packet[i]);
            oss << color::dim << hx << color::reset;
            oss << (((i+1) % 16 == 0 || i+1 == show) ? "\n" : " ");
        }
        if (d.raw_packet.size() > 64)
            oss << "│   ... (" << d.raw_packet.size() << " B total)\n";
    }

    {
        const size_t flag_byte_idx =
            (d.ip_header_len >= 20)
                ? static_cast<size_t>(d.ip_header_len) + 13u
                : SIZE_MAX;

        const bool is_synack = ((d.tcp_flags & (TH_SYN | TH_ACK)) == (TH_SYN | TH_ACK))
                               && !(d.tcp_flags & TH_RST);
        const bool is_rst    = (d.tcp_flags & TH_RST) != 0;

        const std::string& flag_color =
            is_synack ? color::green :
            is_rst    ? color::red   :
                        color::yellow;

        const std::string flag_label =
            is_synack ? "SYN-ACK" :
            is_rst    ? "RST"     :
                        [&]{ char b[5];
                             std::snprintf(b, sizeof(b), "0x%02X", d.tcp_flags);
                             return std::string(b); }();

        oss << color::cyan << "├─ 🧮 Raw Packet (flag context)" << color::reset << "\n";
        oss << "│   ";

        if (flag_byte_idx == SIZE_MAX || flag_byte_idx >= d.raw_packet.size()) {
            oss << color::dim << "(unavailable)" << color::reset << "\n";
        } else {
            const size_t window_before = 4;
            const size_t window_after  = 4;
            const size_t start = (flag_byte_idx >= window_before)
                                 ? flag_byte_idx - window_before : 0;
            const size_t end   = std::min(flag_byte_idx + window_after + 1,
                                          d.raw_packet.size());

            for (size_t i = start; i < end; ++i) {
                char hx[3];
                std::snprintf(hx, sizeof(hx), "%02X", d.raw_packet[i]);

                if (i == flag_byte_idx) {
                    oss << color::bold << flag_color << "[" << hx << "]" << color::reset;
                } else {
                    oss << color::white << hx << color::reset;
                }

                if (i + 1 < end) oss << " ";
            }

            oss << "  " << flag_color << color::bold
                      << "← " << flag_label << color::reset << "\n";
        }
    }

    oss << color::cyan << "📈 Summary" << color::reset << "\n";
    oss << "    State: " << state_color << state_text << color::reset
              << " (" << color::yellow << __builtin_popcount(d.tcp_flags) << color::reset << " flags active)\n\n";

    std::lock_guard<std::mutex> lock(cout_mutex);
    std::cout << oss.str();
}

void display_udp_packet_details(const PacketDetails& d, bool debug_enabled) {
    if (!debug_enabled) return;
    auto hex16 = [](uint16_t v) {
        std::ostringstream ss;
        ss << "0x" << std::hex << std::setw(4) << std::setfill('0') << v;
        return ss.str();
    };

    std::ostringstream oss;
    oss << "\n" << color::cyan << "╔══════════════════════════════════════════════════════\n"
        << "║ 📦 Packet Details for Port " << d.port << "/udp" << color::reset << "\n"
        << color::cyan << "╚══════════════════════════════════════════════════════\n" << color::reset;

    oss << color::cyan << "🌐 Endpoints\n" << color::reset;
    oss << "Src IP:Port  : " << color::yellow << d.src_ip << ":" << d.src_port << color::reset << "\n";
    oss << "Dst IP:Port  : " << color::yellow << d.dst_ip << ":" << d.dst_port << color::reset << "\n";
    oss << "Verdict      : ";
    if (d.is_icmp_reply)
        oss << color::red << "closed" << color::reset << " (ICMP type " << int(d.icmp_type)
            << " code " << int(d.icmp_code) << ": port unreachable)\n";
    else
        oss << color::green << "open" << color::reset << " (UDP datagram received)\n";

    if (d.ip_header_len) {
        oss << color::cyan << "🔵 IP Header\n" << color::reset;
        oss << "IP ID        : " << color::yellow << d.ip_id << color::reset << "\n";
        oss << "Total Length : " << color::yellow << d.ip_total_length << " B" << color::reset << "\n";
        oss << "Header Len   : " << color::yellow << int(d.ip_header_len) << " B" << color::reset << "\n";
        oss << "TTL          : " << color::yellow << int(d.ttl) << color::reset << "\n";
        oss << "Protocol     : " << color::yellow << int(d.ip_protocol) << color::reset << "\n";
        oss << "DF Flag      : " << (d.df_flag ? color::green + "Set" : color::red + "Not Set") << color::reset << "\n";
        oss << "Hop Distance : " << color::yellow << d.hop_distance_est << " hops" << color::reset << "\n";
    }

    if (!d.is_icmp_reply) {
        oss << color::cyan << "🟣 UDP Header\n" << color::reset;
        oss << "Length       : " << color::yellow << d.udp_length << " B" << color::reset << "\n";
        oss << "Checksum     : " << color::yellow << hex16(d.checksum) << color::reset << "\n";
        oss << color::cyan << "📄 Payload\n" << color::reset;
        oss << "Length       : " << color::yellow << d.payload_len << " B" << color::reset << "\n";
        oss << "Preview      : ";
        if (d.payload.empty()) oss << color::dim << "(empty)" << color::reset;
        else oss << color::yellow << d.payload.substr(0, 64) << (d.payload.size() > 64 ? "..." : "") << color::reset;
        oss << "\n";
    }

    oss << color::cyan << "⏱️  Timing\n" << color::reset;
    oss << "Kernel RX TS : " << color::yellow << d.kernel_rx_ts_us << " µs" << color::reset << "\n";
    oss << "RTT          : " << color::yellow << std::fixed << std::setprecision(3) << d.rtt_ms << " ms" << color::reset << "\n";
    oss << "Retry Index  : " << color::yellow << d.retry_index << color::reset << "\n";

    oss << color::cyan << "🧮 Raw Packet (first 64 B)\n" << color::reset;
    {
        size_t show = std::min(d.raw_packet.size(), size_t(64));
        for (size_t i = 0; i < show; ++i) {
            if (i % 16 == 0) oss << "│   ";
            char hx[3]; std::snprintf(hx, sizeof(hx), "%02X", d.raw_packet[i]);
            oss << color::dim << hx << color::reset << (((i + 1) % 16 == 0 || i + 1 == show) ? "\n" : " ");
        }
        if (d.raw_packet.size() > 64) oss << "│   ... (" << d.raw_packet.size() << " B total)\n";
    }
    oss << "\n";

    std::lock_guard<std::mutex> lock(cout_mutex);
    std::cout << oss.str();
}

void display_sent_packet_details(const SentPacketDetails& d, bool debug_enabled) {
    if (!debug_enabled) return;

    auto yn = [](bool v) { return v ? (color::green + "Yes" + color::reset)
                                     : (color::red   + "No"  + color::reset); };
    auto hex16 = [](uint16_t v) {
        std::ostringstream ss; ss << "0x" << std::hex << std::setw(4) << std::setfill('0') << v;
        return ss.str();
    };
    auto tcp_flags_str = [](uint8_t f) {
        std::string s;
        if (f & TH_FIN)  s += "FIN ";  if (f & TH_SYN) s += "SYN ";
        if (f & TH_RST)  s += "RST ";  if (f & TH_PUSH) s += "PSH ";
        if (f & TH_ACK)  s += "ACK ";  if (f & TH_URG) s += "URG ";
        if (f & TH_ECE)  s += "ECE ";  if (f & TH_CWR) s += "CWR ";
        if (s.empty()) s = "NONE"; else if (s.back()==' ') s.pop_back();
        return s;
    };

    std::ostringstream oss;
    oss << "\n";
    oss << color::cyan << "╔══════════════════════════════════════════════════════\n";
    oss << color::cyan << "║ 🚀 Sent Packet — " << d.dst_ip << ":" << d.dst_port
              << " (src " << d.src_port << ")" << color::reset << "\n";
    oss << color::cyan << "╚══════════════════════════════════════════════════════\n" << color::reset;
    
    if (d.is_udp) {
        oss << color::cyan << "🟣 UDP Header\n" << color::reset;
        oss << "Length       : " << color::yellow << d.udp_length << " B" << color::reset << "\n";
        oss << "Checksum     : " << color::yellow << hex16(d.checksum) << color::reset
            << "  mode=" << color::yellow << d.checksum_mode << color::reset << "\n";
        oss << color::cyan << "📄 Payload / Sizing\n" << color::reset;
        oss << "Payload Len  : " << color::yellow << d.payload_len << " B" << color::reset << "\n";
        oss << "Total Pkt    : " << color::yellow << d.total_packet_len << " B" << color::reset << "\n";
        if (d.payload_len > 0) {
            oss << "Preview Hex  : ";
            for (size_t i = 0; i < d.payload_preview.size(); ++i) {
                char hx[3]; std::snprintf(hx, sizeof(hx), "%02X", d.payload_preview[i]);
                oss << color::yellow << hx << color::reset << " ";
            }
            oss << "\n";
        }
        std::lock_guard<std::mutex> lock(cout_mutex);
        std::cout << oss.str();
        return;
    }

    if (d.is_ipv6) {
        oss << color::cyan << "🔵 IPv6 Header\n" << color::reset;
        oss << "Payload Len  : " << color::yellow << d.ip_total_length << " B" << color::reset << "\n";
        oss << "Header Len   : " << color::yellow << (int)d.ip_header_len << " B"
                  << " (incl. ext headers)" << color::reset << "\n";
        oss << "Hop Limit    : " << color::yellow << (int)d.ttl << color::reset << "\n";
        oss << "Traffic Class: " << color::yellow << hex16(d.traffic_class) << color::reset << "\n";
        oss << "Flow Label   : " << color::yellow << hex16(static_cast<uint16_t>(d.flow_label))
                  << " (0x" << std::hex << d.flow_label << std::dec << ")" << color::reset << "\n";
        oss << "Next Header  : " << color::yellow << (int)d.next_header << color::reset << "\n";
    } else {
        oss << color::cyan << "🔵 IP Header\n" << color::reset;
        oss << "IP ID        : " << color::yellow << d.ip_id << color::reset << "\n";
        oss << "Total Length : " << color::yellow << d.ip_total_length << " B" << color::reset << "\n";
        oss << "Header Len   : " << color::yellow << (int)d.ip_header_len << " B" << color::reset << "\n";
        oss << "TTL          : " << color::yellow << (int)d.ttl << color::reset << "\n";
        oss << "TOS          : " << color::yellow << hex16(d.ip_tos) << color::reset << "\n";
        oss << "DF/MF        : " << yn(d.df_flag) << " / " << yn(d.mf_flag)
                  << "  frag_off=" << d.ip_frag_off_raw << "\n";
        oss << "IP Checksum  : " << color::yellow << hex16(d.ip_checksum) << color::reset << "\n";
    }

    oss << color::cyan << "🟢 TCP Header\n" << color::reset;
    oss << "Flags        : " << color::yellow << tcp_flags_str(d.tcp_flags) << color::reset << "\n";
    oss << "Seq/Ack      : " << color::yellow << d.seq_num << " / " << d.ack_num << color::reset << "\n";
    oss << "Window       : " << color::yellow << d.window_size << color::reset << "\n";
    oss << "Header Len   : " << color::yellow << (int)d.tcp_header_len << " B"
              << " (options=" << d.options_len << " B)" << color::reset << "\n";
    oss << "Checksum     : " << color::yellow << hex16(d.checksum) << color::reset
              << "  mode=" << color::yellow << d.checksum_mode << color::reset << "\n";

    oss << color::cyan << "⚙️  TCP Options\n" << color::reset;
    oss << "MSS=" << yn(d.has_mss) << "(" << d.mss_value << ")"
              << "  WS=" << yn(d.has_window_scale) << "(" << (int)d.window_scale << ")"
              << "  SACK=" << yn(d.sack_permitted)
              << "  TS=" << yn(d.has_timestamp)
              << (d.has_timestamp
                    ? std::string(" (TSval=") + std::to_string(d.tsval) +
                      " TSecr=" + std::to_string(d.tsecr) + ")"
                    : std::string())
              << "  TFO=" << yn(d.has_tfo)
              << "  MPTCP=" << yn(d.has_mptcp)
              << "  TCP-AO=" << yn(d.has_tcp_ao) << "\n";

    oss << color::cyan << "📄 Payload / Sizing\n" << color::reset;
    oss << "Payload Len  : " << color::yellow << d.payload_len << " B" << color::reset << "\n";
    oss << "Total Pkt    : " << color::yellow << d.total_packet_len << " B" << color::reset << "\n";
        if (d.payload_len > 0) {
        oss << "Preview Hex  : ";
        for (size_t i = 0; i < std::min<size_t>(d.payload_len, 16); ++i) {
            char hx[3]; std::snprintf(hx, sizeof(hx), "%02X", d.payload_preview[i]);
            oss << color::yellow << hx << color::reset << " ";
        }
        oss << "\n";
    }

    oss << color::cyan << "🧩 Fragmentation / Flags\n" << color::reset;
    oss << "Fragmented   : " << yn(d.fragmented)
              << (d.fragmented ? "  (frag_step=" + std::to_string(d.frag_step) + ")" : "") << "\n";
    oss << "Malformed    : " << yn(d.intentional_malformed) << "\n";
    if (d.packet_length_adjusted)
        oss << "--packet-length target=" << d.packet_length_target
                  << "  actual=" << d.total_packet_len << "\n";

    std::lock_guard<std::mutex> lock(cout_mutex);
    std::cout << oss.str();
}

void flush_sent_packet_debug() {
    std::lock_guard<std::mutex> lock(sent_debug_mutex);
    for (const auto& sd : sent_debug_log) {
        display_sent_packet_details(sd, true);
    }
    sent_debug_log.clear();
}

[[gnu::always_inline]] inline bool process_response(PortState& state, uint16_t dest_port, 
                                   struct tcphdr* tcph, int bytes, struct ip* iph,sockaddr_in& dest, moodycamel::BlockingConcurrentQueue<PacketTask>& packet_queue,ScanType scan_type, bool fast_scan, RecPross& result,
                                   const std::unordered_map<uint16_t, std::string>& service_map,std::chrono::steady_clock::time_point current_time,uint8_t window_scale, uint16_t mss_value, uint32_t timestamp_val,
                                   uint32_t timestamp_ecr_custom, uint16_t nops_count, bool sack_permitted,const std::string& custom_data, uint16_t data_length,bool use_custom_data, bool generate_random_data, bool  
                                   print_individual_closed_filtered,bool use_badsum, uint16_t custom_badsum_value, bool badsum_value_set, bool use_partial_badsum, const std::string& partial_badsum_type,
                                   bool use_tfo_cookie, bool tfo_cookie_as_hex, bool tfo_cookie_random,const std::string& tfo_cookie_str, uint64_t tfo_cookie_num,size_t tfo_cookie_length,std::string* output_buf,
                                   sockaddr_in6* dest6_ptr) {
    
    if (state.final_state_determined) {
        return false;
    }
        
    const uint32_t ack_num = ntohl(tcph->th_ack);
    const uint32_t expected_ack = state.seq + probe_ack_advance(scan_type);
    const uint32_t probe_payload_len =
        (use_custom_data && !custom_data.empty()) ? static_cast<uint32_t>(custom_data.size())
                                                  : (generate_random_data ? data_length : 0u);

    if (!state.connection_established &&
         (tcph->th_flags & TH_ACK) && ack_num != expected_ack &&
        !(probe_payload_len && ack_num == expected_ack + probe_payload_len)) {
        return false;
    }
    switch(scan_type) {
        case ScanType::RAM:
        case ScanType::JATAYU:
        case ScanType::GARUD:
        case ScanType::GANESH:
        case ScanType::SYN: {
            if ((tcph->th_flags & (TH_SYN | TH_ACK)) == (TH_SYN | TH_ACK) && !state.connection_established) {
                state.ack_seq = ntohl(tcph->th_seq) + 1;
                state.sent_tsval = generate_tcp_tsval() + state.tsval_offset;
                if (!fast_scan) {
                    if (dest6_ptr) {
                        sockaddr_in6 single_dest6 = *dest6_ptr;
                        single_dest6.sin6_port = htons(dest_port);
                        packet_queue.enqueue(PacketTask(
                            single_dest6, state.src_port, state.seq + 1, state.ack_seq, TH_ACK, std::string(), current_time, 0, scan_type, state.sent_tsval, 0, true, window_scale,
                            mss_value, timestamp_val, timestamp_ecr_custom, nops_count, sack_permitted, custom_data, data_length, use_custom_data, generate_random_data,
                            use_badsum, custom_badsum_value,use_partial_badsum, partial_badsum_type,use_tfo_cookie, tfo_cookie_as_hex, tfo_cookie_random,tfo_cookie_str, tfo_cookie_num, tfo_cookie_length
                        ));
                        packet_queue.enqueue(PacketTask(
                            single_dest6, state.src_port, state.seq + 1, state.ack_seq, TH_FIN | TH_ACK, std::string(), current_time, 0, scan_type, state.sent_tsval, 0, true, window_scale, mss_value, timestamp_val,
                            timestamp_ecr_custom, nops_count, sack_permitted, custom_data, data_length, use_custom_data, generate_random_data,use_badsum, custom_badsum_value,use_partial_badsum, partial_badsum_type,
                            use_tfo_cookie, tfo_cookie_as_hex, tfo_cookie_random,tfo_cookie_str, tfo_cookie_num, tfo_cookie_length
                        ));
                    } else {
                    sockaddr_in single_dest = dest;
                    single_dest.sin_port = htons(dest_port);
                    packet_queue.enqueue(PacketTask(
                        single_dest, state.src_port, state.seq + 1, state.ack_seq, TH_ACK, std::string(), current_time, 0, scan_type, state.sent_tsval, 0, true, window_scale, 
                        mss_value, timestamp_val, timestamp_ecr_custom, nops_count, sack_permitted, custom_data, data_length, use_custom_data, generate_random_data,
                        use_badsum, custom_badsum_value,use_partial_badsum, partial_badsum_type,use_tfo_cookie, tfo_cookie_as_hex, tfo_cookie_random,tfo_cookie_str, tfo_cookie_num, tfo_cookie_length
                    ));
                    packet_queue.enqueue(PacketTask(
                        single_dest, state.src_port, state.seq + 1, state.ack_seq, TH_FIN | TH_ACK, std::string(), current_time, 0, scan_type, state.sent_tsval, 0, true, window_scale, mss_value, timestamp_val, 
                        timestamp_ecr_custom, nops_count, sack_permitted, custom_data, data_length, use_custom_data, generate_random_data,use_badsum, custom_badsum_value,use_partial_badsum, partial_badsum_type,
                        use_tfo_cookie, tfo_cookie_as_hex, tfo_cookie_random,tfo_cookie_str, tfo_cookie_num, tfo_cookie_length
                    ));
                    }
                }
                
                if (state.reported_state == PortState::PortReportedState::None) {
                    result.open_ports.push_back(dest_port);
                    state.reported_state = PortState::PortReportedState::Open;
                    std::string scan_name = "";
                    switch(scan_type) {
                        case ScanType::SYN: scan_name = "SYN"; break;
                        case ScanType::RAM: scan_name = "RAM"; break;
                        case ScanType::JATAYU: scan_name = "JATAYU"; break;
                        case ScanType::GARUD: scan_name = "GARUD"; break;
                        case ScanType::GANESH: scan_name = "GANESH"; break;
                        default: scan_name = "";
                    }
                    std::string service = service_map.count(dest_port) ? service_map.at(dest_port) : "unknown";
                    if (scan_type == ScanType::SYN) {
                        if (output_buf) {
                            *output_buf += capture_output(PrintOutputType::PORT_RESULT, "", dest_port,
                                        "open", service, scan_name, 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                        } else {
                            print_output(PrintOutputType::PORT_RESULT, "", dest_port,
                                        "open", service, scan_name, 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                        }
                    } else {
                        if (output_buf) {
                            *output_buf += capture_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                        "open", service, scan_name, 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                        } else {
                            print_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                        "open", service, scan_name, 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                        }
                    }
                }
                
                state.connection_established = true;
                state.fin_sent = !fast_scan;
                
                if (fast_scan) {
                    state.final_state_determined = true;
                }
                return true;
            } else if (tcph->th_flags & TH_RST) {
            
                if (state.reported_state == PortState::PortReportedState::None) {
                    result.closed_ports++;
                    if (state_wanted(STATE_CLOSED)) result.closed_list.push_back(dest_port);
                    state.reported_state = PortState::PortReportedState::Closed;
                    if (print_individual_closed_filtered) {
                        std::string scan_name = "";
                        switch(scan_type) {
                            case ScanType::SYN: scan_name = "SYN"; break;
                            case ScanType::RAM: scan_name = "RAM"; break;
                            case ScanType::JATAYU: scan_name = "JATAYU"; break;
                            case ScanType::GARUD: scan_name = "GARUD"; break;
                            case ScanType::GANESH: scan_name = "GANESH"; break;
                            default: scan_name = "";
                        }
                        std::string service = service_map.count(dest_port) ? service_map.at(dest_port) : "unknown";
                        
                        if (scan_type == ScanType::SYN) {
                            if (output_buf) {
                                *output_buf += capture_output(PrintOutputType::PORT_RESULT, "", dest_port,
                                            "closed", service, scan_name, 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                            } else {
                                print_output(PrintOutputType::PORT_RESULT, "", dest_port,
                                            "closed", service, scan_name, 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                            }
                        } else {
                            if (output_buf) {
                                *output_buf += capture_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                            "closed", service, scan_name, 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                            } else {
                                print_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                            "closed", service, scan_name, 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                            }
                        }
                    }
                }
                state.final_state_determined = true;
                return true;
            }
            break;
        }
        case ScanType::FIN:
        case ScanType::NULL_SCAN:
        case ScanType::XMAS:
        case ScanType::MAIMON: {
            if (tcph->th_flags & TH_RST) {
                if (state.reported_state == PortState::PortReportedState::None) {
                    result.closed_ports++;
                    if (state_wanted(STATE_CLOSED)) result.closed_list.push_back(dest_port);
                    state.reported_state = PortState::PortReportedState::Closed;
                    if (print_individual_closed_filtered) {
                        std::string scan_name = "";
                        switch(scan_type) {
                            case ScanType::FIN: scan_name = "FIN"; break;
                            case ScanType::NULL_SCAN: scan_name = "NULL"; break;
                            case ScanType::XMAS: scan_name = "XMAS"; break;
                            case ScanType::MAIMON: scan_name = "MAIMON"; break;
                            default: break;
                        }
                        std::string service = service_map.count(dest_port) ? service_map.at(dest_port) : "unknown";
                        if (output_buf) {
                            *output_buf += capture_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                        "closed", service, scan_name, 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                        } else {
                            if (output_buf) {
                                *output_buf += capture_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                            "closed", service, scan_name, 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                            } else {
                                print_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                            "closed", service, scan_name, 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                            }
                        }
                    }
                }
                state.final_state_determined = true;
                return true;
            }
            break;
        }
        case ScanType::ACK: {
            if (tcph->th_flags & TH_RST) {
                if (state.reported_state == PortState::PortReportedState::None) {
                    result.open_ports.push_back(dest_port);
                    if (state_wanted(STATE_UNFILTERED)) result.unfiltered_list.push_back(dest_port);
                    state.reported_state = PortState::PortReportedState::Open;
                    std::string service = service_map.count(dest_port) ? service_map.at(dest_port) : "unknown";
                    if (output_buf) {
                        *output_buf += capture_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                    "unfiltered", service, "ACK", 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                    } else {
                        print_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                    "unfiltered", service, "ACK", 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                    }
                }
                state.final_state_determined = true;
                return true;
            }
            break;
        }
        case ScanType::WINDOW: {
            if (tcph->th_flags & TH_RST) {
                uint16_t window_size = ntohs(tcph->th_win);
                bool likely_open = (window_size > 0);
                bool likely_closed = (window_size == 0);
                if (state.reported_state == PortState::PortReportedState::None) {
                    if (likely_open) {
                        result.open_ports.push_back(dest_port);
                        state.reported_state = PortState::PortReportedState::Open;
                        std::string service = service_map.count(dest_port) ? service_map.at(dest_port) : "unknown";
                        if (output_buf) {
                            *output_buf += capture_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                        "open", service, "WINDOW", window_size, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                        } else {
                            print_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                        "open", service, "WINDOW", window_size, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                        }
                    } else if (likely_closed) {
                        result.closed_ports++;
                        if (state_wanted(STATE_CLOSED)) result.closed_list.push_back(dest_port);
                        state.reported_state = PortState::PortReportedState::Closed;
                        if (print_individual_closed_filtered) {
                            std::string service = service_map.count(dest_port) ? service_map.at(dest_port) : "unknown";
                            if (output_buf) {
                                *output_buf += capture_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                            "closed", service, "WINDOW", window_size, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                            } else {
                                print_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                            "closed", service, "WINDOW", window_size, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                            }
                        }
                    }
                }
                state.final_state_determined = true;
                return true;
            }
            break;
        }
        case ScanType::CWR:
        case ScanType::ECE:
        case ScanType::URG:
        case ScanType::PSH:
        case ScanType::HANUMAN:
        case ScanType::KAKABHUSUNDI: {
            if ((tcph->th_flags & (TH_SYN | TH_ACK)) == (TH_SYN | TH_ACK) && 
                !state.connection_established) {
                
                state.ack_seq = ntohl(tcph->th_seq) + 1;
                state.sent_tsval = generate_tcp_tsval() + state.tsval_offset;
                if (!fast_scan) {
                    if (dest6_ptr) {
                        sockaddr_in6 single_dest6 = *dest6_ptr;
                        single_dest6.sin6_port = htons(dest_port);
                        packet_queue.enqueue(PacketTask(
                            single_dest6, state.src_port, state.seq + 1, state.ack_seq, TH_ACK, std::string(), current_time, 0, scan_type, state.sent_tsval, 0, true, window_scale,
                            mss_value, timestamp_val, timestamp_ecr_custom, nops_count, sack_permitted, custom_data, data_length, use_custom_data, generate_random_data,
                            use_badsum, custom_badsum_value,use_partial_badsum, partial_badsum_type,use_tfo_cookie, tfo_cookie_as_hex, tfo_cookie_random,tfo_cookie_str, tfo_cookie_num, tfo_cookie_length
                        ));
                        packet_queue.enqueue(PacketTask(
                            single_dest6, state.src_port, state.seq + 1, state.ack_seq, TH_FIN | TH_ACK, std::string(), current_time, 0, scan_type, state.sent_tsval, 0, true, window_scale, mss_value, timestamp_val,
                            timestamp_ecr_custom, nops_count, sack_permitted, custom_data, data_length, use_custom_data, generate_random_data,use_badsum, custom_badsum_value,use_partial_badsum, partial_badsum_type,
                            use_tfo_cookie, tfo_cookie_as_hex, tfo_cookie_random,tfo_cookie_str, tfo_cookie_num, tfo_cookie_length
                        ));
                    } else {
                    sockaddr_in single_dest = dest;
                    single_dest.sin_port = htons(dest_port);
                    packet_queue.enqueue(PacketTask(
                        single_dest, state.src_port, state.seq + 1, state.ack_seq, TH_ACK, std::string(), current_time, 0, scan_type, state.sent_tsval, 0, true, window_scale, 
                        mss_value, timestamp_val, timestamp_ecr_custom, nops_count, sack_permitted, custom_data, data_length, use_custom_data, generate_random_data,
                        use_badsum, custom_badsum_value,use_partial_badsum, partial_badsum_type,use_tfo_cookie, tfo_cookie_as_hex, tfo_cookie_random,tfo_cookie_str, tfo_cookie_num, tfo_cookie_length
                    ));
                    packet_queue.enqueue(PacketTask(
                        single_dest, state.src_port, state.seq + 1, state.ack_seq, TH_FIN | TH_ACK, std::string(), current_time, 0, scan_type, state.sent_tsval, 0, true, window_scale, mss_value, timestamp_val, 
                        timestamp_ecr_custom, nops_count, sack_permitted, custom_data, data_length, use_custom_data, generate_random_data,use_badsum, custom_badsum_value,use_partial_badsum, partial_badsum_type,
                        use_tfo_cookie, tfo_cookie_as_hex, tfo_cookie_random,tfo_cookie_str, tfo_cookie_num, tfo_cookie_length
                    ));
                    }
                }
                
                if (state.reported_state == PortState::PortReportedState::None) {
                    result.open_ports.push_back(dest_port);
                    state.reported_state = PortState::PortReportedState::Open;
                    
                    std::string scan_name = "";
                    switch(scan_type) {
                        case ScanType::CWR: scan_name = "CWR"; break;
                        case ScanType::ECE: scan_name = "ECE"; break;
                        case ScanType::URG: scan_name = "URG"; break;
                        case ScanType::PSH: scan_name = "PSH"; break;
                        case ScanType::HANUMAN: scan_name = "HANUMAN"; break;
                        case ScanType::KAKABHUSUNDI: scan_name = "KAKABHUSUNDI"; break;
                        default: break;
                    }
                    
                    std::string service = service_map.count(dest_port) ? 
                                          service_map.at(dest_port) : "unknown";
                    
                    if (output_buf) {
                        *output_buf += capture_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                    "open", service, scan_name, 0, 0, 0, 0, 0, 0,
                                    "", "", 0.0, "", false, true);
                    } else {
                        print_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                    "open", service, scan_name, 0, 0, 0, 0, 0, 0,
                                    "", "", 0.0, "", false, true);
                    }
                }
                
                state.connection_established = true;
                state.fin_sent = !fast_scan;
                
                if (fast_scan) {
                    state.final_state_determined = true;
                }
                return true;
            }
            else if (tcph->th_flags & TH_RST) {
                if (state.reported_state == PortState::PortReportedState::None) {
                    result.closed_ports++;
                    if (state_wanted(STATE_CLOSED)) result.closed_list.push_back(dest_port);
                    state.reported_state = PortState::PortReportedState::Closed;
                    
                    if (print_individual_closed_filtered) {
                        std::string scan_name = "";
                        switch(scan_type) {
                            case ScanType::CWR: scan_name = "CWR"; break;
                            case ScanType::ECE: scan_name = "ECE"; break;
                            case ScanType::URG: scan_name = "URG"; break;
                            case ScanType::PSH: scan_name = "PSH"; break;
                            case ScanType::HANUMAN: scan_name = "HANUMAN"; break;
                            case ScanType::KAKABHUSUNDI: scan_name = "KAKABHUSUNDI"; break;
                            default: break;
                        }
                        
                        std::string service = service_map.count(dest_port) ? 
                                              service_map.at(dest_port) : "unknown";
                        
                        if (output_buf) {
                            *output_buf += capture_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                        "closed", service, scan_name, 0, 0, 0, 0, 0, 0,
                                        "", "", 0.0, "", false, true);
                        } else {
                            print_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                        "closed", service, scan_name, 0, 0, 0, 0, 0, 0,
                                        "", "", 0.0, "", false, true);
                        }
                    }
                }
                state.final_state_determined = true;
                return true;
            }
            break;
        }
        default:
            if ((tcph->th_flags & (TH_SYN | TH_ACK)) == (TH_SYN | TH_ACK) && !state.connection_established) {
                state.ack_seq = ntohl(tcph->th_seq) + 1;
                if (state.reported_state == PortState::PortReportedState::None) {
                    result.open_ports.push_back(dest_port);
                    state.reported_state = PortState::PortReportedState::Open;
                    
                    std::string service = service_map.count(dest_port) ? service_map.at(dest_port) : "unknown";
                    if (output_buf) {
                        *output_buf += capture_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                    "open", service, "UNKNOWN-SCAN", 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                    } else {
                        print_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                    "open", service, "UNKNOWN-SCAN", 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                    }
                }
                state.connection_established = true;
                state.final_state_determined = true;
                return true;
            } else if (tcph->th_flags & TH_RST) {
                if (state.reported_state == PortState::PortReportedState::None) {
                    result.closed_ports++;
                    if (state_wanted(STATE_CLOSED)) result.closed_list.push_back(dest_port);
                    state.reported_state = PortState::PortReportedState::Closed;
                    if (print_individual_closed_filtered) {
                        std::string service = service_map.count(dest_port) ? service_map.at(dest_port) : "unknown";
                        if (output_buf) {
                            *output_buf += capture_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                        "closed", service, "UNKNOWN-SCAN", 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                        } else {
                            print_output(PrintOutputType::PORT_RESULT_CUSTOM, "", dest_port,
                                        "closed", service, "UNKNOWN-SCAN", 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
                        }
                    }
                }
                state.final_state_determined = true;
                return true;
            }
            break;
    }
    if (state.connection_established && state.fin_sent && !state.fin_ack_received) {
        if (tcph->th_flags & TH_FIN) {
            state.sent_tsval = generate_tcp_tsval() + state.tsval_offset;
            const int64_t raw_dlen = static_cast<int64_t>(bytes)
                       - (iph ? static_cast<int64_t>(iph->ip_hl) * 4 : 0)
                       - static_cast<int64_t>(tcph->th_off) * 4;
            const uint32_t data_len = raw_dlen > 0 ? static_cast<uint32_t>(raw_dlen) : 0u;
            if (dest6_ptr) {
                sockaddr_in6 single_dest6 = *dest6_ptr;
                single_dest6.sin6_port = htons(dest_port);
                packet_queue.enqueue(PacketTask(
                    single_dest6, state.src_port, state.seq + 2, ntohl(tcph->th_seq) + data_len + 1, TH_ACK, std::string(), current_time, 0, scan_type, state.sent_tsval, 0, true, window_scale, mss_value,
                    timestamp_val, timestamp_ecr_custom, nops_count, sack_permitted, custom_data, data_length, use_custom_data, generate_random_data,use_badsum, custom_badsum_value,
                    use_partial_badsum, partial_badsum_type,use_tfo_cookie, tfo_cookie_as_hex, tfo_cookie_random,tfo_cookie_str, tfo_cookie_num, tfo_cookie_length
                ));
            } else {
            sockaddr_in single_dest = dest;
            single_dest.sin_port = htons(dest_port);
            packet_queue.enqueue(PacketTask(
                single_dest, state.src_port, state.seq + 2, ntohl(tcph->th_seq) + data_len + 1, TH_ACK, std::string(), current_time, 0, scan_type, state.sent_tsval, 0, true, window_scale, mss_value, 
                timestamp_val, timestamp_ecr_custom, nops_count, sack_permitted, custom_data, data_length, use_custom_data, generate_random_data,use_badsum, custom_badsum_value,
                use_partial_badsum, partial_badsum_type,use_tfo_cookie, tfo_cookie_as_hex, tfo_cookie_random,tfo_cookie_str, tfo_cookie_num, tfo_cookie_length
            ));
            }
            
            state.fin_ack_received = true;
            state.final_state_determined = true;
            return true;
        }
    }
    if (state.connection_established && !state.fin_sent && 
        (tcph->th_flags & TH_ACK) && !(tcph->th_flags & TH_SYN)) {
        if (state.reported_state == PortState::PortReportedState::Open) {
            state.final_state_determined = true;
            return true;
        }
    }

    return false;
}

std::unique_ptr<GlobalSendCtx> init_global_send_ctx(
    int    sock,
    size_t send_uring_depth,
    size_t num_ports,
    bool   enable_sqpoll,
    int    sock6,
    int    attach_wq_fd)
{
    if (sock < 0) {
        std::cerr << "[GlobalSend] invalid socket fd\n";
        return nullptr;
    }
    auto ctx = std::make_unique<GlobalSendCtx>();
    // The TX timestamp ID counters are process-wide, so they only match one context.
    static std::atomic<unsigned> send_ctx_count{0};
    if (send_ctx_count.fetch_add(1) > 0) g_tx_ts_desync.store(true, std::memory_order_release);
    ctx->sock  = sock;
    ctx->sock6 = sock6;

    int sndbuf = 4 * 1024 * 1024;
    if (setsockopt(sock, SOL_SOCKET, SO_SNDBUFFORCE,
                   &sndbuf, sizeof(sndbuf)) < 0)
        setsockopt(sock, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    if (sock6 >= 0) {
        if (setsockopt(sock6, SOL_SOCKET, SO_SNDBUFFORCE,
                       &sndbuf, sizeof(sndbuf)) < 0)
            setsockopt(sock6, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    }
    {
        int actual = 0; socklen_t len = sizeof(actual);
        if (getsockopt(sock, SOL_SOCKET, SO_SNDBUF, &actual, &len) == 0
                && actual / 2 < sndbuf)
            std::cerr << "[GlobalSend] sndbuf clamped to " << actual
                      << " — raise net.core.wmem_max for full performance\n";
    }

    {
        int ts_flags = SOF_TIMESTAMPING_TX_SOFTWARE
                     | SOF_TIMESTAMPING_SOFTWARE
                     | SOF_TIMESTAMPING_OPT_ID;
        if (setsockopt(sock, SOL_SOCKET, SO_TIMESTAMPING, &ts_flags, sizeof(ts_flags)) < 0)
            std::cerr << "[GlobalSend] SO_TIMESTAMPING setsockopt failed: " << strerror(errno) << "\n";
        if (sock6 >= 0) {
            if (setsockopt(sock6, SOL_SOCKET, SO_TIMESTAMPING, &ts_flags, sizeof(ts_flags)) < 0)
                std::cerr << "[GlobalSend] SO_TIMESTAMPING (v6) setsockopt failed: " << strerror(errno) << "\n";
        }
    }
    
    {
        struct io_uring_params errq_params{};
        errq_params.flags = IORING_SETUP_COOP_TASKRUN;

        const int errq4_ret = io_uring_queue_init_params(8, &ctx->errq_ring_v4, &errq_params);
        if (errq4_ret == 0)
            ctx->errq_ring_v4_valid = true;
        else
            std::cerr << "[GlobalSend] errq_ring_v4 init failed: " << strerror(-errq4_ret) << "\n";

        if (sock6 >= 0) {
            struct io_uring_params errq_params6{};
            errq_params6.flags = IORING_SETUP_COOP_TASKRUN;
            const int errq6_ret = io_uring_queue_init_params(8, &ctx->errq_ring_v6, &errq_params6);
            if (errq6_ret == 0)
                ctx->errq_ring_v6_valid = true;
            else
                std::cerr << "[GlobalSend] errq_ring_v6 init failed: " << strerror(-errq6_ret) << "\n";
        }
    }

    size_t depth = send_uring_depth > 0
        ? send_uring_depth
        : std::min<size_t>(2048, std::max<size_t>(128, num_ports));
        
    depth--;
    depth |= depth >> 1; depth |= depth >> 2; depth |= depth >> 4;
    depth |= depth >> 8; depth |= depth >> 16;
    depth++;
    depth = std::max<size_t>(128, depth);
    if (enable_sqpoll) {
        struct io_uring_params sqpoll_params{};
        sqpoll_params.flags          = IORING_SETUP_SQPOLL;
        sqpoll_params.sq_thread_idle = 50;   
        if (attach_wq_fd >= 0) {
            sqpoll_params.flags |= IORING_SETUP_ATTACH_WQ;
            sqpoll_params.wq_fd  = attach_wq_fd;
        }

        int sqpoll_ret = io_uring_queue_init_params(depth, &ctx->ring, &sqpoll_params);
        if (sqpoll_ret != 0 && attach_wq_fd >= 0) {
            std::cerr << "[GlobalSend] SQPOLL+ATTACH_WQ init failed (" << strerror(-sqpoll_ret)
                      << ") — retrying with independent poller\n";
            sqpoll_params.flags &= ~IORING_SETUP_ATTACH_WQ;
            sqpoll_params.wq_fd  = 0;
            sqpoll_ret = io_uring_queue_init_params(depth, &ctx->ring, &sqpoll_params);
        }
        if (sqpoll_ret == 0) {
            ctx->sqpoll_active = true;
            std::cerr << "[GlobalSend] " << color::green << "SQPOLL enabled successfully"
                      << color::reset << " (depth=" << color::green << depth << color::reset
                      << (attach_wq_fd >= 0 ? ", attached to shared WQ" : ", independent poller") << ")\n";
        } else {
            std::cerr << "[GlobalSend] SQPOLL init failed (" << strerror(-sqpoll_ret)
                      << ") — falling back to non-SQPOLL ring\n";
            int plain_ret = io_uring_queue_init(depth, &ctx->ring, IORING_SETUP_COOP_TASKRUN);
            if (plain_ret < 0) {
                std::cerr << "[GlobalSend] io_uring_queue_init failed: "
                          << strerror(-plain_ret) << "\n";
                return nullptr;
            }
        }
    } else {
        int plain_ret = io_uring_queue_init(depth, &ctx->ring, IORING_SETUP_COOP_TASKRUN);
        if (plain_ret < 0) {
            std::cerr << "[GlobalSend] io_uring_queue_init failed: "
                      << strerror(-plain_ret) << "\n";
            return nullptr;
        }
    }
    ctx->valid = true;

    {
        int reg_ret;
        if (sock6 >= 0) {
            int fds[2] = {sock, sock6};
            reg_ret = io_uring_register_files(&ctx->ring, fds, 2);
        } else {
            reg_ret = io_uring_register_files(&ctx->ring, &sock, 1);
        }
        // Fixed files are used only if every send context registered them.
        static std::mutex reg_mtx;
        static bool any_reg_failed = false;
        std::lock_guard<std::mutex> reg_lock(reg_mtx);
        if (reg_ret != 0) {
            any_reg_failed = true;
            std::cerr << "[GlobalSend] io_uring_register_files failed ("
                      << strerror(-reg_ret)
                      << ") — falling back to raw-fd sendmsg\n";
        }
        g_send_fixed_file_active.store(!any_reg_failed, std::memory_order_release);
    }

    return ctx;
}

std::unique_ptr<GlobalRecvCtx> init_global_recv_ctx(
    const std::vector<std::string>& target_ips,
    size_t                          rcv_uring_depth,
    int                             user_rcvbuf_size,
    bool                            enable_sqpoll,
    uint16_t                        udp6_dport_lo,
    uint16_t                        udp6_dport_hi)
{
    auto ctx = std::make_unique<GlobalRecvCtx>();
    bool has_v6_targets = false;
    for (const auto& t : target_ips) {
        if (get_ip_version(t.c_str()) == 6) { has_v6_targets = true; break; }
    }
    const bool udp_mode = g_udp_mode.load(std::memory_order_relaxed);
    const int  l4_proto = udp_mode ? IPPROTO_UDP : IPPROTO_TCP;

    ctx->tcp_sock = socket(AF_INET, SOCK_RAW, l4_proto);
    if (ctx->tcp_sock >= 0 && !bind_socket_to_iface(ctx->tcp_sock)) {
        std::cerr << "[GlobalRecv] --interface " << g_bind_iface
                  << ": SO_BINDTODEVICE failed (TCP): " << strerror(errno) << "\n";
        close(ctx->tcp_sock);
        ctx->tcp_sock = -1;
    }
    if (ctx->tcp_sock < 0) {
        std::cerr << "[GlobalRecv] TCP socket failed: " << strerror(errno) << "\n";
        return nullptr;
    }
    track_raw_socket(ctx->tcp_sock);  
    int rcvbuf = user_rcvbuf_size > 0 ? user_rcvbuf_size : 64 * 1024 * 1024;
    if (setsockopt(ctx->tcp_sock, SOL_SOCKET, SO_RCVBUFFORCE, &rcvbuf, sizeof(rcvbuf)) < 0)
        setsockopt(ctx->tcp_sock, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    {
        int actual_rcvbuf = 0;
        socklen_t len = sizeof(actual_rcvbuf);
        if (getsockopt(ctx->tcp_sock, SOL_SOCKET, SO_RCVBUF, &actual_rcvbuf, &len) == 0
                && actual_rcvbuf / 2 < rcvbuf)
            std::cerr << "[GlobalRecv] rcvbuf clamped to " << actual_rcvbuf / 2
                      << " — raise net.core.rmem_max for full performance\n";
    }

    int ts = 1;
    setsockopt(ctx->tcp_sock, SOL_SOCKET, SO_TIMESTAMP, &ts, sizeof(ts));

#ifndef SO_RXQ_OVFL
#define SO_RXQ_OVFL 40
#endif
    int rxq_ovfl = 1;
    setsockopt(ctx->tcp_sock, SOL_SOCKET, SO_RXQ_OVFL, &rxq_ovfl, sizeof(rxq_ovfl));

    if (!udp_mode) {
        struct sock_filter tcp_filter[] = {
	    { BPF_LD  | BPF_B   | BPF_ABS,  0, 0, 0     },
	    { BPF_ALU | BPF_AND | BPF_K,    0, 0, 0x0f  },
	    { BPF_ALU | BPF_LSH | BPF_K,    0, 0, 2     },
	    { BPF_MISC| BPF_TAX,             0, 0, 0     },

	    { BPF_LD  | BPF_B   | BPF_IND,  0, 0, 13    },
	    { BPF_MISC| BPF_TAX,             0, 0, 0     },

	    { BPF_ALU | BPF_AND | BPF_K,    0, 0, 0x12  },
	    { BPF_JMP | BPF_JEQ | BPF_K,    2, 0, 0x12  },

	    { BPF_MISC| BPF_TXA,             0, 0, 0     },
	    { BPF_JMP | BPF_JSET | BPF_K,   0, 1, 0x05  },

	    { BPF_RET | BPF_K,               0, 0, 65535 },

	    { BPF_RET | BPF_K,               0, 0, 0     },
	};
        struct sock_fprog tcp_fprog = {
            .len    = static_cast<unsigned short>(
                          sizeof(tcp_filter) / sizeof(tcp_filter[0])),
            .filter = tcp_filter,
        };
        if (setsockopt(ctx->tcp_sock, SOL_SOCKET, SO_ATTACH_FILTER,
                       &tcp_fprog, sizeof(tcp_fprog)) < 0) {
            std::cerr << "[GlobalRecv] BPF attach failed: " << strerror(errno)
                      << " — continuing without filter (more CPU noise)\n";
        }
    }
    if (udp_mode) {
        std::vector<uint32_t> v4t;
        for (const auto& t : target_ips) {
            struct in_addr a{};
            if (inet_pton(AF_INET, t.c_str(), &a) == 1) v4t.push_back(a.s_addr);
        }
        if (!v4t.empty() && v4t.size() <= 64) {
            std::vector<struct sock_filter> f;
            f.reserve(v4t.size() + 3);
            f.push_back({ BPF_LD | BPF_W | BPF_ABS, 0, 0, 12 });
            for (size_t i = 0; i < v4t.size(); ++i)
                f.push_back({ BPF_JMP | BPF_JEQ | BPF_K,
                              static_cast<uint8_t>(v4t.size() - i), 0, ntohl(v4t[i]) });
            f.push_back({ BPF_RET | BPF_K, 0, 0, 0 });
            f.push_back({ BPF_RET | BPF_K, 0, 0, 65535 });
            struct sock_fprog fp = { static_cast<unsigned short>(f.size()), f.data() };
            if (setsockopt(ctx->tcp_sock, SOL_SOCKET, SO_ATTACH_FILTER, &fp, sizeof(fp)) < 0)
                std::cerr << "[GlobalRecv] UDP BPF attach failed: " << strerror(errno)
                          << " — continuing without filter\n";
        }
    }

    int fl = fcntl(ctx->tcp_sock, F_GETFL, 0);
    if (fl < 0 || fcntl(ctx->tcp_sock, F_SETFL, fl | O_NONBLOCK) < 0) {
        std::cerr << "[GlobalRecv] fcntl O_NONBLOCK failed: " << strerror(errno) << "\n";
        return nullptr;
    }
    if (has_v6_targets) {
        ctx->tcp6_sock = socket(AF_INET6, SOCK_RAW, l4_proto);
        if (ctx->tcp6_sock >= 0 && !bind_socket_to_iface(ctx->tcp6_sock)) {
            std::cerr << "[GlobalRecv] --interface " << g_bind_iface
                      << ": SO_BINDTODEVICE failed (TCP6): " << strerror(errno) << "\n";
            close(ctx->tcp6_sock);
            ctx->tcp6_sock = -1;
        }
        if (ctx->tcp6_sock < 0) {
            std::cerr << "[GlobalRecv] TCP6 socket failed: " << strerror(errno)
                      << " — IPv6 targets will not receive responses\n";
        } else {
            int rcvbuf6 = user_rcvbuf_size > 0 ? user_rcvbuf_size : 64 * 1024 * 1024;
            if (setsockopt(ctx->tcp6_sock, SOL_SOCKET, SO_RCVBUFFORCE,
                           &rcvbuf6, sizeof(rcvbuf6)) < 0)
                setsockopt(ctx->tcp6_sock, SOL_SOCKET, SO_RCVBUF, &rcvbuf6, sizeof(rcvbuf6));

            setsockopt(ctx->tcp6_sock, SOL_SOCKET, SO_TIMESTAMP, &ts, sizeof(ts));
            setsockopt(ctx->tcp6_sock, SOL_SOCKET, SO_RXQ_OVFL, &rxq_ovfl, sizeof(rxq_ovfl));
            {
                 const int on = 1;
                 if (setsockopt(ctx->tcp6_sock, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof(on)) < 0)
                     std::cerr << "[GlobalRecv] IPV6_RECVHOPLIMIT failed: " << strerror(errno)
                               << " — IPv6 hop limit unavailable\n";
            }

            struct sock_filter tcp6_filter[] = {
                { BPF_LD  | BPF_B   | BPF_ABS,  0, 0, 13   },
                { BPF_MISC| BPF_TAX,             0, 0, 0    },
                { BPF_ALU | BPF_AND | BPF_K,    0, 0, 0x12 },
                { BPF_JMP | BPF_JEQ | BPF_K,    2, 0, 0x12 },
                { BPF_MISC| BPF_TXA,             0, 0, 0    },
                { BPF_JMP | BPF_JSET | BPF_K,   0, 1, 0x05 },
                { BPF_RET | BPF_K,               0, 0, 65535},
                { BPF_RET | BPF_K,               0, 0, 0    },
            };
            struct sock_fprog tcp6_fprog = {
                .len    = static_cast<unsigned short>(
                              sizeof(tcp6_filter) / sizeof(tcp6_filter[0])),
                .filter = tcp6_filter,
            };
            if (!udp_mode && setsockopt(ctx->tcp6_sock, SOL_SOCKET, SO_ATTACH_FILTER,
                           &tcp6_fprog, sizeof(tcp6_fprog)) < 0) {
                std::cerr << "[GlobalRecv] TCP6 BPF attach failed: " << strerror(errno)
                          << " — continuing without filter (more CPU noise)\n";
            }
            if (udp_mode && udp6_dport_hi != 0) {
                struct sock_filter udp6_filter[] = {
                    { BPF_LD  | BPF_H   | BPF_ABS, 0, 0, 2 },
                    { BPF_JMP | BPF_JGE | BPF_K,   0, 2, udp6_dport_lo },  
                    { BPF_JMP | BPF_JGT | BPF_K,   1, 0, udp6_dport_hi },  
                    { BPF_RET | BPF_K,             0, 0, 65535 },          
                    { BPF_RET | BPF_K,             0, 0, 0 },             
                };
                struct sock_fprog udp6_fprog = {
                    .len    = static_cast<unsigned short>(sizeof(udp6_filter) / sizeof(udp6_filter[0])),
                    .filter = udp6_filter,
                };
                if (setsockopt(ctx->tcp6_sock, SOL_SOCKET, SO_ATTACH_FILTER,
                               &udp6_fprog, sizeof(udp6_fprog)) < 0)
                    std::cerr << "[GlobalRecv] UDP6 BPF attach failed: " << strerror(errno)
                              << " — continuing without filter\n";
            }

            int fl6 = fcntl(ctx->tcp6_sock, F_GETFL, 0);
            if (fl6 < 0 || fcntl(ctx->tcp6_sock, F_SETFL, fl6 | O_NONBLOCK) < 0) {
                std::cerr << "[GlobalRecv] TCP6 fcntl O_NONBLOCK failed: " << strerror(errno) << "\n";
                close(ctx->tcp6_sock);
                ctx->tcp6_sock = -1;
            }
            if (ctx->tcp6_sock >= 0) track_raw_socket(ctx->tcp6_sock);  
        }
    }
    ctx->icmp_sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (ctx->icmp_sock >= 0 && !bind_socket_to_iface(ctx->icmp_sock)) {
        close(ctx->icmp_sock);
        ctx->icmp_sock = -1;
    }
    if (ctx->icmp_sock >= 0) {
        int icmp_fl = fcntl(ctx->icmp_sock, F_GETFL, 0);
        if (icmp_fl >= 0) fcntl(ctx->icmp_sock, F_SETFL, icmp_fl | O_NONBLOCK);
        track_raw_socket(ctx->icmp_sock); 

        int icmp_rcvbuf = 8 * 1024 * 1024;
        if (setsockopt(ctx->icmp_sock, SOL_SOCKET, SO_RCVBUFFORCE,
                       &icmp_rcvbuf, sizeof(icmp_rcvbuf)) < 0)
            setsockopt(ctx->icmp_sock, SOL_SOCKET, SO_RCVBUF,
                       &icmp_rcvbuf, sizeof(icmp_rcvbuf));
        setsockopt(ctx->icmp_sock, SOL_SOCKET, SO_RXQ_OVFL, &rxq_ovfl, sizeof(rxq_ovfl));
        setsockopt(ctx->icmp_sock, SOL_SOCKET, SO_TIMESTAMP, &ts, sizeof(ts));
        struct sock_filter icmp_filter[] = {
            { BPF_LD  | BPF_B   | BPF_ABS,  0, 0, 0    },
            { BPF_ALU | BPF_AND | BPF_K,    0, 0, 0x0f },
            { BPF_ALU | BPF_LSH | BPF_K,    0, 0, 2    },
            { BPF_MISC| BPF_TAX,             0, 0, 0    },
            { BPF_LD  | BPF_B   | BPF_IND,  0, 0, 0    },
            { BPF_JMP | BPF_JEQ | BPF_K,    3, 0, 3    },
            { BPF_JMP | BPF_JEQ | BPF_K,    2, 0, 11   },
            { BPF_JMP | BPF_JEQ | BPF_K,    1, 0, 12   },
            { BPF_JMP | BPF_JEQ | BPF_K,    0, 1, 40   },
            { BPF_RET | BPF_K,               0, 0, 65535},
            { BPF_RET | BPF_K,               0, 0, 0   },
        };
        struct sock_fprog icmp_fprog = {
            .len    = static_cast<unsigned short>(
                          sizeof(icmp_filter) / sizeof(icmp_filter[0])),
            .filter = icmp_filter,
        };
        if (setsockopt(ctx->icmp_sock, SOL_SOCKET, SO_ATTACH_FILTER,
                       &icmp_fprog, sizeof(icmp_fprog)) < 0) {
            std::cerr << "[GlobalRecv] ICMP BPF attach failed: "
                      << strerror(errno) << " — continuing without filter\n";
        }

        for (size_t s = 0; s < GlobalRecvCtx::N_ICMP_SLOTS; ++s) {
            ctx->icmp_src_lens[s]         = sizeof(ctx->icmp_src_addrs[s]);
            ctx->icmp_iovs[s].iov_base    = ctx->icmp_bufs[s].data();
            ctx->icmp_iovs[s].iov_len     = ctx->icmp_bufs[s].size();
            ctx->icmp_msgs[s]             = {};
            ctx->icmp_msgs[s].msg_name    = &ctx->icmp_src_addrs[s];
            ctx->icmp_msgs[s].msg_namelen = sizeof(ctx->icmp_src_addrs[s]);
            ctx->icmp_msgs[s].msg_iov     = &ctx->icmp_iovs[s];
            ctx->icmp_msgs[s].msg_iovlen  = 1;
            ctx->icmp_msgs[s].msg_control    = ctx->icmp_cmsg_bufs[s].data();
            ctx->icmp_msgs[s].msg_controllen = ctx->icmp_cmsg_bufs[s].size();
        }
    } else {
        std::cerr << "[GlobalRecv] ICMP socket failed: " << strerror(errno)
                  << " — ICMP errors will not be detected\n";
    }
    if (has_v6_targets) {
        ctx->icmpv6_sock = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
        if (ctx->icmpv6_sock >= 0 && !bind_socket_to_iface(ctx->icmpv6_sock)) {
            close(ctx->icmpv6_sock);
            ctx->icmpv6_sock = -1;
        }
        if (ctx->icmpv6_sock >= 0) {
            int icmp6_fl = fcntl(ctx->icmpv6_sock, F_GETFL, 0);
            if (icmp6_fl >= 0) fcntl(ctx->icmpv6_sock, F_SETFL, icmp6_fl | O_NONBLOCK);
            track_raw_socket(ctx->icmpv6_sock);  

            int icmp6_rcvbuf = 8 * 1024 * 1024;
            if (setsockopt(ctx->icmpv6_sock, SOL_SOCKET, SO_RCVBUFFORCE,
                           &icmp6_rcvbuf, sizeof(icmp6_rcvbuf)) < 0)
                setsockopt(ctx->icmpv6_sock, SOL_SOCKET, SO_RCVBUF,
                           &icmp6_rcvbuf, sizeof(icmp6_rcvbuf));
            setsockopt(ctx->icmpv6_sock, SOL_SOCKET, SO_RXQ_OVFL, &rxq_ovfl, sizeof(rxq_ovfl));
            setsockopt(ctx->icmpv6_sock, SOL_SOCKET, SO_TIMESTAMP, &ts, sizeof(ts));
            struct sock_filter icmp6_filter[] = {
                { BPF_LD  | BPF_B   | BPF_ABS,  0, 0, 0  },
                { BPF_JMP | BPF_JEQ | BPF_K,    3, 0, 1  },
                { BPF_JMP | BPF_JEQ | BPF_K,    2, 0, 2  },
                { BPF_JMP | BPF_JEQ | BPF_K,    1, 0, 3  },
                { BPF_JMP | BPF_JEQ | BPF_K,    0, 1, 4  },
                { BPF_RET | BPF_K,               0, 0, 65535},
                { BPF_RET | BPF_K,               0, 0, 0    },
            };
            struct sock_fprog icmp6_fprog = {
                .len    = static_cast<unsigned short>(
                              sizeof(icmp6_filter) / sizeof(icmp6_filter[0])),
                .filter = icmp6_filter,
            };
            if (setsockopt(ctx->icmpv6_sock, SOL_SOCKET, SO_ATTACH_FILTER,
                           &icmp6_fprog, sizeof(icmp6_fprog)) < 0) {
                std::cerr << "[GlobalRecv] ICMPv6 BPF attach failed: "
                          << strerror(errno) << " — continuing without filter\n";
            }

            for (size_t s = 0; s < GlobalRecvCtx::N_ICMPV6_SLOTS; ++s) {
                ctx->icmpv6_src_lens[s]         = sizeof(ctx->icmpv6_src_addrs[s]);
                ctx->icmpv6_iovs[s].iov_base    = ctx->icmpv6_bufs[s].data();
                ctx->icmpv6_iovs[s].iov_len     = ctx->icmpv6_bufs[s].size();
                ctx->icmpv6_msgs[s]             = {};
                ctx->icmpv6_msgs[s].msg_name    = &ctx->icmpv6_src_addrs[s];
                ctx->icmpv6_msgs[s].msg_namelen = sizeof(ctx->icmpv6_src_addrs[s]);
                ctx->icmpv6_msgs[s].msg_iov     = &ctx->icmpv6_iovs[s];
                ctx->icmpv6_msgs[s].msg_iovlen  = 1;
                ctx->icmpv6_msgs[s].msg_control    = ctx->icmpv6_cmsg_bufs[s].data();
                ctx->icmpv6_msgs[s].msg_controllen = ctx->icmpv6_cmsg_bufs[s].size();
            }
        } else {
            std::cerr << "[GlobalRecv] ICMPv6 socket failed: " << strerror(errno)
                      << " — ICMPv6 errors will not be detected\n";
        }
    }

    size_t depth = rcv_uring_depth > 0
        ? rcv_uring_depth
        : std::min<size_t>(1024, std::max<size_t>(128, target_ips.size() * 8));

    const size_t WAKE_REARM_HEADROOM =
        std::clamp<size_t>(target_ips.size() * 2, 16, 256);
    const size_t ring_depth = (has_v6_targets ? 2 * depth : depth) + WAKE_REARM_HEADROOM;
    if (enable_sqpoll) {
        struct io_uring_params sqpoll_params{};
        sqpoll_params.flags          = IORING_SETUP_SQPOLL;
        sqpoll_params.sq_thread_idle = 50;

        sqpoll_params.flags         |= IORING_SETUP_CQSIZE | IORING_SETUP_CLAMP;
        sqpoll_params.cq_entries     = static_cast<unsigned>(ring_depth * 4);
        int sqpoll_ret = io_uring_queue_init_params(ring_depth, &ctx->ring, &sqpoll_params);
        if (sqpoll_ret == 0) {
            ctx->sqpoll_active = true;
            std::cerr << "[GlobalRecv] " << color::green << "SQPOLL enabled successfully"
                      << color::reset << " (depth=" << color::green << ring_depth << color::reset << ")\n";
        } else {
            std::cerr << "[GlobalRecv] SQPOLL init failed (" << strerror(-sqpoll_ret)
                      << ") — falling back to non-SQPOLL ring\n";
            struct io_uring_params plain_params{};
            plain_params.flags = IORING_SETUP_COOP_TASKRUN | IORING_SETUP_CQSIZE | IORING_SETUP_CLAMP;
            plain_params.cq_entries = static_cast<unsigned>(ring_depth * 4);
            int plain_ret = io_uring_queue_init_params(ring_depth, &ctx->ring, &plain_params);
            if (plain_ret < 0) {
                std::cerr << "[GlobalRecv] io_uring_queue_init failed: " << strerror(-plain_ret) << "\n";
                return nullptr;
            }
        }
    } else {
            struct io_uring_params plain_params{};
            plain_params.flags = IORING_SETUP_COOP_TASKRUN | IORING_SETUP_CQSIZE | IORING_SETUP_CLAMP;
            plain_params.cq_entries = static_cast<unsigned>(ring_depth * 4);
            int plain_ret = io_uring_queue_init_params(ring_depth, &ctx->ring, &plain_params);
        if (plain_ret < 0) {
            std::cerr << "[GlobalRecv] io_uring_queue_init failed: " << strerror(-plain_ret) << "\n";
            return nullptr;
        }
    }
    ctx->valid = true;

    {
        std::vector<int> reg_fds{ ctx->tcp_sock };
        if (ctx->icmp_sock   >= 0) reg_fds.push_back(ctx->icmp_sock);
        if (ctx->tcp6_sock   >= 0) reg_fds.push_back(ctx->tcp6_sock);
        if (ctx->icmpv6_sock >= 0) reg_fds.push_back(ctx->icmpv6_sock);

        int reg_ret = io_uring_register_files(&ctx->ring, reg_fds.data(),
                                               reg_fds.size());
        if (reg_ret == 0) {
            ctx->fixed_files_active = true;
            int next_idx = 0;
            ctx->tcp_fixed_idx    = next_idx++;
            ctx->icmp_fixed_idx   = (ctx->icmp_sock   >= 0) ? next_idx++ : -1;
            ctx->tcp6_fixed_idx   = (ctx->tcp6_sock   >= 0) ? next_idx++ : -1;
            ctx->icmpv6_fixed_idx = (ctx->icmpv6_sock >= 0) ? next_idx++ : -1;
        } else {
            std::cerr << "[GlobalRecv] io_uring_register_files failed ("
                      << strerror(-reg_ret)
                      << ") — falling back to raw-fd recvmsg\n";
        }
    }

    constexpr size_t SLOT_SIZE = 16384;
    const size_t     N_SLOTS   = depth - 1 < 8 ? 8 : depth - 1 - GlobalRecvCtx::N_ICMP_SLOTS;
    ctx->buf_storage = std::make_unique<uint8_t[]>(N_SLOTS * SLOT_SIZE);
    std::memset(ctx->buf_storage.get(), 0, N_SLOTS * SLOT_SIZE);
    ctx->bufs = ctx->buf_storage.get();
    ctx->slots.resize(N_SLOTS);
    ctx->slot_armed.assign(N_SLOTS, 0);

    for (size_t s = 0; s < N_SLOTS; ++s) {
        ctx->slots[s].src_len            = sizeof(ctx->slots[s].src_addr);
        ctx->slots[s].iov.iov_base       = ctx->bufs + s * SLOT_SIZE;
        ctx->slots[s].iov.iov_len        = SLOT_SIZE;
        ctx->slots[s].msg                = {};
        ctx->slots[s].msg.msg_name       = &ctx->slots[s].src_addr;
        ctx->slots[s].msg.msg_namelen    = sizeof(ctx->slots[s].src_addr);
        ctx->slots[s].msg.msg_iov        = &ctx->slots[s].iov;
        ctx->slots[s].msg.msg_iovlen     = 1;
        ctx->slots[s].msg.msg_control    = ctx->slots[s].cmsg_buf;
        ctx->slots[s].msg.msg_controllen = sizeof(ctx->slots[s].cmsg_buf);
    }
    size_t N_SLOTS6 = 0;
    if (has_v6_targets && ctx->tcp6_sock >= 0) {
        N_SLOTS6 = N_SLOTS;
        ctx->buf6_storage = std::make_unique<uint8_t[]>(N_SLOTS6 * SLOT_SIZE);
        std::memset(ctx->buf6_storage.get(), 0, N_SLOTS6 * SLOT_SIZE);
        ctx->bufs6 = ctx->buf6_storage.get();
        ctx->slots6.resize(N_SLOTS6);
        ctx->slot6_armed.assign(N_SLOTS6, 0);

        for (size_t s = 0; s < N_SLOTS6; ++s) {
            ctx->slots6[s].src_len            = sizeof(ctx->slots6[s].src_addr);
            ctx->slots6[s].iov.iov_base       = ctx->bufs6 + s * SLOT_SIZE;
            ctx->slots6[s].iov.iov_len        = SLOT_SIZE;
            ctx->slots6[s].msg                = {};
            ctx->slots6[s].msg.msg_name       = &ctx->slots6[s].src_addr;
            ctx->slots6[s].msg.msg_namelen    = sizeof(ctx->slots6[s].src_addr);
            ctx->slots6[s].msg.msg_iov        = &ctx->slots6[s].iov;
            ctx->slots6[s].msg.msg_iovlen     = 1;
            ctx->slots6[s].msg.msg_control    = ctx->slots6[s].cmsg_buf;
            ctx->slots6[s].msg.msg_controllen = sizeof(ctx->slots6[s].cmsg_buf);
        }
    }

    for (size_t i = 0; i < target_ips.size(); ++i) {
        struct in_addr a{};
        if (inet_pton(AF_INET, target_ips[i].c_str(), &a) == 1) {
            ctx->ip_to_idx[a.s_addr] = i;
            ctx->target_queues.emplace(
                a.s_addr,
                std::make_unique<moodycamel::ConcurrentQueue<RawPacket>>(GlobalRecvCtx::TARGET_QUEUE_CAP));
            continue;
        }
        struct in6_addr a6{};
        if (inet_pton(AF_INET6, target_ips[i].c_str(), &a6) == 1) {
            IPv6Key key = make_ipv6_key(a6);
            ctx->ip_to_idx6[key] = i;
            ctx->target_queues6.emplace(
                key,
                std::make_unique<moodycamel::ConcurrentQueue<RawPacket>>(GlobalRecvCtx::TARGET_QUEUE_CAP));
        }
    }
    for (size_t s = 0; s < N_SLOTS; ++s) {
        struct io_uring_sqe *sqe = io_uring_get_sqe(&ctx->ring);
        if (!sqe) break;
        if (ctx->fixed_files_active) {
            io_uring_prep_recvmsg(sqe, ctx->tcp_fixed_idx, &ctx->slots[s].msg, 0);
            io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
        } else {
            io_uring_prep_recvmsg(sqe, ctx->tcp_sock, &ctx->slots[s].msg, 0);
        }
        io_uring_sqe_set_data64(sqe, static_cast<uint64_t>(s));
        ctx->slot_armed[s] = 1;
    }

    for (size_t s = 0; s < N_SLOTS6; ++s) {
        struct io_uring_sqe *sqe = io_uring_get_sqe(&ctx->ring);
        if (!sqe) break;
        if (ctx->fixed_files_active && ctx->tcp6_fixed_idx >= 0) {
            io_uring_prep_recvmsg(sqe, ctx->tcp6_fixed_idx, &ctx->slots6[s].msg, 0);
            io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
        } else {
            io_uring_prep_recvmsg(sqe, ctx->tcp6_sock, &ctx->slots6[s].msg, 0);
        }
        io_uring_sqe_set_data64(sqe,
            GlobalRecvCtx::TCP6_SLOT_FLAG | static_cast<uint64_t>(s));
        ctx->slot6_armed[s] = 1;
    }
    if (ctx->icmp_sock >= 0) {
        for (size_t s = 0; s < GlobalRecvCtx::N_ICMP_SLOTS; ++s) {
            struct io_uring_sqe* sqe = io_uring_get_sqe(&ctx->ring);
            if (!sqe) {
                std::cerr << "[GlobalRecv] No SQE for ICMP slot " << s << "\n";
                break;
            }
            if (ctx->fixed_files_active && ctx->icmp_fixed_idx >= 0) {
                io_uring_prep_recvmsg(sqe, ctx->icmp_fixed_idx,
                                      &ctx->icmp_msgs[s], 0);
                io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
            } else {
                io_uring_prep_recvmsg(sqe, ctx->icmp_sock,
                                      &ctx->icmp_msgs[s], 0);
            }
            io_uring_sqe_set_data64(sqe,
                GlobalRecvCtx::ICMP_SLOT_FLAG | static_cast<uint64_t>(s));
            ctx->icmp_armed[s] = 1;
        }
    }
    if (ctx->icmpv6_sock >= 0) {
        for (size_t s = 0; s < GlobalRecvCtx::N_ICMPV6_SLOTS; ++s) {
            struct io_uring_sqe* sqe = io_uring_get_sqe(&ctx->ring);
            if (!sqe) {
                std::cerr << "[GlobalRecv] No SQE for ICMPv6 slot " << s << "\n";
                break;
            }
            if (ctx->fixed_files_active && ctx->icmpv6_fixed_idx >= 0) {
                io_uring_prep_recvmsg(sqe, ctx->icmpv6_fixed_idx,
                                      &ctx->icmpv6_msgs[s], 0);
                io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
            } else {
                io_uring_prep_recvmsg(sqe, ctx->icmpv6_sock,
                                      &ctx->icmpv6_msgs[s], 0);
            }
            io_uring_sqe_set_data64(sqe,
                GlobalRecvCtx::ICMPV6_SLOT_FLAG | static_cast<uint64_t>(s));
            ctx->icmpv6_armed[s] = 1;
        }
    }

    ctx->reader_started = true;
    ctx->reader_thread  = std::thread(recv_reader_thread_func, ctx.get());

    return ctx;
}

static inline void rx_push(GlobalRecvCtx* ctx,
                           moodycamel::ConcurrentQueue<RawPacket>* q,
                           RawPacket&& pkt)
{
    if (q->try_enqueue(std::move(pkt)))
        ctx->rx_enqueued.fetch_add(1, std::memory_order_relaxed);
    else
        ctx->rx_queue_drop.fetch_add(1, std::memory_order_relaxed);
}

void recv_reader_thread_func(GlobalRecvCtx* ctx) {
    constexpr size_t SLOT_SIZE = 16384;
    struct io_uring&        ring      = ctx->ring;
    std::vector<SlotMeta>&  slots     = ctx->slots;
    uint8_t*                recv_bufs = ctx->bufs;
    const bool    rd_udp   = g_udp_mode.load(std::memory_order_relaxed);
    const uint8_t rd_proto = rd_udp ? IPPROTO_UDP : IPPROTO_TCP;
    const int     rd_min   = rd_udp ? static_cast<int>(sizeof(struct udphdr))
                                    : static_cast<int>(sizeof(struct tcphdr));

    std::vector<size_t> pending_rearm;
    std::unordered_set<size_t> pending_rearm_set; 
    uint64_t lost_slot_warnings  = 0;
    uint64_t dbg_oversized_truncated = 0;
    uint64_t dbg_rxq_ovfl_total  = 0;
    uint64_t dbg_rxq_ovfl_last_reported = 0;
    uint64_t dbg_cq_overflow_last = 0;
    uint64_t dbg_loop_iters      = 0;
    uint64_t dbg_slow_iters      = 0;
    auto     dbg_last_report     = std::chrono::steady_clock::now();

    std::unordered_set<uint32_t> woken_ips;
    std::unordered_set<IPv6Key, IPv6KeyHash> woken_ips6;
    io_uring_submit(&ring);

    while (!terminate_flag && !ctx->reader_stop.load(std::memory_order_acquire)) {
        const size_t icmp_base   = slots.size();
        const size_t tcp6_base   = icmp_base + GlobalRecvCtx::N_ICMP_SLOTS;
        const size_t icmpv6_base = tcp6_base + ctx->slots6.size();

        for (size_t pi = 0; pi < pending_rearm.size(); ) {
            size_t slot_idx = pending_rearm[pi];
            struct io_uring_sqe* rsqe = io_uring_get_sqe(&ring);
	    if (!rsqe) {
	        static uint64_t rearm_stall_count = 0;
	        if (++rearm_stall_count % 100 == 1) {
		    std::lock_guard<std::mutex> lock(cout_mutex);
		    std::cerr << "[DBG-RX7] recv ring SQ full — slot " << slot_idx
		              << " rearm deferred (stall #" << rearm_stall_count << ")\n";
	        }
	        ++pi; continue;
	    }

            if (slot_idx < slots.size()) {
                SlotMeta& sm = slots[slot_idx];
                sm.src_len            = sizeof(sm.src_addr);
                sm.msg.msg_namelen    = sizeof(sm.src_addr);
                sm.msg.msg_iovlen     = 1;
                sm.iov.iov_len        = SLOT_SIZE;
                sm.msg.msg_control    = sm.cmsg_buf;
                sm.msg.msg_controllen = sizeof(sm.cmsg_buf);
                if (ctx->fixed_files_active) {
                    io_uring_prep_recvmsg(rsqe, ctx->tcp_fixed_idx, &sm.msg, 0);
                    io_uring_sqe_set_flags(rsqe, IOSQE_FIXED_FILE);
                } else {
                    io_uring_prep_recvmsg(rsqe, ctx->tcp_sock, &sm.msg, 0);
                }
                io_uring_sqe_set_data64(rsqe, static_cast<uint64_t>(slot_idx));
                ctx->slot_armed[slot_idx] = 1;
            } else if (slot_idx < tcp6_base) {
                size_t icmp_slot = slot_idx - icmp_base;
                if (icmp_slot >= GlobalRecvCtx::N_ICMP_SLOTS) {
                    pending_rearm_set.erase(pending_rearm[pi]);
                    pending_rearm[pi] = pending_rearm.back();
                    pending_rearm.pop_back();
                    continue;
                }
                ctx->icmp_src_lens[icmp_slot]         = sizeof(ctx->icmp_src_addrs[icmp_slot]);
                ctx->icmp_msgs[icmp_slot].msg_namelen = sizeof(ctx->icmp_src_addrs[icmp_slot]);
                ctx->icmp_iovs[icmp_slot].iov_len     = ctx->icmp_bufs[icmp_slot].size();
                ctx->icmp_msgs[icmp_slot].msg_control    = ctx->icmp_cmsg_bufs[icmp_slot].data();
                ctx->icmp_msgs[icmp_slot].msg_controllen = ctx->icmp_cmsg_bufs[icmp_slot].size();
                if (ctx->fixed_files_active && ctx->icmp_fixed_idx >= 0) {
                    io_uring_prep_recvmsg(rsqe, ctx->icmp_fixed_idx,
                                          &ctx->icmp_msgs[icmp_slot], 0);
                    io_uring_sqe_set_flags(rsqe, IOSQE_FIXED_FILE);
                } else {
                    io_uring_prep_recvmsg(rsqe, ctx->icmp_sock,
                                          &ctx->icmp_msgs[icmp_slot], 0);
                }
                io_uring_sqe_set_data64(rsqe,
                    GlobalRecvCtx::ICMP_SLOT_FLAG |
                    static_cast<uint64_t>(icmp_slot));
                ctx->icmp_armed[icmp_slot] = 1;
            } else if (slot_idx < icmpv6_base) {
                size_t slot6_idx = slot_idx - tcp6_base;
                if (slot6_idx >= ctx->slots6.size()) {
                    pending_rearm_set.erase(pending_rearm[pi]);
                    pending_rearm[pi] = pending_rearm.back();
                    pending_rearm.pop_back();
                    continue;
                }
                SlotMeta6& sm6 = ctx->slots6[slot6_idx];
                sm6.src_len            = sizeof(sm6.src_addr);
                sm6.msg.msg_namelen    = sizeof(sm6.src_addr);
                sm6.msg.msg_iovlen     = 1;
                sm6.iov.iov_len        = SLOT_SIZE;
                sm6.msg.msg_control    = sm6.cmsg_buf;
                sm6.msg.msg_controllen = sizeof(sm6.cmsg_buf);
                if (ctx->fixed_files_active && ctx->tcp6_fixed_idx >= 0) {
                    io_uring_prep_recvmsg(rsqe, ctx->tcp6_fixed_idx, &sm6.msg, 0);
                    io_uring_sqe_set_flags(rsqe, IOSQE_FIXED_FILE);
                } else {
                    io_uring_prep_recvmsg(rsqe, ctx->tcp6_sock, &sm6.msg, 0);
                }
                io_uring_sqe_set_data64(rsqe,
                    GlobalRecvCtx::TCP6_SLOT_FLAG | static_cast<uint64_t>(slot6_idx));
                ctx->slot6_armed[slot6_idx] = 1;
            } else {
                size_t icmpv6_slot = slot_idx - icmpv6_base;
                if (icmpv6_slot >= GlobalRecvCtx::N_ICMPV6_SLOTS) {
                    pending_rearm_set.erase(pending_rearm[pi]);
                    pending_rearm[pi] = pending_rearm.back();
                    pending_rearm.pop_back();
                    continue;
                }
                ctx->icmpv6_src_lens[icmpv6_slot]         = sizeof(ctx->icmpv6_src_addrs[icmpv6_slot]);
                ctx->icmpv6_msgs[icmpv6_slot].msg_namelen = sizeof(ctx->icmpv6_src_addrs[icmpv6_slot]);
                ctx->icmpv6_iovs[icmpv6_slot].iov_len     = ctx->icmpv6_bufs[icmpv6_slot].size();
                ctx->icmpv6_msgs[icmpv6_slot].msg_control    = ctx->icmpv6_cmsg_bufs[icmpv6_slot].data();
                ctx->icmpv6_msgs[icmpv6_slot].msg_controllen = ctx->icmpv6_cmsg_bufs[icmpv6_slot].size();
                if (ctx->fixed_files_active && ctx->icmpv6_fixed_idx >= 0) {
                    io_uring_prep_recvmsg(rsqe, ctx->icmpv6_fixed_idx,
                                          &ctx->icmpv6_msgs[icmpv6_slot], 0);
                    io_uring_sqe_set_flags(rsqe, IOSQE_FIXED_FILE);
                } else {
                    io_uring_prep_recvmsg(rsqe, ctx->icmpv6_sock,
                                          &ctx->icmpv6_msgs[icmpv6_slot], 0);
                }
                io_uring_sqe_set_data64(rsqe,
                    GlobalRecvCtx::ICMPV6_SLOT_FLAG |
                    static_cast<uint64_t>(icmpv6_slot));
                ctx->icmpv6_armed[icmpv6_slot] = 1;
            }
            pending_rearm_set.erase(slot_idx);
            pending_rearm[pi] = pending_rearm.back();
            pending_rearm.pop_back();
        }
        struct __kernel_timespec timeout_ts = { .tv_sec = 0,
                                                .tv_nsec = 50 * 1000 * 1000 };
        const unsigned MIN_BATCH_SETTLE_US = g_cong_tune.batch_settle_us; 
        struct io_uring_cqe* cqe;
        int ret = (ring.features & IORING_FEAT_MIN_TIMEOUT)
            ? io_uring_submit_and_wait_min_timeout(&ring, &cqe, 8, &timeout_ts, MIN_BATCH_SETTLE_US, nullptr)
            : io_uring_submit_and_wait_timeout(&ring, &cqe, 1, &timeout_ts, nullptr);
        if (ret == -ETIME || ret == -EINTR) continue;
        if (ret < 0) {
            static thread_local unsigned err_cnt = 0;
            if ((err_cnt++ % 200) == 0) {          
                std::lock_guard<std::mutex> lock(cout_mutex);
                std::cerr << "[recv_reader] io_uring error: " << strerror(-ret) << "\n";
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            continue;
        }
        if (__builtin_expect(!cqe, 0)) continue;

        auto dbg_iter_start = std::chrono::steady_clock::now();
        struct CqeInfo { uint64_t user_data; int bytes; };
        constexpr size_t MAX_BATCH = 256;
        std::array<CqeInfo, MAX_BATCH> batch;
        size_t n = 0;
        batch[n++] = { io_uring_cqe_get_data64(cqe), cqe->res };
        io_uring_cqe_seen(&ring, cqe);
        struct io_uring_cqe* peeked[64];
        while (n < MAX_BATCH) {
            unsigned want = static_cast<unsigned>(
                std::min<size_t>(64, MAX_BATCH - n));
            unsigned n_peeked = io_uring_peek_batch_cqe(&ring, peeked, want);
            if (n_peeked == 0) break;

            for (unsigned pi = 0; pi < n_peeked; ++pi)
                batch[n++] = { io_uring_cqe_get_data64(peeked[pi]), peeked[pi]->res };

            io_uring_cq_advance(&ring, n_peeked);   

            if (n_peeked < want) break;   
        }

        for (size_t ci = 0; ci < n; ++ci) {
            const uint64_t ud    = batch[ci].user_data;
            const int      bytes = batch[ci].bytes;
            if (ud & GlobalRecvCtx::WAKE_ACK_FLAG) continue;
            if (ud & GlobalRecvCtx::ICMP_SLOT_FLAG) {
                const size_t icmp_slot = static_cast<size_t>(
                    ud & ~GlobalRecvCtx::ICMP_SLOT_FLAG);
                if (icmp_slot < GlobalRecvCtx::N_ICMP_SLOTS) {
                    ctx->icmp_armed[icmp_slot] = 0;
                    int64_t icmp_rx_us = 0;
                    if (bytes > 0) {
                        for (struct cmsghdr* c = CMSG_FIRSTHDR(&ctx->icmp_msgs[icmp_slot]);
                             c; c = CMSG_NXTHDR(&ctx->icmp_msgs[icmp_slot], c)) {
                            if (c->cmsg_level != SOL_SOCKET) continue;
                            if (c->cmsg_type == SO_TIMESTAMP && c->cmsg_len >= CMSG_LEN(sizeof(struct timeval))) {
                                struct timeval tv4{};
                                std::memcpy(&tv4, CMSG_DATA(c), sizeof(tv4));
                                icmp_rx_us = static_cast<int64_t>(tv4.tv_sec) * 1'000'000LL + tv4.tv_usec;
                            } else if (c->cmsg_type == SO_RXQ_OVFL) {
                                uint32_t ovfl_i4 = 0;
                                std::memcpy(&ovfl_i4, CMSG_DATA(c), sizeof(ovfl_i4));
                                if (ovfl_i4 > 0)
                                    ctx->rx_kernel_ovfl_icmp.store(ovfl_i4, std::memory_order_relaxed);
                            }
                        }
                    }
                    do {
                        if (bytes <= 0) break;

                        const uint8_t* pkt  = ctx->icmp_bufs[icmp_slot].data();
                        const int      plen = bytes;

                        if (plen < static_cast<int>(sizeof(struct ip))) break;
                        const struct ip* outer_iph =
                            reinterpret_cast<const struct ip*>(pkt);
                        const int outer_iphlen = outer_iph->ip_hl * 4;
                        if (outer_iphlen < static_cast<int>(sizeof(struct ip))) break;

                        if (plen < outer_iphlen +
                                static_cast<int>(sizeof(struct icmphdr))) break;

                        const int inner_off = outer_iphlen +
                            static_cast<int>(sizeof(struct icmphdr));
                        if (plen < inner_off +
                                static_cast<int>(sizeof(struct ip)) + 8) break;

                        const struct ip* inner_iph =
                            reinterpret_cast<const struct ip*>(pkt + inner_off);
                        const int inner_iphlen = inner_iph->ip_hl * 4;
                        if (plen < inner_off + inner_iphlen + 8) break;

                        auto* q = ctx->queue_for(inner_iph->ip_dst.s_addr);
                        if (q) {
                            RawPacket pkt_out;
                            pkt_out.pkt_type = RawPacket::PktType::ICMP;
                            const int copy_len =
                                (plen <= static_cast<int>(RawPacket::MAX_LEN))
                                ? plen : static_cast<int>(RawPacket::MAX_LEN);
                            std::memcpy(pkt_out.data, pkt, copy_len);
                            pkt_out.len = copy_len;
                            pkt_out.kernel_rx_us = icmp_rx_us;
                            rx_push(ctx, q, std::move(pkt_out));
                            woken_ips.insert(inner_iph->ip_dst.s_addr);
                        }
                    } while (false);
                    ctx->icmp_src_lens[icmp_slot] =
                        sizeof(ctx->icmp_src_addrs[icmp_slot]);
                    ctx->icmp_msgs[icmp_slot].msg_namelen =
                        sizeof(ctx->icmp_src_addrs[icmp_slot]);
                    ctx->icmp_iovs[icmp_slot].iov_len =
                        ctx->icmp_bufs[icmp_slot].size();
                    ctx->icmp_msgs[icmp_slot].msg_iovlen = 1;
                    ctx->icmp_msgs[icmp_slot].msg_control    = ctx->icmp_cmsg_bufs[icmp_slot].data();
                    ctx->icmp_msgs[icmp_slot].msg_controllen = ctx->icmp_cmsg_bufs[icmp_slot].size();
                    {
                        struct io_uring_sqe* rsqe = io_uring_get_sqe(&ring);
                        if (rsqe) {
                            if (ctx->fixed_files_active && ctx->icmp_fixed_idx >= 0) {
                                io_uring_prep_recvmsg(rsqe, ctx->icmp_fixed_idx,
                                                      &ctx->icmp_msgs[icmp_slot], 0);
                                io_uring_sqe_set_flags(rsqe, IOSQE_FIXED_FILE);
                            } else {
                                io_uring_prep_recvmsg(rsqe, ctx->icmp_sock,
                                                      &ctx->icmp_msgs[icmp_slot], 0);
                            }
                            io_uring_sqe_set_data64(rsqe,
                                GlobalRecvCtx::ICMP_SLOT_FLAG |
                                static_cast<uint64_t>(icmp_slot));
                            ctx->icmp_armed[icmp_slot] = 1;
                        } else {
                            size_t icmp_sentinel = slots.size() + icmp_slot;
                            if (pending_rearm_set.insert(icmp_sentinel).second)
                                pending_rearm.push_back(icmp_sentinel);
                        }
                    }
                }
                continue;
            }
            if (ud & GlobalRecvCtx::ICMPV6_SLOT_FLAG) {
                const size_t icmpv6_slot = static_cast<size_t>(
                    ud & ~GlobalRecvCtx::ICMPV6_SLOT_FLAG);
                if (icmpv6_slot < GlobalRecvCtx::N_ICMPV6_SLOTS) {
                    ctx->icmpv6_armed[icmpv6_slot] = 0;
                    int64_t icmpv6_rx_us = 0;
                    if (bytes > 0) {
                        for (struct cmsghdr* c = CMSG_FIRSTHDR(&ctx->icmpv6_msgs[icmpv6_slot]);
                             c; c = CMSG_NXTHDR(&ctx->icmpv6_msgs[icmpv6_slot], c)) {
                            if (c->cmsg_level != SOL_SOCKET) continue;
                            if (c->cmsg_type == SO_TIMESTAMP && c->cmsg_len >= CMSG_LEN(sizeof(struct timeval))) {
                                struct timeval tv6{};
                                std::memcpy(&tv6, CMSG_DATA(c), sizeof(tv6));
                                icmpv6_rx_us = static_cast<int64_t>(tv6.tv_sec) * 1'000'000LL + tv6.tv_usec;
                            } else if (c->cmsg_type == SO_RXQ_OVFL) {
                                uint32_t ovfl_i6 = 0;
                                std::memcpy(&ovfl_i6, CMSG_DATA(c), sizeof(ovfl_i6));
                                if (ovfl_i6 > 0)
                                    ctx->rx_kernel_ovfl_icmp6.store(ovfl_i6, std::memory_order_relaxed);
                            }
                        }
                    }
                    do {
                        if (bytes <= 0) break;

                        const uint8_t* pkt  = ctx->icmpv6_bufs[icmpv6_slot].data();
                        const int      plen = bytes;
                        constexpr int ICMP6_HDR_LEN = 8; 
                        if (plen < ICMP6_HDR_LEN + static_cast<int>(sizeof(struct ip6_hdr)) + 8) break;

                        const struct ip6_hdr* inner_ip6h =
                            reinterpret_cast<const struct ip6_hdr*>(pkt + ICMP6_HDR_LEN);

                        IPv6Key key = make_ipv6_key(inner_ip6h->ip6_dst);
                        auto* q = ctx->queue_for6(key);
                        if (q) {
                            RawPacket pkt_out;
                            pkt_out.pkt_type = RawPacket::PktType::ICMPV6;
                            const int copy_len =
                                (plen <= static_cast<int>(RawPacket::MAX_LEN))
                                ? plen : static_cast<int>(RawPacket::MAX_LEN);
                            std::memcpy(pkt_out.data, pkt, copy_len);
                            pkt_out.len = copy_len;
                            pkt_out.kernel_rx_us = icmpv6_rx_us;
                            if (ctx->icmpv6_msgs[icmpv6_slot].msg_namelen >= sizeof(struct sockaddr_in6) &&
                                ctx->icmpv6_src_addrs[icmpv6_slot].sin6_family == AF_INET6) {
                                pkt_out.src_family = AF_INET6;
                                memcpy(pkt_out.src_addr, &ctx->icmpv6_src_addrs[icmpv6_slot].sin6_addr, 16);
                            }
                            rx_push(ctx, q, std::move(pkt_out));
                            woken_ips6.insert(key);
                        }
                    } while (false);

                    ctx->icmpv6_src_lens[icmpv6_slot] =
                        sizeof(ctx->icmpv6_src_addrs[icmpv6_slot]);
                    ctx->icmpv6_msgs[icmpv6_slot].msg_namelen =
                        sizeof(ctx->icmpv6_src_addrs[icmpv6_slot]);
                    ctx->icmpv6_iovs[icmpv6_slot].iov_len =
                        ctx->icmpv6_bufs[icmpv6_slot].size();
                    ctx->icmpv6_msgs[icmpv6_slot].msg_iovlen = 1;
                    ctx->icmpv6_msgs[icmpv6_slot].msg_control    = ctx->icmpv6_cmsg_bufs[icmpv6_slot].data();
                    ctx->icmpv6_msgs[icmpv6_slot].msg_controllen = ctx->icmpv6_cmsg_bufs[icmpv6_slot].size();
                    {
                        struct io_uring_sqe* rsqe = io_uring_get_sqe(&ring);
                        if (rsqe) {
                            if (ctx->fixed_files_active && ctx->icmpv6_fixed_idx >= 0) {
                                io_uring_prep_recvmsg(rsqe, ctx->icmpv6_fixed_idx,
                                                      &ctx->icmpv6_msgs[icmpv6_slot], 0);
                                io_uring_sqe_set_flags(rsqe, IOSQE_FIXED_FILE);
                            } else {
                                io_uring_prep_recvmsg(rsqe, ctx->icmpv6_sock,
                                                      &ctx->icmpv6_msgs[icmpv6_slot], 0);
                            }
                            io_uring_sqe_set_data64(rsqe,
                                GlobalRecvCtx::ICMPV6_SLOT_FLAG |
                                static_cast<uint64_t>(icmpv6_slot));
                            ctx->icmpv6_armed[icmpv6_slot] = 1;
                        } else {
                            size_t icmpv6_sentinel = slots.size() + GlobalRecvCtx::N_ICMP_SLOTS
                                                    + ctx->slots6.size() + icmpv6_slot;
                            if (pending_rearm_set.insert(icmpv6_sentinel).second)
                                pending_rearm.push_back(icmpv6_sentinel);
                        }
                    }
                }
                continue;
            }
            if (ud & GlobalRecvCtx::TCP6_SLOT_FLAG) {
                const size_t slot6_idx  = static_cast<size_t>(ud & ~GlobalRecvCtx::TCP6_SLOT_FLAG);
                const int    tcp6_bytes = bytes;
                if (slot6_idx >= ctx->slots6.size()) continue;
                ctx->slot6_armed[slot6_idx] = 0;
                SlotMeta6& sm6 = ctx->slots6[slot6_idx];

                if (tcp6_bytes == -ENETDOWN || tcp6_bytes == -ENETUNREACH ||
                    tcp6_bytes == -ENONET) {
                    if (!network_disconnect_flag.exchange(true)) {
                        std::lock_guard<std::mutex> lock(cout_mutex);
                        std::cerr << "\n[!] Network disconnected — exiting\n";
                    }
                    terminate_flag.store(true);
                    break;
                }

                if (tcp6_bytes > 0) {
                    const bool tcp6_was_oversized =
                        tcp6_bytes > static_cast<int>(RawPacket::MAX_LEN);
                    const int  tcp6_use_bytes = tcp6_was_oversized
                        ? static_cast<int>(RawPacket::MAX_LEN) : tcp6_bytes;
                    if (tcp6_was_oversized) {
                        ++dbg_oversized_truncated;
                        ctx->rx_truncated.fetch_add(1, std::memory_order_relaxed);
                    }
                    const char* buffer6 = reinterpret_cast<const char*>(
                        ctx->bufs6 + slot6_idx * SLOT_SIZE);

                    if (tcp6_use_bytes >= rd_min) {
                        IPv6Key key = make_ipv6_key(sm6.src_addr.sin6_addr);
                        auto* q = ctx->queue_for6(key);
                        if (q) {
                            RawPacket pkt;
                            pkt.pkt_type = RawPacket::PktType::TCP6;
                            pkt.len      = tcp6_use_bytes;
                            std::memcpy(pkt.data, buffer6, tcp6_use_bytes);

                            int64_t kernel_rx_us = 0;
                            for (struct cmsghdr* c = CMSG_FIRSTHDR(&sm6.msg);
                                 c; c = CMSG_NXTHDR(&sm6.msg, c)) {
                                 if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_HOPLIMIT &&
                                     c->cmsg_len >= CMSG_LEN(sizeof(int))) {
                                     int hl = 0;
                                     std::memcpy(&hl, CMSG_DATA(c), sizeof(hl));
                                     if (hl >= 0 && hl <= 255) pkt.hop_limit = static_cast<uint8_t>(hl);
                                     continue;
                                 }
                                if (c->cmsg_level != SOL_SOCKET) continue;
                                if (c->cmsg_type == SO_TIMESTAMP && c->cmsg_len >= CMSG_LEN(sizeof(struct timeval))) {
                                    struct timeval* tv =
                                        reinterpret_cast<struct timeval*>(CMSG_DATA(c));
                                    kernel_rx_us =
                                        static_cast<int64_t>(tv->tv_sec) * 1'000'000LL +
                                        static_cast<int64_t>(tv->tv_usec);
                                } else if (c->cmsg_type == SO_RXQ_OVFL && c->cmsg_len >= CMSG_LEN(sizeof(uint32_t))) {
                                    uint32_t ovfl6 = 0;
                                    std::memcpy(&ovfl6, CMSG_DATA(c), sizeof(ovfl6));
                                    if (ovfl6 > 0)
                                        ctx->rx_kernel_ovfl_v6.store(ovfl6, std::memory_order_relaxed);
                                }
                            }
                            pkt.kernel_rx_us = kernel_rx_us;
                            rx_push(ctx, q, std::move(pkt));
                            woken_ips6.insert(key);
                        } else {
                            ctx->rx_ignored.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                }

                sm6.src_len            = sizeof(sm6.src_addr);
                sm6.msg.msg_namelen    = sizeof(sm6.src_addr);
                sm6.msg.msg_iovlen     = 1;
                sm6.iov.iov_len        = SLOT_SIZE;
                sm6.msg.msg_control    = sm6.cmsg_buf;
                sm6.msg.msg_controllen = sizeof(sm6.cmsg_buf);
                {
                    struct io_uring_sqe* rsqe = io_uring_get_sqe(&ring);
                    if (rsqe) {
                        if (ctx->fixed_files_active && ctx->tcp6_fixed_idx >= 0) {
                            io_uring_prep_recvmsg(rsqe, ctx->tcp6_fixed_idx, &sm6.msg, 0);
                            io_uring_sqe_set_flags(rsqe, IOSQE_FIXED_FILE);
                        } else {
                            io_uring_prep_recvmsg(rsqe, ctx->tcp6_sock, &sm6.msg, 0);
                        }
                        io_uring_sqe_set_data64(rsqe,
                            GlobalRecvCtx::TCP6_SLOT_FLAG | static_cast<uint64_t>(slot6_idx));
                        ctx->slot6_armed[slot6_idx] = 1;
                    } else {
                        size_t tcp6_sentinel = slots.size() + GlobalRecvCtx::N_ICMP_SLOTS + slot6_idx;
                        if (pending_rearm_set.insert(tcp6_sentinel).second)
                            pending_rearm.push_back(tcp6_sentinel);
                    }
                }
                continue;
            }

            const size_t slot_idx  = static_cast<size_t>(ud);
            const int    tcp_bytes = bytes;

            if (slot_idx >= slots.size()) continue;
            ctx->slot_armed[slot_idx] = 0;
            SlotMeta& sm = slots[slot_idx];

            if (tcp_bytes == -ENETDOWN || tcp_bytes == -ENETUNREACH ||
                tcp_bytes == -ENONET) {
                if (!network_disconnect_flag.exchange(true)) {
                    std::lock_guard<std::mutex> lock(cout_mutex);
                    std::cerr << "\n[!] Network disconnected — exiting\n";
                }
                terminate_flag.store(true);
                break;
            }

            if (tcp_bytes > 0) {
                const bool tcp_was_oversized =
                    tcp_bytes > static_cast<int>(RawPacket::MAX_LEN);
                const int  tcp_use_bytes = tcp_was_oversized
                    ? static_cast<int>(RawPacket::MAX_LEN) : tcp_bytes;
                if (tcp_was_oversized) {
                    ++dbg_oversized_truncated;
                    ctx->rx_truncated.fetch_add(1, std::memory_order_relaxed);
                    if (dbg_oversized_truncated <= 10 || dbg_oversized_truncated % 1000 == 0) {
                        std::lock_guard<std::mutex> lock(cout_mutex);
                        std::cerr << "[DBG-RX8] oversized packet truncated: " << tcp_bytes
                                  << " bytes > MAX_LEN=" << RawPacket::MAX_LEN
                                  << " (total truncated=" << dbg_oversized_truncated << ")\n";
                    }
                }
                const char* buffer = reinterpret_cast<const char*>(
                    recv_bufs + slot_idx * SLOT_SIZE);
                const struct ip* iph = reinterpret_cast<const struct ip*>(buffer);
                int iphdrlen = iph->ip_hl * 4;

                if (iphdrlen >= static_cast<int>(sizeof(struct ip)) &&
                    iphdrlen <= tcp_use_bytes &&
                    iph->ip_p == rd_proto &&
                    tcp_use_bytes >= iphdrlen +
                        rd_min)
                {
                    auto* q = ctx->queue_for(iph->ip_src.s_addr);
                    if (q) {
                        RawPacket pkt;
                        pkt.pkt_type = RawPacket::PktType::TCP;
                        pkt.len      = tcp_use_bytes;
                        std::memcpy(pkt.data, buffer, tcp_use_bytes);

                        int64_t kernel_rx_us = 0;
                        for (struct cmsghdr* c = CMSG_FIRSTHDR(&sm.msg);
                             c; c = CMSG_NXTHDR(&sm.msg, c)) {
                            if (c->cmsg_level != SOL_SOCKET) continue;
                            if (c->cmsg_type == SO_TIMESTAMP) {
                                struct timeval* tv =
                                    reinterpret_cast<struct timeval*>(
                                        CMSG_DATA(c));
                                kernel_rx_us =
                                    static_cast<int64_t>(tv->tv_sec)
                                    * 1'000'000LL +
                                    static_cast<int64_t>(tv->tv_usec);
                            } else if (c->cmsg_type == SO_RXQ_OVFL) {
                                uint32_t ovfl = 0;
                                std::memcpy(&ovfl, CMSG_DATA(c), sizeof(ovfl));
                                if (ovfl > 0) {
                                    dbg_rxq_ovfl_total = ovfl;
                                    ctx->rx_kernel_ovfl_v4.store(ovfl, std::memory_order_relaxed);
                                    if (ovfl != dbg_rxq_ovfl_last_reported) {
                                        dbg_rxq_ovfl_last_reported = ovfl;
                                        std::lock_guard<std::mutex> lock(cout_mutex);
                                        std::cerr << "[DBG-RX9] kernel dropped " << ovfl
                                                  << " packet(s) — recv buffer overflow\n";
                                    }
                                }
                            }
                        }
                        pkt.kernel_rx_us = kernel_rx_us;
                        rx_push(ctx, q, std::move(pkt));
                        woken_ips.insert(iph->ip_src.s_addr);
                    } else {
                        ctx->rx_ignored.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            } else if (tcp_bytes < 0 &&
                       tcp_bytes != -EAGAIN &&
                       tcp_bytes != -EWOULDBLOCK &&
                       tcp_bytes != -EINTR) {
                std::lock_guard<std::mutex> lock(cout_mutex);
                std::cerr << "[recv_reader] recvmsg error: "
                          << strerror(-tcp_bytes) << "\n";
            }

            sm.src_len            = sizeof(sm.src_addr);
            sm.msg.msg_namelen    = sizeof(sm.src_addr);
            sm.msg.msg_iovlen     = 1;
            sm.iov.iov_len        = SLOT_SIZE;
            sm.msg.msg_control    = sm.cmsg_buf;
            sm.msg.msg_controllen = sizeof(sm.cmsg_buf);

            {
                struct io_uring_sqe* rsqe = io_uring_get_sqe(&ring);
                if (rsqe) {
                    if (ctx->fixed_files_active) {
                        io_uring_prep_recvmsg(rsqe, ctx->tcp_fixed_idx, &sm.msg, 0);
                        io_uring_sqe_set_flags(rsqe, IOSQE_FIXED_FILE);
                    } else {
                        io_uring_prep_recvmsg(rsqe, ctx->tcp_sock, &sm.msg, 0);
                    }
                    io_uring_sqe_set_data64(rsqe, static_cast<uint64_t>(slot_idx));
                    ctx->slot_armed[slot_idx] = 1;
                } else {
                    if (pending_rearm_set.insert(slot_idx).second)
                        pending_rearm.push_back(slot_idx);
                    ++lost_slot_warnings;
                    ctx->rx_slot_starved.fetch_add(1, std::memory_order_relaxed);
                    if (lost_slot_warnings <= 10 ||
                        lost_slot_warnings % 1000 == 0) {
                        std::lock_guard<std::mutex> lock(cout_mutex);
                        std::cerr << "[recv_reader] slot " << slot_idx
                                  << " deferred re-arm (count="
                                  << lost_slot_warnings << ")\n";
                    }
                }
            }
        }
        if (!woken_ips.empty()) {
            std::shared_lock idle_lock(ctx->idle_ring_mu);
            bool queued_wake = false;
            for (uint32_t wip : woken_ips) {
                auto it = ctx->idle_ring_fds.find(wip);
                if (it == ctx->idle_ring_fds.end()) continue;

                struct io_uring_sqe* wsqe = io_uring_get_sqe(&ring);
                if (!wsqe) break;

                io_uring_prep_msg_ring(wsqe, it->second, 0,
                                        GlobalRecvCtx::WAKE_ACK_FLAG, 0);
                io_uring_sqe_set_data64(wsqe, GlobalRecvCtx::WAKE_ACK_FLAG);
                queued_wake = true;
            }
            if (queued_wake) {
                int wret = io_uring_submit(&ring);
                if (wret < 0) {
                    std::lock_guard<std::mutex> lock(cout_mutex);
                    std::cerr << "[recv_reader] MSG_RING submit: "
                              << strerror(-wret) << "\n";
                }
                if (ctx->sqpoll_active) {
                    const auto wake_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(100);
                    while (io_uring_sq_ready(&ring) > 0 && std::chrono::steady_clock::now() < wake_deadline)
                        std::this_thread::yield();
                }
            }
            woken_ips.clear();
        }
        if (!woken_ips6.empty()) {
            std::shared_lock idle_lock(ctx->idle_ring_mu);
            bool queued_wake = false;
            for (const IPv6Key& wip : woken_ips6) {
                auto it = ctx->idle_ring_fds6.find(wip);
                if (it == ctx->idle_ring_fds6.end()) continue;

                struct io_uring_sqe* wsqe = io_uring_get_sqe(&ring);
                if (!wsqe) break;

                io_uring_prep_msg_ring(wsqe, it->second, 0,
                                        GlobalRecvCtx::WAKE_ACK_FLAG, 0);
                io_uring_sqe_set_data64(wsqe, GlobalRecvCtx::WAKE_ACK_FLAG);
                queued_wake = true;
            }
            if (queued_wake) {
                int wret = io_uring_submit(&ring);
                if (wret < 0) {
                    std::lock_guard<std::mutex> lock(cout_mutex);
                    std::cerr << "[recv_reader] MSG_RING submit (v6): "
                              << strerror(-wret) << "\n";
                }
                if (ctx->sqpoll_active) {
                    const auto wake_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(100);
                    while (io_uring_sq_ready(&ring) > 0 && std::chrono::steady_clock::now() < wake_deadline)
                        std::this_thread::yield();
                }
            }
            woken_ips6.clear();
        }
        if (ring.cq.koverflow) {
            const uint64_t cur = *ring.cq.koverflow;
            if (cur != dbg_cq_overflow_last) {
                ctx->rx_cq_overflow.store(cur, std::memory_order_relaxed);
                // A dropped CQE cannot be traced to its slot, and re-arming a slot that
                // may still be armed would let two receives write one buffer.
                std::lock_guard<std::mutex> lock(cout_mutex);
                std::cerr << "[recv_reader] WARNING: " << (cur - dbg_cq_overflow_last)
                          << " completion(s) dropped (CQ overflow); affected receive slots stay "
                             "idle and results may be incomplete — increase the receive ring depth\n";
                dbg_cq_overflow_last = cur;
            }
        }

        auto dbg_iter_dur = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - dbg_iter_start).count();
        ++dbg_loop_iters;
        if (dbg_iter_dur > 20) ++dbg_slow_iters;

        auto dbg_now = std::chrono::steady_clock::now();
        if (dbg_now - dbg_last_report > std::chrono::seconds(2)) {
            std::lock_guard<std::mutex> lock(cout_mutex);
            dbg_last_report = dbg_now;
        }
    }
}

void worker_thread(const char *ip, uint32_t local_ip, const char* source_ip, const std::vector<int>& ports, 
                   std::mt19937 &rng, PacketBufferPool &pool, int send_sock, RecPross &result, size_t main_batch_size, uint32_t seq_num,
                   uint16_t win_size, int ip_version, bool print_individual_closed_filtered, bool print_filtered_if_few, struct io_uring *send_ring, bool fast_scan,
                   ScanType scan_type, uint8_t custom_ttl, uint8_t custom_dscp,uint16_t custom_ip_flags,IpIdMode ip_id_mode, uint16_t fixed_ip_id,
                   const TcpBuildOptions& opts,
                   int user_rcvbuf_size,
                   size_t send_uring_depth, size_t rcv_uring_depth,
                   uint16_t source_port, bool debug_packet,bool debug_rtt,bool debug_wsn,bool debug_ttl,bool debug_demux,bool debug_strack,bool debug_send,bool frag_out_of_order,bool frag_overlap, uint16_t frag_overlap_bytes,bool frag_zof,
                   const SportRangeConfig& sport_range_cfg,const GsportConfig& gsport_cfg,int initial_rtt_ms,int port_timeout_min_ms, int
                   port_timeout_max_ms,RateConfig rate_config,JitterConfig jitter_config,BatchDelayConfig batch_delay_config,
                   BandwidthConfig bandwidth_config,bool is_threaded,GlobalRecvCtx* g_recv,
                   GlobalSendCtx* g_send,
                   int sock6, const uint8_t* src_ip6) {
                   
    const bool&        use_manual_tcp_checksum = opts.use_manual_tcp_checksum;
    const uint16_t&    manual_tcp_checksum     = opts.manual_tcp_checksum;
    const uint8_t&     window_scale            = opts.window_scale;
    const uint16_t&    mss_value               = opts.mss_value;
    const uint32_t&    timestamp_val           = opts.timestamp_val;
    const uint32_t&    timestamp_ecr_custom    = opts.timestamp_ecr_custom;
    const uint16_t&    nops_count              = opts.nops_count;
    const bool&        sack_permitted          = opts.sack_permitted;
    const std::string& custom_data             = opts.custom_data;
    const uint16_t&    data_length             = opts.data_length;
    const bool&        use_custom_data         = opts.use_custom_data;
    const bool&        generate_random_data    = opts.generate_random_data;
    const bool&        use_badsum              = opts.use_badsum;
    const uint16_t&    custom_badsum_value     = opts.custom_badsum_value;
    const bool&        badsum_value_set        = opts.badsum_value_set;
    const bool&        use_partial_badsum      = opts.use_partial_badsum;
    const std::string& partial_badsum_type     = opts.partial_badsum_type;
    const bool&        use_tfo_cookie          = opts.use_tfo_cookie;
    const bool&        tfo_cookie_as_hex       = opts.tfo_cookie_as_hex;
    const bool&        tfo_cookie_random       = opts.tfo_cookie_random;
    const std::string& tfo_cookie_str          = opts.tfo_cookie_str;
    const uint64_t&    tfo_cookie_num          = opts.tfo_cookie_num;
    const size_t&      tfo_cookie_length       = opts.tfo_cookie_length;
    const bool&        use_fragmentation       = opts.use_fragmentation;
    const uint16_t&    frag_size               = opts.frag_size;
    const uint16_t&    mtu_size                = opts.mtu_size;
    const bool&        use_ip_tos              = opts.use_ip_tos;
    const uint8_t&     custom_ip_tos_byte      = opts.custom_ip_tos_byte;
    const PacketLengthConfig& packet_length_config = opts.packet_length_config;

    size_t effective_batch_size = main_batch_size;
    if (ports.empty() || terminate_flag) {
        return;
    }
    if (effective_batch_size == 0) {
        effective_batch_size = std::min<size_t>(ports.size(), 256);
    }
    RateLimiterState rate_state;
    BandwidthLimiterState& bandwidth_state = global_bandwidth_limiter();
    bandwidth_state.configure(bandwidth_config);
    uint32_t effective_src_ip = local_ip;
    if (source_ip && strlen(source_ip) > 0) {
        struct in_addr addr;
        if (inet_pton(AF_INET, source_ip, &addr) == 1) {
            effective_src_ip = addr.s_addr;
        } else {
             std::cerr << "Invalid source IP: " << source_ip << std::endl;
            return;
        }
    }
    static const std::unordered_map<ScanType, std::string> scan_names = {
        {ScanType::SYN, "SYN"}, {ScanType::FIN, "FIN"}, {ScanType::ACK, "ACK"},
        {ScanType::NULL_SCAN, "NULL"}, {ScanType::XMAS, "XMAS"}, {ScanType::WINDOW, "WINDOW"},
        {ScanType::MAIMON, "MAIMON"}, {ScanType::CWR, "CWR"}, {ScanType::ECE, "ECE"},
        {ScanType::URG, "URG"}, {ScanType::PSH, "PSH"}, {ScanType::HANUMAN, "HANUMAN"},
        {ScanType::KAKABHUSUNDI, "KAKABHUSUNDI"}, {ScanType::GANESH, "GANESH"},
        {ScanType::RAM, "RAM"}, {ScanType::GARUD, "GARUD"}, {ScanType::JATAYU, "JATAYU"}, {ScanType::UDP, "UDP"}
    };
    std::string scan_name = [&]() -> std::string {
        auto it = scan_names.find(scan_type);
        return it != scan_names.end() ? it->second : "UNKNOWN";
    }();
    
    if (ports.size() > 1) {
        if (is_threaded) {
            result.output_buffer += capture_output(PrintOutputType::SCAN_HEADER, ip, 0, "", "", scan_name,
                                                   0, ports.size(), 0, 0, 0, 0, "", "", 0.0, "", false, true);
        } else {
            print_output(PrintOutputType::SCAN_HEADER, ip, 0, "", "", scan_name,
                         0, ports.size(), 0, 0, 0, 0, "", "", 0.0, "", false, true);
        }
    }
    std::uniform_int_distribution<uint32_t> seq_dist(0, 4294967295U);
    const size_t total_ports = ports.size();
    struct BatchRange { size_t start, end; };
    std::vector<BatchRange> batches;
    if (total_ports > 0) {
        const size_t num_batches = (total_ports + effective_batch_size - 1) / effective_batch_size;
        const size_t base_size   = total_ports / num_batches;
        const size_t extra       = total_ports % num_batches;
        batches.reserve(num_batches);
        size_t pos = 0;
        for (size_t i = 0; i < num_batches; ++i) {
            size_t this_size = base_size + (i < extra ? 1 : 0);
            batches.push_back({pos, pos + this_size});
            pos += this_size;
        }
    }
    
    if (!g_recv || !g_recv->valid) {
        std::lock_guard<std::mutex> lock(cout_mutex);
        std::cerr << "[worker_thread] g_recv not initialised — aborting\n";
        return;
    }
    struct io_uring idle_ring{};
    int  idle_ring_init_ret = io_uring_queue_init(2, &idle_ring, 0);
    bool idle_ring_ok       = (idle_ring_init_ret == 0);
    if (!idle_ring_ok) {
        std::lock_guard<std::mutex> lock(cout_mutex);
        std::cerr << "[worker_thread] idle_ring init failed for " << ip
                   << ": " << strerror(-idle_ring_init_ret)
                   << " — falling back to clock_nanosleep polling\n";
    }

    uint32_t dest_ip_key = 0;
    bool     dest_ip_key6_valid = false;
    IPv6Key  dest_ip_key6{};
    {
        struct in_addr addr{};
        if (inet_pton(AF_INET, ip, &addr) == 1) {
            dest_ip_key = addr.s_addr;
        } else {
            struct in6_addr addr6{};
            if (inet_pton(AF_INET6, ip, &addr6) == 1) {
                dest_ip_key6       = make_ipv6_key(addr6);
                dest_ip_key6_valid = true;
            }
        }
    }
    if (idle_ring_ok && dest_ip_key != 0) {
        g_recv->register_idle_ring(dest_ip_key, idle_ring.ring_fd);
    }
    if (idle_ring_ok && dest_ip_key6_valid) {
        g_recv->register_idle_ring6(dest_ip_key6, idle_ring.ring_fd);
    }

    struct IcmpIdleRingGuard {
        struct io_uring* r; bool ok;
        GlobalRecvCtx* g_recv; uint32_t key;
        bool key6_valid; IPv6Key key6;
        ~IcmpIdleRingGuard() {
            if (g_recv && key != 0) g_recv->unregister_idle_ring(key);
            if (g_recv && key6_valid) g_recv->unregister_idle_ring6(key6);
            if (ok) io_uring_queue_exit(r);
        }
    } idle_ring_guard{&idle_ring, idle_ring_ok, g_recv, dest_ip_key,
                       dest_ip_key6_valid, dest_ip_key6};
    
    RTTTracker shared_rtt_tracker(initial_rtt_ms);
    RetryBudgetState retry_budget;
    const uint32_t shared_tsval_offset = static_cast<uint32_t>(rng());
    const bool want_full_details = debug_packet || debug_wsn || g_os_detect;
    uint64_t pending_dispatch_delay_us = 0;   
    for (const auto& range : batches) {
        if (terminate_flag) break;
        if (range.start >= range.end) continue;
        std::span<const int> batch_ports(ports.data() + range.start, range.end - range.start);
        size_t scan_batch_size = std::min(effective_batch_size, batch_ports.size());
        if (is_threaded) {
            tl_port_output_buf = &result.output_buffer;
        }
        global_deadline_pacer().begin_batch();  
        RecPross batch_result = receive_response(ip, batch_ports, effective_src_ip, rng, pool, 
                                 send_sock, source_port, seq_num, win_size, print_individual_closed_filtered, print_filtered_if_few,send_ring, fast_scan, scan_batch_size, scan_type,
                                 custom_ttl,custom_dscp,custom_ip_flags, ip_id_mode, fixed_ip_id,
                                 opts, shared_rtt_tracker, shared_tsval_offset, retry_budget,
                                   debug_rtt,debug_ttl,debug_demux,debug_strack,frag_out_of_order,frag_overlap, frag_overlap_bytes,frag_zof,sport_range_cfg,gsport_cfg,initial_rtt_ms,port_timeout_min_ms,port_timeout_max_ms,rate_config,jitter_config,batch_delay_config,
                                 g_recv,g_send, idle_ring_ok ? &idle_ring : nullptr, &rate_state,
                                 bandwidth_config, &bandwidth_state,
                                 pending_dispatch_delay_us, debug_send, sock6, src_ip6,
                                 want_full_details);
        pending_dispatch_delay_us = 0;   
        if (is_threaded) {
            tl_port_output_buf = nullptr;
        }
                                 
        result.closed_ports += batch_result.closed_ports;
        result.open_ports.insert(result.open_ports.end(), batch_result.open_ports.begin(), batch_result.open_ports.end());
        result.filtered_ports.insert(result.filtered_ports.end(), batch_result.filtered_ports.begin(), batch_result.filtered_ports.end());
        if (!batch_result.closed_list.empty())
            result.closed_list.insert(result.closed_list.end(), batch_result.closed_list.begin(), batch_result.closed_list.end());
        if (!batch_result.open_filtered_ports.empty())
            result.open_filtered_ports.insert(result.open_filtered_ports.end(),
                batch_result.open_filtered_ports.begin(), batch_result.open_filtered_ports.end());
        if (!batch_result.unfiltered_list.empty())
            result.unfiltered_list.insert(result.unfiltered_list.end(), batch_result.unfiltered_list.begin(), batch_result.unfiltered_list.end());
        result.icmp_filter_reasons.insert(
            batch_result.icmp_filter_reasons.begin(),
            batch_result.icmp_filter_reasons.end());
        for (const auto& w : batch_result.icmp_warnings) {
            bool seen = false;
            for (const auto& e : result.icmp_warnings) {
                if (std::get<0>(e) == std::get<0>(w) && std::get<2>(e) == std::get<2>(w)) { seen = true; break; }
            }
            if (seen) continue;
            if (result.icmp_warnings.size() >= kMaxIcmpWarnings) { ++result.icmp_warnings_dropped; continue; }
            result.icmp_warnings.push_back(w);
        }
        result.icmp_warnings_dropped += batch_result.icmp_warnings_dropped;
        if (!batch_result.mac_address.empty() && result.mac_address.empty()) {
            result.mac_address = batch_result.mac_address;
        }
                result.packet_details.insert(batch_result.packet_details.begin(), batch_result.packet_details.end());
                result.osdetect_details.insert(batch_result.osdetect_details.begin(), batch_result.osdetect_details.end());
        if (result.received_ttl == 0 && batch_result.received_ttl != 0) {
            result.received_ttl = batch_result.received_ttl;
        }
        if (batch_result.learned_rtt_ms > result.learned_rtt_ms) {
            result.learned_rtt_ms = batch_result.learned_rtt_ms;
        }
        result.packets_sent += batch_result.packets_sent;
        result.loss_buffer_pool   += batch_result.loss_buffer_pool;
        result.loss_build_fail    += batch_result.loss_build_fail;
        result.loss_kernel_reject += batch_result.loss_kernel_reject;
        result.loss_drain_timeout += batch_result.loss_drain_timeout;
        result.loss_no_socket     += batch_result.loss_no_socket;
        result.loss_aborted       += batch_result.loss_aborted;
        result.rx_kernel_ovfl     += batch_result.rx_kernel_ovfl;
        result.rx_cq_overflow     += batch_result.rx_cq_overflow;
        result.rx_truncated       += batch_result.rx_truncated;
        result.rx_slot_starved    += batch_result.rx_slot_starved;
        result.rx_queue_drop        += batch_result.rx_queue_drop;
        result.rx_enqueued          += batch_result.rx_enqueued;
        result.rx_ignored           += batch_result.rx_ignored;
        result.rx_drain_budget_hits += batch_result.rx_drain_budget_hits;
        result.rx_queue_hwm          = std::max(result.rx_queue_hwm, batch_result.rx_queue_hwm);
        result.rtt_debug_entries.insert(result.rtt_debug_entries.end(),
            batch_result.rtt_debug_entries.begin(), batch_result.rtt_debug_entries.end());
        result.demux_counts += batch_result.demux_counts;
        result.demux_debug_entries.insert(result.demux_debug_entries.end(),
            batch_result.demux_debug_entries.begin(), batch_result.demux_debug_entries.end());
        result.strack_counts += batch_result.strack_counts;
        result.strack_entries.insert(result.strack_entries.end(),
            batch_result.strack_entries.begin(), batch_result.strack_entries.end());
        if (batch_result.aborted_fatal) {
            result.aborted_fatal = true;
            break;
        }

        {
            size_t act = retry_budget.active_ports.load(std::memory_order_relaxed);
            size_t pir = retry_budget.ports_in_retry.load(std::memory_order_relaxed);
            double sample = static_cast<double>(pir) / static_cast<double>(act > 0 ? act : 1);
            if (retry_budget.rescued_replies.load(std::memory_order_relaxed) == 0) sample = std::min(sample, 0.45);
            retry_budget.update_congestion(sample);
        }

        if (batch_delay_config.enabled && !terminate_flag) {
            uint64_t sleep_us = 0;
            if (batch_delay_config.dynamic_mode) {
                double ratio = retry_budget.congestion_ratio.load(std::memory_order_relaxed);
                if (!(ratio > 0.0)) ratio = 0.0;
                if (ratio > 1.0)    ratio = 1.0;
                double curved = cong_curve(ratio);
                uint64_t lo   = batch_delay_config.min_us;
                uint64_t hi   = std::max(batch_delay_config.max_us, lo);
                sleep_us = lo + static_cast<uint64_t>(curved * static_cast<double>(hi - lo));
            } else if (batch_delay_config.random_mode || batch_delay_config.range_mode) {
                std::uniform_int_distribution<uint64_t> dist(
                    batch_delay_config.min_us, batch_delay_config.max_us);
                sleep_us = dist(rng);
            } else {
                sleep_us = batch_delay_config.delay_us;
            }
            pending_dispatch_delay_us = sleep_us;
        }
    }
    if (scan_type == ScanType::UDP && !result.open_filtered_ports.empty()) {
        std::sort(result.open_filtered_ports.begin(), result.open_filtered_ports.end());
        result.open_filtered_ports.erase(
            std::unique(result.open_filtered_ports.begin(), result.open_filtered_ports.end()),
            result.open_filtered_ports.end());
        const bool throttled      = retry_budget.udp_icmp_throttled.load(std::memory_order_relaxed);
        const bool host_sent_icmp = result.closed_ports > 0 || !result.icmp_filter_reasons.empty();
        const bool any_reply      = host_sent_icmp || !result.open_ports.empty();
        if (!any_reply) {
            result.udp_all_silent = true;
            result.udp_open_filtered_reason = "no reply of any kind";
            result.udp_host_conclusion = std::to_string(ports.size()) +
                " UDP is silently dropped by a firewall, or ICMP is blocked/rate-limited";
        } else if (throttled) {
            result.udp_open_filtered_reason =
                "icmp-ratelimited: the target metered its port-unreachable replies (" +
                std::to_string(retry_budget.udp_icmp_replies.load(std::memory_order_relaxed)) + " seen for " +
                std::to_string(retry_budget.udp_probes_sent.load(std::memory_order_relaxed)) +
                " probes), so silence is not evidence of an open port; some may be closed";
        } else if (host_sent_icmp) {
            result.udp_open_filtered_reason =
                "no response";
        } else {
            result.udp_open_filtered_reason =
                "no response; no ICMP unreachable seen (firewall drop or ICMP blocked)";
        }
    }
    if (scan_type == ScanType::UDP && !result.open_filtered_ports.empty() &&
        result.open_filtered_ports.size() <= 4) {
        const auto& of_svc_map = read_services_from_file("/usr/share/shiv/iana_services.txt", true);
        for (uint16_t ofp : result.open_filtered_ports) {
            std::string osvc = of_svc_map.count(ofp) ? of_svc_map.at(ofp) : "unknown";
            if (is_threaded)
                result.output_buffer += capture_output(PrintOutputType::PORT_RESULT, "", ofp, "confused",
                    osvc, scan_name, 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
            else
                print_output(PrintOutputType::PORT_RESULT, "", ofp, "confused",
                    osvc, scan_name, 0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
        }
    }
    
    if (result.filtered_ports.size() > 0 && result.filtered_ports.size() <= 4) {
        const auto& service_map = read_services_from_file("/usr/share/shiv/iana_services.txt", g_udp_mode.load(std::memory_order_relaxed));
        const std::string fport_state = PacketTask::expects_rst_response(scan_type) ? "confused" : "filtered";
        for (uint16_t fport : result.filtered_ports) {
            std::string fsvc = service_map.count(fport) ? service_map.at(fport) : "unknown";
            if (is_threaded) {
                result.output_buffer += capture_output(PrintOutputType::PORT_RESULT,
                    "", fport, fport_state, fsvc, scan_name,
                    0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
            } else {
                print_output(PrintOutputType::PORT_RESULT,
                    "", fport, fport_state, fsvc, scan_name,
                    0, 0, 0, 0, 0, 0, "", "", 0.0, "", false, true);
            }
        }
    }

    if (!terminate_flag && ports.size() > 1) {
        if (is_threaded) {
            result.output_buffer += capture_output(PrintOutputType::SCAN_SUMMARY, ip, 0, "", "", scan_name,
                                                   0, 0, result.open_ports.size(), result.closed_ports,
                                                   result.filtered_ports.size(), 0, "", "", 0.0, "", false, true);
        } else {
            print_output(PrintOutputType::SCAN_SUMMARY, ip, 0, "", "", scan_name,
                         0, 0, result.open_ports.size(), result.closed_ports,
                         result.filtered_ports.size(), 0, "", "", 0.0, "", false, true);
        }
    }

}
