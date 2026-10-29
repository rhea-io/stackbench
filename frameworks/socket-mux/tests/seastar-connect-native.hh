// Filled with CURRENT tcp.hh bodies by seastar-correctness.py. Only packet,
// clock, address-resolution and future boundaries are local deterministic fakes.
// Native callbacks and the adapter use the same ready/deferred completion queue.
namespace native_connect {
using clock_type = std::chrono::steady_clock;
using tcp_seq = uint32_t;
using ipaddr = int;
using ethernet_address = int;
template<class T = void> using future = seastar::future<T>;
template<class T = void> using promise = seastar::promise<T>;
template<class... Args> void tcp_debug(const char*, Args...) {}
inline auto tcp_connect_error() { return std::system_error(ECONNABORTED, std::generic_category()); }
inline auto tcp_refused_error() { return std::system_error(ECONNREFUSED, std::generic_category()); }
inline auto tcp_reset_error() { return std::system_error(ECONNRESET, std::generic_category()); }
struct arp_timeout_error : std::runtime_error { arp_timeout_error() : std::runtime_error("ARP timeout") {} };
struct arp_queue_full_error : std::runtime_error { arp_queue_full_error() : std::runtime_error("ARP queue full") {} };
template<class T = void> future<> make_ready_future() {
    promise<> p; auto f = p.get_future(); p.set_value(); return f;
}
enum class tcp_state : uint16_t NATIVE_STATE;
inline tcp_state operator|(tcp_state a, tcp_state b) { return tcp_state(uint16_t(a) | uint16_t(b)); }
struct tcp_hdr {
    static constexpr unsigned len = 20;
    unsigned src_port = 0, dst_port = 0, seq = 0, ack = 11, data_offset = 5, window = 0, checksum = 0;
    bool f_syn = false, f_ack = true, f_rst = true, f_urg = false, f_psh = false, f_fin = false;
    void write(tcp_hdr* h) const { *h = *this; }
    static void write_nbo_checksum(tcp_hdr*, uint16_t) {}
};
struct offload_info { unsigned tcp_hdr_len = 0, tso_seg_size = 0, protocol = 0; bool needs_csum = false; };
struct packet {
    tcp_hdr header;
    unsigned len() const { return 0; } // Only local SYN/header generation is exercised.
    packet share() const { return *this; }
    tcp_hdr* prepend_uninitialized_header(unsigned) { return &header; }
    char* get_header(unsigned, unsigned) { return reinterpret_cast<char*>(&header); }
    void trim_front(unsigned) {}
    void set_offload_info(offload_info) {}
};
struct checksummer { void sum(const packet&) {} uint16_t get() const { return 0; } };
namespace ip_protocol_num { constexpr int tcp = 6; }
struct InetTraits {
    struct l4packet { int to; packet p; int e_dst = 0; };
    static void tcp_pseudo_header_checksum(checksummer&, int, int, unsigned) {}
};
struct connid {
    int local_ip, foreign_ip;
    unsigned local_port, foreign_port;
    auto operator<=>(const connid&) const = default;
};
enum class resolution { success, full, timeout };
struct inet {
    std::deque<promise<ethernet_address>> pending;
    std::optional<resolution> immediate;
    unsigned calls = 0;
    static void resolve(promise<ethernet_address>& p, resolution r) {
        if (r == resolution::success) p.set_value(7);
        else if (r == resolution::full) p.set_exception(arp_queue_full_error());
        else p.set_exception(arp_timeout_error());
    }
    future<ethernet_address> get_l2_dst_address(int) {
        ++calls;
        promise<ethernet_address> p; auto f = p.get_future();
        if (immediate) resolve(p, *immediate);
        else pending.push_back(std::move(p));
        return f;
    }
    void finish(resolution r) {
        assert(!pending.empty());
        auto p = std::move(pending.front()); pending.pop_front(); resolve(p, r);
    }
};
struct tcb;
struct tcp {
    inet _inet;
    std::map<connid, std::shared_ptr<tcb>> _tcbs;
    std::deque<std::pair<std::shared_ptr<tcb>, ethernet_address>> _poll_tcbs;
    struct features { bool tx_csum_l4_offload = false, tx_tso = false; };
    features hw_features() const { return {}; }
    future<> poll_tcb(ipaddr, std::shared_ptr<tcb>);
};
struct connection;
struct tcb : std::enable_shared_from_this<tcb> {
    using enum tcp_state;
    tcp_state _state = SYN_SENT;
    tcp& _tcp;
    connection* _conn = nullptr;
    promise<> _connect_done;
    std::optional<promise<>> _fin_recvd_promise{std::in_place};
    int _local_ip = 0, _foreign_ip = 1;
    unsigned _local_port = 1234, _foreign_port = 5678;
    struct unacked_segment { packet p; uint16_t data_len; unsigned nr_transmits; clock_type::time_point tx_time; };
    struct {
        std::deque<unacked_segment> data;
        std::deque<int> unsent;
        unsigned unsent_len = 0, syn_retransmit = 5, fin_retransmit = 0;
        unsigned window = 1024, initial = 10, next = 11, unacknowledged = 10, mss = 1000;
        unsigned recover = 0, ssthresh = 0, cwnd = 0;
        bool closed = false, close_requested = false;
        clock_type::time_point syn_tx_time{};
        std::optional<promise<>> _all_data_acked_promise, _send_available_promise;
    } _snd;
    struct {
        unsigned next = 0, initial = 0, window = 1024, window_scale = 0, data_size = 0;
        std::deque<int> data;
        struct { std::map<int, int> map; } out_of_order;
        std::optional<promise<>> _data_received_promise;
    } _rcv;
    struct options {
        unsigned get_size(bool, bool) const { return 0; }
        void fill(tcp_hdr*, tcp_hdr*, unsigned) {}
    } _option;
    struct timer {
        bool active = true;
        unsigned starts = 0;
        bool armed() const { return active; }
        void cancel() { active = false; }
        void rearm(clock_type::time_point) { active = true; ++starts; }
    } _retransmit;
    std::chrono::milliseconds _rto{1000};
    static constexpr std::chrono::milliseconds _rto_max{60000};
    static constexpr unsigned _max_nr_retransmit = 5;
    bool _poll_active = false, persist = true, delayed = true;
    std::deque<InetTraits::l4packet> _packetq;
    static inline unsigned live = 0;
    explicit tcb(tcp& t) : _tcp(t) { ++live; }
    ~tcb() { --live; }
    bool in_state(tcp_state state) const noexcept NATIVE_IN_STATE
    bool syn_needs_on() const noexcept NATIVE_SYN_NEEDS
    bool fin_needs_on() const noexcept NATIVE_FIN_NEEDS
    bool ack_needs_on() const noexcept NATIVE_ACK_NEEDS
    void start_retransmit_timer() NATIVE_START_TIMER
    void start_retransmit_timer(clock_type::time_point now) NATIVE_START_TIMER_AT
    void stop_retransmit_timer() { _retransmit.cancel(); }
    void stop_persist_timer() { persist = false; }
    void clear_delayed_ack() { delayed = false; }
    void remove_from_tcbs() NATIVE_REMOVE
    packet get_transmit_packet() const { assert(_snd.unsent.empty()); return {}; }
    void queue_packet(packet p) { _packetq.push_back({_foreign_ip, std::move(p)}); }
    void output_one(bool data_retransmit = false) NATIVE_OUTPUT_ONE
    void output() NATIVE_OUTPUT
    void cleanup() NATIVE_CLEANUP
    void do_reset() NATIVE_RESET
    template<class Exception> void fail_connect(Exception&& ex) NATIVE_FAIL
    void retransmit() NATIVE_RETRANSMIT
    void retransmit_one() { output_one(true); }
    unsigned flight_size() const { return 0; }
    void exit_fast_recovery() {}
    void abort_reader() noexcept NATIVE_ABORT_READER
    future<> wait_for_all_data_acked() NATIVE_WAIT_ACK
    void close() noexcept NATIVE_CLOSE
    void update_rto(clock_type::time_point) {}
    void init_from_options(tcp_hdr*, uint8_t*, uint8_t*) {}
    void do_established() NATIVE_ESTABLISHED
    void do_syn_received() NATIVE_SYN_RECEIVED
    void respond_with_reset(tcp_hdr*) { assert(false); }
    void input_handle_syn_sent_state(tcp_hdr* th, packet p) NATIVE_SYN_INPUT
};
inline future<> tcp::poll_tcb(ipaddr to, std::shared_ptr<tcb> tcb) NATIVE_POLL
struct connection {
    std::shared_ptr<tcb> _tcb;
    explicit connection(std::shared_ptr<tcb> t) : _tcb(std::move(t)) { _tcb->_conn = this; }
    ~connection() NATIVE_DESTRUCTOR
    void close_read() noexcept NATIVE_CLOSE_READ
    void close_write() noexcept NATIVE_CLOSE_WRITE
    void shutdown_connect() NATIVE_SHUTDOWN
};
} // namespace native_connect
