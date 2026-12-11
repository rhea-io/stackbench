/// Default payload-length threshold at or below which `PacketIo::transmit_packet`
/// copies payload bytes directly into the header mbuf instead of attaching
/// external buffers (D1 copybreak).
pub const DEFAULT_TX_COPYBREAK: usize = 512;

const INLINE_PARTS: usize = 32;

// rte_eth_rx_burst requires a count divisible by eight to support every PMD;
// 32 matches typical vector PMD batch sizes and amortizes ring polls.
pub(crate) const RX_BURST_LEN: usize = 32;

// NTCP_DPDK_NOMBUF: a transmit call found the pool empty and kept nothing.
const NOMBUF: i32 = 2;
