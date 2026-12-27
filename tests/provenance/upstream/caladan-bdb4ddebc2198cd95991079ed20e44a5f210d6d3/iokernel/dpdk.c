#define MLX5_RX_RING_SIZE 2048
#define MLX5_TX_RING_SIZE 2048
static const struct rte_eth_conf port_conf_default = {
	.rxmode = {
		.mtu = IOKERNEL_MAX_MTU,
		.offloads = RTE_ETH_RX_OFFLOAD_IPV4_CKSUM,
		.mq_mode = RTE_ETH_MQ_RX_RSS | RTE_ETH_MQ_RX_RSS_FLAG,
	},
	.rx_adv_conf = {

	if (dp.dataplane_mode == IOK_NET_MODE_DPDK_MLX5) {
		nb_rxd = MLX5_RX_RING_SIZE;
		nb_txd = MLX5_TX_RING_SIZE;
		port_conf.lpbk_mode = 1;
	}

	txconf = &dev_info.default_txconf;
	txconf->tx_rs_thresh = 64;
	txconf->tx_free_thresh = 64;

