static void
ff_default_config(struct ff_config *cfg)
{
    memset(cfg, 0, sizeof(struct ff_config));
    cfg->dpdk.primary_slim = 0;
    cfg->dpdk.graceful_reload = 0;
    cfg->dpdk.mtu_enable = 0;
    cfg->dpdk.max_mtu = FF_MTU_JUMBO_DEFAULT;
    cfg->dpdk.mbuf_mode = FF_MBUF_MODE_LARGE;
    cfg->dpdk.mbuf_low_watermark = 0;
    cfg->freebsd.tcp_ecn = 0;
