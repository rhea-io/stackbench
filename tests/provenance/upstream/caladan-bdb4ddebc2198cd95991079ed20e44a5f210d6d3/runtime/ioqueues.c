static size_t calculate_egress_pool_size(void)
{
	if (cfg_directpath_external())
		return 0;

	size_t buflen = MBUF_DEFAULT_LEN;
	return align_up(PACKET_QUEUE_MCOUNT *
			buflen * MAX(1, guaranteedks) * 8UL,
			PGSIZE_2MB);
}
