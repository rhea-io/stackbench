size_t directpath_rx_buf_pool_sz(unsigned int nrqs)
{
	size_t buflen = MBUF_DEFAULT_LEN;
	buflen *= MAX(8, guaranteedks) * (16 * RQ_NUM_DESC) * 2UL;
	return align_up(buflen, PGSIZE_2MB);
}
