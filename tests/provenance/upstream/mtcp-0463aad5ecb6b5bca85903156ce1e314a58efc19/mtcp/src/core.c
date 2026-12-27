
	/* remember this context pointer for signal processing */
	g_pctx[cpu] = ctx;
	mlockall(MCL_CURRENT);

#if USE_CCP
	setup_ccp_connection(mtcp);

