	/*
	 * third pass: reserve cores for iokernel and system
	 */

	sched_ctrl_core = bitmap_find_next_set(sched_allowed_cores, NCPU, 0);
	if (cfg.noht)
		sched_dp_core = bitmap_find_next_set(sched_allowed_cores, NCPU, sched_ctrl_core + 1);
	else
		sched_dp_core = sched_siblings[sched_ctrl_core];
	bitmap_clear(sched_allowed_cores, sched_ctrl_core);
	bitmap_clear(sched_allowed_cores, sched_dp_core);
	log_info("sched: dataplane on %d, control on %d",
		 sched_dp_core, sched_ctrl_core);
