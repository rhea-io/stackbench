struct iokernel_cfg cfg;
	IOK_INITIALIZER(directpath),
	IOK_INITIALIZER(hw_timestamp),
	IOK_INITIALIZER(dma),

			managed_numa_node = -1;
		} else if (!strcmp(argv[1], "ias")) {
			sched_ops = &ias_ops;
		} else {
			print_usage();
			return -EINVAL;
		}
	} else {
		sched_ops = &ias_ops;
	}

	for (i = 2; i < argc; i++) {
		if (!strcmp(argv[i], "noht")) {
			cfg.noht = true;
		} else if (!strcmp(argv[i], "nobw")) {
			cfg.nobw = true;
