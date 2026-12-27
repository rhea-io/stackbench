bool cfg_directpath_strided = false;

	if (netcfg.directpath_mode == DIRECTPATH_MODE_FLOW_STEERING ||
	    netcfg.directpath_mode == DIRECTPATH_MODE_ALLOW_ANY) {

		/* try to initialize in DevX mode */
		ret = mlx5_verbs_init_context(false);
		if (ret == 0 && mlx5_sw_flow_steering_early_init()) {
			netcfg.directpath_mode = DIRECTPATH_MODE_FLOW_STEERING;
			log_err("directpath_init: selected flow steering mode");

			ret = mlx5_verbs_init(false);
			if (ret)
				return ret;

			return mlx5_init_flow_steering();
		}
	}

