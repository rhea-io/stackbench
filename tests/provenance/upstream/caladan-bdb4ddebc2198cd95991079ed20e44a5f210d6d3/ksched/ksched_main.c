static void __init ksched_init_pmc(void *arg)
{
	wrmsrl(MSR_CORE_PERF_FIXED_CTR_CTRL, 0x333);
	wrmsrl(MSR_CORE_PERF_GLOBAL_CTRL,
	       CORE_PERF_GLOBAL_CTRL_ENABLE_PMC_0 |
	       CORE_PERF_GLOBAL_CTRL_ENABLE_PMC_1 |
	       (1UL << 32) | (1UL << 33) | (1UL << 34));
