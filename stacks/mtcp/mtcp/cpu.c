#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <numa.h>
#include <sched.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <assert.h>

#include "mtcp_api.h"
#include "cpu.h"

#include <rte_per_lcore.h>
#include <rte_eal.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <gmp.h>
#include <mtcp.h>

#define MAX_FILE_NAME 1024

/*----------------------------------------------------------------------------*/
inline int
GetNumCPUs()
{
	return sysconf(_SC_NPROCESSORS_ONLN);
}
/*----------------------------------------------------------------------------*/
pid_t
Gettid()
{
	return syscall(__NR_gettid);
}
/*----------------------------------------------------------------------------*/
int
whichCoreID(int thread_no)
{
	int i, cpu_id;
	if (mpz_get_ui(CONFIG._cpumask) == 0) {
		return thread_no;
	} else {
		int limit =  mpz_popcount(CONFIG._cpumask);

		for (cpu_id = 0, i = 0; i < limit; cpu_id++) {
			if (mpz_tstbit(CONFIG._cpumask, cpu_id)) {
				if (thread_no == i)
					return cpu_id;
				i++;
			}
		}

		return -1;
	}
	return thread_no;
}
/*----------------------------------------------------------------------------*/
int
mtcp_core_affinitize(int cpu)
{
	cpu_set_t cpus;
	size_t n;
	int ret;

	n = GetNumCPUs();

	cpu = whichCoreID(cpu);

	if (cpu < 0 || cpu >= (int) n) {
		errno = -EINVAL;
		return -1;
	}

	CPU_ZERO(&cpus);
	CPU_SET((unsigned)cpu, &cpus);

	return rte_thread_set_affinity(&cpus);
}
