/* Real include-local startup parser and libc getopt; no EAL init or NIC. */
#define main(...) original_benchmark_main(__VA_ARGS__)
#include "main.c"
#undef main
#include <getopt.h>

static void app_options(unsigned state)
{
	static const struct option options[] = {
		{"quiet", no_argument, NULL, 'q'},
		{"verbose", no_argument, NULL, 'v'},
		{NULL, 0, NULL, 0}
	};
	/* Static storage keeps libc's unfinished cluster nextchar valid. */
	static char *completed[] = {"app", "--quiet", "--verbose", NULL};
	static char *terminated[] = {"app", "--quiet", "--", "--verbose", NULL};
	static char *partial[] = {"app", "--quiet", "--verbose", NULL};
	static char *cluster[] = {"app", "-qv", NULL};
	optind = 0;
	switch (state) {
	case 0: /* No application parser, as with non-getopt callers. */
		break;
	case 1:
		assert(getopt_long(3, completed, "qv", options, NULL) == 'q');
		assert(getopt_long(3, completed, "qv", options, NULL) == 'v');
		assert(getopt_long(3, completed, "qv", options, NULL) == -1);
		assert(optind == 3);
		break;
	case 2:
		assert(getopt_long(4, terminated, "qv", options, NULL) == 'q');
		assert(getopt_long(4, terminated, "qv", options, NULL) == -1);
		assert(optind == 3);
		break;
	case 3:
		assert(getopt_long(3, partial, "qv", options, NULL) == 'q');
		assert(optind == 2);
		break;
	case 4:
		assert(getopt_long(2, cluster, "qv", options, NULL) == 'q');
		assert(optind == 1); /* Still inside -qv, not merely a stale index. */
		break;
	default:
		assert(0);
	}
}

int main(int argc, char **argv)
{
	unsigned state;
	assert(argc == 2 && sscanf(argv[1], "%u", &state) == 1 && state <= 4);
	assert(!unsetenv("POSIXLY_CORRECT")); /* Exercise GNU permutation. */
	setbuf(stdout, NULL);
	for (unsigned layout = 0; layout < 3; layout++) {
		char *attached[] = {"native", "-a0,198.18.0.1", "-e0", "left", "right", NULL};
		char *permuted[] = {"native", "left", "-a", "0,198.18.0.1", "right", "-e", "0", NULL};
		char *terminated[] = {"native", "-a0,198.18.0.1", "-e0", "--", "-extra", "tail", NULL};
		char *const *args = layout == 0 ? attached : layout == 1 ? permuted : terminated;
		char *const *original = args;
		int count = layout == 1 ? 7 : layout == 0 ? 5 : 6;
		int original_count = count;
		int consumed = layout == 1 ? 5 : layout == 0 ? 3 : 4;
		app_options(state);
		memset(ip4_addr_be, 0, sizeof(ip4_addr_be));
		__iosub_max_epoll_wait_ms = 123;
		printf("native args: caller=%u layout=%u inherited optind=%d\n", state, layout, optind);
		iip_dpdk_parse_args(count, args);
		assert(ip4_addr_be[0] == htonl(0xc6120001));
		assert(__iosub_max_epoll_wait_ms == 0);
		/* Init returns the post-EAL vector, NOT args + optind. */
		assert(count == original_count && args == original);
		assert(optind == consumed && count - optind == 2 && !args[count]);
		assert(!strcmp(args[0], "native"));
		assert(!strcmp(args[optind], layout == 2 ? "-extra" : "left"));
		assert(!strcmp(args[optind + 1], layout == 2 ? "tail" : "right"));
		if (layout == 1) {
			assert(!strcmp(args[1], "-a") && !strcmp(args[2], "0,198.18.0.1"));
			assert(!strcmp(args[3], "-e") && !strcmp(args[4], "0"));
		} else {
			assert(!strcmp(args[1], "-a0,198.18.0.1") && !strcmp(args[2], "-e0"));
			if (layout == 2) assert(!strcmp(args[3], "--"));
		}
	}
	puts("native args: PASS");
	return 0;
}
