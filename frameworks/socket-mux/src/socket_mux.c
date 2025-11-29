#include "socket_mux.h"

#include <stdio.h>
#include <stdlib.h>


int backend_argc = 0;
char** backend_argv = NULL;
int mux_backend = MUX_BACKEND_NONE;

int construct_argv(struct mux_initializer* initializer) {
    if (backend_argv != NULL) {
        perror("backend argv has been initialized\n");
        return -1;
    }

    backend_argc = initializer->argc + 1;
    backend_argv = calloc(backend_argc, sizeof(char*));

    backend_argv[0] = initializer->program;
    for (int i = 1; i < backend_argc; i++) {
        backend_argv[i] = initializer->argv[i - 1];
    }

    printf("try to parse %d arguments\n", backend_argc);
    for (int i = 0; i < backend_argc; i++) {
        printf("argv[%d] = %s\n", i, backend_argv[i]);
    }

    return 0;
}

void pin_control_thread() {
    cpu_set_t mask;
	CPU_ZERO(&mask);
	CPU_SET(0, &mask);
	int ret = sched_setaffinity(0, sizeof(mask), &mask);
    if (ret == -1) {
        perror("sched_setaffinity");
        exit(-1);
    }
}
