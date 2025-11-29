#define _GNU_SOURCE

#include <pthread.h>
#include <getopt.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <sched.h>

#include "socket_profile.h"


int marker_initialized = 0;
__thread int thread_marker_initialized = 0;
