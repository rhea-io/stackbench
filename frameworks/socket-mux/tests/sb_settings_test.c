/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#define _POSIX_C_SOURCE 200809L
#include "sb_settings.h"
#include <assert.h>
#include <errno.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int capture_stderr(char *buf, size_t cap, void (*fn)(void))
{
    int p[2], status = 0;
    assert(pipe(p) == 0);
    fflush(NULL);
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        close(p[0]);
        assert(dup2(p[1], STDERR_FILENO) >= 0);
        close(p[1]);
        fn();
        _exit(0);
    }
    close(p[1]);
    size_t n = 0;
    for (ssize_t r; n + 1 < cap && (r = read(p[0], buf + n, cap - 1 - n)) > 0; )
        n += (size_t)r;
    buf[n] = '\0';
    close(p[0]);
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status));
    return WEXITSTATUS(status);
}

static void bad_value(void) { assert(setenv("SB_SET_TEST_VALUE", "300x", 1) == 0); (void)sb_setting_u64("SB_SET_TEST_VALUE", 300); }
static void print_value(void) { sb_setting_print("receive_budget", 300); }

int main(void)
{
    char buf[256];
    assert(unsetenv("SB_SET_TEST_VALUE") == 0);
    errno = ENOENT;
    assert(sb_setting_u64("SB_SET_TEST_VALUE", 300) == 300 && errno == ENOENT);
    assert(setenv("SB_SET_TEST_VALUE", "150", 1) == 0);
    assert(sb_setting_u64("SB_SET_TEST_VALUE", 300) == 150 && unsetenv("SB_SET_TEST_VALUE") == 0);
    assert(capture_stderr(buf, sizeof(buf), bad_value) == 1 && strstr(buf, "SB_SET_TEST_VALUE") != NULL);
    assert(capture_stderr(buf, sizeof(buf), print_value) == 0 && strcmp(buf, "sb: setting receive_budget=300\n") == 0);
    return 0;
}
