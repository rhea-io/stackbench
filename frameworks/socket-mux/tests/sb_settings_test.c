/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#define _POSIX_C_SOURCE 200809L
#include "sb_settings.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static void check_rejected(const char *env, const char *val,
                           uint64_t fallback, uint64_t least, uint64_t greatest)
{
    int p[2];
    assert(pipe(p) == 0);
    fflush(NULL);
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        close(p[0]);
        assert(dup2(p[1], STDERR_FILENO) >= 0);
        close(p[1]);
        assert(setenv(env, val, 1) == 0);
        (void)sb_setting_u64(env, fallback, least, greatest);
        _exit(0);
    }
    close(p[1]);
    char buf[1024];
    size_t n = 0;
    for (ssize_t r; n + 1 < sizeof(buf) && (r = read(p[0], buf + n, sizeof(buf) - 1 - n)) > 0; ) {
        n += (size_t)r;
    }
    buf[n] = '\0';
    close(p[0]);
    int status = 0;
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 1);
    assert(strstr(buf, env) != NULL);
    if (*val) {
        assert(strstr(buf, val) != NULL);
    } else {
        char empty_marker[128];
        int len = snprintf(empty_marker, sizeof(empty_marker), "%s=:", env);
        assert(len > 0 && (size_t)len < sizeof(empty_marker));
        assert(strstr(buf, empty_marker) != NULL);
    }
}

static void check_print(const char *name, uint64_t value, const char *expected)
{
    int p[2];
    assert(pipe(p) == 0);
    fflush(NULL);
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        close(p[0]);
        assert(dup2(p[1], STDERR_FILENO) >= 0);
        close(p[1]);
        sb_setting_print(name, value);
        _exit(0);
    }
    close(p[1]);
    char buf[256];
    size_t n = 0;
    for (ssize_t r; n + 1 < sizeof(buf) && (r = read(p[0], buf + n, sizeof(buf) - 1 - n)) > 0; ) {
        n += (size_t)r;
    }
    buf[n] = '\0';
    close(p[0]);
    int status = 0;
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(strcmp(buf, expected) == 0);
}

int main(void)
{
    const char *env = "SB_SET_TEST_VALUE";

    /* Default (unset) preserves errno. */
    assert(unsetenv(env) == 0);
    errno = ENOENT;
    assert(sb_setting_u64(env, 300, 150, 600) == 300);
    assert(errno == ENOENT);

    /* Valid values at bounds and middle, preserving errno. */
    assert(setenv(env, "150", 1) == 0);
    errno = EINVAL;
    assert(sb_setting_u64(env, 300, 150, 600) == 150);
    assert(errno == EINVAL);

    assert(setenv(env, "300", 1) == 0);
    assert(sb_setting_u64(env, 300, 150, 600) == 300);

    assert(setenv(env, "600", 1) == 0);
    assert(sb_setting_u64(env, 300, 150, 600) == 600);

    assert(setenv(env, "0", 1) == 0);
    assert(sb_setting_u64(env, 0, 0, 1) == 0);

    assert(setenv(env, "18446744073709551615", 1) == 0);
    assert(sb_setting_u64(env, 0, 0, UINT64_MAX) == UINT64_MAX);
    assert(unsetenv(env) == 0);

    /* Empty. */
    check_rejected(env, "", 300, 150, 600);

    /* Malformed. */
    const char *malformed[] = {
        "abc", "-1", "-0", "+0", "+300", " 300", "\t300", "0x12c",
        "18446744073709551616", "999999999999999999999999999999"
    };
    for (size_t i = 0; i < sizeof(malformed) / sizeof(*malformed); ++i) {
        check_rejected(env, malformed[i], 300, 150, 600);
    }

    /* Out of range. */
    const char *out_of_range[] = {"0", "149", "601", "1000000"};
    for (size_t i = 0; i < sizeof(out_of_range) / sizeof(*out_of_range); ++i) {
        check_rejected(env, out_of_range[i], 300, 150, 600);
    }
    check_rejected(env, "2", 0, 0, 1);

    /* Trailing characters. */
    const char *trailing[] = {"300x", "300 ", "300\n", "300.0", "300 400", "150,"};
    for (size_t i = 0; i < sizeof(trailing) / sizeof(*trailing); ++i) {
        check_rejected(env, trailing[i], 300, 150, 600);
    }

    /* Contract print line. */
    check_print("receive_budget", 300, "sb: setting receive_budget=300\n");
    check_print("zero", 0, "sb: setting zero=0\n");
    check_print("max", UINT64_MAX, "sb: setting max=18446744073709551615\n");

    return 0;
}
