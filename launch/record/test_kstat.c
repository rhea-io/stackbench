/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#define main recorder_main
#include "linux_record.c"
#undef main

static int add(int result)
{
	if (result < 0)
		errx(1, "build test BTF: %s", strerror(-result));
	return result;
}

static struct btf *fixture(const char *test)
{
	if (!strcmp(test, "header")) {
		struct btf_header bad = {};
		return btf__new(&bad, sizeof(bad));
	}
	struct btf *b = btf__new_empty();
	if (!b)
		err(1, "new test BTF");
	int u32 = add(btf__add_int(b, "unsigned int", 4, 0)), e = u32;
	if (!strcmp(test, "wide")) e = add(btf__add_int(b, "unsigned long", 8, 0));
	if (!strcmp(test, "signed")) e = add(btf__add_int(b, "int", 4, BTF_INT_SIGNED));
	if (!strcmp(test, "float")) e = add(btf__add_float(b, "float", 4));
	e = add(btf__add_volatile(b, add(btf__add_typedef(b, "counter", e))));
	int count = !strcmp(test, "short") ? 9 : !strcmp(test, "long") ? 11 : 10;
	int a = !strcmp(test, "scalar") ? u32 : add(btf__add_array(b, u32, e, count));
	a = add(btf__add_typedef(b, "counters", add(btf__add_const(b, a))));
	int s = add(btf__add_struct(b, !strcmp(test, "tag") ? "other_stat" : "kernel_stat", 96));
	add(btf__add_field(b, "prefix", u32, 0, 0));
	add(btf__add_field(b, !strcmp(test, "field") ? "other" : "softirqs", a, 64, 0));
	s = add(btf__add_typedef(b, "stats", s));
	if (!strcmp(test, "pointer")) s = add(btf__add_ptr(b, s));
	if (strcmp(test, "missing")) add(btf__add_var(b, "kstat", BTF_VAR_GLOBAL_ALLOCATED, s));
	return b;
}

int main(int argc, char **argv)
{
	if (argc != 2)
		errx(1, "expected one test case");
	struct btf *b = fixture(argv[1]);
	check_kstat(b);
	btf__free(b);
	return 0;
}
