#!/usr/bin/env python3
"""Exercise memory.cc's startup resolver in real ELF scopes, without Seastar."""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


MEMORY_CC = Path(__file__).resolve().parents[2] / "src/core/memory.cc"
GROUP = ("malloc", "free", "realloc", "aligned_alloc", "malloc_usable_size")
SYMBOLS = GROUP + ("malloc_trim",)

# These interposing allocators remain compatible with the process's libc heap.
# In particular, they do not call the interposed malloc/free to delegate.
STUB_PREFIX = r"""
#include <cstddef>
#include <dlfcn.h>
extern "C" void* __libc_malloc(size_t) noexcept;
extern "C" void __libc_free(void*) noexcept;
extern "C" void* __libc_realloc(void*, size_t) noexcept;
extern "C" void* __libc_memalign(size_t, size_t) noexcept;
"""
STUBS = {
    "malloc": r"""
extern "C" void* malloc(size_t size) noexcept { return __libc_malloc(size); }
""",
    "free": r"""
extern "C" void free(void* ptr) noexcept { __libc_free(ptr); }
""",
    "realloc": r"""
extern "C" void* realloc(void* ptr, size_t size) noexcept {
    return __libc_realloc(ptr, size);
}
""",
    "aligned_alloc": r"""
extern "C" void* aligned_alloc(size_t alignment, size_t size) noexcept {
    return __libc_memalign(alignment, size);
}
""",
    "malloc_usable_size": r"""
extern "C" size_t malloc_usable_size(void* ptr) noexcept {
    auto next = reinterpret_cast<size_t (*)(void*)>(dlsym(RTLD_NEXT, "malloc_usable_size"));
    return next(ptr);
}
""",
    "malloc_trim": r"""
extern "C" int malloc_trim(size_t pad) noexcept {
    auto next = reinterpret_cast<int (*)(size_t)>(dlsym(RTLD_NEXT, "malloc_trim"));
    return next(pad);
}
""",
}

PROBE = r"""
#include <cstdio>
#include <cstring>
extern "C" void* provider_callback(unsigned);
extern "C" void provider_retry();

static int check(bool use_main, bool main_trim, bool split) {
    const char* names[] = {
        "malloc", "free", "realloc", "aligned_alloc", "malloc_usable_size", "malloc_trim"
    };
    void* libc = dlopen("libc.so.6", RTLD_NOW | RTLD_LOCAL);
    if (!libc) {
        std::fprintf(stderr, "dlopen libc: %s\n", dlerror());
        return 1;
    }
    Dl_info executable{}, resolver{}, default_trim{};
    if (!dladdr(reinterpret_cast<void*>(&check), &executable)
            || !dladdr(reinterpret_cast<void*>(&provider_callback), &resolver)
            || !dladdr(dlsym(RTLD_DEFAULT, "malloc_trim"), &default_trim)
            || executable.dli_fbase == resolver.dli_fbase) {
        return 2;
    }
    // The target DSO must actually precede libc: NEXT and DEFAULT differ.
    if (!main_trim && default_trim.dli_fbase != resolver.dli_fbase) {
        std::fprintf(stderr, "fixture did not interpose malloc_trim\n");
        return 3;
    }
    if (split) {
        Dl_info split_owner{};
        if (!dladdr(dlsym(RTLD_DEFAULT, "malloc_usable_size"), &split_owner)
                || split_owner.dli_fbase == executable.dli_fbase
                || split_owner.dli_fbase == resolver.dli_fbase
                || dlsym(RTLD_DEFAULT, "malloc_usable_size") == dlsym(libc, "malloc_usable_size")) {
            std::fprintf(stderr, "fixture did not split the foreign group\n");
            return 4;
        }
    }
    // Check the actual namespace initializers, then the actual early retry block.
    for (int retry = 0; retry != 2; ++retry) {
        for (unsigned i = 0; i != 6; ++i) {
            bool want_main = i == 5 ? main_trim : use_main;
            void* expected = dlsym(want_main ? RTLD_DEFAULT : libc, names[i]);
            void* actual = provider_callback(i);
            Dl_info owner{}, expected_owner{};
            if (!expected || actual != expected || !dladdr(actual, &owner)
                    || !dladdr(expected, &expected_owner)
                    || owner.dli_fbase != expected_owner.dli_fbase
                    || owner.dli_fbase == resolver.dli_fbase
                    || (want_main && owner.dli_fbase != executable.dli_fbase)) {
                std::fprintf(stderr, "%s retry=%d: got %p, expected %p\n",
                        names[i], retry, actual, expected);
                return 5;
            }
        }
        provider_retry();
    }
    dlclose(libc);
    return 0;
}
int main(int argc, char** argv) {
    return argc == 4 ? check(std::strcmp(argv[1], "main") == 0,
                            std::strcmp(argv[2], "main") == 0,
                            std::strcmp(argv[3], "split") == 0) : 6;
}
"""


class AllocatorProviderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="seastar-allocator-provider-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.directory = Path(cls.temp.name)
        cls.cxx = shlex.split(os.environ.get("CXX", "g++"))
        source = MEMORY_CC.read_text()
        start = source.index("using malloc_func_type =")
        end = source.index("\nusing allocate_system_memory_fn", start)
        support = source[start:end]
        # Extract, do not reimplement, both production callback assignment sites.
        retry_start = source.index("            original_malloc_func =", end)
        retry_end = source.index("\n\n            if (original_malloc_func)", retry_start)
        retry = source[retry_start:retry_end]
        cls.support = support
        cls.retry = retry
        cls.make_resolver("allocator_provider")
        cls.compile("split", STUB_PREFIX + STUBS["malloc_usable_size"], shared=True)

    @classmethod
    def compile(cls, name, source, *, shared=False, libraries=()):
        path = cls.directory / (name + ".cc")
        path.write_text(source)
        output = cls.directory / ("lib" + name + ".so" if shared else name)
        command = cls.cxx + ["-std=c++20", "-O2", "-Wall", "-Wextra", "-Werror"]
        if shared:
            command += ["-shared", "-fPIC", "-Wl,-soname," + output.name]
        else:
            command += ["-rdynamic"]
        command += [str(path), "-o", str(output)]
        command += ["-L" + str(cls.directory), "-Wl,-rpath,$ORIGIN", "-Wl,--no-as-needed"]
        command += ["-l" + library for library in libraries]
        command += ["-ldl"]
        subprocess.run(command, check=True, capture_output=True, text=True)
        return output

    @classmethod
    def make_resolver(cls, name, prefix="", suffix=""):
        callbacks = (
            "original_malloc_func", "original_free_func", "original_realloc_func",
            "original_aligned_alloc_func", "original_malloc_usable_size_func",
            "original_malloc_trim_func",
        )
        getter = '\nextern "C" void* provider_callback(unsigned i) {\n    switch (i) {\n'
        for i, callback in enumerate(callbacks):
            getter += f"    case {i}: return reinterpret_cast<void*>({callback});\n"
        getter += "    default: return nullptr;\n    }\n}\n"
        retry = '\nextern "C" void provider_retry() {\n' + cls.retry + "\n}\n"
        cls.compile(name, STUB_PREFIX + prefix + cls.support + suffix + getter + retry
                    + "".join(STUBS.values()), shared=True)

    def run_case(self, name, exports=(), *, use_main=False, main_trim=False,
                 split=False, resolver="allocator_provider"):
        libraries = (("split",) if split else ()) + (resolver,)
        executable = self.compile(name, STUB_PREFIX + "".join(STUBS[s] for s in exports)
                                  + PROBE, libraries=libraries)
        result = subprocess.run([str(executable), "main" if use_main else "libc",
                                 "main" if main_trim else "libc", "split" if split else "single"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_standalone_uses_next_for_all_operations(self):
        self.run_case("standalone")

    def test_full_main_group_uses_default_but_rejects_own_trim(self):
        self.run_case("main_group", GROUP, use_main=True)

    def test_trim_from_selected_provider_uses_default(self):
        self.run_case("main_with_trim", SYMBOLS, use_main=True, main_trim=True)

    def test_each_partial_main_group_falls_back_to_next(self):
        for missing in GROUP:
            with self.subTest(missing=missing):
                self.run_case("missing_" + missing, tuple(s for s in GROUP if s != missing))

    def test_two_foreign_providers_fall_back_to_next(self):
        self.run_case("split_group", GROUP[:-1], split=True)

    def test_owner_lookup_failure_falls_back_to_next(self):
        # Keep actual ELF lookup, but make dladdr fail for self or one member of
        # an otherwise complete foreign group. Every failure must reject DEFAULT.
        for failed in ("self",) + GROUP:
            with self.subTest(failed=failed):
                prefix = r"""
static int test_dladdr(const void*, Dl_info*);
#define dladdr test_dladdr
"""
                address = ("reinterpret_cast<void*>(&resolve_original_allocator_symbol)"
                           if failed == "self" else f'dlsym(RTLD_DEFAULT, "{failed}")')
                suffix = "\n#undef dladdr\n" + f"""
static int test_dladdr(const void* address, Dl_info* info) {{
    if (address == {address}) {{
        return 0;
    }}
    return dladdr(address, info);
}}
"""
                resolver = "failed_owner_" + failed
                self.make_resolver(resolver, prefix, suffix)
                self.run_case("owner_failure_" + failed, GROUP, resolver=resolver)

    def test_reentrant_lookup_keeps_null_callback_fallback(self):
        # Only interpose the lookup primitive for fault injection; its real dlsym
        # call remains in this DSO, preserving the real DEFAULT/NEXT ELF scopes.
        prefix = r"""
static void* test_dlsym(void*, const char*);
#define dlsym test_dlsym
"""
        suffix = r"""
#undef dlsym
static bool injected = false;
static void* test_dlsym(void* handle, const char* symbol) {
    if (!injected) {
        injected = true;
        if (resolve_original_allocator_symbol("malloc") != nullptr) {
            __builtin_trap();
        }
    }
    return dlsym(handle, symbol);
}
"""
        self.make_resolver("reentrant_provider", prefix, suffix)
        self.run_case("reentrant", GROUP, use_main=True, resolver="reentrant_provider")


if __name__ == "__main__":
    unittest.main()
