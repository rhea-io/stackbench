/* Worker-executable link wrappers, not a pthread/TLS shim. Guard the entire
 * library call, including allocator calls internal to libc/libstdc++. Native
 * control threads never touch GS. Nothing here may call a parking mux API.
 * Ordinary new/delete wrappers are required: --wrap=malloc alone does NOT
 * intercept allocation inside the dynamically linked C++ runtime. */
#include "socket_mux_worker.h"
#include <cstdlib>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <ctime>
#include <netdb.h>

#define WRAP(ret, name, args, call) \
    extern "C" ret __real_##name args; \
    extern "C" ret __wrap_##name args { mux_worker_guard guard; return __real_##name call; }
WRAP(void*, malloc, (size_t n), (n))
WRAP(void*, calloc, (size_t n, size_t s), (n, s))
WRAP(void*, realloc, (void* p, size_t n), (p, n))
WRAP(void, free, (void* p), (p))
WRAP(char*, strdup, (const char* s), (s))
WRAP(FILE*, fopen, (const char* p, const char* m), (p, m))
WRAP(int, fclose, (FILE* f), (f))
WRAP(int, getaddrinfo, (const char* n, const char* s, const struct addrinfo* h, struct addrinfo** r), (n, s, h, r))
WRAP(void, freeaddrinfo, (struct addrinfo* a), (a))
WRAP(int, posix_memalign, (void** p, size_t a, size_t n), (p, a, n))
WRAP(void*, _Znwm, (size_t n), (n))
WRAP(void*, _Znam, (size_t n), (n))
WRAP(void, _ZdlPv, (void* p), (p))
WRAP(void, _ZdaPv, (void* p), (p))
WRAP(void, _ZdlPvm, (void* p, size_t n), (p, n))
WRAP(void, _ZdaPvm, (void* p, size_t n), (p, n))
WRAP(int, fflush, (FILE* f), (f))
WRAP(int, puts, (const char* s), (s))
WRAP(int, fputs, (const char* s, FILE* f), (s, f))
WRAP(size_t, fwrite, (const void* p, size_t s, size_t n, FILE* f), (p, s, n, f))
WRAP(int, fputc, (int c, FILE* f), (c, f))
WRAP(int, putchar, (int c), (c))
WRAP(void, perror, (const char* s), (s))
WRAP(double, strtod, (const char* s, char** e), (s, e))
WRAP(long, strtol, (const char* s, char** e, int b), (s, e, b))
WRAP(long long, strtoll, (const char* s, char** e, int b), (s, e, b))
WRAP(unsigned long, strtoul, (const char* s, char** e, int b), (s, e, b))
WRAP(unsigned long long, strtoull, (const char* s, char** e, int b), (s, e, b))
WRAP(int, vfprintf, (FILE* s, const char* f, va_list a), (s, f, a))
WRAP(int, vprintf, (const char* f, va_list a), (f, a))
WRAP(int, vsnprintf, (char* s, size_t n, const char* f, va_list a), (s, n, f, a))
WRAP(int, vsprintf, (char* s, const char* f, va_list a), (s, f, a))

#define VARIADIC(name, args, last, call) \
    extern "C" int __wrap_##name args { \
        mux_worker_guard guard; va_list a; va_start(a, last); \
        int r = call; va_end(a); return r; \
    }
VARIADIC(printf, (const char* f, ...), f, vprintf(f, a))
VARIADIC(fprintf, (FILE* s, const char* f, ...), f, vfprintf(s, f, a))
VARIADIC(sprintf, (char* s, const char* f, ...), f, vsprintf(s, f, a))
VARIADIC(snprintf, (char* s, size_t n, const char* f, ...), f, vsnprintf(s, n, f, a))

// GCC/glibc can redirect calls even with -fno-builtin (fortify and C23).
WRAP(long, __isoc23_strtol, (const char* s, char** e, int b), (s, e, b))
WRAP(long long, __isoc23_strtoll, (const char* s, char** e, int b), (s, e, b))
WRAP(unsigned long, __isoc23_strtoul, (const char* s, char** e, int b), (s, e, b))
WRAP(unsigned long long, __isoc23_strtoull, (const char* s, char** e, int b), (s, e, b))
WRAP(int, __vsnprintf_chk, (char* s, size_t n, int flag, size_t size, const char* f, va_list a), (s, n, flag, size, f, a))
WRAP(int, __vsprintf_chk, (char* s, int flag, size_t size, const char* f, va_list a), (s, flag, size, f, a))
WRAP(int, __vfprintf_chk, (FILE* s, int flag, const char* f, va_list a), (s, flag, f, a))
VARIADIC(__printf_chk, (int flag, const char* f, ...), f, __real___vfprintf_chk(stdout, flag, f, a))
VARIADIC(__fprintf_chk, (FILE* s, int flag, const char* f, ...), f, __real___vfprintf_chk(s, flag, f, a))
VARIADIC(__sprintf_chk, (char* s, int flag, size_t size, const char* f, ...), f, __real___vsprintf_chk(s, flag, size, f, a))
VARIADIC(__snprintf_chk, (char* s, size_t n, int flag, size_t size, const char* f, ...), f, __real___vsnprintf_chk(s, n, flag, size, f, a))
