#ifndef IX_SOCKETS_SYSCALL
#define IX_SOCKETS_SYSCALL

#include <ix/syscall.h>

typedef void (*sighandler_t)(int);

#if !defined (NO_DUNE)
static inline long __syscall_0(long sysnr)
{
	register long ret asm("rax");

	asm volatile("syscall" : "=a"(ret) :
		     "0"(sysnr + SYSCALL_START) :
		     "memory", "cx", "r11");

	return ret;
}

static inline long __syscall_1(long sysnr, long arg0)
{
	register long ret asm("rax");
	register long rdi asm("rdi") = arg0;

	asm volatile("syscall" : "=a"(ret) :
		     "0"(sysnr + SYSCALL_START), "r"(rdi) :
		     "memory", "cx", "r11");

	return ret;
}

static inline long __syscall_2(long sysnr, long arg0, long arg1)
{
	register long ret asm("rax");
	register long rdi asm("rdi") = arg0;
	register long rsi asm("rsi") = arg1;

	asm volatile("syscall" : "=a"(ret) :
		     "0"(sysnr + SYSCALL_START), "r"(rdi), "r"(rsi) :
		     "memory", "cx", "r11");

	return ret;
}

static inline long __syscall_3(long sysnr, long arg0, long arg1, long arg2)
{
	register long ret asm("rax");
	register long rdi asm("rdi") = arg0;
	register long rsi asm("rsi") = arg1;
	register long rdx asm("rdx") = arg2;

	asm volatile("syscall" : "=a"(ret) :
		     "0"(sysnr + SYSCALL_START), "r"(rdi), "r"(rsi),
		     "r"(rdx) :
		     "memory", "cx", "r11");

	return ret;
}

static inline long __syscall_4(long sysnr, long arg0, long arg1, long arg2,
			       long arg3)
{
	register long ret asm("rax");
	register long rdi asm("rdi") = arg0;
	register long rsi asm("rsi") = arg1;
	register long rdx asm("rdx") = arg2;
	register long r10 asm("r10") = arg3;

	asm volatile("syscall" : "=a"(ret) :
		     "0"(sysnr + SYSCALL_START), "r"(rdi), "r"(rsi),
		     "r"(rdx), "r"(r10) :
		     "memory", "cx", "r11");

	return ret;
}

static inline long __syscall_5(long sysnr, long arg0, long arg1, long arg2,
			       long arg3, long arg4)
{
	register long ret asm("rax");
	register long rdi asm("rdi") = arg0;
	register long rsi asm("rsi") = arg1;
	register long rdx asm("rdx") = arg2;
	register long r10 asm("r10") = arg3;
	register long r8 asm("r8") = arg4;

	asm volatile("syscall" : "=a"(ret) :
		     "0"(sysnr + SYSCALL_START), "r"(rdi), "r"(rsi),
		     "r"(rdx), "r"(r10), "r"(r8) :
		     "memory", "cx", "r11");

	return ret;
}

static inline long __syscall_6(long sysnr, long arg0, long arg1, long arg2,
			       long arg3, long arg4, long arg5)
{
	register long ret asm("rax");
	register long rdi asm("rdi") = arg0;
	register long rsi asm("rsi") = arg1;
	register long rdx asm("rdx") = arg2;
	register long r10 asm("r10") = arg3;
	register long r8 asm("r8") = arg4;
	register long r9 asm("r9") = arg5;

	asm volatile("syscall" : "=a"(ret) :
		     "0"(sysnr + SYSCALL_START), "r"(rdi), "r"(rsi),
		     "r"(rdx), "r"(r10), "r"(r8), "r"(r9) :
		     "memory", "cx", "r11");

	return ret;
}

#define SYSCALL_0(sysnr) \
	__syscall_0(sysnr)
#define SYSCALL_1(sysnr, arga) \
	__syscall_1(sysnr, (long) (arga))
#define SYSCALL_2(sysnr, arga, argb) \
	__syscall_2(sysnr, (long) (arga), (long) (argb))
#define SYSCALL_3(sysnr, arga, argb, argc) \
	__syscall_3(sysnr, (long) (arga), (long) (argb), (long) (argc))
#define SYSCALL_4(sysnr, arga, argb, argc, argd) \
	__syscall_4(sysnr, (long) (arga), (long) (argb), (long) (argc), \
		    (long) (argd))
#define SYSCALL_5(sysnr, arga, argb, argc, argd, arge) \
	__syscall_5(sysnr, (long) (arga), (long) (argb), (long) (argc), \
		    (long) (argd), (long) (arge))
#define SYSCALL_6(sysnr, arga, argb, argc, argd, arge, argf) \
	__syscall_6(sysnr, (long) (arga), (long) (argb), (long) (argc), \
		    (long) (argd), (long) (arge), (long) (argf))

#define __NUM_ARGS(_0, _1, _2, _3, _4, _5, _6, N, ...) N
#define NUM_ARGS(...) __NUM_ARGS(__VA_ARGS__, 6, 5, 4, 3, 2, 1, 0)

#define __CONCAT(x, y) x ## y
#define CONCAT(x, y) __CONCAT(x, y)

/**
 * SYSCALL - perform a syscall in IX
 *
 * Returns the result (as a long).
 */
#define SYSCALL(...) \
	CONCAT(SYSCALL_, NUM_ARGS(__VA_ARGS__))(__VA_ARGS__)
#else
extern int kern_sys_bpoll(struct bsys_desc *d, unsigned int nr);
extern int kern_sys_bcall(struct bsys_desc *d, unsigned int nr);
extern void* kern_sys_baddr(void);
extern int kern_sys_mmap(void *addr, int nr, int size, int perm);
extern int kern_sys_unmap(void *addr, int nr, int size);
extern int kern_sys_spawnmode(bool spawn_cores);
extern int kern_sys_nrcpus(void);
extern int kern_sys_timer_init(void *addr);
extern int kern_sys_timer_ctl(int timer_id, uint64_t delay);
extern sighandler_t kern_sys_signal(int sig, sighandler_t handler);
extern void kern_sys_register_thread();
extern int kern_sys_coreid();
extern uint64_t kern_sys_query_gsbase(int core);
extern void kern_sys_init_ix(int argc, char* argv[]);
#endif

static inline int sys_bpoll(struct bsys_desc *d, unsigned int nr)
{
#if !defined (NO_DUNE)
	return (int) SYSCALL(SYS_BPOLL, d, nr);
#else
	return kern_sys_bpoll(d, nr);
#endif
}

static inline int sys_bcall(struct bsys_desc *d, unsigned int nr)
{
#if !defined (NO_DUNE)
	return (int) SYSCALL(SYS_BCALL, d, nr);
#else
	return kern_sys_bcall(d, nr);
#endif
}

static inline void *sys_baddr(void)
{
#if !defined (NO_DUNE)
	return (struct bsys_arr *) SYSCALL(SYS_BADDR);
#else
	return kern_sys_baddr();
#endif
}

static inline int sys_mmap(void *addr, int nr, int size, int perm)
{
#if !defined (NO_DUNE)
	return (int) SYSCALL(SYS_MMAP, addr, nr, size, perm);
#else
	return kern_sys_mmap(addr, nr, size, perm);
#endif
}

static inline int sys_unmap(void *addr, int nr, int size)
{
#if !defined (NO_DUNE)
	return (int) SYSCALL(SYS_MUNMAP, addr, nr, size);
#else
	return kern_sys_unmap(addr, nr, size);
#endif
}

static inline int sys_spawnmode(bool spawn_cores)
{
#if !defined (NO_DUNE)
	return (int) SYSCALL(SYS_SPAWNMODE, spawn_cores);
#else
	return kern_sys_spawnmode(spawn_cores);
#endif
}

static inline int sys_nrcpus(void)
{
#if !defined (NO_DUNE)
	return (int) SYSCALL(SYS_NRCPUS);
#else
	return kern_sys_nrcpus();
#endif
}

static inline int sys_timer_init(void * addr)
{
#if !defined (NO_DUNE)
	return (int) SYSCALL(SYS_TIMER_INIT, addr);
#else
	return kern_sys_timer_init(addr);
#endif
}

static inline int sys_timer_ctl(int timer_id, uint64_t delay)
{
#if !defined (NO_DUNE)
	return (int) SYSCALL(SYS_TIMER_CTL, timer_id, delay);
#else
	return kern_sys_timer_ctl(timer_id, delay);
#endif
}

static inline sighandler_t sys_signal(int signal, sighandler_t handler) {
#if !defined (NO_DUNE)
	return (sighandler_t) SYSCALL(SYS_SIGNAL, signal, handler);
#else
	return kern_sys_signal(signal, handler);
#endif
}

static inline int sys_coreid() {
#if !defined (NO_DUNE)
	return (int) SYSCALL(SYS_COREID);
#else
	return kern_sys_coreid();
#endif
}

#if defined (NO_DUNE)
static inline uint64_t sys_query_gsbase(int core) {
	return kern_sys_query_gsbase(core);
}

static inline int sys_init_ix(int argc, char* argv[]) {
	kern_sys_init_ix(argc, argv);
	return 0;
}
#endif

#endif
