/* Test-only scheduler seam: production uses the unmodified public inlines.
 * Keep real poll.c/list/spinlock logic; model scheduling instead of using GS. */
#include <runtime/thread.h>
#include <base/time.h>
extern _Thread_local thread_t *test_current;
extern _Thread_local unsigned int test_preempt_depth;
extern uint64_t test_now;
void test_preempt_enable(void);
#define thread_self() (test_current)
#define get_uthread_specific() (test_current->tlsvar)
#define set_uthread_specific(v) (test_current->tlsvar = (v))
#define preempt_disable() ((void)++test_preempt_depth)
#define preempt_enable() test_preempt_enable()
#define microtime() (test_now)
