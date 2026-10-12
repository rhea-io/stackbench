/* Offline, real-archive guard check: never initialize EAL or touch a NIC. */
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <pthread.h>
#include <ff_api.h>

static void *check_uninitialized(void *arg)
{
    (void)arg;
    assert(ff_run_once() == -ENODEV);
    assert(ff_run_fini() == -ENODEV);
    ff_run(NULL, NULL);
    ff_stop_run();
    assert(ff_run_once() == -ENODEV);
    assert(ff_run_fini() == -ENODEV);
    return NULL;
}

int main(void)
{
    pthread_t thread;
    check_uninitialized(NULL);
    assert(pthread_create(&thread, NULL, check_uninitialized, NULL) == 0);
    assert(pthread_join(thread, NULL) == 0);
    return 0;
}
