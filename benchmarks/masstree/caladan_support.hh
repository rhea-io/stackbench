#pragma once

#ifdef USE_CALADAN
extern "C" {
int masstree_preempt_begin();
void masstree_preempt_end(int active);
int masstree_spawn(void (*fn)(void*), void* arg);
void masstree_runtime_park();
void masstree_yield();
int masstree_worker_stopping();
}
class caladan_guard {
    int active_;
public:
    caladan_guard() : active_(masstree_preempt_begin()) {}
    ~caladan_guard() { masstree_preempt_end(active_); }
    caladan_guard(const caladan_guard&) = delete;
    caladan_guard& operator=(const caladan_guard&) = delete;
};
#endif
