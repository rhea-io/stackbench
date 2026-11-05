#include "stack_exec.h"
#include "stack_exec_backend.h"
#include "stack_exec_seastar.h"

#include <seastar/core/alien.hh>
#include <seastar/core/app-template.hh>
#include <seastar/core/reactor.hh>
#include <seastar/core/thread.hh>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <future>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

struct worker_local {
    worker_local *next;
    const void *key;
    size_t size;
    alignas(max_align_t) unsigned char data[];
};
static void free_locals(worker_local *p)
{
    while (p) {
        auto next = p->next;
        std::free(p);
        p = next;
    }
}
struct runtime;
struct stack_worker {
    stack_worker_config config;
    stack_worker_fn fn;
    std::promise<int> ready;
    std::future<void> done;
    runtime *rt = nullptr;
    std::atomic<bool> finished{false};
    bool standalone = false;
    bool announced = false; // owner shard only
    int error = 0;
    int libc_error = 0;
    worker_local *locals = nullptr;
};
struct stack_worker_group {
    runtime *owner = nullptr;
    std::vector<std::unique_ptr<stack_worker>> workers;
};
struct runtime {
    seastar::alien::instance *alien = nullptr;
    seastar::promise<> *stop = nullptr;
    unsigned shards = 0;
    std::unique_ptr<std::atomic<stack_worker *>[]> slots;
    std::atomic<unsigned> live{0};
    std::atomic<bool> closing{false};
    std::mutex groups_mutex; // Native control paths only, never worker/network paths.
    std::vector<stack_worker_group *> groups;
};
static std::atomic_flag runtime_claimed = ATOMIC_FLAG_INIT;
// Only the native thread which entered run() may start groups; native joiners
// use the group's owner instead of this thread-local controller.
static thread_local runtime *controller = nullptr;
static thread_local stack_worker *shard_worker = nullptr;
static thread_local seastar::thread_context *worker_context = nullptr;

int stack_exec_seastar_in_runtime(void)
{
    return seastar::engine_is_ready();
}
struct stack_worker *stack_exec_seastar_current_worker(void)
{
    // A shard's continuations (and unrelated Seastar threads) are not workers.
    // This identity accessor is internal upstream API, pinned with Seastar.
    return shard_worker && seastar::thread_impl::get() == worker_context
        ? shard_worker : nullptr;
}
int stack_worker_active(void) { return stack_exec_seastar_current_worker() != nullptr; }
unsigned stack_worker_capabilities(void) { return 0; }
int stack_worker_set_affinity(int) { return -ENOTSUP; }
int *stack_worker_errno_location(void)
{
    auto w = stack_exec_seastar_current_worker();
    return w ? &w->libc_error : nullptr;
}
void stack_exec_seastar_yield(void)
{
    if (stack_worker_active()) {
        // Also preserve native errno for ordinary workers users. The opt-in
        // workers_errno target makes explicit errno accesses use libc_error.
        int saved = errno;
        seastar::thread::yield();
        errno = saved;
    } else if (!stack_exec_seastar_in_runtime()) {
        std::this_thread::yield();
    }
}
void stack_worker_yield(void) { stack_exec_seastar_yield(); }

void *stack_worker_local(const void *key, size_t size)
{
    struct native_locals {
        worker_local *head = nullptr;
        ~native_locals() { free_locals(head); }
    };
    static thread_local native_locals native;
    auto w = stack_exec_seastar_current_worker();
    int error = 0;
    if (!key || !size) error = EINVAL;
    else if (size > SIZE_MAX - sizeof(worker_local)) error = EOVERFLOW;
    else if (!w && stack_exec_seastar_in_runtime()) error = EPERM;
    if (!error) {
        auto &head = w ? w->locals : native.head;
        for (auto p = head; p; p = p->next) {
            if (p->key != key) continue;
            if (p->size == size) return p->data;
            error = EINVAL;
            break;
        }
        if (!error) {
            auto p = static_cast<worker_local *>(std::calloc(1, sizeof(worker_local) + size));
            if (p) {
                p->next = head; p->key = key; p->size = size;
                head = p;
                return p->data;
            }
            error = ENOMEM;
        }
    }
    if (w) w->libc_error = error;
    errno = error;
    return nullptr;
}
static void announce(stack_worker *w, int status)
{
    if (!w->announced) {
        w->announced = true;
        w->ready.set_value(status);
    }
}
void stack_worker_ready(struct stack_worker *w)
{
    if (w && w == stack_exec_seastar_current_worker()) announce(w, 0);
}
static int backend_error(int error)
{
    if (error == -1) {
        int e = stack_exec_backend_errno();
        return e > 0 ? -e : -EIO;
    }
    return error > 0 ? -error : error;
}
int stack_worker_listen_epoll(struct stack_worker *w, int listenfd, int epollfd)
{
    if (!w || w != stack_exec_seastar_current_worker()) return -EPERM;
    int ret = backend_error(stack_exec_backend_listen(listenfd, epollfd, &w->config));
    if (ret) { w->error = ret; announce(w, ret); }
    return ret;
}
static int exception_error() noexcept
{
    try { throw; }
    catch (const std::bad_alloc &) { return -ENOMEM; }
    catch (...) { return -EIO; }
}
static void worker_entry(stack_worker *w) noexcept
{
    shard_worker = w;
    worker_context = seastar::thread_impl::get();
    try {
        w->error = stack_exec_backend_thread_init(&w->config);
        if (w->error > 0) w->error = -w->error;
        if (!w->error) {
            w->fn(w, w->config.arg);
        }
    } catch (...) { w->error = exception_error(); }
    // Frontend fini must drain/cancel its futures before worker storage dies.
    // It runs even after a failed init, so partially initialized state is safe.
    try {
        int ret = stack_exec_backend_thread_fini();
        if (ret > 0) ret = -ret;
        if (!w->error) w->error = ret;
    } catch (...) { if (!w->error) w->error = exception_error(); }
    free_locals(w->locals);
    w->locals = nullptr;
    if (!w->announced && !w->error) w->error = -ECANCELED;
    announce(w, w->error);
    worker_context = nullptr;
    shard_worker = nullptr;
}
static void finish(stack_worker *w)
{
    auto rt = w->rt;
    w->finished.store(true, std::memory_order_release); // last worker access
    --rt->live;
}
static seastar::future<> execute(stack_worker *w, bool complete = true)
{
    return seastar::async([w] { worker_entry(w); }).then_wrapped([w, complete] (auto f) {
        try { f.get(); }
        catch (...) { w->error = exception_error(); announce(w, w->error); }
        if (complete) finish(w);
    });
}
int stack_workers_start(struct stack_worker_group **out, unsigned count,
                        const struct stack_worker_config *configs, stack_worker_fn fn)
{
    if (!out) return -EINVAL;
    *out = nullptr;
    if (!controller || stack_exec_seastar_in_runtime()) return -EPERM;
    if (!count || !configs || !fn) return -EINVAL;
    for (unsigned i = 0; i < count; ++i) {
        if (configs[i].index >= controller->shards || configs[i].batch_depth > INT_MAX ||
            configs[i].cpu < -1 || (configs[i].flags & ~STACK_WORKER_REQUIRE_NATIVE_TLS))
            return -EINVAL;
        if (configs[i].cpu != -1 || configs[i].flags) return -ENOTSUP;
        if (controller->slots[configs[i].index].load()) return -EBUSY;
        for (unsigned j = 0; j < i; ++j)
            if (configs[j].index == configs[i].index) return -EINVAL;
    }
    try {
        auto group = std::make_unique<stack_worker_group>();
        group->owner = controller;
        group->workers.reserve(count);
        std::vector<std::future<int>> ready;
        ready.reserve(count);
        for (unsigned i = 0; i < count; ++i) {
            auto w = std::make_unique<stack_worker>();
            w->config = configs[i]; w->fn = fn; w->rt = controller;
            ready.push_back(w->ready.get_future());
            group->workers.push_back(std::move(w));
        }
        {
            std::lock_guard<std::mutex> lock(controller->groups_mutex);
            controller->groups.push_back(group.get());
        }
        auto g = group.release();
        *out = g; // Every subsequent failure leaves a joinable group.
        for (auto &worker : g->workers) {
            auto w = worker.get();
            stack_worker *empty = nullptr;
            if (!controller->slots[w->config.index].compare_exchange_strong(empty, w)) return -EBUSY;
            ++controller->live;
            try {
                w->done = seastar::alien::submit_to(*controller->alien, w->config.index,
                    [w] { return execute(w); });
            } catch (...) {
                controller->slots[w->config.index] = nullptr;
                --controller->live;
                throw;
            }
        }
        // Observe every shard: an earlier callback may wait for a later shard
        // that failed initialization. Return its error so the caller can cancel.
        size_t pending = ready.size();
        while (pending) {
            for (auto &f : ready) {
                if (!f.valid() || f.wait_for(std::chrono::seconds(0)) != std::future_status::ready) continue;
                int ret = f.get();
                if (ret) return ret;
                --pending;
            }
            if (pending) std::this_thread::sleep_for(std::chrono::microseconds(1));
        }
        return 0;
    } catch (...) { return exception_error(); }
}
int stack_workers_join(struct stack_worker_group *g)
{
    if (stack_exec_seastar_in_runtime()) return -EPERM;
    if (!g || !g->owner) return -EINVAL;
    auto rt = g->owner;
    auto &groups = rt->groups;
    {
        std::lock_guard<std::mutex> lock(rt->groups_mutex);
        if (std::find(groups.begin(), groups.end(), g) == groups.end()) return -EINVAL;
    }
    int error = 0;
    for (auto &w : g->workers) {
        if (!w->done.valid()) continue; // submission failed before this worker
        try { w->done.get(); }
        catch (...) { if (!error) error = exception_error(); }
        if (!error) error = w->error;
        rt->slots[w->config.index] = nullptr;
    }
    {
        std::lock_guard<std::mutex> lock(rt->groups_mutex);
        // Other groups may have been inserted/removed while done.get() waited.
        groups.erase(std::find(groups.begin(), groups.end(), g));
    }
    delete g;
    return error;
}
int stack_worker_spawn(struct stack_worker **out, const struct stack_worker_config *cfg, stack_worker_fn fn)
{
    if (!out) return -EINVAL;
    *out = nullptr;
    auto parent = stack_exec_seastar_current_worker();
    auto rt = parent ? parent->rt : controller;
    if (!rt || (stack_exec_seastar_in_runtime() && !parent)) return -EPERM;
    if (!cfg || !fn || cfg->index >= rt->shards || cfg->cpu < -1 || cfg->batch_depth > INT_MAX ||
        (cfg->flags & ~STACK_WORKER_REQUIRE_NATIVE_TLS))
        return -EINVAL;
    if (cfg->cpu != -1 || cfg->flags) return -ENOTSUP;
    if (rt->closing) return -ESHUTDOWN;
    try {
        auto worker = std::make_unique<stack_worker>();
        auto w = worker.get();
        w->config = *cfg; w->fn = fn; w->rt = rt; w->standalone = true;
        stack_worker *empty = nullptr;
        if (!rt->slots[cfg->index].compare_exchange_strong(empty, w)) return -EBUSY;
        ++rt->live;
        try {
            if (parent) {
                // Control-plane spawn only. No alien submission per I/O.
                (void)seastar::smp::submit_to(cfg->index, [w] {
                    return execute(w, false);
                }).then_wrapped([w] (auto f) {
                    try { f.get(); }
                    catch (...) { w->error = exception_error(); announce(w, w->error); }
                    finish(w);
                });
            } else {
                w->done = seastar::alien::submit_to(*rt->alien, cfg->index,
                    [w] { return execute(w); });
            }
        } catch (...) {
            rt->slots[cfg->index] = nullptr;
            --rt->live;
            throw;
        }
        *out = worker.release();
        return 0;
    } catch (...) { return exception_error(); }
}
int stack_worker_join(struct stack_worker *w)
{
    if (!w) return -EINVAL;
    auto current = stack_exec_seastar_current_worker();
    if (w == current) return -EDEADLK;
    if (!w->standalone) return -EINVAL;
    if ((current ? current->rt : controller) != w->rt) return -EPERM;
    // A future cannot cross shards. The completion flag is published only
    // after the owner thread is joined; yielding lets its reactor progress.
    while (!w->finished.load(std::memory_order_acquire)) stack_worker_yield();
    if (w->done.valid()) {
        while (current && w->done.wait_for(std::chrono::seconds(0)) != std::future_status::ready)
            stack_worker_yield();
        try { w->done.get(); }
        catch (...) { if (!w->error) w->error = exception_error(); }
    }
    int ret = w->error;
    w->rt->slots[w->config.index] = nullptr;
    delete w;
    return ret;
}
struct root_entry { int argc; char **argv; int (*fn)(int, char **); int status = 0; };
static void root_run(stack_worker *w, void *arg)
{
    auto root = static_cast<root_entry *>(arg);
    stack_worker_ready(w);
    root->status = root->fn(root->argc, root->argv);
}
static int run_entry(int argc, char **argv, int (*entry)(int, char **), bool native)
{
    if (stack_exec_seastar_in_runtime() || controller) return -EPERM;
    if (argc < 1 || !argv || !argv[0] || !entry) return -EINVAL;
    if (runtime_claimed.test_and_set()) return -EALREADY;
    try {
        int split = 1;
        while (split < argc && std::strcmp(argv[split], "--")) ++split;
        int backend_argc = split < argc ? argc - split - 1 : 0;
        char **backend_argv = split < argc ? argv + split + 1 : nullptr;
        int ret = backend_error(stack_exec_backend_init(argv[0], backend_argc, backend_argv));
        if (ret) return ret;
        std::vector<char *> app_args(argv, argv + split);
        app_args.push_back(nullptr);
        std::vector<char *> runtime_args{argv[0]};
        if (backend_argc) runtime_args.insert(runtime_args.end(), backend_argv, backend_argv + backend_argc);
        runtime_args.push_back(nullptr);
        runtime rt;
        std::promise<int> started;
        auto startup = started.get_future();
        int runtime_status = 0;
        std::thread reactor([&] {
            bool announced = false;
            try {
                seastar::app_template::config config;
                config.auto_handle_sigint_sigterm = false;
                seastar::app_template app(config);
                std::unique_ptr<seastar::promise<>> stop;
                runtime_status = app.run(static_cast<int>(runtime_args.size() - 1), runtime_args.data(),
                    [&] () -> seastar::future<> {
                        stop = std::make_unique<seastar::promise<>>();
                        rt.alien = &app.alien();
                        rt.stop = stop.get();
                        rt.shards = seastar::this_smp().shard_count();
                        rt.slots = std::make_unique<std::atomic<stack_worker *>[]>(rt.shards);
                        auto done = stop->get_future();
                        announced = true;
                        started.set_value(0);
                        return done;
                    });
            } catch (...) { runtime_status = exception_error(); }
            if (!announced) started.set_value(runtime_status < 0 ? runtime_status : -ECANCELED);
        });
        ret = startup.get();
        if (!ret) {
            controller = &rt;
            try {
                if (native) ret = entry(split, app_args.data());
                else {
                    root_entry root{split, app_args.data(), entry};
                    stack_worker_config cfg{};
                    cfg.cpu = -1; cfg.arg = &root;
                    stack_worker_group *g = nullptr;
                    ret = stack_workers_start(&g, 1, &cfg, root_run);
                    if (g) {
                        int joined = stack_workers_join(g);
                        if (!ret) ret = joined;
                    }
                    if (!ret) ret = root.status;
                }
            } catch (...) { ret = exception_error(); }
            rt.closing = true;
            // Entry must stop its callbacks and wait for external group joiners
            // before returning or throwing. Single-joiner ownership extends to
            // this autojoin: the registry lock does not pin a group or runtime.
            // Never destroy live worker state or exit to terminate the runtime.
            while (true) {
                stack_worker_group *g;
                {
                    std::lock_guard<std::mutex> lock(rt.groups_mutex);
                    if (rt.groups.empty()) break;
                    g = rt.groups.back();
                }
                int joined = stack_workers_join(g);
                if (!ret) ret = joined;
            }
            while (rt.live.load()) std::this_thread::yield();
            for (unsigned i = 0; i < rt.shards; ++i) {
                if (auto w = rt.slots[i].load()) {
                    int joined = stack_worker_join(w);
                    if (!ret) ret = joined;
                }
            }
            // Control-plane submission only; network operations stay on shard.
            std::future<void> stopped;
            while (!stopped.valid()) {
                try {
                    stopped = seastar::alien::submit_to(*rt.alien, 0, [&rt] {
                        rt.stop->set_value();
                        return seastar::make_ready_future<>();
                    });
                } catch (...) {
                    // Submission allocates. Keep the runtime alive and retry
                    // rather than unwind a joinable std::thread and terminate.
                    if (!ret) ret = exception_error();
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
            }
            try { stopped.get(); }
            catch (...) { if (!ret) ret = exception_error(); }
            controller = nullptr;
        }
        reactor.join();
        return ret ? ret : runtime_status ? -EIO : 0;
    } catch (...) { return exception_error(); }
}
int stack_controller_run(int argc, char **argv, int (*entry)(int, char **))
{
    return run_entry(argc, argv, entry, true);
}
int stack_worker_run(int argc, char **argv, int (*entry)(int, char **))
{
    return run_entry(argc, argv, entry, false);
}
