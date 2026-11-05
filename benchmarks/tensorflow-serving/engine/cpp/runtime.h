#ifndef TFS_ENGINE_RUNTIME_H
#define TFS_ENGINE_RUNTIME_H

// The process-wide engine runtime over one owner-core net: a completion
// dispatcher, a callback pool and a timer thread, all ordinary threads.
// Owners only run socket-mux; nothing here ever runs on them.

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include "absl/functional/any_invocable.h"
#include "tfs_owner.h"

namespace tfs_engine {

// An owner-core operation in flight, the cookie of its command. The
// dispatcher passes it each completion that carries it; Complete runs on the
// dispatcher thread, must not block and posts the user-visible work.
class Operation {
 public:
  virtual ~Operation() = default;
  virtual void Complete(const tfs_completion& completion) = 0;
};

class Runtime {
 public:
  using Task = absl::AnyInvocable<void()>;
  using Clock = std::chrono::steady_clock;

  // Takes over net; threads >= 1 is the pool size.
  Runtime(tfs_net* net, unsigned threads);
  ~Runtime();
  Runtime(const Runtime&) = delete;
  Runtime& operator=(const Runtime&) = delete;

  void Start();
  // Stops the timers, the dispatcher and the pool (after it ran every queued
  // task), then destroys the net. Returns tfs_net_destroy's result. Later
  // tasks are dropped and later socket calls see no net.
  int Stop();

  // Queues task on the pool; never runs it inline.
  void Post(Task task);
  bool OnPoolThread() const;

  // Runs task on the pool once delay has passed. Returns its id (>= 1).
  uint64_t After(std::chrono::nanoseconds delay, Task task);
  // True when the task was still pending: it will not run.
  bool CancelTimer(uint64_t id);

  // A shared hold on the net: net() stays valid (or null once stopped) for
  // the lifetime of the Use. Hold it only around owner-core calls.
  class Use {
   public:
    explicit Use(Runtime& runtime) : lock_(runtime.net_mu_), net_(runtime.net_) {}
    tfs_net* net() const { return net_; }

   private:
    std::shared_lock<std::shared_mutex> lock_;
    tfs_net* net_;
  };

  // Pending connects by owner-core id, for CancelConnect. tfs_net_connect is
  // called under connect_mu so that the dispatcher sees the entry.
  std::mutex connect_mu;
  std::unordered_map<uint64_t, Operation*> connects;

  // Identifies handles issued by this runtime.
  intptr_t tag() const { return reinterpret_cast<intptr_t>(this); }

 private:
  void PoolMain();
  void TimerMain();
  void DispatchMain();

  std::shared_mutex net_mu_;
  tfs_net* net_;
  bool started_ = false, stopped_ = false;

  std::mutex pool_mu_;
  std::condition_variable pool_cv_;
  std::deque<Task> queue_;
  bool pool_stopping_ = false, pool_closed_ = false;
  unsigned pool_size_;
  std::vector<std::thread> pool_;

  struct Timer {
    Clock::time_point deadline;
    Task task;
  };
  std::mutex timer_mu_;
  std::condition_variable timer_cv_;
  std::unordered_map<uint64_t, Timer> timers_;
  std::set<std::pair<Clock::time_point, uint64_t>> timer_order_;
  uint64_t next_timer_ = 0;
  bool timer_stopping_ = false;
  std::thread timer_thread_;

  std::thread dispatcher_;
};

// The runtime started by tfs_engine_main, or null outside it.
std::shared_ptr<Runtime> CurrentRuntime();
void SetCurrentRuntime(std::shared_ptr<Runtime> runtime);

}  // namespace tfs_engine

#endif  // TFS_ENGINE_RUNTIME_H
