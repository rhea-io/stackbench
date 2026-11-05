#include "runtime.h"

#include <cerrno>
#include <cstdio>
#include <cstring>

namespace tfs_engine {

namespace {

thread_local const Runtime* tls_pool_runtime = nullptr;

constexpr int kCompletionBatch = 64;
// Longer delays are clamped so that deadlines cannot overflow the clock.
constexpr std::chrono::nanoseconds kMaxDelay = std::chrono::hours(24 * 365 * 10);

std::mutex g_current_mu;
std::shared_ptr<Runtime> g_current;

}  // namespace

Runtime::Runtime(tfs_net* net, unsigned threads) : net_(net), pool_size_(threads ? threads : 1) {}

Runtime::~Runtime() { Stop(); }

void Runtime::Start() {
  if (started_) return;
  started_ = true;
  pool_.reserve(pool_size_);
  for (unsigned i = 0; i < pool_size_; ++i) pool_.emplace_back([this] { PoolMain(); });
  timer_thread_ = std::thread([this] { TimerMain(); });
  dispatcher_ = std::thread([this] { DispatchMain(); });
}

int Runtime::Stop() {
  if (stopped_) return 0;
  stopped_ = true;
  // Timers first: their tasks would otherwise reach a closed pool.
  std::unordered_map<uint64_t, Timer> dropped;
  {
    std::lock_guard<std::mutex> lock(timer_mu_);
    timer_stopping_ = true;
    dropped.swap(timers_);
    timer_order_.clear();
  }
  timer_cv_.notify_all();
  if (timer_thread_.joinable()) timer_thread_.join();
  dropped.clear();
  // The dispatcher delivers what is queued, then sees -ECANCELED.
  if (net_ != nullptr && started_) tfs_net_release_waiters(net_);
  if (dispatcher_.joinable()) dispatcher_.join();
  {
    std::lock_guard<std::mutex> lock(pool_mu_);
    pool_stopping_ = true;
  }
  pool_cv_.notify_all();
  for (auto& thread : pool_) thread.join();
  pool_.clear();
  std::deque<Task> rest;
  {
    std::lock_guard<std::mutex> lock(pool_mu_);
    pool_closed_ = true;
    rest.swap(queue_);
  }
  rest.clear();
  tfs_net* net;
  {
    std::unique_lock<std::shared_mutex> lock(net_mu_);
    net = net_;
    net_ = nullptr;
  }
  return net != nullptr ? tfs_net_destroy(net) : 0;
}

void Runtime::Post(Task task) {
  {
    std::lock_guard<std::mutex> lock(pool_mu_);
    if (!pool_closed_) {
      queue_.push_back(std::move(task));
      pool_cv_.notify_one();
      return;
    }
  }
  // Dropped after Stop; destroyed outside the lock as it may post again.
}

bool Runtime::OnPoolThread() const { return tls_pool_runtime == this; }

void Runtime::PoolMain() {
  tls_pool_runtime = this;
  for (;;) {
    Task task;
    {
      std::unique_lock<std::mutex> lock(pool_mu_);
      pool_cv_.wait(lock, [this] { return pool_stopping_ || !queue_.empty(); });
      if (queue_.empty()) break;
      task = std::move(queue_.front());
      queue_.pop_front();
    }
    task();
  }
  tls_pool_runtime = nullptr;
}

uint64_t Runtime::After(std::chrono::nanoseconds delay, Task task) {
  if (delay < std::chrono::nanoseconds::zero()) delay = std::chrono::nanoseconds::zero();
  if (delay > kMaxDelay) delay = kMaxDelay;
  const Clock::time_point deadline =
      Clock::now() + std::chrono::duration_cast<Clock::duration>(delay);
  std::unique_lock<std::mutex> lock(timer_mu_);
  const uint64_t id = ++next_timer_;
  if (timer_stopping_) {
    lock.unlock();
    return id;  // dropped with task
  }
  const bool earliest = timer_order_.empty() || deadline < timer_order_.begin()->first;
  timers_.emplace(id, Timer{deadline, std::move(task)});
  timer_order_.emplace(deadline, id);
  lock.unlock();
  if (earliest) timer_cv_.notify_one();
  return id;
}

bool Runtime::CancelTimer(uint64_t id) {
  Task task;
  {
    std::lock_guard<std::mutex> lock(timer_mu_);
    auto it = timers_.find(id);
    if (it == timers_.end()) return false;
    timer_order_.erase({it->second.deadline, id});
    task = std::move(it->second.task);
    timers_.erase(it);
  }
  return true;
}

void Runtime::TimerMain() {
  std::unique_lock<std::mutex> lock(timer_mu_);
  while (!timer_stopping_) {
    if (timer_order_.empty()) {
      timer_cv_.wait(lock);
      continue;
    }
    const Clock::time_point first = timer_order_.begin()->first;
    if (Clock::now() < first) {
      timer_cv_.wait_until(lock, first);
      continue;
    }
    // Every due timer, in deadline order; posted without the lock.
    std::vector<Task> due;
    const Clock::time_point now = Clock::now();
    while (!timer_order_.empty() && timer_order_.begin()->first <= now) {
      const uint64_t id = timer_order_.begin()->second;
      timer_order_.erase(timer_order_.begin());
      auto it = timers_.find(id);
      due.push_back(std::move(it->second.task));
      timers_.erase(it);
    }
    lock.unlock();
    for (auto& task : due) Post(std::move(task));
    due.clear();
    lock.lock();
  }
}

void Runtime::DispatchMain() {
  std::vector<tfs_completion> batch(kCompletionBatch);
  for (;;) {
    const int count = tfs_net_wait(net_, batch.data(), kCompletionBatch, -1);
    if (count == -ECANCELED) return;
    if (count < 0) {
      if (count == -EINTR) continue;
      std::fprintf(stderr, "tfs-engine: waiting for completions: %s\n", std::strerror(-count));
      return;
    }
    for (int i = 0; i < count; ++i) static_cast<Operation*>(batch[i].cookie)->Complete(batch[i]);
  }
}

std::shared_ptr<Runtime> CurrentRuntime() {
  std::lock_guard<std::mutex> lock(g_current_mu);
  return g_current;
}

void SetCurrentRuntime(std::shared_ptr<Runtime> runtime) {
  std::lock_guard<std::mutex> lock(g_current_mu);
  g_current.swap(runtime);
}

}  // namespace tfs_engine
