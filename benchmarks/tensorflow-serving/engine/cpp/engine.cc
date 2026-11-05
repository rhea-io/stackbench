// The gRPC EventEngine over the owner core. Every socket operation is a
// command to an owner; every callback runs on the runtime's pool.

#include <arpa/inet.h>
#include <grpc/event_engine/endpoint_config.h>
#include <grpc/event_engine/event_engine.h>
#include <grpc/event_engine/memory_allocator.h>
#include <grpc/event_engine/slice.h>
#include <grpc/event_engine/slice_buffer.h>
#include <grpc/slice.h>
#include <netinet/in.h>
#include <sys/uio.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "absl/functional/any_invocable.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/numbers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "runtime.h"
#include "tfs_engine.h"

namespace tfs_engine {
namespace {

using grpc_event_engine::experimental::EndpointConfig;
using grpc_event_engine::experimental::EventEngine;
using grpc_event_engine::experimental::MemoryAllocator;
using grpc_event_engine::experimental::MemoryAllocatorFactory;
using grpc_event_engine::experimental::MemoryRequest;
using grpc_event_engine::experimental::Slice;
using grpc_event_engine::experimental::SliceBuffer;

constexpr size_t kMinReadSize = 8 * 1024;
constexpr size_t kMaxReadSize = 256 * 1024;

[[noreturn]] void Fatal(const char* message) {
  std::fprintf(stderr, "tfs-engine: %s\n", message);
  std::abort();
}

absl::Status ErrnoStatus(int64_t result, absl::string_view what) {
  const int error = static_cast<int>(-result);
  std::string message = absl::StrCat(what, ": ", std::generic_category().message(error));
  switch (error) {
    case ECANCELED:
      return absl::CancelledError(message);
    case ETIMEDOUT:
      return absl::DeadlineExceededError(message);
    case EINVAL:
    case EAFNOSUPPORT:
      return absl::InvalidArgumentError(message);
    case EADDRINUSE:
    case EADDRNOTAVAIL:
    case EACCES:
      return absl::FailedPreconditionError(message);
    case ENOMEM:
    case EMFILE:
    case ENFILE:
      return absl::ResourceExhaustedError(message);
    default:
      return absl::UnavailableError(message);
  }
}

// True for allocators made by a quota; default-constructed ones are empty.
struct AllocatorProbe : MemoryAllocator {
  static bool Valid(const MemoryAllocator& allocator) {
    using Getter = const grpc_event_engine::experimental::internal::MemoryAllocatorImpl* (MemoryAllocator::*)() const;
    constexpr Getter getter = &AllocatorProbe::get_internal_impl_ptr;
    return (allocator.*getter)() != nullptr;
  }
};

EventEngine::ResolvedAddress Address(const sockaddr_storage& address, socklen_t length) {
  if (length == 0) return EventEngine::ResolvedAddress();
  return EventEngine::ResolvedAddress(reinterpret_cast<const sockaddr*>(&address), length);
}

class SocketEndpoint final : public EventEngine::Endpoint {
 public:
  // completion is the ACCEPT or CONNECT completion that produced conn.
  SocketEndpoint(std::shared_ptr<Runtime> runtime, const tfs_completion& completion,
                 MemoryAllocator allocator)
      : runtime_(std::move(runtime)),
        conn_(completion.conn),
        local_(Address(completion.local, completion.local_length)),
        peer_(Address(completion.peer, completion.peer_length)),
        allocator_(std::move(allocator)),
        has_allocator_(AllocatorProbe::Valid(allocator_)) {}

  // Pending operations complete with -ECANCELED on the pool.
  ~SocketEndpoint() override {
    Runtime::Use use(*runtime_);
    if (use.net() != nullptr) tfs_conn_close(conn_);
  }

  bool Read(absl::AnyInvocable<void(absl::Status)> on_read, SliceBuffer* buffer,
            ReadArgs args) override {
    const size_t size = static_cast<size_t>(std::clamp<int64_t>(
        args.read_hint_bytes(), static_cast<int64_t>(kMinReadSize), static_cast<int64_t>(kMaxReadSize)));
    grpc_slice slice = has_allocator_ ? allocator_.MakeSlice(MemoryRequest(kMinReadSize, size))
                                      : grpc_slice_malloc(size);
    auto op = std::make_unique<ReadOp>(runtime_, std::move(on_read), buffer, slice);
    int rc;
    {
      Runtime::Use use(*runtime_);
      rc = use.net() == nullptr
               ? -ESHUTDOWN
               : tfs_conn_read(conn_, GRPC_SLICE_START_PTR(op->slice), GRPC_SLICE_LENGTH(op->slice), op.get());
    }
    if (rc == -EBUSY) Fatal("Endpoint::Read while a read is outstanding");
    if (rc == 0) {
      op.release();  // owned by its completion
    } else {
      runtime_->Post([op = std::move(op), rc]() { op->Finish(rc); });
    }
    return false;
  }

  bool Write(absl::AnyInvocable<void(absl::Status)> on_writable, SliceBuffer* data,
             WriteArgs /*args*/) override {
    auto op = std::make_unique<WriteOp>(runtime_, std::move(on_writable));
    // The slices stay with the operation until its completion.
    op->data.Swap(*data);
    std::vector<iovec> iov(op->data.Count());
    for (size_t i = 0; i < iov.size(); ++i) {
      const Slice& slice = op->data[i];
      iov[i].iov_base = const_cast<uint8_t*>(slice.data());
      iov[i].iov_len = slice.size();
    }
    int rc;
    if (iov.size() > static_cast<size_t>(INT_MAX)) {
      rc = -EINVAL;
    } else {
      Runtime::Use use(*runtime_);
      rc = use.net() == nullptr
               ? -ESHUTDOWN
               : tfs_conn_write(conn_, iov.data(), static_cast<int>(iov.size()), op.get());
    }
    if (rc == -EBUSY) Fatal("Endpoint::Write while a write is outstanding");
    if (rc == 0) {
      op.release();
    } else {
      runtime_->Post([op = std::move(op), rc]() { op->Finish(rc); });
    }
    return false;
  }

  const EventEngine::ResolvedAddress& GetPeerAddress() const override { return peer_; }
  const EventEngine::ResolvedAddress& GetLocalAddress() const override { return local_; }
  // No write telemetry; gRPC 1.74 checks for null.
  std::shared_ptr<TelemetryInfo> GetTelemetryInfo() const override { return nullptr; }

 private:
  class ReadOp final : public Operation {
   public:
    ReadOp(std::shared_ptr<Runtime> runtime, absl::AnyInvocable<void(absl::Status)> callback,
           SliceBuffer* buffer, grpc_slice target)
        : slice(target), runtime_(std::move(runtime)), callback_(std::move(callback)), buffer_(buffer) {}
    ~ReadOp() override { grpc_slice_unref(slice); }

    void Complete(const tfs_completion& completion) override {
      std::unique_ptr<ReadOp> self(this);
      std::shared_ptr<Runtime> runtime = runtime_;
      runtime->Post([self = std::move(self), result = completion.result]() { self->Finish(result); });
    }

    // On the pool: appends the bytes read, then runs the callback once.
    void Finish(int64_t result) {
      absl::Status status;
      if (result > 0) {
        buffer_->Append(Slice(grpc_slice_sub_no_ref(slice, 0, static_cast<size_t>(result))));
        slice = grpc_empty_slice();
      } else if (result == 0) {
        status = absl::UnavailableError("read: end of stream");
      } else {
        status = ErrnoStatus(result, "read");
      }
      auto callback = std::move(callback_);
      callback(std::move(status));
    }

    grpc_slice slice;

   private:
    std::shared_ptr<Runtime> runtime_;
    absl::AnyInvocable<void(absl::Status)> callback_;
    SliceBuffer* buffer_;
  };

  class WriteOp final : public Operation {
   public:
    WriteOp(std::shared_ptr<Runtime> runtime, absl::AnyInvocable<void(absl::Status)> callback)
        : runtime_(std::move(runtime)), callback_(std::move(callback)) {}

    void Complete(const tfs_completion& completion) override {
      std::unique_ptr<WriteOp> self(this);
      std::shared_ptr<Runtime> runtime = runtime_;
      runtime->Post([self = std::move(self), result = completion.result]() { self->Finish(result); });
    }

    void Finish(int64_t result) {
      data.Clear();
      auto callback = std::move(callback_);
      callback(result >= 0 ? absl::OkStatus() : ErrnoStatus(result, "write"));
    }

    SliceBuffer data;

   private:
    std::shared_ptr<Runtime> runtime_;
    absl::AnyInvocable<void(absl::Status)> callback_;
  };

  std::shared_ptr<Runtime> runtime_;
  tfs_conn* conn_;
  EventEngine::ResolvedAddress local_, peer_;
  MemoryAllocator allocator_;
  bool has_allocator_;
};

class ConnectOp final : public Operation {
 public:
  ConnectOp(std::shared_ptr<Runtime> runtime, EventEngine::OnConnectCallback callback,
            MemoryAllocator allocator)
      : runtime_(std::move(runtime)), callback_(std::move(callback)), allocator_(std::move(allocator)) {}

  void Complete(const tfs_completion& completion) override {
    std::unique_ptr<ConnectOp> self(this);
    {
      std::lock_guard<std::mutex> lock(runtime_->connect_mu);
      runtime_->connects.erase(completion.connect_id);
    }
    std::shared_ptr<Runtime> runtime = runtime_;
    if (completion.result == 0) {
      auto endpoint =
          std::make_unique<SocketEndpoint>(runtime, completion, std::move(allocator_));
      runtime->Post([callback = std::move(callback_), endpoint = std::move(endpoint)]() mutable {
        callback(std::unique_ptr<EventEngine::Endpoint>(std::move(endpoint)));
      });
    } else {
      Fail(ErrnoStatus(completion.result, "connect"));
    }
  }

  // Posts the failure; the callback leaves this operation.
  void Fail(absl::Status status) {
    runtime_->Post([callback = std::move(callback_), status = std::move(status)]() mutable {
      callback(std::move(status));
    });
  }

 private:
  std::shared_ptr<Runtime> runtime_;
  EventEngine::OnConnectCallback callback_;
  MemoryAllocator allocator_;
};

// Owned by its owner-core listener: freed after on_shutdown ran.
class ListenerState final : public Operation {
 public:
  ListenerState(std::shared_ptr<Runtime> runtime, EventEngine::Listener::AcceptCallback on_accept,
                absl::AnyInvocable<void(absl::Status)> on_shutdown,
                std::unique_ptr<MemoryAllocatorFactory> factory)
      : runtime_(std::move(runtime)),
        on_accept_(std::move(on_accept)),
        on_shutdown_(std::move(on_shutdown)),
        factory_(std::move(factory)) {}

  void Complete(const tfs_completion& completion) override {
    if (completion.type == TFS_LISTENER_SHUTDOWN) {
      bool last;
      {
        std::lock_guard<std::mutex> lock(mu_);
        shut_down_ = true;
        last = accepting_ == 0;
      }
      if (last) PostShutdown();
      return;
    }
    if (closing.load(std::memory_order_acquire)) {
      Close(completion.conn);
      return;
    }
    {
      std::lock_guard<std::mutex> lock(mu_);
      ++accepting_;
    }
    runtime_->Post([this, completion]() { Accept(completion); });
  }

  // Set when the Listener is destroyed: later connections are closed.
  std::atomic<bool> closing{false};
  tfs_listener* handle = nullptr;

 private:
  void Close(tfs_conn* conn) {
    Runtime::Use use(*runtime_);
    if (use.net() != nullptr) tfs_conn_close(conn);
  }

  void Accept(const tfs_completion& completion) {
    if (closing.load(std::memory_order_acquire)) {
      Close(completion.conn);
    } else {
      MemoryAllocator endpoint_allocator, accept_allocator;
      if (factory_ != nullptr) {
        endpoint_allocator = factory_->CreateMemoryAllocator("tfs-endpoint");
        accept_allocator = factory_->CreateMemoryAllocator("tfs-accept");
      }
      auto endpoint = std::make_unique<SocketEndpoint>(runtime_, completion, std::move(endpoint_allocator));
      on_accept_(std::move(endpoint), std::move(accept_allocator));
    }
    bool last;
    {
      std::lock_guard<std::mutex> lock(mu_);
      last = --accepting_ == 0 && shut_down_;
    }
    if (last) PostShutdown();
  }

  void PostShutdown() {
    runtime_->Post([this]() {
      std::unique_ptr<ListenerState> self(this);
      auto on_shutdown = std::move(on_shutdown_);
      if (on_shutdown) on_shutdown(absl::OkStatus());
    });
  }

  std::shared_ptr<Runtime> runtime_;
  EventEngine::Listener::AcceptCallback on_accept_;
  absl::AnyInvocable<void(absl::Status)> on_shutdown_;
  std::unique_ptr<MemoryAllocatorFactory> factory_;
  std::mutex mu_;
  int accepting_ = 0;  // accept callbacks posted and not finished
  bool shut_down_ = false;
};

class SocketListener final : public EventEngine::Listener {
 public:
  SocketListener(std::shared_ptr<Runtime> runtime, ListenerState* state)
      : runtime_(std::move(runtime)), state_(state) {}

  // on_shutdown follows once every accept callback has finished.
  ~SocketListener() override {
    state_->closing.store(true, std::memory_order_release);
    Runtime::Use use(*runtime_);
    if (use.net() != nullptr) tfs_listener_shutdown(state_->handle);
  }

  absl::StatusOr<int> Bind(const EventEngine::ResolvedAddress& address) override {
    std::lock_guard<std::mutex> lock(mu_);
    if (started_) return absl::FailedPreconditionError("Bind after Start");
    int rc;
    {
      Runtime::Use use(*runtime_);
      rc = use.net() == nullptr ? -ESHUTDOWN : tfs_listener_bind(state_->handle, address.address(), address.size());
    }
    if (rc < 0) return ErrnoStatus(rc, "bind");
    return rc;
  }

  absl::Status Start() override {
    std::lock_guard<std::mutex> lock(mu_);
    if (started_) return absl::FailedPreconditionError("listener already started");
    int rc;
    {
      Runtime::Use use(*runtime_);
      rc = use.net() == nullptr ? -ESHUTDOWN : tfs_listener_start(state_->handle);
    }
    if (rc < 0) return ErrnoStatus(rc, "listen");
    started_ = true;
    return absl::OkStatus();
  }

 private:
  std::shared_ptr<Runtime> runtime_;
  ListenerState* state_;
  std::mutex mu_;
  bool started_ = false;
};

// Literal IPv4 and IPv6 addresses only: there is no name service.
class LiteralResolver final : public EventEngine::DNSResolver {
 public:
  explicit LiteralResolver(std::shared_ptr<Runtime> runtime) : runtime_(std::move(runtime)) {}

  void LookupHostname(LookupHostnameCallback on_resolve, absl::string_view name,
                      absl::string_view default_port) override {
    absl::StatusOr<std::vector<EventEngine::ResolvedAddress>> result = Resolve(name, default_port);
    runtime_->Post([on_resolve = std::move(on_resolve), result = std::move(result)]() mutable {
      on_resolve(std::move(result));
    });
  }

  void LookupSRV(LookupSRVCallback on_resolve, absl::string_view name) override {
    runtime_->Post([on_resolve = std::move(on_resolve), name = std::string(name)]() mutable {
      on_resolve(absl::NotFoundError(absl::StrCat("no SRV records for ", name, ": literal addresses only")));
    });
  }

  void LookupTXT(LookupTXTCallback on_resolve, absl::string_view name) override {
    runtime_->Post([on_resolve = std::move(on_resolve), name = std::string(name)]() mutable {
      on_resolve(absl::NotFoundError(absl::StrCat("no TXT records for ", name, ": literal addresses only")));
    });
  }

 private:
  static absl::StatusOr<std::vector<EventEngine::ResolvedAddress>> Resolve(absl::string_view name,
                                                                            absl::string_view default_port) {
    absl::string_view host, port;
    if (!name.empty() && name.front() == '[') {
      const size_t close = name.find(']');
      if (close == absl::string_view::npos) return absl::InvalidArgumentError(absl::StrCat("bad address ", name));
      host = name.substr(1, close - 1);
      absl::string_view rest = name.substr(close + 1);
      if (!rest.empty()) {
        if (rest.front() != ':') return absl::InvalidArgumentError(absl::StrCat("bad address ", name));
        port = rest.substr(1);
      }
    } else {
      const size_t colon = name.find(':');
      if (colon != absl::string_view::npos && name.find(':', colon + 1) == absl::string_view::npos) {
        host = name.substr(0, colon);
        port = name.substr(colon + 1);
      } else {
        host = name;  // no port, or a bare IPv6 address
      }
    }
    if (port.empty()) port = default_port;
    uint32_t number;
    if (port.empty() || !absl::SimpleAtoi(port, &number) || number > 65535)
      return absl::InvalidArgumentError(absl::StrCat("no valid port in ", name));
    const std::string text(host);
    sockaddr_in v4{};
    sockaddr_in6 v6{};
    if (inet_pton(AF_INET, text.c_str(), &v4.sin_addr) == 1) {
      v4.sin_family = AF_INET;
      v4.sin_port = htons(static_cast<uint16_t>(number));
      return std::vector<EventEngine::ResolvedAddress>{
          EventEngine::ResolvedAddress(reinterpret_cast<const sockaddr*>(&v4), sizeof(v4))};
    }
    if (inet_pton(AF_INET6, text.c_str(), &v6.sin6_addr) == 1) {
      v6.sin6_family = AF_INET6;
      v6.sin6_port = htons(static_cast<uint16_t>(number));
      return std::vector<EventEngine::ResolvedAddress>{
          EventEngine::ResolvedAddress(reinterpret_cast<const sockaddr*>(&v6), sizeof(v6))};
    }
    return absl::NotFoundError(absl::StrCat("cannot resolve ", name, ": literal IP addresses only"));
  }

  std::shared_ptr<Runtime> runtime_;
};

class SocketMuxEventEngine final : public EventEngine {
 public:
  explicit SocketMuxEventEngine(std::shared_ptr<Runtime> runtime) : runtime_(std::move(runtime)) {}

  absl::StatusOr<std::unique_ptr<Listener>> CreateListener(
      Listener::AcceptCallback on_accept, absl::AnyInvocable<void(absl::Status)> on_shutdown,
      const EndpointConfig& /*config*/, std::unique_ptr<MemoryAllocatorFactory> memory_allocator_factory) override {
    auto state = std::make_unique<ListenerState>(runtime_, std::move(on_accept), std::move(on_shutdown),
                                                 std::move(memory_allocator_factory));
    int rc;
    {
      Runtime::Use use(*runtime_);
      rc = use.net() == nullptr ? -ESHUTDOWN : tfs_listener_create(use.net(), state.get(), &state->handle);
    }
    if (rc < 0) return ErrnoStatus(rc, "listener");
    return std::make_unique<SocketListener>(runtime_, state.release());
  }

  ConnectionHandle Connect(OnConnectCallback on_connect, const ResolvedAddress& address,
                           const EndpointConfig& /*args*/, MemoryAllocator memory_allocator,
                           Duration timeout) override {
    auto op = std::make_unique<ConnectOp>(runtime_, std::move(on_connect), std::move(memory_allocator));
    int timeout_ms;
    if (timeout <= Duration::zero()) {
      timeout_ms = 0;
    } else {
      const auto ms = std::chrono::ceil<std::chrono::milliseconds>(timeout).count();
      timeout_ms = ms > INT_MAX ? -1 : static_cast<int>(ms);
    }
    uint64_t id = 0;
    int rc;
    {
      std::lock_guard<std::mutex> lock(runtime_->connect_mu);
      Runtime::Use use(*runtime_);
      rc = use.net() == nullptr
               ? -ESHUTDOWN
               : tfs_net_connect(use.net(), address.address(), address.size(), timeout_ms, op.get(), &id);
      if (rc == 0) runtime_->connects.emplace(id, op.get());
    }
    if (rc != 0) {
      op->Fail(ErrnoStatus(rc, "connect"));
      return ConnectionHandle::kInvalid;
    }
    op.release();
    return ConnectionHandle{{static_cast<intptr_t>(id), runtime_->tag()}};
  }

  bool CancelConnect(ConnectionHandle handle) override {
    if (handle.keys[1] != runtime_->tag() || handle.keys[0] <= 0) return false;
    const uint64_t id = static_cast<uint64_t>(handle.keys[0]);
    std::unique_ptr<Operation> cancelled;
    {
      std::lock_guard<std::mutex> lock(runtime_->connect_mu);
      auto it = runtime_->connects.find(id);
      if (it == runtime_->connects.end()) return false;
      Runtime::Use use(*runtime_);
      if (use.net() == nullptr || tfs_net_cancel_connect(use.net(), id) != 1) return false;
      cancelled.reset(it->second);
      runtime_->connects.erase(it);
    }
    // The callback is destroyed without running, before this returns.
    cancelled.reset();
    return true;
  }

  bool IsWorkerThread() override { return runtime_->OnPoolThread(); }

  absl::StatusOr<std::unique_ptr<DNSResolver>> GetDNSResolver(
      const DNSResolver::ResolverOptions& /*options*/) override {
    return std::make_unique<LiteralResolver>(runtime_);
  }

  void Run(Closure* closure) override {
    runtime_->Post([closure]() { closure->Run(); });
  }
  void Run(absl::AnyInvocable<void()> closure) override { runtime_->Post(std::move(closure)); }

  TaskHandle RunAfter(Duration when, Closure* closure) override {
    return RunAfter(when, [closure]() { closure->Run(); });
  }
  TaskHandle RunAfter(Duration when, absl::AnyInvocable<void()> closure) override {
    const uint64_t id = runtime_->After(std::chrono::duration_cast<std::chrono::nanoseconds>(when),
                                        std::move(closure));
    return TaskHandle{{static_cast<intptr_t>(id), runtime_->tag()}};
  }

  bool Cancel(TaskHandle handle) override {
    if (handle.keys[1] != runtime_->tag() || handle.keys[0] <= 0) return false;
    return runtime_->CancelTimer(static_cast<uint64_t>(handle.keys[0]));
  }

 private:
  std::shared_ptr<Runtime> runtime_;
};

}  // namespace
}  // namespace tfs_engine

std::shared_ptr<grpc_event_engine::experimental::EventEngine> tfs_engine_create() {
  std::shared_ptr<tfs_engine::Runtime> runtime = tfs_engine::CurrentRuntime();
  if (runtime == nullptr) tfs_engine::Fatal("tfs_engine_create called outside tfs_engine_main");
  return std::make_shared<tfs_engine::SocketMuxEventEngine>(std::move(runtime));
}
