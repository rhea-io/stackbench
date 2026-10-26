#include <Server/NativeSocket.h>
#include <Poco/Exception.h>
#include <Poco/Net/NetException.h>
#include <Poco/Net/Socket.h>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <limits>
#include <sys/epoll.h>
#include <sys/socket.h>

namespace DB
{
namespace
{

using Clock = std::chrono::steady_clock;

unsigned setting(const char * name, unsigned fallback, unsigned maximum)
{
    const char * text = std::getenv(name);
    if (!text)
        return fallback;
    if (!*text || *text == '-' || *text == '+')
        throw Poco::InvalidArgumentException(name);
    errno = 0;
    char * end = nullptr;
    unsigned long value = std::strtoul(text, &end, 10);
    if (errno || *end || value > maximum)
        throw Poco::InvalidArgumentException(name);
    return static_cast<unsigned>(value);
}

int milliseconds(Poco::Timespan timeout, bool zero_is_infinite)
{
    auto us = timeout.totalMicroseconds();
    if (us < 0 || (us == 0 && zero_is_infinite))
        return -1;
    return static_cast<int>(std::min<Poco::Timespan::TimeDiff>(INT_MAX, us / 1000 + (us % 1000 != 0)));
}

class NativeStreamSocketImpl final : public Poco::Net::StreamSocketImpl
{
public:
    NativeStreamSocketImpl(ch_conn * connection_, const ch_conn_info & info_)
        : StreamSocketImpl(info_.native_fd), connection(connection_), info(info_)
    {
    }

    void close() override
    {
        if (_sockfd == POCO_INVALID_SOCKET)
            return;
        int rc = ch_conn_close(connection);
        _sockfd = POCO_INVALID_SOCKET;
        if (rc < 0)
            error(-rc, "native close");
    }

    int receiveBytes(void * buffer, int length, int flags = 0) override
    {
        if (length < 0)
            throw Poco::InvalidArgumentException("negative receive length");
        if (_sockfd == POCO_INVALID_SOCKET)
            throw Poco::Net::InvalidSocketException();
        const bool blocking = _blocking && !(flags & MSG_DONTWAIT);
        throttleRecv(static_cast<size_t>(length), blocking);
        ssize_t rc = ch_conn_recv(connection, buffer, static_cast<size_t>(length), flags,
                                  blocking ? milliseconds(_recvTimeout, true) : 0);
        if (rc < 0)
        {
            errno = static_cast<int>(-rc);
            if (!blocking && (rc == -EAGAIN || rc == -EWOULDBLOCK))
                return -1;
            if (rc == -ETIMEDOUT || rc == -EAGAIN)
                throw Poco::TimeoutException("native receive");
            error(static_cast<int>(-rc), "native receive");
        }
        useRecvThrottlerBudget(static_cast<int>(rc));
        return static_cast<int>(rc);
    }

    int sendBytes(const void * buffer, int length, int flags = 0) override
    {
        if (length < 0)
            throw Poco::InvalidArgumentException("negative send length");
        if (_sockfd == POCO_INVALID_SOCKET)
            throw Poco::Net::InvalidSocketException();
        const bool blocking = _blocking && !(flags & MSG_DONTWAIT);
        const auto started = Clock::now();
        const int budget = blocking ? milliseconds(_sndTimeout, true) : 0;
        int total = 0;
        while (total < length)
        {
            int timeout = budget;
            if (budget > 0)
            {
                auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started).count();
                if (elapsed >= budget)
                    throw Poco::TimeoutException("native send");
                timeout = budget - static_cast<int>(elapsed);
            }
            throttleSend(static_cast<size_t>(length - total), blocking);
            auto rc = ch_conn_send(connection, static_cast<const char *>(buffer) + total,
                                   static_cast<size_t>(length - total), flags, timeout);
            if (rc < 0)
            {
                errno = static_cast<int>(-rc);
                if (!blocking && (rc == -EAGAIN || rc == -EWOULDBLOCK))
                    return total ? total : -1;
                if (rc == -ETIMEDOUT || rc == -EAGAIN)
                    throw Poco::TimeoutException("native send");
                error(static_cast<int>(-rc), "native send");
            }
            if (rc == 0)
                error(EPIPE, "native send made no progress");
            total += static_cast<int>(rc);
            useSendThrottlerBudget(static_cast<int>(rc));
            if (!blocking)
                break;
        }
        return total;
    }

    bool pollImpl(Poco::Timespan & timeout, int mode) override
    {
        unsigned events = 0;
        if (mode & Poco::Net::Socket::SELECT_READ)
            events |= EPOLLIN;
        if (mode & Poco::Net::Socket::SELECT_WRITE)
            events |= EPOLLOUT;
        if (mode & Poco::Net::Socket::SELECT_ERROR)
            events |= EPOLLERR;
        const auto started = Clock::now();
        int rc = ch_conn_poll(connection, events, milliseconds(timeout, false));
        auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - started).count();
        if (timeout.totalMicroseconds() >= 0)
            timeout = Poco::Timespan(std::max<Poco::Timespan::TimeDiff>(0, timeout.totalMicroseconds() - elapsed));
        if (rc < 0)
            error(-rc, "native poll");
        return rc != 0;
    }

    bool poll(const Poco::Timespan & timeout, int mode) override
    {
        auto remaining = timeout;
        return pollImpl(remaining, mode);
    }

    bool supportsExternalPolling() const override { return false; }

    int available() override
    {
        throw Poco::NotImplementedException("native sockets expose readiness, not kernel FIONREAD");
    }

    bool connectionOpen() override
    {
        if (_sockfd == POCO_INVALID_SOCKET)
            return false;
        char byte;
        auto rc = ch_conn_recv(connection, &byte, 1, MSG_PEEK | MSG_DONTWAIT, 0);
        if (rc == -EAGAIN || rc == -EWOULDBLOCK)
            return true;
        if (rc < 0)
            error(static_cast<int>(-rc), "native connection status");
        return rc != 0;
    }

    Poco::Net::SocketAddress address() override
    {
        return Poco::Net::SocketAddress(reinterpret_cast<const sockaddr *>(&info.local), info.local_length);
    }

    Poco::Net::SocketAddress peerAddress() override
    {
        return Poco::Net::SocketAddress(reinterpret_cast<const sockaddr *>(&info.peer), info.peer_length);
    }

    void setRawOption(int level, int option, const void * value, poco_socklen_t length) override
    {
        int rc = ch_conn_setsockopt(connection, level, option, value, length);
        if (rc < 0)
            error(-rc, "native setsockopt");
    }

    void getRawOption(int level, int option, void * value, poco_socklen_t & length) override
    {
        socklen_t size = length;
        int rc = ch_conn_getsockopt(connection, level, option, value, &size);
        if (rc < 0)
            error(-rc, "native getsockopt");
        length = size;
    }

    void setReceiveTimeout(const Poco::Timespan & timeout) override
    {
        if (timeout.totalMicroseconds() < 0)
            throw Poco::InvalidArgumentException("negative native receive timeout");
        _recvTimeout = timeout;
    }
    Poco::Timespan getReceiveTimeout() override { return _recvTimeout; }
    void setSendTimeout(const Poco::Timespan & timeout) override
    {
        if (timeout.totalMicroseconds() < 0)
            throw Poco::InvalidArgumentException("negative native send timeout");
        _sndTimeout = timeout;
    }
    Poco::Timespan getSendTimeout() override { return _sndTimeout; }
    void setBlocking(bool blocking) override { _blocking = blocking; }
    bool getBlocking() const override { return _blocking; }

    void shutdownReceive() override { shutdownTo(SHUT_RD); }
    void shutdownSend() override { shutdownTo(SHUT_WR); }
    void shutdown() override { shutdownTo(SHUT_RDWR); }
    void sendUrgent(unsigned char) override { error(EOPNOTSUPP, "native urgent data"); }
    void connect(const Poco::Net::SocketAddress &) override { error(EOPNOTSUPP, "accepted native socket connect"); }
    void connect(const Poco::Net::SocketAddress &, const Poco::Timespan &) override { error(EOPNOTSUPP, "accepted native socket connect"); }
    void connectNB(const Poco::Net::SocketAddress &) override { error(EOPNOTSUPP, "accepted native socket connect"); }
    void bind(const Poco::Net::SocketAddress &, bool) override { error(EOPNOTSUPP, "accepted native socket bind"); }
    void bind(const Poco::Net::SocketAddress &, bool, bool) override { error(EOPNOTSUPP, "accepted native socket bind"); }
    void listen(int) override { error(EOPNOTSUPP, "accepted native socket listen"); }

protected:
    ~NativeStreamSocketImpl() override
    {
        // Disarm the base destructor: it must never close a native handle through libc.
        try { close(); } catch (...) { std::terminate(); }
        if (ch_conn_release(connection) < 0)
            std::terminate();
    }

private:
    void shutdownTo(int how)
    {
        int rc = ch_conn_shutdown(connection, how);
        if (rc < 0)
            error(-rc, "native shutdown");
    }

    ch_conn * connection;
    const ch_conn_info info;
};

}

bool nativeNetworkEnabled()
{
    unsigned workers = setting("CH_NATIVE_WORKERS", 0, 4096);
    if (!workers && std::strcmp(ch_backend_name(), "linux") != 0)
        throw Poco::InvalidArgumentException("CH_NATIVE_WORKERS is required for a native backend");
    return workers != 0;
}

ch_net_config nativeNetworkConfig(const Poco::Net::SocketAddress & address, int backlog)
{
    ch_net_config config{};
    if (address.af() != AF_INET || address.length() > sizeof(config.address))
        throw Poco::InvalidArgumentException("native benchmark listener requires IPv4");
    std::memcpy(&config.address, address.addr(), address.length());
    config.address_length = address.length();
    config.workers = setting("CH_NATIVE_WORKERS", 0, 4096);
    config.max_connections = setting("CH_NATIVE_MAX_CONNECTIONS", 4096, 1048576);
    config.wait_ms = static_cast<int>(setting("CH_NATIVE_WAIT_MS", 0, 1000));
    config.cpu_base = std::getenv("CH_NATIVE_CPU_BASE") ? static_cast<int>(setting("CH_NATIVE_CPU_BASE", 0, INT_MAX)) : -1;
    config.backlog = backlog;
    if (!config.workers || !config.max_connections || backlog <= 0)
        throw Poco::InvalidArgumentException("invalid native listener configuration");
    return config;
}

Poco::Net::StreamSocket nativeAcceptedSocket(ch_conn * connection, const ch_conn_info & info)
{
    NativeStreamSocketImpl * impl;
    try
    {
        impl = new NativeStreamSocketImpl(connection, info);
    }
    catch (...)
    {
        if (ch_conn_close(connection) < 0 || ch_conn_release(connection) < 0)
            std::terminate();
        throw;
    }
    return Poco::Net::StreamSocket(impl);
}

}
