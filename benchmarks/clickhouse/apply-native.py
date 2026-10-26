#!/usr/bin/env python3
"""Apply the pinned ClickHouse native TCP frontend; leave query/storage code intact."""
from pathlib import Path
import shutil
import sys

root = Path(sys.argv[1]).resolve()
native = Path(sys.argv[2]).resolve()
changes = {}


def replace(name, old, new):
    text = changes.get(name)
    if text is None:
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise RuntimeError('invalid upstream source: '+name)
        text = path.read_text()
    if text.count(old) != 1:
        raise RuntimeError('upstream patch mismatch: '+name+' / '+old[:80])
    changes[name] = text.replace(old, new, 1)


replace('base/poco/Net/include/Poco/Net/TCPServer.h',
'''    protected:
        void run();''',
'''    protected:
        TCPServer(TCPServerConnectionFactory::Ptr factory, Poco::ThreadPool & pool,
                  TCPServerParams::Ptr params, const std::string & name);
        void dispatchConnection(const StreamSocket & socket);
        void run();''')
replace('base/poco/Net/src/TCPServer.cpp',
'''TCPServer::~TCPServer()
''',
'''TCPServer::TCPServer(TCPServerConnectionFactory::Ptr factory, Poco::ThreadPool & pool,
                     TCPServerParams::Ptr params, const std::string & name):
    _pDispatcher(new TCPServerDispatcher(factory, pool, params)),
    _thread(name),
    _stopped(true)
{
}

void TCPServer::dispatchConnection(const StreamSocket & socket)
{
    if (_stopped)
        return;
    if (!_pConnectionFilter || _pConnectionFilter->accept(socket))
    {
        StreamSocket accepted(socket);
        accepted.setNoDelay(_pDispatcher->params().getNoDelay());
        _pDispatcher->enqueue(accepted);
    }
}

TCPServer::~TCPServer()
''')
replace('src/Server/TCPServer.h', '#include <Poco/Net/TCPServer.h>',
        '#include <Poco/Net/TCPServer.h>\n#include <Server/NativeSocket.h>\n#include <Poco/Net/NetException.h>\n#include <Poco/Exception.h>\n#include <exception>')
replace('src/Server/TCPServer.h',
'''    /// Close the socket and ask existing connections to stop serving queries
    void stop()''',
'''    TCPServer(TCPServerConnectionFactory::Ptr factory, Poco::ThreadPool & thread_pool,
              const Poco::Net::SocketAddress & address, int backlog,
              Poco::Net::TCPServerParams::Ptr params,
              const TCPServerConnectionFilter::Ptr & filter);

    ~TCPServer() override
    {
        if (native_net)
        {
            try { stop(); } catch (...) { std::terminate(); }
            if (ch_net_destroy(native_net) < 0)
                std::terminate();
        }
    }

    /// Close the socket and ask existing connections to stop serving queries
    void stop()''')
replace('src/Server/TCPServer.h',
'''        if (!is_open)
            return;

        // FIXME:''',
'''        if (native_net)
        {
            if (!is_open.exchange(false))
                return;
            const int stopped = ch_net_stop_accept(native_net);
            const int closed = ch_net_close_clients(native_net);
            Poco::Net::TCPServer::stop();
            if (stopped < 0 || closed < 0)
                throw Poco::Net::NetException("native TCP shutdown failed");
            return;
        }
        if (!is_open)
            return;

        // FIXME:''')
replace('src/Server/TCPServer.h',
'''    const Poco::Net::ServerSocket& getSocket() { return socket; }

private:''',
'''    const Poco::Net::ServerSocket& getSocket()
    {
        if (native_net)
            throw Poco::NotImplementedException("native listeners are owner-local, not one shared socket");
        return socket;
    }

protected:
    void run() override;

private:
    ch_net * native_net = nullptr;''')
replace('src/Server/TCPServer.cpp', '#include <Server/TCPServer.h>',
        '#include <Server/TCPServer.h>\n#include <Poco/ErrorHandler.h>\n#include <Poco/Net/NetException.h>\n#include <cerrno>')
replace('src/Server/TCPServer.cpp',
'''    setConnectionFilter(filter);
}

}''',
'''    setConnectionFilter(filter);
}

TCPServer::TCPServer(
    TCPServerConnectionFactory::Ptr factory_, Poco::ThreadPool & thread_pool,
    const Poco::Net::SocketAddress & address, int backlog,
    Poco::Net::TCPServerParams::Ptr params, const TCPServerConnectionFilter::Ptr & filter)
    : Poco::Net::TCPServer(new TCPServerConnectionFactoryImpl(*this, factory_), thread_pool, params, "NativeTCPAccept")
    , factory(factory_)
    , is_open(true)
    , port_number(address.port())
{
    setConnectionFilter(filter);
    auto options = nativeNetworkConfig(address, backlog);
    int rc = ch_net_create(&native_net, &options);
    if (rc < 0)
        throw Poco::Net::NetException("native listener startup failed", -rc);
}

void TCPServer::run()
{
    if (!native_net)
    {
        Poco::Net::TCPServer::run();
        return;
    }
    while (is_open)
    {
        ch_conn * connection = nullptr;
        ch_conn_info info{};
        int rc = ch_net_accept(native_net, &connection, &info, 250);
        if (rc == -EAGAIN || rc == -ETIMEDOUT || rc == -EINTR)
            continue;
        if (rc == 0)
        {
            try
            {
                auto accepted = nativeAcceptedSocket(connection, info);
                if (!is_open)
                    break;
                dispatchConnection(accepted);
            }
            catch (...)
            {
                Poco::ErrorHandler::handle();
            }
            continue;
        }
        if (!is_open || rc == -ECANCELED || rc == -ESHUTDOWN)
            break;
        Poco::ErrorHandler::handle(Poco::Net::NetException("native accept failed", -rc));
        break;
    }
}

}''')
replace('programs/server/Server.cpp',
'''int mainEntryClickHouseServer(int argc, char ** argv);
int mainEntryClickHouseServer(int argc, char ** argv)
{''',
'''#include <Server/NativeSocket.h>

static int runClickHouseServer(int argc, char ** argv);
int mainEntryClickHouseServer(int argc, char ** argv);
int mainEntryClickHouseServer(int argc, char ** argv)
{
    if (!DB::nativeNetworkEnabled())
        return runClickHouseServer(argc, argv);
    for (int i = 1; i < argc; ++i)
        if (std::strcmp(argv[i], "--daemon") == 0)
            throw Poco::InvalidArgumentException("native networking requires foreground execution");
    setenv("CLICKHOUSE_WATCHDOG_ENABLE", "0", 1);
    return ch_backend_run(argc, argv, runClickHouseServer);
}

static int runClickHouseServer(int argc, char ** argv)
{''')
replace('programs/server/Server.cpp',
'''                Poco::Net::ServerSocket socket;
                auto address = socketBindListen(server_settings, socket, listen_host, port);
                socket.setReceiveTimeout(settings[Setting::receive_timeout]);
                socket.setSendTimeout(settings[Setting::send_timeout]);
                return ProtocolServerAdapter(
                    listen_host,
                    port_name,
                    "native protocol (tcp): " + address.toString(),''',
'''                if (nativeNetworkEnabled())
                {
                    Poco::Net::SocketAddress address(listen_host, port);
                    return ProtocolServerAdapter(
                        listen_host, port_name, "native owner-local TCP: " + address.toString(),
                        std::make_unique<TCPServer>(
                            new TCPHandlerFactory(*this, false, false, ProfileEvents::InterfaceNativeReceiveBytes, ProfileEvents::InterfaceNativeSendBytes),
                            server_pool, address, server_settings[ServerSetting::listen_backlog],
                            makeServerParams(server_settings), connection_filter), false);
                }
                Poco::Net::ServerSocket socket;
                auto address = socketBindListen(server_settings, socket, listen_host, port);
                socket.setReceiveTimeout(settings[Setting::receive_timeout]);
                socket.setSendTimeout(settings[Setting::send_timeout]);
                return ProtocolServerAdapter(
                    listen_host,
                    port_name,
                    "native protocol (tcp): " + address.toString(),''')
replace('src/IO/ReadBufferFromPocoSocket.cpp',
'''    if (available() || socket.impl()->available())''',
'''    // Plain sockets supply readiness through poll; only TLS has extra decrypted bytes.
    if (available() || (socket.secure() && socket.impl()->available()))''')
replace('src/Server/TCPHandler.cpp',
'''            while (max_bytes_to_drain > 0 && socket().available() > 0)''',
'''            while (max_bytes_to_drain > 0 && socket().poll(Poco::Timespan(), Poco::Net::Socket::SELECT_READ))''')

for name, text in changes.items():
    (root / name).write_text(text)
for source, dest in [('NativeSocket.h', 'NativeSocket.h'), ('NativeSocket.cpp', 'NativeSocket.cpp'), ('owner.h', 'native_owner.h')]:
    shutil.copyfile(native / source, root / 'src/Server' / dest)
print('Applied native TCP frontend to', len(changes), 'upstream files')
