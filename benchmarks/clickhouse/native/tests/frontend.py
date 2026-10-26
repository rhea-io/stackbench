#!/usr/bin/env python3
"""Run the generated accept loop with controlled timeout/stop interleavings."""
import ast
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

benchmark = Path(__file__).resolve().parents[2]
upstream = Path(sys.argv[1]).resolve()
patcher = benchmark / 'apply-native.py'
tree = ast.parse(patcher.read_text())
names = {node.args[0].value for node in ast.walk(tree)
         if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
         and node.func.id == 'replace' and isinstance(node.args[0], ast.Constant)}
with tempfile.TemporaryDirectory(prefix='clickhouse-frontend-') as temp:
    root = Path(temp)
    source = root/'source'
    for name in names:
        destination = source/name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(upstream/name, destination)
    subprocess.run([sys.executable, str(patcher), str(source), str(benchmark/'native')], check=True, timeout=10)
    generated = (source/'src/Server/TCPServer.cpp').read_text()
    method = generated[generated.index('void TCPServer::run()'):generated.rindex('\n}')]
    header = (source/'src/Server/TCPServer.h').read_text()
    stop = header[header.index('    void stop()'):header.index('    bool isOpen()')]
    stop = stop.replace('void stop()', 'void TCPServer::stop()', 1)
    prefix = r'''
#include <atomic>
#include <cassert>
#include <cerrno>
#include <stdexcept>
struct ch_net {};
struct ch_conn {};
struct ch_conn_info {};
static int released, dispatched, errors, accepts, mode, dispatcher_stops;
namespace Poco {
namespace Net {
struct NetException : std::runtime_error { NetException(const char *s,int=0):std::runtime_error(s){} };
struct TCPServer { virtual void run() {} void stop(){++dispatcher_stops;} };
struct StreamSocket {
    ch_conn *conn;
    explicit StreamSocket(ch_conn *c):conn(c){}
    StreamSocket(const StreamSocket &)=delete;
    ~StreamSocket(){++released;}
};
}
struct ErrorHandler {
    static void handle(){++errors;}
    static void handle(const Net::NetException &){++errors;}
};
}
namespace DB {
struct TCPServer : Poco::Net::TCPServer {
    ch_net *native_net=reinterpret_cast<ch_net *>(1);
    std::atomic<bool> is_open{true};
    struct {void shutdownReceive(){} void close(){}} socket;
    void dispatchConnection(const Poco::Net::StreamSocket &){++dispatched;if(mode!=4)is_open=false;}
    void run() override;
    void stop();
};
static TCPServer *current;
int ch_net_accept(ch_net *, ch_conn **out, ch_conn_info *, int) {
    ++accepts;
    if(mode==0 && accepts<=3)return accepts==1 ? -EAGAIN : accepts==2 ? -ETIMEDOUT : -EINTR;
    if(mode==2)return -ECANCELED;
    if(mode==3 || (mode==4 && accepts>1))return -EIO;
    *out=reinterpret_cast<ch_conn *>(1);
    if(mode==1)current->is_open=false;
    return 0;
}
Poco::Net::StreamSocket nativeAcceptedSocket(ch_conn *c,const ch_conn_info &){return Poco::Net::StreamSocket(c);}
int ch_net_stop_accept(ch_net *){return 0;}
int ch_net_close_clients(ch_net *){return 0;}
'''
    suffix = r'''
}
int main(){
    for(mode=0;mode<5;++mode){
        released=dispatched=errors=accepts=dispatcher_stops=0;
        DB::TCPServer server;DB::current=&server;server.run();
        if(mode==0)assert(accepts==4 && dispatched==1 && released==1 && errors==0);
        if(mode==1)assert(dispatched==0 && released==1 && errors==0);
        if(mode==2)assert(dispatched==0 && released==0 && errors==0);
        if(mode==3)assert(dispatched==0 && released==0 && errors==1 && server.is_open);
        if(mode==4){
            assert(dispatched==1 && released==1 && errors==1 && server.is_open);
            // ProtocolServerAdapter skips stop() once isOpen() is false.
            if(server.is_open)server.stop();
            assert(!server.is_open && dispatcher_stops==1);
        }
    }
}
'''
    (root/'test.cpp').write_text(prefix+method+stop+suffix)
    subprocess.run(['c++', '-std=c++20', '-Wall', '-Wextra', '-Werror', str(root/'test.cpp'), '-o', str(root/'test')], check=True, timeout=30)
    subprocess.run([str(root/'test')], check=True, timeout=5)
print('PASS generated frontend: idle retries, accepted-stop race, cancellation, fatal-poller shutdown')
