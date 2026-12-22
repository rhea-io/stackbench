#!/usr/bin/env python3
"""Bounded offline adapter contracts: native ABI mocked, no NIC or Go toolchain."""
from pathlib import Path
import os
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
SDK = ROOT / "stacks/gvisor/include"


def run(*args):
    subprocess.run(args, check=True, timeout=30)


with tempfile.TemporaryDirectory(prefix="gvisor-contract-") as temp:
    tmp = Path(temp)
    # Unexercised ABI calls fail explicitly instead of falling back to Linux.
    special = {"set_send_buffer", "init", "fini", "socket", "fcntl", "epoll_create", "epoll_ctl", "epoll_wait", "close", "recv", "sendmsg"}
    mocks = '#include <gvisor_netstack.h>\n#include <errno.h>\n'
    for result, name, args in re.findall(r"(int|ssize_t) gvisor_(\w+)\((.*?)\);", (SDK / "gvisor_netstack.h").read_text(), re.S):
        if name not in special:
            mocks += f"{result} gvisor_{name}({args}) {{ return -ENOTSUP; }}\n"
    (tmp / "mocks.c").write_text(mocks)
    common = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <gvisor_netstack.h>
#include "stack_exec_backend.h"
#define FD 100000003
#define EP 100000005
static int calls, fini, wait_timeout, error, empty, yields, sized;
static struct epoll_event saved;
int gvisor_set_send_buffer(char *bytes)
{ assert(!calls); if(!bytes) { sized=0; return 0; } if(strcmp(bytes,"33554432")) return -EINVAL; sized=1; return 0; }
int gvisor_init(char *dev, char *addr, char *gw)
{ assert(!strcmp(dev,"mock0") && !strcmp(addr,"192.0.2.2/24") && !gw); ++calls; return 0; }
int gvisor_fini(void) { ++fini; return 0; }
int gvisor_socket(int d,int t,int p)
{ assert(d==AF_INET && t==SOCK_STREAM && !p); ++calls; return FD; }
int gvisor_close(int fd) { assert(fd==FD || fd==EP); ++calls; return 0; }
int gvisor_fcntl(int fd,int cmd,int value)
{ assert(fd==FD); ++calls; return cmd==F_GETFD ? FD_CLOEXEC : cmd==F_SETFL && value==O_NONBLOCK ? 0 : -EINVAL; }
int gvisor_epoll_create(int flags) { assert(!flags); ++calls; return EP; }
int gvisor_epoll_ctl(int ep,int op,int fd,struct epoll_event *ev)
{ assert(ep==EP && fd==FD && op==EPOLL_CTL_ADD); saved=*ev; ++calls; return 0; }
int gvisor_epoll_wait(int ep,struct epoll_event *ev,int count,int timeout)
{ assert(ep==EP && count>0); ++calls; wait_timeout=timeout; if(error) return -error; if(empty) return 0; *ev=saved; return 1; }
void gvisor_yield(void) { ++yields; }
ssize_t gvisor_recv(int fd,void *buf,size_t len,int flags)
{ assert(fd==FD && len==1 && !flags); ++calls; if(error) return -error; *(char*)buf='x'; return 1; }
ssize_t gvisor_sendmsg(int fd,struct msghdr *msg,int flags)
{ assert(fd==FD && msg && flags==MSG_NOSIGNAL); ++calls; return -EPIPE; }
#define ERROR(call,e) do { errno=0; assert((call)==-1 && errno==(e)); } while(0)
'''
    socket = r'''
#include "socket_mux.h"
static void worker(struct stack_worker *w,void *arg)
{
    (void)arg;
    assert(mux_socket(AF_INET,SOCK_STREAM,0)==FD);
    stack_worker_ready(w);
}
int main(int argc,char **argv)
{
    alarm(10);
    char *send_buffer=argc>1 ? argv[1] : NULL;
    struct mux_initializer init={.program="test"};
    ERROR(mux_init(&init),EINVAL);
    setenv("GVISOR_INTERFACE","mock0",1); setenv("GVISOR_ADDRESS","192.0.2.2/24",1);
    unsetenv("GVISOR_GATEWAY");
    init.argc=1; ERROR(mux_init(&init),EINVAL); init.argc=0;
    /* The bridge's refusal of a send buffer ends the start-up before the stack is made. */
    setenv("GVISOR_SEND_BUFFER","32M",1); ERROR(mux_init(&init),EINVAL); assert(!calls);
    if(send_buffer) setenv("GVISOR_SEND_BUFFER",send_buffer,1); else unsetenv("GVISOR_SEND_BUFFER");
    sized=!send_buffer;
    assert(mux_init(&init)==0 && mux_backend==MUX_BACKEND_GVISOR && sized==!!send_buffer);
    int before=calls;
    ERROR(mux_socket(AF_INET,SOCK_STREAM,0),EPERM); assert(calls==before);
    /* SPDK's native EAL threads initialize directly, without executor membership. */
    struct gvisor_thread_initializer t={.index=7};
    assert(!stack_worker_active() && mux_thread_init(&t)==0);
    ERROR(mux_fini(),EBUSY);
    assert(mux_socket(AF_INET,SOCK_STREAM,0)==FD && mux_getcpu_index()==7);
    assert(mux_fcntl(FD,F_GETFD)==FD_CLOEXEC);
    assert(mux_fcntl(FD,F_SETFL,O_NONBLOCK)==0);
    ERROR(mux_fcntl(FD,F_GETLK),ENOTSUP);
    assert(mux_epoll_create1(0)==EP);
    struct epoll_event ev={.events=EPOLLIN,.data.u64=UINT64_C(0xfedcba9876543210)}, out;
    assert(!mux_epoll_ctl(EP,EPOLL_CTL_ADD,FD,&ev));
    assert(mux_epoll_wait(EP,&out,1,-1)==1 && wait_timeout==10 && out.data.u64==ev.data.u64);
    assert(mux_epoll_wait(EP,&out,1,2)==1 && wait_timeout==2);
    assert(mux_epoll_wait(EP,&out,1,0)==1 && wait_timeout==0);
    error=EINTR; ERROR(mux_epoll_wait(EP,&out,1,0),EINTR); error=0;
    empty=1; assert(mux_epoll_wait(EP,&out,1,2)==0 && mux_epoll_wait(EP,&out,1,-1)==0);
    /* Only an empty poll that did not wait hands over, once. */
    assert(!yields && mux_epoll_wait(EP,&out,1,0)==0 && wait_timeout==0 && yields==1); empty=0;
    error=EAGAIN; char byte; ERROR(mux_read(FD,&byte,1),EAGAIN);
    error=0; assert(mux_read(FD,&byte,1)==1 && byte=='x');
    struct msghdr msg={0}; ERROR(mux_sendmsg(FD,&msg,MSG_NOSIGNAL),EPIPE);
    ERROR(mux_poll(NULL,0,0),ENOTSUP);
    ERROR(mux_select(0,NULL,NULL,NULL,NULL),ENOTSUP);
    struct mux_socket_transfer *token;
    assert(!mux_socket_release(FD,&token) && mux_socket_acquire(token)==FD);
    assert(!mux_close(FD) && !mux_close(EP));
    assert(!stack_exec_backend_thread_fini());
    ERROR(mux_close(FD),EPERM);
    struct stack_worker_config config={.index=2,.cpu=-1};
    struct stack_worker_group *group=NULL;
    assert(!stack_workers_start(&group,1,&config,worker));
    assert(!stack_workers_join(group));
    unsigned caps=stack_worker_capabilities();
    assert(caps==(STACK_WORKER_NATIVE_TLS|STACK_WORKER_THREAD_AFFINITY|STACK_WORKER_BLOCKING_CALLS));
    assert(!mux_fini() && fini==1);
}
'''
    libevent = r'''
#include "libevent_mux.h"
#include "backend.h"
#include "event-internal.h"
static int active, activated;
int stack_worker_active(void) { return active; }
int stack_worker_listen_epoll(struct stack_worker *w,int fd,int ep)
{ (void)w; assert(fd==FD && ep==EP); return 0; }
void evmap_io_active_(struct event_base *base,int fd,short mask)
{ (void)base; assert(fd==FD && mask==EV_READ); ++activated; }
int main(void)
{
    alarm(10);
    assert(stack_exec_backend_init("test",0,NULL)==-EINVAL);
    setenv("GVISOR_INTERFACE","mock0",1); setenv("GVISOR_ADDRESS","192.0.2.2/24",1);
    unsetenv("GVISOR_GATEWAY");
    assert(stack_exec_backend_init("test",1,NULL)==-EINVAL);
    assert(!stack_exec_backend_init("test",0,NULL));
    ERROR(lem_socket(AF_INET,SOCK_STREAM,0),EPERM);
    struct stack_worker_config config={.index=8,.cpu=-1};
    assert(!stack_exec_backend_thread_init(&config));
    assert(lem_socket(AF_INET,SOCK_STREAM,0)==FD);
    char byte; error=EAGAIN; ERROR(lem_read(FD,&byte,1),EAGAIN); error=0;
    assert(lem_read(FD,&byte,1)==1 && byte=='x');
    struct msghdr msg={0}; ERROR(lem_sendmsg(FD,&msg,MSG_NOSIGNAL),EPIPE);
    assert(lem_fcntl(FD,F_GETFD)==FD_CLOEXEC);
    struct lem_socket_transfer *token;
    assert(!lem_socket_release(FD,&token) && lem_socket_acquire(token)==FD);
    struct event_base base={0};
    assert(!lem_backend_init(&base) && errno==EPERM);
    /* Raw event bases, unlike socket calls, require a managed event worker. */
    active=1; base.evbase=lem_backend_init(&base); assert(base.evbase);
    assert(!lem_backend_add(&base,FD,0,EV_READ,NULL));
    assert(saved.data.u64==(uint64_t)FD);
    assert(!lem_backend_dispatch(&base,NULL) && wait_timeout==10 && activated==1);
    struct timeval zero={0};
    assert(!lem_backend_dispatch(&base,&zero) && wait_timeout==0 && activated==2);
    active=0; ERROR(lem_backend_dispatch(&base,NULL),EPERM); active=1;
    lem_backend_dealloc(&base);
    assert(!lem_close(FD));
    assert(!stack_exec_backend_thread_fini());
    ERROR(lem_close(FD),EPERM);
}
'''
    # Mock libevent's event-map boundary, not its allocation/hash implementation.
    (tmp / "event2").mkdir()
    (tmp / "event2/event-config.h").write_text("")
    (tmp / "event2/util.h").write_text("typedef int evutil_socket_t;\n")
    (tmp / "event2/event.h").write_text("#include <sys/time.h>\n#define EV_READ 2\n#define EV_WRITE 4\n")
    (tmp / "event-internal.h").write_text('#include <event2/event.h>\nstruct event_base { void *evbase; };\n')
    (tmp / "evmap-internal.h").write_text('void evmap_io_active_(struct event_base *, int, short);\n')
    for name, body, includes, sources in [
        ("socket", socket, ["frameworks/socket-mux/src/include"], ["frameworks/socket-mux/src/gvisor.c", "frameworks/socket-mux/src/socket_mux.c", "frameworks/socket-mux/src/stack_exec_backend.c", "frameworks/stack-executor/src/stack_exec.c"]),
        ("libevent", libevent, ["frameworks/libevent-mux/include", "frameworks/libevent-mux/src"], ["frameworks/libevent-mux/src/gvisor.c", "frameworks/libevent-mux/src/native_event.c"]),
    ]:
        test = tmp / f"{name}.c"
        test.write_text(common + body)
        run(os.environ.get("CC", "cc"), "-DUSE_GVISOR", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-pthread", f"-I{SDK}", f"-I{tmp}", f"-I{ROOT / 'frameworks/stack-executor/include'}", *[f"-I{ROOT / p}" for p in includes], str(test), str(tmp / "mocks.c"), *[str(ROOT / p) for p in sources], "-o", str(tmp / name))
        run(str(tmp / name))
        if name == "socket":
            run(str(tmp / name), "33554432")
        print(f"{name}: PASS")
