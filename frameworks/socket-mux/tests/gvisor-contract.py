#!/usr/bin/env python3
"""Bounded offline adapter contracts: native ABI mocked, no NIC or Go toolchain."""
from pathlib import Path
import errno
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
    special = {"set_send_buffer", "set_receive_buffer", "init", "fini", "socket", "fcntl", "epoll_create", "epoll_ctl", "epoll_wait", "close", "recv", "sendmsg"}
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
static int calls, fini, fini_error, wait_timeout, error, empty, yields, sized, limited;
static struct epoll_event saved;
int gvisor_set_send_buffer(char *bytes)
{ assert(!calls); if(!bytes) { sized=0; return 0; } if(strcmp(bytes,"33554432")) return -EINVAL; sized=1; return 0; }
int gvisor_set_receive_buffer(char *bytes)
{ assert(!calls); if(!bytes) { limited=0; return 0; } if(strcmp(bytes,"131072")) return -EINVAL; limited=1; return 0; }
int gvisor_init(char *dev, char *addr, char *gw)
{ assert(!strcmp(dev,"mock0") && !strcmp(addr,"192.0.2.2/24") && !gw); ++calls; return 0; }
static int reporting;
static void event(const char *text) { if(reporting && write(1,text,strlen(text))<0) _exit(99); }
int gvisor_fini(void) { ++fini; event("fini "); return -fini_error; }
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
    char *send_buffer=argc>1 ? argv[1] : NULL, *receive_buffer=argc>2 ? argv[2] : NULL;
    struct mux_initializer init={.program="test"};
    ERROR(mux_init(&init),EINVAL);
    setenv("GVISOR_INTERFACE","mock0",1); setenv("GVISOR_ADDRESS","192.0.2.2/24",1);
    unsetenv("GVISOR_GATEWAY");
    init.argc=1; ERROR(mux_init(&init),EINVAL); init.argc=0;
    /* The bridge's refusal of a buffer ends the start-up before the stack is made. */
    setenv("GVISOR_SEND_BUFFER","32M",1); ERROR(mux_init(&init),EINVAL); assert(!calls);
    unsetenv("GVISOR_SEND_BUFFER");
    setenv("GVISOR_RECEIVE_BUFFER","128K",1); ERROR(mux_init(&init),EINVAL); assert(!calls);
    if(send_buffer) setenv("GVISOR_SEND_BUFFER",send_buffer,1); else unsetenv("GVISOR_SEND_BUFFER");
    if(receive_buffer) setenv("GVISOR_RECEIVE_BUFFER",receive_buffer,1); else unsetenv("GVISOR_RECEIVE_BUFFER");
    sized=!send_buffer; limited=!receive_buffer;
    assert(mux_init(&init)==0 && mux_backend==MUX_BACKEND_GVISOR && sized==!!send_buffer && limited==!!receive_buffer);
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
int main(int argc,char **argv)
{
    alarm(10);
    char *send_buffer=argc>1 ? argv[1] : NULL, *receive_buffer=argc>2 ? argv[2] : NULL;
    assert(stack_exec_backend_init("test",0,NULL)==-EINVAL);
    setenv("GVISOR_INTERFACE","mock0",1); setenv("GVISOR_ADDRESS","192.0.2.2/24",1);
    unsetenv("GVISOR_GATEWAY");
    assert(stack_exec_backend_init("test",1,NULL)==-EINVAL);
    setenv("GVISOR_SEND_BUFFER","32M",1); assert(stack_exec_backend_init("test",0,NULL)==-EINVAL && !calls);
    unsetenv("GVISOR_SEND_BUFFER");
    setenv("GVISOR_RECEIVE_BUFFER","128K",1); assert(stack_exec_backend_init("test",0,NULL)==-EINVAL && !calls);
    if(send_buffer) setenv("GVISOR_SEND_BUFFER",send_buffer,1);
    if(receive_buffer) setenv("GVISOR_RECEIVE_BUFFER",receive_buffer,1); else unsetenv("GVISOR_RECEIVE_BUFFER");
    sized=!send_buffer; limited=!receive_buffer;
    assert(!stack_exec_backend_init("test",0,NULL) && sized==!!send_buffer && limited==!!receive_buffer);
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
    # How a process ends: argv[1] names what the entry does, argv[2] how main leaves.
    ending = r'''
#include <pthread.h>
#include <stdio.h>
static const char *scenario;
static int is(const char *name) { return !strcmp(scenario,name); }
void *__real_calloc(size_t count,size_t size);
void *__wrap_calloc(size_t count,size_t size) { return is("no-memory") ? NULL : __real_calloc(count,size); }
static int entry(int argc,char **argv);
static int leave(int (*run)(int,char **,int (*)(int,char **)),char **argv)
{
    int ret=run(1,argv,entry);
    char text[32]; snprintf(text,sizeof(text),"returned:%d ",ret); event(text);
    return ret<0 ? 71 : ret;
}
static void begin(char **argv)
{
    alarm(10);
    scenario=argv[1]; reporting=1;
    setenv("GVISOR_ADDRESS","192.0.2.2/24",1); unsetenv("GVISOR_GATEWAY"); unsetenv("GVISOR_SEND_BUFFER"); unsetenv("GVISOR_RECEIVE_BUFFER");
    if(is("no-init")) unsetenv("GVISOR_INTERFACE"); else setenv("GVISOR_INTERFACE","mock0",1);
}
'''
    controller = ending + r'''
#include "socket_mux.h"
#include "socket_mux_worker.h"
static pthread_barrier_t step;
static pthread_t thread;
/* As SPDK's EAL threads: an owner the executor doesn't know. */
static void *owner(void *arg)
{
    (void)arg;
    struct gvisor_thread_initializer t={.index=0};
    assert(!mux_thread_init(&t));
    pthread_barrier_wait(&step); pthread_barrier_wait(&step);
    assert(!mux_gvisor_worker_fini());
    return NULL;
}
static void serve(struct mux_worker *w,void *arg) { (void)arg; mux_worker_ready(w); }
static int entry(int argc,char **argv)
{
    (void)argc; (void)argv;
    event("entry ");
    if(is("exits")) exit(5);
    if(is("cleanup-fails") || is("both-fail")) fini_error=EIO;
    if(is("live-owner")) {
        assert(!pthread_barrier_init(&step,NULL,2) && !pthread_create(&thread,NULL,owner,NULL));
        pthread_barrier_wait(&step);
    } else if(!mux_worker_active()) {
        struct mux_worker_config config={.cpu=-1};
        struct mux_worker_group *group=NULL;
        assert(!mux_workers_start(&group,1,&config,serve) && !mux_workers_join(group));
    }
    if(is("ends-it-itself")) assert(!mux_fini());
    return is("fails") || is("both-fail") ? 7 : 0;
}
int main(int argc,char **argv)
{
    assert(argc==3);
    begin(argv);
    int status=leave(is("worker-run") ? mux_worker_run : mux_controller_run,argv);
    if(is("live-owner")) { pthread_barrier_wait(&step); assert(!pthread_join(thread,NULL)); }
    if(!strcmp(argv[2],"_exit")) _exit(status);
    return status;
}
'''
    libevent_controller = ending + r'''
static int entry(int argc,char **argv) { (void)argc; (void)argv; event("entry "); return is("fails") ? 7 : 0; }
int main(int argc,char **argv) { assert(argc==3); begin(argv); return leave(stack_controller_run,argv); }
'''
    busy, broken = (f"socket-mux gvisor: ending the netstack: {os.strerror(e)}\n" for e in (errno.EBUSY, errno.EIO))
    # The netstack ends once, on the controller, before the run returns: a caller may _exit() then, as h2o does.
    socket_endings = [
        ("serves", "_exit", "entry fini returned:0", 0, ""),
        ("serves", "return", "entry fini returned:0", 0, ""),
        ("worker-run", "_exit", "entry fini returned:0", 0, ""),
        ("fails", "_exit", "entry fini returned:7", 7, ""),
        ("ends-it-itself", "return", "entry fini returned:0", 0, ""),
        ("no-init", "return", f"returned:{-errno.EINVAL}", 71, ""),
        ("no-memory", "_exit", f"fini returned:{-errno.ENOMEM}", 71, ""),
        # exit() in the entry leaves it to the exit handler.
        ("exits", "return", "entry fini", 5, ""),
        # An owner still runs: refused, not waited for. The exit handler ends the netstack if the owner is gone by then.
        ("live-owner", "_exit", f"entry returned:{-errno.EBUSY}", 71, busy),
        ("live-owner", "return", f"entry returned:{-errno.EBUSY} fini", 71, busy),
        ("cleanup-fails", "_exit", f"entry fini returned:{-errno.EIO}", 71, broken),
        ("both-fail", "_exit", "entry fini returned:7", 7, broken),
    ]
    # libevent-mux has no hook for the executor: its exit handler ends the netstack.
    libevent_endings = [
        ("serves", "return", "entry returned:0 fini", 0, ""),
        ("fails", "return", "entry returned:7 fini", 7, ""),
    ]
    # Mock libevent's event-map boundary, not its allocation/hash implementation.
    (tmp / "event2").mkdir()
    (tmp / "event2/event-config.h").write_text("")
    (tmp / "event2/util.h").write_text("typedef int evutil_socket_t;\n")
    (tmp / "event2/event.h").write_text("#include <sys/time.h>\n#define EV_READ 2\n#define EV_WRITE 4\n")
    (tmp / "event-internal.h").write_text('#include <event2/event.h>\nstruct event_base { void *evbase; };\n')
    (tmp / "evmap-internal.h").write_text('void evmap_io_active_(struct event_base *, int, short);\n')
    socket_sources = ["frameworks/socket-mux/src/gvisor.c", "frameworks/socket-mux/src/socket_mux.c", "frameworks/socket-mux/src/stack_exec_backend.c", "frameworks/stack-executor/src/stack_exec.c"]
    for name, body, includes, sources, endings in [
        ("socket", socket, ["frameworks/socket-mux/src/include"], socket_sources, []),
        ("libevent", libevent, ["frameworks/libevent-mux/include", "frameworks/libevent-mux/src"], ["frameworks/libevent-mux/src/gvisor.c", "frameworks/libevent-mux/src/native_event.c"], []),
        ("socket-ending", controller, ["frameworks/socket-mux/src/include"], socket_sources, socket_endings),
        ("libevent-ending", libevent_controller, ["frameworks/libevent-mux/include", "frameworks/libevent-mux/src"], ["frameworks/libevent-mux/src/gvisor.c", "frameworks/stack-executor/src/stack_exec.c"], libevent_endings),
    ]:
        test = tmp / f"{name}.c"
        test.write_text(common + body)
        run(os.environ.get("CC", "cc"), "-DUSE_GVISOR", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-pthread", f"-I{SDK}", f"-I{tmp}", f"-I{ROOT / 'frameworks/stack-executor/include'}", *[f"-I{ROOT / p}" for p in includes], str(test), str(tmp / "mocks.c"), *[str(ROOT / p) for p in sources], *(["-Wl,--wrap=calloc"] if endings else []), "-o", str(tmp / name))
        for scenario, leave, events, status, message in endings:
            ended = subprocess.run([str(tmp / name), scenario, leave], capture_output=True, text=True, timeout=30)
            assert (ended.stdout.split(), ended.returncode, ended.stderr) == (events.split(), status, message), \
                (name, scenario, leave, ended)
        if not endings:
            for buffers in ([], ["33554432"], ["33554432", "131072"]):
                run(str(tmp / name), *buffers)
        print(f"{name}: PASS")
