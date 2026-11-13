// Manticore on socket-mux network owners (run-to-completion): backend-neutral glue between searchd and the
// C owner core (mux_owner/mso_owner.h). Each owner is a stack-executor worker with its own listeners, mux epoll
// and coroutine scheduler; a session accepted there, query execution included, only ever runs there.
// Other threads (RT strand, timers, background pool) wake an owner's coroutines through the owner's lock-free
// queue, which the owner drains before each mux_epoll_wait (bounded at 1 ms). Never through socket-mux.

#pragma once

#include "sphinxstd.h"
#include <sys/socket.h>

struct Listener_t;
struct MuxSock_t;
namespace Threads { struct Scheduler_i; }

/// process entry: runs fnEntry on the stack executor's native controller
int MuxRun ( int argc, char ** argv, int ( *fnEntry ) ( int, char ** ) );

/// controller: a TCP listen address (uIP in network byte order) every owner will listen on
void MuxOwnersAddListener ( DWORD uIP, int iPort, const Listener_t & tListener );
/// controller: start iOwners owners (statistics to $MANTICORE_MUX_STATS, if set; owner i on CPU
/// $MANTICORE_MUX_CPU_BASE + i, if set, where the backend lets the stack executor pin threads)
bool MuxOwnersStart ( int iOwners, int iBacklog, CSphString & sError );
/// controller: stop accepting, end the owners' sessions, wait for the owners
void MuxOwnersShutdown ();

/// on an owner: number of live coroutines homed there; elsewhere 0
int MuxOwnerWorks ();
/// on an owner: its socket errno slot (mux_errno of the last failed socket call); elsewhere nullptr
int * MuxOwnerErrno ();

/// owner sockets; every call is made on the owner that accepted the socket
int MuxSockFd ( const MuxSock_t * pSock );
int64_t MuxSockRecv ( MuxSock_t * pSock, char * pBuf, int64_t iLen );
int64_t MuxSockSend ( MuxSock_t * pSock, const char * pBuf, int64_t iLen );
/// yield until readable/writable (1), timed out or owner stopping (0, ETIMEDOUT) or error (-1)
int MuxSockPoll ( MuxSock_t * pSock, int64_t tmTimeUntilUs, bool bWrite );
/// leave the owner's mux epoll, then close
void MuxSockClose ( MuxSock_t * pSock );

/// tests: serve accepted connections with fnAccept instead of searchd's ServeOwnerConnection (set before start)
using MuxAcceptFn = void ( * ) ( MuxSock_t *, const sockaddr_storage &, const Listener_t &, Threads::Scheduler_i * );
void MuxOwnersSetAcceptHandler ( MuxAcceptFn fnAccept );
/// tests: scheduler of owner iOwner (after start)
Threads::Scheduler_i * MuxOwnerScheduler ( int iOwner );
/// tests: the owner scheduler the calling thread runs, or nullptr
Threads::Scheduler_i * MuxThisOwner ();
