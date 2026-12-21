// Unit tests of Manticore's socket-mux network owners (mux_owner.cpp and the owner core) on socket-mux's Linux
// backend, linked like searchd. Every socket-mux epoll_ctl and close call is recorded (linker --wrap):
// - a coroutine woken from other threads (a plain thread, the work pool, a strand) resumes on its owner, and
//   strand sections, ExecuteN and dispatchers of owner coroutines run on the owner, one thread per query;
// - closing a connection leaves the owner's mux epoll before closing;
// - a session woken by a readiness without data (an engine's stale level-triggered event, as mTCP's) waits again;
// - shutting the owners down with live (idle) connections ends their sessions and closes them;
// - socket-mux is called by owner threads only, with sockets only (no eventfd, pipe, ...);
// - the statistics file.

#include "searchdaemon.h"
#include "networking_daemon.h"
#include "coroutine.h"
#include "task_dispatcher.h"
#include "client_task_info.h"
#include "mux_owner.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using namespace Threads;

static int g_iFailures = 0;
#define CHECK( cond ) do { if ( !( cond ) ) { ++g_iFailures; fprintf ( stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond ); } } while ( 0 )
#define REQUIRE( cond ) do { if ( !( cond ) ) { fprintf ( stderr, "FATAL %s:%d: %s\n", __FILE__, __LINE__, #cond ); _exit ( 1 ); } } while ( 0 )

static int Tid() { return (int)syscall ( SYS_gettid ); }

/////////////////////////////////////////////////////////////////////////////
// socket-mux call log (Linux backend: engine handles are kernel descriptors)
/////////////////////////////////////////////////////////////////////////////

struct Call_t
{
	enum Kind_e { ADD, MOD, DEL, CLOSE } m_eKind;
	int m_iFd;
	int m_iTid;
	bool m_bSocket;
};

static std::mutex g_tLogLock;
static std::vector<Call_t> g_dLog;

// current mux epoll registrations (guarded by g_tLogLock), for the injected readiness
struct Registration_t
{
	int m_iEpoll;
	uint32_t m_uEvents;
	uint64_t m_uToken;
};
static std::map<int, Registration_t> g_hRegistrations;

// once set, the next mux_epoll_wait of that descriptor's owner reports it readable without data
static std::atomic<int> g_iSpuriousFd { -1 };
static std::atomic<int> g_iInjected { 0 };

static void Record ( Call_t::Kind_e eKind, int iFd )
{
	struct stat tStat;
	bool bSocket = fstat ( iFd, &tStat )==0 && S_ISSOCK ( tStat.st_mode );
	std::lock_guard<std::mutex> tLock ( g_tLogLock );
	g_dLog.push_back ( { eKind, iFd, Tid(), bSocket } );
}

extern "C" {
int __real_mux_epoll_ctl ( int iEpoll, int iOp, int iFd, struct epoll_event * pEvent );
int __real_mux_close ( int iFd );
int __real_mux_epoll_wait ( int iEpoll, struct epoll_event * pEvents, int iMax, int iTimeout );

int __wrap_mux_epoll_ctl ( int iEpoll, int iOp, int iFd, struct epoll_event * pEvent )
{
	Record ( iOp==EPOLL_CTL_ADD ? Call_t::ADD : iOp==EPOLL_CTL_MOD ? Call_t::MOD : Call_t::DEL, iFd );
	int iRes = __real_mux_epoll_ctl ( iEpoll, iOp, iFd, pEvent );
	if ( !iRes )
	{
		std::lock_guard<std::mutex> tLock ( g_tLogLock );
		if ( iOp==EPOLL_CTL_DEL )
			g_hRegistrations.erase ( iFd );
		else
			g_hRegistrations[iFd] = { iEpoll, pEvent->events, pEvent->data.u64 };
	}
	return iRes;
}

int __wrap_mux_epoll_wait ( int iEpoll, struct epoll_event * pEvents, int iMax, int iTimeout )
{
	int iRes = __real_mux_epoll_wait ( iEpoll, pEvents, iMax, iTimeout );
	int iFd = g_iSpuriousFd.load();
	if ( iFd<0 || iRes<0 || iRes>=iMax )
		return iRes;
	std::lock_guard<std::mutex> tLock ( g_tLogLock );
	auto tIt = g_hRegistrations.find ( iFd );
	if ( tIt==g_hRegistrations.end() || tIt->second.m_iEpoll!=iEpoll || !( tIt->second.m_uEvents & EPOLLIN ) )
		return iRes;
	if ( !g_iSpuriousFd.compare_exchange_strong ( iFd, -1 ) )
		return iRes;
	pEvents[iRes].events = EPOLLIN;
	pEvents[iRes].data.u64 = tIt->second.m_uToken;
	++g_iInjected;
	return iRes + 1;
}

int __wrap_mux_close ( int iFd )
{
	Record ( Call_t::CLOSE, iFd );
	return __real_mux_close ( iFd );
}
}

/////////////////////////////////////////////////////////////////////////////
// helpers
/////////////////////////////////////////////////////////////////////////////

template<typename PRED>
static bool WaitFor ( PRED&& fnPred, int iMs = 10000 )
{
	for ( int i = 0; i<iMs; ++i )
	{
		if ( fnPred() )
			return true;
		usleep ( 1000 );
	}
	return fnPred();
}

// run fnBody as a coroutine homed at owner iOwner; wait until it finished
template<typename BODY>
static void OnOwner ( int iOwner, BODY&& fnBody )
{
	std::atomic<bool> bDone { false };
	Coro::Go ( [&] { fnBody(); bDone = true; }, MuxOwnerScheduler ( iOwner ) );
	REQUIRE ( WaitFor ( [&] { return bDone.load(); }, 30000 ) );
}

static int g_dOwnerTid[2];
static std::set<int> g_hOwnerTids;

/////////////////////////////////////////////////////////////////////////////
// 1. coroutines of an owner stay on it
/////////////////////////////////////////////////////////////////////////////

static void TestStayOnOwner ( int iOwner )
{
	OnOwner ( iOwner, [iOwner] {
		const int iMe = Tid();
		CHECK ( iMe==g_dOwnerTid[iOwner] );
		CHECK ( MuxThisOwner()==MuxOwnerScheduler ( iOwner ) );
		CHECK ( Coro::CurrentHome()==MuxOwnerScheduler ( iOwner ) );

		// woken by a plain thread
		auto tWaker = CreateWaker();
		std::atomic<int> iWakerTid { 0 };
		Coro::YieldWith ( [tWaker, &iWakerTid] {
			std::thread ( [tWaker, &iWakerTid] {
				usleep ( 20000 );
				iWakerTid = Tid();
				tWaker.Wake();
			} ).detach();
		} );
		CHECK ( iWakerTid.load()!=0 && iWakerTid.load()!=iMe );
		CHECK ( Tid()==iMe );

		// woken by the work pool (Manticore's coroutine event)
		Coro::Event_c tEvent;
		GlobalWorkPool()->Schedule ( [&tEvent] { usleep ( 10000 ); tEvent.SetEvent(); }, false );
		tEvent.WaitEvent();
		CHECK ( Tid()==iMe );

		// a strand section, while the strand is busy on a pool thread: it waits its turn, then runs here
		auto pStrand = MakeAloneScheduler ( GlobalWorkPool(), "serial" );
		std::atomic<bool> bBusyDone { false };
		std::atomic<int> iBusyTid { 0 };
		pStrand->Schedule ( [&] { iBusyTid = Tid(); usleep ( 50000 ); bBusyDone = true; }, false );
		{
			ScopedScheduler_c tSerial { pStrand };
			CHECK ( Tid()==iMe );
			CHECK ( bBusyDone.load() ); // serialized after the busy operation
			Coro::Reschedule();
			CHECK ( Tid()==iMe );
		}
		CHECK ( Tid()==iMe );
		CHECK ( iBusyTid.load()!=0 && !g_hOwnerTids.count ( iBusyTid.load() ) );

		// moving to the work pool keeps it on the owner too
		{
			ScopedScheduler_c tPool { GlobalWorkPool() };
			CHECK ( Tid()==iMe );
		}

		// no per-query fan-out: ExecuteN workers run one after another here, dispatchers have one thread
		std::atomic<int> iWorkers { 0 }, iInside { 0 }, iMaxInside { 0 };
		Coro::ExecuteN ( 4, [&] {
			CHECK ( Tid()==iMe );
			int iNow = ++iInside;
			iMaxInside = Max ( iMaxInside.load(), iNow );
			Coro::Reschedule();
			--iInside;
			++iWorkers;
		} );
		CHECK ( iWorkers.load()==4 );
		CHECK ( iMaxInside.load()==1 );
		CHECK ( Dispatcher::Make ( 16, 8, Dispatcher::Template_t {}, false )->GetConcurrency()==1 );
		CHECK ( NThreads()==1 );

		// a child coroutine (Coro::Co) is homed here as well
		std::atomic<int> iChildTid { 0 };
		auto dWaiter = DefferedRestarter();
		Coro::Co ( [&iChildTid] { iChildTid = Tid(); }, dWaiter );
		WaitForDeffered ( std::move ( dWaiter ) );
		CHECK ( iChildTid.load()==iMe );
	} );

	// a work pool thread is not an owner
	std::atomic<bool> bDone { false };
	std::atomic<bool> bOwner { true };
	GlobalWorkPool()->Schedule ( [&] { bOwner = MuxThisOwner()!=nullptr || MuxOwnerErrno()!=nullptr; bDone = true; }, false );
	REQUIRE ( WaitFor ( [&] { return bDone.load(); } ) );
	CHECK ( !bOwner.load() );
}

/////////////////////////////////////////////////////////////////////////////
// 2. echo sessions over SockWrapper_c on the owners
/////////////////////////////////////////////////////////////////////////////

static constexpr int MSG = 8;
static std::atomic<int> g_iAccepted { 0 }, g_iLive { 0 }, g_iEnded { 0 };
static std::atomic<int> g_iWrongThread { 0 };
static std::mutex g_tFdLock;
static std::vector<int> g_dAcceptedFds;

static void EchoAccept ( MuxSock_t * pSock, const sockaddr_storage &, const Listener_t &, Scheduler_i * pOwner )
{
	++g_iAccepted;
	{
		std::lock_guard<std::mutex> tLock ( g_tFdLock );
		g_dAcceptedFds.push_back ( MuxSockFd ( pSock ) );
	}
	auto pBuf = MakeAsyncNetBuffer ( std::make_unique<SockWrapper_c> ( pSock ) );
	Coro::Go ( [pRawBuf = pBuf.release(), pOwner] {
		std::unique_ptr<AsyncNetBuffer_c> pConn ( pRawBuf );
		ScopedInfo_T<ClientTaskInfo_t> tInfo ( new ClientTaskInfo_t );
		pConn->SetTimeoutUS ( 120 * 1000000LL );
		++g_iLive;
		const int iMe = Tid();
		while ( pConn->ReadFrom ( MSG ) )
		{
			BYTE dMsg[MSG];
			pConn->GetBytes ( dMsg, MSG );
			pConn->DiscardProcessed ( 0 );
			if ( dMsg[0]=='W' ) // a cross-thread round trip before answering
			{
				Coro::Event_c tEvent;
				GlobalWorkPool()->Schedule ( [&tEvent] { tEvent.SetEvent(); }, false );
				tEvent.WaitEvent();
			}
			if ( Tid()!=iMe || MuxThisOwner()!=pOwner )
				++g_iWrongThread;
			pConn->SendBytes ( dMsg, MSG );
			if ( !pConn->Flush() )
				break;
		}
		--g_iLive;
		++g_iEnded;
	}, pOwner );
}

static int Connect ( int iPort )
{
	int iSock = socket ( AF_INET, SOCK_STREAM, 0 );
	REQUIRE ( iSock>=0 );
	sockaddr_in tAddr {};
	tAddr.sin_family = AF_INET;
	tAddr.sin_port = htons ( (uint16_t)iPort );
	tAddr.sin_addr.s_addr = htonl ( INADDR_LOOPBACK );
	REQUIRE ( connect ( iSock, (sockaddr *)&tAddr, sizeof ( tAddr ) )==0 );
	timeval tTimeout { 10, 0 };
	setsockopt ( iSock, SOL_SOCKET, SO_RCVTIMEO, &tTimeout, sizeof ( tTimeout ) );
	return iSock;
}

static bool Echo ( int iSock, char cKind, int iSeq )
{
	char dOut[MSG + 1], dIn[MSG];
	snprintf ( dOut, sizeof ( dOut ), "%c%07d", cKind, iSeq );
	if ( send ( iSock, dOut, MSG, MSG_NOSIGNAL )!=MSG )
		return false;
	int iGot = 0;
	while ( iGot<MSG )
	{
		auto iRes = recv ( iSock, dIn + iGot, MSG - iGot, 0 );
		if ( iRes<=0 )
			return false;
		iGot += (int)iRes;
	}
	return memcmp ( dOut, dIn, MSG )==0;
}

static int FreePort()
{
	int iSock = socket ( AF_INET, SOCK_STREAM, 0 );
	sockaddr_in tAddr {};
	tAddr.sin_family = AF_INET;
	tAddr.sin_addr.s_addr = htonl ( INADDR_LOOPBACK );
	bind ( iSock, (sockaddr *)&tAddr, sizeof ( tAddr ) );
	socklen_t uLen = sizeof ( tAddr );
	getsockname ( iSock, (sockaddr *)&tAddr, &uLen );
	close ( iSock );
	return ntohs ( tAddr.sin_port );
}

// every descriptor is out of the mux epoll when socket-mux closes it; no other kind than sockets ever passes
static void CheckLog ( const std::vector<int> & dMustClose )
{
	std::lock_guard<std::mutex> tLock ( g_tLogLock );
	std::set<int> hRegistered, hClosed;
	int iDel = 0;
	for ( const auto & tCall : g_dLog )
	{
		CHECK ( g_hOwnerTids.count ( tCall.m_iTid ) ); // only owners call socket-mux
		switch ( tCall.m_eKind )
		{
		case Call_t::ADD:
			CHECK ( tCall.m_bSocket );
			CHECK ( !hRegistered.count ( tCall.m_iFd ) );
			hRegistered.insert ( tCall.m_iFd );
			hClosed.erase ( tCall.m_iFd );
			break;
		case Call_t::MOD:
			CHECK ( tCall.m_bSocket );
			CHECK ( hRegistered.count ( tCall.m_iFd ) );
			break;
		case Call_t::DEL:
			CHECK ( hRegistered.count ( tCall.m_iFd ) );
			hRegistered.erase ( tCall.m_iFd );
			++iDel;
			break;
		case Call_t::CLOSE:
			if ( hRegistered.count ( tCall.m_iFd ) )
			{
				fprintf ( stderr, "fd %d closed while in the mux epoll\n", tCall.m_iFd );
				CHECK ( !"closed while registered" );
			}
			hClosed.insert ( tCall.m_iFd );
			break;
		}
	}
	CHECK ( hRegistered.empty() );
	CHECK ( iDel>0 );
	for ( int iFd : dMustClose )
		CHECK ( hClosed.count ( iFd ) );
}

static int TestMain ( int, char ** )
{
	char cTopOfMainStack;
	Threads::Init();
	PrepareMainThread ( &cTopOfMainStack );
	SetMaxChildrenThreads ( 4 );
	StartGlobalWorkPool();

	const int iPort = FreePort();
	std::string sStats = std::string ( getenv ( "TMPDIR" ) ? getenv ( "TMPDIR" ) : "/tmp" ) + "/mux-owner-stats.json";
	setenv ( "MANTICORE_MUX_STATS", sStats.c_str(), 1 );

	MuxOwnersSetAcceptHandler ( EchoAccept );
	Listener_t tListener { -1, true, Proto_e::HTTP, false, false };
	MuxOwnersAddListener ( htonl ( INADDR_LOOPBACK ), iPort, tListener );
	CSphString sError;
	// an owner CPU base that is not a plain decimal in 0..INT_MAX is refused before any owner starts
	for ( const char * sBad : { "", "-1", "1x", " 2", "2147483648" } )
	{
		setenv ( "MANTICORE_MUX_CPU_BASE", sBad, 1 );
		CHECK ( !MuxOwnersStart ( 2, 128, sError ) );
		CHECK ( strstr ( sError.cstr(), "MANTICORE_MUX_CPU_BASE" )!=nullptr );
	}
	// owner i on CPU base + i, where two adjacent CPUs are ours; else unpinned, on the process's CPUs
	cpu_set_t tOurs;
	REQUIRE ( sched_getaffinity ( 0, sizeof ( tOurs ), &tOurs )==0 );
	int iBase = -1;
	for ( int i = 0; i + 1<CPU_SETSIZE && iBase<0; ++i )
		if ( CPU_ISSET ( i, &tOurs ) && CPU_ISSET ( i + 1, &tOurs ) )
			iBase = i;
	if ( iBase>=0 )
		setenv ( "MANTICORE_MUX_CPU_BASE", std::to_string ( iBase ).c_str(), 1 );
	else
		unsetenv ( "MANTICORE_MUX_CPU_BASE" );
	REQUIRE ( MuxOwnersStart ( 2, 128, sError ) );

	for ( int i = 0; i<2; ++i )
		OnOwner ( i, [i, iBase, tOurs] {
			g_dOwnerTid[i] = Tid();
			cpu_set_t tGot, tWant;
			CHECK ( sched_getaffinity ( 0, sizeof ( tGot ), &tGot )==0 );
			CPU_ZERO ( &tWant );
			CPU_SET ( iBase + i, &tWant );
			CHECK ( CPU_EQUAL ( &tGot, iBase>=0 ? &tWant : &tOurs ) );
		} );
	if ( iBase>=0 )
		printf ( "owner-unit: owners pinned to CPUs %d and %d\n", iBase, iBase + 1 );
	else
		printf ( "owner-unit: no two adjacent CPUs of ours, owners left on the process's CPUs\n" );
	g_hOwnerTids = { g_dOwnerTid[0], g_dOwnerTid[1] };
	CHECK ( g_dOwnerTid[0]!=g_dOwnerTid[1] );
	CHECK ( !g_hOwnerTids.count ( Tid() ) );
	printf ( "owner-unit: owners run on threads %d and %d\n", g_dOwnerTid[0], g_dOwnerTid[1] );

	TestStayOnOwner ( 0 );
	TestStayOnOwner ( 1 );
	printf ( "owner-unit: cross-thread wakes resume on the owner (%d failures so far)\n", g_iFailures );

	// echo sessions, then client-side close of half of them
	constexpr int CONNS = 24;
	std::vector<int> dClients;
	for ( int i = 0; i<CONNS; ++i )
		dClients.push_back ( Connect ( iPort ) );
	for ( int r = 0; r<4; ++r )
		for ( int i = 0; i<CONNS; ++i )
			CHECK ( Echo ( dClients[i], r%2 ? 'W' : 'P', r * 100 + i ) );
	CHECK ( g_iAccepted.load()==CONNS );
	CHECK ( g_iWrongThread.load()==0 );
	for ( int i = 0; i<CONNS / 2; ++i )
		close ( dClients[i] );
	CHECK ( WaitFor ( [] { return g_iEnded.load()==CONNS / 2; } ) );
	printf ( "owner-unit: %d echo sessions served, %d closed by their clients\n", CONNS, CONNS / 2 );

	// a readiness without data wakes a session waiting for its next message: it waits again, the connection lives
	const int iSpurious = Connect ( iPort );
	CHECK ( Echo ( iSpurious, 'P', 9000 ) ); // accepted; then waits in the mux epoll for the next message
	CHECK ( WaitFor ( [] { return g_iAccepted.load()==CONNS + 1; } ) );
	int iSpuriousFd;
	{
		std::lock_guard<std::mutex> tLock ( g_tFdLock );
		iSpuriousFd = g_dAcceptedFds.back();
	}
	CHECK ( WaitFor ( [iSpuriousFd] {
		std::lock_guard<std::mutex> tLock ( g_tLogLock );
		auto tIt = g_hRegistrations.find ( iSpuriousFd );
		return tIt!=g_hRegistrations.end() && ( tIt->second.m_uEvents & EPOLLIN );
	} ) );
	g_iSpuriousFd = iSpuriousFd;
	CHECK ( WaitFor ( [] { return g_iInjected.load()==1; } ) );
	usleep ( 50000 );
	CHECK ( g_iEnded.load()==CONNS / 2 );
	CHECK ( Echo ( iSpurious, 'P', 9001 ) );
	CHECK ( Echo ( iSpurious, 'W', 9002 ) );
	CHECK ( g_iEnded.load()==CONNS / 2 );
	printf ( "owner-unit: a session woken without data waited again and served on\n" );
	dClients.push_back ( iSpurious );
	constexpr int SPURIOUS_ECHOES = 3;

	// shutdown with live connections: their sessions end, their sockets close
	CHECK ( g_iLive.load()==CONNS + 1 - CONNS / 2 );
	auto tStart = std::chrono::steady_clock::now();
	MuxOwnersShutdown();
	auto iMs = std::chrono::duration_cast<std::chrono::milliseconds> ( std::chrono::steady_clock::now() - tStart ).count();
	CHECK ( iMs<5000 );
	CHECK ( g_iLive.load()==0 );
	CHECK ( g_iEnded.load()==CONNS + 1 );
	for ( int i = CONNS / 2; i<CONNS + 1; ++i )
	{
		char c;
		CHECK ( recv ( dClients[i], &c, 1, 0 )==0 ); // orderly close by the owner
		close ( dClients[i] );
	}
	printf ( "owner-unit: owners stopped with %d live connections in %d ms\n", CONNS + 1 - CONNS / 2, (int)iMs );

	{
		std::lock_guard<std::mutex> tLock ( g_tFdLock );
		CheckLog ( g_dAcceptedFds );
	}

	// final statistics
	std::ifstream tStats ( sStats );
	std::stringstream sJson;
	sJson << tStats.rdbuf();
	std::string sText = sJson.str();
	printf ( "owner-unit: statistics %s", sText.c_str() );
	CHECK ( sText.find ( "\"backend\": \"linux\"" )!=std::string::npos );
	int iRows = 0;
	long long iAccepted = 0, iReceived = 0, iSent = 0;
	for ( size_t uPos = 0; ( uPos = sText.find ( "{\"accepted\": ", uPos ) )!=std::string::npos; ++uPos )
	{
		long long a, rx, tx;
		if ( sscanf ( sText.c_str() + uPos, "{\"accepted\": %lld, \"received_bytes\": %lld, \"sent_bytes\": %lld}", &a, &rx, &tx )==3 )
		{
			++iRows;
			iAccepted += a;
			iReceived += rx;
			iSent += tx;
		}
	}
	CHECK ( iRows==2 );
	CHECK ( iAccepted==CONNS + 1 );
	CHECK ( iReceived==( CONNS * 4 + SPURIOUS_ECHOES ) * MSG );
	CHECK ( iSent==( CONNS * 4 + SPURIOUS_ECHOES ) * MSG );

	StopGlobalWorkPool();
	if ( g_iFailures )
	{
		fprintf ( stderr, "owner-unit: %d failures\n", g_iFailures );
		return 1;
	}
	printf ( "owner-unit: ok\n" );
	return 0;
}

int main ( int argc, char ** argv )
{
	return MuxRun ( argc, argv, TestMain );
}
