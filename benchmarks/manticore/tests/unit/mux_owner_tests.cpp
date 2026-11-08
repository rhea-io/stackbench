// Unit tests of Manticore's socket-mux network owners (mux_owner.cpp and the owner core) on socket-mux's Linux
// backend, linked like searchd. Every socket-mux epoll_ctl and close call is recorded (linker --wrap):
// - a coroutine woken from other threads (a plain thread, the work pool, a strand) resumes on its owner, and
//   strand sections, ExecuteN and dispatchers of owner coroutines run on the owner, one thread per query;
// - closing a connection leaves the owner's mux epoll before closing;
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
#include <sys/epoll.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <fstream>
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

int __wrap_mux_epoll_ctl ( int iEpoll, int iOp, int iFd, struct epoll_event * pEvent )
{
	Record ( iOp==EPOLL_CTL_ADD ? Call_t::ADD : iOp==EPOLL_CTL_MOD ? Call_t::MOD : Call_t::DEL, iFd );
	return __real_mux_epoll_ctl ( iEpoll, iOp, iFd, pEvent );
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
	REQUIRE ( MuxOwnersStart ( 2, 128, sError ) );

	for ( int i = 0; i<2; ++i )
		OnOwner ( i, [i] { g_dOwnerTid[i] = Tid(); } );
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

	// shutdown with live connections: their sessions end, their sockets close
	CHECK ( g_iLive.load()==CONNS - CONNS / 2 );
	auto tStart = std::chrono::steady_clock::now();
	MuxOwnersShutdown();
	auto iMs = std::chrono::duration_cast<std::chrono::milliseconds> ( std::chrono::steady_clock::now() - tStart ).count();
	CHECK ( iMs<5000 );
	CHECK ( g_iLive.load()==0 );
	CHECK ( g_iEnded.load()==CONNS );
	for ( int i = CONNS / 2; i<CONNS; ++i )
	{
		char c;
		CHECK ( recv ( dClients[i], &c, 1, 0 )==0 ); // orderly close by the owner
		close ( dClients[i] );
	}
	printf ( "owner-unit: owners stopped with %d live connections in %d ms\n", CONNS - CONNS / 2, (int)iMs );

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
	CHECK ( iAccepted==CONNS );
	CHECK ( iReceived==CONNS * 4 * MSG );
	CHECK ( iSent==CONNS * 4 * MSG );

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
