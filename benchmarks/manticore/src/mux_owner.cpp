// Manticore on socket-mux network owners: see mux_owner.h. Backend-neutral; socket-mux itself is called by the
// C owner core (mux_owner/owner.c) only.

#include "mux_owner.h"
#include "networking_daemon.h"
#include "net_action_accept.h"
#include "coroutine.h"
#include "mux_owner/mso_owner.h"

using namespace Threads;
using Op_t = Threads::details::SchedulerOperation_t;

namespace MuxOwner {

class Owner_c;
thread_local Owner_c * g_pThisOwner = nullptr;
thread_local int g_iErrno = 0;

static void SetErrno ( int iErr )
{
	g_iErrno = iErr;
	errno = iErr;
}

} // namespace MuxOwner

struct MuxSock_t
{
	MuxOwner::Owner_c * m_pOwner;
	int m_iFd;
	unsigned m_uWatched = 0; // interest in the owner's mux epoll; 0: not registered

	// a coroutine waiting in MuxSockPoll
	Coro::Waker_c m_tWaker;
	int64_t m_tmDeadlineUS = 0;
	unsigned m_uGot = 0; // readiness that woke it; 0: timed out or owner stopping
	bool m_bWaiting = false;
	MuxSock_t * m_pPrev = nullptr;
	MuxSock_t * m_pNext = nullptr;

	MuxSock_t ( MuxOwner::Owner_c * pOwner, int iFd ) : m_pOwner ( pOwner ), m_iFd ( iFd ) {}
};

namespace MuxOwner {

// The owner's coroutine scheduler. Operations scheduled on the owner run there; from another thread they go
// through the lock-free m_tRemote, which Run() drains on the owner (never socket-mux, never a descriptor).
class Owner_c final : public Scheduler_i
{
	details::OpQueue_T<Op_t> m_tReady;	// owner only
	details::OpStack_T<Op_t> m_tRemote;	// any thread
	std::atomic<int> m_iWorks { 0 };	// live coroutines homed here
	MuxSock_t * m_pWaiting = nullptr;	// sockets with a waiting coroutine
	int64_t m_tmNextScanUS = 0;
	bool m_bStopping = false;

public:
	mso_owner * m_pOwner = nullptr;
	const int m_iIndex;
	LowThreadDesc_t * m_pThd = nullptr; // guarded by g_tThdLock

	explicit Owner_c ( int iIndex ) : m_iIndex ( iIndex ) {}

	void ScheduleOp ( Op_t * pOp, bool ) noexcept final
	{
		if ( g_pThisOwner==this )
			m_tReady.Push ( pOp );
		else
			m_tRemote.Push ( pOp );
	}

	void ScheduleContinuationOp ( Op_t * pOp ) noexcept final
	{
		ScheduleOp ( pOp, true );
	}

	Keeper_t KeepWorking () noexcept final
	{
		m_iWorks.fetch_add ( 1, std::memory_order_relaxed );
		return { nullptr, [this] ( void * ) { m_iWorks.fetch_sub ( 1, std::memory_order_release ); } };
	}

	Scheduler_i * Home () noexcept final { return this; }
	const char * Name () const noexcept final { return "owner"; }
	int Works () const noexcept { return m_iWorks.load ( std::memory_order_relaxed ); }

	// mso_hooks::run
	int Run ( bool bStopping ) noexcept
	{
		if ( bStopping && !m_bStopping )
		{
			m_bStopping = true;
			WakeWaiters ( true ); // idle sessions see a timeout and end
		}

		m_tRemote.PopAllTo ( m_tReady );
		if ( m_pWaiting )
		{
			auto tmNow = (int64_t)MonoMicroTimer();
			if ( tmNow>=m_tmNextScanUS )
			{
				m_tmNextScanUS = tmNow + 10000;
				WakeWaiters ( false, tmNow );
			}
		}

		// what is ready now; what this schedules runs in the next round, after polling
		for ( auto uCount = m_tReady.GetLength(); uCount && !m_tReady.Empty(); --uCount )
		{
			auto * pOp = m_tReady.Front();
			m_tReady.Pop();
			pOp->Complete ( this );
		}

		if ( !m_tReady.Empty() || !m_tRemote.Empty() )
			return MSO_RUN_MORE;
		if ( m_bStopping && !m_iWorks.load ( std::memory_order_acquire ) )
			return MSO_RUN_DONE;
		return MSO_RUN_IDLE;
	}

	// mso_hooks::event
	void Event ( MuxSock_t * pSock, unsigned uEvents ) noexcept
	{
		if ( pSock->m_bWaiting )
		{
			pSock->m_uGot = uEvents ? uEvents : MSO_ERR;
			Wake ( pSock );
			return;
		}
		// level-triggered interest nobody waits for: drop it until the next wait
		mso_unwatch ( m_pOwner, pSock->m_iFd );
		pSock->m_uWatched = 0;
	}

	int Wait ( MuxSock_t * pSock, int64_t tmTimeUntilUs, bool bWrite )
	{
		if ( m_bStopping )
		{
			SetErrno ( ETIMEDOUT );
			return 0;
		}

		unsigned uWant = bWrite ? MSO_OUT : MSO_IN;
		if ( pSock->m_uWatched!=uWant )
		{
			int iRes = mso_watch ( m_pOwner, pSock->m_iFd, (uint64_t)(uintptr_t)pSock, uWant, pSock->m_uWatched!=0 );
			if ( iRes )
			{
				SetErrno ( -iRes );
				return -1;
			}
			pSock->m_uWatched = uWant;
		}

		pSock->m_tmDeadlineUS = tmTimeUntilUs;
		pSock->m_uGot = 0;
		pSock->m_tWaker = CreateWaker();
		Link ( pSock );
		Coro::YieldWith ( [] {} ); // resumed by Event() or WakeWaiters(), both on this owner

		if ( !pSock->m_uGot )
		{
			SetErrno ( ETIMEDOUT );
			return 0;
		}
		return 1;
	}

	void Close ( MuxSock_t * pSock )
	{
		if ( pSock->m_bWaiting )
			Unlink ( pSock );
		int iRes = mso_close ( m_pOwner, pSock->m_iFd, pSock->m_uWatched!=0 );
		if ( iRes )
			sphLogDebugv ( "owner %d: close sock=%d: %s", m_iIndex, pSock->m_iFd, strerrorm ( -iRes ) );
		delete pSock;
	}

private:
	void Link ( MuxSock_t * pSock )
	{
		pSock->m_bWaiting = true;
		pSock->m_pPrev = nullptr;
		pSock->m_pNext = m_pWaiting;
		if ( m_pWaiting )
			m_pWaiting->m_pPrev = pSock;
		m_pWaiting = pSock;
	}

	void Unlink ( MuxSock_t * pSock )
	{
		if ( pSock->m_pPrev )
			pSock->m_pPrev->m_pNext = pSock->m_pNext;
		else
			m_pWaiting = pSock->m_pNext;
		if ( pSock->m_pNext )
			pSock->m_pNext->m_pPrev = pSock->m_pPrev;
		pSock->m_pPrev = pSock->m_pNext = nullptr;
		pSock->m_bWaiting = false;
	}

	void Wake ( MuxSock_t * pSock )
	{
		Unlink ( pSock );
		pSock->m_tWaker.Wake ( true ); // schedules the coroutine here; it runs in Run()
	}

	void WakeWaiters ( bool bAll, int64_t tmNowUS = 0 )
	{
		for ( MuxSock_t * pSock = m_pWaiting, * pNext; pSock; pSock = pNext )
		{
			pNext = pSock->m_pNext;
			if ( bAll || pSock->m_tmDeadlineUS<=tmNowUS )
			{
				pSock->m_uGot = 0;
				Wake ( pSock );
			}
		}
	}
};

static CSphVector<mso_listen> g_dListen;
static CSphVector<Listener_t> g_dListeners;
static CSphVector<Owner_c *> g_dOwners; // never freed: other threads may still hold them during shutdown
static RwLock_t g_tThdLock;
static bool g_bStarted = false;
static MuxAcceptFn g_fnAccept = nullptr;

static void OwnerMain ( mso_owner * pOwner, unsigned uIndex, void * )
{
	Owner_c * pThis = g_dOwners[(int)uIndex];
	pThis->m_pOwner = pOwner;
	RunInThreadContext ( "owner", (int)uIndex, [pThis] {
		g_pThisOwner = pThis;
		{
			ScWL_t tLock ( g_tThdLock ); // visible to hazard-pointer scans and SHOW THREADS
			pThis->m_pThd = &MyThd();
		}
		mso_loop ( pThis->m_pOwner, pThis );
		{
			ScWL_t tLock ( g_tThdLock );
			pThis->m_pThd = nullptr;
		}
		g_pThisOwner = nullptr;
	} );
}

static int HookRun ( void * pCtx, int iStopping )
{
	return static_cast<Owner_c *> ( pCtx )->Run ( iStopping!=0 );
}

static void HookEvent ( void * pCtx, uint64_t uToken, unsigned uEvents )
{
	static_cast<Owner_c *> ( pCtx )->Event ( (MuxSock_t *)(uintptr_t)uToken, uEvents );
}

static void HookAccepted ( void * pCtx, unsigned uListener, int iFd, const sockaddr_storage * pPeer )
{
	auto * pThis = static_cast<Owner_c *> ( pCtx );
	auto * pSock = new MuxSock_t ( pThis, iFd );
	( g_fnAccept ? g_fnAccept : ServeOwnerConnection ) ( pSock, *pPeer, g_dListeners[(int)uListener], pThis );
}

} // namespace MuxOwner

using namespace MuxOwner;

int MuxRun ( int argc, char ** argv, int ( *fnEntry ) ( int, char ** ) )
{
	int iRes = mso_run ( argc, argv, fnEntry );
	if ( iRes>=0 )
		return iRes;
	fprintf ( stderr, "socket-mux controller: %s\n", strerror ( -iRes ) );
	return 1;
}

void MuxOwnersAddListener ( DWORD uIP, int iPort, const Listener_t & tListener )
{
	g_dListen.Add ( { uIP, (uint16_t)iPort } );
	g_dListeners.Add ( tListener );
}

// $MANTICORE_MUX_CPU_BASE: unset (-1), or plain decimal digits in 0..INT_MAX
static bool CpuBase ( int & iBase, CSphString & sError )
{
	iBase = -1;
	const char * sText = getenv ( "MANTICORE_MUX_CPU_BASE" );
	if ( !sText )
		return true;
	int64_t iValue = 0;
	for ( const char * p = sText; *p && iValue<=INT_MAX; ++p )
		iValue = ( *p>='0' && *p<='9' ) ? iValue*10 + ( *p-'0' ) : INT64_MAX;
	if ( !*sText || iValue>INT_MAX )
	{
		sError.SetSprintf ( "MANTICORE_MUX_CPU_BASE must be an integer in 0..%d, not \"%s\"", INT_MAX, sText );
		return false;
	}
	iBase = (int)iValue;
	return true;
}

bool MuxOwnersStart ( int iOwners, int iBacklog, CSphString & sError )
{
	if ( iOwners<1 || iOwners>MSO_MAX_OWNERS )
	{
		sError.SetSprintf ( "net_workers must be in 1..%d", MSO_MAX_OWNERS );
		return false;
	}
	int iCpuBase;
	if ( !CpuBase ( iCpuBase, sError ) )
		return false;
	if ( g_dListen.IsEmpty() )
	{
		sError = "no TCP listener configured";
		return false;
	}

	g_dOwners.Resize ( iOwners );
	ARRAY_FOREACH ( i, g_dOwners )
		g_dOwners[i] = new Owner_c ( i );
	RegisterIterator ( [] ( ThreadFN & fnHandler ) {
		ScRL_t tLock ( g_tThdLock );
		for ( auto * pOwner : g_dOwners )
			if ( pOwner->m_pThd )
				fnHandler ( pOwner->m_pThd );
	} );

	mso_config tConfig {};
	tConfig.owners = (unsigned)iOwners;
	tConfig.listen = g_dListen.Begin();
	tConfig.listen_count = (unsigned)g_dListen.GetLength();
	tConfig.backlog = iBacklog>0 ? iBacklog : 1024;
	tConfig.stats_path = getenv ( "MANTICORE_MUX_STATS" );
	tConfig.cpu_base = iCpuBase;
	mso_hooks tHooks { OwnerMain, HookRun, HookEvent, HookAccepted };

	char szError[512];
	int iRes = mso_start ( &tConfig, &tHooks, nullptr, szError, sizeof ( szError ) );
	if ( iRes )
	{
		sError = *szError ? szError : strerror ( -iRes );
		return false;
	}
	g_bStarted = true;
	sphInfo ( "%d socket-mux network owner(s) on the %s backend", iOwners, mso_backend() );
	return true;
}

void MuxOwnersShutdown ()
{
	if ( !std::exchange ( g_bStarted, false ) )
		return;
	int iRes = mso_join();
	if ( iRes )
		sphWarning ( "socket-mux network owners: %s", strerror ( -iRes ) );
}

int MuxOwnerWorks ()
{
	return g_pThisOwner ? g_pThisOwner->Works() : 0;
}

int * MuxOwnerErrno ()
{
	return g_pThisOwner ? &g_iErrno : nullptr;
}

int MuxSockFd ( const MuxSock_t * pSock )
{
	return pSock->m_iFd;
}

int64_t MuxSockRecv ( MuxSock_t * pSock, char * pBuf, int64_t iLen )
{
	assert ( g_pThisOwner==pSock->m_pOwner );
	auto iRes = mso_recv ( pSock->m_pOwner->m_pOwner, pSock->m_iFd, pBuf, (size_t)iLen );
	if ( iRes>=0 )
		return iRes;
	SetErrno ( (int)-iRes );
	return -1;
}

int64_t MuxSockSend ( MuxSock_t * pSock, const char * pBuf, int64_t iLen )
{
	assert ( g_pThisOwner==pSock->m_pOwner );
	auto iRes = mso_send ( pSock->m_pOwner->m_pOwner, pSock->m_iFd, pBuf, (size_t)iLen );
	if ( iRes>=0 )
		return iRes;
	SetErrno ( (int)-iRes );
	return -1;
}

int MuxSockPoll ( MuxSock_t * pSock, int64_t tmTimeUntilUs, bool bWrite )
{
	assert ( g_pThisOwner==pSock->m_pOwner );
	return pSock->m_pOwner->Wait ( pSock, tmTimeUntilUs, bWrite );
}

void MuxSockClose ( MuxSock_t * pSock )
{
	assert ( g_pThisOwner==pSock->m_pOwner );
	pSock->m_pOwner->Close ( pSock );
}

void MuxOwnersSetAcceptHandler ( MuxAcceptFn fnAccept )
{
	g_fnAccept = fnAccept;
}

Scheduler_i * MuxOwnerScheduler ( int iOwner )
{
	return g_dOwners[iOwner];
}

Scheduler_i * MuxThisOwner ()
{
	return g_pThisOwner;
}
