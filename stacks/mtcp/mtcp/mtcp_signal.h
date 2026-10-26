#ifndef MTCP_SIGNAL_H
#define MTCP_SIGNAL_H

#include <signal.h>

typedef void (*mtcp_sighandler_t)(int);

/* Dispositions and the native dispatcher are not application callbacks. */
static inline int
mtcp_signal_has_application_handler(mtcp_sighandler_t handler,
                                    mtcp_sighandler_t native_handler)
{
	return handler != SIG_DFL && handler != SIG_IGN && handler != SIG_ERR &&
	       handler != native_handler;
}

static inline void
mtcp_dispatch_application_signal(mtcp_sighandler_t handler, int signum,
                                 mtcp_sighandler_t native_handler)
{
	if (mtcp_signal_has_application_handler(handler, native_handler))
		handler(signum);
}

static inline int
mtcp_install_signal_handlers(mtcp_sighandler_t native_handler,
                             mtcp_sighandler_t *app_handler)
{
	struct sigaction previous, action = {0};
	mtcp_sighandler_t saved = *app_handler;
	mtcp_sighandler_t application = saved;

	if (sigaction(SIGINT, NULL, &previous) < 0)
		return -1;

	/* Keep an explicit mTCP registration. Otherwise adopt the application's
	 * existing OS handler, never a three-argument handler or our own dispatcher
	 * left installed by an earlier initialization.
	 */
	if (!mtcp_signal_has_application_handler(application, native_handler) &&
	    !(previous.sa_flags & SA_SIGINFO) &&
	    mtcp_signal_has_application_handler(previous.sa_handler, native_handler))
		application = previous.sa_handler;

	if (signal(SIGUSR1, native_handler) == SIG_ERR)
		return -1;

	action.sa_handler = native_handler;
	action.sa_flags = SA_RESTART;
	sigemptyset(&action.sa_mask);
	/* Publish the callback before making the native dispatcher reachable. */
	*app_handler = application;
	if (sigaction(SIGINT, &action, NULL) < 0) {
		*app_handler = saved;
		return -1;
	}
	return 0;
}

#endif
