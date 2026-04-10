/*
 * evalsync (frameworks/evalsync/cpp) hooks for stackbench — mirrors
 * benchmarks/redis usage: init from env, ready + measure around the serve loop.
 */

#ifndef _NGX_EVALSYNC_H_INCLUDED_
#define _NGX_EVALSYNC_H_INCLUDED_


void ngx_evalsync_init(void);
void ngx_evalsync_worker_serving(void);
void ngx_evalsync_worker_stopping(void);


#endif /* _NGX_EVALSYNC_H_INCLUDED_ */
