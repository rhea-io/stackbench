/*
 * Copyright (C) Stackbench — evalsync integration (see frameworks/evalsync/cpp).
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <evalsync.h>


void
ngx_evalsync_init(void)
{
    (void) evalsync_init_env();
}


void
ngx_evalsync_worker_serving(void)
{
    (void) evalsync_ready();
    (void) evalsync_measure_start();
}


void
ngx_evalsync_worker_stopping(void)
{
    (void) evalsync_measure_end();
    (void) evalsync_stop();
}
