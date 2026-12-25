/*
 * include/haproxy/socket_mux_cfg.h
 * Configuration restrictions of socket-mux builds.
 *
 * This file is part of the StackBench HAProxy port, not of HAProxy itself.
 * Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
 */

#ifndef _HAPROXY_SOCKET_MUX_CFG_H
#define _HAPROXY_SOCKET_MUX_CFG_H

#ifdef USE_SOCKET_MUX

/* Rejects process modes that cannot run on socket-mux owners (daemon,
 * master-worker, socket transfer, reloads). Must be called before any of them
 * is applied. Returns non-zero if the process must exit.
 */
int socket_mux_check_modes(int mode, const char *old_unixsocket, int nb_oldpids);

/* Records what only the parsed configuration tells, before HAProxy derives
 * settings from it (e.g. the CPU map). Must be called right after parsing.
 */
void socket_mux_note_parsed_config(void);

/* Checks the parsed configuration once threads and listeners are set up and
 * before any owner binds. Returns a combination of ERR_* codes.
 */
int socket_mux_check_config(void);

#endif /* USE_SOCKET_MUX */

#endif /* _HAPROXY_SOCKET_MUX_CFG_H */
