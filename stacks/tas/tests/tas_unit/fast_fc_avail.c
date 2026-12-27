/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2025-2026 Minhu Wang */

/* Hardware-free test for tcp_txavail() unsigned underflow when the peer's
 * advertised receive window is smaller than tx_sent. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../../tas/fast/tcp_common.h"

int main(void)
{
  struct flextcp_pl_flowst fs;
  uint32_t avail;

  memset(&fs, 0, sizeof(fs));
  fs.tx_avail = 4096;
  fs.tx_sent = 1448;
  fs.rx_remote_avail = 0;

  avail = tcp_txavail(&fs, NULL);
  if (avail != 0) {
    fprintf(stderr,
        "FAIL: tcp_txavail underflowed when rx_remote_avail (%u) < tx_sent (%u): "
        "got %u, expected 0\n",
        fs.rx_remote_avail, fs.tx_sent, avail);
    return 1;
  }

  fs.rx_remote_avail = 1000;
  avail = tcp_txavail(&fs, NULL);
  if (avail != 0) {
    fprintf(stderr,
        "FAIL: tcp_txavail underflowed when rx_remote_avail (%u) < tx_sent (%u): "
        "got %u, expected 0\n",
        fs.rx_remote_avail, fs.tx_sent, avail);
    return 1;
  }

  fs.rx_remote_avail = 4096;
  avail = tcp_txavail(&fs, NULL);
  if (avail != 4096 - 1448) {
    fprintf(stderr,
        "FAIL: tcp_txavail normal window returned %u, expected %u\n",
        avail, 4096U - 1448U);
    return 1;
  }

  printf("PASS: tcp_txavail clamps shrunk peer window to 0\n");
  return 0;
}
