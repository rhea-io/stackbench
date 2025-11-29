#ifndef SOCKET_MUX_INTERNAL_H
#define SOCKET_MUX_INTERNAL_H

#define _GNU_SOURCE
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
struct stream_tracker {
    int fd;
    uint32_t rx_bytes;
};

static inline void cpu_set_to_hex_string(cpu_set_t *cpu_set, char *hex_string, size_t hex_string_size) {
  uint64_t mask = 0;
  if (hex_string_size < 19) {
      // Ensure the buffer is large enough to hold the hex string
      printf("Hex string buffer is too small.\n");
      return;
  }
  for (int i = 0; i <= 63; i++) {
    if (CPU_ISSET(i, cpu_set)) {
      mask |= (1ULL << i);
    }
  }
  snprintf(hex_string, hex_string_size, "0x%lx", mask);
}

int create_stream_tracker(void);
int create_stream_tracker_per_thread(int index);
int add_new_flow(int fd);
int remove_new_flow(int fd);
struct stream_tracker *get_stream_tracker(int fd);

#endif
