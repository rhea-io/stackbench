/*
 * Copyright (c) 2025
 * Licensed under the Apache License, Version 2.0.
 */
#ifndef included_svm_timedwait_h
#define included_svm_timedwait_h

#include <vppinfra/time.h>

static inline struct timespec
svm_timedwait_deadline_from_now (struct timespec now, double timeout)
{
  struct timespec deadline;
  u64 timeout_nsec;

  timeout_nsec = (timeout - (u32) timeout) * 1e9;
  deadline.tv_sec = now.tv_sec + (u32) timeout + timeout_nsec / 1000000000;
  deadline.tv_nsec = now.tv_nsec + timeout_nsec % 1000000000;
  if (deadline.tv_nsec >= 1000000000)
    {
      deadline.tv_sec++;
      deadline.tv_nsec -= 1000000000;
    }

  return deadline;
}

static inline struct timespec
svm_timedwait_deadline (double timeout)
{
  struct timespec now;
  u32 now_sec, now_nsec;

  unix_time_now_nsec_fraction (&now_sec, &now_nsec);
  now.tv_sec = now_sec;
  now.tv_nsec = now_nsec;
  return svm_timedwait_deadline_from_now (now, timeout);
}


#endif
