// Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT

//! What the shim tells people: whole lines on stderr.

use std::io::{ErrorKind, Write};
use std::mem::zeroed;
use std::ptr::null_mut;

/// As `eprintln!`, which panics if stderr can't be written, and a panic ends
/// the server: here the line is lost, and nothing else.
macro_rules! tell {
    ($($text:tt)*) => {
        $crate::tell::line(format!($($text)*))
    };
}
pub(crate) use tell;

pub fn line(mut text: String) {
    text.push('\n');
    // A write to a closed pipe raises SIGPIPE as well, which ends a program
    // that doesn't ignore it. It goes to the thread that wrote: held back
    // meanwhile, and taken unless one was pending before.
    //
    // SAFETY: the sets and the time are this frame's, and zeros are valid ones
    unsafe {
        let (mut pipe, mut pending, mut before) = (zeroed(), zeroed(), zeroed());
        libc::sigemptyset(&raw mut pipe);
        libc::sigaddset(&raw mut pipe, libc::SIGPIPE);
        libc::sigpending(&raw mut pending);
        libc::pthread_sigmask(libc::SIG_BLOCK, &raw const pipe, &raw mut before);
        let written = std::io::stderr().write_all(text.as_bytes());
        let raised = written.is_err_and(|error| error.kind() == ErrorKind::BrokenPipe);
        if raised && libc::sigismember(&raw const pending, libc::SIGPIPE) == 0 {
            let at_once = zeroed();
            libc::sigtimedwait(&raw const pipe, null_mut(), &raw const at_once);
        }
        libc::pthread_sigmask(libc::SIG_SETMASK, &raw const before, null_mut());
    }
}
