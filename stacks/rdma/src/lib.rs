// Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT

//! socket-mux's C ABI over xylem-rdma (include/rdma_mux.h).
//!
//! One engine Context, opened by rdma_mux_thread_init on the worker's thread
//! and driven only by that thread's calls. Every exported function returns a
//! number that isn't negative, or -errno. Panics abort (panic = "abort"), so
//! none unwinds across the C ABI.

mod config;
mod tell;
mod worker;

use config::Config;
use libc::{epoll_event, iovec, linger, sockaddr, sockaddr_in, socklen_t};
use std::cell::Cell;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::io::{IoSlice, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::ptr::null_mut;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use tell::tell;
use worker::{Result, Worker};

struct Global {
    config: Config,
    /// A thread is the worker
    taken: bool,
}

static GLOBAL: Mutex<Option<Global>> = Mutex::new(None);

thread_local! {
    /// rdma_mux_thread_init's Box, null for a thread that isn't the worker.
    /// Only rdma_mux_thread_fini frees it.
    static WORKER: Cell<*mut Worker> = const { Cell::new(null_mut()) };
}

fn global() -> MutexGuard<'static, Option<Global>> {
    GLOBAL.lock().expect("a panic aborts")
}

fn ret(result: Result<usize>) -> c_int {
    match result {
        Ok(value) => c_int::try_from(value).expect("a descriptor or a number of events"),
        Err(errno) => -errno,
    }
}

fn ret_size(result: Result<usize>) -> isize {
    match result {
        // A slice is never longer
        Ok(bytes) => bytes as isize,
        Err(errno) => -(errno as isize),
    }
}

fn with_worker<T>(f: impl FnOnce(&mut Worker) -> Result<T>) -> Result<T> {
    let worker = WORKER.get();
    if worker.is_null() {
        return Err(libc::ENOTSUP);
    }
    // SAFETY: rdma_mux_thread_init's Box, which only this thread reaches. No
    // call is made from within another: nothing here calls back.
    f(unsafe { &mut *worker })
}

/// For calls that return 0
fn act(f: impl FnOnce(&mut Worker) -> Result<()>) -> c_int {
    ret(with_worker(f).map(|()| 0))
}

// ---- Process and thread ----

/// # Safety
/// `path` is null or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdma_mux_init(path: *const c_char) -> c_int {
    if path.is_null() {
        return -libc::EFAULT;
    }
    // SAFETY: the caller's C string
    let path = unsafe { CStr::from_ptr(path) }.to_string_lossy();
    let mut global = global();
    if global.is_some() {
        return -libc::EBUSY;
    }
    let text = match std::fs::read_to_string(&*path) {
        Ok(text) => text,
        Err(error) => {
            tell!("rdma_mux: {path}: {error}");
            return -error.raw_os_error().unwrap_or(libc::EINVAL);
        }
    };
    match Config::parse(&text) {
        Ok(config) => {
            *global = Some(Global {
                config,
                taken: false,
            })
        }
        Err(why) => {
            tell!("rdma_mux: {path}: {why}");
            return -libc::EINVAL;
        }
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn rdma_mux_fini() -> c_int {
    let mut global = global();
    match &*global {
        None => return -libc::ENOTSUP,
        Some(Global { taken: true, .. }) => return -libc::EBUSY,
        Some(_) => *global = None,
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn rdma_mux_thread_init() -> c_int {
    let mut global = global();
    let Some(global) = &mut *global else {
        return -libc::ENOTSUP;
    };
    if global.taken {
        return -libc::EBUSY;
    }
    match Worker::open(global.config.clone()) {
        Ok(worker) => {
            WORKER.set(Box::into_raw(Box::new(worker)));
            global.taken = true;
            0
        }
        Err(error) => {
            tell!("rdma_mux: {error}");
            if let xylem_rdma::OpenError::Limit { .. } = error {
                tell!("rdma_mux: these come from {}", global.config.sizes());
            }
            match error {
                xylem_rdma::OpenError::Setting { .. } => -libc::EINVAL,
                xylem_rdma::OpenError::NoDevice(_) => -libc::ENODEV,
                xylem_rdma::OpenError::Limit { .. } => -libc::ENOMEM,
                xylem_rdma::OpenError::System { error, .. } => {
                    -error.raw_os_error().unwrap_or(libc::EIO)
                }
            }
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rdma_mux_thread_fini() -> c_int {
    let worker = WORKER.replace(null_mut());
    if worker.is_null() {
        return -libc::ENOTSUP;
    }
    // SAFETY: rdma_mux_thread_init's Box, not reachable any more
    let done = unsafe { Box::from_raw(worker) }.finish();
    global().as_mut().expect("it has a worker").taken = false;
    ret(done.map(|()| 0))
}

// ---- Addresses ----

/// # Safety
/// `address` is null or points to `len` readable bytes.
unsafe fn address_in(address: *const sockaddr, len: socklen_t) -> Result<SocketAddrV4> {
    if address.is_null() {
        return Err(libc::EFAULT);
    }
    if (len as usize) < size_of::<sockaddr_in>() {
        return Err(libc::EINVAL);
    }
    // SAFETY: long enough, see above; any bytes are a valid sockaddr_in
    let address = unsafe { address.cast::<sockaddr_in>().read_unaligned() };
    if c_int::from(address.sin_family) != libc::AF_INET {
        return Err(libc::EAFNOSUPPORT);
    }
    let ip = Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr));
    Ok(SocketAddrV4::new(ip, u16::from_be(address.sin_port)))
}

/// Copies as much as `*len` allows, and sets it to the whole size
///
/// # Safety
/// `len` is null or valid, and `out` null or `*len` writable bytes.
unsafe fn copy_out<T>(value: &T, out: *mut c_void, len: *mut socklen_t) -> Result<()> {
    if out.is_null() || len.is_null() {
        return Err(libc::EFAULT);
    }
    // SAFETY: valid, see above
    let room = unsafe { *len };
    if room > c_int::MAX as socklen_t {
        return Err(libc::EINVAL);
    }
    let bytes = size_of::<T>().min(room as usize);
    // SAFETY: `out` has room for them, and is no part of `value`
    unsafe {
        std::ptr::from_ref(value)
            .cast::<u8>()
            .copy_to_nonoverlapping(out.cast(), bytes)
    };
    // SAFETY: valid, see above
    unsafe { *len = size_of::<T>() as socklen_t };
    Ok(())
}

fn as_c(address: SocketAddrV4) -> sockaddr_in {
    sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: address.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(*address.ip()).to_be(),
        },
        sin_zero: [0; 8],
    }
}

// ---- Sockets ----

#[unsafe(no_mangle)]
pub extern "C" fn rdma_mux_socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int {
    ret(with_worker(|worker| {
        if domain != libc::AF_INET {
            return Err(libc::EAFNOSUPPORT);
        }
        let flags = libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
        if kind & !flags != libc::SOCK_STREAM {
            return Err(libc::ESOCKTNOSUPPORT);
        }
        // A byte stream, which is what asks for TCP
        if protocol != 0 && protocol != libc::IPPROTO_TCP {
            return Err(libc::EPROTONOSUPPORT);
        }
        Ok(worker.socket(kind & libc::SOCK_NONBLOCK != 0))
    }))
}

/// # Safety
/// `address` is null or points to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdma_mux_bind(
    fd: c_int,
    address: *const sockaddr,
    len: socklen_t,
) -> c_int {
    // SAFETY: the caller's promise
    act(|worker| worker.bind(fd, unsafe { address_in(address, len) }?))
}

#[unsafe(no_mangle)]
pub extern "C" fn rdma_mux_listen(fd: c_int, backlog: c_int) -> c_int {
    act(|worker| worker.listen(fd, backlog))
}

/// # Safety
/// `address` and `len` are both null, or valid with `*len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdma_mux_accept(
    fd: c_int,
    address: *mut sockaddr,
    len: *mut socklen_t,
    flags: c_int,
) -> c_int {
    ret(with_worker(|worker| {
        if flags & !(libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) != 0 {
            return Err(libc::EINVAL);
        }
        if !address.is_null() && len.is_null() {
            return Err(libc::EFAULT);
        }
        let (accepted, peer) = worker.accept(fd, flags & libc::SOCK_NONBLOCK != 0)?;
        if !address.is_null() {
            // SAFETY: the caller's promise
            if let Err(errno) = unsafe { copy_out(&as_c(peer), address.cast(), len) } {
                worker.close(accepted as c_int)?;
                return Err(errno);
            }
        }
        Ok(accepted)
    }))
}

/// # Safety
/// `buffer` is null or has `len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdma_mux_read(fd: c_int, buffer: *mut c_void, len: usize) -> isize {
    ret_size(with_worker(|worker| {
        if len == 0 {
            return worker.read(fd, &mut []);
        }
        if buffer.is_null() {
            return Err(libc::EFAULT);
        }
        // SAFETY: the caller's promise; the engine only writes to it
        worker.read(fd, unsafe {
            std::slice::from_raw_parts_mut(buffer.cast(), len.min(isize::MAX as usize))
        })
    }))
}

/// # Safety
/// `vectors` is null or has `count` entries, whose buffers are as long as they
/// say.
unsafe fn vectors_in<'a>(vectors: *const iovec, count: c_int) -> Result<&'a [iovec]> {
    let count = usize::try_from(count).map_err(|_| libc::EINVAL)?;
    if count > libc::UIO_MAXIOV as usize {
        return Err(libc::EINVAL);
    }
    if count == 0 {
        return Ok(&[]);
    }
    if vectors.is_null() {
        return Err(libc::EFAULT);
    }
    // SAFETY: the caller's promise
    let vectors = unsafe { std::slice::from_raw_parts(vectors, count) };
    let mut total = 0usize;
    for vector in vectors {
        if vector.iov_base.is_null() && vector.iov_len != 0 {
            return Err(libc::EFAULT);
        }
        total = total.checked_add(vector.iov_len).ok_or(libc::EINVAL)?;
    }
    if total > isize::MAX as usize {
        return Err(libc::EINVAL);
    }
    Ok(vectors)
}

/// # Safety
/// As [`vectors_in`], with writable buffers that don't overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdma_mux_readv(fd: c_int, vectors: *const iovec, count: c_int) -> isize {
    ret_size(with_worker(|worker| {
        // SAFETY: the caller's promise
        let vectors = unsafe { vectors_in(vectors, count) }?;
        // Collected, since the engine wants the list itself writable
        let mut buffers: Vec<IoSliceMut<'_>> = vectors
            .iter()
            .filter(|vector| vector.iov_len != 0)
            .map(|vector| {
                // SAFETY: the caller's promise; not null, `vectors_in` looked
                IoSliceMut::new(unsafe {
                    std::slice::from_raw_parts_mut(vector.iov_base.cast(), vector.iov_len)
                })
            })
            .collect();
        worker.read_vectored(fd, &mut buffers)
    }))
}

/// # Safety
/// `buffer` is null or has `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdma_mux_write(fd: c_int, buffer: *const c_void, len: usize) -> isize {
    ret_size(with_worker(|worker| {
        if len == 0 {
            return worker.write(fd, &[]);
        }
        if buffer.is_null() {
            return Err(libc::EFAULT);
        }
        // SAFETY: the caller's promise
        let data =
            unsafe { std::slice::from_raw_parts(buffer.cast(), len.min(isize::MAX as usize)) };
        worker.write(fd, &[IoSlice::new(data)])
    }))
}

/// # Safety
/// As [`vectors_in`], with readable buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdma_mux_writev(fd: c_int, vectors: *const iovec, count: c_int) -> isize {
    ret_size(with_worker(|worker| {
        // SAFETY: the caller's promise
        let vectors = unsafe { vectors_in(vectors, count) }?;
        let data: Vec<IoSlice<'_>> = vectors
            .iter()
            .filter(|vector| vector.iov_len != 0)
            .map(|vector| {
                // SAFETY: the caller's promise; not null, `vectors_in` looked
                IoSlice::new(unsafe {
                    std::slice::from_raw_parts(vector.iov_base.cast(), vector.iov_len)
                })
            })
            .collect();
        worker.write(fd, &data)
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn rdma_mux_shutdown(fd: c_int, how: c_int) -> c_int {
    act(|worker| match how {
        libc::SHUT_WR => worker.shutdown_write(fd),
        libc::SHUT_RD | libc::SHUT_RDWR => Err(libc::EOPNOTSUPP),
        _ => Err(libc::EINVAL),
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn rdma_mux_close(fd: c_int) -> c_int {
    act(|worker| worker.close(fd))
}

/// # Safety
/// `value` is null or has `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdma_mux_setsockopt(
    fd: c_int,
    level: c_int,
    name: c_int,
    value: *const c_void,
    len: socklen_t,
) -> c_int {
    act(|worker| {
        let options = worker.options(fd)?;
        let int = || {
            if (len as usize) < size_of::<c_int>() {
                return Err(libc::EINVAL);
            }
            if value.is_null() {
                return Err(libc::EFAULT);
            }
            // SAFETY: the caller's promise, long enough
            Ok(unsafe { value.cast::<c_int>().read_unaligned() })
        };
        match (level, name) {
            (libc::SOL_SOCKET, libc::SO_REUSEADDR) => options.reuse_address = int()? != 0,
            (libc::SOL_SOCKET, libc::SO_REUSEPORT) => options.reuse_port = int()? != 0,
            (libc::SOL_SOCKET, libc::SO_LINGER) => {
                if (len as usize) < size_of::<linger>() {
                    return Err(libc::EINVAL);
                }
                if value.is_null() {
                    return Err(libc::EFAULT);
                }
                // SAFETY: the caller's promise, long enough
                let linger = unsafe { value.cast::<linger>().read_unaligned() };
                if linger.l_onoff != 0 && linger.l_linger != 0 {
                    // Nothing here waits for a peer
                    return Err(libc::EOPNOTSUPP);
                }
                options.linger = (linger.l_onoff != 0, linger.l_linger);
            }
            // The engine never holds a write back
            (libc::IPPROTO_TCP, libc::TCP_NODELAY) if int()? == 0 => return Err(libc::EOPNOTSUPP),
            (libc::IPPROTO_TCP, libc::TCP_NODELAY) => {}
            _ => return Err(libc::ENOPROTOOPT),
        }
        Ok(())
    })
}

/// # Safety
/// `len` is null or valid, and `value` null or `*len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdma_mux_getsockopt(
    fd: c_int,
    level: c_int,
    name: c_int,
    value: *mut c_void,
    len: *mut socklen_t,
) -> c_int {
    act(|worker| {
        let options = *worker.options(fd)?;
        // Before SO_ERROR is taken
        if value.is_null() || len.is_null() {
            return Err(libc::EFAULT);
        }
        // SAFETY: the caller's promise
        if unsafe { *len } > c_int::MAX as socklen_t {
            return Err(libc::EINVAL);
        }
        let found = match (level, name) {
            (libc::SOL_SOCKET, libc::SO_ERROR) => worker.take_error(fd)?,
            (libc::SOL_SOCKET, libc::SO_TYPE) => libc::SOCK_STREAM,
            (libc::SOL_SOCKET, libc::SO_REUSEADDR) => options.reuse_address.into(),
            (libc::SOL_SOCKET, libc::SO_REUSEPORT) => options.reuse_port.into(),
            (libc::IPPROTO_TCP, libc::TCP_NODELAY) => 1,
            (libc::SOL_SOCKET, libc::SO_LINGER) => {
                let (on, seconds) = options.linger;
                let linger = linger {
                    l_onoff: on.into(),
                    l_linger: seconds,
                };
                // SAFETY: the caller's promise
                return unsafe { copy_out(&linger, value, len) };
            }
            _ => return Err(libc::ENOPROTOOPT),
        };
        // SAFETY: the caller's promise
        unsafe { copy_out(&found, value, len) }
    })
}

/// # Safety
/// `len` is null or valid, and `address` null or `*len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdma_mux_getsockname(
    fd: c_int,
    address: *mut sockaddr,
    len: *mut socklen_t,
) -> c_int {
    act(|worker| {
        let local = worker.local_address(fd)?;
        // SAFETY: the caller's promise
        unsafe { copy_out(&as_c(local), address.cast(), len) }
    })
}

/// # Safety
/// `len` is null or valid, and `address` null or `*len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdma_mux_getpeername(
    fd: c_int,
    address: *mut sockaddr,
    len: *mut socklen_t,
) -> c_int {
    act(|worker| {
        let peer = worker.peer_address(fd)?;
        // SAFETY: the caller's promise
        unsafe { copy_out(&as_c(peer), address.cast(), len) }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn rdma_mux_get_nonblocking(fd: c_int) -> c_int {
    ret(with_worker(|worker| worker.nonblocking(fd)).map(usize::from))
}

#[unsafe(no_mangle)]
pub extern "C" fn rdma_mux_set_nonblocking(fd: c_int, on: c_int) -> c_int {
    act(|worker| worker.set_nonblocking(fd, on != 0))
}

// ---- epoll ----

#[unsafe(no_mangle)]
pub extern "C" fn rdma_mux_epoll_create() -> c_int {
    ret(with_worker(Worker::epoll_create))
}

/// # Safety
/// `event` is null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdma_mux_epoll_ctl(
    epoll: c_int,
    op: c_int,
    fd: c_int,
    event: *const epoll_event,
) -> c_int {
    // SAFETY: the caller's promise; the type is packed, so it is copied
    let event = (!event.is_null()).then(|| unsafe { event.read_unaligned() });
    act(|worker| worker.epoll_ctl(epoll, op, fd, event.map(|event| (event.events, event.u64))))
}

/// # Safety
/// `events` is null or has room for `max` of them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdma_mux_epoll_wait(
    epoll: c_int,
    events: *mut epoll_event,
    max: c_int,
    timeout_ms: c_int,
) -> c_int {
    ret(with_worker(|worker| {
        let max = usize::try_from(max)
            .ok()
            .filter(|max| *max > 0)
            .ok_or(libc::EINVAL)?;
        if events.is_null() {
            return Err(libc::EFAULT);
        }
        let timeout = u64::try_from(timeout_ms).ok().map(Duration::from_millis);
        // SAFETY: the caller's promise; `epoll_event` is packed, and only
        // written to
        worker.epoll_wait(
            epoll,
            unsafe { std::slice::from_raw_parts_mut(events, max) },
            timeout,
        )
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn rdma_mux_sync() -> c_int {
    act(Worker::drive)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    const CHILD: &str = "RDMA_MUX_TEST_CHILD";
    /// The child's status, which no failure and no empty selection has
    const WENT_ON: i32 = 42;

    /// A call that tells of its failure, in a process of its own
    #[test]
    fn a_stderr_that_cannot_be_written_ends_nothing() {
        if std::env::var_os(CHILD).is_some() {
            // SAFETY: no handler. The Rust runtime ignores it, C programs don't
            unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
            // SAFETY: a C string
            let done = unsafe { rdma_mux_init(c"/nonexistent/rdma-mux.json".as_ptr()) };
            assert_eq!(done, -libc::ENOENT);
            std::process::exit(WENT_ON);
        }
        let full = std::fs::File::options().write(true).open("/dev/full");
        let (reader, closed) = std::io::pipe().unwrap();
        drop(reader);
        for (what, stderr) in [
            ("full", Stdio::from(full.unwrap())),
            ("closed", closed.into()),
        ] {
            let name = "tests::a_stderr_that_cannot_be_written_ends_nothing";
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture"])
                .env(CHILD, "1")
                .stdout(Stdio::null())
                .stderr(stderr)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(WENT_ON), "{what}: {status}");
        }
    }
}
