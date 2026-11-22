// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Implementation of our efficient, single-threaded task scheduler.
//!
//! Our scheduler uses a pinned memory slab to store tasks ([SchedulerFuture]s).
//! As background tasks are polled, they notify task in our scheduler via the
//! [crate::page::WakerPage]s.

//==============================================================================
// Imports
//==============================================================================

use crate::scheduler::{
    page::{
        WakerPageRef,
        WakerRef,
    },
    pin_slab::PinSlab,
    waker64::{
        WAKER_BIT_LENGTH,
        WAKER_BIT_LENGTH_SHIFT,
    },
    SchedulerHandle,
    Task,
};
use ::bit_iter::BitIter;
use ::std::{
    cell::{
        Ref,
        RefCell,
        RefMut,
    },
    future::Future,
    pin::Pin,
    ptr::NonNull,
    rc::Rc,
    task::{
        Context,
        Poll,
        Waker,
    },
};

//==============================================================================
// Structures
//==============================================================================

/// Actual data used by [Scheduler].
struct Inner {
    /// Stores all the tasks that are held by the scheduler.
    slab: PinSlab<Box<dyn Task>>,
    /// Holds the status tasks.
    pages: Vec<WakerPageRef>,
}

/// Future Scheduler
#[derive(Clone)]
pub struct Scheduler {
    inner: Rc<RefCell<Inner>>,
}

//==============================================================================
// Associate Functions
//==============================================================================

/// Associate Functions for Inner
impl Inner {
    /// Computes the [WakerPageRef] and offset of a given task based on its `key`.
    fn get_page(&self, key: u64) -> (&WakerPageRef, usize) {
        let key: usize = key as usize;
        let (page_ix, subpage_ix): (usize, usize) = (key >> WAKER_BIT_LENGTH_SHIFT, key & (WAKER_BIT_LENGTH - 1));
        (&self.pages[page_ix], subpage_ix)
    }

    /// Insert a task into our scheduler returning a key that may be used to drive its status.
    fn insert(&mut self, task: Box<dyn Task>) -> Option<u64> {
        let key: usize = self.slab.insert(task)?;

        // Add a new page to hold this future's status if the current page is filled.
        while key >= self.pages.len() << WAKER_BIT_LENGTH_SHIFT {
            self.pages.push(WakerPageRef::default());
        }
        let (page, subpage_ix): (&WakerPageRef, usize) = self.get_page(key as u64);
        page.initialize(subpage_ix);
        Some(key as u64)
    }
}

/// Associate Functions for Scheduler
impl Scheduler {
    /// Given a handle representing a future, remove the future from the scheduler returning it.
    pub fn take(&self, mut handle: SchedulerHandle) -> Box<dyn Task> {
        let mut inner: RefMut<Inner> = self.inner.borrow_mut();
        let key: u64 = handle.take_key().unwrap();
        let (page, subpage_ix): (&WakerPageRef, usize) = inner.get_page(key);
        assert!(!page.was_dropped(subpage_ix));
        page.clear(subpage_ix);
        inner.slab.remove_unpin(key as usize).unwrap()
    }

    /// Given the raw `key` representing this future return a proper handle.
    pub fn from_raw_handle(&self, key: u64) -> Option<SchedulerHandle> {
        let inner: Ref<Inner> = self.inner.borrow();
        inner.slab.get(key as usize)?;
        let (page, _): (&WakerPageRef, usize) = inner.get_page(key);
        let handle: SchedulerHandle = SchedulerHandle::new(key, page.clone());
        Some(handle)
    }

    /// Insert a new task into our scheduler returning a handle corresponding to it.
    pub fn insert<F: Task>(&self, future: F) -> Option<SchedulerHandle> {
        let mut inner: RefMut<Inner> = self.inner.borrow_mut();
        let key: u64 = inner.insert(Box::new(future))?;
        let (page, _): (&WakerPageRef, usize) = inner.get_page(key);
        Some(SchedulerHandle::new(key, page.clone()))
    }

    /// Copies up to `out.len()` keys of completed tasks of type `T` into `out` without consuming them.
    pub fn completed_keys<T: Task + 'static>(&self, out: &mut [u64]) -> usize {
        if out.is_empty() {
            return 0;
        }
        let inner: Ref<Inner> = self.inner.borrow();
        let mut count: usize = 0;

        for (page_ix, page) in inner.pages.iter().enumerate() {
            let completed: u64 = page.completed_bits();
            if completed == 0 {
                continue;
            }
            for subpage_ix in BitIter::from(completed) {
                if count == out.len() {
                    return count;
                }
                let ix: usize = (page_ix << WAKER_BIT_LENGTH_SHIFT) + subpage_ix;
                if let Some(task) = inner.slab.get(ix) {
                    if task.as_any_ref().is::<T>() {
                        out[count] = ix as u64;
                        count += 1;
                    }
                }
            }
        }

        count
    }

    /// Poll all futures which are ready to run again. Tasks in our scheduler are notified when
    /// relevant data or events happen. The relevant event have callback function (the waker) which
    /// they can invoke to notify the scheduler that future should be polled again.
    pub fn poll(&self) {
        let mut inner: RefMut<Inner> = self.inner.borrow_mut();

        // Iterate through pages.
        for page_ix in 0..inner.pages.len() {
            let (notified, dropped): (u64, u64) = {
                let page: &mut WakerPageRef = &mut inner.pages[page_ix];
                (page.take_notified(), page.take_dropped())
            };
            // There is some notified task in this page, so iterate through it.
            if notified != 0 {
                for subpage_ix in BitIter::from(notified) {
                    // Handle notified tasks only.
                    // Get future using our page indices and poll it!
                    let ix: usize = (page_ix << WAKER_BIT_LENGTH_SHIFT) + subpage_ix;
                    let waker: Waker = unsafe {
                        let raw_waker: NonNull<u8> = inner.pages[page_ix].into_raw_waker_ref(subpage_ix);
                        Waker::from_raw(WakerRef::new(raw_waker).into())
                    };
                    let mut sub_ctx: Context = Context::from_waker(&waker);

                    let pinned_ref: Pin<&mut Box<dyn Task>> = inner.slab.get_pin_mut(ix).unwrap();
                    let pinned_ptr = unsafe { Pin::into_inner_unchecked(pinned_ref) as *mut _ };

                    // Poll future.
                    drop(inner);
                    let pinned_ref = unsafe { Pin::new_unchecked(&mut *pinned_ptr) };
                    let poll_result: Poll<()> = Future::poll(pinned_ref, &mut sub_ctx);
                    inner = self.inner.borrow_mut();

                    match poll_result {
                        Poll::Ready(()) => inner.pages[page_ix].mark_completed(subpage_ix),
                        Poll::Pending => (),
                    }
                }
            }
            // There is some dropped task in this page, so iterate through it.
            if dropped != 0 {
                // Handle dropped tasks only.
                for subpage_ix in BitIter::from(dropped) {
                    let ix: usize = (page_ix << WAKER_BIT_LENGTH_SHIFT) + subpage_ix;
                    inner.slab.remove(ix);
                    inner.pages[page_ix].clear(subpage_ix);
                }
            }
        }
    }
}

//==============================================================================
// Trait Implementations
//==============================================================================

/// Default Trait Implementation for Scheduler
impl Default for Scheduler {
    /// Creates a scheduler with default values.
    fn default() -> Self {
        let inner: Inner = Inner {
            slab: PinSlab::new(),
            pages: vec![],
        };
        Self {
            inner: Rc::new(RefCell::new(inner)),
        }
    }
}

//==============================================================================
// Unit Tests
//==============================================================================

#[cfg(test)]
mod tests {
    use crate::scheduler::{
        scheduler::{
            Scheduler,
            SchedulerHandle,
        },
        task::TaskWithResult,
    };
    use ::anyhow::Result;
    use ::std::{
        future::Future,
        pin::Pin,
        task::{
            Context,
            Poll,
            Waker,
        },
    };
    use ::test::{
        black_box,
        Bencher,
    };

    #[derive(Default)]
    struct DummyCoroutine {
        pub val: usize,
    }

    impl DummyCoroutine {
        pub fn new(val: usize) -> Self {
            let f: Self = Self { val };
            f
        }
    }
    impl Future for DummyCoroutine {
        type Output = ();

        fn poll(self: Pin<&mut Self>, ctx: &mut Context) -> Poll<Self::Output> {
            match self.as_ref().val & 1 {
                0 => Poll::Ready(()),
                _ => {
                    self.get_mut().val += 1;
                    let waker: &Waker = ctx.waker();
                    waker.wake_by_ref();
                    Poll::Pending
                },
            }
        }
    }

    type DummyTask = TaskWithResult<()>;

    #[bench]
    fn bench_scheduler_insert(b: &mut Bencher) {
        let scheduler: Scheduler = Scheduler::default();

        b.iter(|| {
            let task: DummyTask =
                DummyTask::new(String::from("testing"), Box::pin(black_box(DummyCoroutine::default())));
            let handle: SchedulerHandle = scheduler.insert(task).expect("couldn't insert future in scheduler");
            black_box(handle);
        });
    }

    #[test]
    fn scheduler_poll_once() -> Result<()> {
        let scheduler: Scheduler = Scheduler::default();

        // Insert a single future in the scheduler. This future shall complete
        // with a single pool operation.
        let task: DummyTask = DummyTask::new(String::from("testing"), Box::pin(DummyCoroutine::new(0)));
        let handle: SchedulerHandle = match scheduler.insert(task) {
            Some(handle) => handle,
            None => anyhow::bail!("insert() failed"),
        };

        // All futures are inserted in the scheduler with notification flag set.
        // By polling once, our future should complete.
        scheduler.poll();

        crate::ensure_eq!(handle.has_completed(), true);

        Ok(())
    }

    #[test]
    fn scheduler_poll_twice() -> Result<()> {
        let scheduler: Scheduler = Scheduler::default();

        // Insert a single future in the scheduler. This future shall complete
        // with two poll operations.
        let task: DummyTask = DummyTask::new(String::from("testing"), Box::pin(DummyCoroutine::new(1)));
        let handle: SchedulerHandle = match scheduler.insert(task) {
            Some(handle) => handle,
            None => anyhow::bail!("insert() failed"),
        };

        // All futures are inserted in the scheduler with notification flag set.
        // By polling once, this future should make a transition.
        scheduler.poll();

        crate::ensure_eq!(handle.has_completed(), false);

        // This shall make the future ready.
        scheduler.poll();

        crate::ensure_eq!(handle.has_completed(), true);

        Ok(())
    }

    #[test]
    fn native_adapter_api_scheduler_cancels_every_page_slot() {
        use std::{cell::Cell, rc::Rc};
        struct DropMarker(Rc<Cell<usize>>);
        impl Drop for DropMarker {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }
        let scheduler = Scheduler::default();
        let dropped = Rc::new(Cell::new(0));
        let mut handles = Vec::new();
        // Cover the first slot of three waker pages: task indices 0, 64, 128.
        for _ in 0..129 {
            let marker = DropMarker(dropped.clone());
            let task = DummyTask::new(String::from("cancel every slot"), Box::pin(async move {
                let _marker = marker;
                std::future::pending::<()>().await;
            }));
            handles.push(scheduler.insert(task).unwrap());
        }
        scheduler.poll();
        assert_eq!(dropped.get(), 0);
        drop(handles);
        scheduler.poll();
        assert_eq!(dropped.get(), 129, "cancelled tasks at page boundaries retained resources");
    }

    #[test]
    fn native_adapter_api_scheduler_cancelled_timer_cannot_complete() {
        use std::{cell::Cell, rc::Rc};
        let scheduler = Scheduler::default();
        let completed = Rc::new(Cell::new(false));
        let result = completed.clone();
        let (wake, wait) = futures::channel::oneshot::channel::<()>();
        let task = DummyTask::new(String::from("cancelled handshake timer"), Box::pin(async move {
            if wait.await.is_ok() {
                result.set(true);
            }
        }));
        let handle = scheduler.insert(task).unwrap();
        scheduler.poll();
        drop(handle);
        scheduler.poll();
        let sent = wake.send(());
        scheduler.poll();
        assert!(!completed.get(), "cancelled handshake timer completed later");
        assert!(sent.is_err(), "cancelled task retained its timer receiver");
    }

    #[test]
    fn native_adapter_api_completed_keys_filters_task_type() {
        type TargetTask = TaskWithResult<u32>;
        let scheduler = Scheduler::default();

        // Pending target task must be skipped.
        let pending_handle = scheduler
            .insert(TargetTask::new(
                String::from("pending target"),
                Box::pin(std::future::pending::<u32>()),
            ))
            .unwrap();

        // Completed task of a different TaskWithResult type (e.g., BackgroundTask = TaskWithResult<()>)
        // must be filtered out.
        let other_handle = scheduler
            .insert(DummyTask::new(
                String::from("completed background"),
                Box::pin(async {}),
            ))
            .unwrap();

        // Two completed target tasks.
        let target_a = scheduler
            .insert(TargetTask::new(
                String::from("completed target a"),
                Box::pin(async { 11u32 }),
            ))
            .unwrap();
        let target_b = scheduler
            .insert(TargetTask::new(
                String::from("completed target b"),
                Box::pin(async { 22u32 }),
            ))
            .unwrap();

        scheduler.poll();
        assert!(!pending_handle.has_completed());
        assert!(other_handle.has_completed());
        assert!(target_a.has_completed());
        assert!(target_b.has_completed());

        let key_a = target_a.clone().into_raw();
        let key_b = target_b.clone().into_raw();

        // Output slice bound is respected (0 and 1).
        let mut empty: [u64; 0] = [];
        assert_eq!(scheduler.completed_keys::<TargetTask>(&mut empty), 0);

        let mut one = [u64::MAX; 1];
        assert_eq!(scheduler.completed_keys::<TargetTask>(&mut one), 1);
        assert!(one[0] == key_a || one[0] == key_b);

        // Non-consuming: repeated calls still see both completed target tasks, and not other_handle.
        let mut all = [u64::MAX; 8];
        let n1 = scheduler.completed_keys::<TargetTask>(&mut all);
        assert_eq!(n1, 2);
        let mut got1 = all[..n1].to_vec();
        got1.sort();
        let mut expected = vec![key_a, key_b];
        expected.sort();
        assert_eq!(got1, expected);

        let n2 = scheduler.completed_keys::<TargetTask>(&mut all);
        assert_eq!(n2, 2);

        // Taking one removes it from subsequent completed_keys() results.
        let taken = TargetTask::from(scheduler.take(target_a).as_any());
        assert_eq!(taken.into_result(), Some(11u32));

        let n3 = scheduler.completed_keys::<TargetTask>(&mut all);
        assert_eq!(n3, 1);
        assert_eq!(all[0], key_b);

        // Taking the remaining target leaves zero TargetTask completions (other_handle is still filtered out).
        let taken = TargetTask::from(scheduler.take(target_b).as_any());
        assert_eq!(taken.into_result(), Some(22u32));
        assert_eq!(scheduler.completed_keys::<TargetTask>(&mut all), 0);

        // Clean up remaining handles.
        let _ = scheduler.take(other_handle);
        drop(pending_handle);
        scheduler.poll();
    }

    #[bench]
    fn bench_scheduler_poll(b: &mut Bencher) {
        let scheduler: Scheduler = Scheduler::default();
        let mut handles: Vec<SchedulerHandle> = Vec::<SchedulerHandle>::with_capacity(1024);

        // Insert 1024 futures in the scheduler.
        // Half of them will be ready.
        for val in 0..1024 {
            let task: DummyTask = DummyTask::new(String::from("testing"), Box::pin(DummyCoroutine::new(val)));
            let handle: SchedulerHandle = match scheduler.insert(task) {
                Some(handle) => handle,
                None => panic!("insert() failed"),
            };
            handles.push(handle);
        }

        b.iter(|| {
            black_box(scheduler.poll());
        });
    }
}
