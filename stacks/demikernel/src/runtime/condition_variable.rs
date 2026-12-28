// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT license.

//======================================================================================================================
// Imports
//======================================================================================================================

use crate::runtime::SharedObject;
use ::std::{
    collections::VecDeque,
    future::Future,
    ops::{Deref, DerefMut},
    pin::Pin,
    task::{Context, Poll, Waker},
};

//======================================================================================================================
// Constant
//======================================================================================================================

const DEFAULT_WAITER_QUEUE_SIZE: usize = 64;

//======================================================================================================================
// Structures
//======================================================================================================================

#[derive(Eq, PartialEq, Clone, Copy)]
/// The state of the coroutine using this condition variable.
enum YieldState {
    Running,
    Yielded,
}

#[derive(Eq, PartialEq, Clone, Copy, Debug)]
struct YieldPointId(u64);

/// This data structure implements single result that can be asynchronously waited on and is hooked into the Demikernel
/// scheduler. On get, if the value is not ready, the coroutine will yield until the value is ready.  When the result is
/// ready, the last coroutine to call get is woken.
pub struct ConditionVariable {
    waiters: VecDeque<(YieldPointId, Waker)>,
    num_ready: usize,
    last_id: u64,
}

#[derive(Clone)]
pub struct SharedConditionVariable(SharedObject<ConditionVariable>);

struct YieldPoint {
    id: YieldPointId,
    /// Condition variable that issued this future.
    condition_variable: SharedConditionVariable,
    state: YieldState,
}

//======================================================================================================================
// Associate Functions
//======================================================================================================================

impl SharedConditionVariable {
    /// Wake the next waiting coroutine.
    #[inline]
    pub fn signal(&mut self) {
        if let Some((_, waiter)) = self.waiters.pop_front() {
            self.num_ready += 1;
            waiter.wake_by_ref();
        }
    }

    /// Wake all waiting coroutines.
    pub fn broadcast(&mut self) {
        self.num_ready += self.waiters.len();
        for (_, waiter) in self.waiters.drain(..) {
            waiter.wake_by_ref();
        }
    }

    /// Cancel all waiting coroutines. This function should be used CAREFULLY as the waiting coroutines will never wake.
    pub fn cancel(&mut self) {
        self.waiters.clear();
        self.num_ready = 0;
    }

    /// Wait until signal.
    pub async fn wait(&mut self) {
        self.last_id += 1;
        YieldPoint {
            id: YieldPointId(self.last_id),
            condition_variable: self.clone(),
            state: YieldState::Running,
        }
        .await
    }

    fn add_waiter(&mut self, id: YieldPointId, waker: Waker) {
        self.waiters.push_back((id, waker));
    }

    fn remove_waiter(&mut self, id: YieldPointId) {
        self.waiters.retain(|(i, _)| *i != id);
    }
}

//======================================================================================================================
// Trait Implementation
//======================================================================================================================

impl Default for SharedConditionVariable {
    fn default() -> Self {
        Self(SharedObject::new(ConditionVariable {
            waiters: VecDeque::with_capacity(DEFAULT_WAITER_QUEUE_SIZE),
            num_ready: 0,
            last_id: 0,
        }))
    }
}

impl Deref for SharedConditionVariable {
    type Target = ConditionVariable;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for SharedConditionVariable {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Future for YieldPoint {
    type Output = ();

    /// The first time that this future is polled, it is not ready but the next time must be a signal so then it is
    /// ready.
    fn poll(self: Pin<&mut Self>, context: &mut Context) -> Poll<Self::Output> {
        let state = self.state;
        let num_ready = self.condition_variable.num_ready;
        let self_ = self.get_mut();
        match state {
            YieldState::Running => {
                self_.condition_variable.add_waiter(self_.id, context.waker().clone());
                self_.state = YieldState::Yielded;
                Poll::Pending
            },
            YieldState::Yielded if num_ready > 0 => {
                // A wake-up belongs to the waiter that was taken from the list, whoever is polled first. The list is in
                // the order of the ids, so it still holds this waiter unless it begins with a later one.
                #[cfg(feature = "fixed")]
                if matches!(self_.condition_variable.waiters.front(), Some((first, _)) if first.0 <= self_.id.0) {
                    return Poll::Pending;
                }
                self_.condition_variable.num_ready -= 1;
                self_.state = YieldState::Running;
                Poll::Ready(())
            },
            _ => Poll::Pending,
        }
    }
}

impl Drop for YieldPoint {
    fn drop(&mut self) {
        self.condition_variable.remove_waiter(self.id)
    }
}

impl Drop for ConditionVariable {
    fn drop(&mut self) {
        debug_assert!(self.waiters.is_empty());
    }
}

//======================================================================================================================
// Unit Tests
//======================================================================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use ::futures::task::noop_waker_ref;

    type Waiter = Pin<Box<dyn Future<Output = ()>>>;

    fn waiter(condition: &SharedConditionVariable) -> Waiter {
        let mut condition = condition.clone();
        Box::pin(async move { condition.wait().await })
    }

    fn ready(waiter: &mut Waiter) -> bool {
        waiter
            .as_mut()
            .poll(&mut Context::from_waker(noop_waker_ref()))
            .is_ready()
    }

    /// A task is also polled for other reasons than this condition variable, so waiters can come in any order.
    #[test]
    fn tcp_fault_a_wake_up_goes_to_the_waiter_it_woke() {
        let mut condition = SharedConditionVariable::default();
        let (mut first, mut second, mut third) = (waiter(&condition), waiter(&condition), waiter(&condition));
        let mut fourth = waiter(&condition);

        assert!(!ready(&mut first) && !ready(&mut second), "ready before any wake-up");
        condition.signal();
        assert!(!ready(&mut second), "the second waiter took the first one's wake-up");
        assert!(ready(&mut first), "the first waiter was woken and forgotten");
        condition.broadcast();
        for later in [&mut third, &mut fourth] {
            assert!(
                !ready(later) && !ready(later),
                "a later waiter took the second one's wake-up"
            );
        }
        assert!(ready(&mut second), "the second waiter was woken and forgotten");
        condition.signal();
        assert!(ready(&mut third), "the third waiter was woken and forgotten");
    }
}
