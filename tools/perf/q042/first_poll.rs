//! Disposable current-thread UDP trial. Admission has already succeeded.
use crate::counters::{TransportEvent as Event, record};
use crate::ingress::{Tasks, Transport};
use std::future::{Future, poll_fn};
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::task::Poll;

// Keep the listener responsive when an upstream read or a write would wait.
// The same pinned operation continues in the normal task set on Pending.
pub(crate) async fn dispatch(
    active: &mut Tasks,
    ip: IpAddr,
    operation: impl Future<Output = ()> + Send + 'static,
) -> bool {
    if !active.pending.is_empty() {
        active.start(ip, operation);
        return true;
    }

    let mut operation = Box::pin(operation);
    let first = poll_fn(|cx| {
        Poll::Ready(catch_unwind(AssertUnwindSafe(|| {
            operation.as_mut().poll(cx)
        })))
    })
    .await;
    match first {
        Ok(Poll::Ready(())) => false,
        Ok(Poll::Pending) => {
            active.start(ip, operation);
            true
        }
        Err(_) => {
            record(Transport::Udp, Event::TaskFailure);
            false
        }
    }
}
