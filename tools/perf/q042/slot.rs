//! S15-IO-001. Reuse an empty allocation, never a completed request.
use crate::counters::{TransportEvent as Event, record};
use crate::ingress::{Tasks, Transport};
use std::future::{Future, poll_fn};
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::task::Poll;

type Slot<F> = Pin<Box<Option<F>>>;

pub(crate) async fn dispatch<F>(
    active: &mut Tasks,
    ip: IpAddr,
    operation: F,
    spare: &mut Option<Slot<F>>,
) -> bool
where
    F: Future<Output = ()> + Send + 'static,
{
    if !active.pending.is_empty() {
        active.start(ip, operation);
        return true;
    }

    let mut slot = spare.take().unwrap_or_else(|| Box::pin(None));
    slot.as_mut().set(Some(operation));
    let first = poll_fn(|cx| {
        let request = slot.as_mut().as_pin_mut().expect("installed request");
        Poll::Ready(catch_unwind(AssertUnwindSafe(|| request.poll(cx))))
    })
    .await;
    match first {
        Ok(Poll::Ready(())) => {
            // Drop all request state and permits before processing the next datagram.
            slot.as_mut().set(None);
            *spare = Some(slot);
            false
        }
        Ok(Poll::Pending) => {
            // The task exclusively owns the original pinned operation until drop.
            active.start(ip, async move {
                slot.as_mut().as_pin_mut().expect("pending request").await;
            });
            true
        }
        Err(_) => {
            record(Transport::Udp, Event::TaskFailure);
            false
        }
    }
}
