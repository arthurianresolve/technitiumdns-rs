//! S15-IO-001. Count first polls between socket waits on one listener.
use std::future::{Future, poll_fn};
use std::pin::pin;

const LIMIT: u8 = 8;

#[derive(Default)]
pub(crate) struct Turn(u8);

impl Turn {
    pub(crate) async fn receive<T>(&mut self, input: impl Future<Output = T>) -> T {
        let mut input = pin!(input);
        poll_fn(|cx| {
            let result = input.as_mut().poll(cx);
            if result.is_pending() {
                self.0 = 0;
            }
            result
        })
        .await
    }

    pub(crate) async fn attempted(&mut self) {
        self.0 += 1;
        if self.0 == LIMIT {
            self.0 = 0;
            tokio::task::yield_now().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};
    use std::task::{Context, Poll, Waker};

    fn poll<T>(future: impl Future<Output = T>) -> Poll<T> {
        pin!(future).poll(&mut Context::from_waker(Waker::noop()))
    }

    #[tokio::test]
    async fn s15_io_001_yield_after_eight_and_reset_when_receive_waits() {
        let mut turn = Turn::default();
        for _ in 0..7 {
            assert!(poll(turn.receive(ready(()))).is_ready());
            assert!(poll(turn.attempted()).is_ready());
        }
        assert!(poll(turn.receive(pending::<()>())).is_pending());
        for _ in 0..2 {
            for _ in 0..7 {
                assert!(poll(turn.attempted()).is_ready());
            }
            let mut eighth = pin!(turn.attempted());
            assert!(poll(eighth.as_mut()).is_pending());
            assert!(poll(eighth.as_mut()).is_ready());
        }
    }
}
