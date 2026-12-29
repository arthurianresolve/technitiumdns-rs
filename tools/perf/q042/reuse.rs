//! S15-IO-001. Storage for the disposable current-thread UDP experiments.
use std::cell::RefCell;

const SIZE: usize = 4097;
const SLOTS: usize = 128;

thread_local! {
    static FREE: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

pub(crate) fn take() -> Vec<u8> {
    FREE.with_borrow_mut(Vec::pop)
        .unwrap_or_else(|| Vec::with_capacity(SIZE))
}

pub fn recycle(mut payload: Vec<u8>) {
    if payload.capacity() == SIZE {
        FREE.with_borrow_mut(|free| {
            if free.len() < SLOTS {
                payload.clear();
                free.push(payload);
            }
        });
    }
}
