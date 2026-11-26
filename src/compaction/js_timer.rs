//! A `setTimeout` timer with a `Send` handle, for `wasm32-unknown-unknown`.
//!
//! The JS timer handle is `!Send`, so it stays in a thread-local table. The
//! returned [`JsTimer`] holds only the table key and a Tokio receiver.

use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use gloo_timers::callback::Timeout;
use rustc_hash::FxHashMap;

/// The largest delay `setTimeout` honours. A larger one fires at once.
const MAX_DELAY_MS: u32 = 2_147_483_647;

static NEXT_TIMER_ID: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// Armed timers by key. Removing an entry clears its timer and frees its callback.
    static ARMED: RefCell<FxHashMap<u64, Timeout>> = RefCell::new(FxHashMap::default());
}

/// One armed `setTimeout`. Dropping it clears the timer.
///
/// A drop on another thread finds no entry. The timer then fires into a closed
/// channel, and its entry stays in the arming thread's table.
pub(super) struct JsTimer {
    key: u64,
    fired: tokio::sync::oneshot::Receiver<()>,
}

impl JsTimer {
    /// Arm a timer for `delay`, rounded up to whole milliseconds.
    ///
    /// A delay past `setTimeout`'s range is capped at that range. The caller
    /// re-arms for the rest.
    pub(super) fn arm(delay: Duration) -> Self {
        let millis = u32::try_from(delay.as_nanos().div_ceil(1_000_000))
            .unwrap_or(MAX_DELAY_MS)
            .min(MAX_DELAY_MS);
        let (signal, fired) = tokio::sync::oneshot::channel();
        let timeout = Timeout::new(millis, move || {
            // The receiver is gone once the waiter stops waiting.
            let _ = signal.send(());
        });
        let key = NEXT_TIMER_ID.fetch_add(1, Ordering::Relaxed);
        ARMED.with(|armed| armed.borrow_mut().insert(key, timeout));
        Self { key, fired }
    }

    /// Resolves when the timer fires.
    pub(super) async fn fired(&mut self) {
        // The sender lives in the armed callback, so an error means the timer is gone.
        let _ = (&mut self.fired).await;
    }
}

impl Drop for JsTimer {
    fn drop(&mut self) {
        let removed = ARMED.with(|armed| armed.borrow_mut().remove(&self.key));
        // Dropped outside the borrow: `clearTimeout` runs in `Timeout`'s drop.
        drop(removed);
    }
}
