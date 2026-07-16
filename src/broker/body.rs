//! A streaming body wrapper that counts data bytes as they flow and fires a
//! one-shot callback when the stream ends or is dropped. Used to emit the
//! broker audit row after the response has fully streamed, with exact byte
//! counts, without buffering.

use bytes::Bytes;
use http_body::{Body, Frame};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

pub struct MeteredBody<B> {
    inner: B,
    counter: Arc<AtomicU64>,
    // Wrapped in a `Mutex` (not just `Option`) so `MeteredBody` is `Sync` even
    // though `Box<dyn FnOnce() + Send>` is not: `Mutex<T>` is `Sync` whenever
    // `T: Send`, regardless of `T`'s own `Sync`-ness. `BoxBody::new` (used via
    // `.boxed()` on the relay path) requires the wrapped body to be
    // `Send + Sync`, so without this the whole type fails to box. There is
    // never real contention: every access happens under `&mut self`.
    on_end: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl<B> MeteredBody<B> {
    pub fn new(inner: B, counter: Arc<AtomicU64>) -> Self {
        MeteredBody {
            inner,
            counter,
            on_end: Mutex::new(None),
        }
    }

    pub fn with_on_end(
        inner: B,
        counter: Arc<AtomicU64>,
        on_end: Box<dyn FnOnce() + Send>,
    ) -> Self {
        MeteredBody {
            inner,
            counter,
            on_end: Mutex::new(Some(on_end)),
        }
    }
}

impl<B> Body for MeteredBody<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    self.counter.fetch_add(data.len() as u64, Ordering::Relaxed);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                let cb = self.on_end.lock().unwrap_or_else(|e| e.into_inner()).take();
                if let Some(cb) = cb {
                    cb();
                }
                Poll::Ready(None)
            }
            other => other,
        }
    }
}

impl<B> Drop for MeteredBody<B> {
    fn drop(&mut self) {
        // Fires on client disconnect / early drop if the stream never reached
        // its end frame, so an audit row is emitted exactly once either way.
        let cb = self.on_end.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(cb) = cb {
            cb();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full};

    #[tokio::test]
    async fn counts_bytes_and_fires_on_end_once() {
        let counter = Arc::new(AtomicU64::new(0));
        let fired = Arc::new(AtomicU64::new(0));
        let fired2 = fired.clone();
        let body = MeteredBody::with_on_end(
            Full::new(Bytes::from_static(b"hello world")),
            counter.clone(),
            Box::new(move || {
                fired2.fetch_add(1, Ordering::Relaxed);
            }),
        );
        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(collected, Bytes::from_static(b"hello world"));
        assert_eq!(counter.load(Ordering::Relaxed), 11);
        assert_eq!(fired.load(Ordering::Relaxed), 1);
    }
}
