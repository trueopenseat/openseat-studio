//! The streams that visitors hold. The editor and the terminal of the owner
//! come over the streams of the same agent, so whoever may open a shared port
//! must not be able to use them all up.

use crate::ByteStream;
use openseat_studio_types::id::SessionId;
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// How many streams the visitors of each session have open.
#[derive(Clone, Default)]
pub(crate) struct Visitors(Arc<Mutex<HashMap<SessionId, u32>>>);

impl Visitors {
    /// Takes a place in the half of the streams that visitors may hold.
    pub(crate) fn enter(&self, session: SessionId, max_streams: u32) -> Option<Place> {
        let mut sessions = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let open = sessions.entry(session).or_default();
        if *open >= (max_streams / 2).max(1) {
            return None;
        }
        *open += 1;
        Some(Place {
            visitors: self.clone(),
            session,
        })
    }
}

/// The place of one stream, until it is dropped.
pub(crate) struct Place {
    visitors: Visitors,
    session: SessionId,
}

impl Drop for Place {
    fn drop(&mut self) {
        let sessions = self.visitors.0.lock();
        let mut sessions = sessions.unwrap_or_else(PoisonError::into_inner);
        if let Some(open) = sessions.get_mut(&self.session) {
            *open -= 1;
            if *open == 0 {
                sessions.remove(&self.session);
            }
        }
    }
}

/// A stream that keeps its place while it is open.
pub(crate) struct Held {
    pub _place: Place,
    pub stream: Box<dyn ByteStream>,
}

impl AsyncRead for Held {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Held {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
