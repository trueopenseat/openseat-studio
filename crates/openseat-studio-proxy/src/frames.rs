//! The frames of a WebSocket (RFC 6455, section 5), read and written in parts.
//!
//! The library that shakes hands gives whole messages only, and it takes the
//! memory for them. A message here has any size, so a frame is passed on as
//! its bytes arrive: the length that a peer claims is only ever counted down.

use std::ops::Range;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

/// The bytes that are read at once, and so the largest part of a message.
pub(crate) const READ: usize = 16 * 1024;
/// The largest payload of a control frame.
pub(crate) const CONTROL: usize = 125;
/// The longest head of a frame.
const HEAD: usize = 14;

const CONTINUE: u8 = 0;
const TEXT: u8 = 1;
const BINARY: u8 = 2;
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;

/// What a frame that the proxy sends is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Sort {
    Continue = CONTINUE,
    Text = TEXT,
    Binary = BINARY,
    Close = CLOSE,
    Ping = PING,
    Pong = PONG,
}

/// Something that arrived. Its payload is lent by [`Reader::bytes`] until
/// more is read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    /// The next bytes of a message; there may be none.
    Part {
        text: bool,
        /// Whether the message ends here.
        last: bool,
        payload: Range<usize>,
    },
    Ping(Range<usize>),
    Pong(Range<usize>),
    Close(Range<usize>),
}

/// Changes a payload by its key, there and back. `key` is turned, so that it
/// fits the bytes that follow.
fn mask(payload: &mut [u8], key: &mut [u8; 4]) {
    let [a, b, c, d] = *key;
    let wide = u64::from_ne_bytes([a, b, c, d, a, b, c, d]);
    let mut words = payload.chunks_exact_mut(8);
    for word in &mut words {
        let value = u64::from_ne_bytes((&*word).try_into().expect("eight bytes")) ^ wide;
        word.copy_from_slice(&value.to_ne_bytes());
    }
    for (byte, k) in words.into_remainder().iter_mut().zip(key.iter().cycle()) {
        *byte ^= k;
    }
    key.rotate_left(payload.len() % 4);
}

/// Checks a text that comes in parts.
#[derive(Debug, Default)]
struct Utf8 {
    /// The beginning of a character whose end has not come.
    begun: [u8; 4],
    len: usize,
}

impl Utf8 {
    /// Whether the text can be valid up to here, and is where it ends here.
    fn takes(&mut self, mut part: &[u8], last: bool) -> bool {
        while self.len > 0 {
            let Some((first, rest)) = part.split_first() else {
                return !last;
            };
            self.begun[self.len] = *first;
            self.len += 1;
            part = rest;
            match std::str::from_utf8(&self.begun[..self.len]) {
                Ok(_) => self.len = 0,
                Err(error) if error.error_len().is_some() => return false,
                Err(_) => {}
            }
        }
        let Err(error) = std::str::from_utf8(part) else {
            return true;
        };
        if error.error_len().is_some() {
            return false;
        }
        let begun = &part[error.valid_up_to()..];
        self.begun[..begun.len()].copy_from_slice(begun);
        self.len = begun.len();
        !last
    }
}

/// The data frame that is being read.
#[derive(Debug)]
struct Frame {
    /// Payload that has not come, as the peer claims it.
    left: u64,
    key: Option<[u8; 4]>,
    last: bool,
}

/// Reads the frames of one peer.
#[derive(Debug)]
pub(crate) struct Reader {
    buffer: Box<[u8]>,
    /// What arrived and is not looked at yet.
    unread: Range<usize>,
    /// Whether the peer has to mask its frames, as a browser does.
    masked: bool,
    frame: Option<Frame>,
    /// The message that has begun and not ended, and whether it is a text.
    message: Option<bool>,
    text: Utf8,
}

impl Reader {
    pub(crate) fn new(masked: bool) -> Self {
        Self {
            buffer: vec![0; READ].into(),
            unread: 0..0,
            masked,
            frame: None,
            message: None,
            text: Utf8::default(),
        }
    }

    pub(crate) fn bytes(&self, payload: &Range<usize>) -> &[u8] {
        &self.buffer[payload.clone()]
    }

    /// Room for more bytes. It is to be asked for only where `next` gave
    /// nothing: then the rest is less than a head and a control frame.
    pub(crate) fn room(&mut self) -> &mut [u8] {
        self.buffer.copy_within(self.unread.clone(), 0);
        self.unread = 0..self.unread.len();
        &mut self.buffer[self.unread.end..]
    }

    /// So many bytes were put into the room.
    pub(crate) fn arrived(&mut self, count: usize) {
        self.unread.end += count;
    }

    /// The next thing among the bytes that are there. The error is the close
    /// code for a peer that broke the protocol; nothing may be read after it.
    pub(crate) fn next(&mut self) -> Result<Option<Event>, CloseCode> {
        if self.frame.is_none() {
            match self.head()? {
                Some(Head::Control(event)) => return Ok(Some(event)),
                Some(Head::Data(frame)) => self.frame = Some(frame),
                None => return Ok(None),
            }
        }
        let Some(frame) = &mut self.frame else {
            return Ok(None);
        };
        let here = self.unread.len();
        let count = usize::try_from(frame.left).map_or(here, |left| left.min(here));
        if count == 0 && frame.left > 0 {
            return Ok(None);
        }
        let payload = self.unread.start..self.unread.start + count;
        self.unread.start = payload.end;
        if let Some(key) = &mut frame.key {
            mask(&mut self.buffer[payload.clone()], key);
        }
        frame.left -= count as u64;
        let ended = frame.left == 0;
        let last = ended && frame.last;
        if ended {
            self.frame = None;
        }
        let text = self.message == Some(true);
        if text && !self.text.takes(&self.buffer[payload.clone()], last) {
            return Err(CloseCode::Invalid);
        }
        if last {
            self.message = None;
        }
        Ok(Some(Event::Part {
            text,
            last,
            payload,
        }))
    }

    /// Reads the head of a frame, and a control frame whole.
    fn head(&mut self) -> Result<Option<Head>, CloseCode> {
        let broken = Err(CloseCode::Protocol);
        let bytes = &self.buffer[self.unread.clone()];
        let [first, second, ..] = *bytes else {
            return Ok(None);
        };
        let (last, reserved, sort) = (first & 0x80 != 0, first & 0x70, first & 0x0f);
        let short = second & 0x7f;
        if reserved != 0 || (second & 0x80 != 0) != self.masked {
            return broken;
        }
        match sort {
            CONTINUE if self.message.is_some() => {}
            TEXT | BINARY if self.message.is_none() => {}
            CLOSE | PING | PONG if last && usize::from(short) <= CONTROL => {}
            _ => return broken,
        }
        let (length, mut at) = match short {
            126 => match bytes.get(2..4) {
                Some(two) => (u64::from(u16::from_be_bytes([two[0], two[1]])), 4),
                None => return Ok(None),
            },
            127 => match bytes.get(2..10).and_then(|b| b.try_into().ok()) {
                Some(eight) => (u64::from_be_bytes(eight), 10),
                None => return Ok(None),
            },
            _ => (u64::from(short), 2),
        };
        if length >> 63 != 0 {
            return broken;
        }
        let mut key = None;
        if self.masked {
            let Some(four) = bytes.get(at..at + 4).and_then(|b| b.try_into().ok()) else {
                return Ok(None);
            };
            key = Some(four);
            at += 4;
        }
        let start = self.unread.start + at;
        if sort < CLOSE {
            if sort != CONTINUE {
                self.message = Some(sort == TEXT);
            }
            self.unread.start = start;
            return Ok(Some(Head::Data(Frame {
                left: length,
                key,
                last,
            })));
        }
        let payload = start..start + usize::from(short);
        if payload.end > self.unread.end {
            return Ok(None);
        }
        self.unread.start = payload.end;
        if let Some(mut key) = key {
            mask(&mut self.buffer[payload.clone()], &mut key);
        }
        Ok(Some(Head::Control(match sort {
            PING => Event::Ping(payload),
            PONG => Event::Pong(payload),
            _ => Event::Close(payload),
        })))
    }
}

enum Head {
    Control(Event),
    Data(Frame),
}

/// How long a frame with this payload is at most.
pub(crate) const fn frame_length(payload: usize) -> usize {
    HEAD + payload
}

/// Writes a frame behind others, masked where a key is given.
pub(crate) fn write(
    out: &mut Vec<u8>,
    sort: Sort,
    last: bool,
    key: Option<[u8; 4]>,
    payload: &[u8],
) {
    out.push(if last { 0x80 } else { 0 } | sort as u8);
    let bit = if key.is_some() { 0x80 } else { 0 };
    match payload.len() {
        n @ 0..126 => out.push(bit | n as u8),
        n @ 126..0x1_0000 => {
            out.push(bit | 126);
            out.extend((n as u16).to_be_bytes());
        }
        n => {
            out.push(bit | 127);
            out.extend((n as u64).to_be_bytes());
        }
    }
    out.extend(key.iter().flatten());
    let start = out.len();
    out.extend_from_slice(payload);
    if let Some(mut key) = key {
        mask(&mut out[start..], &mut key);
    }
}

/// Where the frame ends that is under way after `sent` bytes of whole frames
/// that [`write`] made.
pub(crate) fn boundary(frames: &[u8], sent: usize) -> usize {
    let mut at = 0;
    while at < sent {
        let second = frames[at + 1];
        let key = if second & 0x80 != 0 { 4 } else { 0 };
        let (length, head) = match second & 0x7f {
            126 => (
                usize::from(u16::from_be_bytes([frames[at + 2], frames[at + 3]])),
                4,
            ),
            // No part is so long that its frame has the third form.
            short => (usize::from(short), 2),
        };
        at += head + key + length;
    }
    at
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All that a reader makes of these bytes, which arrive in pieces.
    fn read(masked: bool, bytes: &[u8], piece: usize) -> (Vec<(Event, Vec<u8>)>, Option<u16>) {
        let mut reader = Reader::new(masked);
        let mut seen = Vec::new();
        for piece in bytes.chunks(piece) {
            reader.room()[..piece.len()].copy_from_slice(piece);
            reader.arrived(piece.len());
            loop {
                match reader.next() {
                    Ok(Some(event)) => {
                        let (Event::Part { payload, .. }
                        | Event::Ping(payload)
                        | Event::Pong(payload)
                        | Event::Close(payload)) = &event;
                        let bytes = reader.bytes(payload).to_vec();
                        seen.push((event, bytes));
                    }
                    Ok(None) => break,
                    Err(code) => return (seen, Some(code.into())),
                }
            }
        }
        (seen, None)
    }

    /// The messages in what was read: whether a text, whether ended, and all.
    fn messages(seen: &[(Event, Vec<u8>)]) -> Vec<(bool, bool, Vec<u8>)> {
        let mut out: Vec<(bool, bool, Vec<u8>)> = Vec::new();
        for (event, bytes) in seen {
            let Event::Part { text, last, .. } = event else {
                continue;
            };
            match out.last_mut() {
                Some(open) if !open.1 => {
                    assert_eq!(open.0, *text);
                    open.1 = *last;
                    open.2.extend(bytes);
                }
                _ => out.push((*text, *last, bytes.clone())),
            }
        }
        out
    }

    #[test]
    fn what_is_written_is_read_however_it_is_cut() {
        for key in [None, Some([1, 2, 3, 250])] {
            let mut bytes = Vec::new();
            let long: Vec<u8> = (0..70_000u32).map(|n| n as u8).collect();
            write(&mut bytes, Sort::Text, false, key, "a\u{1f980}".as_bytes());
            write(&mut bytes, Sort::Ping, true, key, &[9; CONTROL]);
            write(&mut bytes, Sort::Continue, false, key, b"");
            write(&mut bytes, Sort::Continue, true, key, "\u{e4}".as_bytes());
            write(&mut bytes, Sort::Binary, true, key, &long[..200]);
            write(&mut bytes, Sort::Binary, true, key, &long);
            write(&mut bytes, Sort::Pong, true, key, b"");
            write(&mut bytes, Sort::Text, true, key, b"");
            for piece in [1, 2, 3, 7, 1000, READ - 200] {
                let (seen, error) = read(key.is_some(), &bytes, piece);
                assert_eq!(error, None);
                assert_eq!(
                    messages(&seen),
                    [
                        (true, true, "a\u{1f980}\u{e4}".as_bytes().to_vec()),
                        (false, true, long[..200].to_vec()),
                        (false, true, long.clone()),
                        (true, true, vec![]),
                    ]
                );
                let control = seen
                    .iter()
                    .filter(|(event, _)| !matches!(event, Event::Part { .. }));
                let control: Vec<_> = control.map(|(_, bytes)| bytes.len()).collect();
                assert_eq!(control, [CONTROL, 0]);
            }
        }
    }

    /// AT-PRXY-02-5: each is refused as soon as it can be, and a claim of a
    /// length takes no memory.
    #[test]
    fn a_hostile_head_is_refused() {
        let huge = [0xff; 8];
        let most = (u64::MAX >> 1).to_be_bytes();
        let of = |head: &[u8], rest: &[u8]| [head, rest].concat();
        for (bytes, code) in [
            (of(&[0xc2, 0x80], &[]), 1002),
            (of(&[0xa2, 0x80], &[]), 1002),
            (of(&[0x92, 0x80], &[]), 1002),
            (of(&[0x83, 0x80], &[]), 1002),
            (of(&[0x8b, 0x80], &[]), 1002),
            // No mask.
            (of(&[0x82, 0x01], &[]), 1002),
            // A control frame in fragments, and one with a long payload.
            (of(&[0x09, 0x80], &[]), 1002),
            (of(&[0x89, 0xfe], &[]), 1002),
            (of(&[0x88, 0xff], &[]), 1002),
            // A continuation of nothing, and a message inside another.
            (of(&[0x80, 0x80], &[]), 1002),
            (of(&[0x02, 0x80, 0, 0, 0, 0, 0x82, 0x80], &[]), 1002),
            (of(&[0x82, 0xff], &huge), 1002),
        ] {
            let (seen, error) = read(true, &bytes, 1);
            assert_eq!(error, Some(code), "{bytes:x?}");
            assert!(messages(&seen).iter().all(|(_, last, _)| !last));
        }
        // The largest length that is allowed.
        let bytes = [&[0x82, 0xff][..], &most, &[0, 0, 0, 0], b"here"].concat();
        let mut reader = Reader::new(true);
        reader.room()[..bytes.len()].copy_from_slice(&bytes);
        reader.arrived(bytes.len());
        let part = Event::Part {
            text: false,
            last: false,
            payload: 14..18,
        };
        assert_eq!(reader.next(), Ok(Some(part)));
        assert_eq!(reader.next(), Ok(None));
        assert_eq!(reader.buffer.len(), READ);
        // A masked frame of a product.
        assert_eq!(read(false, &[0x82, 0x80], 2).1, Some(1002));
    }

    #[test]
    fn a_text_is_checked_over_its_parts() {
        let whole = "a\u{e4}\u{20ac}\u{1f980}z".as_bytes();
        for one in 0..=whole.len() {
            for two in one..=whole.len() {
                let mut text = Utf8::default();
                assert!(text.takes(&whole[..one], false));
                assert!(text.takes(&[], false));
                assert!(text.takes(&whole[one..two], false));
                assert!(text.takes(&whole[two..], true));
            }
        }
        for bad in [
            &b"\xc3\x28"[..],
            b"\xed\xa0\x80",
            b"\xf4\x90\x80\x80",
            b"\xff",
            b"\xc0\xaf",
            b"a\xe2\x82",
            b"\x80",
        ] {
            for cut in 0..=bad.len() {
                let mut text = Utf8::default();
                assert!(
                    !(text.takes(&bad[..cut], false) && text.takes(&bad[cut..], true)),
                    "{bad:x?} at {cut}"
                );
            }
        }
    }

    #[test]
    fn the_frame_under_way_ends_at_its_own_end() {
        for key in [None, Some([1, 2, 3, 4])] {
            let mut bytes = Vec::new();
            let mut ends = vec![0];
            for size in [0, 1, 125, 126, READ] {
                write(&mut bytes, Sort::Binary, true, key, &vec![7; size]);
                ends.push(bytes.len());
            }
            for sent in 0..=bytes.len() {
                let end = ends.iter().find(|end| **end >= sent);
                assert_eq!(Some(&boundary(&bytes, sent)), end);
            }
        }
    }
}
