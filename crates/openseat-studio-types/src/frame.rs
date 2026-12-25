//! The framing of the helper, broker and agent protocols: a length of 4
//! bytes, big-endian, and then that many bytes of JSON (HLPR-01, SIGN-04,
//! AGNT-03).

use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fmt;
use zeroize::Zeroizing;

/// The longest body of a frame, 1 MiB.
pub const MAX_BODY: usize = 1 << 20;

/// Why bytes are no frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The length is above [`MAX_BODY`].
    TooLong,
    /// The body is not the JSON that was expected.
    Malformed,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "the frame is longer than 1 MiB",
            Self::Malformed => "the frame is not the expected JSON",
        })
    }
}

impl std::error::Error for FrameError {}

/// The bytes of one frame.
pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, FrameError> {
    let mut out = Vec::new();
    write(value, &mut out)?;
    Ok(out)
}

/// As [`encode`], for a value with a password. The bytes are overwritten when
/// they are dropped, and there is room for all of them at once: a buffer that
/// grows leaves its old bytes behind.
pub fn encode_secret<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    let mut out = Zeroizing::new(Vec::with_capacity(16 * 1024));
    write(value, &mut out)?;
    Ok(out)
}

fn write<T: Serialize>(value: &T, out: &mut Vec<u8>) -> Result<(), FrameError> {
    out.extend([0; 4]);
    serde_json::to_writer(&mut *out, value).map_err(|_| FrameError::Malformed)?;
    let len = out.len() - 4;
    if len > MAX_BODY {
        return Err(FrameError::TooLong);
    }
    let len = u32::try_from(len).map_err(|_| FrameError::TooLong)?;
    out[..4].copy_from_slice(&len.to_be_bytes());
    Ok(())
}

/// The length of the body that follows this head. Call it before the body is
/// read, so that a sender cannot make the reader take memory for it.
pub fn body_len(head: [u8; 4]) -> Result<usize, FrameError> {
    let len = u32::from_be_bytes(head) as usize;
    if len > MAX_BODY {
        Err(FrameError::TooLong)
    } else {
        Ok(len)
    }
}

/// Reads a whole body, which is one JSON object.
pub fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, FrameError> {
    serde_json::from_slice(body).map_err(|_| FrameError::Malformed)
}

/// The body of a frame, and the bytes after the frame.
pub type BodyAndRest<'b> = (&'b [u8], &'b [u8]);

/// Takes one frame from the front of a buffer. `Ok(None)` means that more
/// bytes are needed.
pub fn split(buffer: &[u8]) -> Result<Option<BodyAndRest<'_>>, FrameError> {
    let Some((head, rest)) = buffer.split_first_chunk::<4>() else {
        return Ok(None);
    };
    let len = body_len(*head)?;
    Ok(rest.split_at_checked(len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_reads_back() {
        let bytes = encode(&serde_json::json!({"v": 1})).unwrap();
        assert_eq!(&bytes[..4], &[0, 0, 0, 7]);
        let (body, rest) = split(&bytes).unwrap().unwrap();
        assert!(rest.is_empty());
        assert_eq!(decode::<serde_json::Value>(body).unwrap()["v"], 1);
        for cut in 0..bytes.len() {
            assert_eq!(split(&bytes[..cut]).unwrap(), None);
        }
    }

    #[test]
    fn the_limit_is_judged_before_the_body() {
        assert_eq!(body_len(0x0010_0000u32.to_be_bytes()), Ok(MAX_BODY));
        assert_eq!(
            body_len(0x0010_0001u32.to_be_bytes()),
            Err(FrameError::TooLong)
        );
        assert_eq!(split(&[0xff; 4]), Err(FrameError::TooLong));
        assert_eq!(encode(&"x".repeat(MAX_BODY)), Err(FrameError::TooLong));
    }
}
