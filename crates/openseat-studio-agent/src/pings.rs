//! A peer for the tests that sends pings and reads nothing (AT-PRXY-02-9).

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

/// 100 MB of pings with 125 bytes each.
const PINGS: u64 = 800_000;
/// The bytes that the connection of a test itself takes in each direction.
pub(crate) const PIPE: usize = 64 * 1024;

/// A frame of at most 125 bytes. The key of a masked one changes nothing.
fn frame(kind: u8, masked: bool, payload: &[u8]) -> Vec<u8> {
    let len = u8::try_from(payload.len()).unwrap();
    let mut frame = vec![0x80 | kind, len];
    if masked {
        frame[1] |= 0x80;
        frame.extend([0; 4]);
    }
    frame.extend(payload);
    frame
}

/// The payload of a ping, which says which one it is.
fn numbered(n: u64) -> Vec<u8> {
    let mut payload = vec![b'p'; 125];
    payload[..8].copy_from_slice(&n.to_be_bytes());
    payload
}

/// Sends the pings to an end that has these bytes to send, then reads all and
/// sends one more. The end holds at most `queue` bytes beside the bytes that
/// it was given. Gives back the connection.
pub(crate) async fn flood(
    mut peer: DuplexStream,
    is_client: bool,
    wanted: &[u8],
    queue: usize,
) -> DuplexStream {
    let mut many = Vec::new();
    for n in 0..PINGS {
        many.extend(frame(9, is_client, &numbered(n)));
        if many.len() > PIPE {
            peer.write_all(&many).await.unwrap();
            many.clear();
        }
    }
    peer.write_all(&many).await.unwrap();

    let (mut data, mut answers, mut held) = (Vec::new(), 0, 0);
    let mut last = None;
    let mut sent_last = false;
    while data.len() < wanted.len() || last != Some(PINGS) {
        let head = peer.read_u16().await.unwrap().to_be_bytes();
        let len = match head[1] & 0x7f {
            126 => u64::from(peer.read_u16().await.unwrap()),
            127 => peer.read_u64().await.unwrap(),
            len => len.into(),
        };
        // An end that is a client masks what it sends.
        assert_eq!(head[1] & 0x80 != 0, !is_client);
        let mut key = [0; 4];
        if !is_client {
            peer.read_exact(&mut key).await.unwrap();
        }
        let mut payload = vec![0; usize::try_from(len).unwrap()];
        peer.read_exact(&mut payload).await.unwrap();
        for (byte, key) in payload.iter_mut().zip(key.iter().cycle()) {
            *byte ^= key;
        }
        match head[0] {
            0x82 => data.extend(payload),
            0x8a => {
                let n = u64::from_be_bytes(payload[..8].try_into().unwrap());
                assert_eq!(payload, numbered(n));
                assert!(last.is_none_or(|last| last < n), "{n} after {last:?}");
                last = Some(n);
                answers += 1;
                held += frame(0xa, !is_client, &payload).len();
            }
            // Its own pings.
            0x89 => {}
            kind => panic!("a frame of the kind {kind:x}"),
        }
        if !sent_last {
            sent_last = true;
            let ping = frame(9, is_client, &numbered(PINGS));
            peer.write_all(&ping).await.unwrap();
        }
    }
    assert!(data == wanted, "{} bytes", data.len());
    // Beside the queue: what the pipes take, and what the end had read but not
    // looked at when it was read from again.
    let most = queue + 4 * PIPE;
    assert!(held <= most, "{held} bytes in {answers} answers");
    peer
}
