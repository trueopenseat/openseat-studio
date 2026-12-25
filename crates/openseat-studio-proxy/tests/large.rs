//! AT-PRXY-02-5: messages of 100 MiB through the whole proxy, with the memory
//! of this process measured. It is the only test of its file, because each
//! file is a process of its own. The peers here write and read frames by
//! hand, and hold no message either.

mod common;

use common::*;
use openseat_studio_types::id::RequestId;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

const SIZE: usize = 100 << 20;
/// The mask of the browser. One byte four times fits at any place.
const KEY: u8 = 0x5c;
/// The bound of both directions, because the allocator keeps what the first
/// one used, and some room for the test itself.
const ALLOWED: usize = (2 * 16 + 4) << 20;
/// The message repeats after so many bytes. That has no factor in common with
/// the size of a buffer, so bytes that are lost or doubled show.
const PERIOD: usize = 251;
const CHUNK: usize = 65_536;

/// The most memory that this process ever had.
fn peak() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
    let kib: usize = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    kib * 1024
}

/// Bytes of the message, from any place of its period.
fn pattern(key: u8) -> Vec<u8> {
    (0..CHUNK + PERIOD)
        .map(|n| (n % PERIOD) as u8 ^ key)
        .collect()
}

/// Sends the message in frames of this size.
async fn send(to: &mut (impl AsyncWrite + Unpin), masked: bool, frame: usize) {
    let pattern = pattern(if masked { KEY } else { 0 });
    let mut at = 0;
    while at < SIZE {
        let end = (at + frame).min(SIZE);
        let sort = if at == 0 { 2 } else { 0 };
        let last = if end == SIZE { 0x80 } else { 0 };
        let mut head = vec![sort | last, if masked { 0xff } else { 0x7f }];
        head.extend(((end - at) as u64).to_be_bytes());
        head.extend(vec![KEY; if masked { 4 } else { 0 }]);
        to.write_all(&head).await.unwrap();
        while at < end {
            let count = (end - at).min(CHUNK);
            to.write_all(&pattern[at % PERIOD..][..count])
                .await
                .unwrap();
            at += count;
        }
    }
    to.flush().await.unwrap();
}

/// What came of one message.
#[derive(Debug)]
struct Got {
    frames: usize,
    /// When its first byte and its last one were here.
    first: Instant,
    last: Instant,
    /// When a pong was here.
    pong: Option<Instant>,
}

/// Reads one whole message, and checks each byte of it.
async fn receive(from: &mut (impl AsyncRead + Unpin), masked: bool) -> Got {
    let pattern = pattern(0);
    let mut from = tokio::io::BufReader::with_capacity(CHUNK, from);
    let (mut at, mut frames, mut first, mut pong) = (0, 0, None, None);
    let mut buffer = vec![0; CHUNK];
    loop {
        let (head, second) = (from.read_u8().await.unwrap(), from.read_u8().await.unwrap());
        assert_eq!(second & 0x80 != 0, masked);
        let length = match second & 0x7f {
            126 => usize::from(from.read_u16().await.unwrap()),
            127 => panic!("a part of more than 64 KiB"),
            short => usize::from(short),
        };
        let mut key = [0; 4];
        if masked {
            from.read_exact(&mut key).await.unwrap();
        }
        let payload = &mut buffer[..length];
        from.read_exact(payload).await.unwrap();
        for four in payload.chunks_mut(4) {
            for (b, k) in four.iter_mut().zip(key) {
                *b ^= k;
            }
        }
        let now = Instant::now();
        match head & 0x7f {
            0 | 2 => {
                assert_eq!(head & 0x0f == 2, frames == 0);
                first.get_or_insert(now);
                assert!(*payload == pattern[at % PERIOD..][..length], "near {at}");
                at += length;
                frames += 1;
                if head & 0x80 != 0 {
                    assert_eq!(at, SIZE);
                    let first = first.unwrap();
                    return Got {
                        frames,
                        first,
                        last: now,
                        pong,
                    };
                }
            }
            9 => {}
            10 => {
                assert_eq!(payload, b"asks");
                pong = Some(now);
            }
            other => panic!("a frame of the sort {other}"),
        }
    }
}

/// The product: the handshake, and then the bare stream.
async fn shaken(listener: UnixListener) -> UnixStream {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    let mut fields = head.lines().filter_map(|line| line.split_once(": "));
    let (_, key) = fields
        .find(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"))
        .unwrap();
    let accept = derive_accept_key(key.as_bytes());
    let answer = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(answer.as_bytes()).await.unwrap();
    stream
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_of_a_hundred_mib_passes_each_way_in_bounded_memory() {
    let (studio, _, session, cookie) = opened().await;
    let place = std::env::temp_dir().join(format!("sp-{}.sock", RequestId::new()));
    let listener = UnixListener::bind(&place).unwrap();
    studio.product.manner.lock().unwrap().socket = Some(place.clone());
    let product = tokio::spawn(shaken(listener));
    let (reply, mut browser) = shake(&studio, upgrade(&session, "/ws", &cookie)).await;
    assert_eq!(reply.status, 101);
    let mut product = product.await.unwrap();
    let _ = std::fs::remove_file(place);
    let ping = [
        &[0x89, 0x84, KEY, KEY, KEY, KEY],
        &b"asks".map(|b| b ^ KEY)[..],
    ]
    .concat();
    let before = peak();

    // In one frame, and in many small ones.
    for frame in [SIZE, 4099] {
        let (mut browser_reads, mut browser_writes) = browser.split();
        let (mut product_reads, mut product_writes) = product.split();
        let began = Instant::now();
        let (sent, got) = tokio::join!(
            async {
                send(&mut browser_writes, true, frame).await;
                Instant::now()
            },
            async {
                // The reader is late, so the queue fills.
                tokio::time::sleep(Duration::from_millis(500)).await;
                receive(&mut product_reads, true).await
            }
        );
        assert!(got.first < sent, "the message was held until its end");
        let all = got.last - began;
        println!("up in frames of {frame}: {} parts, {all:?}", got.frames);

        // The other way, and a ping of the browser while its queue is full.
        let began = Instant::now();
        let ((sent, asked), got) = tokio::join!(
            async {
                tokio::join!(
                    async {
                        send(&mut product_writes, false, frame).await;
                        Instant::now()
                    },
                    async {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                        browser_writes.write_all(&ping).await.unwrap();
                        Instant::now()
                    }
                )
            },
            async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                receive(&mut browser_reads, false).await
            }
        );
        assert!(got.first < sent, "the message was held until its end");
        let pong = got.pong.expect("a pong inside the message") - asked;
        assert!(pong < Duration::from_secs(5), "{pong:?}");
        let all = got.last - began;
        println!(
            "down in frames of {frame}: {} parts, {all:?}, a pong after {pong:?}",
            got.frames
        );
    }
    let grown = peak() - before;
    println!("the memory grew by at most {} KiB", grown / 1024);
    assert!(grown < ALLOWED, "{grown} bytes");
}
