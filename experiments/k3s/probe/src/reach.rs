//! Attempts of connections. A target is `tcp:HOST:PORT`, `udp:HOST:PORT` or
//! `name:HOST`; an IPv6 address stands in brackets. One line for each.

use crate::Failure;
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tokio::time::{Instant, timeout};

const WAIT: Duration = Duration::from_secs(5);

async fn attempt(target: &str) -> Result<String, Failure> {
    let (kind, address) = target.split_once(':').ok_or("no kind")?;
    match kind {
        "tcp" => {
            let stream = TcpStream::connect(address).await?;
            // A proxy on the way could accept for somebody else.
            let mut line = [0; 64];
            let n = timeout(Duration::from_secs(1), async {
                stream.readable().await?;
                stream.try_read(&mut line)
            });
            let n = n.await.map_or(0, |r| r.unwrap_or(0));
            Ok(format!(
                "open {}",
                String::from_utf8_lossy(&line[..n]).trim()
            ))
        }
        "udp" => {
            let local = if address.starts_with('[') {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let socket = UdpSocket::bind(local).await?;
            socket.connect(address).await?;
            socket.send(b"hello").await?;
            let mut line = [0; 64];
            let n = socket.recv(&mut line).await?;
            Ok(format!(
                "answer {}",
                String::from_utf8_lossy(&line[..n]).trim()
            ))
        }
        "name" => {
            let found: Vec<String> = lookup_host((address, 0))
                .await?
                .map(|a| a.ip().to_string())
                .collect();
            Ok(format!("resolved {}", found.join(" ")))
        }
        _ => Err("unknown kind".into()),
    }
}

pub async fn run(targets: &[String]) -> Result<i32, Failure> {
    let mut works = 0;
    for target in targets {
        let start = Instant::now();
        let said = match timeout(WAIT, attempt(target)).await {
            Ok(Ok(said)) => {
                works += 1;
                format!("YES {said}")
            }
            Ok(Err(e)) => format!("no  {e}"),
            Err(_) => "no  timeout".into(),
        };
        println!("{target:<44} {said} ({} ms)", start.elapsed().as_millis());
    }
    println!("{works} of {} work", targets.len());
    Ok(0)
}

/// Tries one TCP address again and again and says when the answer changed.
pub async fn window(args: &[String]) -> Result<i32, Failure> {
    let [address, seconds] = args else {
        return Err("window HOST:PORT SECONDS".into());
    };
    let (start, end) = (Instant::now(), Duration::from_secs(seconds.parse()?));
    let (mut last, mut tries, mut open) = (None, 0, 0);
    while start.elapsed() < end {
        let at = start.elapsed();
        let works = matches!(
            timeout(Duration::from_millis(700), TcpStream::connect(address)).await,
            Ok(Ok(_))
        );
        tries += 1;
        open += u32::from(works);
        if last != Some(works) {
            println!(
                "{:.2} s after the start: {}",
                at.as_secs_f64(),
                if works { "OPEN" } else { "closed" }
            );
            last = Some(works);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    println!("{tries} tries, {open} open");
    Ok(0)
}
