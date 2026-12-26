//! Idle browser sockets: they answer pings, as every browser does, and send
//! nothing. --url wss://host/ws?ping=25 --count N --ca FILE --seconds N
//! With --say SECONDS each socket sends a text of its own that often.

use crate::fleet::Way;
use crate::{Failure, Options, now};
use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{Instant, sleep_until};
use tokio_tungstenite::client_async;
use tokio_tungstenite::tungstenite::Message;

pub async fn run(o: Options) -> Result<i32, Failure> {
    let way = Arc::new(Way::new(o.need("url")?, o.text("ca"))?);
    let hold = Duration::from_secs(o.number("seconds", 900)?);
    let say = o.number("say", 0)?;
    let mut tasks = Vec::new();
    for _ in 0..o.number("count", 1)? {
        let way = Arc::clone(&way);
        tasks.push(tokio::spawn(async move {
            let start = Instant::now();
            let (pings, why) = match hold_one(&way, hold, say).await {
                Ok(end) => end,
                Err(e) => (0, format!("not opened: {e}")),
            };
            println!(
                "{} {} ended after {:.1} s, {pings} pings: {why}",
                now(),
                way.url,
                start.elapsed().as_secs_f64()
            );
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    Ok(0)
}

async fn hold_one(way: &Way, hold: Duration, say: u64) -> Result<(u32, String), Failure> {
    let (mut socket, _) = client_async(way.url.as_str(), way.dial().await?).await?;
    let (end, mut pings) = (Instant::now() + hold, 0);
    let mut talk = tokio::time::interval(Duration::from_secs(if say == 0 { 86400 } else { say }));
    talk.tick().await;
    loop {
        tokio::select! {
            () = sleep_until(end) => return Ok((pings, "STILL OPEN, closed by the test".into())),
            _ = talk.tick() => socket.send(Message::text("x")).await?,
            m = socket.next() => match m {
                Some(Ok(Message::Ping(_))) => pings += 1,
                Some(Ok(Message::Close(c))) => return Ok((pings, format!("close {c:?}"))),
                Some(Ok(_)) => {}
                Some(Err(e)) => return Ok((pings, format!("cut: {e}"))),
                None => return Ok((pings, "end of the stream".into())),
            }
        }
    }
}
