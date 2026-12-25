use std::time::Duration;

use tokio::io::{ReadHalf, WriteHalf, split};
use tokio::time::{MissedTickBehavior, interval, timeout};

use crate::{ChannelStream, Error, Frame, Result, read_frame, write_frame};

/// The agent's side of the control stream after `welcome`: a heartbeat at
/// every interval. Returns when the Studio is silent for too long or is gone.
pub(crate) async fn beat(control: ChannelStream, every: Duration, misses: u32) -> Error {
    let (reader, writer) = split(control);
    tokio::select! {
        error = watch(reader, every * misses) => error,
        error = send(writer, every) => error,
    }
}

async fn send(mut writer: WriteHalf<ChannelStream>, every: Duration) -> Error {
    let mut ticks = interval(every);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut seq = 0;
    loop {
        ticks.tick().await;
        seq += 1;
        if let Err(error) = write_frame(&mut writer, &Frame::Heartbeat { seq }).await {
            return error;
        }
    }
}

async fn watch(mut reader: ReadHalf<ChannelStream>, limit: Duration) -> Error {
    loop {
        match read_within(&mut reader, limit).await {
            Ok(_) => {}
            Err(error) => return error,
        }
    }
}

/// The Studio's side: it answers each heartbeat.
pub(crate) async fn answer(mut control: ChannelStream, every: Duration, misses: u32) -> Error {
    loop {
        let sent = match read_within(&mut control, every * misses).await {
            Ok(Frame::Heartbeat { seq }) => {
                write_frame(&mut control, &Frame::HeartbeatAck { seq }).await
            }
            Ok(_) => Ok(()),
            Err(error) => Err(error),
        };
        if let Err(error) = sent {
            return error;
        }
    }
}

async fn read_within<R>(reader: &mut R, limit: Duration) -> Result<Frame>
where
    R: tokio::io::AsyncRead + Unpin,
{
    timeout(limit, read_frame(reader))
        .await
        .unwrap_or(Err(Error::Protocol("the peer is silent")))
}
