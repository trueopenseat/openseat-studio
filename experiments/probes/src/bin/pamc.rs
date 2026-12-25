//! Test client of the broker prototype.
//!   pamc SOCKET ping | pamc SOCKET auth USER PASSWORD | pamc SOCKET raw JSON
use std::io::{Read, Write};
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let body = match a[1].as_str() {
        "ping" => serde_json::json!({"op": "ping"}).to_string(),
        "auth" => serde_json::json!({"op": "authenticate", "user": a[2], "password": a[3], "client_address": "192.0.2.7"}).to_string(),
        _ => a[2].clone(),
    };
    let t = std::time::Instant::now();
    let r = (|| -> std::io::Result<String> {
        let mut s = std::os::unix::net::UnixStream::connect(&a[0])?;
        s.write_all(&(body.len() as u32).to_be_bytes())?;
        s.write_all(body.as_bytes())?;
        let mut n = [0u8; 4];
        s.read_exact(&mut n)?;
        let mut b = vec![0; u32::from_be_bytes(n) as usize];
        s.read_exact(&mut b)?;
        Ok(String::from_utf8_lossy(&b).into_owned())
    })();
    println!(
        "{:>5} ms {}",
        t.elapsed().as_millis(),
        r.unwrap_or_else(|e| format!("no answer: {e}"))
    );
}
