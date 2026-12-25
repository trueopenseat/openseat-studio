// Stand-in for the agent, one static file without dependencies:
//   rustc --edition 2024 -O --target x86_64-unknown-linux-musl agent.rs
// `serve` dials the server's socket for ever and keeps one child; the other
// commands use up one resource or try one address.
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let n = |i: usize| a.get(i).and_then(|s| s.parse::<u64>().ok()).unwrap_or(1);
    match a.get(1).map(String::as_str) {
        Some("--version") => println!("agent stand-in 1"),
        Some("serve") => serve(&a[2], a.get(3)),
        Some("mem") => {
            let mut keep = Vec::new();
            for i in 1..=n(2) {
                keep.push(vec![1u8; 1 << 20]);
                if i % 16 == 0 {
                    println!("{i} MiB");
                }
            }
            println!("got all {} MiB", keep.len());
        }
        Some("cpu") => {
            let end = Instant::now() + Duration::from_secs(n(2));
            let t: Vec<_> = (0..n(3))
                .map(|_| std::thread::spawn(move || while Instant::now() < end {}))
                .collect();
            t.into_iter().for_each(|t| t.join().unwrap());
        }
        Some("forks") => {
            let mut kids = Vec::new();
            for i in 0..n(2) {
                match Command::new(&a[0]).args(["sleep", "10"]).spawn() {
                    Ok(c) => kids.push(c),
                    Err(e) => {
                        println!("process {i} refused: {e}");
                        break;
                    }
                }
            }
            println!("{} children", kids.len());
            kids.iter_mut().for_each(|k| drop(k.kill()));
            kids.iter_mut().for_each(|k| drop(k.wait()));
        }
        Some("sleep") => sleep(Duration::from_secs(n(2))),
        Some("tcp") => {
            for t in &a[2..] {
                let to: SocketAddr = t.parse().unwrap();
                let s = Instant::now();
                let r = TcpStream::connect_timeout(&to, Duration::from_secs(6));
                println!("{t}: {} after {} ms", r.map_or_else(|e| e.to_string(), |_| "CONNECTED".into()), s.elapsed().as_millis());
            }
        }
        Some("dns") => println!("{} at {}: {}", a[3], a[2], dns(&a[2], &a[3])),
        _ => std::process::exit(2),
    }
}

// Asks for an A record and says how many answers came.
fn dns(server: &str, name: &str) -> String {
    let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.') {
        q.push(l.len() as u8);
        q.extend(l.bytes());
    }
    q.extend([0, 0, 1, 0, 1]);
    let run = || -> std::io::Result<String> {
        let s = UdpSocket::bind("0.0.0.0:0")?;
        s.set_read_timeout(Some(Duration::from_secs(8)))?;
        s.send_to(&q, server)?;
        let mut b = [0; 1500];
        let (n, _) = s.recv_from(&mut b)?;
        Ok(format!("{n} bytes, rcode {}, {} answers", b[3] & 15, b[7]))
    };
    run().unwrap_or_else(|e| e.to_string())
}

fn serve(sock: &str, dir: Option<&String>) {
    let _child = Command::new("/proc/self/exe").args(["sleep", "100000"]).spawn();
    if let Some(d) = dir {
        match UnixListener::bind(format!("{d}/product.sock")) {
            Ok(l) => drop(std::thread::spawn(move || {
                for mut c in l.incoming().flatten() {
                    let _ = c.write_all(b"product\n");
                }
            })),
            Err(e) => println!("product.sock: {e}"),
        }
    }
    println!("agent started, pid {}", std::process::id());
    let mut last = String::new();
    loop {
        let r = UnixStream::connect(sock).and_then(|mut s| {
            s.write_all(b"hello\n")?;
            println!("connected");
            last.clear();
            while s.read(&mut [0; 64])? > 0 {}
            println!("connection ended");
            Ok(())
        });
        if let Err(e) = r
            && last != e.to_string()
        {
            last = e.to_string();
            println!("connect: {last}");
        }
        sleep(Duration::from_secs(1));
    }
}
