//! Stand-ins for the Kubernetes experiments. One static program:
//!
//!     install DIR            copies itself, as the first init container
//!     init-pod OPTIONS       identity, passwd and group, home, signals
//!     serve OPTIONS          the agent endpoint and a WebSocket for browsers
//!     agents OPTIONS         many agents in one process
//!     browser OPTIONS        many idle browser sockets
//!     reach TARGET...        connects and says what happened
//!     window HOST:PORT SECONDS   when from the start on a connection is possible
//!     sleep SECONDS          for a pod that only has to be there

mod browser;
mod fleet;
mod initpod;
mod reach;
mod serve;

use std::collections::BTreeMap;

pub type Failure = Box<dyn std::error::Error + Send + Sync>;

/// `--name value` pairs.
pub struct Options(BTreeMap<String, String>);

impl Options {
    fn read(args: &[String]) -> Result<Self, Failure> {
        let mut map = BTreeMap::new();
        for pair in args.chunks(2) {
            let [name, value] = pair else {
                return Err(format!("{} has no value", pair[0]).into());
            };
            let name = name.strip_prefix("--").ok_or("an option starts with --")?;
            map.insert(name.to_owned(), value.clone());
        }
        Ok(Self(map))
    }

    pub fn text(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    pub fn need(&self, name: &str) -> Result<&str, Failure> {
        self.text(name)
            .ok_or_else(|| format!("--{name} is missing").into())
    }

    pub fn number(&self, name: &str, default: u64) -> Result<u64, Failure> {
        self.text(name).map_or(Ok(default), |t| {
            t.parse()
                .map_err(|_| format!("--{name} is no number").into())
        })
    }
}

/// Seconds since 1970 with three digits, for the lines of every part.
pub fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| (d.as_secs_f64() * 1000.0).round() / 1000.0)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (command, rest) = args
        .split_first()
        .map_or(("", &[][..]), |(c, r)| (c.as_str(), r));
    let done = match command {
        "install" => initpod::install(rest),
        "init-pod" => initpod::run(rest),
        "nothing" => {
            std::thread::sleep(std::time::Duration::from_secs(30));
            Ok(0)
        }
        "sleep" => {
            let n = rest.first().and_then(|t| t.parse().ok()).unwrap_or(3600);
            std::thread::sleep(std::time::Duration::from_secs(n));
            Ok(0)
        }
        _ => tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(Failure::from)
            .and_then(|r| {
                r.block_on(async {
                    match command {
                        "serve" => serve::run(Options::read(rest)?).await,
                        "agents" => fleet::run(Options::read(rest)?).await,
                        "browser" => browser::run(Options::read(rest)?).await,
                        "reach" => reach::run(rest).await,
                        "window" => reach::window(rest).await,
                        _ => Err("unknown command".into()),
                    }
                })
            }),
    };
    match done {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("k8s-probe {command}: {error}");
            std::process::exit(1);
        }
    }
}
