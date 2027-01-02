//! The places of the open connections (DL-340, DL-429).
//!
//! A connection needs no sign-in, so without a cap anybody could use up the
//! file descriptors of the server. With a cap alone anybody could fill it, and
//! then neither an agent nor a person who wants to sign in would get through.
//! So a connection on which the server waits for its client can be closed to
//! make room: that of the address that has the most of them, and there the one
//! that waits longest. Who sends a request and reads the answer waits for
//! milliseconds; who only holds connections loses them to the others.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

/// How long a connection has for TLS and its first request together. An agent
/// in a crowd needs long, and nobody knows yet who is an agent (AGNT-05).
pub(super) const FIRST_REQUEST: Duration = Duration::from_secs(90);
/// How long it has for the next one.
pub(super) const NEXT_REQUEST: Duration = Duration::from_secs(30);
/// The most open connections of strangers, whatever the process may open, and
/// the most that have sent no request yet.
const MOST: usize = 8192;

/// How many files the process may have open.
pub(crate) fn most_files() -> usize {
    let files = rustix::process::getrlimit(rustix::process::Resource::Nofile).current;
    files.map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX))
}

/// One client of IPv6 has a whole /64.
pub(crate) fn network(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(_) => address,
        IpAddr::V6(v6) => IpAddr::from(std::net::Ipv6Addr::from_bits(
            v6.to_bits() & !u128::from(u64::MAX),
        )),
    }
}

/// The places of the open connections.
///
/// A connection that has sent no whole request yet has a place among those
/// that arrive. With its first request it takes an open place, but for the
/// request of an agent: agents never need what strangers can fill. A place is
/// given back when the connection ends or becomes a WebSocket. Those are
/// bounded by the streams of each session, and the many of one address, which
/// can be a whole office, take no place.
#[derive(Clone)]
pub struct Places {
    taken: Arc<Mutex<Taken>>,
    /// The most open connections of one address.
    each: usize,
    /// The most open connections of all.
    all: usize,
    /// The most that arrive.
    arriving: usize,
}

#[derive(Default)]
struct Taken {
    /// This host and the trusted proxies. Such a proxy brings the clients of
    /// all, so it has no cap of its own, and strangers can never use up the
    /// places that it and a health check on this host need.
    near: Side,
    far: Side,
    /// Counts up, so that a smaller number waits longer.
    last: u64,
    /// How many were closed since somebody asked.
    lost: u64,
}

#[derive(Default)]
struct Side {
    arriving: Waiting,
    open: usize,
    /// How many open ones each address has.
    of: HashMap<IpAddr, usize>,
    /// The open ones that wait for their client.
    idle: Waiting,
}

/// When a connection has waited long enough for its client. `None` is never,
/// because it does not wait.
type Due = Arc<watch::Sender<Option<Instant>>>;

/// Connections that wait for their client.
#[derive(Default)]
struct Waiting {
    of: HashMap<IpAddr, BTreeMap<u64, Due>>,
    /// The addresses by how many they have, and then by their oldest.
    most: BTreeSet<(usize, Reverse<u64>, IpAddr)>,
    all: usize,
}

impl Waiting {
    /// Changes the connections of an address and keeps the order right.
    fn change<T>(
        &mut self,
        address: IpAddr,
        change: impl FnOnce(&mut BTreeMap<u64, Due>) -> T,
    ) -> T {
        let of = self.of.entry(address).or_default();
        let place = |of: &BTreeMap<u64, Due>| {
            let (oldest, _) = of.first_key_value()?;
            Some((of.len(), Reverse(*oldest), address))
        };
        if let Some(before) = place(of) {
            self.most.remove(&before);
            self.all -= before.0;
        }
        let done = change(of);
        match place(of) {
            Some(after) => {
                self.all += after.0;
                self.most.insert(after);
            }
            None => {
                self.of.remove(&address);
            }
        }
        done
    }

    fn add(&mut self, address: IpAddr, number: u64, due: Due) {
        self.change(address, |of| of.insert(number, due));
    }

    /// `false` where it was closed to make room.
    fn remove(&mut self, address: IpAddr, number: u64) -> bool {
        self.change(address, |of| of.remove(&number)).is_some()
    }

    /// Closes the oldest of an address, or of the one that has the most.
    fn close_one(&mut self, of: Option<IpAddr>) -> Option<IpAddr> {
        let address = of.or_else(|| self.most.last().map(|(.., address)| *address))?;
        let (_, due) = self.change(address, BTreeMap::pop_first)?;
        due.send_replace(Some(Instant::now()));
        Some(address)
    }
}

impl Side {
    /// Gives an open place back.
    fn leave(&mut self, address: IpAddr) {
        self.open -= 1;
        if let Some(of) = self.of.get_mut(&address) {
            *of -= 1;
            if *of == 0 {
                self.of.remove(&address);
            }
        }
    }

    /// Closes one that waits for its client.
    fn make_room(&mut self, of: Option<IpAddr>) -> bool {
        let closed = self.idle.close_one(of);
        if let Some(address) = closed {
            self.leave(address);
        }
        closed.is_some()
    }
}

impl Places {
    /// `each` for one address, and `all` together, once for the addresses
    /// near this server and once for all others. As many may arrive.
    #[must_use]
    pub fn new(each: usize, all: usize) -> Self {
        Self {
            taken: Arc::default(),
            each,
            all,
            arriving: all,
        }
    }

    /// By the file descriptors that the process may open. Half of them are for
    /// open connections and an eighth for those that arrive, near and far
    /// together. The rest stays for everything else, WebSockets and the agents
    /// included.
    pub(super) fn of_process() -> Self {
        let files = most_files();
        let all = (files / 4).clamp(1, MOST);
        Self {
            arriving: ((files / 8).min(MOST) / 2).max(1),
            ..Self::new((all / 8).max(1), all)
        }
    }

    fn lock(&self) -> MutexGuard<'_, Taken> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The place of a connection that was just accepted. It always gets one,
    /// and another that arrives may lose its own.
    pub(super) fn arrive(&self, peer: IpAddr, trusted: &[IpAddr]) -> Place {
        let peer = peer.to_canonical();
        let near = peer.is_loopback() || trusted.iter().any(|t| t.to_canonical() == peer);
        let address = network(peer);
        let due = Arc::new(watch::Sender::new(Some(Instant::now() + FIRST_REQUEST)));
        let mut taken = self.lock();
        let number = taken.next();
        let side = taken.side(near);
        let full = side.arriving.all >= self.arriving;
        if full {
            side.arriving.close_one(None);
        }
        side.arriving.add(address, number, due.clone());
        taken.lost += u64::from(full);
        Place {
            places: self.clone(),
            near,
            address,
            due,
            state: Mutex::new(State::Arriving(number)),
        }
    }

    /// How many connections were closed since the last call, because there were
    /// too many.
    pub(super) fn lost(&self) -> u64 {
        std::mem::take(&mut self.lock().lost)
    }
}

impl Taken {
    fn next(&mut self) -> u64 {
        self.last += 1;
        self.last
    }

    fn side(&mut self, near: bool) -> &mut Side {
        if near { &mut self.near } else { &mut self.far }
    }
}

/// The place of one connection, until it is dropped.
pub(super) struct Place {
    places: Places,
    near: bool,
    address: IpAddr,
    due: Due,
    /// Changed only under the lock of the places.
    state: Mutex<State>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// No whole request has come yet.
    Arriving(u64),
    /// It is open and waits for the next request.
    Idle(u64),
    /// It is open and waits for the rest of a request.
    Reading(u64),
    /// It is open and the server works for it.
    Busy,
    /// It was closed to make room.
    Closed,
}

impl Place {
    /// The state, for somebody who holds the lock of the places.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether no whole request has come yet.
    pub(super) fn is_arriving(&self) -> bool {
        matches!(*self.state(), State::Arriving(_))
    }

    /// The head of a request has come. Takes an open place, where the
    /// connection has none yet. `false` where there is none, and the
    /// connection has to end.
    pub(super) fn open(&self) -> bool {
        let mut taken = self.places.lock();
        let mut state = self.state();
        let side = taken.side(self.near);
        let mut closed = 0;
        let has = match *state {
            State::Busy => true,
            State::Closed => false,
            State::Idle(number) | State::Reading(number) => side.idle.remove(self.address, number),
            State::Arriving(number) => {
                let came = side.arriving.remove(self.address, number);
                let mut make_room = |side: &mut Side, of| {
                    closed += 1;
                    side.make_room(of)
                };
                let of = side.of.get(&self.address).copied().unwrap_or(0);
                // One address makes room among its own first.
                let fits = came
                    && (self.near || of < self.places.each || make_room(side, Some(self.address)))
                    && (side.open < self.places.all || make_room(side, None));
                if fits {
                    side.open += 1;
                    *side.of.entry(self.address).or_default() += 1;
                }
                fits
            }
        };
        *state = if has { State::Busy } else { State::Closed };
        if has {
            self.due.send_replace(None);
        }
        taken.lost += closed;
        has
    }

    /// The server has answered and waits for the next request.
    pub(super) fn wait(&self) {
        let due = Some(Instant::now() + NEXT_REQUEST);
        self.make_idle(State::Idle, due);
    }

    /// The server waits for the rest of a request. How long is for the reader
    /// of the request to say.
    pub(super) fn read(&self) {
        self.make_idle(State::Reading, None);
    }

    /// The rest of a request has come, or nobody waits for it any more.
    pub(super) fn resume(&self) {
        let mut taken = self.places.lock();
        let mut state = self.state();
        // Where the answer was there first the server waits for the next
        // request, and that wait has to end.
        if let State::Reading(number) = *state
            && taken.side(self.near).idle.remove(self.address, number)
        {
            *state = State::Busy;
            self.due.send_replace(None);
        }
    }

    fn make_idle(&self, to: impl FnOnce(u64) -> State, due: Option<Instant>) {
        let mut taken = self.places.lock();
        let mut state = self.state();
        let number = taken.next();
        let idle = &mut taken.side(self.near).idle;
        let is_open = match *state {
            State::Busy => true,
            State::Reading(number) | State::Idle(number) => idle.remove(self.address, number),
            State::Arriving(_) | State::Closed => false,
        };
        if is_open {
            idle.add(self.address, number, self.due.clone());
            *state = to(number);
            self.due.send_replace(due);
        }
    }

    /// Completes when the client has let the server wait too long, or when the
    /// connection is closed to make room.
    pub(super) async fn overdue(&self) {
        let mut due = self.due.subscribe();
        loop {
            let at = *due.borrow_and_update();
            let passed = async {
                match at {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = passed => return,
                // The sender lives as long as this place.
                _ = due.changed() => {}
            }
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut taken = self.places.lock();
        let state = *self.state();
        let side = taken.side(self.near);
        match state {
            State::Arriving(number) => {
                side.arriving.remove(self.address, number);
            }
            State::Idle(number) | State::Reading(number) => {
                if side.idle.remove(self.address, number) {
                    side.leave(self.address);
                }
            }
            State::Busy => side.leave(self.address),
            State::Closed => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROXY: &str = "10.0.0.2";

    fn arrive(places: &Places, address: &str) -> Place {
        places.arrive(address.parse().unwrap(), &[PROXY.parse().unwrap()])
    }

    /// An open place for a request that the server works on, or none.
    fn take(places: &Places, address: &str) -> Option<Place> {
        let place = arrive(places, address);
        place.open().then_some(place)
    }

    async fn is_over(place: &Place) -> bool {
        let soon = tokio::time::timeout(Duration::ZERO, place.overdue());
        soon.await.is_ok()
    }

    #[test]
    fn strangers_take_no_place_of_others() {
        let places = Places::new(2, 3);
        let take = |address: &str| take(&places, address);
        let one = take("192.0.2.1").unwrap();
        // The same address, however it is written.
        let _two = take("::ffff:192.0.2.1").unwrap();
        assert!(take("192.0.2.1").is_none());
        // One /64 is one client.
        let six = take("2001:db8::1").unwrap();
        assert!(take("192.0.2.9").is_none(), "all places are taken");
        drop(one);
        let _other = take("2001:db8::ffff:0:0:2").unwrap();
        assert!(take("2001:db8::3").is_none());
        // A health check and a proxy get through all the same, and have a
        // cap of their own.
        let near = ["127.0.0.1", PROXY, "::1"].map(|a| take(a).unwrap());
        assert!(take("127.0.0.1").is_none());
        drop((near, six));
        assert!(take("192.0.2.9").is_some());
        assert_eq!(places.lock().far.of.len(), 2);
    }

    /// Whoever holds the most loses the oldest of theirs, and nobody else
    /// anything.
    #[tokio::test(start_paused = true)]
    async fn who_only_holds_connections_loses_them() {
        let places = Places::new(8, 8);
        let agent = arrive(&places, "192.0.2.1");
        let flood: Vec<_> = (0..100).map(|_| arrive(&places, "192.0.2.66")).collect();
        let near = arrive(&places, PROXY);
        assert!(!is_over(&agent).await && !is_over(&near).await);
        let mut over = Vec::new();
        for place in &flood {
            over.push(is_over(place).await);
        }
        assert_eq!(over.iter().filter(|over| !**over).count(), 7);
        assert!(over[..93].iter().all(|over| *over), "the oldest go first");
        assert_eq!(places.lost(), 93);
        // One that was closed cannot come back with a late request.
        assert!(!flood[0].open());
        assert!(agent.open());
        drop((agent, flood, near));
        let taken = places.lock();
        for side in [&taken.near, &taken.far] {
            assert_eq!((side.open, side.arriving.all, side.idle.all), (0, 0, 0));
            assert!(side.of.is_empty() && side.arriving.most.is_empty());
        }
    }

    /// With one connection for each address it is the one that waits longest.
    #[tokio::test(start_paused = true)]
    async fn many_addresses_push_out_the_oldest() {
        let places = Places::new(1, 4);
        let flood: Vec<_> = (0..10)
            .map(|n| arrive(&places, &format!("2001:db8:0:{n}::1")))
            .collect();
        let agent = arrive(&places, "192.0.2.1");
        for (n, place) in flood.iter().enumerate() {
            assert_eq!(is_over(place).await, n < 7, "{n}");
        }
        assert!(!is_over(&agent).await);
    }

    /// An open connection that waits for its client makes room, and one that
    /// the server works for does not.
    #[tokio::test(start_paused = true)]
    async fn an_idle_connection_makes_room() {
        let places = Places::new(2, 4);
        let busy = take(&places, "192.0.2.66").unwrap();
        let idle = take(&places, "192.0.2.66").unwrap();
        idle.wait();
        // The address is at its cap and makes room among its own.
        let more = take(&places, "192.0.2.66").unwrap();
        assert!(is_over(&idle).await && !idle.open());
        assert!(take(&places, "192.0.2.66").is_none());
        more.read();
        let others = ["192.0.2.1", "192.0.2.2"].map(|a| take(&places, a).unwrap());
        // All places are taken.
        let person = take(&places, "192.0.2.3").unwrap();
        assert!(is_over(&more).await && !is_over(&busy).await);
        drop((busy, idle, more, others, person));
        let taken = places.lock();
        assert_eq!((taken.far.open, taken.far.idle.all), (0, 0));
        assert!(taken.far.of.is_empty());
    }

    /// DL-429: the first request has 90 seconds and the next one 30.
    #[tokio::test(start_paused = true)]
    async fn a_first_request_has_ninety_seconds() {
        let places = Places::new(2, 4);
        let place = arrive(&places, "192.0.2.1");
        let began = Instant::now();
        place.overdue().await;
        assert_eq!(began.elapsed().as_secs(), 90);
        assert!(place.is_arriving() && place.open());
        let long = tokio::time::timeout(Duration::from_secs(3600), place.overdue());
        assert!(long.await.is_err(), "the server works for it");
        place.wait();
        let began = Instant::now();
        place.overdue().await;
        assert_eq!(began.elapsed().as_secs(), 30);

        // A late end of a request does not take its time limit away.
        let place = take(&places, "192.0.2.1").unwrap();
        place.read();
        place.wait();
        place.resume();
        let began = Instant::now();
        place.overdue().await;
        assert_eq!(began.elapsed().as_secs(), 30);
    }

    /// AGNT-01: an eighth of the files for those that arrive.
    #[test]
    fn the_files_of_the_process_are_shared_out() {
        let (places, files) = (Places::of_process(), most_files());
        assert!(2 * places.arriving <= (files / 8).clamp(2, MOST));
        assert!(places.all <= files / 4 && places.each <= places.all);
    }
}
