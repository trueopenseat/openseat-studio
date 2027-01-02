//! What a pod knows about its own network: its addresses and its resolvers.

use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The addresses of this pod, without those that only the pod itself reaches.
///
/// They come from the kernel. The way to the outside would not do: a pod can
/// have an address of a family in which it has no route yet.
pub(super) fn own() -> io::Result<Vec<IpAddr>> {
    let v4 = std::fs::read_to_string("/proc/net/fib_trie")?;
    // A kernel without IPv6 has no such file.
    let v6 = std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default();
    let all: BTreeSet<IpAddr> = of_fib_trie(&v4).chain(of_if_inet6(&v6)).collect();
    Ok(all.into_iter().collect())
}

/// The leaves that the kernel marks as its own: an address, and in a line
/// below it `/32 host LOCAL`.
fn of_fib_trie(text: &str) -> impl Iterator<Item = IpAddr> {
    let mut last = None;
    text.lines().filter_map(move |line| {
        let line = line.trim();
        if let Some(address) = line.strip_prefix("|-- ") {
            last = address.parse::<Ipv4Addr>().ok();
        }
        let own = last.filter(|_| line == "/32 host LOCAL")?;
        (!own.is_loopback() && !own.is_link_local()).then_some(IpAddr::V4(own))
    })
}

/// The addresses of the scope "global", which is `00`. The first field is
/// the address without colons, the fourth the scope.
fn of_if_inet6(text: &str) -> impl Iterator<Item = IpAddr> {
    text.lines().filter_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let bits = u128::from_str_radix(fields.first()?, 16).ok()?;
        (fields.get(3) == Some(&"00")).then(|| IpAddr::V6(Ipv6Addr::from(bits)))
    })
}

/// The resolvers that `/etc/resolv.conf` names.
pub(super) fn resolvers(text: &str) -> Vec<IpAddr> {
    let named = text.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        (words.next()? == "nameserver").then(|| words.next()?.parse().ok())?
    });
    named.collect()
}

/// The name of the API in the cluster, below the domain that the kubelet
/// wrote into the same file. The resolver of the cluster knows it without
/// asking anybody else.
pub(super) fn api_name(text: &str) -> String {
    let mut words = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("search "))
        .flat_map(str::split_whitespace);
    let domain = words.find(|w| w.starts_with("svc."));
    let domain = domain.unwrap_or("svc.cluster.local").trim_end_matches('.');
    format!("kubernetes.default.{domain}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESOLV: &str = "search x.svc.example.test svc.example.test example.test\n\
                          nameserver 10.43.0.10\nnameserver fd43::a\n# nameserver 1.1.1.1\n\
                          nameserver nonsense\noptions ndots:5\n";

    #[test]
    fn the_own_addresses_are_those_of_both_families() {
        let trie = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\n\
                    Local:\n     |-- 10.42.0.0\n        /24 link UNICAST\n     |-- 10.42.0.9\n\
                    \x20       /32 host LOCAL\n     |-- 10.42.0.255\n        /32 link BROADCAST\n\
                    \x20    |-- 127.0.0.1\n        /32 host LOCAL\n";
        let v4: Vec<_> = of_fib_trie(trie).collect();
        assert_eq!(v4, ["10.42.0.9".parse::<IpAddr>().unwrap()]);
        let inet6 = "00000000000000000000000000000001 01 80 10 80       lo\n\
                     fe800000000000000000000000000001 02 40 20 80     eth0\n\
                     fd420000000000000000000000000009 02 40 00 80     eth0\n";
        let v6: Vec<_> = of_if_inet6(inet6).collect();
        assert_eq!(v6, ["fd42::9".parse::<IpAddr>().unwrap()]);
        // Whatever this computer has, its files can be read.
        assert!(own().unwrap().iter().all(|a| !a.is_loopback()));
    }

    #[test]
    fn the_resolvers_and_the_domain_come_from_one_file() {
        let wanted: [IpAddr; 2] = ["10.43.0.10".parse().unwrap(), "fd43::a".parse().unwrap()];
        assert_eq!(resolvers(RESOLV), wanted);
        assert_eq!(api_name(RESOLV), "kubernetes.default.svc.example.test");
        assert_eq!(api_name(""), "kubernetes.default.svc.cluster.local");
    }
}
