//! Addresses that a session may and may never reach (KINS-04).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A block of addresses. The bits behind the prefix are zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

const fn width(address: IpAddr) -> u8 {
    if address.is_ipv4() { 32 } else { 128 }
}

/// The address as 128 bits, with those of IPv4 on the left.
fn bits(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(a) => u128::from(u32::from(a)) << 96,
        IpAddr::V6(a) => u128::from(a),
    }
}

fn mask(prefix: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0)
}

impl Cidr {
    /// The block of an address and a prefix that is not too long for it.
    const fn of(network: IpAddr, prefix: u8) -> Self {
        Self { network, prefix }
    }

    /// The block with this one address.
    #[must_use]
    pub const fn single(address: IpAddr) -> Self {
        Self::of(address, width(address))
    }

    /// Reads `10.0.0.0/8`. Bits behind the prefix are refused, because the
    /// cluster would keep another text than the one that was compared.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = text.split_once('/')?;
        let network: IpAddr = address.parse().ok()?;
        let plain = !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit());
        let prefix = prefix
            .parse()
            .ok()
            .filter(|p| plain && *p <= width(network))?;
        (bits(network) & !mask(prefix) == 0).then_some(Self { network, prefix })
    }

    /// Whether every address of the other block is in this one.
    #[must_use]
    pub fn holds(&self, other: &Self) -> bool {
        self.network.is_ipv4() == other.network.is_ipv4()
            && self.prefix <= other.prefix
            && bits(other.network) & mask(self.prefix) == bits(self.network)
    }

    /// Whether an address is in both.
    #[must_use]
    pub fn meets(&self, other: &Self) -> bool {
        self.holds(other) || other.holds(self)
    }

    /// Whether it is every address of its family.
    #[must_use]
    pub const fn is_default_route(&self) -> bool {
        self.prefix == 0
    }

    /// Whether it is one address alone.
    #[must_use]
    pub const fn is_single(&self) -> bool {
        self.prefix == width(self.network)
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

const fn v4(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> Cidr {
    Cidr::of(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), prefix)
}

const EC2: u16 = 0xfd00;

/// Where clouds answer with credentials and facts of the host. No rule ever
/// opens one of them.
pub const METADATA: [Cidr; 5] = [
    v4(169, 254, 0, 0, 16),
    v4(168, 63, 129, 16, 32),
    v4(100, 100, 100, 200, 32),
    Cidr::of(
        IpAddr::V6(Ipv6Addr::new(EC2, 0xec2, 0, 0, 0, 0, 0, 0x254)),
        128,
    ),
    Cidr::of(
        IpAddr::V6(Ipv6Addr::new(EC2, 0xec2, 0, 0, 0, 0, 0, 0x23)),
        128,
    ),
];

/// The addresses that the network test tries, one or more for each family.
pub const METADATA_PROBES: [IpAddr; 5] = [
    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
    IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)),
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
    IpAddr::V6(Ipv6Addr::new(EC2, 0xec2, 0, 0, 0, 0, 0, 0x254)),
    IpAddr::V6(Ipv6Addr::new(EC2, 0xec2, 0, 0, 0, 0, 0, 0x23)),
];

/// What a default route of IPv4 leaves out.
pub const NOT_PUBLIC: [Cidr; 6] = [
    v4(10, 0, 0, 0, 8),
    v4(172, 16, 0, 0, 12),
    v4(192, 168, 0, 0, 16),
    v4(100, 64, 0, 0, 10),
    v4(169, 254, 0, 0, 16),
    v4(168, 63, 129, 16, 32),
];

/// The global addresses of IPv6, for which `::/0` stands. One plugin ignored
/// exceptions below `::/0`, so the rest is left out by the block itself.
pub const PUBLIC_V6: Cidr = Cidr::of(IpAddr::V6(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0)), 3);

/// The port of an NFS server.
pub const NFS_PORT: u16 = 2049;

/// The block of IPv4 as a translator of IPv6-only clusters shows it, in
/// `64:ff9b::/96`.
fn translated(block: &Cidr) -> Option<Cidr> {
    let IpAddr::V4(address) = block.network else {
        return None;
    };
    let whole = (0x0064_ff9b_u128 << 96) | u128::from(u32::from(address));
    Some(Cidr::of(IpAddr::V6(whole.into()), 96 + block.prefix))
}

/// Why `egress_destinations` cannot have this entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forbidden {
    /// It reaches an address with the metadata of a cloud.
    Metadata,
    /// It reaches a server with everybody's homes.
    StorageServer,
}

/// Judges one entry of `egress_destinations`. A default route is good,
/// because it is never written without its exceptions.
#[must_use]
pub fn forbidden(entry: &Cidr, storage_servers: &[IpAddr]) -> Option<Forbidden> {
    if entry.is_default_route() {
        return None;
    }
    let meets = |block: &Cidr| {
        entry.meets(block) || translated(block).is_some_and(|there| entry.meets(&there))
    };
    if METADATA.iter().any(meets) {
        return Some(Forbidden::Metadata);
    }
    let servers = storage_servers.iter().copied().map(Cidr::single);
    servers
        .into_iter()
        .any(|s| meets(&s))
        .then_some(Forbidden::StorageServer)
}

/// One `ipBlock` of [`super::names::POLICY_EGRESS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// The addresses that are open.
    pub cidr: Cidr,
    /// Those of them that are not, ascending and none twice.
    pub except: Vec<Cidr>,
}

/// What the policy opens for a list of `egress_destinations`, in the order of
/// the list.
#[must_use]
pub fn egress_blocks(
    destinations: &[Cidr],
    cluster: &[Cidr],
    storage_servers: &[IpAddr],
) -> Vec<Block> {
    let block = |entry: &Cidr| {
        if !entry.is_default_route() {
            return Block {
                cidr: *entry,
                except: Vec::new(),
            };
        }
        let (cidr, own): (Cidr, &[Cidr]) = if entry.network.is_ipv4() {
            (*entry, &NOT_PUBLIC)
        } else {
            (PUBLIC_V6, &[])
        };
        let servers = storage_servers.iter().copied().map(Cidr::single);
        let more = cluster.iter().copied().chain(servers);
        let mut except: Vec<Cidr> = own.to_vec();
        except.extend(more.filter(|c| cidr.holds(c)));
        except.sort_unstable();
        except.dedup();
        Block { cidr, except }
    };
    destinations.iter().map(block).collect()
}

/// The digest of the network policies for the sessions: SHA-256 over
/// the JSON of the list, by name, of objects with `name` and `spec` alone.
/// `spec` is what the API returned. The keys of every object are sorted.
#[must_use]
pub fn policy_digest(policies: &[(String, serde_json::Value)]) -> String {
    let mut list: Vec<_> = policies.iter().collect();
    list.sort_by(|a, b| a.0.cmp(&b.0));
    let list = list
        .into_iter()
        .map(|(name, spec)| serde_json::json!({ "name": name, "spec": spec }));
    let mut text = String::new();
    canonical(&serde_json::Value::Array(list.collect()), &mut text);
    let mut out = String::from("sha256:");
    for byte in Sha256::digest(text) {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Compact JSON, its keys in order. The order of the map of
/// `serde_json` depends on a feature that any crate can turn on.
fn canonical(value: &serde_json::Value, out: &mut String) {
    use serde_json::Value::{Array, Object};
    match value {
        Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical(item, out);
            }
            out.push(']');
        }
        Object(members) => {
            let mut keys: Vec<_> = members.keys().collect();
            keys.sort_unstable();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let _ = write!(out, "{}:", serde_json::Value::from(key.as_str()));
                canonical(&members[key], out);
            }
            out.push('}');
        }
        other => {
            let _ = write!(out, "{other}");
        }
    }
}

impl Serialize for Cidr {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::parse(&text).ok_or_else(|| serde::de::Error::custom("no block of addresses"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cidr(text: &str) -> Cidr {
        Cidr::parse(text).unwrap_or_else(|| panic!("{text}"))
    }

    #[test]
    fn a_block_is_read_in_one_form() {
        for good in [
            "10.0.0.0/8",
            "0.0.0.0/0",
            "::/0",
            "192.0.2.7/32",
            "2001:db8::/32",
        ] {
            assert_eq!(cidr(good).to_string(), good);
        }
        for bad in [
            "",
            "10.0.0.0",
            "10.0.0.1/8",
            "10.0.0.0/33",
            "::/129",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "example.com/8",
            "2001:db8::1/32",
            "10.0.0.0/8/8",
        ] {
            assert_eq!(Cidr::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn blocks_meet_within_their_family() {
        assert!(cidr("10.0.0.0/8").holds(&cidr("10.1.0.0/16")));
        assert!(!cidr("10.1.0.0/16").holds(&cidr("10.0.0.0/8")));
        assert!(cidr("10.1.0.0/16").meets(&cidr("10.0.0.0/8")));
        assert!(!cidr("10.0.0.0/8").meets(&cidr("11.0.0.0/8")));
        assert!(!cidr("0.0.0.0/0").meets(&cidr("::/0")));
        assert!(cidr("::/0").holds(&cidr("fd00:ec2::254/128")));
    }

    /// NT-DEPL-02b and NT-DEPL-02c, the part of the file.
    #[test]
    fn an_entry_that_reaches_metadata_or_the_homes_is_forbidden() {
        let servers = ["10.20.0.5".parse().unwrap(), "2001:db8::5".parse().unwrap()];
        for metadata in [
            "169.254.169.254/32",
            "169.254.0.0/16",
            "168.0.0.0/5",
            "100.100.0.0/16",
            "168.63.129.16/32",
            "fd00::/8",
            "fd00:ec2::23/128",
            "::/1",
            // 169.254.169.254 through a translator.
            "64:ff9b::a9fe:a9fe/128",
            "64:ff9b::/96",
        ] {
            assert_eq!(
                forbidden(&cidr(metadata), &servers),
                Some(Forbidden::Metadata),
                "{metadata}"
            );
        }
        for storage in [
            "10.20.0.0/16",
            "10.20.0.5/32",
            "2001:db8::/32",
            "64:ff9b::a14:5/128",
        ] {
            assert_eq!(
                forbidden(&cidr(storage), &servers),
                Some(Forbidden::StorageServer),
                "{storage}"
            );
            assert_eq!(forbidden(&cidr(storage), &[]), None, "{storage}");
        }
        for good in ["0.0.0.0/0", "::/0", "198.51.100.0/24", "2001:db9::/32"] {
            assert_eq!(forbidden(&cidr(good), &servers), None, "{good}");
        }
    }

    #[test]
    fn a_default_route_leaves_out_what_is_not_public() {
        let cluster = [
            cidr("203.0.113.0/24"),
            cidr("2001:db8:1::/48"),
            cidr("10.0.0.0/8"),
        ];
        let servers = ["198.51.100.9".parse().unwrap(), "fd00::9".parse().unwrap()];
        let blocks = egress_blocks(
            &[cidr("0.0.0.0/0"), cidr("::/0"), cidr("10.9.0.0/16")],
            &cluster,
            &servers,
        );
        let texts = |b: &Block| {
            let except: Vec<_> = b.except.iter().map(Cidr::to_string).collect();
            (b.cidr.to_string(), except.join(" "))
        };
        assert_eq!(
            texts(&blocks[0]),
            (
                "0.0.0.0/0".into(),
                "10.0.0.0/8 100.64.0.0/10 168.63.129.16/32 169.254.0.0/16 172.16.0.0/12 \
                 192.168.0.0/16 198.51.100.9/32 203.0.113.0/24"
                    .into()
            )
        );
        assert_eq!(
            texts(&blocks[1]),
            ("2000::/3".into(), "2001:db8:1::/48".into())
        );
        assert_eq!(texts(&blocks[2]), ("10.9.0.0/16".into(), String::new()));
        // No block with its exceptions opens an address with metadata.
        for block in &blocks {
            for metadata in &METADATA {
                let open =
                    block.cidr.meets(metadata) && !block.except.iter().any(|e| e.holds(metadata));
                assert!(!open, "{block:?} {metadata}");
            }
        }
    }

    #[test]
    fn the_probes_cover_every_range_of_metadata() {
        for range in &METADATA {
            let covered = |a: &IpAddr| range.holds(&Cidr::single(*a));
            assert!(METADATA_PROBES.iter().any(covered), "{range}");
        }
    }

    #[test]
    fn the_digest_of_the_policies_has_one_order() {
        let a = ("a".to_owned(), json!({"podSelector": {}, "egress": []}));
        let b = ("b".to_owned(), json!({"x": 1}));
        let digest = policy_digest(&[b.clone(), a.clone()]);
        assert_eq!(digest, policy_digest(&[a.clone(), b]));
        assert_ne!(digest, policy_digest(&[a]));
        // echo -n '[{"name":"a","spec":{"b":[1,"é"],"c":null}}]' | sha256sum
        assert_eq!(
            policy_digest(&[("a".into(), json!({"c": null, "b": [1, "é"]}))]),
            "sha256:95b17d5a901556606ced460e1666ef57398328760fc2fcfb75891d9e33e08c3c"
        );
    }
}
