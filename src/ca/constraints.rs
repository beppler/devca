// Name and IP network constraint validation for certificate authorities.
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rcgen::CidrSubnet;
use x509_parser::extensions::{GeneralName, GeneralSubtree, NameConstraints, ParsedExtension};
use x509_parser::oid_registry::OID_X509_EXT_NAME_CONSTRAINTS;
use x509_parser::prelude::X509Certificate;

/// A CIDR network constraint, e.g. 10.0.0.0/8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    addr: IpAddr,
    prefix: u8,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParseNetworkError;

impl Network {
    /// Parses the network constraints given on the command line as CIDR
    /// blocks, masking off any host bits (like Go's net.ParseCIDR).
    pub fn parse(s: &str) -> Result<Network, ParseNetworkError> {
        let (addr, prefix) = s.split_once('/').ok_or(ParseNetworkError)?;
        let addr: IpAddr = addr.parse().map_err(|_| ParseNetworkError)?;
        let prefix: u8 = prefix.parse().map_err(|_| ParseNetworkError)?;
        let bits = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > bits {
            return Err(ParseNetworkError);
        }
        Ok(Network {
            addr: masked(addr, prefix),
            prefix,
        })
    }

    /// Reports whether ip is inside the network.
    pub fn contains(&self, ip: IpAddr) -> bool {
        masked(ip, self.prefix) == self.addr
    }

    /// The rcgen representation used to encode the constraint in a
    /// certificate.
    pub fn cidr_subnet(&self) -> CidrSubnet {
        CidrSubnet::from_addr_prefix(self.addr, self.prefix)
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

fn masked(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(addr) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(addr) & mask))
        }
        IpAddr::V6(addr) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(addr) & mask))
        }
    }
}

/// Returns every IPv4 and IPv6 range when domains are constrained but
/// networks are not, so that a domains-only authority cannot vouch for any IP
/// address.
pub(crate) fn excluded_networks(domains: &[String], networks: &[Network]) -> Vec<Network> {
    if !domains.is_empty() && networks.is_empty() {
        return vec![
            Network {
                addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix: 0,
            },
            Network {
                addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                prefix: 0,
            },
        ];
    }
    Vec::new()
}

/// Reports whether the given name constraints can be issued by the given
/// certificate authority: RFC 5280 requires that the permitted subtrees of a
/// subordinate authority are within the permitted subtrees of its parent and
/// outside its excluded subtrees. An authority without constraints accepts
/// anything.
pub(crate) fn validate_constraints(
    ca: &X509Certificate,
    domains: &[String],
    networks: &[Network],
) -> Result<(), String> {
    let (permitted_dns, permitted_ip, excluded_ip) = name_constraints(ca);

    for domain in domains {
        if !permitted_dns.is_empty() && !within_any_domain(&permitted_dns, domain) {
            return Err(format!(
                "domain {domain:?} is not permitted by the certificate authority"
            ));
        }
    }

    for network in networks {
        if !permitted_ip.is_empty() && !within_any_network(&permitted_ip, network) {
            return Err(format!(
                "network {network} is not permitted by the certificate authority"
            ));
        }
        for excluded in &excluded_ip {
            if networks_overlap(*network, *excluded) {
                return Err(format!(
                    "network {network} is excluded by the certificate authority"
                ));
            }
        }
    }

    Ok(())
}

/// The name constraints carried by a certificate, with IP subtrees decoded
/// into networks. DNS subtrees borrow from the certificate.
fn name_constraints<'a>(
    cert: &'a X509Certificate<'a>,
) -> (Vec<&'a str>, Vec<Network>, Vec<Network>) {
    let constraints = cert
        .get_extension_unique(&OID_X509_EXT_NAME_CONSTRAINTS)
        .ok()
        .flatten()
        .map(|ext| ext.parsed_extension());
    let Some(ParsedExtension::NameConstraints(NameConstraints {
        permitted_subtrees,
        excluded_subtrees,
    })) = constraints
    else {
        return (Vec::new(), Vec::new(), Vec::new());
    };

    let decode = |subtrees: &'a Option<Vec<GeneralSubtree<'a>>>| -> (Vec<&'a str>, Vec<Network>) {
        let mut dns = Vec::new();
        let mut ips = Vec::new();
        for subtree in subtrees.iter().flatten() {
            match &subtree.base {
                GeneralName::DNSName(name) => dns.push(*name),
                GeneralName::IPAddress(bytes) => {
                    if let Some(network) = decode_network(bytes) {
                        ips.push(network);
                    }
                }
                _ => {}
            }
        }
        (dns, ips)
    };
    let (permitted_dns, permitted_ip) = decode(permitted_subtrees);
    let (_, excluded_ip) = decode(excluded_subtrees);
    (permitted_dns, permitted_ip, excluded_ip)
}

/// Decodes a CIDR subnet as encoded in name constraints: the network address
/// followed by the mask, 8 bytes for IPv4 and 32 for IPv6.
pub(crate) fn decode_network(bytes: &[u8]) -> Option<Network> {
    match bytes {
        a if a.len() == 8 => {
            let addr = IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3]));
            let prefix = a[4..].iter().map(|b| b.count_ones()).sum::<u32>() as u8;
            let full_mask: u32 = a[4..].iter().fold(0, |acc, &b| (acc << 8) | b as u32);
            if full_mask != prefix_mask32(prefix) {
                return None;
            }
            Some(Network { addr, prefix })
        }
        a if a.len() == 32 => {
            let addr = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&a[..16]).ok()?));
            let prefix = a[16..].iter().map(|b| b.count_ones()).sum::<u32>() as u8;
            let full_mask: u128 = a[16..].iter().fold(0u128, |acc, &b| (acc << 8) | b as u128);
            if full_mask != prefix_mask128(prefix) {
                return None;
            }
            Some(Network { addr, prefix })
        }
        _ => None,
    }
}

fn prefix_mask32(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix > 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn prefix_mask128(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else if prefix > 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// Reports whether domain is within one of the permitted domains. A permitted
/// domain of "example.com" matches itself and any subdomain; one of
/// ".example.com" matches subdomains only.
pub(crate) fn within_any_domain(permitted: &[&str], domain: &str) -> bool {
    for constraint in permitted {
        if constraint.starts_with('.') {
            if domain.ends_with(constraint) {
                return true;
            }
            continue;
        }
        if domain == *constraint || domain.ends_with(&format!(".{constraint}")) {
            return true;
        }
    }
    false
}

/// Reports whether network is a subnet of one of the permitted networks.
fn within_any_network(permitted: &[Network], network: &Network) -> bool {
    permitted
        .iter()
        .any(|constraint| subnet_within(*network, *constraint))
}

/// Reports whether subnet is within network.
pub(crate) fn subnet_within(subnet: Network, network: Network) -> bool {
    network.contains(subnet.addr) && subnet.prefix >= network.prefix
}

/// Reports whether the two networks share any address. CIDR networks nest or
/// are disjoint, so it is enough to check that one contains the network
/// address of the other.
pub(crate) fn networks_overlap(a: Network, b: Network) -> bool {
    a.contains(b.addr) || b.contains(a.addr)
}

#[cfg(test)]
mod tests {
    use super::{Network, excluded_networks, networks_overlap, subnet_within, within_any_domain};

    fn parse(s: &str) -> Network {
        Network::parse(s).unwrap()
    }

    #[test]
    fn test_excluded_networks() {
        let tests: [(&str, &[&str], &[&str], &[&str]); 4] = [
            ("unconstrained", &[], &[], &[]),
            (
                "domains only",
                &["example.com"],
                &[],
                &["0.0.0.0/0", "::/0"],
            ),
            (
                "domains and networks",
                &["example.com"],
                &["10.0.0.0/8"],
                &[],
            ),
            ("networks only", &[], &["10.0.0.0/8"], &[]),
        ];
        for (name, domains, networks, want) in tests {
            let domains: Vec<String> = domains.iter().map(|s| s.to_string()).collect();
            let networks: Vec<Network> = networks.iter().map(|s| parse(s)).collect();
            let got = excluded_networks(&domains, &networks);
            let got: Vec<String> = got.iter().map(|n| n.to_string()).collect();
            assert_eq!(got, want, "excludedNetworks() for {name}");
        }
    }

    #[test]
    fn test_within_any_domain() {
        let permitted = ["example.com", ".internal.dev"];
        let tests = [
            ("example.com", true),
            ("www.example.com", true),
            ("wwwexample.com", false),
            ("internal.dev", false),
            ("www.internal.dev", true),
            ("example.org", false),
            ("", false),
        ];
        for (domain, want) in tests {
            assert_eq!(
                within_any_domain(&permitted, domain),
                want,
                "withinAnyDomain({domain:?})"
            );
        }
    }

    #[test]
    fn test_subnet_within() {
        let tests = [
            ("same", "10.0.0.0/8", "10.0.0.0/8", true),
            ("subnetwork", "10.1.0.0/16", "10.0.0.0/8", true),
            ("outside", "192.168.0.0/16", "10.0.0.0/8", false),
            ("smaller network", "10.0.0.0/16", "10.0.0.0/8", true),
            ("larger network", "10.0.0.0/8", "10.1.0.0/16", false),
            ("partial overlap", "10.0.0.0/15", "10.0.0.0/16", false),
            ("families differ", "10.0.0.0/8", "::/0", false),
            ("ipv6 subnetwork", "fd00::/16", "fd00::/8", true),
        ];
        for (name, subnet, network, want) in tests {
            assert_eq!(
                subnet_within(parse(subnet), parse(network)),
                want,
                "subnetWithin({subnet}, {network}) for {name}"
            );
        }
    }

    #[test]
    fn test_networks_overlap() {
        let tests = [
            ("disjoint", "10.0.0.0/8", "192.168.0.0/16", false),
            ("nested", "10.1.0.0/16", "10.0.0.0/8", true),
            ("reverse nested", "10.0.0.0/8", "10.1.0.0/16", true),
            ("equal", "10.0.0.0/8", "10.0.0.0/8", true),
            ("families differ", "10.0.0.0/8", "fd00::/8", false),
        ];
        for (name, a, b, want) in tests {
            assert_eq!(
                networks_overlap(parse(a), parse(b)),
                want,
                "networksOverlap({a}, {b}) for {name}"
            );
        }
    }

    #[test]
    fn test_parse_network() {
        let tests = [
            ("10.0.0.0/8", Some("10.0.0.0/8")),
            ("10.1.2.3/8", Some("10.0.0.0/8")),
            ("fd00::/8", Some("fd00::/8")),
            ("fd00:1::/16", Some("fd00::/16")),
            ("10.0.0.0/33", None),
            ("fd00::/129", None),
            ("10.0.0.0", None),
            ("not an ip/8", None),
            ("10.0.0.0/x", None),
        ];
        for (s, want) in tests {
            let got = Network::parse(s).map(|n| n.to_string());
            assert_eq!(got.ok().as_deref(), want, "ParseCIDR({s:?})");
        }
    }
}
