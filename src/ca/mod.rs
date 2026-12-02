// Certificate authority creation and issuance of subordinate authorities.
pub mod constraints;
pub mod filename;
pub mod hostname;
pub mod issue;

pub use constraints::Network;
pub use issue::{issue_code_signing, issue_server};

use rcgen::{
    BasicConstraints, CertificateParams, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints, SerialNumber,
};
use rustls_pki_types::CertificateDer;
use time::{Duration, OffsetDateTime};
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::parse_x509_certificate;
use {rcgen, x509_parser};

/// Elliptic curve for keys and signatures (p256, p384 or p521).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    /// Returns the curve with the given name, case insensitive.
    pub fn parse(name: &str) -> Result<Curve, String> {
        match name.to_ascii_lowercase().as_str() {
            "p256" => Ok(Curve::P256),
            "p384" => Ok(Curve::P384),
            "p521" => Ok(Curve::P521),
            _ => Err(format!("unsupported curve: {name}")),
        }
    }

    fn signature_algorithm(self) -> &'static rcgen::SignatureAlgorithm {
        match self {
            Curve::P256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            Curve::P384 => &rcgen::PKCS_ECDSA_P384_SHA384,
            Curve::P521 => &rcgen::PKCS_ECDSA_P521_SHA512,
        }
    }
}

/// A certificate issued by one of the issue functions, with the metadata the
/// command line needs to name the output files.
#[derive(Debug)]
pub struct IssuedCertificate {
    pub cert: rcgen::Certificate,
    pub key: KeyPair,
    /// Serial number; issued certificates use the issue timestamp.
    pub serial: u64,
    pub common_name: String,
}

/// A certificate authority loaded from PEM files: the parsed certificate plus
/// its private key.
pub struct Authority<'a> {
    pub cert: X509Certificate<'a>,
    der: &'a [u8],
    key: KeyPair,
}

impl<'a> Authority<'a> {
    pub fn parse(der: &'a [u8], key: KeyPair) -> Result<Authority<'a>, String> {
        let (_, cert) =
            parse_x509_certificate(der).map_err(|e| format!("parse certificate: {e}"))?;
        Ok(Authority { cert, der, key })
    }

    /// The rcgen issuer for certificates signed by this authority.
    fn issuer(&self) -> Result<Issuer<'static, KeyPair>, String> {
        Issuer::from_ca_cert_der(&CertificateDer::from(self.der.to_vec()), self.clone_key()?)
            .map_err(|e| format!("create issuer: {e}"))
    }

    fn clone_key(&self) -> Result<KeyPair, String> {
        KeyPair::try_from(self.key.serialize_der()).map_err(|e| format!("parse private key: {e}"))
    }
}

/// Root authority validity: longer than subordinate authorities and leaf
/// certificates (10 years).
const ROOT_AUTHORITY_VALIDITY_DAYS: i64 = 10 * 365;
/// Subordinate authority validity: longer than leaf certificates, shorter
/// than the root authority (5 years).
const AUTHORITY_VALIDITY_DAYS: i64 = 5 * 365;

/// Creates a self-signed certificate authority with the given name and name
/// constraints.
pub fn new_certificate_authority(
    authority_name: &str,
    curve: Curve,
    domains: &[String],
    networks: &[Network],
) -> Result<IssuedCertificate, String> {
    let key = KeyPair::generate_for(curve.signature_algorithm())
        .map_err(|e| format!("create CA private key: {e}"))?;
    let params = authority_params(
        authority_name,
        domains,
        networks,
        1,
        ROOT_AUTHORITY_VALIDITY_DAYS,
        &[1],
    );
    let cert = params
        .self_signed(&key)
        .map_err(|e| format!("create CA certificate: {e}"))?;
    Ok(IssuedCertificate {
        cert,
        key,
        serial: 1,
        common_name: authority_name.to_string(),
    })
}

/// Issues a subordinate certificate authority with the given name and name
/// constraints, signed by the given certificate authority. The subordinate
/// authority can issue certificates but not other authorities, and its
/// constraints must be within the ones of the signing authority.
pub fn issue_certificate_authority(
    ca: &Authority,
    authority_name: &str,
    domains: &[String],
    networks: &[Network],
) -> Result<IssuedCertificate, String> {
    let authority_name = authority_name.trim();
    if authority_name.is_empty() {
        return Err("authority name should be provided".to_string());
    }

    let bc = basic_constraints(&ca.cert);
    if !bc.0 {
        return Err("signer certificate is not a certificate authority".to_string());
    }
    if bc.1 == Some(0) {
        return Err("certificate authority cannot issue other certificate authorities".to_string());
    }

    constraints::validate_constraints(&ca.cert, domains, networks)?;

    let params = authority_params(
        authority_name,
        domains,
        networks,
        0,
        AUTHORITY_VALIDITY_DAYS,
        &[],
    );
    issue::sign(
        ca,
        params,
        authority_name,
        Duration::days(AUTHORITY_VALIDITY_DAYS),
    )
}

// The basic constraints of the certificate as (is_ca, path_len); a missing
// extension means it is not a certificate authority.
fn basic_constraints(cert: &X509Certificate) -> (bool, Option<u32>) {
    cert.basic_constraints()
        .ok()
        .flatten()
        .map(|ext| (ext.value.ca, ext.value.path_len_constraint))
        .unwrap_or((false, None))
}

fn authority_params(
    common_name: &str,
    domains: &[String],
    networks: &[Network],
    max_path_len: u32,
    validity_days: i64,
    serial: &[u8],
) -> CertificateParams {
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    params.not_before = now;
    params.not_after = now + Duration::days(validity_days);
    params.serial_number = Some(SerialNumber::from_slice(if serial.is_empty() {
        &[1]
    } else {
        serial
    }));
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(max_path_len as u8));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.use_authority_key_identifier_extension = true;

    let mut permitted: Vec<GeneralSubtree> = domains
        .iter()
        .map(|d| GeneralSubtree::DnsName(d.clone()))
        .collect();
    permitted.extend(
        networks
            .iter()
            .map(|n| GeneralSubtree::IpAddress(n.cidr_subnet())),
    );
    let excluded: Vec<GeneralSubtree> = constraints::excluded_networks(domains, networks)
        .iter()
        .map(|n| GeneralSubtree::IpAddress(n.cidr_subnet()))
        .collect();
    params.name_constraints = Some(NameConstraints {
        permitted_subtrees: permitted,
        excluded_subtrees: excluded,
    });
    params
}

#[cfg(test)]
mod tests {
    use super::constraints::{Network, decode_network, subnet_within, within_any_domain};
    use super::*;
    use x509_parser::extensions::{GeneralName, ParsedExtension};
    use x509_parser::oid_registry::{OID_X509_EXT_NAME_CONSTRAINTS, OID_X509_EXT_SUBJECT_ALT_NAME};

    fn common_name(cert: &X509Certificate) -> String {
        cert.subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .unwrap_or_default()
            .to_string()
    }

    fn key_usage<'a>(cert: &'a X509Certificate<'a>) -> &'a x509_parser::extensions::KeyUsage {
        let ext = cert
            .get_extension_unique(&x509_parser::oid_registry::OID_X509_EXT_KEY_USAGE)
            .unwrap()
            .expect("no key usage");
        match ext.parsed_extension() {
            ParsedExtension::KeyUsage(ku) => ku,
            _ => panic!("no key usage"),
        }
    }

    fn permitted_dns(cert: &X509Certificate) -> Vec<String> {
        let ext = cert
            .get_extension_unique(&OID_X509_EXT_NAME_CONSTRAINTS)
            .unwrap()
            .unwrap();
        let ParsedExtension::NameConstraints(nc) = ext.parsed_extension() else {
            panic!("no name constraints")
        };
        nc.permitted_subtrees
            .iter()
            .flatten()
            .filter_map(|s| match &s.base {
                GeneralName::DNSName(d) => Some(d.to_string()),
                _ => None,
            })
            .collect()
    }

    // The permitted and excluded IP ranges of a certificate, as strings.
    fn ip_constraints(cert: &X509Certificate) -> (Vec<String>, Vec<String>) {
        let ext = cert
            .get_extension_unique(&OID_X509_EXT_NAME_CONSTRAINTS)
            .unwrap()
            .unwrap();
        let ParsedExtension::NameConstraints(nc) = ext.parsed_extension() else {
            panic!("no name constraints")
        };
        let collect =
            |subtrees: &Option<Vec<x509_parser::extensions::GeneralSubtree>>| -> Vec<String> {
                subtrees
                    .iter()
                    .flatten()
                    .filter_map(|s| match &s.base {
                        GeneralName::IPAddress(bytes) => {
                            decode_network(bytes).map(|n| n.to_string())
                        }
                        _ => None,
                    })
                    .collect()
            };
        (
            collect(&nc.permitted_subtrees),
            collect(&nc.excluded_subtrees),
        )
    }

    // Mirrors the Go tests' newTestCA: a P-384 authority with the given
    // constraints. Returns the DER and key so the borrow in Authority::parse
    // can outlive the helper.
    fn test_ca(domains: &[&str], networks: &[&str]) -> (Vec<u8>, KeyPair) {
        let domains: Vec<String> = domains.iter().map(|s| s.to_string()).collect();
        let networks: Vec<Network> = networks
            .iter()
            .map(|s| Network::parse(s).unwrap())
            .collect();
        let issued =
            new_certificate_authority("Test CA", Curve::P384, &domains, &networks).unwrap();
        let der = issued.cert.der().to_vec();
        (der, issued.key)
    }

    // Signs a certificate and verifies the signature against the issuer.
    fn verify_signed_by(cert_der: &[u8], issuer_der: &[u8]) {
        let (_, cert) = parse_x509_certificate(cert_der).unwrap();
        let (_, issuer) = parse_x509_certificate(issuer_der).unwrap();
        cert.verify_signature(Some(issuer.public_key())).unwrap();
    }

    #[test]
    fn test_new_certificate_authority() {
        let issued = new_certificate_authority("Test CA", Curve::P384, &[], &[]).unwrap();
        let der = issued.cert.der().to_vec();
        let (_, cert) = parse_x509_certificate(&der).unwrap();

        assert_eq!(common_name(&cert), "Test CA");
        let bc = basic_constraints(&cert);
        assert!(bc.0);
        assert_eq!(bc.1, Some(1));

        let ku = key_usage(&cert);
        assert!(ku.key_cert_sign());
        assert!(ku.crl_sign());

        let validity =
            cert.validity().not_after.timestamp() - cert.validity().not_before.timestamp();
        assert_eq!(validity, 10 * 365 * 24 * 3600);

        verify_signed_by(&der, &der); // self-signed
        assert_eq!(
            issued.key.public_key_raw(),
            cert.tbs_certificate.subject_pki.subject_public_key.data
        );

        // Unconstrained CA has no name constraints.
        assert!(
            cert.get_extension_unique(&OID_X509_EXT_NAME_CONSTRAINTS)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn test_new_certificate_authority_domains_only_excludes_all_ips() {
        let issued =
            new_certificate_authority("Test CA", Curve::P384, &["example.com".to_string()], &[])
                .unwrap();
        let der = issued.cert.der().to_vec();
        let (_, cert) = parse_x509_certificate(&der).unwrap();

        assert_eq!(permitted_dns(&cert), ["example.com"]);
        let (permitted_ips, excluded_ips) = ip_constraints(&cert);
        assert!(permitted_ips.is_empty());
        assert_eq!(excluded_ips, ["0.0.0.0/0", "::/0"]);
    }

    #[test]
    fn test_new_certificate_authority_domains_and_networks() {
        let issued = new_certificate_authority(
            "Test CA",
            Curve::P384,
            &["example.com".to_string(), "test".to_string()],
            &[
                Network::parse("192.168.0.0/16").unwrap(),
                Network::parse("fd00::/8").unwrap(),
            ],
        )
        .unwrap();
        let der = issued.cert.der().to_vec();
        let (_, cert) = parse_x509_certificate(&der).unwrap();

        assert_eq!(permitted_dns(&cert), ["example.com", "test"]);
        let (permitted_ips, excluded_ips) = ip_constraints(&cert);
        assert_eq!(permitted_ips, ["192.168.0.0/16", "fd00::/8"]);
        assert!(excluded_ips.is_empty());
    }

    #[test]
    fn test_new_certificate_authority_networks_only() {
        let issued = new_certificate_authority(
            "Test CA",
            Curve::P384,
            &[],
            &[Network::parse("10.0.0.0/8").unwrap()],
        )
        .unwrap();
        let der = issued.cert.der().to_vec();
        let (_, cert) = parse_x509_certificate(&der).unwrap();

        let (permitted_ips, excluded_ips) = ip_constraints(&cert);
        assert_eq!(permitted_ips, ["10.0.0.0/8"]);
        assert!(excluded_ips.is_empty());
    }

    #[test]
    fn test_new_certificate_authority_uses_curve() {
        // SPKI algorithm OIDs of the named curves.
        let oids = [
            (Curve::P256, "1.2.840.10045.3.1.7"),
            (Curve::P384, "1.3.132.0.34"),
            (Curve::P521, "1.3.132.0.35"),
        ];
        for (curve, oid) in oids {
            let issued = new_certificate_authority("Test CA", curve, &[], &[]).unwrap();
            let der = issued.cert.der().to_vec();
            let (_, cert) = parse_x509_certificate(&der).unwrap();
            assert_eq!(
                issued.key.algorithm(),
                curve.signature_algorithm(),
                "curve {curve:?}"
            );
            let params = cert
                .tbs_certificate
                .subject_pki
                .algorithm
                .parameters
                .as_ref()
                .unwrap();
            assert_eq!(
                params.as_oid().unwrap().to_id_string(),
                oid,
                "curve {curve:?} public key algorithm"
            );
        }
    }

    #[test]
    fn test_parse_curve() {
        for (name, want) in [
            ("p256", Curve::P256),
            ("p384", Curve::P384),
            ("P384", Curve::P384),
            ("p521", Curve::P521),
        ] {
            assert_eq!(Curve::parse(name).unwrap(), want, "ParseCurve({name:?})");
        }
    }

    #[test]
    fn test_parse_curve_rejects_unknown() {
        for name in ["", "p224", "ed25519"] {
            assert!(
                Curve::parse(name).is_err(),
                "ParseCurve({name:?}) want error"
            );
        }
    }

    #[test]
    fn test_issue_certificate_authority() {
        let (ca_der, ca_key) = test_ca(&[], &[]);
        let ca = Authority::parse(&ca_der, ca_key).unwrap();

        let issued = issue_certificate_authority(&ca, " Team CA ", &[], &[]).unwrap();
        let der = issued.cert.der().to_vec();
        let (_, cert) = parse_x509_certificate(&der).unwrap();

        assert_eq!(common_name(&cert), "Team CA");
        let bc = basic_constraints(&cert);
        assert!(bc.0);
        assert_eq!(bc.1, Some(0));
        let ku = key_usage(&cert);
        assert!(ku.key_cert_sign());
        assert!(ku.crl_sign());

        let validity =
            cert.validity().not_after.timestamp() - cert.validity().not_before.timestamp();
        assert_eq!(validity, 5 * 365 * 24 * 3600);
        assert!(
            cert.get_extension_unique(&OID_X509_EXT_NAME_CONSTRAINTS)
                .unwrap()
                .is_none()
        );

        verify_signed_by(&der, &ca_der);
        assert_eq!(
            issued.key.public_key_raw(),
            cert.tbs_certificate.subject_pki.subject_public_key.data
        );
        assert_eq!(issued.key.algorithm(), ca.key.algorithm());

        // A server certificate issued by the subordinate authority must be
        // signed by it.
        let sub = Authority::parse(&der, issued.key).unwrap();
        let server = issue_server(&sub, &["www.example.com".to_string()], &[]).unwrap();
        verify_signed_by(&server.cert.der(), &der);
    }

    #[test]
    fn test_issue_certificate_authority_with_constraints() {
        let (ca_der, ca_key) = test_ca(&["example.com"], &["10.0.0.0/8", "fd00::/8"]);
        let ca = Authority::parse(&ca_der, ca_key).unwrap();

        let issued = issue_certificate_authority(
            &ca,
            "Team Example CA",
            &["team.example.com".to_string()],
            &[Network::parse("10.1.0.0/16").unwrap()],
        )
        .unwrap();
        let der = issued.cert.der().to_vec();
        let (_, cert) = parse_x509_certificate(&der).unwrap();

        assert_eq!(permitted_dns(&cert), ["team.example.com"]);
        let (permitted_ips, excluded_ips) = ip_constraints(&cert);
        assert_eq!(permitted_ips, ["10.1.0.0/16"]);
        assert!(excluded_ips.is_empty());

        // The permitted subtrees are within the ones of the parent. The
        // encoded constraints are enforced by real verifiers (see the rcgen
        // probe); the validation side is covered by validate_constraints.
        assert!(within_any_domain(&["example.com"], "team.example.com"));
        assert!(!within_any_domain(&["example.com"], "other.com"));
        assert!(subnet_within(
            Network::parse("10.1.0.0/16").unwrap(),
            Network::parse("10.0.0.0/8").unwrap()
        ));
    }

    #[test]
    fn test_issue_certificate_authority_domains_only_excludes_ips() {
        let (ca_der, ca_key) = test_ca(&[], &[]);
        let ca = Authority::parse(&ca_der, ca_key).unwrap();

        let issued =
            issue_certificate_authority(&ca, "Team CA", &["team.example.com".to_string()], &[])
                .unwrap();
        let der = issued.cert.der().to_vec();
        let (_, cert) = parse_x509_certificate(&der).unwrap();

        let (permitted_ips, excluded_ips) = ip_constraints(&cert);
        assert!(permitted_ips.is_empty());
        assert_eq!(excluded_ips, ["0.0.0.0/0", "::/0"]);
    }

    #[test]
    fn test_issue_certificate_authority_outside_parent_constraints() {
        let (ca_der, ca_key) = test_ca(&["example.com"], &["10.0.0.0/8"]);
        let ca = Authority::parse(&ca_der, ca_key).unwrap();

        let err = issue_certificate_authority(&ca, "Team CA", &["other.com".to_string()], &[])
            .unwrap_err();
        assert!(
            err.contains("other.com"),
            "domain outside constraints: {err}"
        );

        let err = issue_certificate_authority(
            &ca,
            "Team CA",
            &[],
            &[Network::parse("192.168.0.0/16").unwrap()],
        )
        .unwrap_err();
        assert!(
            err.contains("192.168.0.0/16"),
            "network outside constraints: {err}"
        );

        // A domains-only authority excludes every IP range.
        let (domains_only_der, domains_only_key) = test_ca(&["example.com"], &[]);
        let domains_only = Authority::parse(&domains_only_der, domains_only_key).unwrap();
        let err = issue_certificate_authority(
            &domains_only,
            "Team CA",
            &[],
            &[Network::parse("10.1.0.0/16").unwrap()],
        )
        .unwrap_err();
        assert!(
            err.contains("excluded"),
            "network excluded by the authority: {err}"
        );
    }

    #[test]
    fn test_issue_certificate_authority_missing_name() {
        let (ca_der, ca_key) = test_ca(&[], &[]);
        let ca = Authority::parse(&ca_der, ca_key).unwrap();

        for name in ["", "   "] {
            assert!(
                issue_certificate_authority(&ca, name, &[], &[]).is_err(),
                "name {name:?}: want error"
            );
        }
    }

    #[test]
    fn test_issue_certificate_authority_non_ca_parent() {
        let (ca_der, ca_key) = test_ca(&[], &[]);
        let ca = Authority::parse(&ca_der, ca_key).unwrap();

        let server = issue_server(&ca, &["example.com".to_string()], &[]).unwrap();
        let server_der = server.cert.der().to_vec();
        let server = Authority::parse(&server_der, server.key).unwrap();
        let err = issue_certificate_authority(&server, "Team CA", &[], &[]).unwrap_err();
        assert!(err.contains("not a certificate authority"), "{err}");
    }

    #[test]
    fn test_issue_certificate_authority_from_subordinate() {
        let (ca_der, ca_key) = test_ca(&[], &[]);
        let ca = Authority::parse(&ca_der, ca_key).unwrap();

        let sub = issue_certificate_authority(&ca, "Team CA", &[], &[]).unwrap();
        let sub_der = sub.cert.der().to_vec();
        let sub = Authority::parse(&sub_der, sub.key).unwrap();

        let err = issue_certificate_authority(&sub, "Other CA", &[], &[]).unwrap_err();
        assert!(
            err.contains("cannot issue other certificate authorities"),
            "{err}"
        );
    }

    #[test]
    fn test_issue_certificate_authority_ca_expires_first() {
        let (ca_der, ca_key) = short_lived_ca();
        let ca = Authority::parse(&ca_der, ca_key).unwrap();

        let err = issue_certificate_authority(&ca, "Team CA", &[], &[]).unwrap_err();
        assert!(err.contains("expired"), "{err}");
    }

    // A CA certificate valid for one year, signed with its own key.
    fn short_lived_ca() -> (Vec<u8>, KeyPair) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Short-lived CA");
        params.not_before = OffsetDateTime::now_utc();
        params.not_after = OffsetDateTime::now_utc() + Duration::days(365);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let cert = params.self_signed(&key).unwrap();
        (cert.der().to_vec(), key)
    }
}
