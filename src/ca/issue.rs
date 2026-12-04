// Issuance of leaf certificates: server and code signing.
use std::net::IpAddr;

use rcgen::{
    CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
    SerialNumber,
};
use time::{Duration, OffsetDateTime};

use super::hostname::normalize_host_name;
use super::{Authority, IssuedCertificate};

/// Server certificate validity (2 years).
const SERVER_VALIDITY_DAYS: i64 = 2 * 365;
/// Code signing certificate validity (2 years).
const CODE_SIGNING_VALIDITY_DAYS: i64 = 2 * 365;

/// Issues a server certificate for the given host names and IP addresses,
/// signed by the given certificate authority.
pub fn issue_server(
    ca: &Authority,
    host_names: &[String],
    ips: &[IpAddr],
) -> Result<IssuedCertificate, String> {
    if host_names.is_empty() && ips.is_empty() {
        return Err("at least one host name or IP should be provided".to_string());
    }

    let mut dns_names = Vec::with_capacity(host_names.len());
    for host_name in host_names {
        dns_names.push(normalize_host_name(host_name)?);
    }

    let common_name = match dns_names.first() {
        Some(name) => name.clone(),
        None => ips[0].to_string(),
    };

    let mut sans: Vec<SanType> = dns_names
        .iter()
        .map(|d| SanType::DnsName(d.as_str().try_into().unwrap()))
        .collect();
    sans.extend(ips.iter().map(|ip| SanType::IpAddress(*ip)));

    let params = leaf_params(
        &common_name,
        sans,
        vec![
            KeyUsagePurpose::KeyEncipherment,
            KeyUsagePurpose::DigitalSignature,
        ],
        vec![ExtendedKeyUsagePurpose::ServerAuth],
    );
    sign(
        ca,
        params,
        &common_name,
        Duration::days(SERVER_VALIDITY_DAYS),
    )
}

/// Issues a code signing certificate for the given subject, signed by the
/// given certificate authority. Country and organization are optional.
pub fn issue_code_signing(
    ca: &Authority,
    common_name: &str,
    country: &str,
    organization: &str,
) -> Result<IssuedCertificate, String> {
    let common_name = common_name.trim();
    if common_name.is_empty() {
        return Err("common name should be provided".to_string());
    }

    let mut params = leaf_params(
        common_name,
        Vec::new(),
        vec![KeyUsagePurpose::DigitalSignature],
        vec![ExtendedKeyUsagePurpose::CodeSigning],
    );

    if !country.is_empty() {
        if !is_country_code(country) {
            return Err(format!(
                "invalid country code {country:?}: should be two letters"
            ));
        }
        params
            .distinguished_name
            .push(rcgen::DnType::CountryName, country.to_uppercase());
    }

    if !organization.is_empty() {
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, organization);
    }

    sign(
        ca,
        params,
        common_name,
        Duration::days(CODE_SIGNING_VALIDITY_DAYS),
    )
}

/// Reports whether s has the shape of an ISO 3166-1 alpha-2 code.
fn is_country_code(s: &str) -> bool {
    s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic())
}

fn leaf_params(
    common_name: &str,
    sans: Vec<SanType>,
    key_usages: Vec<KeyUsagePurpose>,
    extended_key_usages: Vec<ExtendedKeyUsagePurpose>,
) -> CertificateParams {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    params.subject_alt_names = sans;
    params.key_usages = key_usages;
    params.extended_key_usages = extended_key_usages;
    params.is_ca = IsCa::ExplicitNoCa;
    params.use_authority_key_identifier_extension = true;
    params
}

/// Completes the given certificate template with validity, serial number and a
/// new private key on the same curve as the certificate authority, and signs
/// it with the given certificate authority. The template must carry the basic
/// constraints and key usage appropriate to the certificate kind.
pub(crate) fn sign(
    ca: &Authority,
    mut params: CertificateParams,
    common_name: &str,
    validity: Duration,
) -> Result<IssuedCertificate, String> {
    let not_before = OffsetDateTime::now_utc();
    let not_after = not_before + validity;

    let ca_not_after = ca.cert.validity().not_after;
    if not_before.unix_timestamp() > ca_not_after.timestamp()
        || not_after.unix_timestamp() > ca_not_after.timestamp()
    {
        return Err("ca certificate will be expired before the issued certificate".to_string());
    }

    // The leaf key is generated on the same curve as the certificate authority.
    let algorithm = ecdsa_algorithm(&ca.key)?;
    let key = KeyPair::generate_for(algorithm).map_err(|e| format!("create private key: {e}"))?;

    let serial = not_before.unix_timestamp() as u64;
    params.serial_number = Some(SerialNumber::from_slice(&serial_bytes(serial)));
    params.not_before = not_before;
    params.not_after = not_after;

    let issuer = ca.issuer()?;
    let cert = params
        .signed_by(&key, &issuer)
        .map_err(|e| format!("create certificate: {e}"))?;

    Ok(IssuedCertificate {
        cert,
        key,
        serial,
        common_name: common_name.to_string(),
    })
}

// The signature algorithm of the certificate authority, if it is an ECDSA one.
fn ecdsa_algorithm(ca_key: &KeyPair) -> Result<&'static rcgen::SignatureAlgorithm, String> {
    let algorithm = ca_key.algorithm();
    for curve in [
        &rcgen::PKCS_ECDSA_P384_SHA384,
        &rcgen::PKCS_ECDSA_P521_SHA512,
    ] {
        if algorithm == curve {
            return Ok(curve);
        }
    }
    Err(format!(
        "unsupported CA key type {algorithm:?}: only ECDSA P-384 and P-521 are supported"
    ))
}

// The DER encoding of the serial number: the timestamp as a minimal big-endian
// integer (no leading zero bytes).
fn serial_bytes(serial: u64) -> Vec<u8> {
    let bytes = serial.to_be_bytes();
    let first = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    bytes[first..].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::{Curve, Network, new_certificate_authority};
    use x509_parser::certificate::X509Certificate;
    use x509_parser::extensions::{GeneralName, ParsedExtension};
    use x509_parser::oid_registry::{OID_X509_EXT_KEY_USAGE, OID_X509_EXT_SUBJECT_ALT_NAME};
    use x509_parser::prelude::parse_x509_certificate;
    use {rcgen, x509_parser};

    // A P-384 authority with the given constraints.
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
            .get_extension_unique(&OID_X509_EXT_KEY_USAGE)
            .unwrap()
            .expect("no key usage");
        match ext.parsed_extension() {
            ParsedExtension::KeyUsage(ku) => ku,
            _ => panic!("no key usage"),
        }
    }

    fn dns_names(cert: &X509Certificate) -> Vec<String> {
        let ext = cert
            .get_extension_unique(&OID_X509_EXT_SUBJECT_ALT_NAME)
            .unwrap();
        let Some(ext) = ext else { return Vec::new() };
        match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => san
                .general_names
                .iter()
                .filter_map(|gn| match gn {
                    GeneralName::DNSName(d) => Some(d.to_string()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    fn ip_addresses(cert: &X509Certificate) -> Vec<String> {
        let ext = cert
            .get_extension_unique(&OID_X509_EXT_SUBJECT_ALT_NAME)
            .unwrap();
        let Some(ext) = ext else { return Vec::new() };
        match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => san
                .general_names
                .iter()
                .filter_map(|gn| match gn {
                    GeneralName::IPAddress(bytes) => Some(
                        match bytes.len() {
                            4 => IpAddr::V4(std::net::Ipv4Addr::new(
                                bytes[0], bytes[1], bytes[2], bytes[3],
                            )),
                            16 => IpAddr::V6(std::net::Ipv6Addr::from(
                                <[u8; 16]>::try_from(*bytes).unwrap(),
                            )),
                            _ => panic!("bad ip length"),
                        }
                        .to_string(),
                    ),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    fn verify_signed_by(cert_der: &[u8], issuer_der: &[u8]) {
        let (_, cert) = parse_x509_certificate(cert_der).unwrap();
        let (_, issuer) = parse_x509_certificate(issuer_der).unwrap();
        cert.verify_signature(Some(issuer.public_key())).unwrap();
    }

    // EKU assertions: want is "server" (ServerAuth) or "codesign" (CodeSigning).
    fn assert_eku(cert: &X509Certificate, want: &str) {
        let ext = cert
            .get_extension_unique(&x509_parser::oid_registry::OID_X509_EXT_EXTENDED_KEY_USAGE)
            .unwrap()
            .expect("no extended key usage");
        let ParsedExtension::ExtendedKeyUsage(eku) = ext.parsed_extension() else {
            panic!("no extended key usage")
        };
        assert_eq!(eku.server_auth, want == "server", "eku {want}");
        assert_eq!(eku.code_signing, want == "codesign", "eku {want}");
        assert!(eku.other.is_empty(), "eku {want}");
    }

    #[test]
    fn test_issue_server() {
        let (ca_der, ca_key) = test_ca(&[], &[]);
        let ca = Authority::parse(&ca_der, ca_key).unwrap();
        let ips = ["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];

        let issued = issue_server(
            &ca,
            &["Example.com".to_string(), "*.bücher.example".to_string()],
            &ips,
        )
        .unwrap();
        let der = issued.cert.der().to_vec();
        let (_, cert) = parse_x509_certificate(&der).unwrap();

        assert_eq!(dns_names(&cert), ["example.com", "*.xn--bcher-kva.example"]);
        assert_eq!(common_name(&cert), "example.com");
        assert_eq!(ip_addresses(&cert), ["127.0.0.1", "::1"]);

        let ku = key_usage(&cert);
        assert!(ku.key_encipherment());
        assert!(ku.digital_signature());
        assert_eku(&cert, "server");

        let validity =
            cert.validity().not_after.timestamp() - cert.validity().not_before.timestamp();
        assert_eq!(validity, 2 * 365 * 24 * 3600);

        assert_eq!(
            issued.key.public_key_raw(),
            cert.tbs_certificate.subject_pki.subject_public_key.data
        );
        verify_signed_by(&der, &ca_der);
    }

    #[test]
    fn test_issue_server_ips_only() {
        let (ca_der, ca_key) = test_ca(&[], &[]);
        let ca = Authority::parse(&ca_der, ca_key).unwrap();

        let issued = issue_server(&ca, &[], &["192.168.1.10".parse().unwrap()]).unwrap();
        let der = issued.cert.der().to_vec();
        let (_, cert) = parse_x509_certificate(&der).unwrap();

        assert!(dns_names(&cert).is_empty());
        assert_eq!(common_name(&cert), "192.168.1.10");
        assert_eq!(ip_addresses(&cert), ["192.168.1.10"]);
    }

    #[test]
    fn test_issue_server_no_names() {
        let (ca_der, ca_key) = test_ca(&[], &[]);
        let ca = Authority::parse(&ca_der, ca_key).unwrap();

        let err = issue_server(&ca, &[], &[]).unwrap_err();
        assert!(err.contains("at least one host name or IP"), "{err}");
    }

    #[test]
    fn test_issue_server_invalid_host_name() {
        let (ca_der, ca_key) = test_ca(&[], &[]);
        let ca = Authority::parse(&ca_der, ca_key).unwrap();

        let err = issue_server(
            &ca,
            &["example.com".to_string(), "bad..name".to_string()],
            &[],
        )
        .unwrap_err();
        assert!(err.contains("\"bad..name\""), "{err}");
    }

    #[test]
    fn test_issue_server_ca_expires_first() {
        let (ca_der, ca_key) = short_lived_ca();
        let ca = Authority::parse(&ca_der, ca_key).unwrap();

        let err = issue_server(&ca, &["example.com".to_string()], &[]).unwrap_err();
        assert!(err.contains("expired"), "{err}");
    }

    #[test]
    fn test_issue_uses_ca_curve() {
        for curve in [Curve::P384, Curve::P521] {
            let issued = new_certificate_authority("Test CA", curve, &[], &[]).unwrap();
            let der = issued.cert.der().to_vec();
            let ca = Authority::parse(&der, issued.key).unwrap();

            let issued = issue_server(&ca, &["example.com".to_string()], &[]).unwrap();
            assert_eq!(
                issued.key.algorithm(),
                curve.signature_algorithm(),
                "curve {curve:?}"
            );
        }
    }

    #[test]
    fn test_issue_unsupported_ca_key() {
        // RSA (rejected by the Go version too) and P-256 (support removed)
        // authorities cannot issue certificates.
        let keys = [
            KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048).unwrap(),
            KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap(),
        ];
        for key in keys {
            let mut params = CertificateParams::default();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "Test CA");
            params.not_before = OffsetDateTime::now_utc();
            params.not_after = OffsetDateTime::now_utc() + Duration::days(3650);
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            let cert = params.self_signed(&key).unwrap();
            let der = cert.der().to_vec();
            let ca = Authority::parse(&der, key).unwrap();

            let err = issue_server(&ca, &["example.com".to_string()], &[]).unwrap_err();
            assert!(err.contains("P-384 and P-521"), "{err}");
        }
    }

    #[test]
    fn test_issue_code_signing() {
        let (ca_der, ca_key) = test_ca(&[], &[]);
        let ca = Authority::parse(&ca_der, ca_key).unwrap();

        let issued = issue_code_signing(&ca, " ACME Dev ", "br", "ACME Corp").unwrap();
        let der = issued.cert.der().to_vec();
        let (_, cert) = parse_x509_certificate(&der).unwrap();

        assert_eq!(common_name(&cert), "ACME Dev");
        assert_eq!(
            cert.subject()
                .iter_country()
                .next()
                .unwrap()
                .as_str()
                .unwrap(),
            "BR"
        );
        assert_eq!(
            cert.subject()
                .iter_organization()
                .next()
                .unwrap()
                .as_str()
                .unwrap(),
            "ACME Corp"
        );

        let ku = key_usage(&cert);
        assert!(ku.digital_signature());
        assert_eku(&cert, "codesign");

        let validity =
            cert.validity().not_after.timestamp() - cert.validity().not_before.timestamp();
        assert_eq!(validity, 2 * 365 * 24 * 3600);

        assert_eq!(
            issued.key.public_key_raw(),
            cert.tbs_certificate.subject_pki.subject_public_key.data
        );
        verify_signed_by(&der, &ca_der);
    }

    #[test]
    fn test_issue_code_signing_name_only() {
        let (ca_der, ca_key) = test_ca(&[], &[]);
        let ca = Authority::parse(&ca_der, ca_key).unwrap();

        let issued = issue_code_signing(&ca, "Developer", "", "").unwrap();
        let der = issued.cert.der().to_vec();
        let (_, cert) = parse_x509_certificate(&der).unwrap();

        assert_eq!(cert.subject().iter_country().next().is_none(), true);
        assert_eq!(cert.subject().iter_organization().next().is_none(), true);
    }

    #[test]
    fn test_issue_code_signing_missing_name() {
        let (ca_der, ca_key) = test_ca(&[], &[]);
        let ca = Authority::parse(&ca_der, ca_key).unwrap();

        for name in ["", "   "] {
            assert!(
                issue_code_signing(&ca, name, "", "").is_err(),
                "name {name:?}: want error"
            );
        }
    }

    #[test]
    fn test_issue_code_signing_invalid_country() {
        let (ca_der, ca_key) = test_ca(&[], &[]);
        let ca = Authority::parse(&ca_der, ca_key).unwrap();

        for country in ["BRA", "B", "1A", "ü"] {
            let err = issue_code_signing(&ca, "Developer", country, "").unwrap_err();
            assert!(err.contains("country"), "country {country:?}: {err}");
        }
    }

    #[test]
    fn test_issue_code_signing_ca_expires_first() {
        let (ca_der, ca_key) = short_lived_ca();
        let ca = Authority::parse(&ca_der, ca_key).unwrap();

        let err = issue_code_signing(&ca, "Developer", "", "").unwrap_err();
        assert!(err.contains("expired"), "{err}");
    }

    fn short_lived_ca() -> (Vec<u8>, KeyPair) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Short-lived CA");
        params.not_before = OffsetDateTime::now_utc();
        params.not_after = OffsetDateTime::now_utc() + Duration::days(365);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let cert = params.self_signed(&key).unwrap();
        (cert.der().to_vec(), key)
    }
}
