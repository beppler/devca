// Scratch probe: proves rcgen 0.14 encodes name constraints that Go's
// crypto/x509 enforces. Writes PEMs into the directory given as argv[1].
// Verify them with: go run verify.go <dir>
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CidrSubnet, DnType, GeneralSubtree,
    IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints, SanType,
};
use std::net::IpAddr;

fn main() {
    let out = std::env::args().nth(1).unwrap_or_else(|| "out".into());
    std::fs::create_dir_all(&out).unwrap();

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.distinguished_name.push(DnType::CommonName, "probe ca");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.name_constraints = Some(NameConstraints {
        permitted_subtrees: vec![GeneralSubtree::DnsName("web.internal.example".try_into().unwrap())],
        excluded_subtrees: vec![GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
            "10.10.0.0".parse::<IpAddr>().unwrap(),
            16,
        ))],
    });
    let ca: Certificate = ca_params.self_signed(&ca_key).unwrap();
    std::fs::write(format!("{out}/ca.pem"), ca.pem()).unwrap();

    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let cases: &[(&str, SanType, bool)] = &[
        ("ok-dns", SanType::DnsName("web.internal.example".try_into().unwrap()), true),
        // subdomain of the permitted subtree must pass too
        ("ok-subdomain", SanType::DnsName("a.web.internal.example".try_into().unwrap()), true),
        ("bad-dns", SanType::DnsName("evil.example".try_into().unwrap()), false),
        ("bad-ip", SanType::IpAddress("10.10.1.5".parse().unwrap()), false),
        ("ok-ip", SanType::IpAddress("10.20.1.5".parse().unwrap()), true),
    ];
    for (name, san, _) in cases {
        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf = CertificateParams::new(vec![]).unwrap();
        leaf.distinguished_name.push(DnType::CommonName, *name);
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf.subject_alt_names = vec![san.clone()];
        let cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
        std::fs::write(format!("{out}/{name}.pem"), cert.pem()).unwrap();
    }
    println!("wrote {} leaf certs to {out}/", cases.len());
}
