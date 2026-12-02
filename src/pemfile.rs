// Reads and writes certificates and private keys as PEM files.
use std::fs::{self, OpenOptions};
use std::path::Path;

use rcgen::KeyPair;
use x509_parser::prelude::parse_x509_certificate;

/// Reads a certificate and its private key from PEM files. Returns the DER
/// bytes of the certificate and the parsed private key.
pub fn load(
    certificate_file_name: &str,
    key_file_name: &str,
) -> Result<(Vec<u8>, KeyPair), String> {
    let pem_bytes =
        fs::read(certificate_file_name).map_err(|e| format!("load certificate: {e}"))?;

    let cert_pem = pem::parse(&pem_bytes).map_err(|_| "decode certificate".to_string())?;
    parse_x509_certificate(&cert_pem.contents()).map_err(|e| format!("parse certificate: {e}"))?;

    let pem_bytes = fs::read(key_file_name).map_err(|e| format!("load private key: {e}"))?;

    let key_pem = pem::parse(&pem_bytes).map_err(|_| "decode private key".to_string())?;

    let key = match key_pem.tag() {
        "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY" => {
            KeyPair::try_from(key_pem.contents().to_vec())
                .map_err(|e| format!("parse private key: {e}"))?
        }
        other => return Err(format!("unsupported private key type: {other}")),
    };

    Ok((cert_pem.contents().to_vec(), key))
}

/// Writes a certificate and its private key to PEM files.
pub fn save(
    certificate_der: &[u8],
    certificate_file_name: &str,
    key: &KeyPair,
    key_file_name: &str,
) -> Result<(), String> {
    let certificate_pem = pem::Pem::new("CERTIFICATE", certificate_der.to_vec()).to_string();
    let private_key_pem = key.serialize_pem();

    write_file(certificate_file_name, certificate_pem.as_bytes(), 0o640)
        .map_err(|e| format!("write certificate: {e}"))?;
    write_file(key_file_name, private_key_pem.as_bytes(), 0o600)
        .map_err(|e| format!("write private key: {e}"))?;

    // Writing keeps the mode of an existing file (e.g. init --force).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(key_file_name, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("set private key permissions: {e}"))?;
    }

    Ok(())
}

fn write_file(name: &str, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(Path::new(name))?
            .write_all(bytes)
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        fs::write(Path::new(name), bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyUsagePurpose};
    use time::{Duration, OffsetDateTime};
    use x509_parser::pem::Pem;

    // A self-signed certificate for the given key.
    fn test_certificate(key: &KeyPair) -> Vec<u8> {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "test");
        params.not_before = OffsetDateTime::now_utc();
        params.not_after = OffsetDateTime::now_utc() + Duration::days(365);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.self_signed(key).unwrap().der().to_vec()
    }

    fn pem_encode(label: &str, contents: &[u8]) -> String {
        pem::Pem::new(label, contents.to_vec()).to_string()
    }

    fn new_ec_key() -> KeyPair {
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()
    }

    // Unique scratch directory for one test.
    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("devca-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(dir: &Path, name: &str, data: &[u8]) -> std::path::PathBuf {
        let path = dir.join(name);
        fs::write(&path, data).unwrap();
        path
    }

    fn pem_contents(pem: &str) -> Vec<u8> {
        pem::parse(pem).unwrap().into_contents()
    }

    #[test]
    fn test_save_load_round_trip() {
        let tests = [
            ("ecdsa", new_ec_key()),
            (
                "rsa",
                KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
                    .unwrap(),
            ),
            (
                "ed25519",
                KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap(),
            ),
        ];

        for (name, key) in tests {
            let der = test_certificate(&key);
            let dir = temp_dir(&format!("roundtrip-{name}"));
            let cert_path = dir.join("cert.pem");
            let key_path = dir.join("key.pem");

            save(
                &der,
                cert_path.to_str().unwrap(),
                &key,
                key_path.to_str().unwrap(),
            )
            .unwrap();

            let (got_der, got_key) =
                load(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();
            assert_eq!(
                got_der, der,
                "{name}: loaded certificate differs from saved one"
            );
            assert_eq!(
                got_key.public_key_raw(),
                key.public_key_raw(),
                "{name}: loaded private key differs from saved one"
            );

            let key_pem = fs::read_to_string(&key_path).unwrap();
            assert!(
                key_pem.starts_with("-----BEGIN PRIVATE KEY-----"),
                "{name}: private key is not saved as PKCS#8 PEM"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_save_file_permissions() {
        let key = new_ec_key();
        let der = test_certificate(&key);
        let dir = temp_dir("permissions");
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");

        // An existing, world-readable key file must be tightened on overwrite.
        fs::write(&key_path, b"").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        }

        save(
            &der,
            cert_path.to_str().unwrap(),
            &key,
            key_path.to_str().unwrap(),
        )
        .unwrap();

        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "private key mode");
            let mode = fs::metadata(&cert_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode & 0o137, 0, "certificate mode must be at most 640");
        }
    }

    #[test]
    fn test_save_errors() {
        let key = new_ec_key();
        let der = test_certificate(&key);
        let dir = temp_dir("save-errors");
        let missing = dir.join("missing");

        let tests = [
            (
                "certificate not writable",
                missing.join("cert.pem"),
                dir.join("key.pem"),
            ),
            (
                "key not writable",
                dir.join("cert.pem"),
                missing.join("key.pem"),
            ),
        ];

        for (name, cert_path, key_path) in tests {
            assert!(
                save(
                    &der,
                    cert_path.to_str().unwrap(),
                    &key,
                    key_path.to_str().unwrap()
                )
                .is_err(),
                "{name}: want error"
            );
        }
    }

    #[test]
    fn test_load_legacy_key_formats() {
        // Throwaway keys generated with openssl for this test.
        let ec_key_pem = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIAoXMnL51TOh8268rRvuFCjHQnR2o7Gde+sHMx+ZsU4/oAoGCCqGSM49\nAwEHoUQDQgAEt3xKmo0o/9DAqjRGEImSLbnMyC5xO5H+ws04NtD+KSkl89oGOrtE\nKGjELdWZpO7PAGlieBb7JnjXNLu/Q8U/dA==\n-----END EC PRIVATE KEY-----\n";
        let rsa_key_pem = include_str!("testdata/legacy_rsa_key.pem");

        let tests = [
            ("EC PRIVATE KEY", ec_key_pem, &rcgen::PKCS_ECDSA_P256_SHA256),
            ("RSA PRIVATE KEY", rsa_key_pem, &rcgen::PKCS_RSA_SHA256),
        ];

        for (label, key_pem, want_alg) in tests {
            let key = KeyPair::try_from(pem_contents(key_pem)).unwrap();
            assert_eq!(key.algorithm(), want_alg, "{label} key algorithm");

            // The legacy key must load alongside a certificate for it.
            let der = test_certificate(&key);
            let dir = temp_dir(&format!("legacy-{}", label.replace(' ', "-")));
            let cert_path = write(&dir, "cert.pem", pem_encode("CERTIFICATE", &der).as_bytes());
            let key_path = write(&dir, "key.pem", key_pem.as_bytes());

            let (got_der, got_key) =
                load(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();
            assert_eq!(got_der, der, "{label} certificate");
            assert_eq!(
                got_key.public_key_raw(),
                key.public_key_raw(),
                "{label} key"
            );
        }
    }

    #[test]
    fn test_load_errors() {
        let key = new_ec_key();
        let der = test_certificate(&key);
        let cert_pem = pem_encode("CERTIFICATE", &der);
        let key_pem = key.serialize_pem();

        let dir = temp_dir("load-errors");
        let valid_cert = write(&dir, "cert.pem", cert_pem.as_bytes());
        let valid_key = write(&dir, "key.pem", key_pem.as_bytes());
        let missing = dir.join("missing.pem");
        let not_pem = write(&dir, "not.pem", b"not a PEM file");
        let garbage_cert = write(
            &dir,
            "bad-cert.pem",
            pem_encode("CERTIFICATE", b"garbage").as_bytes(),
        );
        let unsupported_key = write(
            &dir,
            "dsa.pem",
            pem_encode("DSA PRIVATE KEY", &key.serialize_der()).as_bytes(),
        );
        let bad_key = write(
            &dir,
            "bad-key.pem",
            pem_encode("PRIVATE KEY", b"garbage").as_bytes(),
        );

        let tests = [
            (
                "missing certificate",
                missing.as_path(),
                valid_key.as_path(),
            ),
            (
                "certificate not PEM",
                not_pem.as_path(),
                valid_key.as_path(),
            ),
            (
                "invalid certificate",
                garbage_cert.as_path(),
                valid_key.as_path(),
            ),
            ("missing key", valid_cert.as_path(), missing.as_path()),
            ("key not PEM", valid_cert.as_path(), not_pem.as_path()),
            (
                "unsupported key type",
                valid_cert.as_path(),
                unsupported_key.as_path(),
            ),
            ("invalid key", valid_cert.as_path(), bad_key.as_path()),
        ];

        for (name, cert_path, key_path) in tests {
            assert!(
                load(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).is_err(),
                "{name}: want error"
            );
        }
    }
}
