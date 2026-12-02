// Host name normalization, from the IDNA profile used for certificate host
// names: UTS #46 mapping for lookup, DNS length verification and the bidi
// rule.
use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};

pub fn normalize_host_name(name: &str) -> Result<String, String> {
    // A leading wildcard label is copied verbatim, the rest goes through IDNA.
    let (prefix, rest) = match name.strip_prefix("*.") {
        Some(rest) => ("*.", rest),
        None => ("", name),
    };

    let ascii = Uts46::new()
        .to_ascii(
            rest.as_bytes(),
            AsciiDenyList::STD3,
            Hyphens::Allow,
            DnsLength::Verify,
        )
        .map_err(|e| format!("invalid host name {name:?}: {e}"))?;

    Ok(format!("{prefix}{ascii}"))
}

#[cfg(test)]
mod tests {
    use super::normalize_host_name;

    #[test]
    fn test_normalize_host_name() {
        let tests = [
            ("example.com", "example.com"),
            ("EXAMPLE.Com", "example.com"),
            ("localhost", "localhost"),
            ("*.example.com", "*.example.com"),
            ("bücher.example", "xn--bcher-kva.example"),
            ("*.bücher.example", "*.xn--bcher-kva.example"),
            ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ];
        for (name, want) in tests {
            assert_eq!(
                normalize_host_name(name).unwrap(),
                want,
                "normalizeHostName({name:?})"
            );
        }
    }

    #[test]
    fn test_normalize_host_name_invalid() {
        let tests = [
            "",
            "*.",
            "example..com",
            &format!("{}.example.com", "a".repeat(64)),
            "under_score.example.com",
        ];
        for name in tests {
            let err = normalize_host_name(name)
                .err()
                .unwrap_or_else(|| panic!("normalizeHostName({name:?}) = ok, want error"));
            assert!(
                err.contains("invalid host name"),
                "error {err:?} does not mention invalid host name"
            );
        }
    }
}
