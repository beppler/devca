// FileSafeName turns name into something usable as a file name prefix by
// replacing each run of unsafe characters with "-".
pub fn file_safe_name(name: &str, default_name: &str) -> String {
    let mut safe = String::new();
    let mut run = false;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
            safe.push(c);
            run = false;
        } else if !run {
            safe.push('-');
            run = true;
        }
    }
    let trimmed = safe.trim_matches('-');
    if trimmed.is_empty() {
        return default_name.to_string();
    }
    trimmed.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::file_safe_name;

    #[test]
    fn test_file_safe_name() {
        let default_name = "default";
        let tests = [
            ("Developer", "developer"),
            ("ACME Corp / Dev", "acme-corp-dev"),
            ("Bücher", "b-cher"),
            ("my_cert.v1", "my_cert.v1"),
            ("*.localhost", ".localhost"),
            ("localhost.*", "localhost."),
            ("", default_name),
            ("   ", default_name),
            ("///", default_name),
        ];
        for (name, want) in tests {
            assert_eq!(
                file_safe_name(name, default_name),
                want,
                "FileSafeName({name:?})"
            );
        }
    }
}
