use std::path::Path;

use crate::error::{McprunError, Result};

const FORBIDDEN_SBPL_CHARS: [char; 7] = ['"', '(', ')', '\\', '\n', '\r', '\0'];

pub fn validate_sbpl_path(path: &Path) -> Result<String> {
    let raw = path.to_str().ok_or_else(|| {
        McprunError::Sandbox(format!(
            "path '{}' contains invalid UTF-8 for SBPL profile",
            path.display()
        ))
    })?;
    ensure_safe_sbpl_str(raw)?;

    let canonical = std::fs::canonicalize(path).map_err(|err| {
        McprunError::Sandbox(format!(
            "failed to canonicalize SBPL path '{}': {err}",
            path.display()
        ))
    })?;

    let canonical_str = canonical.to_str().ok_or_else(|| {
        McprunError::Sandbox(format!(
            "canonical path '{}' contains invalid UTF-8 for SBPL profile",
            canonical.display()
        ))
    })?;
    ensure_safe_sbpl_str(canonical_str)?;

    Ok(canonical_str.to_string())
}

fn ensure_safe_sbpl_str(value: &str) -> Result<()> {
    if let Some(ch) = value.chars().find(|c| FORBIDDEN_SBPL_CHARS.contains(c)) {
        return Err(McprunError::Sandbox(format!(
            "path '{value}' contains forbidden SBPL character {ch:?}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = PathBuf::from("/tmp").join(format!(
            "mcprun_macos_test_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn canonicalizes_tmp_path_to_private_tmp() {
        let dir = make_temp_dir("canon");
        let file = dir.join("sample.txt");
        std::fs::write(&file, "ok").unwrap();

        let raw_tmp_path = PathBuf::from("/tmp")
            .join(dir.file_name().unwrap())
            .join("sample.txt");
        let validated = validate_sbpl_path(&raw_tmp_path).unwrap();
        assert!(validated.starts_with("/private/tmp/"));
        assert!(validated.ends_with("/sample.txt"));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_sbpl_injection_payloads() {
        let payloads = [
            r#"") (allow file-write* (subpath "/"))"#,
            "/tmp/foo\"bar",
            "/tmp/foo(bar",
            "/tmp/foo)bar",
            "/tmp/foo\\bar",
            "/tmp/foo\nbar",
            "/tmp/foo\rbar",
            "/tmp/foo\0bar",
        ];

        for payload in payloads {
            let err = validate_sbpl_path(Path::new(payload)).unwrap_err();
            assert!(
                matches!(err, McprunError::Sandbox(ref msg) if msg.contains("forbidden SBPL character")),
                "unexpected error for {payload:?}: {err}"
            );
        }
    }

    #[test]
    fn rejects_symlink_resolving_to_forbidden_sbpl_characters() {
        let dir = make_temp_dir("symlink_inject");
        let evil_target = dir.join("evil)dir");
        std::fs::create_dir_all(&evil_target).unwrap();
        let clean_link = dir.join("innocent_link");
        symlink(&evil_target, &clean_link).unwrap();

        let err = validate_sbpl_path(&clean_link).unwrap_err();
        assert!(
            matches!(err, McprunError::Sandbox(ref msg) if msg.contains("forbidden SBPL character")),
            "unexpected error: {err}"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
