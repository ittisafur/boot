//! age (X25519) helpers. The PC only ever holds the PUBLIC recipient; the secret identity is printed once by `keygen`.
use age::secrecy::ExposeSecret;
use anyhow::{anyhow, bail, Context, Result};
use std::io::Write;
use std::path::Path;

/// Generate a new identity. Returns (secret identity string `AGE-SECRET-KEY-1...`, public recipient `age1...`).
pub fn generate_identity() -> (String, String) {
    let id = age::x25519::Identity::generate();
    (id.to_string().expose_secret().to_string(), id.to_public().to_string())
}

/// Binary (non-armored) age encryption to one X25519 recipient.
pub fn encrypt(recipient: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
    let r: age::x25519::Recipient = recipient.trim().parse().map_err(|e| anyhow!("invalid age recipient: {e}"))?;
    let enc = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient))
        .map_err(|e| anyhow!("age encryptor: {e}"))?;
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out)?;
    w.write_all(plaintext)?;
    w.finish()?;
    Ok(out)
}

/// Decrypt with a secret identity (used by tests; the real decrypt happens in the browser).
pub fn decrypt(identity: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
    use std::io::Read;
    let id: age::x25519::Identity = identity.trim().parse().map_err(|e| anyhow!("invalid identity: {e}"))?;
    let dec = age::Decryptor::new(ciphertext)?;
    let mut r = dec.decrypt(std::iter::once(&id as &dyn age::Identity))?;
    let mut out = Vec::new();
    r.read_to_end(&mut out)?;
    Ok(out)
}

/// Read a recipient file (one line `age1...`). Ok(None) if the file is missing.
pub fn read_recipient(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(s) => {
            let line = s.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#')).unwrap_or("");
            if !line.starts_with("age1") {
                bail!("{} does not contain an age recipient", path.display());
            }
            Ok(Some(line.to_string()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Write ONLY the public recipient, mode 0600. Refuses to overwrite unless `force`.
pub fn write_recipient_file(path: &Path, recipient: &str, force: bool) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir)?;
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).mode(0o600);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut f = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            anyhow!("{} already exists; pass --force to overwrite", path.display())
        } else {
            anyhow!("writing {}: {e}", path.display())
        }
    })?;
    // If forced over a file with looser permissions, tighten them.
    use std::os::unix::fs::PermissionsExt;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    writeln!(f, "{recipient}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn round_trip() {
        let (secret, recip) = generate_identity();
        assert!(secret.starts_with("AGE-SECRET-KEY-1"));
        assert!(recip.starts_with("age1"));
        let ct = encrypt(&recip, b"https://example.com/secret").unwrap();
        assert!(!String::from_utf8_lossy(&ct).contains("example.com"));
        assert_eq!(decrypt(&secret, &ct).unwrap(), b"https://example.com/secret");
        let (other, _) = generate_identity();
        assert!(decrypt(&other, &ct).is_err());
    }

    #[test]
    fn recipient_file_perms_and_no_overwrite() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sub/.browse_recipient");
        let (secret, recip) = generate_identity();
        write_recipient_file(&p, &recip, false).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        let content = std::fs::read_to_string(&p).unwrap();
        assert!(!content.contains(&secret));
        assert_eq!(read_recipient(&p).unwrap().as_deref(), Some(recip.as_str()));
        let (_, r2) = generate_identity();
        assert!(write_recipient_file(&p, &r2, false).is_err());
        assert_eq!(read_recipient(&p).unwrap().as_deref(), Some(recip.as_str()));
        write_recipient_file(&p, &r2, true).unwrap();
        assert_eq!(read_recipient(&p).unwrap().as_deref(), Some(r2.as_str()));
        assert_eq!(read_recipient(&d.path().join("missing")).unwrap(), None);
    }
}
