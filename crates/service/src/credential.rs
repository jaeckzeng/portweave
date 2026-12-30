//! Interactive file loading runs only in the local client. The service accepts
//! a fixed-size validated keypair, never an import path or passphrase.
use portweave::vault::Vault;
use ssh_key::{private::Ed25519Keypair, HashAlg, PrivateKey};
use std::{
    fs::OpenOptions,
    io::Read,
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
};
use zeroize::Zeroizing;
pub const IMPORT: &[u8] = b"\xffED1";
const LIMIT: u64 = 64 * 1024;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn import(path: &Path) -> Result<()> {
    import_with(path, || {
        Ok(Zeroizing::new(rpassword::prompt_password(
            "Key passphrase: ",
        )?))
    })
}
fn import_with(path: &Path, prompt: impl FnOnce() -> Result<Zeroizing<String>>) -> Result<()> {
    let canonical = std::path::absolute(path)?;
    if !matches!(canonical.components().next(),Some(std::path::Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_)))
    {
        return Err("only local drive paths are accepted".into());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(canonical)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || meta.len() > LIMIT
    {
        return Err("expected a regular local OpenSSH file of at most 64 KiB".into());
    }
    let mut pem = Zeroizing::new(Vec::with_capacity(LIMIT as usize + 1));
    file.take(LIMIT + 1).read_to_end(&mut pem)?;
    if pem.len() > LIMIT as usize {
        return Err("file exceeds import limit".into());
    }
    let mut key =
        PrivateKey::from_openssh(&pem).map_err(|_| "invalid OpenSSH private key format")?;
    if key.is_encrypted() {
        let password = prompt()?;
        key = key
            .decrypt(password.as_bytes())
            .map_err(|_| "incorrect passphrase or damaged encrypted key")?;
    }
    let pair = key
        .key_data()
        .ed25519()
        .ok_or("only Ed25519 import is currently supported")?;
    let mut packet = Zeroizing::new(Vec::with_capacity(IMPORT.len() + 64));
    packet.extend_from_slice(IMPORT);
    packet.extend_from_slice(Zeroizing::new(pair.to_bytes()).as_ref());
    crate::windows::exchange(&packet)
}

fn decode(bytes: &[u8]) -> Result<Ed25519Keypair> {
    let data: &[u8; 64] = bytes.try_into().map_err(|_| "invalid Ed25519 length")?;
    Ed25519Keypair::from_bytes(data).map_err(|_| "invalid Ed25519 pair".into())
}
fn description(id: [u8; 16], pair: Ed25519Keypair) -> String {
    let key = PrivateKey::from(pair);
    format!(
        "credential {:032x} ed25519 {}",
        u128::from_be_bytes(id),
        key.public_key().fingerprint(HashAlg::Sha256)
    )
}
pub fn store(payload: &[u8]) -> Result<String> {
    if payload.len() < 64 || payload[64..].iter().any(|b| *b != 0) {
        return Err("invalid credential frame".into());
    }
    let pair = decode(&payload[..64])?;
    let vault = Vault::service()?;
    let id = vault.store(Zeroizing::new(payload[..64].to_vec()))?;
    Ok(description(id, pair))
}
pub fn load(text: &str) -> Result<([u8; 16], Ed25519Keypair)> {
    if text.len() != 32 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid credential ID".into());
    }
    let id = u128::from_str_radix(text, 16)?.to_be_bytes();
    let pair = decode(&Vault::service()?.load(&id)?)?;
    Ok((id, pair))
}
pub fn info(text: &str) -> Result<String> {
    let (id, pair) = load(text)?;
    Ok(description(id, pair))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inconsistent_pair_is_refused() {
        let mut bytes = Zeroizing::new(Ed25519Keypair::from_seed(&[3; 32]).to_bytes());
        assert!(decode(bytes.as_ref()).is_ok());
        bytes[63] ^= 1;
        assert!(decode(bytes.as_ref()).is_err());
        assert!(decode(&bytes[..32]).is_err());
    }

    #[test]
    #[ignore = "requires the disposable Windows service fixture"]
    fn encrypted_import() {
        assert_eq!(
            std::env::var("RUNNER_ENVIRONMENT").as_deref(),
            Ok("github-hosted")
        );
        let mut rng = rand_core::OsRng;
        let key = PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).unwrap();
        let password = Zeroizing::new(format!(
            "{:032x}",
            u128::from_be_bytes(portweave::vault::random_id().unwrap())
        ));
        let encrypted = key
            .encrypt(&mut rng, password.as_bytes())
            .unwrap()
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap();
        let path = std::env::temp_dir().join(format!(
            "pw-{:032x}.encrypted",
            u128::from_be_bytes(portweave::vault::random_id().unwrap())
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut file, encrypted.as_bytes()).unwrap();
        drop(file);
        let before = std::fs::metadata(&path).unwrap().file_attributes();
        assert!(import_with(&path, || Ok(Zeroizing::new("wrong".into()))).is_err());
        println!("identity {}", key.public_key().to_openssh().unwrap());
        println!("expected {}", key.public_key().fingerprint(HashAlg::Sha256));
        import_with(&path, || Ok(password)).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().file_attributes(), before);
        assert!(std::fs::read(&path).unwrap() == encrypted.as_bytes());
        std::fs::remove_file(&path).unwrap();
    }
}
