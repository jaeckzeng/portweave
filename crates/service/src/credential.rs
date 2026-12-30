pub use portweave::import::{Consent, IMPORT, SESSION};
use std::{collections::BTreeMap, sync::Mutex};
static MEMORY: Mutex<BTreeMap<[u8; 16], Zeroizing<Vec<u8>>>> = Mutex::new(BTreeMap::new());
const KEYS: &str = "SessionKeys";
pub fn sessions() -> Result<BTreeMap<String, String>> {
    Ok(crate::tunnels::entries(KEYS)?)
}
pub fn unlocked(id: &str) -> bool {
    u128::from_str_radix(id, 16).is_ok_and(|n| {
        MEMORY
            .lock()
            .is_ok_and(|m| m.contains_key(&n.to_be_bytes()))
    })
}
pub fn remove_session(id: &str) -> Result<bool> {
    if id.len() != 32 || !sessions()?.contains_key(&id.to_ascii_lowercase()) {
        return Ok(false);
    }
    let bytes = u128::from_str_radix(id, 16)?.to_be_bytes();
    let mut memory = MEMORY.lock().map_err(|_| "session unavailable")?;
    crate::tunnels::root(KEYS)?.delete_value(id)?;
    memory.remove(&bytes);
    Ok(true)
}
fn fingerprint(pair: &Ed25519Keypair) -> String {
    PrivateKey::from(pair.clone())
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string()
}
use portweave::vault::Vault;
use ssh_key::{private::Ed25519Keypair, HashAlg, PrivateKey};
use std::path::Path;
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub fn import(path: &Path, session: bool) -> Result<()> {
    import_with(
        path,
        if session {
            Consent::Session
        } else {
            Consent::Managed
        },
        || {
            Ok(Zeroizing::new(rpassword::prompt_password(
                "Key passphrase: ",
            )?))
        },
    )
}
fn import_with(
    path: &Path,
    consent: Consent,
    prompt: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<()> {
    let reply = portweave::import::submit(path, prompt, |_| Some(consent))?;
    println!("{reply}");
    Ok(())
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
pub fn store(payload: &[u8], session: bool) -> Result<String> {
    if payload.len() < 64 || payload[64..].iter().any(|b| *b != 0) {
        return Err("invalid credential frame".into());
    }
    let pair = decode(&payload[..64])?;
    if session {
        let pin = fingerprint(&pair);
        let id = if let Some((key, _)) = sessions()?.into_iter().find(|(_, value)| *value == pin) {
            u128::from_str_radix(&key, 16)?.to_be_bytes()
        } else {
            let id = portweave::vault::random_id()?;
            crate::tunnels::insert(KEYS, &format!("{:032x}", u128::from_be_bytes(id)), &pin)?;
            id
        };
        MEMORY
            .lock()
            .map_err(|_| "session unavailable")?
            .insert(id, Zeroizing::new(payload[..64].to_vec()));
        return Ok(description(id, pair));
    }
    let vault = Vault::service()?;
    let id = vault.store(Zeroizing::new(payload[..64].to_vec()))?;
    Ok(description(id, pair))
}
pub fn load(text: &str) -> Result<([u8; 16], Ed25519Keypair)> {
    if text.len() != 32 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid credential ID".into());
    }
    let id = u128::from_str_radix(text, 16)?.to_be_bytes();
    if let Some(pin) = sessions()?.get(&text.to_ascii_lowercase()) {
        let memory = MEMORY.lock().map_err(|_| "session unavailable")?;
        let pair = decode(memory.get(&id).ok_or("credential-locked")?)?;
        if fingerprint(&pair) != *pin {
            return Err("session identity changed".into());
        }
        return Ok((id, pair));
    }
    let pair = decode(&Vault::service()?.load(&id)?)?;
    Ok((id, pair))
}
pub fn entry(vault: &Vault, id: [u8; 16]) -> Option<String> {
    let data = vault.load(&id);
    if data
        .as_ref()
        .is_ok_and(|bytes| bytes.as_slice() == crate::windows::MARKER)
    {
        return None;
    }
    Some(data.ok().and_then(|bytes| decode(&bytes).ok()).map_or_else(
        || {
            format!(
                "credential {:032x} ed25519 unavailable",
                u128::from_be_bytes(id)
            )
        },
        |pair| description(id, pair),
    ))
}
pub fn info(text: &str) -> Result<String> {
    let (id, pair) = load(text)?;
    Ok(description(id, pair))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::OpenOptions, os::windows::fs::MetadataExt};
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
        assert!(import_with(&path, Consent::Managed, || Ok(Zeroizing::new(
            "wrong".into()
        )))
        .is_err());
        println!("identity {}", key.public_key().to_openssh().unwrap());
        println!("expected {}", key.public_key().fingerprint(HashAlg::Sha256));
        if std::env::var_os("PW_CHECK_SESSION").is_some() {
            let submit = || {
                portweave::import::submit(
                    &path,
                    || Ok(password.clone()),
                    |_| Some(Consent::Session),
                )
                .unwrap()
            };
            let session = submit();
            assert_eq!(session, submit());
            println!("session {session}");
        }
        import_with(&path, Consent::Managed, || Ok(password)).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().file_attributes(), before);
        assert!(std::fs::read(&path).unwrap() == encrypted.as_bytes());
        std::fs::remove_file(&path).unwrap();
    }
}
