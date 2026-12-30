//! Account-scoped DPAPI. Run in the service identity, never under IPC impersonation.
use std::{
    io,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
use zeroize::{Zeroize, Zeroizing};

const DOMAIN: &[u8] = b"PortWeave/credential/v1";
const LIMIT: usize = 2 * 1024 * 1024;

struct Output(CRYPT_INTEGER_BLOB);
impl Drop for Output {
    fn drop(&mut self) {
        if !self.0.pbData.is_null() {
            // SAFETY: DPAPI allocates the returned blob with LocalAlloc. We own it until LocalFree.
            unsafe {
                std::slice::from_raw_parts_mut(self.0.pbData, self.0.cbData as usize).zeroize();
                LocalFree(self.0.pbData.cast());
            }
        }
    }
}

fn transform(input: &[u8], id: &[u8; 16], protect: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    if input.is_empty() || input.len() > LIMIT {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let entropy = [DOMAIN, id.as_slice()].concat();
    let blob = |data: &[u8]| CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut output = Output(CRYPT_INTEGER_BLOB::default());
    // SAFETY: immutable input slices live across the synchronous call. Only output is writable.
    let ok = unsafe {
        if protect {
            CryptProtectData(
                &blob(input),
                null(),
                &blob(&entropy),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output.0,
            )
        } else {
            CryptUnprotectData(
                &blob(input),
                null_mut(),
                &blob(&entropy),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output.0,
            )
        }
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if output.0.pbData.is_null() || output.0.cbData == 0 || output.0.cbData as usize > LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: the owned output is valid through this copy and wiped by Drop.
    let bytes = unsafe { std::slice::from_raw_parts(output.0.pbData, output.0.cbData as usize) };
    Ok(Zeroizing::new(bytes.to_vec()))
}

/// Bind the protected material to a stable random credential ID.
pub fn seal(input: Zeroizing<Vec<u8>>, id: &[u8; 16]) -> io::Result<Zeroizing<Vec<u8>>> {
    transform(&input, id, true)
}
pub fn open(ciphertext: &[u8], id: &[u8; 16]) -> io::Result<Zeroizing<Vec<u8>>> {
    transform(ciphertext, id, false)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn account_roundtrip_and_wrong_reference() {
        let test = b"ephemeral non-secret test marker";
        let id = [1; 16];
        let mut sealed = seal(Zeroizing::new(test.to_vec()), &id).unwrap();
        assert!(!sealed.windows(test.len()).any(|s| s == test));
        assert!(open(&sealed, &id).unwrap().as_slice() == test);
        assert!(open(&sealed, &[2; 16]).is_err());
        sealed.truncate(8);
        assert!(open(&sealed, &id).is_err());
    }
    #[test]
    fn reject_empty_or_oversized_input() {
        for len in [0, LIMIT + 1] {
            assert!(seal(Zeroizing::new(vec![0; len]), &[1; 16]).is_err())
        }
    }
}
