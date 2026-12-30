//! Service-owned credential vault. No caller-supplied paths or filenames.
use crate::dpapi;
use std::{
    ffi::{c_void, OsString},
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::{LocalFree, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
    Security::{
        Authorization::*,
        Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG},
        *,
    },
    Storage::FileSystem::*,
    System::{
        Com::CoTaskMemFree,
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
    UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath},
};
use zeroize::Zeroizing;
type Result<T> = io::Result<T>;
const INFO: u32 = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;

struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: constructed only for buffers allocated by the Windows security APIs.
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn check(ok: i32) -> Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

// SAFETY: caller supplies a NUL-terminated Windows string valid until copied.
unsafe fn copy_string(ptr: *const u16) -> OsString {
    let mut len = 0;
    while *ptr.add(len) != 0 {
        len += 1
    }
    OsString::from_wide(std::slice::from_raw_parts(ptr, len))
}

pub(crate) fn service_sid() -> Result<String> {
    // SAFETY: query the process token (not an impersonated thread); keep storage aligned and alive.
    unsafe {
        let mut raw = null_mut();
        check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw))?;
        let token = OwnedHandle::from_raw_handle(raw);
        let mut storage = [0usize; 128];
        let mut size = 0;
        check(GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            storage.as_mut_ptr().cast(),
            std::mem::size_of_val(&storage) as u32,
            &mut size,
        ))?;
        let sid = (*storage.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let mut string = null_mut();
        check(ConvertSidToStringSidW(sid, &mut string))?;
        let _free = Local(string.cast());
        Ok(copy_string(string).to_string_lossy().into_owned())
    }
}

fn canonical(descriptor: &Local) -> Result<OsString> {
    // SAFETY: descriptor owns a valid security descriptor throughout conversion.
    unsafe {
        let mut text = null_mut();
        check(ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.0,
            1,
            INFO,
            &mut text,
            null_mut(),
        ))?;
        let _free = Local(text.cast());
        Ok(copy_string(text))
    }
}

struct Policy {
    descriptor: Local,
    expected: OsString,
}
impl Policy {
    fn new() -> Result<Self> {
        let sid = service_sid()?;
        let text: Vec<u16> = format!("O:{sid}D:P(A;;FA;;;{sid})\0")
            .encode_utf16()
            .collect();
        let mut descriptor = null_mut();
        // SAFETY: NUL-terminated SDDL contains only the current process's numeric SID.
        unsafe {
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                1,
                &mut descriptor,
                null_mut(),
            ))?
        }
        let descriptor = Local(descriptor);
        Ok(Self {
            expected: canonical(&descriptor)?,
            descriptor,
        })
    }
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.descriptor.0,
            bInheritHandle: 0,
        }
    }
    fn verify(&self, file: &File, dir: bool) -> Result<()> {
        let meta = file.metadata()?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || meta.is_dir() != dir {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut sd = null_mut();
        // SAFETY: file stays open and GetSecurityInfo allocates a self-contained descriptor.
        let code = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                INFO,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        };
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        if canonical(&Local(sd))? != self.expected {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
    fn directory(&self, path: &Path) -> Result<File> {
        let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: both the path and protected descriptor outlive CreateDirectoryW.
        if unsafe { CreateDirectoryW(wide.as_ptr(), &self.attributes()) } == 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        self.verify(&file, true)?;
        Ok(file)
    }
}

pub struct Vault {
    path: PathBuf,
    policy: Policy,
    // Keep both ancestors open without delete sharing to resist path substitution.
    _parent: File,
    _folder: File,
}
pub fn random_id() -> Result<[u8; 16]> {
    let mut id = [0; 16];
    // SAFETY: system RNG writes exactly the size of id.
    if unsafe {
        BCryptGenRandom(
            null_mut(),
            id.as_mut_ptr(),
            16,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
    {
        return Err(io::Error::other("credential ID generation failed"));
    }
    Ok(id)
}
impl Vault {
    pub fn service() -> Result<Self> {
        let mut raw = null_mut();
        // SAFETY: SHGetKnownFolderPath returns a task-allocated NUL-terminated path.
        let path = unsafe {
            let hr = SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, null_mut(), &mut raw);
            if hr < 0 {
                return Err(io::Error::other("ProgramData unavailable"));
            }
            let path = PathBuf::from(copy_string(raw));
            CoTaskMemFree(raw.cast());
            path
        };
        Self::at(path.join("PortWeave"))
    }
    fn at(parent: PathBuf) -> Result<Self> {
        let policy = Policy::new()?;
        let root = policy.directory(&parent)?;
        let path = parent.join("Secrets");
        let folder = policy.directory(&path)?;
        Ok(Self {
            path,
            policy,
            _parent: root,
            _folder: folder,
        })
    }
    fn path(&self, id: &[u8; 16]) -> PathBuf {
        self.path
            .join(format!("{:032x}.dpapi", u128::from_be_bytes(*id)))
    }
    pub fn store(&self, material: Zeroizing<Vec<u8>>) -> Result<[u8; 16]> {
        let id = random_id()?;
        let encrypted = dpapi::seal(material, &id)?;
        let path: Vec<_> = self
            .path(&id)
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        // SAFETY: the descriptor and UTF-16 path remain valid through the call.
        let mut file = unsafe {
            let handle = CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                &self.policy.attributes(),
                CREATE_NEW,
                FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            );
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            File::from_raw_handle(handle)
        };
        self.policy.verify(&file, false)?;
        file.write_all(&encrypted)?;
        file.sync_all()?;
        Ok(id)
    }
    pub fn ids(&self) -> Result<Vec<[u8; 16]>> {
        let mut ids = Vec::new();
        for entry in std::fs::read_dir(&self.path)? {
            let name = entry?.file_name();
            if let Some(hex) = name.to_str().and_then(|s| s.strip_suffix(".dpapi")) {
                if hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    ids.push(
                        u128::from_str_radix(hex, 16)
                            .map_err(|_| io::ErrorKind::InvalidData)?
                            .to_be_bytes(),
                    );
                }
            }
        }
        ids.sort();
        Ok(ids)
    }
    pub fn remove(&self, id: &[u8; 16]) -> Result<()> {
        let file = OpenOptions::new()
            .access_mode(0x80010000)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(self.path(id))?;
        self.policy.verify(&file, false)?;
        let dispose = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: delete the verified handle without resolving the path a second time.
        unsafe {
            check(SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                std::ptr::from_ref(&dispose).cast(),
                std::mem::size_of_val(&dispose) as u32,
            ))
        }
    }
    pub fn load(&self, id: &[u8; 16]) -> Result<Zeroizing<Vec<u8>>> {
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(self.path(id))?;
        self.policy.verify(&file, false)?;
        let mut encrypted = Vec::new();
        file.take(2 * 1024 * 1024 + 1).read_to_end(&mut encrypted)?;
        dpapi::open(&encrypted, id)
    }
}

/// Per-launch, private known_hosts directory. Contains only the pinned public host key.
pub struct HostDirectory {
    path: PathBuf,
    folder: Option<File>,
    _vault: Vault,
}
impl HostDirectory {
    pub fn create(line: &str) -> Result<Self> {
        if line.chars().any(char::is_control) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let vault = Vault::service()?;
        let path = vault.path.parent().unwrap().join(format!(
            "session-{:032x}",
            u128::from_be_bytes(random_id()?)
        ));
        let folder = vault.policy.directory(&path)?;
        let session = Self {
            path,
            folder: Some(folder),
            _vault: vault,
        };
        let mut hosts = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(session.path.join("hosts"))?;
        writeln!(hosts, "{line}")?;
        Ok(session)
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
}
impl Drop for HostDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.path.join("hosts"));
        self.folder.take();
        let _ = std::fs::remove_dir(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reopen_and_reject_unprotected_parent() {
        let path = std::env::temp_dir().join(format!(
            "pw-{:032x}",
            u128::from_be_bytes(random_id().unwrap())
        ));
        std::fs::create_dir(&path).unwrap();
        assert!(Vault::at(path.clone()).is_err());
        std::fs::remove_dir(&path).unwrap();
        let marker = b"ephemeral credential marker";
        let vault = Vault::at(path.clone()).unwrap();
        let id = vault.store(Zeroizing::new(marker.to_vec())).unwrap();
        let file = vault.path(&id);
        drop(vault);
        assert!(!std::fs::read(&file)
            .unwrap()
            .windows(marker.len())
            .any(|s| s == marker));
        let reopened = Vault::at(path.clone()).unwrap();
        assert!(reopened.load(&id).unwrap().as_slice() == marker);
        drop(reopened);
        std::fs::remove_file(file).unwrap();
        std::fs::remove_dir(path.join("Secrets")).unwrap();
        std::fs::remove_dir(path).unwrap();
    }
}
