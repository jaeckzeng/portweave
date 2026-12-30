//! Fixed installation roots only. Keep verified handles through process creation.
use sha2::{Digest, Sha256};
use std::{
    ffi::{c_void, OsString},
    fs::{File, OpenOptions},
    io::{self, Read},
    os::windows::{
        ffi::OsStringExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Command,
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{Com::CoTaskMemFree, Threading::CREATE_NO_WINDOW},
    UI::Shell::{FOLDERID_ProgramFiles, FOLDERID_System, SHGetKnownFolderPath},
};
use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};
const ROOT: &str = r"SOFTWARE\PortWeave";
const EXE: &str = "ee115a1b833261034dcb2e5b862e6571f6dcedc084c555ea0df45ae7fd42c5e0";
const DLL: &str = "b4cbfd202d52ec0f094bfa328414c74b05b51234df95d2eb42e5fdb47160c9b5";
pub fn source() -> io::Result<String> {
    let (root, _) = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey(ROOT)?;
    match root.get_value::<String, _>("Client") {
        Ok(s) if matches!(s.as_str(), "system" | "bundled") => Ok(s),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok("bundled".into()),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}
pub fn select(name: &str) -> io::Result<()> {
    if !matches!(name, "system" | "bundled") {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .create_subkey(ROOT)?
        .0
        .set_value("Client", &name)
}
unsafe fn string(p: *const u16) -> OsString {
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1
    }
    OsString::from_wide(std::slice::from_raw_parts(p, n))
}
fn folder(system: bool) -> io::Result<PathBuf> {
    let mut p = null_mut();
    // SAFETY: shell allocates a null-terminated path on success.
    unsafe {
        if SHGetKnownFolderPath(
            if system {
                &FOLDERID_System
            } else {
                &FOLDERID_ProgramFiles
            },
            0,
            null_mut(),
            &mut p,
        ) < 0
        {
            return Err(io::Error::other("system folder unavailable"));
        }
        let path = PathBuf::from(string(p));
        CoTaskMemFree(p.cast());
        Ok(path)
    }
}

struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
unsafe fn trusted(sid: PSID) -> bool {
    let mut p = null_mut();
    if ConvertSidToStringSidW(sid, &mut p) == 0 {
        return false;
    }
    let _owned = Local(p.cast());
    matches!(
        string(p).to_str(),
        Some(
            "S-1-5-18"
                | "S-1-5-32-544"
                | "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        )
    )
}
fn protected(file: &File) -> bool {
    let (mut owner, mut acl, mut descriptor) = (null_mut(), null_mut(), null_mut());
    // SAFETY: the Win32 descriptor owns all referenced ACEs, owner and ACL.
    unsafe {
        if GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        ) != 0
        {
            return false;
        }
        let _owned = Local(descriptor);
        if acl.is_null() || owner.is_null() || !trusted(owner) {
            return false;
        }
        for i in 0..(*acl).AceCount {
            let mut ptr = null_mut();
            if GetAce(acl, i.into(), &mut ptr) == 0 {
                return false;
            }
            let header = &*ptr.cast::<ACE_HEADER>();
            if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0 || header.AceType == 1 {
                continue;
            }
            if header.AceType != 0 {
                return false;
            }
            let ace = &*ptr.cast::<ACCESS_ALLOWED_ACE>();
            // Generic all/write, delete, ACL/owner writes, file writes and delete-child.
            if ace.Mask & 0x500d0156 != 0
                && !trusted(std::ptr::addr_of!(ace.SidStart).cast_mut().cast())
            {
                return false;
            }
        }
        true
    }
}
fn hold(path: &Path, dir: bool, hash: Option<&str>) -> io::Result<File> {
    let mut f = OpenOptions::new()
        .read(true)
        .share_mode(if dir {
            FILE_SHARE_READ | FILE_SHARE_WRITE
        } else {
            FILE_SHARE_READ
        })
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let m = f.metadata()?;
    if m.is_dir() != dir
        || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !protected(&f)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if let Some(expected) = hash {
        let mut digest = Sha256::new();
        io::copy(&mut f.by_ref().take(64 * 1024 * 1024), &mut digest)?;
        if m.len() > 64 * 1024 * 1024 || format!("{:x}", digest.finalize()) != expected {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    Ok(f)
}
pub struct Client {
    pub path: PathBuf,
    _files: Vec<File>,
}
impl Client {
    pub fn resolve(name: &str) -> io::Result<Self> {
        let system = match name {
            "system" => true,
            "bundled" => false,
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        };
        let mut base = folder(system)?;
        let mut files = vec![hold(&base, true, None)?];
        if !system {
            base.push("PortWeave");
            files.push(hold(&base, true, None)?);
        }
        base.push(if system { "OpenSSH" } else { "OpenSSH-Win64" });
        files.push(hold(&base, true, None)?);
        let path = base.join("ssh.exe");
        files.push(hold(&path, false, (!system).then_some(EXE))?);
        let dll = base.join("libcrypto.dll");
        if !system || dll.try_exists()? {
            files.push(hold(&dll, false, (!system).then_some(DLL))?)
        }
        Ok(Self {
            path,
            _files: files,
        })
    }
    pub fn command(&self) -> io::Result<Command> {
        let mut cmd = Command::new(&self.path);
        cmd.creation_flags(CREATE_NO_WINDOW)
            .current_dir(self.path.parent().unwrap())
            .env("PATH", folder(true)?);
        Ok(cmd)
    }
    pub fn info(name: &str) -> io::Result<String> {
        let client = Self::resolve(name)?;
        let out = client.command()?.arg("-V").output()?;
        let version = String::from_utf8_lossy(if out.stderr.is_empty() {
            &out.stdout
        } else {
            &out.stderr
        });
        if !out.status.success()
            || !version.starts_with("OpenSSH")
            || version.trim().chars().any(char::is_control)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(format!(
            "client={name} path={} version={}",
            client.path.display(),
            version.trim()
        ))
    }
}
