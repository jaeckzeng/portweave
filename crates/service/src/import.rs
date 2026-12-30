//! Interactive file loading runs only in the local client. The service accepts
//! a fixed-size validated keypair, never an import path or passphrase.

use ssh_key::{HashAlg, PrivateKey};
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
pub const SESSION: &[u8] = b"\xffED2";
#[derive(Clone, Copy)]
pub enum Consent {
    Managed,
    Session,
}
const LIMIT: u64 = 64 * 1024;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn submit(
    path: &Path,
    prompt: impl FnOnce() -> Result<Zeroizing<String>>,
    confirm: impl FnOnce(&str) -> Option<Consent>,
) -> Result<String> {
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
    let header = match confirm(&key.public_key().fingerprint(HashAlg::Sha256).to_string()) {
        Some(Consent::Managed) => IMPORT,
        Some(Consent::Session) => SESSION,
        None => return Err("已取消导入".into()),
    };
    let mut packet = Zeroizing::new(Vec::with_capacity(IMPORT.len() + 64));
    packet.extend_from_slice(header);
    packet.extend_from_slice(Zeroizing::new(pair.to_bytes()).as_ref());
    crate::ipc::exchange(&packet)
}

use std::os::windows::ffi::OsStringExt;
use windows_sys::{
    core::w,
    Win32::{
        Security::Credentials::*,
        UI::{Controls::Dialogs::*, WindowsAndMessaging::*},
    },
};

fn password() -> Result<Zeroizing<String>> {
    let info = CREDUI_INFOW {
        cbSize: std::mem::size_of::<CREDUI_INFOW>() as u32,
        pszCaptionText: w!("PortWeave · 导入 SSH 私钥"),
        pszMessageText: w!("输入私钥口令，仅本次用于本机解密。请勿输入 Windows 账户密码。"),
        ..Default::default()
    };
    let mut buf = Zeroizing::new([0u16; 256]);
    let mut user = [0u16; 514];
    for (slot, c) in user.iter_mut().zip("OpenSSH".encode_utf16()) {
        *slot = c;
    }
    let mut save = 0;
    // SAFETY: all buffers and UI strings remain live for this synchronous prompt.
    let result = unsafe {
        CredUIPromptForCredentialsW(
            &info,
            w!("PortWeave SSH"),
            std::ptr::null(),
            0,
            user.as_mut_ptr(),
            user.len() as u32,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut save,
            CREDUI_FLAGS_DO_NOT_PERSIST
                | CREDUI_FLAGS_ALWAYS_SHOW_UI
                | CREDUI_FLAGS_GENERIC_CREDENTIALS
                | CREDUI_FLAGS_KEEP_USERNAME,
        )
    };
    if result != 0 {
        return Err("口令输入已取消或不可用".into());
    }
    let len = buf.iter().position(|c| *c == 0).ok_or("口令过长")?;
    Ok(Zeroizing::new(String::from_utf16(&buf[..len])?))
}

pub fn choose() -> Result<String> {
    let mut path = vec![0u16; 32768];
    let mut dialog = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        lpstrFile: path.as_mut_ptr(),
        nMaxFile: path.len() as u32,
        lpstrTitle: w!("选择本机 OpenSSH Ed25519 私钥"),
        Flags: OFN_FILEMUSTEXIST
            | OFN_PATHMUSTEXIST
            | OFN_NOCHANGEDIR
            | OFN_DONTADDTORECENT
            | OFN_EXPLORER
            | OFN_NODEREFERENCELINKS,
        ..Default::default()
    };
    // SAFETY: path has nMaxFile UTF-16 units and outlives the modal dialog.
    if unsafe { GetOpenFileNameW(&mut dialog) } == 0 {
        return Err("未选择私钥".into());
    }
    let len = path.iter().position(|c| *c == 0).ok_or("路径过长")?;
    let chosen = std::ffi::OsString::from_wide(&path[..len]);
    submit(Path::new(&chosen), password, |fingerprint| {
        let message:Vec<u16>=format!("公钥指纹 {fingerprint}\n\n是否允许 PortWeave 服务加密保存此私钥并在无人登录时使用？\n选“是”授权托管。选“否”仅在本次服务运行期间解锁，服务重启后需要重新导入同一把密钥，不能无人值守恢复。选“取消”放弃导入。\n原文件不会修改，后续变更不会自动同步。系统管理员仍可访问服务。\0").encode_utf16().collect();
        // SAFETY: message is NUL terminated and valid until MessageBoxW returns.
        unsafe {
            match MessageBoxW(
                std::ptr::null_mut(),
                message.as_ptr(),
                w!("PortWeave · 确认私钥托管"),
                MB_YESNOCANCEL | MB_DEFBUTTON3 | MB_ICONWARNING,
            ) {
                IDYES => Some(Consent::Managed),
                IDNO => Some(Consent::Session),
                _ => None,
            }
        }
    })
}
