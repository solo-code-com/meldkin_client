//! Windows Credential Manager storage for persisting sensitive tokens in the OS keychain.

#[cfg(windows)]
use windows_sys::Win32::Foundation::FILETIME;
#[cfg(windows)]
use windows_sys::Win32::Security::Credentials::{
    CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
    CRED_TYPE_GENERIC,
};
#[cfg(windows)]
use zeroize::Zeroize;

/// Maximum credential blob size supported by Windows Credential Manager (`CRED_MAX_CREDENTIAL_BLOB_SIZE`).
#[cfg(windows)]
const CRED_MAX_CREDENTIAL_BLOB_SIZE: usize = 2560;

/// Serializes Windows Credential Manager API calls across threads.
#[cfg(windows)]
static WINCRED_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Returns the Windows Credential Manager target name for a given device ID.
pub fn credential_target(device_id: &str) -> String {
    format!("meldkin-device-token-{}", device_id.trim())
}

/// Writes `secret` to Windows Credential Manager under `target`.
#[cfg(windows)]
pub fn write_secret(target: &str, secret: &[u8]) -> bool {
    let _guard = WINCRED_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if secret.len() > CRED_MAX_CREDENTIAL_BLOB_SIZE {
        return false;
    }

    let target_w: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
    let mut copy = secret.to_vec();

    let cred = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target_w.as_ptr() as *mut u16,
        Comment: std::ptr::null_mut(),
        LastWritten: FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
        CredentialBlobSize: copy.len() as u32,
        CredentialBlob: copy.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: std::ptr::null_mut(),
        TargetAlias: std::ptr::null_mut(),
        UserName: std::ptr::null_mut(),
    };

    let ok = unsafe { CredWriteW(&cred, 0) != 0 };
    copy.zeroize();
    ok
}

/// Reads the secret stored in Windows Credential Manager under `target`.
#[cfg(windows)]
pub fn read_secret(target: &str) -> Option<Vec<u8>> {
    let _guard = WINCRED_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let target_w: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
    let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();

    let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
    if ok == 0 || cred_ptr.is_null() {
        return None;
    }

    let result = unsafe {
        let cred = &*cred_ptr;
        if cred.CredentialBlobSize == 0 || cred.CredentialBlob.is_null() {
            Vec::new()
        } else {
            std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize)
                .to_vec()
        }
    };

    unsafe {
        CredFree(cred_ptr as *const core::ffi::c_void);
    }

    Some(result)
}

/// Deletes the credential stored in Windows Credential Manager under `target`.
#[cfg(windows)]
pub fn delete_secret(target: &str) -> bool {
    let _guard = WINCRED_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let target_w: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) != 0 }
}

/// Non-Windows stub: Windows Credential Manager is unavailable.
#[cfg(not(windows))]
pub fn write_secret(_target: &str, _secret: &[u8]) -> bool {
    false
}

/// Non-Windows stub: Windows Credential Manager is unavailable.
#[cfg(not(windows))]
pub fn read_secret(_target: &str) -> Option<Vec<u8>> {
    None
}

/// Non-Windows stub: Windows Credential Manager is unavailable.
#[cfg(not(windows))]
pub fn delete_secret(_target: &str) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn wincred_roundtrip_and_delete() {
        let target = format!("meldkin-test-{}", uuid::Uuid::new_v4());
        assert!(write_secret(&target, b"tok_keychain_1"));
        assert_eq!(read_secret(&target), Some(b"tok_keychain_1".to_vec()));

        assert!(write_secret(&target, b"tok_keychain_2"));
        assert_eq!(read_secret(&target), Some(b"tok_keychain_2".to_vec()));

        assert!(delete_secret(&target));
        assert_eq!(read_secret(&target), None);
    }

    #[cfg(not(windows))]
    #[test]
    fn wincred_stubs_return_none_or_false() {
        assert!(!write_secret("meldkin-test", b"secret"));
        assert_eq!(read_secret("meldkin-test"), None);
        assert!(!delete_secret("meldkin-test"));
    }
}
