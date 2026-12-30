//! Windows DPAPI secret protection for persisting sensitive tokens at rest.

#[cfg(windows)]
use windows_sys::Win32::Foundation::LocalFree;
#[cfg(windows)]
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN,
    CRYPT_INTEGER_BLOB as DATA_BLOB,
};

/// Encrypts `plain` using the current Windows user's DPAPI key.
#[cfg(windows)]
pub fn protect_secret(plain: &[u8]) -> Option<Vec<u8>> {
    let len = u32::try_from(plain.len()).ok()?;
    let input = DATA_BLOB {
        cbData: len,
        pbData: plain.as_ptr() as *mut u8,
    };
    let mut output = DATA_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return None;
    }

    if output.pbData.is_null() {
        return Some(Vec::new());
    }

    let slice = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) };
    let vec = slice.to_vec();
    if output.cbData > 0 {
        unsafe {
            std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
        }
    }
    unsafe {
        LocalFree(output.pbData as _);
    }
    Some(vec)
}

/// Decrypts a DPAPI-protected blob produced by [`protect_secret`].
#[cfg(windows)]
pub fn unprotect_secret(blob: &[u8]) -> Option<Vec<u8>> {
    let len = u32::try_from(blob.len()).ok()?;
    let input = DATA_BLOB {
        cbData: len,
        pbData: blob.as_ptr() as *mut u8,
    };
    let mut output = DATA_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return None;
    }

    if output.pbData.is_null() {
        return Some(Vec::new());
    }

    let slice = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) };
    let vec = slice.to_vec();
    if output.cbData > 0 {
        unsafe {
            std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
        }
    }
    unsafe {
        LocalFree(output.pbData as _);
    }
    Some(vec)
}

/// Non-Windows stub: DPAPI is unavailable, so callers fall back to plaintext with 0600 permissions.
#[cfg(not(windows))]
pub fn protect_secret(_plain: &[u8]) -> Option<Vec<u8>> {
    None
}

/// Non-Windows stub: DPAPI is unavailable.
#[cfg(not(windows))]
pub fn unprotect_secret(_blob: &[u8]) -> Option<Vec<u8>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn dpapi_round_trip_and_tamper_detection() {
        let secret = b"tok_dpapi_unit_test_secret_1234";
        let protected = protect_secret(secret).expect("CryptProtectData should succeed");
        assert_ne!(protected.as_slice(), secret);

        let unprotected = unprotect_secret(&protected).expect("CryptUnprotectData should succeed");
        assert_eq!(unprotected.as_slice(), secret);

        let mut tampered = protected.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert_ne!(
            unprotect_secret(&tampered).as_deref(),
            Some(secret.as_slice())
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn dpapi_stubs_return_none_on_non_windows() {
        assert!(protect_secret(b"secret").is_none());
        assert!(unprotect_secret(b"blob").is_none());
    }
}
