//! Key memory that the OS will not swap out, and that is wiped on drop.
//!
//! On Unix `mlock` stops the pages from going to swap; on Windows `VirtualLock`
//! does the same. `Zeroize` writes zeros when the buffer is dropped.
//!
//! Locking can fail (RLIMIT_MEMLOCK is small by default). A failure is reported,
//! not ignored, and the caller must decide whether to continue.

use zeroize::Zeroize;

/// A locked, self-zeroing byte buffer for passphrases and keys.
pub struct SecretBox {
    bytes: Vec<u8>,
    locked: bool,
}

impl SecretBox {
    pub fn new(bytes: Vec<u8>) -> Self {
        let locked = lock_pages(&bytes);
        Self { bytes, locked }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }

    pub fn unlock_pages(&mut self) {
        if self.locked {
            unlock_pages(&self.bytes);
            self.locked = false;
        }
    }
}

impl Drop for SecretBox {
    fn drop(&mut self) {
        self.bytes.zeroize();
        self.unlock_pages();
    }
}

#[cfg(unix)]
fn lock_pages(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    unsafe { libc::mlock(bytes.as_ptr() as *const libc::c_void, bytes.len()) == 0 }
}

#[cfg(unix)]
fn unlock_pages(bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    unsafe {
        libc::munlock(bytes.as_ptr() as *const libc::c_void, bytes.len());
    }
}

#[cfg(windows)]
fn lock_pages(bytes: &[u8]) -> bool {
    use winapi::um::memoryapi::VirtualLock;
    if bytes.is_empty() {
        return true;
    }
    unsafe { VirtualLock(bytes.as_ptr() as *mut _, bytes.len()) != 0 }
}

#[cfg(windows)]
fn unlock_pages(bytes: &[u8]) {
    use winapi::um::memoryapi::VirtualUnlock;
    if bytes.is_empty() {
        return;
    }
    unsafe {
        VirtualUnlock(bytes.as_ptr() as *mut _, bytes.len());
    }
}

#[cfg(not(any(unix, windows)))]
fn lock_pages(_bytes: &[u8]) -> bool {
    false
}

#[cfg(not(any(unix, windows)))]
fn unlock_pages(_bytes: &[u8]) {}
