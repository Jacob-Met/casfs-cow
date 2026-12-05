//! Default OpenSSL one-shot and EVP streaming paths.
use crate::ObjectId;
use std::{
    ffi::c_void,
    io::{self, ErrorKind},
    os::raw::{c_int, c_uint},
    ptr::{self, NonNull},
};

#[link(name = "crypto")]
extern "C" {
    fn SHA256(input: *const u8, len: usize, output: *mut u8) -> *mut u8;
    fn EVP_MD_CTX_new() -> *mut c_void;
    fn EVP_MD_CTX_free(ctx: *mut c_void);
    fn EVP_sha256() -> *const c_void;
    fn EVP_DigestInit_ex(ctx: *mut c_void, md: *const c_void, engine: *mut c_void) -> c_int;
    fn EVP_DigestUpdate(ctx: *mut c_void, data: *const c_void, size: usize) -> c_int;
    fn EVP_DigestFinal_ex(ctx: *mut c_void, md: *mut u8, size: *mut c_uint) -> c_int;
}

fn crypto_error() -> io::Error {
    io::Error::new(ErrorKind::Other, "libcrypto SHA-256 failed")
}

pub(super) struct Digest(NonNull<c_void>);

impl Digest {
    pub(super) fn new() -> io::Result<Self> {
        // SAFETY: OpenSSL owns allocation details. This wrapper frees the unique
        // context even if initialization fails and never shares it with a thread.
        let ctx = Self(NonNull::new(unsafe { EVP_MD_CTX_new() }).ok_or_else(crypto_error)?);
        let result = unsafe { EVP_DigestInit_ex(ctx.0.as_ptr(), EVP_sha256(), ptr::null_mut()) };
        if result != 1 {
            return Err(crypto_error());
        }
        Ok(ctx)
    }

    pub(super) fn update(&mut self, data: &[u8]) -> io::Result<()> {
        // SAFETY: initialized context, and data is readable for its entire length.
        let result = unsafe { EVP_DigestUpdate(self.0.as_ptr(), data.as_ptr().cast(), data.len()) };
        if result != 1 {
            return Err(crypto_error());
        }
        Ok(())
    }

    pub(super) fn finish(self) -> io::Result<ObjectId> {
        let mut bytes = [0; 32];
        let mut size = 0;
        // SAFETY: this context uses SHA-256, whose output is exactly 32 bytes.
        let result = unsafe { EVP_DigestFinal_ex(self.0.as_ptr(), bytes.as_mut_ptr(), &mut size) };
        if result != 1 || size != 32 {
            return Err(crypto_error());
        }
        Ok(ObjectId(bytes))
    }
}

impl Drop for Digest {
    fn drop(&mut self) {
        // SAFETY: the wrapper owns the live allocation and is never cloned.
        unsafe { EVP_MD_CTX_free(self.0.as_ptr()) }
    }
}

pub(crate) const BACKEND_NAME: &str = "openssl-evp";

pub(crate) fn hash_bytes(data: &[u8]) -> io::Result<ObjectId> {
    super::checked_length(0, data.len())?;
    let mut digest = [0u8; 32];
    // SAFETY: data has len readable bytes; digest has exactly 32 writable bytes;
    // SHA256 does not retain either pointer and the buffers do not overlap.
    let res = unsafe { SHA256(data.as_ptr(), data.len(), digest.as_mut_ptr()) };
    if res.is_null() {
        return Err(crypto_error());
    }
    Ok(ObjectId(digest))
}
