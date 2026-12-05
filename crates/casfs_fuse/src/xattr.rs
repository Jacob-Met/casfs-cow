//! Linux GETXATTR and LISTXATTR return either a size or bytes in a kernel
//! supplied capacity. Attribute names are raw C strings, values are binary.
use super::{call, dual_call};
use std::{ffi::{c_char, c_int, c_void, CStr}, io};

const MAX_REPLY: usize = 65_536;

fn error(errno: i32) -> io::Error { io::Error::from_raw_os_error(errno) }

unsafe fn name<'a>(ptr: *const c_char) -> io::Result<&'a [u8]> {
    if ptr.is_null() { return Err(error(22)); }
    Ok(CStr::from_ptr(ptr).to_bytes())
}

fn check_capacity(count: usize, capacity: usize) -> io::Result<c_int> {
    if count > MAX_REPLY { return Err(error(7)); }
    if capacity != 0 && capacity < count { return Err(error(34)); }
    Ok(count as c_int)
}

#[no_mangle]
unsafe extern "C" fn casfs_getxattr(ctx: *mut c_void, ino: u64, key: *const c_char,
                                    out: *mut u8, capacity: usize) -> c_int {
    dual_call(ctx, |s| {
        let bytes = s.overlay.user_xattr(ino, name(key)?)?;
        let count = check_capacity(bytes.len(), capacity)?;
        if capacity != 0 && !bytes.is_empty() {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
        }
        Ok(count)
    }, |paged| {
        let key = name(key)?;
        casfs_cli::overlay::check_user_xattr_name(key)?;
        let attrs = paged.attrs(ino)?;
        let bytes = attrs.get(key).ok_or_else(|| error(61))?;
        let count = check_capacity(bytes.len(), capacity)?;
        if capacity != 0 && !bytes.is_empty() {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
        }
        Ok(count)
    })
}

#[no_mangle]
unsafe extern "C" fn casfs_listxattr(ctx: *mut c_void, ino: u64, out: *mut u8, capacity: usize) -> c_int {
    dual_call(ctx, |s| {
        let size = s.overlay.user_xattr_names(ino)?.try_fold(0usize, |len, key| {
            let next = len + key.len() + 1;
            if next > MAX_REPLY { Err(error(7)) } else { Ok(next) }
        })?;
        let count = check_capacity(size, capacity)?;
        if capacity != 0 && size != 0 {
            let mut dest = std::slice::from_raw_parts_mut(out, size);
            for key in s.overlay.user_xattr_names(ino)? {
                let (entry, rest) = dest.split_at_mut(key.len() + 1);
                entry[..key.len()].copy_from_slice(key);
                entry[key.len()] = 0;
                dest = rest;
            }
        }
        Ok(count)
    }, |paged| {
        let attrs = paged.attrs(ino)?;
        let size = attrs.keys().map(|name| name.len() + 1).sum();
        let count = check_capacity(size, capacity)?;
        if capacity != 0 && size != 0 {
            let mut tail = std::slice::from_raw_parts_mut(out, size);
            for name in attrs.keys() {
                let (entry, rest) = tail.split_at_mut(name.len() + 1);
                entry[..name.len()].copy_from_slice(name);
                entry[name.len()] = 0;
                tail = rest;
            }
        }
        Ok(count)
    })
}

#[no_mangle]
unsafe extern "C" fn casfs_setxattr(ctx: *mut c_void, ino: u64, key: *const c_char,
                                    value: *const u8, size: usize, flags: c_int) -> c_int {
    call(ctx, |s| {
        if size > MAX_REPLY { return Err(error(7)); }
        let bytes = if size == 0 { &[] } else { std::slice::from_raw_parts(value, size) };
        s.overlay.set_user_xattr(ino, name(key)?, bytes, flags)?;
        Ok(0)
    })
}

#[no_mangle]
unsafe extern "C" fn casfs_removexattr(ctx: *mut c_void, ino: u64, key: *const c_char) -> c_int {
    call(ctx, |s| {
        s.overlay.remove_user_xattr(ino, name(key)?)?;
        Ok(0)
    })
}
