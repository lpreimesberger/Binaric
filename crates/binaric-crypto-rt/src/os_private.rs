// Copyright (c) 2026 Creative Artistic Technology Camp

//! Windows counterpart of mode 0600/0700 for files that hold secrets.

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER: i32 = 1;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
const SE_FILE_OBJECT: u32 = 1;
const SDDL_REVISION_1: u32 = 1;

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(h: *mut c_void) -> i32;
    fn LocalFree(p: *mut c_void) -> *mut c_void;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: i32,
        info: *mut c_void,
        len: u32,
        needed: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *mut c_void, out: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        out: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn GetSecurityDescriptorDacl(
        sd: *mut c_void,
        present: *mut i32,
        dacl: *mut *mut c_void,
        defaulted: *mut i32,
    ) -> i32;
    fn SetNamedSecurityInfoW(
        name: *mut u16,
        object_type: u32,
        info: u32,
        owner: *mut c_void,
        group: *mut c_void,
        dacl: *mut c_void,
        sacl: *mut c_void,
    ) -> u32;
}

/// The SID of the user this process runs as, e.g. `S-1-5-21-...`.
fn current_user_sid() -> io::Result<String> {
    // SAFETY: the token is closed on every path, the buffer is as large and as aligned as
    // `TOKEN_USER` needs, and the string is freed after it is copied.
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = [0u64; 32];
        let mut needed = 0;
        let len = std::mem::size_of_val(&buf) as u32;
        let ok = GetTokenInformation(token, TOKEN_USER, buf.as_mut_ptr().cast(), len, &mut needed);
        let err = io::Error::last_os_error();
        CloseHandle(token);
        if ok == 0 {
            return Err(err);
        }
        // TOKEN_USER starts with the pointer to the SID.
        let sid = *buf.as_ptr().cast::<*mut c_void>();
        let mut text = null_mut();
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let n = (0..).take_while(|&i| *text.add(i) != 0).count();
        let out = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
        LocalFree(text.cast());
        Ok(out)
    }
}

/// Lets only the current user, SYSTEM and Administrators open `path`, dropping whatever its
/// folder grants. Call it before writing the secret. A filesystem without permissions (FAT,
/// some network shares) is left as it is, as `chmod` does on Unix.
pub fn restrict_to_user(path: &Path) -> io::Result<()> {
    const ERROR_INVALID_FUNCTION: u32 = 1;
    const ERROR_NOT_SUPPORTED: u32 = 50;
    let inherit = if path.is_dir() { "OICI" } else { "" };
    let user = current_user_sid()?;
    let sddl: Vec<u16> =
        format!("D:P(A;{inherit};FA;;;{user})(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA)\0")
            .encode_utf16()
            .collect();
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: both strings are NUL-terminated and `sd` outlives `dacl`, which is only borrowed for
    // the synchronous `SetNamedSecurityInfoW` call before `LocalFree(sd)`.
    unsafe {
        let mut sd = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null::<u32>().cast_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl = null_mut();
        let ok = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
        if ok == 0 || present == 0 || dacl.is_null() {
            let err = if ok == 0 {
                io::Error::last_os_error()
            } else {
                io::Error::other("security descriptor missing DACL")
            };
            LocalFree(sd);
            return Err(err);
        }
        let info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        let rc = SetNamedSecurityInfoW(
            wide.as_mut_ptr(),
            SE_FILE_OBJECT,
            info,
            null_mut(),
            null_mut(),
            dacl,
            null_mut(),
        );
        LocalFree(sd);
        match rc {
            0 | ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED => Ok(()),
            _ => Err(io::Error::from_raw_os_error(rc as i32)),
        }
    }
}
