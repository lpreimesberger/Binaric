// Copyright (c) 2026 Creative Artistic Technology Camp

//! Host OS error codes as the Linux errno values Binaric programs are promised.

use std::io;

/// The errno for `err`, or `None` when it does not come from the operating system.
#[cfg(not(windows))]
pub fn os_errno(err: &io::Error) -> Option<i64> {
    err.raw_os_error().map(i64::from)
}

/// The errno for `err`, or `None` when it does not come from the operating system.
/// Win32 and Winsock codes without a counterpart become `EIO`.
#[cfg(windows)]
pub fn os_errno(err: &io::Error) -> Option<i64> {
    err.raw_os_error().map(errno_from_windows)
}

#[cfg(any(windows, test))]
fn errno_from_windows(code: i32) -> i64 {
    match code {
        // FILE_NOT_FOUND, PATH_NOT_FOUND, INVALID_DRIVE, BAD_NETPATH, BAD_NET_NAME
        2 | 3 | 15 | 53 | 67 => 2, // ENOENT
        193 => 8,                  // BAD_EXE_FORMAT: ENOEXEC
        6 => 9,                    // INVALID_HANDLE: EBADF
        8 | 14 => 12,              // NOT_ENOUGH_MEMORY, OUTOFMEMORY: ENOMEM
        5 | 1314 => 13,            // ACCESS_DENIED, PRIVILEGE_NOT_HELD: EACCES
        32 | 33 | 170 => 16,       // SHARING_VIOLATION, LOCK_VIOLATION, BUSY: EBUSY
        80 | 183 => 17,            // FILE_EXISTS, ALREADY_EXISTS: EEXIST
        17 => 18,                  // NOT_SAME_DEVICE: EXDEV
        267 => 20,                 // DIRECTORY: ENOTDIR
        // INVALID_PARAMETER, INVALID_NAME, NEGATIVE_SEEK, BAD_PATHNAME
        87 | 123 | 131 | 161 => 22, // EINVAL
        4 => 24,                    // TOO_MANY_OPEN_FILES: EMFILE
        223 => 27,                  // FILE_TOO_LARGE: EFBIG
        39 | 112 => 28,             // HANDLE_DISK_FULL, DISK_FULL: ENOSPC
        19 => 30,                   // WRITE_PROTECT: EROFS
        109 | 232 | 233 => 32,      // BROKEN_PIPE, NO_DATA, PIPE_NOT_CONNECTED: EPIPE
        111 | 206 => 36,            // BUFFER_OVERFLOW, FILENAME_EXCED_RANGE: ENAMETOOLONG
        145 => 39,                  // DIR_NOT_EMPTY: ENOTEMPTY
        1920 | 1921 => 40,          // CANT_ACCESS_FILE, CANT_RESOLVE_FILENAME: ELOOP

        // Winsock
        10004 => 4,          // EINTR
        10009 => 9,          // EBADF
        10013 => 13,         // EACCES
        10014 => 14,         // EFAULT
        10022 => 22,         // EINVAL
        10024 => 24,         // EMFILE
        10035 => 11,         // EWOULDBLOCK: EAGAIN
        10036 => 115,        // EINPROGRESS
        10037 => 114,        // EALREADY
        10038 => 88,         // ENOTSOCK
        10039 => 89,         // EDESTADDRREQ
        10040 => 90,         // EMSGSIZE
        10041 => 91,         // EPROTOTYPE
        10042 => 92,         // ENOPROTOOPT
        10043 => 93,         // EPROTONOSUPPORT
        10045 => 95,         // EOPNOTSUPP
        10047 => 97,         // EAFNOSUPPORT
        10048 => 98,         // EADDRINUSE
        10049 => 99,         // EADDRNOTAVAIL
        10050 => 100,        // ENETDOWN
        10051 => 101,        // ENETUNREACH
        10052 => 102,        // ENETRESET
        10053 => 103,        // ECONNABORTED
        10054 => 104,        // ECONNRESET
        10055 => 105,        // ENOBUFS
        10056 => 106,        // EISCONN
        10057 => 107,        // ENOTCONN
        10058 => 32,         // ESHUTDOWN: EPIPE, as Linux reports a write after shutdown
        10060 | 121 => 110,  // TIMEDOUT, SEM_TIMEOUT: ETIMEDOUT
        1225 | 10061 => 111, // CONNECTION_REFUSED: ECONNREFUSED
        10064 => 112,        // EHOSTDOWN
        10065 | 1232 => 113, // HOST_UNREACHABLE: EHOSTUNREACH
        1231 => 101,         // NETWORK_UNREACHABLE: ENETUNREACH
        11001 | 11004 => 2,  // HOST_NOT_FOUND, NO_DATA: ENOENT
        11002 => 11,         // TRY_AGAIN: EAGAIN
        _ => 5,              // EIO
    }
}

#[cfg(test)]
mod tests {
    use super::errno_from_windows;

    #[test]
    fn windows_codes_map_to_linux_errno() {
        for (code, errno) in [
            (2, 2),
            (3, 2),
            (5, 13),
            (183, 17),
            (145, 39),
            (232, 32),
            (10048, 98),
            (10054, 104),
            (10060, 110),
            (10061, 111),
            (999_999, 5),
        ] {
            assert_eq!(errno_from_windows(code), errno, "code {code}");
        }
    }
}
