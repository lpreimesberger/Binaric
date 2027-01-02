/* Windows layer under llvm_shim.c: the POSIX calls the shim makes, over Win32 and Winsock.
 *
 * It is pasted into the generated C on Windows only. Descriptors are small ints into a table
 * of files, directories and sockets, and `errno` is set to Linux numbers because the shim
 * hands it straight to Binaric programs. MinGW and MSVC headers both work.
 *
 * The filesystem sandbox walks a path one component at a time and refuses symlinks and
 * junctions, like `src/os_host.rs`. As there, it is not race-free against another process
 * that swaps a directory for a junction during the walk. */
#define __USE_MINGW_ANSI_STDIO 1
#define _CRT_SECURE_NO_WARNINGS 1
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <windows.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <io.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>

#define BW_UNUSED __attribute__((unused))
#ifdef _MSC_VER
typedef SSIZE_T ssize_t;
#endif

/* The numbers programs see are Linux's, whatever this C library uses. */
#undef EAGAIN
#undef EWOULDBLOCK
#undef ETIMEDOUT
#define EAGAIN 11
#define EWOULDBLOCK 11
#define ETIMEDOUT 110

/* Keep in step with crates/binaric-crypto-rt/src/os_errno.rs. */
static int bw_errno_of(DWORD code) {
    switch (code) {
        case 2: case 3: case 15: case 53: case 67: return 2;
        case 193: return 8;
        case 6: return 9;
        case 8: case 14: return 12;
        case 5: case 1314: return 13;
        case 32: case 33: case 170: return 16;
        case 80: case 183: return 17;
        case 17: return 18;
        case 267: return 20;
        case 87: case 123: case 131: case 161: return 22;
        case 4: return 24;
        case 223: return 27;
        case 39: case 112: return 28;
        case 19: return 30;
        case 109: case 232: case 233: return 32;
        case 111: case 206: return 36;
        case 145: return 39;
        case 1920: case 1921: return 40;
        case 10004: return 4;
        case 10009: return 9;
        case 10013: return 13;
        case 10014: return 14;
        case 10022: return 22;
        case 10024: return 24;
        case 10035: return 11;
        case 10036: return 115;
        case 10037: return 114;
        case 10038: return 88;
        case 10039: return 89;
        case 10040: return 90;
        case 10041: return 91;
        case 10042: return 92;
        case 10043: return 93;
        case 10045: return 95;
        case 10047: return 97;
        case 10048: return 98;
        case 10049: return 99;
        case 10050: return 100;
        case 10051: case 1231: return 101;
        case 10052: return 102;
        case 10053: return 103;
        case 10054: return 104;
        case 10055: return 105;
        case 10056: return 106;
        case 10057: return 107;
        case 10058: return 32;
        case 121: case 10060: return 110;
        case 1225: case 10061: return 111;
        case 10064: return 112;
        case 10065: case 1232: return 113;
        case 11001: case 11004: return 2;
        case 11002: return 11;
        default: return 5;
    }
}

static int bw_fail(DWORD code) {
    errno = bw_errno_of(code);
    return -1;
}

/* ---- UTF-8 ------------------------------------------------------------------------- */

static wchar_t *bw_wide(const char *s) {
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    if (n <= 0) { errno = 22; return NULL; }
    wchar_t *w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (!w) { errno = 12; return NULL; }
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, n);
    return w;
}

static char *bw_utf8(const wchar_t *w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 0) { errno = 22; return NULL; }
    char *s = (char *)malloc((size_t)n);
    if (!s) { errno = 12; return NULL; }
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL);
    return s;
}

/* ---- Threads ----------------------------------------------------------------------- */

typedef SRWLOCK bw_mutex_t;
typedef CONDITION_VARIABLE bw_cond_t;
typedef int bw_attr_t;
typedef HANDLE bw_thread_t;
#define pthread_mutex_t bw_mutex_t
#define pthread_cond_t bw_cond_t
#define pthread_key_t DWORD
#define pthread_attr_t bw_attr_t
#define pthread_t bw_thread_t
#undef PTHREAD_MUTEX_INITIALIZER
#undef PTHREAD_COND_INITIALIZER
#define PTHREAD_MUTEX_INITIALIZER SRWLOCK_INIT
#define PTHREAD_COND_INITIALIZER CONDITION_VARIABLE_INIT
#define pthread_mutex_init(m, a) InitializeSRWLock(m)
#define pthread_mutex_destroy(m) ((void)(m))
#define pthread_mutex_lock(m) AcquireSRWLockExclusive(m)
#define pthread_mutex_unlock(m) ReleaseSRWLockExclusive(m)
#define pthread_cond_init(c, a) InitializeConditionVariable(c)
#define pthread_cond_destroy(c) ((void)(c))
#define pthread_cond_signal(c) WakeConditionVariable(c)
#define pthread_cond_broadcast(c) WakeAllConditionVariable(c)
#define pthread_cond_wait(c, m) ((void)SleepConditionVariableSRW((c), (m), INFINITE, 0))
#define pthread_key_create(k, d) ((void)(*(k) = TlsAlloc()))
#define pthread_getspecific(k) TlsGetValue(k)
#define pthread_setspecific(k, v) ((void)TlsSetValue((k), (void *)(v)))
#define PTHREAD_CREATE_DETACHED 1
#define pthread_attr_init(a) ((void)(*(a) = 0))
#define pthread_attr_setdetachstate(a, s) ((void)(*(a) = (s)))
#define pthread_attr_destroy(a) ((void)(a))

typedef struct { void *(*fn)(void *); void *arg; } BwStart;

static DWORD WINAPI bw_thread_main(LPVOID p) {
    BwStart s = *(BwStart *)p;
    free(p);
    (void)s.fn(s.arg);
    return 0;
}

/* Always detached, with the 8 MiB stack Linux threads get. */
static BW_UNUSED int bw_thread_create(HANDLE *out, void *(*fn)(void *), void *arg) {
    BwStart *s = (BwStart *)malloc(sizeof(*s));
    if (!s) { return 12; }
    s->fn = fn;
    s->arg = arg;
    HANDLE h = CreateThread(NULL, 8u * 1024u * 1024u, bw_thread_main, s, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (!h) { free(s); return 11; }
    CloseHandle(h);
    *out = NULL;
    return 0;
}
#define pthread_create(t, a, f, p) bw_thread_create((t), (f), (p))

/* ---- Clocks ------------------------------------------------------------------------ */

#undef CLOCK_REALTIME
#undef CLOCK_MONOTONIC
#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1

static BW_UNUSED int bw_clock_gettime(int id, struct timespec *ts) {
    if (id == CLOCK_REALTIME) {
        FILETIME ft;
        GetSystemTimePreciseAsFileTime(&ft);
        int64_t t = (int64_t)(((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime) - 116444736000000000LL;
        ts->tv_sec = (time_t)(t / 10000000);
        ts->tv_nsec = (long)((t % 10000000) * 100);
    } else {
        LARGE_INTEGER c, f;
        QueryPerformanceCounter(&c);
        QueryPerformanceFrequency(&f);
        ts->tv_sec = (time_t)(c.QuadPart / f.QuadPart);
        ts->tv_nsec = (long)((c.QuadPart % f.QuadPart) * 1000000000LL / f.QuadPart);
    }
    return 0;
}

static BW_UNUSED void bw_nanosleep(const struct timespec *req) {
    uint64_t ms = (uint64_t)req->tv_sec * 1000u + ((uint64_t)req->tv_nsec + 999999u) / 1000000u;
    while (ms > 0u) {
        DWORD step = ms > 0x7fffffffu ? 0x7fffffffu : (DWORD)ms;
        Sleep(step);
        ms -= step;
    }
}
#define clock_gettime(id, ts) bw_clock_gettime((id), (ts))
#define nanosleep(req, rem) bw_nanosleep(req)

/* ---- Environment ------------------------------------------------------------------- */

typedef struct BwEnv { struct BwEnv *next; char *name; char *value; } BwEnv;
static BwEnv *g_bw_env = NULL;
static SRWLOCK g_bw_env_mu = SRWLOCK_INIT;

/* `getenv` in UTF-8. Values are cached so a pointer, once returned, stays valid. */
static BW_UNUSED char *bw_getenv(const char *name) {
    wchar_t *wn = bw_wide(name);
    if (!wn) { return NULL; }
    wchar_t *wv = NULL;
    DWORD cap = 256;
    for (;;) {
        wchar_t *grown = (wchar_t *)realloc(wv, cap * sizeof(wchar_t));
        if (!grown) { free(wv); free(wn); return NULL; }
        wv = grown;
        SetLastError(0);
        DWORD n = GetEnvironmentVariableW(wn, wv, cap);
        if (n == 0 && GetLastError() != 0) { free(wv); free(wn); return NULL; }
        if (n < cap) { break; }
        cap = n + 1;
    }
    free(wn);
    char *v = bw_utf8(wv);
    free(wv);
    if (!v) { return NULL; }
    AcquireSRWLockExclusive(&g_bw_env_mu);
    BwEnv *e = g_bw_env;
    while (e && !(strcmp(e->name, name) == 0 && strcmp(e->value, v) == 0)) { e = e->next; }
    if (e) {
        free(v);
        v = e->value;
    } else {
        e = (BwEnv *)malloc(sizeof(*e));
        char *nm = (char *)malloc(strlen(name) + 1u);
        if (e && nm) {
            strcpy(nm, name);
            e->name = nm;
            e->value = v;
            e->next = g_bw_env;
            g_bw_env = e;
        } else {
            free(e); free(nm); free(v);
            v = NULL;
        }
    }
    ReleaseSRWLockExclusive(&g_bw_env_mu);
    return v;
}

static BW_UNUSED int bw_setenv(const char *name, const char *value) {
    wchar_t *wn = bw_wide(name);
    wchar_t *wv = wn ? bw_wide(value) : NULL;
    int ok = wv && SetEnvironmentVariableW(wn, wv);
    free(wn); free(wv);
    return ok ? 0 : -1;
}
#define getenv(n) bw_getenv(n)
#define setenv(n, v, o) bw_setenv((n), (v))

/* ---- Descriptor table -------------------------------------------------------------- */

enum { BW_FREE = 0, BW_FILE, BW_DIR, BW_SOCK };
typedef struct {
    int kind;
    int append;
    HANDLE h;
    SOCKET s;
    wchar_t *path; /* directories: the full \\?\ path */
} BwFd;

#define BW_MAX_FDS 16384
static BwFd g_bw_fds[BW_MAX_FDS];
static int g_bw_fd_hint = 0;
static SRWLOCK g_bw_fd_mu = SRWLOCK_INIT;

static int bw_fd_put(BwFd f) {
    AcquireSRWLockExclusive(&g_bw_fd_mu);
    int fd = -1;
    for (int n = 0; n < BW_MAX_FDS; n++) {
        int i = (g_bw_fd_hint + n) % BW_MAX_FDS;
        if (g_bw_fds[i].kind == BW_FREE) {
            g_bw_fds[i] = f;
            g_bw_fd_hint = (i + 1) % BW_MAX_FDS;
            fd = i;
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_bw_fd_mu);
    if (fd < 0) { errno = 24; }
    return fd;
}

static BwFd bw_fd_get(int fd, int take) {
    BwFd f;
    memset(&f, 0, sizeof(f));
    if (fd < 0 || fd >= BW_MAX_FDS) { return f; }
    AcquireSRWLockExclusive(&g_bw_fd_mu);
    f = g_bw_fds[fd];
    if (take) { memset(&g_bw_fds[fd], 0, sizeof(BwFd)); }
    ReleaseSRWLockExclusive(&g_bw_fd_mu);
    return f;
}

static void bw_fd_drop(BwFd f) {
    if (f.kind == BW_SOCK) { closesocket(f.s); }
    else if (f.kind != BW_FREE && f.h && f.h != INVALID_HANDLE_VALUE) { CloseHandle(f.h); }
    free(f.path);
}

static BW_UNUSED int bw_close(int fd) {
    BwFd f = bw_fd_get(fd, 1);
    if (f.kind == BW_FREE) { errno = 9; return -1; }
    bw_fd_drop(f);
    return 0;
}

/* The socket behind a connection, for the Rust TLS runtime. Handles fit in 32 bits. */
static BW_UNUSED int32_t bw_native_socket(int fd) {
    BwFd f = bw_fd_get(fd, 0);
    return f.kind == BW_SOCK ? (int32_t)(intptr_t)f.s : -1;
}
#define BINARIC_NATIVE_SOCKET(fd) bw_native_socket(fd)

/* ---- Files ------------------------------------------------------------------------- */

#undef O_RDONLY
#undef O_WRONLY
#undef O_RDWR
#undef O_CREAT
#undef O_EXCL
#undef O_TRUNC
#undef O_APPEND
#undef O_DIRECTORY
#undef O_NOFOLLOW
#undef O_CLOEXEC
#undef O_PATH
#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_CREAT 0x40
#define O_EXCL 0x80
#define O_TRUNC 0x200
#define O_APPEND 0x400
#define O_DIRECTORY 0x10000
#define O_NOFOLLOW 0x20000
#define O_CLOEXEC 0x80000
#define O_PATH 0x200000
#define AT_REMOVEDIR 0x200

struct bw_stat_t {
    int st_mode; /* 1 file, 2 directory, 3 other */
    int64_t st_size;
    struct timespec st_mtim;
};
typedef struct bw_stat_t BwStat;
#undef S_ISREG
#undef S_ISDIR
#define S_ISREG(m) ((m) == 1)
#define S_ISDIR(m) ((m) == 2)

#define BW_SHARE (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)

/* Opens a trusted host path (the --fs-root directory itself). */
static BW_UNUSED int bw_open_root(const char *path) {
    wchar_t *w = bw_wide(path);
    if (!w) { return -1; }
    BwFd f;
    memset(&f, 0, sizeof(f));
    f.kind = BW_DIR;
    f.h = CreateFileW(w, FILE_READ_ATTRIBUTES, BW_SHARE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    DWORD code = GetLastError();
    free(w);
    if (f.h == INVALID_HANDLE_VALUE) { return bw_fail(code); }
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(f.h, &info) || !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        bw_fd_drop(f);
        errno = 20;
        return -1;
    }
    DWORD n = GetFinalPathNameByHandleW(f.h, NULL, 0, 0);
    f.path = (wchar_t *)malloc(((size_t)n + 1u) * sizeof(wchar_t));
    if (!f.path || n == 0 || GetFinalPathNameByHandleW(f.h, f.path, n + 1, 0) == 0) {
        code = GetLastError();
        bw_fd_drop(f);
        return bw_fail(code);
    }
    int fd = bw_fd_put(f);
    if (fd < 0) { bw_fd_drop(f); }
    return fd;
}

/* Attributes of `path` itself. Fails with ELOOP on a symlink or junction. */
static int bw_probe(const wchar_t *path, DWORD *attrs) {
    HANDLE h = CreateFileW(path, FILE_READ_ATTRIBUTES, BW_SHARE, NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) { return bw_fail(GetLastError()); }
    FILE_ATTRIBUTE_TAG_INFO tag;
    int ok = GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag));
    DWORD code = GetLastError();
    CloseHandle(h);
    if (!ok) { return bw_fail(code); }
    /* Bit 29 marks reparse points that stand for another path. */
    if ((tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && (tag.ReparseTag & 0x20000000u)) {
        errno = 40;
        return -1;
    }
    *attrs = tag.FileAttributes;
    return 0;
}

/* `dir\rel` for a sandbox-relative `rel`, with every parent checked. NULL sets errno. */
static wchar_t *bw_beneath(int dirfd, const char *rel) {
    BwFd d = bw_fd_get(dirfd, 0);
    if (d.kind != BW_DIR || !d.path) { errno = 9; return NULL; }
    if (rel[0] == '\0') { errno = 22; return NULL; }
    if (rel[0] == '/' || strchr(rel, '\\') || strchr(rel, ':')) { errno = 18; return NULL; }
    wchar_t *w = bw_wide(rel);
    if (!w) { return NULL; }
    size_t base = wcslen(d.path);
    wchar_t *out = (wchar_t *)malloc((base + wcslen(w) + 2u) * sizeof(wchar_t));
    if (!out) { free(w); errno = 12; return NULL; }
    memcpy(out, d.path, (base + 1u) * sizeof(wchar_t));
    int err = 0;
    const wchar_t *p = w;
    /* Lexical checks come first, so a bad path fails the same way whatever exists. */
    for (const wchar_t *q = w;;) {
        size_t n = wcscspn(q, L"/");
        if (n == 0u) { err = 22; }
        if (n == 2u && q[0] == L'.' && q[1] == L'.') { err = 18; break; }
        if (q[n] == L'\0') { break; }
        q += n + 1u;
    }
    while (err == 0) {
        size_t n = wcscspn(p, L"/");
        int last = p[n] == L'\0';
        if (!(n == 1u && p[0] == L'.')) {
            if (out[base - 1u] != L'\\') { out[base++] = L'\\'; }
            memcpy(out + base, p, n * sizeof(wchar_t));
            base += n;
            out[base] = L'\0';
            DWORD attrs = 0;
            if (!last) {
                if (bw_probe(out, &attrs) != 0) { err = errno; }
                else if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) { err = 20; }
            }
        }
        if (last) { break; }
        p += n + 1u;
    }
    free(w);
    if (err != 0) { free(out); errno = err; return NULL; }
    return out;
}

static BW_UNUSED int bw_open_beneath(int dirfd, const char *rel, uint64_t flags) {
    wchar_t *path = bw_beneath(dirfd, rel);
    if (!path) { return -1; }
    DWORD attrs = 0;
    int exists = bw_probe(path, &attrs) == 0;
    int is_dir = exists && (attrs & FILE_ATTRIBUTE_DIRECTORY);
    int writes = (flags & 3u) != 0u;
    int err = 0;
    if (!exists && !(errno == 2 && (flags & O_CREAT))) { err = errno; }
    else if (exists && (flags & O_EXCL)) { err = 17; }
    else if ((flags & O_DIRECTORY) && !is_dir) { err = 20; }
    else if (is_dir && !(flags & (O_DIRECTORY | O_PATH))) { err = 21; }
    else if ((flags & O_TRUNC) && !writes) { err = 22; }
    if (err != 0) { free(path); errno = err; return -1; }

    DWORD access = FILE_READ_ATTRIBUTES;
    if (!(flags & (O_DIRECTORY | O_PATH))) {
        access = (writes ? GENERIC_WRITE : 0u) | ((flags & 3u) != O_WRONLY ? GENERIC_READ : 0u);
    }
    DWORD how = (flags & O_EXCL) ? CREATE_NEW : (flags & O_CREAT) ? OPEN_ALWAYS : OPEN_EXISTING;
    BwFd f;
    memset(&f, 0, sizeof(f));
    f.kind = is_dir ? BW_DIR : BW_FILE;
    f.append = (flags & O_APPEND) != 0u;
    f.h = CreateFileW(path, access, BW_SHARE, NULL, how, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (f.h == INVALID_HANDLE_VALUE) {
        DWORD code = GetLastError();
        free(path);
        return bw_fail(code);
    }
    if (is_dir) { f.path = path; } else { free(path); }
    if ((flags & O_TRUNC) && !SetEndOfFile(f.h)) {
        DWORD code = GetLastError();
        bw_fd_drop(f);
        return bw_fail(code);
    }
    int fd = bw_fd_put(f);
    if (fd < 0) { bw_fd_drop(f); }
    return fd;
}

static BW_UNUSED int bw_fstat(int fd, BwStat *st) {
    BwFd f = bw_fd_get(fd, 0);
    if (f.kind != BW_FILE && f.kind != BW_DIR) { errno = 9; return -1; }
    BY_HANDLE_FILE_INFORMATION i;
    if (!GetFileInformationByHandle(f.h, &i)) { return bw_fail(GetLastError()); }
    st->st_mode = (i.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 2 : 1;
    st->st_size = (int64_t)(((uint64_t)i.nFileSizeHigh << 32) | i.nFileSizeLow);
    int64_t t = (int64_t)(((uint64_t)i.ftLastWriteTime.dwHighDateTime << 32) | i.ftLastWriteTime.dwLowDateTime) - 116444736000000000LL;
    int64_t sub = t % 10000000;
    if (sub < 0) { sub += 10000000; }
    st->st_mtim.tv_sec = (time_t)((t - sub) / 10000000);
    st->st_mtim.tv_nsec = (long)(sub * 100);
    return 0;
}

static BW_UNUSED ssize_t bw_read(int fd, void *buf, size_t cap) {
    BwFd f = bw_fd_get(fd, 0);
    if (f.kind == BW_SOCK) {
        int n = recv(f.s, (char *)buf, (int)cap, 0);
        return n < 0 ? bw_fail((DWORD)WSAGetLastError()) : n;
    }
    if (f.kind != BW_FILE) { errno = 9; return -1; }
    DWORD n = 0;
    if (!ReadFile(f.h, buf, (DWORD)cap, &n, NULL)) { return bw_fail(GetLastError()); }
    return (ssize_t)n;
}

static BW_UNUSED ssize_t bw_write(int fd, const void *buf, size_t len) {
    BwFd f = bw_fd_get(fd, 0);
    if (len > 0x7ffff000u) { len = 0x7ffff000u; }
    if (f.kind == BW_SOCK) {
        int n = send(f.s, (const char *)buf, (int)len, 0);
        return n < 0 ? bw_fail((DWORD)WSAGetLastError()) : n;
    }
    if (f.kind != BW_FILE) { errno = 9; return -1; }
    OVERLAPPED end;
    memset(&end, 0, sizeof(end));
    end.Offset = 0xffffffffu; /* this offset means "at the end of the file" */
    end.OffsetHigh = 0xffffffffu;
    DWORD n = 0;
    if (!WriteFile(f.h, buf, (DWORD)len, &n, f.append ? &end : NULL)) { return bw_fail(GetLastError()); }
    return (ssize_t)n;
}

static BW_UNUSED int bw_fsync(int fd) {
    BwFd f = bw_fd_get(fd, 0);
    if (f.kind != BW_FILE) { errno = 9; return -1; }
    /* Only a handle opened for reading is refused, and it has nothing to flush. */
    if (!FlushFileBuffers(f.h) && GetLastError() != ERROR_ACCESS_DENIED) { return bw_fail(GetLastError()); }
    return 0;
}

/* Windows cannot flush a directory; its entries are journaled by the filesystem. */
static BW_UNUSED int bw_fsync_dir(int fd) {
    BwFd f = bw_fd_get(fd, 0);
    if (f.kind != BW_DIR) { errno = 20; return -1; }
    return 0;
}

#undef LOCK_SH
#undef LOCK_EX
#undef LOCK_NB
#undef LOCK_UN
#define LOCK_SH 1
#define LOCK_EX 2
#define LOCK_NB 4
#define LOCK_UN 8

/* flock(2) over the whole file. A handle would wait for ever on a lock it holds itself, so the
 * old lock goes first. */
static BW_UNUSED int bw_flock(int fd, int op) {
    BwFd f = bw_fd_get(fd, 0);
    if (f.kind != BW_FILE) { errno = 9; return -1; }
    OVERLAPPED at;
    memset(&at, 0, sizeof(at));
    if (!UnlockFileEx(f.h, 0, 0xFFFFFFFFu, 0xFFFFFFFFu, &at)) {
        DWORD code = GetLastError();
        if (code != ERROR_NOT_LOCKED) { return bw_fail(code); }
    }
    if (op & LOCK_UN) { return 0; }
    DWORD how = ((op & LOCK_EX) ? LOCKFILE_EXCLUSIVE_LOCK : 0u) | ((op & LOCK_NB) ? LOCKFILE_FAIL_IMMEDIATELY : 0u);
    memset(&at, 0, sizeof(at));
    if (!LockFileEx(f.h, how, 0, 0xFFFFFFFFu, 0xFFFFFFFFu, &at)) {
        DWORD code = GetLastError();
        if ((op & LOCK_NB) && code == ERROR_LOCK_VIOLATION) { errno = EAGAIN; return -1; }
        return bw_fail(code);
    }
    return 0;
}

static BW_UNUSED int bw_unlinkat(int dirfd, const char *name, int flags) {
    wchar_t *p = bw_beneath(dirfd, name);
    if (!p) { return -1; }
    DWORD attrs = 0;
    if (bw_probe(p, &attrs) != 0) { free(p); return -1; }
    BOOL ok = (flags & AT_REMOVEDIR) ? RemoveDirectoryW(p) : DeleteFileW(p);
    DWORD code = GetLastError();
    free(p);
    return ok ? 0 : bw_fail(code);
}

static BW_UNUSED int bw_renameat(int from_dir, const char *from, int to_dir, const char *to) {
    wchar_t *a = bw_beneath(from_dir, from);
    if (!a) { return -1; }
    wchar_t *b = bw_beneath(to_dir, to);
    if (!b) { free(a); return -1; }
    DWORD attrs = 0;
    if (bw_probe(a, &attrs) != 0) { free(a); free(b); return -1; }
    if (bw_probe(b, &attrs) != 0 && errno != 2) { free(a); free(b); return -1; }
    BOOL ok = MoveFileExW(a, b, MOVEFILE_REPLACE_EXISTING);
    DWORD code = GetLastError();
    free(a); free(b);
    return ok ? 0 : bw_fail(code);
}

static BW_UNUSED int bw_mkdirat(int dirfd, const char *name) {
    wchar_t *p = bw_beneath(dirfd, name);
    if (!p) { return -1; }
    BOOL ok = CreateDirectoryW(p, NULL);
    DWORD code = GetLastError();
    free(p);
    return ok ? 0 : bw_fail(code);
}

struct bw_dirent { char d_name[4 * MAX_PATH]; };
typedef struct {
    int fd;
    int pending;
    HANDLE find;
    WIN32_FIND_DATAW data;
    struct bw_dirent ent;
} BwDirStream;

static BW_UNUSED BwDirStream *bw_fdopendir(int fd) {
    BwFd f = bw_fd_get(fd, 0);
    if (f.kind != BW_DIR || !f.path) { errno = 20; return NULL; }
    size_t n = wcslen(f.path);
    wchar_t *pat = (wchar_t *)malloc((n + 3u) * sizeof(wchar_t));
    BwDirStream *d = (BwDirStream *)calloc(1u, sizeof(*d));
    if (!pat || !d) { free(pat); free(d); errno = 12; return NULL; }
    memcpy(pat, f.path, n * sizeof(wchar_t));
    if (n > 0u && pat[n - 1u] != L'\\') { pat[n++] = L'\\'; }
    pat[n] = L'*';
    pat[n + 1u] = L'\0';
    d->find = FindFirstFileW(pat, &d->data);
    DWORD code = GetLastError();
    free(pat);
    /* An empty drive root has no entries at all, not even "." */
    if (d->find == INVALID_HANDLE_VALUE && code != ERROR_FILE_NOT_FOUND) {
        free(d);
        (void)bw_fail(code);
        return NULL;
    }
    d->fd = fd;
    d->pending = d->find != INVALID_HANDLE_VALUE;
    return d;
}

static BW_UNUSED struct bw_dirent *bw_readdir(BwDirStream *d) {
    if (d->find == INVALID_HANDLE_VALUE) { return NULL; }
    if (!d->pending && !FindNextFileW(d->find, &d->data)) {
        DWORD code = GetLastError();
        if (code != ERROR_NO_MORE_FILES) { (void)bw_fail(code); }
        return NULL;
    }
    d->pending = 0;
    if (WideCharToMultiByte(CP_UTF8, 0, d->data.cFileName, -1, d->ent.d_name, (int)sizeof(d->ent.d_name), NULL, NULL) <= 0) {
        (void)bw_fail(GetLastError());
        return NULL;
    }
    return &d->ent;
}

static BW_UNUSED void bw_closedir(BwDirStream *d) {
    if (d->find != INVALID_HANDLE_VALUE) { FindClose(d->find); }
    (void)bw_close(d->fd);
    free(d);
}

static BW_UNUSED FILE *bw_fopen_append(const char *path) {
    wchar_t *w = bw_wide(path);
    if (!w) { return NULL; }
    FILE *f = _wfopen(w, L"ab");
    free(w);
    return f;
}

/* ---- Sockets ----------------------------------------------------------------------- */

typedef long suseconds_t;
#define SOCK_CLOEXEC 0
#undef MSG_DONTWAIT
#define MSG_DONTWAIT 0x40000000
#define F_SETFD 2
#define FD_CLOEXEC 1
#define EAI_SYSTEM (-11)
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET 0x9800000Cu
#endif

static int bw_sock_put(SOCKET s) {
    BwFd f;
    memset(&f, 0, sizeof(f));
    f.kind = BW_SOCK;
    f.s = s;
    int fd = bw_fd_put(f);
    if (fd < 0) { closesocket(s); }
    return fd;
}

static SOCKET bw_sock(int fd) {
    BwFd f = bw_fd_get(fd, 0);
    return f.kind == BW_SOCK ? f.s : INVALID_SOCKET;
}

static int bw_sock_rc(int rc) {
    return rc == 0 ? 0 : bw_fail((DWORD)WSAGetLastError());
}

static BW_UNUSED int bw_socket(int family, int type, int proto) {
    SOCKET s = socket(family, type, proto);
    if (s == INVALID_SOCKET) { return bw_fail((DWORD)WSAGetLastError()); }
    if (type == SOCK_DGRAM) {
        /* Otherwise one ICMP "port unreachable" makes the next receive fail. */
        BOOL off = FALSE;
        DWORD got = 0;
        (void)WSAIoctl(s, SIO_UDP_CONNRESET, &off, sizeof(off), NULL, 0, &got, NULL, NULL);
    }
    return bw_sock_put(s);
}

static BW_UNUSED int bw_accept(int fd) {
    SOCKET s = accept(bw_sock(fd), NULL, NULL);
    if (s == INVALID_SOCKET) { return bw_fail((DWORD)WSAGetLastError()); }
    return bw_sock_put(s);
}

/* A failed connect shows up in select's third set, not the second. */
static BW_UNUSED int bw_connect_timeout(int fd, const struct sockaddr *addr, socklen_t len, int64_t left_ns) {
    SOCKET s = bw_sock(fd);
    u_long nonblocking = 1;
    if (ioctlsocket(s, FIONBIO, &nonblocking) != 0) { return bw_fail((DWORD)WSAGetLastError()); }
    if (connect(s, addr, len) != 0) {
        DWORD code = (DWORD)WSAGetLastError();
        if (code != WSAEWOULDBLOCK) { return bw_fail(code); }
        fd_set done, failed;
        struct timeval tv;
        FD_ZERO(&done);
        FD_ZERO(&failed);
        done.fd_array[0] = s;
        done.fd_count = 1;
        failed.fd_array[0] = s;
        failed.fd_count = 1;
        int64_t left_us = (left_ns + 999) / 1000;
        tv.tv_sec = (long)(left_us / 1000000);
        tv.tv_usec = (long)(left_us % 1000000);
        int ready = select(0, NULL, &done, &failed, &tv);
        if (ready < 0) { return bw_fail((DWORD)WSAGetLastError()); }
        if (ready == 0) { errno = ETIMEDOUT; return -1; }
        int err = 0;
        int err_len = (int)sizeof(err);
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &err_len) != 0) { return bw_fail((DWORD)WSAGetLastError()); }
        if (err != 0) { return bw_fail((DWORD)err); }
    }
    nonblocking = 0;
    return bw_sock_rc(ioctlsocket(s, FIONBIO, &nonblocking));
}

/* Timeouts are a DWORD of milliseconds here, not a timeval. SO_REUSEADDR would let another
 * process take over the port, and rebinding after a close works without it. */
static BW_UNUSED int bw_setsockopt(int fd, int level, int opt, const void *val, socklen_t len) {
    if (level == SOL_SOCKET && opt == SO_REUSEADDR) { return 0; }
    if (level == SOL_SOCKET && (opt == SO_RCVTIMEO || opt == SO_SNDTIMEO)) {
        const struct timeval *tv = (const struct timeval *)val;
        DWORD ms = (DWORD)tv->tv_sec * 1000u + (DWORD)((tv->tv_usec + 999) / 1000);
        return bw_sock_rc(setsockopt(bw_sock(fd), level, opt, (const char *)&ms, sizeof(ms)));
    }
    return bw_sock_rc(setsockopt(bw_sock(fd), level, opt, (const char *)val, len));
}

/* Only asked for timeouts. */
static BW_UNUSED int bw_getsockopt(int fd, int level, int opt, void *val, socklen_t *len) {
    DWORD ms = 0;
    int n = (int)sizeof(ms);
    (void)len;
    if (getsockopt(bw_sock(fd), level, opt, (char *)&ms, &n) != 0) { return bw_fail((DWORD)WSAGetLastError()); }
    struct timeval *tv = (struct timeval *)val;
    tv->tv_sec = (long)(ms / 1000u);
    tv->tv_usec = (long)(ms % 1000u) * 1000;
    return 0;
}

static BW_UNUSED ssize_t bw_sendto(int fd, const void *buf, size_t len, const struct sockaddr *to, socklen_t tolen) {
    if (len > 0x7fffffffu) { errno = 90; return -1; }
    int n = sendto(bw_sock(fd), (const char *)buf, (int)len, 0, to, tolen);
    return n < 0 ? bw_fail((DWORD)WSAGetLastError()) : n;
}

static BW_UNUSED ssize_t bw_recvfrom(int fd, void *buf, size_t cap, int flags, struct sockaddr *from, socklen_t *fromlen) {
    SOCKET s = bw_sock(fd);
    if (flags & MSG_DONTWAIT) {
        fd_set set;
        struct timeval now;
        FD_ZERO(&set);
        set.fd_array[0] = s;
        set.fd_count = 1;
        now.tv_sec = 0;
        now.tv_usec = 0;
        int ready = select(0, &set, NULL, NULL, &now);
        if (ready < 0) { return bw_fail((DWORD)WSAGetLastError()); }
        if (ready == 0) { errno = EAGAIN; return -1; }
    }
    int n = recvfrom(s, (char *)buf, (int)cap, 0, from, fromlen);
    if (n >= 0) { return n; }
    DWORD code = (DWORD)WSAGetLastError();
    if (code == WSAEMSGSIZE) { return (ssize_t)cap; } /* cut short, as on Linux */
    if (code == WSAETIMEDOUT) { errno = EAGAIN; return -1; }
    return bw_fail(code);
}

/* ---- Startup ----------------------------------------------------------------------- */

static UINT g_bw_old_cp = 0;
static void bw_restore_console(void) { SetConsoleOutputCP(g_bw_old_cp); }

/* Splits the command line as the C runtime does, but into UTF-8. */
static char **bw_command_line(int *out_argc) {
    char *src = bw_utf8(GetCommandLineW());
    if (!src) { return NULL; }
    size_t len = strlen(src);
    char **argv = (char **)calloc(len / 2u + 2u, sizeof(char *));
    char *dst = (char *)malloc(len + 1u);
    if (!argv || !dst) { free(argv); free(dst); free(src); return NULL; }
    int argc = 0;
    const char *p = src;
    char *d = dst;
    int quoted = 0;
    argv[argc++] = d;
    /* The program name has no escapes. */
    while (*p && (quoted || (*p != ' ' && *p != '\t'))) {
        if (*p == '"') { quoted = !quoted; } else { *d++ = *p; }
        p++;
    }
    *d++ = '\0';
    for (;;) {
        while (*p == ' ' || *p == '\t') { p++; }
        if (!*p) { break; }
        argv[argc++] = d;
        quoted = 0;
        while (*p && (quoted || (*p != ' ' && *p != '\t'))) {
            size_t slashes = 0u;
            while (*p == '\\') { slashes++; p++; }
            if (*p == '"') {
                for (size_t i = 0u; i < slashes / 2u; i++) { *d++ = '\\'; }
                if (slashes % 2u) { *d++ = '"'; p++; }
                else if (quoted && p[1] == '"') { *d++ = '"'; p += 2; }
                else { quoted = !quoted; p++; }
            } else {
                for (size_t i = 0u; i < slashes; i++) { *d++ = '\\'; }
                if (*p && (quoted || (*p != ' ' && *p != '\t'))) { *d++ = *p++; }
            }
        }
        *d++ = '\0';
    }
    free(src);
    *out_argc = argc;
    return argv;
}

static BW_UNUSED void bw_startup(int *argc, char ***argv) {
    WSADATA wsa;
    (void)WSAStartup(MAKEWORD(2, 2), &wsa);
    /* Bytes in, bytes out: no CRLF translation. */
    (void)_setmode(_fileno(stdin), _O_BINARY);
    (void)_setmode(_fileno(stdout), _O_BINARY);
    (void)_setmode(_fileno(stderr), _O_BINARY);
    DWORD mode;
    if (GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mode) || GetConsoleMode(GetStdHandle(STD_ERROR_HANDLE), &mode)) {
        g_bw_old_cp = GetConsoleOutputCP();
        if (g_bw_old_cp != 0 && g_bw_old_cp != CP_UTF8 && SetConsoleOutputCP(CP_UTF8)) { atexit(bw_restore_console); }
    }
    char **wide = bw_command_line(argc);
    if (wide) { *argv = wide; }
}

/* ---- Names the shim uses ----------------------------------------------------------- */

#undef SHUT_RD
#undef SHUT_WR
#undef SHUT_RDWR
#define SHUT_RD SD_RECEIVE
#define SHUT_WR SD_SEND
#define SHUT_RDWR SD_BOTH
#define socket(f, t, p) bw_socket((f), (t), (p))
#define connect(fd, a, l) bw_sock_rc(connect(bw_sock(fd), (a), (socklen_t)(l)))
#define binaric_connect_timeout(fd, a, l, ns) bw_connect_timeout((fd), (a), (l), (ns))
#define bind(fd, a, l) bw_sock_rc(bind(bw_sock(fd), (a), (socklen_t)(l)))
#define listen(fd, n) bw_sock_rc(listen(bw_sock(fd), (n)))
#define shutdown(fd, how) bw_sock_rc(shutdown(bw_sock(fd), (how)))
#define accept(fd, a, l) bw_accept(fd)
#define getsockname(fd, a, l) bw_sock_rc(getsockname(bw_sock(fd), (a), (l)))
#define getpeername(fd, a, l) bw_sock_rc(getpeername(bw_sock(fd), (a), (l)))
#define setsockopt(fd, lv, o, v, l) bw_setsockopt((fd), (lv), (o), (v), (l))
#define getsockopt(fd, lv, o, v, l) bw_getsockopt((fd), (lv), (o), (v), (l))
#define sendto(fd, b, n, fl, a, l) bw_sendto((fd), (b), (n), (a), (socklen_t)(l))
#define recvfrom(fd, b, n, fl, a, l) bw_recvfrom((fd), (b), (n), (fl), (a), (l))
#define fcntl(fd, cmd, arg) ((void)(fd))
#define read(fd, b, n) bw_read((fd), (b), (n))
#define write(fd, b, n) bw_write((fd), (b), (n))
#define close(fd) bw_close(fd)
#define open(p, fl) bw_open_root(p)
#define fsync(fd) bw_fsync(fd)
#define flock(fd, op) bw_flock((fd), (op))
#define fstat(fd, st) bw_fstat((fd), (st))
#define stat bw_stat_t
#define unlinkat(d, n, f) bw_unlinkat((d), (n), (f))
#define renameat(a, b, c, d) bw_renameat((a), (b), (c), (d))
#define mkdirat(d, n, m) bw_mkdirat((d), (n))
#define DIR BwDirStream
#define dirent bw_dirent
#define fdopendir(fd) bw_fdopendir(fd)
#define readdir(d) bw_readdir(d)
#define closedir(d) bw_closedir(d)
#define fopen(p, m) bw_fopen_append(p)
#define signal(s, h) ((void)0)
#define binaric_startup(argc, argv) bw_startup((argc), (argv))
