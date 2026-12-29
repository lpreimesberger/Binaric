// Copyright (c) 2026 Creative Artistic Technology Camp

//! Windows-only host behaviour: the filesystem sandbox, errno values, child processes, UDP,
//! secret files and store paths.
#![cfg(windows)]

use binaric::interp::HostEnv;
use binaric::ir::{ResourceId, FS_O_CREATE, FS_O_READ, FS_O_WRITE};
use binaric::os_host::OsHost;
use std::path::{Path, PathBuf};
use std::process::Command;

const EXDEV: i64 = 18;
const ROOT: u64 = 1;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let dir = std::env::temp_dir().join(format!("binaric_win_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn host(root: &Path) -> OsHost {
    let mut h = OsHost::new();
    h.fs_root_path = Some(root.to_path_buf());
    h.on_root_cap_minted(ResourceId::FsRoot, ROOT);
    h
}

fn binaric(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_binaric"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn no_filesystem_operation_leaves_the_root() {
    let tmp = TempDir::new("sandbox");
    let (root, outside) = (tmp.0.join("root"), tmp.0.join("outside"));
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(root.join("in.txt"), "in").unwrap();
    let secret = outside.join("secret.txt");
    std::fs::write(&secret, "secret").unwrap();
    let made = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args([root.join("link"), outside.clone()])
        .output()
        .unwrap();
    assert!(made.status.success(), "mklink /J failed");

    let abs = secret.display().to_string();
    let no_drive = abs[2..].to_string();
    let mut h = host(&root);
    assert!(h.fs_stat(ROOT, b"./in.txt").0, "the sandbox itself works");
    for path in [
        abs.clone(),
        format!("./{abs}"),
        format!("sub/{abs}"),
        format!("./{no_drive}"),
        format!("./\\\\?\\{abs}"),
        "link\\secret.txt".to_string(),
        "sub\\..\\..\\outside\\secret.txt".to_string(),
        "in.txt:stream".to_string(),
    ] {
        let p = path.as_bytes();
        let refused = (false, EXDEV);
        assert_eq!(h.fs_open(ROOT, p, FS_O_READ, 10), refused, "open {path}");
        let create = FS_O_WRITE | FS_O_CREATE;
        assert_eq!(h.fs_open(ROOT, p, create, 11), refused, "create {path}");
        assert_eq!(h.fs_subdir(ROOT, p, 12), refused, "subdir {path}");
        assert_eq!(h.fs_mkdir(ROOT, p), refused, "mkdir {path}");
        assert_eq!(h.fs_remove(ROOT, p), refused, "remove {path}");
        assert_eq!(h.fs_rename(ROOT, b"in.txt", p), refused, "rename to {path}");
        assert_eq!(h.fs_rename(ROOT, p, b"got"), refused, "rename from {path}");
        let stat = h.fs_stat(ROOT, p);
        assert_eq!((stat.0, stat.3), refused, "stat {path}");
        let list = h.fs_list(ROOT, p);
        assert_eq!((list.0, list.2), refused, "list {path}");
    }
    assert_eq!(h.fs_stat(ROOT, b"link/secret.txt").3, 40, "ELOOP");
    assert_eq!(std::fs::read_to_string(&secret).unwrap(), "secret");
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
}

#[test]
fn errors_are_linux_errno_values() {
    let tmp = TempDir::new("errno");
    std::fs::create_dir_all(tmp.0.join("full/inner")).unwrap();
    let mut h = host(&tmp.0);
    assert_eq!(h.fs_mkdir(ROOT, b"full"), (false, 17), "EEXIST");
    assert_eq!(h.fs_remove(ROOT, b"full"), (false, 39), "ENOTEMPTY");
    assert_eq!(
        h.fs_open(ROOT, b"full", FS_O_READ, 10),
        (false, 21),
        "EISDIR"
    );
    assert_eq!(h.fs_open(ROOT, b"no", FS_O_READ, 10), (false, 2), "ENOENT");
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = i64::from(taken.local_addr().unwrap().port());
    assert_eq!(h.net_listen(1, b"127.0.0.1", port, 20).2, 98, "EADDRINUSE");
}

#[test]
fn udp_cuts_long_datagrams_and_times_out_with_eagain() {
    let mut h = OsHost::new();
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer_port = i64::from(peer.local_addr().unwrap().port());
    assert_eq!(h.udp_send(1, b"127.0.0.1", peer_port, b"hi"), (true, 2));
    let (_, from) = peer.recv_from(&mut [0; 8]).unwrap();
    // A datagram to a closed port must not break the next receive.
    let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let closed_port = i64::from(closed.local_addr().unwrap().port());
    drop(closed);
    assert!(h.udp_send(1, b"127.0.0.1", closed_port, b"x").0);
    assert_eq!(h.udp_recv(1, b"127.0.0.1", 0, 8, 50).4, 11, "EAGAIN");
    peer.send_to(b"hello", ("127.0.0.1", from.port())).unwrap();
    let got = h.udp_recv(1, b"127.0.0.1", 0, 3, 2000);
    assert_eq!((got.0, got.1), (true, b"hel".to_vec()));
}

#[test]
fn signing_keys_are_private_to_the_user() {
    let tmp = TempDir::new("acl");
    // A folder everyone may read hands that on to new files.
    let open = Command::new("icacls")
        .arg(&tmp.0)
        .args(["/grant", "*S-1-1-0:(OI)(CI)R"])
        .output()
        .unwrap();
    assert!(open.status.success());
    std::fs::write(tmp.0.join("plain"), "x").unwrap();
    let keygen = binaric(&tmp.0, &["bundle", "keygen", "-o", "k"]);
    assert!(
        keygen.status.success(),
        "bundle keygen failed ({}): {}",
        keygen.status,
        String::from_utf8_lossy(&keygen.stderr)
    );
    // `/findsid` names the files that mention Everyone.
    let hits = Command::new("icacls")
        .arg(tmp.0.join("*"))
        .args(["/findsid", "*S-1-1-0"])
        .output()
        .unwrap();
    let hits = String::from_utf8_lossy(&hits.stdout).into_owned();
    assert!(hits.contains("plain"), "{hits}");
    assert!(!hits.contains("k.bkey.json"), "{hits}");
}

#[test]
fn store_refuses_device_names_and_git_init_writes_slashes() {
    let tmp = TempDir::new("store");
    let program = "(program [] ((%n i64)) -> (i64) (results %n))";
    std::fs::write(tmp.0.join("p.sexpr"), program).unwrap();
    let out = binaric(&tmp.0, &["store", "put", "p.sexpr", "--name", "con"]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        !out.status.success() && err.contains("reserved by Windows"),
        "{err}"
    );

    let git = |args: &[&str]| Command::new("git").current_dir(&tmp.0).args(args).output();
    assert!(git(&["init", "-q"]).unwrap().status.success());
    let out = binaric(&tmp.0, &["git", "init", "--store", ".\\sub\\.binaric"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for file in [".gitignore", ".gitattributes"] {
        let text = std::fs::read_to_string(tmp.0.join(file)).unwrap();
        assert!(text.contains("sub/.binaric/"), "{file}: {text}");
        assert!(
            !text.contains('\\') && !text.contains("./sub"),
            "{file}: {text}"
        );
    }
}

/// `binaric compile` for a plain program and for one that links `binaric-crypto-rt`.
#[test]
fn compiled_programs_run_with_and_without_the_crypto_library() {
    let tmp = TempDir::new("compile");
    let plain = "(program [] ((%n i64)) -> (i64) (results %n))";
    let gzip = "(program [crypto] ((%d bytes) (%l i64)) -> (bool bytes i64)
  ((%ok %gz %err) (bedrock gzip_compress %d %l))
  (results %ok %gz %err))";
    for (name, source, args, want) in [
        ("plain", plain, &["42"][..], "42"),
        ("gzip", gzip, &["hello", "6"][..], "#x\"1f8b08"),
    ] {
        let file = format!("{name}.sexpr");
        std::fs::write(tmp.0.join(&file), source).unwrap();
        let out = binaric(&tmp.0, &["compile", &file, "-o", name]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{name}: {err}");
        let exe = tmp.0.join(format!("{name}.exe"));
        let run = Command::new(exe).args(args).output().unwrap();
        let stdout = String::from_utf8_lossy(&run.stdout);
        assert!(
            run.status.success() && stdout.contains(want),
            "{name}: {run:?}"
        );
    }
}
