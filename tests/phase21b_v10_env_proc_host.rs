//! v0.10 environment and processes on the real host: `OsHost`'s env snapshot and exec
//! allowlist, real children with piped stdin/stdout and a drained stdout buffer, exit
//! statuses, kill, reclaim/drop reaping, `par` moves, and the `binaric run` grant flags.
//! Every program runs on the interpreter and on BIRC. Tests needing a system binary skip
//! (with a note on stderr) when it is missing.

use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, PROC_SPAWN_MAX_ARG_BYTES,
};
use binaric::ir::ResourceId;
use binaric::os_host::OsHost;
use binaric::sexpr::parse_program;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Read `name` from the host's environment snapshot.
const ENV_SRC: &str = r#"(program [env] ((%e (cap env)) (%name bytes)) -> ((cap env) bool bytes)
  ((%e1 %found %val) (bedrock env_get %e %name))
  (results %e1 %found %val))"#;

/// Spawn `exe`, write `input` once, close stdin, read stdout until EOF, wait. Returns
/// `(proc, spawn_err, written, output, wait_sum)`; on a failed spawn the wait sum is a dummy
/// `(sum 0 0)` and `spawn_err` the errno.
const PROC_SRC: &str = r#"(program [proc] ((%p (cap proc)) (%exe bytes) (%argv bytes) (%envl bytes) (%input bytes)) -> ((cap proc) i64 i64 bytes (sum (i64) ((cap child) i64)))
  ((%p1 %sp) (bedrock proc_spawn %p %exe %argv %envl))
  ((%serr %wn %out %w)
    (match %sp
      (arm 0 (%c)
        ((%c1 %wok %wn0) (bedrock child_write %c %input))
        ((%c2 %cok %cerr) (bedrock child_close_stdin %c1))
        (%acc0 (const bytes #x""))
        ((%c3 %acc)
          (theta ((%cc (cap child) %c2) (%aa bytes %acc0))
            (%max (const i64 65536))
            ((%cc1 %rok %data %rerr) (bedrock child_read %cc %max))
            (%len (prim bytes_len %data))
            (%z0 (const i64 0))
            (%go (prim lt %z0 %len))
            (%aa1 (prim bytes_concat %aa %data))
            (results %go %cc1 %aa1)))
        (%w0 (bedrock child_wait %c3))
        (%z (const i64 0))
        (results %z %wn0 %acc %w0))
      (arm 1 (%err)
        (%nb (const bytes #x""))
        (%z1 (const i64 0))
        (%nw (inject (sum (i64) ((cap child) i64)) 0 %z1))
        (results %err %z1 %nb %nw))))
  (results %p1 %serr %wn %out %w))"#;

/// Spawn, `SIGKILL`, wait: returns the wait sum (or the spawn errno as `(sum 1 ...)`-free
/// dummy: `(sum 0 -<errno>)`).
const KILL_SRC: &str = r#"(program [proc] ((%p (cap proc)) (%exe bytes) (%argv bytes) (%envl bytes)) -> ((cap proc) (sum (i64) ((cap child) i64)))
  ((%p1 %sp) (bedrock proc_spawn %p %exe %argv %envl))
  (%w
    (match %sp
      (arm 0 (%c)
        ((%c1 %kok %kerr) (bedrock child_kill %c))
        (%w0 (bedrock child_wait %c1))
        (results %w0))
      (arm 1 (%err)
        (%z (const i64 0))
        (%ne (prim sub %z %err))
        (%nw (inject (sum (i64) ((cap child) i64)) 0 %ne))
        (results %nw))))
  (results %p1 %w))"#;

/// Spawn and hand the child back unwaited (the host must reap it when dropped).
const LEAK_SRC: &str = r#"(program [proc] ((%p (cap proc)) (%exe bytes) (%argv bytes) (%envl bytes)) -> ((cap proc) (sum ((cap child)) (i64)))
  ((%p1 %sp) (bedrock proc_spawn %p %exe %argv %envl))
  (results %p1 %sp))"#;

#[derive(Debug, Clone, Copy)]
enum Engine {
    Interp,
    Birc,
}
const ENGINES: [Engine; 2] = [Engine::Interp, Engine::Birc];

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}"))
}

fn run(
    prog: &CommittedProgram,
    engine: Engine,
    args: Vec<HostArg>,
    host: &mut OsHost,
) -> Vec<HostResult> {
    match engine {
        Engine::Interp => exec_with_resolver(prog, args, host, &EmptyResolver, 1_000_000)
            .unwrap_or_else(|e| panic!("interp: {e}")),
        Engine::Birc => vm_exec(
            &compile_to_bytecode(prog),
            args,
            host,
            &EmptyResolver,
            1_000_000,
        )
        .unwrap_or_else(|e| panic!("birc: {e}")),
    }
}

/// `true` (and a note) if any of `bins` is missing on this machine.
fn missing(bins: &[&str]) -> bool {
    for b in bins {
        if !Path::new(b).exists() {
            eprintln!("skipping: {b} not present");
            return true;
        }
    }
    false
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let p =
            std::env::temp_dir().join(format!("binaric_p21b_{label}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn nul_list(items: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for i in items {
        out.extend_from_slice(i);
        out.push(0);
    }
    out
}

fn proc_args(exe: &str, argv: &[u8], envl: &[u8], input: &[u8]) -> Vec<HostArg> {
    vec![
        HostArg::Cap(ResourceId::Proc),
        HostArg::Bytes(exe.as_bytes().to_vec()),
        HostArg::Bytes(argv.to_vec()),
        HostArg::Bytes(envl.to_vec()),
        HostArg::Bytes(input.to_vec()),
    ]
}

/// `(spawn_err, written, output, status)` from a `PROC_SRC` run; `status` is `None` unless
/// the wait succeeded.
fn proc_outcome(r: &[HostResult]) -> (i64, i64, Vec<u8>, Option<i64>) {
    let HostResult::I64(serr) = r[1] else {
        panic!("{r:?}")
    };
    let HostResult::I64(wn) = r[2] else {
        panic!("{r:?}")
    };
    let HostResult::Bytes(out) = &r[3] else {
        panic!("{r:?}")
    };
    (serr, wn, out.clone(), wait_status(&r[4]))
}

fn wait_status(r: &HostResult) -> Option<i64> {
    match r {
        HostResult::Sum { tag: 0, fields, .. } => match fields[..] {
            [HostResult::I64(s)] => Some(s),
            _ => panic!("{r:?}"),
        },
        HostResult::Sum { tag: 1, .. } => None,
        other => panic!("wait result must be a sum, got {other:?}"),
    }
}

fn host_allowing(paths: &[&str]) -> OsHost {
    OsHost::new()
        .with_exec_allow(paths.iter().map(PathBuf::from))
        .unwrap()
}

fn pid_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// Wait up to two seconds for `pid` to disappear (it should already be reaped).
fn gone_soon(pid: u32) -> bool {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(2) {
        if !pid_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

/// Wait up to two seconds for `pid` to have exited (a zombie awaiting `wait`, or gone).
/// End of stdout comes before the process has finished exiting.
fn exited_soon(pid: u32) -> bool {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(2) {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => return true,
            Ok(stat) => {
                let state = stat
                    .rsplit(')')
                    .next()
                    .and_then(|r| r.split_whitespace().next());
                if state == Some("Z") {
                    return true;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

// ---- environment ---------------------------------------------------------------------

#[test]
fn env_get_reads_only_allowlisted_names_from_the_start_snapshot() {
    let pid = std::process::id();
    let set = format!("BINARIC_P21B_SET_{pid}");
    let unset = format!("BINARIC_P21B_UNSET_{pid}");
    let hidden = format!("BINARIC_P21B_HIDDEN_{pid}");
    // Edition 2021: `set_var` is safe. Unique names keep parallel tests apart.
    std::env::set_var(&set, "visible value");
    std::env::set_var(&hidden, "secret");
    std::env::remove_var(&unset);

    let prog = commit(ENV_SRC);
    for engine in ENGINES {
        let mut host = OsHost::new().with_env_allow([&set, &unset]);
        // The snapshot is taken at construction: later changes are not seen.
        std::env::set_var(&unset, "too late");
        let get = |host: &mut OsHost, name: &str| {
            run(
                &prog,
                engine,
                vec![
                    HostArg::Cap(ResourceId::Env),
                    HostArg::Bytes(name.as_bytes().to_vec()),
                ],
                host,
            )
        };
        let r = get(&mut host, &set);
        assert_eq!(r[1], HostResult::Bool(true), "{engine:?}");
        assert_eq!(r[2], HostResult::Bytes(b"visible value".to_vec()));
        for name in [&unset, &hidden, &"PATH".to_string(), &String::new()] {
            let r = get(&mut host, name);
            assert_eq!(r[1], HostResult::Bool(false), "{engine:?} {name}");
            assert_eq!(r[2], HostResult::Bytes(Vec::new()));
        }
        std::env::remove_var(&unset);
    }
    // No allowlist at all: nothing is visible.
    let mut bare = OsHost::new();
    assert_eq!(bare.env_get(0, set.as_bytes()), None);
}

// ---- processes -----------------------------------------------------------------------

#[test]
fn cat_roundtrip_and_exit_status() {
    if missing(&["/bin/cat", "/bin/sh"]) {
        return;
    }
    let prog = commit(PROC_SRC);
    for engine in ENGINES {
        let mut host = host_allowing(&["/bin/cat", "/bin/sh"]);
        let r = run(
            &prog,
            engine,
            proc_args("/bin/cat", b"", b"", b"hello"),
            &mut host,
        );
        assert_eq!(
            proc_outcome(&r),
            (0, 5, b"hello".to_vec(), Some(0)),
            "{engine:?}"
        );

        let argv = nul_list(&[b"-c", b"exit 7"]);
        let r = run(
            &prog,
            engine,
            proc_args("/bin/sh", &argv, b"", b""),
            &mut host,
        );
        assert_eq!(proc_outcome(&r), (0, 0, Vec::new(), Some(7)), "{engine:?}");
        assert!(host.child_pids().is_empty(), "waited children are dropped");
    }
}

#[test]
fn argv_framing_and_env_isolation() {
    if missing(&["/bin/sh", "/usr/bin/env"]) {
        return;
    }
    let prog = commit(PROC_SRC);
    for engine in ENGINES {
        let mut host = host_allowing(&["/bin/sh", "/usr/bin/env"]);
        // $0 = "sh", then "a b", "" and "c": spaces and empty arguments survive framing.
        let argv = nul_list(&[
            b"-c",
            b"printf '%s|' \"$0\" \"$@\"",
            b"sh",
            b"a b",
            b"",
            b"c",
        ]);
        let r = run(
            &prog,
            engine,
            proc_args("/bin/sh", &argv, b"", b""),
            &mut host,
        );
        assert_eq!(
            proc_outcome(&r),
            (0, 0, b"sh|a b||c|".to_vec(), Some(0)),
            "{engine:?}"
        );

        // The child's environment is exactly what the program passed: nothing inherited.
        let r = run(
            &prog,
            engine,
            proc_args("/usr/bin/env", b"", b"A=1\0", b""),
            &mut host,
        );
        assert_eq!(
            proc_outcome(&r),
            (0, 0, b"A=1\n".to_vec(), Some(0)),
            "{engine:?}"
        );
        let r = run(
            &prog,
            engine,
            proc_args("/usr/bin/env", b"", b"", b""),
            &mut host,
        );
        assert_eq!(proc_outcome(&r), (0, 0, Vec::new(), Some(0)), "{engine:?}");
    }
}

#[test]
fn big_output_before_reading_input_does_not_deadlock() {
    if missing(&["/bin/sh", "/usr/bin/head", "/bin/cat"]) {
        return;
    }
    let prog = commit(PROC_SRC);
    // The child prints 1 MB before it reads anything; the program writes 200 KB (more than
    // a pipe holds) before it reads. Without the host's stdout drain both would block.
    let input = vec![b'x'; 200_000];
    let argv = nul_list(&[b"-c", b"head -c 1000000 /dev/zero; cat"]);
    for engine in ENGINES {
        let mut host = host_allowing(&["/bin/sh"]);
        let envl = b"PATH=/usr/bin:/bin\0";
        let r = run(
            &prog,
            engine,
            proc_args("/bin/sh", &argv, envl, &input),
            &mut host,
        );
        let (serr, wn, out, status) = proc_outcome(&r);
        assert_eq!((serr, status), (0, Some(0)), "{engine:?}");
        assert_eq!(wn, input.len() as i64);
        assert_eq!(out.len(), 1_000_000 + input.len());
        assert!(out[..1_000_000].iter().all(|&b| b == 0));
        assert!(out[1_000_000..].iter().all(|&b| b == b'x'));
    }
}

#[test]
fn spawn_errors_eacces_einval_enoent_e2big() {
    if missing(&["/bin/cat", "/bin/true"]) {
        return;
    }
    let tmp = TempDir::new("errs");
    let listed_missing = tmp.0.join("not-yet");
    let unlisted_missing = tmp.0.join("nowhere");
    let prog = commit(PROC_SRC);
    for engine in ENGINES {
        let mut host = OsHost::new()
            .with_exec_allow([PathBuf::from("/bin/cat"), listed_missing.clone()])
            .unwrap();
        let mut spawn_err = |exe: &str, argv: &[u8], envl: &[u8]| {
            proc_outcome(&run(
                &prog,
                engine,
                proc_args(exe, argv, envl, b""),
                &mut host,
            ))
            .0
        };
        assert_eq!(spawn_err("/bin/true", b"", b""), 13, "not allowlisted");
        assert_eq!(spawn_err("bin/cat", b"", b""), 22, "relative");
        assert_eq!(spawn_err("cat", b"", b""), 22, "no PATH search");
        assert_eq!(spawn_err("", b"", b""), 22, "empty");
        assert_eq!(spawn_err(listed_missing.to_str().unwrap(), b"", b""), 2);
        assert_eq!(spawn_err(unlisted_missing.to_str().unwrap(), b"", b""), 13);
        assert_eq!(spawn_err("/bin/cat", b"-n", b""), 22, "unterminated argv");
        assert_eq!(
            spawn_err("/bin/cat", b"", b"NOEQUALS\0"),
            22,
            "env without ="
        );
        let huge = vec![b'a'; PROC_SPAWN_MAX_ARG_BYTES + 1];
        assert_eq!(spawn_err("/bin/cat", &huge, b""), 7, "E2BIG");
        assert!(host.child_pids().is_empty());
    }
    assert!(OsHost::new().with_exec_allow(["bin/cat"]).is_err());
}

#[cfg(unix)]
#[test]
fn symlinks_are_compared_after_canonicalization() {
    if missing(&["/bin/cat", "/bin/true", "/bin/sh"]) {
        return;
    }
    use std::os::unix::fs::symlink;
    let tmp = TempDir::new("links");
    let prog = commit(PROC_SRC);

    // A symlink (not itself listed) to a listed program resolves onto the list: allowed.
    let to_cat = tmp.0.join("to_cat");
    symlink("/bin/cat", &to_cat).unwrap();
    // A listed symlink authorizes its target, as it was when the host started.
    let listed_link = tmp.0.join("listed_link");
    symlink("/bin/true", &listed_link).unwrap();

    for engine in ENGINES {
        let mut host = OsHost::new()
            .with_exec_allow([PathBuf::from("/bin/cat"), listed_link.clone()])
            .unwrap();
        let r = run(
            &prog,
            engine,
            proc_args(to_cat.to_str().unwrap(), b"", b"", b"via link"),
            &mut host,
        );
        assert_eq!(
            proc_outcome(&r),
            (0, 8, b"via link".to_vec(), Some(0)),
            "{engine:?}"
        );

        // The listed link's target is allowed directly and through the link.
        for exe in ["/bin/true", listed_link.to_str().unwrap()] {
            let r = run(&prog, engine, proc_args(exe, b"", b"", b""), &mut host);
            assert_eq!(proc_outcome(&r).0, 0, "{engine:?} {exe}");
            assert_eq!(proc_outcome(&r).3, Some(0));
        }
        // /bin/sh is not on the list, whatever links exist.
        let r = run(
            &prog,
            engine,
            proc_args("/bin/sh", b"", b"", b""),
            &mut host,
        );
        assert_eq!(proc_outcome(&r).0, 13);

        // Repointing the listed link after start does not move the authorization: the link
        // now canonicalizes to /bin/sh, which is not allowed.
        std::fs::remove_file(&listed_link).unwrap();
        symlink("/bin/sh", &listed_link).unwrap();
        let r = run(
            &prog,
            engine,
            proc_args(listed_link.to_str().unwrap(), b"", b"", b""),
            &mut host,
        );
        assert_eq!(proc_outcome(&r).0, 13, "{engine:?}");
        std::fs::remove_file(&listed_link).unwrap();
        symlink("/bin/true", &listed_link).unwrap();
    }
}

#[test]
fn kill_then_wait_is_status_137_quickly() {
    if missing(&["/bin/sh", "/bin/sleep"]) {
        return;
    }
    let prog = commit(KILL_SRC);
    let argv = nul_list(&[b"-c", b"sleep 30"]);
    for engine in ENGINES {
        let mut host = host_allowing(&["/bin/sh"]);
        let t = Instant::now();
        let r = run(
            &prog,
            engine,
            vec![
                HostArg::Cap(ResourceId::Proc),
                HostArg::Bytes(b"/bin/sh".to_vec()),
                HostArg::Bytes(argv.clone()),
                HostArg::Bytes(b"PATH=/usr/bin:/bin\0".to_vec()),
            ],
            &mut host,
        );
        assert_eq!(wait_status(&r[1]), Some(137), "{engine:?}");
        assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    }
}

#[test]
fn exec_cwd_is_the_hosts_choice() {
    if missing(&["/bin/pwd"]) {
        return;
    }
    let tmp = TempDir::new("cwd");
    let canon = std::fs::canonicalize(&tmp.0).unwrap();
    let prog = commit(PROC_SRC);
    for engine in ENGINES {
        let mut host = host_allowing(&["/bin/pwd"]).with_exec_cwd(&tmp.0);
        let r = run(
            &prog,
            engine,
            proc_args("/bin/pwd", b"-P\0", b"", b""),
            &mut host,
        );
        let mut want = canon.to_str().unwrap().as_bytes().to_vec();
        want.push(b'\n');
        assert_eq!(proc_outcome(&r), (0, 0, want, Some(0)), "{engine:?}");
    }
}

#[test]
fn dropped_host_kills_and_reaps_unwaited_children() {
    if missing(&["/bin/sh", "/bin/sleep"]) {
        return;
    }
    let prog = commit(LEAK_SRC);
    let argv = nul_list(&[b"-c", b"exec sleep 30"]);
    for engine in ENGINES {
        let mut host = host_allowing(&["/bin/sh"]);
        let r = run(
            &prog,
            engine,
            vec![
                HostArg::Cap(ResourceId::Proc),
                HostArg::Bytes(b"/bin/sh".to_vec()),
                HostArg::Bytes(argv.clone()),
                HostArg::Bytes(b"PATH=/usr/bin:/bin\0".to_vec()),
            ],
            &mut host,
        );
        assert!(
            matches!(&r[1], HostResult::Sum { tag: 0, .. }),
            "{engine:?} {r:?}"
        );
        let pids = host.child_pids();
        assert_eq!(pids.len(), 1);
        assert!(pid_alive(pids[0]));
        let t = Instant::now();
        drop(host);
        assert!(t.elapsed() < Duration::from_secs(5));
        assert!(gone_soon(pids[0]), "{engine:?}: child {} survived", pids[0]);
    }
}

/// The host API directly: errno edges, reclaim, and `par` moving a child between hosts.
#[test]
fn host_api_edges_reclaim_and_par_moves() {
    if missing(&["/bin/cat", "/bin/sh", "/bin/sleep"]) {
        return;
    }
    let mut host = host_allowing(&["/bin/cat", "/bin/sh"]);
    // Unknown tokens.
    assert_eq!(host.child_write(99, b"x"), Err(9));
    assert_eq!(host.child_close_stdin(99), Err(9));
    assert_eq!(host.child_read(99, 1), Err(9));
    assert_eq!(host.child_kill(99), Err(9));
    assert_eq!(host.child_wait(99), Err(9));

    host.proc_spawn(1, 10, b"/bin/cat", b"", b"").unwrap();
    assert_eq!(host.child_read(10, -1), Err(22));
    assert_eq!(host.child_read(10, 0), Ok(Vec::new()));
    assert_eq!(host.child_write(10, b"abc"), Ok(3));
    assert_eq!(host.child_write(10, b""), Ok(0));
    assert_eq!(host.child_close_stdin(10), Ok(()));
    assert_eq!(
        host.child_close_stdin(10),
        Ok(()),
        "second close is a no-op"
    );
    assert_eq!(host.child_write(10, b"late"), Err(32), "EPIPE after close");
    // Short reads come in order, then EOF (repeatable).
    assert_eq!(host.child_read(10, 2), Ok(b"ab".to_vec()));
    assert_eq!(host.child_read(10, 2), Ok(b"c".to_vec()));
    assert_eq!(host.child_read(10, 2), Ok(Vec::new()));
    assert_eq!(host.child_read(10, 2), Ok(Vec::new()));
    // Killing an exited (unwaited) child is fine.
    let pids = host.child_pids();
    assert_eq!(pids.len(), 1);
    assert!(exited_soon(pids[0]), "cat did not exit after stdin closed");
    assert_eq!(host.child_kill(10), Ok(()));
    assert_eq!(host.child_wait(10), Ok(0));
    assert_eq!(host.child_wait(10), Err(9), "the token is gone");

    // Reclaim kills and reaps.
    let argv = nul_list(&[b"-c", b"exec sleep 30"]);
    let envl = b"PATH=/usr/bin:/bin\0";
    host.proc_spawn(1, 20, b"/bin/sh", &argv, envl).unwrap();
    let pid = host.child_pids()[0];
    host.reclaim(&[(ResourceId::Child, 20)]);
    assert!(host.child_pids().is_empty());
    assert!(gone_soon(pid));

    // `par`: the child moves to the branch with its token, and comes back at the join.
    host.proc_spawn(1, 30, b"/bin/cat", b"", b"").unwrap();
    let mut branch = host
        .par_fork(&[(ResourceId::Child, 30), (ResourceId::Proc, 1)])
        .expect("OsHost forks");
    assert!(host.child_pids().is_empty());
    assert_eq!(host.child_write(30, b"x"), Err(9));
    assert_eq!(branch.child_write(30, b"moved"), Ok(5));
    assert_eq!(branch.child_close_stdin(30), Ok(()));
    // Config travels: the branch may spawn under the same allowlist.
    branch.proc_spawn(1, 31, b"/bin/cat", b"", b"").unwrap();
    assert_eq!(branch.proc_spawn(1, 32, b"/bin/true", b"", b""), Err(13));
    host.par_join(branch);
    assert_eq!(host.child_pids().len(), 2);
    let mut got = Vec::new();
    loop {
        let chunk = host.child_read(30, 64).unwrap();
        if chunk.is_empty() {
            break;
        }
        got.extend(chunk);
    }
    assert_eq!(got, b"moved");
    assert_eq!(host.child_wait(30), Ok(0));
    // 31 is still running (stdin open); dropping the host reaps it.
    let pid31 = host.child_pids()[0];
    drop(host);
    assert!(gone_soon(pid31));
}

/// A child that prints more than it is read is not blocked at `child_wait`: unread output
/// is drained and discarded while the host waits.
#[test]
fn wait_without_reading_does_not_block() {
    if missing(&["/bin/sh", "/usr/bin/head"]) {
        return;
    }
    let mut host = host_allowing(&["/bin/sh"]);
    let argv = nul_list(&[b"-c", b"head -c 3000000 /dev/zero"]);
    host.proc_spawn(1, 5, b"/bin/sh", &argv, b"PATH=/usr/bin:/bin\0")
        .unwrap();
    assert_eq!(host.child_wait(5), Ok(0));
}

// ---- CLI -----------------------------------------------------------------------------

fn export_bundle(bin: &str, tmp: &Path, name: &str, src: &str) -> PathBuf {
    let store_dir = tmp.join("store");
    let src_path = tmp.join(format!("{name}.sexpr"));
    std::fs::write(&src_path, src).unwrap();
    let put = Command::new(bin)
        .args([
            "store",
            "put",
            src_path.to_str().unwrap(),
            "--name",
            name,
            "--store",
            store_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        put.status.success(),
        "store put: {}",
        String::from_utf8_lossy(&put.stderr)
    );
    let bnr = tmp.join(format!("{name}.bnr"));
    let exp = Command::new(bin)
        .args([
            "store",
            "export",
            name,
            "-o",
            bnr.to_str().unwrap(),
            "--store",
            store_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        exp.status.success(),
        "store export: {}",
        String::from_utf8_lossy(&exp.stderr)
    );
    bnr
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn cli_run_grants_env_and_proc_only_with_allowlists() {
    if missing(&["/bin/cat"]) {
        return;
    }
    let bin = env!("CARGO_BIN_EXE_binaric");
    let tmp = TempDir::new("cli");
    let env_bnr = export_bundle(bin, &tmp.0, "env_app", ENV_SRC);
    let proc_bnr = export_bundle(bin, &tmp.0, "proc_app", PROC_SRC);
    let var = format!("BINARIC_P21B_CLI_{}", std::process::id());

    // Without --allow-env the Env root cap is not granted.
    let denied = Command::new(bin)
        .args(["run", env_bnr.to_str().unwrap(), &var])
        .env(&var, "cli value")
        .output()
        .unwrap();
    assert!(!denied.status.success());
    let msg = String::from_utf8_lossy(&denied.stderr);
    assert!(
        msg.contains("permission denied") && msg.contains("--allow-env"),
        "{msg}"
    );

    for engine in ["birc", "interp"] {
        let ok = Command::new(bin)
            .args([
                "run",
                env_bnr.to_str().unwrap(),
                "--engine",
                engine,
                "--allow-env",
                &var,
                &var,
            ])
            .env(&var, "cli value")
            .output()
            .unwrap();
        assert!(
            ok.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&ok.stderr)
        );
        let out = String::from_utf8_lossy(&ok.stdout);
        assert!(out.lines().any(|l| l == "true"), "{out}");
        assert!(out.contains(&hex(b"cli value")), "{out}");
    }

    let denied = Command::new(bin)
        .args(["run", proc_bnr.to_str().unwrap(), "/bin/cat", "", "", "hi"])
        .output()
        .unwrap();
    assert!(!denied.status.success());
    let msg = String::from_utf8_lossy(&denied.stderr);
    assert!(
        msg.contains("permission denied") && msg.contains("--allow-exec"),
        "{msg}"
    );

    let bad = Command::new(bin)
        .args([
            "run",
            proc_bnr.to_str().unwrap(),
            "--allow-exec",
            "bin/cat",
            "/bin/cat",
            "",
            "",
            "hi",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("absolute"));

    for engine in ["birc", "interp"] {
        let ok = Command::new(bin)
            .args([
                "run",
                proc_bnr.to_str().unwrap(),
                "--engine",
                engine,
                "--allow-exec",
                "/bin/cat",
                "--exec-cwd",
                tmp.0.to_str().unwrap(),
                "/bin/cat",
                "",
                "",
                "from cli",
            ])
            .output()
            .unwrap();
        assert!(
            ok.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&ok.stderr)
        );
        let out = String::from_utf8_lossy(&ok.stdout);
        assert!(out.contains(&hex(b"from cli")), "{out}");
        assert!(out.contains("(sum 0 0)"), "{out}");

        // A program not on the list is EACCES, as a value.
        let r = Command::new(bin)
            .args([
                "run",
                proc_bnr.to_str().unwrap(),
                "--engine",
                engine,
                "--allow-exec",
                "/bin/cat",
                "/bin/sh",
                "",
                "",
                "",
            ])
            .output()
            .unwrap();
        assert!(r.status.success());
        let out = String::from_utf8_lossy(&r.stdout);
        assert!(out.lines().any(|l| l == "13"), "{out}");
    }

    let help = Command::new(bin).output().unwrap();
    let usage = String::from_utf8_lossy(&help.stderr);
    for flag in ["--allow-env", "--allow-exec", "--exec-cwd"] {
        assert!(usage.contains(flag), "{usage}");
    }
}

/// A bundled program that needs `Cap<Sched>` is refused without `--allow-sched` and runs
/// with it (there was no grant flag for it before).
#[test]
fn cli_run_grants_sched_only_with_flag() {
    const SCHED_SRC: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) (sum () ((cap tx) i64)) (sum () ((cap rx) i64)))
  ((%s1 %ch) (bedrock chan_new %s))
  ((%tc %rc)
    (match %ch
      (arm 0 (%tx %rx)
        (%tc0 (bedrock tx_close %tx))
        (%rc0 (bedrock rx_close %rx))
        (results %tc0 %rc0))
      (arm 1 (%e)
        (%nt (inject (sum () ((cap tx) i64)) 0))
        (%nr (inject (sum () ((cap rx) i64)) 0))
        (results %nt %nr))))
  (results %s1 %tc %rc))"#;
    let bin = env!("CARGO_BIN_EXE_binaric");
    let tmp = TempDir::new("cli_sched");
    let bnr = export_bundle(bin, &tmp.0, "sched_app", SCHED_SRC);

    let denied = Command::new(bin)
        .args(["run", bnr.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!denied.status.success());
    let msg = String::from_utf8_lossy(&denied.stderr);
    assert!(
        msg.contains("permission denied") && msg.contains("--allow-sched"),
        "{msg}"
    );

    for engine in ["birc", "interp"] {
        let ok = Command::new(bin)
            .args([
                "run",
                bnr.to_str().unwrap(),
                "--engine",
                engine,
                "--allow-sched",
            ])
            .output()
            .unwrap();
        assert!(
            ok.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&ok.stderr)
        );
    }
}
