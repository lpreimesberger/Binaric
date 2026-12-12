//! v0.9b channels, host side: `OsHost` channel semantics (FIFO, multi-producer across
//! forked children, end of stream, `EPIPE`/`ENOBUFS`), the scheduler registry's deadlock
//! detection (`EDEADLK` single-threaded and across children, no false positives, the
//! `par`-join hand-off), task admission and failure reporting, `reclaim`, and the
//! sequential `RecordingHost` model. Exercised directly through `HostEnv`, following the
//! engine protocol: `par_fork` x n, `sched_wait(n)` on the parent, each branch's
//! `sched_done` on its child, then `par_join` x n; tasks are `spawn_allowed` then
//! `par_fork`.

use binaric::interp::{HostEnv, ParHost, RecordingHost};
use binaric::ir::ResourceId;
use binaric::os_host::OsHost;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

const EBADF: i64 = 9;
const EAGAIN: i64 = 11;
const EPIPE: i64 = 32;
const EDEADLK: i64 = 35;
const ENOBUFS: i64 = 105;

const SCHED: u64 = 1;

/// Runs `f` on a thread and fails (instead of hanging the suite) if it takes too long.
fn within<T: Send + 'static>(secs: u64, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(secs))
        .expect("scenario hung (or panicked)")
}

fn ms(n: u64) {
    thread::sleep(Duration::from_millis(n));
}

#[test]
fn fifo_order_and_end_of_stream() {
    let mut h = OsHost::new();
    h.chan_new(SCHED, 10, 11).unwrap();
    for m in [&b"a"[..], b"bb", b"", b"ccc"] {
        h.chan_send(10, m).unwrap();
    }
    assert_eq!(h.chan_recv(11).unwrap(), b"a");
    assert_eq!(h.chan_recv(11).unwrap(), b"bb");
    h.tx_close(10).unwrap();
    // Closed, but not drained: the rest still arrives, then end of stream (repeatedly).
    assert_eq!(h.chan_recv(11).unwrap(), b"");
    assert_eq!(h.chan_recv(11).unwrap(), b"ccc");
    assert_eq!(h.chan_recv(11), Err(EPIPE));
    assert_eq!(h.chan_recv(11), Err(EPIPE));
    h.rx_close(11).unwrap();
    assert_eq!(h.sched_deadlocks(), 0);
}

#[test]
fn unknown_tokens_are_ebadf() {
    let mut h = OsHost::new();
    assert_eq!(h.chan_send(5, b"x"), Err(EBADF));
    assert_eq!(h.chan_recv(5), Err(EBADF));
    assert_eq!(h.tx_dup(5, 6), Err(EBADF));
    assert_eq!(h.tx_close(5), Err(EBADF));
    assert_eq!(h.rx_close(5), Err(EBADF));
    h.chan_new(SCHED, 10, 11).unwrap();
    h.tx_close(10).unwrap();
    assert_eq!(h.tx_close(10), Err(EBADF));
    assert_eq!(h.chan_send(10, b"x"), Err(EBADF));
    // An end handed to a child is unknown in the parent until the join.
    let child = h.par_fork(&[(ResourceId::Rx, 11)]).unwrap();
    assert_eq!(h.chan_recv(11), Err(EBADF));
    h.par_join(child);
    assert_eq!(h.chan_recv(11), Err(EPIPE));
}

#[test]
fn send_after_rx_close_is_epipe() {
    let mut h = OsHost::new();
    h.chan_new(SCHED, 10, 11).unwrap();
    h.chan_send(10, b"queued").unwrap();
    h.rx_close(11).unwrap();
    assert_eq!(h.chan_send(10, b"x"), Err(EPIPE));
    h.tx_close(10).unwrap();
}

#[test]
fn queue_limits_are_enobufs() {
    let mut h = OsHost::new();
    h.chan_max_msgs = 3;
    h.chan_new(SCHED, 10, 11).unwrap();
    for _ in 0..3 {
        h.chan_send(10, b"m").unwrap();
    }
    assert_eq!(h.chan_send(10, b"m"), Err(ENOBUFS));
    h.chan_recv(11).unwrap();
    h.chan_send(10, b"m").unwrap();

    h.chan_max_msgs = 100;
    h.chan_max_bytes = 8;
    h.chan_new(SCHED, 20, 21).unwrap();
    h.chan_send(20, b"12345").unwrap();
    assert_eq!(h.chan_send(20, b"6789"), Err(ENOBUFS));
    h.chan_send(20, b"678").unwrap();
    assert_eq!(h.chan_send(20, b"9"), Err(ENOBUFS));
    assert_eq!(h.chan_recv(21).unwrap(), b"12345");
    h.chan_send(20, b"9").unwrap();
}

#[test]
fn single_threaded_recv_on_empty_live_channel_is_edeadlk() {
    let mut h = OsHost::new();
    h.chan_new(SCHED, 10, 11).unwrap();
    assert_eq!(h.chan_recv(11), Err(EDEADLK));
    assert_eq!(h.sched_deadlocks(), 1);
    // The thread is runnable again and the channel still works.
    assert_eq!(h.sched_runnable(), 1);
    h.chan_send(10, b"late").unwrap();
    assert_eq!(h.chan_recv(11).unwrap(), b"late");
}

#[test]
fn two_producers_in_forked_children_feed_a_receiving_parent() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        h.tx_dup(10, 12).unwrap();
        let mut a = h.par_fork(&[(ResourceId::Tx, 10)]).unwrap();
        let mut b = h.par_fork(&[(ResourceId::Tx, 12)]).unwrap();
        let producer = |mut c: Box<dyn ParHost>, tok: u64, tag: u8| {
            thread::spawn(move || {
                for i in 0..50u8 {
                    c.chan_send(tok, &[tag, i]).unwrap();
                    if i % 10 == 0 {
                        ms(1);
                    }
                }
                c.tx_close(tok).unwrap();
                c.sched_done();
                c
            })
        };
        let ta = producer(a, 10, b'a');
        let tb = producer(b, 12, b'b');
        // The parent receives while both run (it is not at a join).
        let mut got = Vec::new();
        loop {
            match h.chan_recv(11) {
                Ok(m) => got.push(m),
                Err(e) => {
                    assert_eq!(e, EPIPE);
                    break;
                }
            }
        }
        a = ta.join().unwrap();
        b = tb.join().unwrap();
        h.par_join(a);
        h.par_join(b);
        assert_eq!(got.len(), 100);
        for tag in [b'a', b'b'] {
            let seq: Vec<u8> = got.iter().filter(|m| m[0] == tag).map(|m| m[1]).collect();
            assert_eq!(seq, (0..50).collect::<Vec<u8>>(), "per-Tx FIFO for {tag}");
        }
        assert_eq!(h.sched_deadlocks(), 0);
        assert_eq!(h.sched_runnable(), 1);
    });
}

#[test]
fn producers_and_receiver_all_in_children() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        h.tx_dup(10, 12).unwrap();
        let mut kids = vec![
            h.par_fork(&[(ResourceId::Tx, 10)]).unwrap(),
            h.par_fork(&[(ResourceId::Tx, 12)]).unwrap(),
            h.par_fork(&[(ResourceId::Rx, 11)]).unwrap(),
        ];
        h.sched_wait(3);
        let mut rx = kids.pop().unwrap();
        let recv = thread::spawn(move || {
            let mut n = 0;
            while rx.chan_recv(11).is_ok() {
                n += 1;
            }
            let end = rx.chan_recv(11);
            rx.sched_done();
            (rx, n, end)
        });
        let senders: Vec<_> = kids
            .into_iter()
            .zip([10u64, 12])
            .map(|(mut c, tok)| {
                thread::spawn(move || {
                    ms(30); // the receiver blocks first
                    for _ in 0..20 {
                        c.chan_send(tok, b"x").unwrap();
                    }
                    c.tx_close(tok).unwrap();
                    c.sched_done();
                    c
                })
            })
            .collect();
        let senders: Vec<_> = senders.into_iter().map(|t| t.join().unwrap()).collect();
        let (rx, n, end) = recv.join().unwrap();
        assert_eq!(n, 40);
        assert_eq!(end, Err(EPIPE));
        for c in senders {
            h.par_join(c);
        }
        h.par_join(rx);
        assert_eq!(h.sched_deadlocks(), 0);
        assert_eq!(h.sched_runnable(), 1);
    });
}

#[test]
fn two_children_receiving_from_each_other_both_get_edeadlk() {
    within(20, || {
        let mut h = OsHost::new();
        // a holds rx1 and tx2; b holds rx2 and tx1: each waits for the other first.
        h.chan_new(SCHED, 10, 11).unwrap();
        h.chan_new(SCHED, 20, 21).unwrap();
        let a = h
            .par_fork(&[(ResourceId::Rx, 11), (ResourceId::Tx, 20)])
            .unwrap();
        let b = h
            .par_fork(&[(ResourceId::Rx, 21), (ResourceId::Tx, 10)])
            .unwrap();
        h.sched_wait(2);
        let run = |mut c: Box<dyn ParHost>, rx: u64| {
            thread::spawn(move || {
                let r = c.chan_recv(rx);
                c.sched_done();
                (c, r)
            })
        };
        let ta = run(a, 11);
        let tb = run(b, 21);
        let (a, ra) = ta.join().unwrap();
        let (b, rb) = tb.join().unwrap();
        assert_eq!(ra, Err(EDEADLK));
        assert_eq!(rb, Err(EDEADLK));
        h.par_join(a);
        h.par_join(b);
        assert_eq!(h.sched_deadlocks(), 1);
        // The parent got its count back from the last branch.
        assert_eq!(h.sched_runnable(), 1);
    });
}

#[test]
fn branches_blocked_while_parent_waits_deadlock_at_sched_wait() {
    within(20, || {
        // Both branches block before the parent reaches the join; the parent's
        // `sched_wait` is what drops the count to zero.
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        let mut a = h.par_fork(&[(ResourceId::Rx, 11)]).unwrap();
        let ta = thread::spawn(move || {
            let r = a.chan_recv(11);
            a.sched_done();
            (a, r)
        });
        ms(50);
        assert_eq!(h.sched_deadlocks(), 0, "the parent is still runnable");
        h.sched_wait(1);
        let (a, r) = ta.join().unwrap();
        assert_eq!(r, Err(EDEADLK));
        h.par_join(a);
        h.tx_close(10).unwrap();
        assert_eq!(h.sched_runnable(), 1);
    });
}

#[test]
fn blocked_receiver_with_a_running_sibling_is_not_a_deadlock() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        let mut rx = h.par_fork(&[(ResourceId::Rx, 11)]).unwrap();
        let mut tx = h.par_fork(&[(ResourceId::Tx, 10)]).unwrap();
        h.sched_wait(2);
        let tr = thread::spawn(move || {
            let r = rx.chan_recv(11);
            rx.sched_done();
            (rx, r)
        });
        let tt = thread::spawn(move || {
            ms(100); // the receiver is blocked by now; this sibling is still runnable
            tx.chan_send(10, b"hello").unwrap();
            ms(50);
            tx.sched_done();
            tx
        });
        let (rx, r) = tr.join().unwrap();
        let tx = tt.join().unwrap();
        assert_eq!(r.unwrap(), b"hello");
        h.par_join(rx);
        h.par_join(tx);
        assert_eq!(h.sched_deadlocks(), 0);
        assert_eq!(h.sched_runnable(), 1);
    });
}

#[test]
fn last_tx_close_wakes_the_receiver_with_epipe() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        let mut rx = h.par_fork(&[(ResourceId::Rx, 11)]).unwrap();
        let mut tx = h.par_fork(&[(ResourceId::Tx, 10)]).unwrap();
        h.sched_wait(2);
        let tr = thread::spawn(move || {
            let r = rx.chan_recv(11);
            rx.sched_done();
            (rx, r)
        });
        let tt = thread::spawn(move || {
            ms(50);
            tx.tx_close(10).unwrap();
            tx.sched_done();
            tx
        });
        let (rx, r) = tr.join().unwrap();
        let tx = tt.join().unwrap();
        assert_eq!(r, Err(EPIPE));
        h.par_join(rx);
        h.par_join(tx);
        assert_eq!(h.sched_deadlocks(), 0);
    });
}

#[test]
fn par_join_hand_off_keeps_a_blocked_task_alive_until_the_root_sends() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        // A task blocked on recv.
        h.spawn_allowed().unwrap();
        let mut task = h.par_fork(&[(ResourceId::Rx, 11)]).unwrap();
        let tt = thread::spawn(move || {
            let r = task.chan_recv(11);
            task.sched_done();
            (task, r)
        });
        ms(50);
        // The root runs a `par` whose branches finish while it waits.
        let b1 = h.par_fork(&[]).unwrap();
        let b2 = h.par_fork(&[]).unwrap();
        h.sched_wait(2);
        let branch = |mut c: Box<dyn ParHost>, d: u64| {
            thread::spawn(move || {
                ms(d);
                c.sched_done();
                c
            })
        };
        let t1 = branch(b1, 20);
        let t2 = branch(b2, 60);
        let b1 = t1.join().unwrap();
        let b2 = t2.join().unwrap();
        h.par_join(b1);
        h.par_join(b2);
        assert_eq!(
            h.sched_deadlocks(),
            0,
            "the last branch handed its count back"
        );
        // After the join the root feeds the task.
        h.chan_send(10, b"work").unwrap();
        h.sched_done(); // the root's graph code is finished
        let (task, r) = tt.join().unwrap();
        assert_eq!(r.unwrap(), b"work");
        h.par_join(task);
        assert_eq!(h.sched_deadlocks(), 0);
        h.tx_close(10).unwrap();
    });
}

#[test]
fn task_blocked_after_the_root_finishes_is_a_deadlock() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        h.spawn_allowed().unwrap();
        let mut task = h.par_fork(&[(ResourceId::Rx, 11)]).unwrap();
        let tt = thread::spawn(move || {
            let r = task.chan_recv(11);
            task.sched_done();
            (task, r)
        });
        ms(30);
        // The root still holds the Tx but its graph code is done: nobody can send.
        h.sched_done();
        let (task, r) = tt.join().unwrap();
        assert_eq!(r, Err(EDEADLK));
        h.par_join(task);
    });
}

#[test]
fn reclaimed_tx_ends_the_stream() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        h.spawn_allowed().unwrap();
        let mut task = h.par_fork(&[(ResourceId::Tx, 10)]).unwrap();
        let tt = thread::spawn(move || {
            task.chan_send(10, b"report").unwrap();
            ms(50);
            // The task returned its Tx: the host reclaims it.
            task.reclaim(&[(ResourceId::Tx, 10)]);
            task.sched_done();
            task
        });
        assert_eq!(h.chan_recv(11).unwrap(), b"report");
        assert_eq!(h.chan_recv(11), Err(EPIPE));
        let task = tt.join().unwrap();
        h.par_join(task);
        assert_eq!(h.chan_send(10, b"x"), Err(EBADF), "the Tx is gone");
        assert_eq!(h.sched_deadlocks(), 0);
    });
}

#[test]
fn reclaim_drops_rx_and_other_state() {
    let mut h = OsHost::new();
    h.chan_new(SCHED, 10, 11).unwrap();
    let (ok, _port, err) = h.net_listen(1, b"127.0.0.1", 0, 30);
    assert!(ok, "listen errno {err}");
    h.reclaim(&[(ResourceId::Rx, 11), (ResourceId::Listener, 30)]);
    assert_eq!(h.chan_send(10, b"x"), Err(EPIPE));
    assert_eq!(h.net_accept(30, 31), (false, EBADF));
}

#[test]
fn dropped_child_closes_its_tx_ends() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        let child = h.par_fork(&[(ResourceId::Tx, 10)]).unwrap();
        drop(child);
        assert_eq!(h.chan_recv(11), Err(EPIPE));
        assert_eq!(h.sched_runnable(), 1);
    });
}

#[test]
fn spawn_admission_limit_and_release() {
    let mut h = OsHost::new();
    h.task_limit = 2;
    h.spawn_allowed().unwrap();
    // Admitting again before the fork reuses the reservation.
    h.spawn_allowed().unwrap();
    let t1 = h.par_fork(&[]).unwrap();
    h.spawn_allowed().unwrap();
    let t2 = h.par_fork(&[]).unwrap();
    assert_eq!(h.spawn_allowed(), Err(EAGAIN));
    // Forked tasks count as runnable until they finish.
    assert_eq!(h.sched_runnable(), 3);
    let mut t1 = t1;
    t1.sched_done();
    h.spawn_allowed().unwrap();
    let t3 = h.par_fork(&[]).unwrap();
    assert_eq!(h.spawn_allowed(), Err(EAGAIN));
    h.par_join(t1);
    h.par_join(t2); // joined without a `sched_done`: retired at the join
    h.par_join(t3);
    assert_eq!(h.sched_runnable(), 1);
    h.spawn_allowed().unwrap();
}

#[test]
fn task_failures_reach_the_root() {
    let mut h = OsHost::new();
    h.spawn_allowed().unwrap();
    let mut t = h.par_fork(&[]).unwrap();
    t.task_failed(0, "boom");
    t.sched_done();
    h.task_failed(1, "bang");
    h.par_join(t);
    assert_eq!(
        h.task_failures,
        vec![(0, "boom".to_string()), (1, "bang".to_string())]
    );
}

#[test]
fn sched_wait_zero_and_unforked_wait_are_no_ops() {
    let mut h = OsHost::new();
    h.sched_wait(0);
    assert_eq!(h.sched_runnable(), 1);
    // Branches that all finish before the parent reaches the join.
    let mut a = h.par_fork(&[]).unwrap();
    a.sched_done();
    h.sched_wait(1);
    assert_eq!(h.sched_runnable(), 1);
    h.par_join(a);
    // A fallback join (children forked, never run) retires them.
    let a = h.par_fork(&[]).unwrap();
    let b = h.par_fork(&[]).unwrap();
    assert_eq!(h.sched_runnable(), 3);
    h.par_join(a);
    h.par_join(b);
    assert_eq!(h.sched_runnable(), 1);
    h.chan_new(SCHED, 10, 11).unwrap();
    assert_eq!(h.chan_recv(11), Err(EDEADLK));
}

#[test]
fn root_reused_after_sched_done_counts_again() {
    let mut h = OsHost::new();
    h.sched_done();
    assert_eq!(h.sched_runnable(), 0);
    h.chan_new(SCHED, 10, 11).unwrap();
    h.chan_send(10, b"x").unwrap();
    assert_eq!(h.chan_recv(11).unwrap(), b"x");
    assert_eq!(h.sched_runnable(), 1);
    assert_eq!(h.chan_recv(11), Err(EDEADLK));
}

#[test]
fn recording_host_channels_are_sequential() {
    let mut h = RecordingHost::default();
    h.chan_new(SCHED, 10, 11).unwrap();
    h.tx_dup(10, 12).unwrap();
    assert_eq!(h.chan_recv(11), Err(EDEADLK));
    h.chan_send(10, b"a").unwrap();
    h.chan_send(12, b"b").unwrap();
    assert_eq!(h.chan_recv(11).unwrap(), b"a");
    h.tx_close(10).unwrap();
    assert_eq!(h.chan_recv(11).unwrap(), b"b");
    assert_eq!(h.chan_recv(11), Err(EDEADLK), "tx 12 is still live");
    h.reclaim(&[(ResourceId::Tx, 12)]);
    assert_eq!(h.chan_recv(11), Err(EPIPE));
    assert_eq!(h.chan_send(12, b"x"), Err(EBADF));
    assert_eq!(h.reclaimed, vec![(ResourceId::Tx, 12)]);

    h.chan_new(SCHED, 20, 21).unwrap();
    h.rx_close(21).unwrap();
    assert_eq!(h.chan_send(20, b"x"), Err(EPIPE));
    assert_eq!(h.rx_close(21), Err(EBADF));
    assert!(h.par_fork(&[(ResourceId::Tx, 20)]).is_none());
    assert_eq!(h.spawn_allowed(), Ok(()));

    h.task_failed(3, "oops");
    assert_eq!(h.task_failures, vec![(3, "oops".to_string())]);
}
