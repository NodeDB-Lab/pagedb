//! The reader table across processes: an observer in a child process keeps
//! its view while this process writes, and its slot frees when it dies.
//!
//! The child is this test binary, run on one ignored helper test. It opens an
//! observer on the store the parent names, reports its commit, and waits for
//! a line on stdin before it reads again.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};

use crate::{CommitId, Db};

use super::reader_table::{
    KEK, PAGE, REALM, assert_reads_round, churn_until_reused, disk_birth, options, write_round,
};

const STORE_ENV: &str = "PAGEDB_READER_TABLE_STORE";
const CHILD: &str = "txn::db::tests::reader_table_process::observer_child";

/// Spawn the observer child on the store at `store`.
fn spawn_observer(store: &Path) -> (Child, BufReader<ChildStdout>) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", CHILD, "--nocapture"])
        .env(STORE_ENV, store)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    (child, stdout)
}

/// Read child lines until one starts with `prefix`, and return its remainder.
fn await_line(stdout: &mut BufReader<ChildStdout>, prefix: &str) -> String {
    let mut seen = String::new();
    loop {
        let mut line = String::new();
        let read = stdout.read_line(&mut line).unwrap();
        assert_ne!(read, 0, "the child exited before {prefix}:\n{seen}");
        if let Some(rest) = line.trim_end().strip_prefix(prefix) {
            return rest.trim().to_string();
        }
        seen.push_str(&line);
    }
}

/// An observer in another process pins its commit. The writer recycles no
/// page it reaches, and the child reads its exact view after the writes.
#[tokio::test(flavor = "current_thread")]
async fn an_observer_in_another_process_keeps_its_view() {
    let dir = tempfile::tempdir().unwrap();
    let vfs = crate::vfs::open_default(dir.path()).unwrap();
    let db = Db::open(vfs.clone(), KEK, PAGE, REALM, options())
        .await
        .unwrap();
    let seed = write_round(&db, 0).await;

    let (mut child, mut stdout) = spawn_observer(dir.path());
    let reported = await_line(&mut stdout, "READY");
    assert_eq!(reported, seed.value().to_string());
    let root: u64 = await_line(&mut stdout, "ROOT").parse().unwrap();
    assert_eq!(db.oldest_external_pin().await.unwrap(), Some(seed.value()));

    for round in 1..=30 {
        write_round(&db, round).await;
    }
    assert!(disk_birth(&vfs, root).await <= seed.value());

    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "GO").unwrap();
    drop(stdin);
    let verified = await_line(&mut stdout, "VERIFIED");
    assert_eq!(verified, "0");
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut stdout, &mut rest).unwrap();
    let status = child.wait().unwrap();
    assert!(
        rest.contains("1 passed"),
        "the child helper did not run:\n{rest}"
    );
    assert!(status.success(), "the observer child failed:\n{rest}");
    assert_eq!(db.oldest_external_pin().await.unwrap(), None);
}

/// A killed observer's slot frees: its lock dies with its process. The next
/// scan counts no pin, and reuse resumes.
#[tokio::test(flavor = "current_thread")]
async fn a_killed_observer_frees_its_slot() {
    let dir = tempfile::tempdir().unwrap();
    let vfs = crate::vfs::open_default(dir.path()).unwrap();
    let db = Db::open(vfs.clone(), KEK, PAGE, REALM, options())
        .await
        .unwrap();
    let seed = write_round(&db, 0).await;

    let (mut child, mut stdout) = spawn_observer(dir.path());
    await_line(&mut stdout, "READY");
    let root: u64 = await_line(&mut stdout, "ROOT").parse().unwrap();
    assert_eq!(db.oldest_external_pin().await.unwrap(), Some(seed.value()));

    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(db.oldest_external_pin().await.unwrap(), None);
    churn_until_reused(&db, root, seed).await;
}

/// The observer process. Run only by the tests above.
#[tokio::test(flavor = "current_thread")]
#[ignore = "subprocess helper; the parent names the store"]
async fn observer_child() {
    let store = std::env::var_os(STORE_ENV).unwrap();
    let vfs = crate::vfs::open_default(Path::new(&store)).unwrap();
    let view = Db::open_observer(vfs, KEK, PAGE, REALM, options())
        .await
        .unwrap();
    assert_reads_round(&view, 0).await;
    let commit: CommitId = view.latest_commit();
    println!("READY {}", commit.value());
    println!("ROOT {}", view.snapshot.read().root_page_id);
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "GO");
    assert_reads_round(&view, 0).await;
    println!("VERIFIED 0");
}
