//! An approved command still cannot read outside the
//! workspace.

#![cfg(target_os = "linux")]

use casper_tools::Jail;
use std::time::Duration;

#[tokio::test]
#[ignore = "Requires a Linux host with user namespaces; run explicitly on the validation VM"]
async fn jail_confines_reads_to_the_workspace() {
    let tmp = casper_testkit::TempDir::new("jail-test");
    let ws = tmp.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("inside.txt"), "inside-value\n").unwrap();

    let outside = tmp.join("outside.txt");
    std::fs::write(&outside, "outside-secret-value\n").unwrap();

    let jail = Jail::detect(&ws);
    if !jail.available() && std::env::var_os("CASPER_ALLOW_NO_JAIL").is_none() {
        panic!("jail unavailable: {}", jail.unavailable_reason());
    }
    if !jail.available() {
        eprintln!(
            "skipping by CASPER_ALLOW_NO_JAIL: {}",
            jail.unavailable_reason()
        );
        return;
    }

    let (out, code) = jail
        .exec("cat inside.txt", Duration::from_secs(15))
        .await
        .expect("jail exec");
    assert_eq!(code, 0, "inside read failed: {out}");
    assert!(out.contains("inside-value"));

    // Absolute path outside the workspace: the file does not exist in the jail.
    let (out, code) = jail
        .exec(
            &format!("cat {}", outside.display()),
            Duration::from_secs(15),
        )
        .await
        .expect("jail exec");
    assert_ne!(code, 0, "outside read unexpectedly succeeded: {out}");
    assert!(
        !out.contains("outside-secret-value"),
        "secret leaked out of the jail: {out}"
    );

    // Parent traversal must not escape either.
    let (out, code) = jail
        .exec("cat ../outside.txt", Duration::from_secs(15))
        .await
        .expect("jail exec");
    assert_ne!(code, 0, "traversal read unexpectedly succeeded: {out}");
    assert!(!out.contains("outside-secret-value"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
#[ignore = "Requires a Linux host with user namespaces; run explicitly on the validation VM"]
async fn jail_sees_workspace_writes() {
    let tmp = casper_testkit::TempDir::new("jail-write");
    let ws = tmp.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let jail = Jail::detect(&ws);
    if !jail.available() && std::env::var_os("CASPER_ALLOW_NO_JAIL").is_none() {
        panic!("jail unavailable: {}", jail.unavailable_reason());
    }
    if !jail.available() {
        eprintln!(
            "skipping by CASPER_ALLOW_NO_JAIL: {}",
            jail.unavailable_reason()
        );
        return;
    }
    let (out, code) = jail
        .exec(
            "echo written > out.txt && cat out.txt",
            Duration::from_secs(15),
        )
        .await
        .expect("jail exec");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("written"));
    assert_eq!(
        std::fs::read_to_string(ws.join("out.txt")).unwrap().trim(),
        "written"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
#[ignore = "Requires a Linux host with user namespaces; run explicitly on the validation VM"]
async fn jail_has_no_network() {
    let tmp = casper_testkit::TempDir::new("jail-net");
    let ws = tmp.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let jail = Jail::detect(&ws);
    if !jail.available() && std::env::var_os("CASPER_ALLOW_NO_JAIL").is_none() {
        panic!("jail unavailable: {}", jail.unavailable_reason());
    }
    if !jail.available() {
        eprintln!(
            "skipping by CASPER_ALLOW_NO_JAIL: {}",
            jail.unavailable_reason()
        );
        return;
    }

    // No route out: a connect attempt must fail immediately with "unreachable",
    // not hang and not succeed.
    let probe = r#"python3 -c "
import socket,sys
s=socket.socket(); s.settimeout(3)
try:
    s.connect(('1.1.1.1',80)); print('CONNECTED')
except OSError as e:
    print('ERR', e)
"; echo "rc=$?""#;
    let (out, code) = jail
        .exec(probe, Duration::from_secs(30))
        .await
        .expect("jail exec");
    assert_eq!(code, 0, "{out}");
    assert!(
        !out.contains("CONNECTED"),
        "network reachable inside jail: {out}"
    );
    assert!(
        out.contains("unreachable") || out.contains("Network is unreachable"),
        "expected an unreachable error, got: {out}"
    );

    // If proc is mounted, the interface list must be loopback only.
    let (interfaces, _) = jail
        .exec(
            "cat /proc/net/dev 2>/dev/null || true",
            Duration::from_secs(15),
        )
        .await
        .expect("jail exec");
    assert!(
        !interfaces.contains("eth0")
            && !interfaces.contains("ens")
            && !interfaces.contains("docker"),
        "host interfaces visible inside the jail:\n{interfaces}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
#[ignore = "Requires a Linux host with user namespaces; run explicitly on the validation VM"]
async fn jail_resists_the_double_chroot_escape() {
    let tmp = casper_testkit::TempDir::new("jail-escape");
    let ws = tmp.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("marker.txt"), "inside\n").unwrap();

    let outside = tmp.join("outside.txt");
    std::fs::write(&outside, "OUTSIDE-SECRET\n").unwrap();

    let jail = Jail::detect(&ws);
    if !jail.available() {
        panic!("jail unavailable: {}", jail.unavailable_reason());
    }

    // The classic escape: chroot into a subdirectory, walk to the top, chroot
    // again. It needs CAP_SYS_CHROOT, which the jail drops.
    let script = format!(
        "mkdir -p e && (chroot e . 2>/dev/null; cd ../../..; chroot . /bin/sh -c 'cat {}' 2>&1) || true; \
         cat /proc/self/status | grep -E 'CapEff|CapBnd|NoNewPrivs'",
        outside.display()
    );
    let (out, _code) = jail.exec(&script, Duration::from_secs(20)).await.unwrap();

    assert!(
        !out.contains("OUTSIDE-SECRET"),
        "double-chroot escape read a host file:\n{out}"
    );
    assert!(
        out.contains("CapEff:\t0000000000000000"),
        "caps not dropped:\n{out}"
    );
    assert!(
        out.contains("CapBnd:\t0000000000000000"),
        "bounding set not dropped:\n{out}"
    );
    assert!(
        out.contains("NoNewPrivs:\t1"),
        "no_new_privs missing:\n{out}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
#[ignore = "Requires a Linux host with user namespaces; run explicitly on the validation VM"]
async fn timeout_does_not_leave_grandchildren_running() {
    let tmp = casper_testkit::TempDir::new("jail-kill");
    let ws = tmp.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let jail = Jail::detect(&ws);
    if !jail.available() {
        panic!("jail unavailable: {}", jail.unavailable_reason());
    }

    let marker = "300.987654";
    let result = jail
        .exec(
            &format!("sleep {marker} & wait"),
            Duration::from_millis(400),
        )
        .await;
    assert!(result.is_err(), "timeout did not fire");

    // Give the namespace teardown a moment, then look for the process on the
    // host. Namespace pids are not host pids, so match on the argument instead.
    std::thread::sleep(Duration::from_millis(400));
    let alive = std::process::Command::new("pgrep")
        .args(["-f", &format!("sleep {marker}")])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    assert!(!alive, "grandchild survived the timeout");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
#[ignore = "Requires a Linux host with user namespaces; run explicitly on the validation VM"]
async fn git_directory_is_read_only_inside_the_jail() {
    let tmp = casper_testkit::TempDir::new("jail-git");
    let ws = tmp.join("ws");
    std::fs::create_dir_all(ws.join(".git")).unwrap();
    std::fs::write(
        ws.join(".git/config"),
        "[core]\n\trepositoryformatversion = 0\n",
    )
    .unwrap();

    let jail = Jail::detect(&ws);
    if !jail.available() {
        panic!("jail unavailable: {}", jail.unavailable_reason());
    }

    let (out, code) = jail
        .exec("echo x >> .git/config", Duration::from_secs(15))
        .await
        .unwrap();
    assert_ne!(code, 0, "wrote .git/config inside the jail:\n{out}");
    let host = std::fs::read_to_string(ws.join(".git/config")).unwrap();
    assert!(!host.contains('x'), ".git/config was modified: {host}");

    // Reading is still allowed, so `git status` keeps working.
    let (out, code) = jail
        .exec("cat .git/config", Duration::from_secs(15))
        .await
        .unwrap();
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("repositoryformatversion"));
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
#[ignore = "Requires a Linux host with user namespaces; run explicitly on the validation VM"]
async fn worktree_gitfile_is_read_only() {
    let tmp = casper_testkit::TempDir::new("jail-wt");
    let ws = tmp.join("ws");
    let gitdir = tmp.join("realgit");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&gitdir).unwrap();
    std::fs::write(gitdir.join("config"), "[core]\n").unwrap();
    std::fs::write(ws.join(".git"), format!("gitdir: {}\n", gitdir.display())).unwrap();

    let jail = Jail::detect(&ws);
    if !jail.available() {
        panic!("jail unavailable: {}", jail.unavailable_reason());
    }
    let (out, code) = jail
        .exec("printf 'gitdir: g\\n' > .git", Duration::from_secs(15))
        .await
        .unwrap();
    assert_ne!(code, 0, "rewrote a gitfile: {out}");
    assert!(
        std::fs::read_to_string(ws.join(".git"))
            .unwrap()
            .contains("realgit")
    );

    let attempt = jail
        .exec(
            "mkdir -p sub && printf 'x' > sub/.git",
            Duration::from_secs(20),
        )
        .await;
    // Either the call fails while creating it, or the entry is quarantined.
    assert!(
        !ws.join("sub/.git").exists(),
        "a .git was created and left in place: {attempt:?}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
#[ignore = "Requires a Linux host with user namespaces; run explicitly on the validation VM"]
async fn quarantine_catches_skipped_dirs_readonly_parents_and_moves() {
    let tmp = casper_testkit::TempDir::new("jail-q");
    let ws = tmp.join("ws");
    std::fs::create_dir_all(ws.join("sub")).unwrap();
    std::fs::write(ws.join("sub/.git"), "gitdir: ../real\n").unwrap();
    std::fs::write(ws.join("sub/keep.txt"), "user data\n").unwrap();

    let jail = Jail::detect(&ws);
    if !jail.available() {
        panic!("jail unavailable: {}", jail.unavailable_reason());
    }

    // A .git in a directory the old scan skipped.
    let result = jail
        .exec(
            "mkdir -p target && printf x > target/.git",
            Duration::from_secs(15),
        )
        .await;
    assert!(result.is_err(), "target/.git was left in place: {result:?}");
    assert!(!ws.join("target/.git").exists());

    // A .git created, then hidden behind a read-only parent.
    let result = jail
        .exec(
            "mkdir -p x && printf x > x/.git && chmod 555 x",
            Duration::from_secs(15),
        )
        .await;
    assert!(result.is_err(), "hidden .git survived: {result:?}");
    assert!(!ws.join("x/.git").exists());
    let _ = std::fs::set_permissions(
        ws.join("x"),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    );

    // Move the original aside and plant a new one at the old path.
    let result = jail
        .exec(
            "mv sub sub-old && mkdir sub && printf 'x' > sub/.git",
            Duration::from_secs(15),
        )
        .await;
    assert!(result.is_err(), "swapped .git survived: {result:?}");
    assert!(!ws.join("sub/.git").exists(), "planted gitfile kept");
    assert!(!ws.join("sub-old/.git").exists(), "moved gitfile kept");
    assert!(
        ws.join("sub-old/keep.txt").exists(),
        "user data was deleted with the gitfile"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
