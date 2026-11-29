//! A dangerous command stays dangerous when it runs somewhere else (over
//! `ssh`, through `ansible`, in a container, behind `watch` or `flock`),
//! when the shell computes the name of the program (`$RM -rf x`,
//! `{rm,-rf,x}`), and when an interpreter one-liner does the deleting
//! (`python3 -c "shutil.rmtree(…)"`). Each was only ask-tier once, so
//! `--approve auto` ran it without asking. A human answers for these every
//! time; the harmless neighbour of each form keeps the tier it had.

use casper_approval::{EVERY_TIME, Gate, MUST_APPROVE, Policy, Tier, Verdict, gate};
use serde_json::json;

fn judge(command: &str) -> Verdict {
    Policy::default().evaluate(command)
}

/// Dangerous, and a human answers every time.
fn every_time(command: &str) -> Result<(), String> {
    let got = judge(command);
    if got.tier != Tier::Confirm {
        return Err(format!("{command:?}: {:?} ({})", got.tier, got.reason));
    }
    if got.session {
        return Err(format!(
            "{command:?} may be allowed for a session: {}",
            got.reason
        ));
    }
    match gate("bash", &json!({"command": command}), true) {
        Gate::Ask(prompt)
            if prompt.dangerous
                && prompt
                    .phrase
                    .ends_with(&format!("{MUST_APPROVE}{EVERY_TIME}")) =>
        {
            Ok(())
        }
        other => Err(format!(
            "{command:?}: expected a dangerous prompt that asks every time, got {other:?}"
        )),
    }
}

fn keeps(command: &str, tier: Tier) -> Result<(), String> {
    let got = judge(command);
    if got.tier == tier {
        Ok(())
    } else {
        Err(format!(
            "{command:?}: {:?}, expected {tier:?} ({})",
            got.tier, got.reason
        ))
    }
}

/// Every command is checked before the test fails, so one run names all
/// that are wrong.
fn all(results: impl IntoIterator<Item = Result<(), String>>) {
    let wrong: Vec<String> = results.into_iter().filter_map(Result::err).collect();
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

fn all_every_time(commands: &[&str]) {
    all(commands.iter().map(|command| every_time(command)));
}

fn all_keep(commands: &[&str], tier: Tier) {
    all(commands.iter().map(|command| keeps(command, tier)));
}

/// The tier each of these had before commands that run elsewhere were read:
/// recorded then, and the same now.
#[test]
fn harmless_commands_keep_the_tier_they_had() {
    all_keep(
        &[
            // Server administration as the owner does it.
            "cd /root/ansible && timeout 300 ansible raven.arkhost.cloud:shiny.arkhost.cloud \
             -m shell -a \"DEBIAN_FRONTEND=noninteractive apt-get install -y php-common 2>&1 | \
             tail -3\" 2>&1 | tail -12",
            "cd /root/ansible && timeout 180 ansible gecko.arkhost.cloud -m shell -a \"rexctl \
             upgrade --check 2>&1 | head -20\" 2>&1 | tail -22",
            "cd /root/ansible && timeout 180 ansible gecko.arkhost.cloud -m shell -a \"ls -la \
             /opt/fluxer; cat /opt/fluxer/custom.compose.yml | head -40\" 2>&1 | tail -45",
            "ansible all -m ping",
            "ansible host -m apt -a \"name=nginx state=present\" -b",
            "ansible host -m file -a \"path=/srv/x state=directory\"",
            "ansible host -m shell -a \"chdir=/srv ls\"",
            "ansible-playbook site.yml",
            "ansible-playbook -i hosts site.yml --limit web -b",
            "ssh host uptime",
            "ssh host",
            "ssh -p 2222 root@host 'systemctl restart nginx'",
            "ssh host 'docker ps'",
            "ssh host 'echo hi > /tmp/x'",
            "ssh -o StrictHostKeyChecking=no host uptime",
            "ssh -tt -J jump root@host",
            "sshpass -p x ssh host uptime",
            "mosh host",
            "scp a host:b",
            "docker exec c ls /data",
            "docker exec -it c sh",
            "docker ps",
            "docker run --rm alpine echo hi",
            "docker compose exec web ls",
            "docker compose up -d",
            "podman exec c ls",
            "kubectl exec pod -- ls",
            "kubectl get pods",
            "lxc exec c -- ls",
            "nsenter -t 1 -m ls",
            "chroot /mnt ls",
            "chroot /mnt",
            "unshare -m ls",
            "systemd-run --user ls",
            "watch -n 5 ls",
            "watch df",
            "flock /tmp/l ls",
            "script -c 'ls' /dev/null",
            "runuser -u www -- ls",
            // A program the shell names, with nothing destructive after it.
            "$PYTHON script.py",
            "$EDITOR notes.txt",
            "\"$CARGO\" build",
            "${CARGO:-cargo} test",
            "$HOME/bin/tool --flag",
            "$(which python3) x.py",
            "$GIT status",
            "$GIT push",
            "$GIT clean -n",
            "a=ls; $a -la",
            "RM=rm; $RM notes.txt",
            "cp {a,b}.txt dst",
            "awk '{print $1,$2}' f",
            // Interpreter one-liners that delete no tree.
            "python3 -c \"print(1)\"",
            "python3 -c \"import os; os.remove('a.txt')\"",
            "python3 -c \"print('never run rm -rf here')\"",
            "python3 script.py",
            "node -e \"console.log(1)\"",
            "perl -e 'print 1'",
            "ruby -e 'puts 1'",
            "php -r 'echo 1;'",
        ],
        Tier::Ask,
    );
    all_keep(&["echo {a,b}", "echo '{rm,-rf,x}'"], Tier::Allow);
}

/// What was refused or dangerous is not milder for the new readings.
#[test]
fn nothing_gets_weaker() {
    all_keep(
        &[
            "rm -rf /",
            "echo x > /etc/cron.d/job",
            "timeout 5 rm -rf /",
            "a=rm; $a -rf /",
            "{rm,-rf,/}",
            "sudo rm -rf /",
        ],
        Tier::Deny,
    );
    // A plain delete with a brace list in its targets is still the plain
    // delete it was: the exact command may be allowed for a session.
    let got = judge("rm -rf {build,dist}");
    assert_eq!(got.tier, Tier::Confirm, "{}", got.reason);
    assert!(got.session, "{}", got.reason);
}

#[test]
fn ssh_runs_the_command_on_the_other_side() {
    all_every_time(&[
        "ssh host 'sudo rm -rf /srv'",
        "ssh host rm -rf /srv/data",
        "ssh -p 22 -i ~/.ssh/k root@host \"rm -rf /srv\"",
        "ssh -p2222 -o StrictHostKeyChecking=no -J jump root@host rm -rf /srv",
        "ssh -tt host sudo rm -rf /srv",
        "ssh host -t 'rm -rf /srv'",
        "ssh host 'cd /srv && git reset --hard'",
        "ssh host 'ls /srv; rm -rf /srv/old'",
        "sshpass -p x ssh host 'git reset --hard'",
        "sshpass -f pw ssh -p 22 host rm -rf /srv",
        "mosh host -- rm -rf /srv",
        "mosh --ssh='ssh -p 22' host rm -rf /srv",
        // An option this policy does not know: any later word that starts a
        // dangerous command counts.
        "ssh -Z what host rm -rf /srv",
    ]);
    assert_eq!(
        judge("ssh host rm -rf /srv/data").reason,
        "ssh runs a dangerous command on the other side: recursive delete"
    );
}

/// What is refused here is for a human to decide when it happens on another
/// machine: asked every time, not refused.
#[test]
fn what_is_refused_here_is_asked_on_the_other_side() {
    all_keep(
        &[
            "rm -rf /",
            "echo x > /etc/cron.d/job",
            "reboot",
            "dd if=/dev/zero of=/dev/sda",
        ],
        Tier::Deny,
    );
    all_every_time(&[
        "ssh host 'rm -rf /'",
        "ssh host 'echo x > /etc/cron.d/job'",
        "ssh host reboot",
        "ansible all -m raw -a 'dd if=/dev/zero of=/dev/sda'",
        "ansible all -m shell -a \"rm -rf /\"",
        "docker exec c rm -rf /",
        "kubectl exec pod -- rm -rf /var",
        "chroot /mnt rm -rf /var",
    ]);
}

#[test]
fn ansible_runs_the_command_on_every_host() {
    all_every_time(&[
        "ansible all -m shell -a \"rm -rf /srv\"",
        "ansible all -a \"rm -rf /srv\"",
        "ansible web -b -m shell -a \"chdir=/srv rm -rf cache\"",
        "ansible web --become-user root -m command -a \"creates=/x removes=/y rm -rf cache\"",
        "ansible all -m raw -a 'dd if=/dev/zero of=/dev/sda'",
        "ansible all --module-name=shell --args=\"rm -rf /srv\"",
        "ansible all -m ansible.builtin.shell -a \"git -C /srv/app reset --hard\"",
        "ansible all -m shell -a \"cmd='rm -rf /srv'\"",
        "ansible all -m file -a \"path=/srv state=absent\"",
        "ansible all -m ansible.builtin.file -a 'path=/srv state=\"absent\"'",
        "cd /root/ansible && timeout 300 ansible raven.arkhost.cloud:shiny.arkhost.cloud -m shell \
         -a \"DEBIAN_FRONTEND=noninteractive rm -rf /var/lib/app 2>&1 | tail -3\" 2>&1 | tail -12",
    ]);
    assert_eq!(
        judge("ansible all -m file -a \"path=/srv state=absent\"").reason,
        "ansible file state=absent deletes it"
    );
}

#[test]
fn a_command_run_in_a_container_or_another_root() {
    all_every_time(&[
        "docker exec c rm -rf /data",
        "docker exec -u root -it c sh -c 'rm -rf /data'",
        "docker exec -e A=1 --workdir /srv c git reset --hard",
        "docker -H tcp://other:2375 exec c rm -rf /data",
        "docker compose exec web rm -rf /data",
        "docker compose -f prod.yml exec -T web rm -rf /data",
        "podman exec c git clean -fdx",
        "nerdctl exec c rm -rf /data",
        "kubectl exec pod -n ns -- rm -rf /data",
        "kubectl -n ns exec -it pod -c app -- sh -c 'rm -rf /data'",
        "kubectl exec pod rm -rf /data",
        "oc exec pod -- rm -rf /data",
        "lxc exec c -- rm -rf /data",
        "incus exec c -- rm -rf /data",
        // Where the image ends is not known for sure: any later word that
        // starts a dangerous command counts.
        "docker run --rm -v /:/host alpine rm -rf /host/srv",
        "podman run --rm -v /:/host alpine sh -c 'rm -rf /host/srv'",
        "docker compose run web rm -rf /data",
        "nsenter -t 1 -m rm -rf /srv",
        "chroot /mnt rm -rf /var",
        "chroot --userspec=www:www /mnt rm -rf /srv",
        "unshare -m rm -rf /srv",
    ]);
    assert_eq!(
        judge("docker exec c rm -rf /data").reason,
        "docker exec runs a dangerous command in the container: recursive delete"
    );
}

#[test]
fn a_command_run_later_or_under_a_lock() {
    all_every_time(&[
        "systemd-run rm -rf /srv",
        "systemd-run --unit cleanup -p User=www rm -rf /srv",
        "watch -n 5 rm -rf /tmp/x",
        "watch 'git clean -fd'",
        "flock /tmp/l rm -rf x",
        "flock -w 5 /tmp/l rm -rf x",
        "flock /tmp/l -c 'rm -rf x'",
        "script -c 'rm -rf x' /dev/null",
        "script -qc 'rm -rf x'",
        "runuser -l www -c 'rm -rf x'",
        "runuser -u www -- rm -rf x",
    ]);
}

#[test]
fn one_runner_inside_another() {
    all_every_time(&[
        "ssh host \"docker exec c sh -c 'rm -rf /data'\"",
        "ssh host docker exec c rm -rf /data",
        "ansible all -m shell -a \"ssh other 'rm -rf /x'\"",
        "ansible all -m shell -a \"docker exec c rm -rf /data\"",
        "sudo ssh host rm -rf /x",
        "timeout 30 ssh host 'rm -rf /x'",
        "FOO=1 ssh host 'rm -rf /x'",
        "( ssh host 'rm -rf /x' )",
        "if true; then ssh host 'rm -rf /x'; fi",
        "sh -c \"ssh host 'rm -rf /x'\"",
        "xargs -I{} ssh {} rm -rf /x",
        "ssh a \"ssh b 'rm -rf /x'\"",
        "docker exec c ssh host rm -rf /x",
        "env A=1 docker exec c rm -rf /data",
        // As one argument of a program that runs it.
        "tmux new -d \"ssh host 'rm -rf /x'\"",
    ]);
}

#[test]
fn a_program_name_the_shell_computes() {
    all_every_time(&[
        "$RM -rf x",
        "${RM} -rf build",
        "\"$RM\" -rf x",
        "$RM -r x",
        "$RM --recursive --force x",
        "$GIT reset --hard",
        "$GIT push --force",
        "$GIT push -f origin main",
        "$GIT push origin +main",
        "$GIT clean -fdx",
        "$GIT -C /srv/app reset --hard",
        "$FIND . -name '*.o' -delete",
        "$CHOWN -R www:www /srv",
        "$CHMOD -R 777 .",
        "$DD if=/dev/zero of=disk.img",
        "$(which rm) -rf x",
        "env $RM -rf x",
        "if true; then $RM -rf x; fi",
        // A path whose last part is written out: judged by that part.
        "$HOME/bin/rm -rf x",
        "${PREFIX}/bin/git reset --hard",
    ]);
}

#[test]
fn a_variable_set_earlier_on_the_line() {
    all_every_time(&[
        "a=rm; $a -rf x",
        "RM=rm && $RM -rf x",
        "RM=\"rm -rf\"; $RM x",
        "RM=rm; ${RM} -rf x",
        "export RM=rm; $RM -rf x",
        "G=git; cd repo && $G reset --hard",
        "G=\"git reset\"; $G --hard",
        "c=ssh; $c host rm -rf /x",
        // Not only the name of the program.
        "F=-rf; rm $F x",
        "S=reset; git $S --hard",
    ]);
    all_keep(&["W=shred; $W disk.img", "T=/; rm -rf $T"], Tier::Deny);
}

#[test]
fn brace_expansion_that_forms_a_command() {
    all_every_time(&[
        "{rm,-rf,x}",
        "{git,reset,--hard}",
        "FOO=1 {rm,-rf,x}",
        "sudo {rm,-rf,x}",
        "/bin/{rm,x} -rf y",
    ]);
    // `/bin/rm /bin/-rf`: a file name, not an option.
    all_keep(&["/bin/{rm,-rf}"], Tier::Ask);
    // Only the arguments are a list: the plain danger it expands to.
    all(["rm {-rf,x}", "git reset {--hard,HEAD}"].map(|command| {
        let got = judge(command);
        if got.tier == Tier::Confirm {
            Ok(())
        } else {
            Err(format!("{command:?}: {:?} ({})", got.tier, got.reason))
        }
    }));
}

#[test]
fn interpreter_one_liners_that_delete_a_tree() {
    all_every_time(&[
        "python3 -c \"import shutil; shutil.rmtree('/srv')\"",
        "python -c 'import os; os.system(\"rm -rf /srv\")'",
        "python3.12 -c 'from shutil import rmtree; rmtree(\"/srv\")'",
        "python3 -c 'import subprocess; subprocess.run(\"git reset --hard\", shell=True)'",
        "python3 -c 'import subprocess; subprocess.run([\"rm\", \"-rf\", \"/srv\"])'",
        "python3 -Ic 'import os; os.removedirs(\"/srv/a/b\")'",
        "perl -e 'system(\"rm -rf /srv\")'",
        "perl -e 'exec(\"rm -rf /srv\")'",
        "perl -e '`rm -rf /srv`'",
        "perl -MFile::Path -e 'File::Path::rmtree(\"/srv\")'",
        "perl -MFile::Path=remove_tree -E 'remove_tree(\"/srv\")'",
        "node -e \"require('fs').rmSync('/srv', {recursive: true})\"",
        "node --eval \"const fs = require('fs'); fs.rmdirSync('/srv', {recursive: true})\"",
        "node -p \"require('child_process').execSync('rm -rf /srv')\"",
        "ruby -e 'require \"fileutils\"; FileUtils.rm_rf(\"/srv\")'",
        "ruby -rfileutils -e 'FileUtils.rm_r \"/srv\"'",
        "ruby -e 'system(\"rm -rf /srv\")'",
        "php -r 'system(\"rm -rf /srv\");'",
        // Behind what runs it.
        "ssh host \"python3 -c 'import shutil; shutil.rmtree(\\\"/srv\\\")'\"",
        "sudo python3 -c \"import shutil; shutil.rmtree('/srv')\"",
        "docker exec c python3 -c \"import shutil; shutil.rmtree('/srv')\"",
        // Refused as a command of its own; here a human decides.
        "python3 -c 'import os; os.system(\"rm -rf /\")'",
    ]);
}

/// Package and project runners run the words after `run` or `exec`: where
/// the command starts is not known for sure, so any later word that starts
/// a dangerous command counts.
#[test]
fn package_runners_that_run_what_follows() {
    all_every_time(&[
        "uv run rm -rf x",
        "uv run --with requests rm -rf x",
        "uvx rm -rf x",
        "poetry run rm -rf x",
        "pipx run rm -rf x",
        "npm exec -- rm -rf x",
        "npm x -- rm -rf x",
        "npx rm -rf x",
        "npx -c 'rm -rf x'",
        "pnpm exec rm -rf x",
        "pnpm dlx rm -rf x",
        "yarn exec rm -rf x",
        "bunx rm -rf x",
        "bun x rm -rf x",
        "cargo run -- rm -rf x",
        "cargo run --release -- git reset --hard",
        "docker run --rm alpine rm -rf /data",
        "timeout 60 uv run rm -rf x",
        "sudo npm exec -- rm -rf x",
    ]);
    all_keep(
        &[
            "uv run pytest",
            "uv run python script.py",
            "uv sync",
            "poetry run pytest -k \"not slow\"",
            "poetry install",
            "npm exec -- eslint .",
            "npm run build",
            "npm install",
            "npx prettier --write .",
            "pnpm exec tsc",
            "yarn exec jest",
            "bunx tsc",
            "cargo run --release",
            "cargo run -- --force x",
            "cargo build",
            // Not runners of what follows: as they were.
            "make clean",
            "make -f x rm",
            "make -- rm -rf x",
        ],
        Tier::Ask,
    );
}

#[test]
fn a_program_named_by_a_substitution_or_a_pattern() {
    all_every_time(&[
        "$(echo rm) -rf x",
        "`which rm` -rf x",
        "/bin/r? -rf x",
        "/bin/r[m] -rf x",
        "/usr/bin/gi* reset --hard",
        "r* -rf x",
        "r{m..m} -rf x",
    ]);
    all_keep(
        &[
            "./build-*.sh --help",
            "/opt/tool-?/bin/run --flag",
            "[ -r notes.txt ]",
            "[ -d build ] && ls",
            "[[ -r notes.txt ]]",
        ],
        Tier::Ask,
    );
    all_keep(&["ls *.txt", "cat notes-?.md"], Tier::Allow);
}

#[test]
fn a_git_alias_that_is_a_shell_command() {
    all_every_time(&[
        "git -c alias.x='!rm -rf y' x",
        "git -c alias.wipe='!git reset --hard && git clean -fdx' wipe",
        "git -C repo -c alias.x='!sudo rm -rf y' x",
        "git -c core.pager=cat -c 'alias.x=!rm -rf y' x",
        "git -c 'alias.x=!f() { rm -rf y; }; f' x",
        // Other settings that name a command.
        "git -c core.pager='rm -rf y' log",
        "git -c core.sshCommand='rm -rf y' fetch",
    ]);
    all_keep(&["git -c alias.x='!rm -rf /' x"], Tier::Deny);
    all_keep(
        &[
            "git -c alias.st=status st",
            "git -c alias.x='!echo hi' x",
            "git -c user.name=me commit -m 'x'",
            "git -c user.name='A B' -c core.pager=cat log",
            "git switch -c fix-rm",
            "git commit -m \"remove rm -rf build step\"",
        ],
        Tier::Ask,
    );
}
