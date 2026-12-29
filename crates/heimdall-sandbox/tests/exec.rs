use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn sandbox() -> Command {
    Command::new(env!("CARGO_BIN_EXE_heimdall-sandbox"))
}

#[cfg(target_os = "linux")]
fn bwrap_available() -> bool {
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|dir| {
            let candidate = dir.join("bwrap");
            candidate.is_file()
                && Command::new(candidate)
                    .arg("--version")
                    .status()
                    .is_ok_and(|status| status.success())
        })
    })
}

fn unique_temp_dir(name: &str) -> std::path::PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time is after Unix epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("heimdall-{name}-{stamp}"));
    std::fs::create_dir(&dir).expect("temp dir is created");
    dir
}

#[cfg(target_os = "macos")]
fn unique_project_dir(name: &str) -> std::path::PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time is after Unix epoch")
        .as_nanos();
    let dir = std::env::current_dir()
        .expect("current dir exists")
        .join("target")
        .join(format!("heimdall-{name}-{stamp}"));
    std::fs::create_dir_all(&dir).expect("project temp dir is created");
    dir
}

#[cfg(target_os = "macos")]
fn seatbelt_available() -> bool {
    std::path::Path::new("/usr/bin/sandbox-exec").is_file()
        && Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                "(version 1)\n(allow default)\n",
                "--",
                "/usr/bin/true",
            ])
            .status()
            .is_ok_and(|status| status.success())
}

fn run_policy(policy: &str) -> std::process::Output {
    run_policy_command(policy, sandbox())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_policy_with_home(policy: &str, home: &std::path::Path) -> std::process::Output {
    let mut command = sandbox();
    command.env("HOME", home);
    run_policy_command(policy, command)
}

#[cfg(target_os = "linux")]
fn run_policy_with_linux_env(
    policy: &str,
    envs: &[(&str, &std::path::Path)],
) -> std::process::Output {
    let mut command = sandbox();
    for (key, value) in envs {
        command.env(key, value);
    }
    run_policy_command(policy, command)
}

fn run_policy_command(policy: &str, mut command: Command) -> std::process::Output {
    let mut child = command
        .args(["exec", "--policy", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("sandbox command starts");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(policy.as_bytes())
        .expect("policy write succeeds");
    child.wait_with_output().expect("sandbox command exits")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn sandbox_backend_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        bwrap_available()
    }
    #[cfg(target_os = "macos")]
    {
        seatbelt_available()
    }
}

#[cfg(target_os = "linux")]
fn unique_home_dir(name: &str) -> std::path::PathBuf {
    unique_temp_dir(name)
}

#[cfg(target_os = "macos")]
fn unique_home_dir(name: &str) -> std::path::PathBuf {
    unique_project_dir(name)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn wait_for_file_contents(path: &std::path::Path, expected: &str) -> String {
    for _ in 0..40 {
        if let Ok(contents) = std::fs::read_to_string(path)
            && contents == expected
        {
            return contents;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    std::fs::read_to_string(path).unwrap_or_default()
}

#[test]
fn policy_schema_outputs_json_schema() {
    let output = sandbox()
        .args(["policy", "schema"])
        .output()
        .expect("schema command runs");

    assert!(output.status.success());
    let schema =
        serde_json::from_slice::<serde_json::Value>(&output.stdout).expect("schema output is JSON");
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(schema["additionalProperties"], false);
    assert!(schema["properties"].get("filesystem").is_some());
}

#[test]
fn policy_validate_accepts_file() {
    let policy = unique_temp_dir("policy-validate").join("policy.json");
    std::fs::write(&policy, r#"{"cwd":".","command":["true"]}"#).expect("policy file is written");

    let output = sandbox()
        .args(["policy", "validate"])
        .arg(&policy)
        .output()
        .expect("validate command runs");
    std::fs::remove_file(&policy).expect("policy file is removed");
    std::fs::remove_dir(policy.parent().expect("policy has parent"))
        .expect("policy dir is removed");

    assert!(output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn policy_validate_accepts_stdin() {
    let mut child = sandbox()
        .args(["policy", "validate", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("validate command starts");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(br#"{"cwd":".","command":["true"]}"#)
        .expect("policy write succeeds");

    let output = child.wait_with_output().expect("validate command exits");

    assert!(output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn policy_validate_rejects_invalid_policy() {
    let mut child = sandbox()
        .args(["policy", "validate", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("validate command starts");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(br#"{"cwd":".","command":["true"],"bogus":true}"#)
        .expect("policy write succeeds");

    let output = child.wait_with_output().expect("validate command exits");

    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown policy field: bogus"));
}

#[test]
fn smoke_test_runs_simple_command() {
    let output = sandbox()
        .args(["exec", "--cwd", ".", "--", "sh", "-c", "printf smoke"])
        .output()
        .expect("sandbox command runs");

    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), "smoke");
}

#[test]
fn child_defaults_to_current_cwd() {
    let current_dir = std::env::current_dir().expect("current dir exists");
    let output = sandbox()
        .args(["exec", "--", "pwd"])
        .output()
        .expect("sandbox command runs");

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        current_dir.to_string_lossy()
    );
}

#[test]
fn child_runs_in_requested_cwd() {
    let temp_dir = std::env::temp_dir();
    let output = sandbox()
        .args(["exec", "--cwd"])
        .arg(&temp_dir)
        .args(["--", "pwd"])
        .output()
        .expect("sandbox command runs");

    assert!(output.status.success());
    assert_eq!(
        std::path::PathBuf::from(String::from_utf8_lossy(&output.stdout).trim().to_string())
            .canonicalize()
            .expect("pwd output canonicalizes"),
        temp_dir.canonicalize().expect("temp dir canonicalizes")
    );
}

#[test]
fn allow_env_controls_inherited_environment() {
    let output = sandbox()
        .env("HEIMDALL_ALLOWED", "visible")
        .env("HEIMDALL_SECRET", "hidden")
        .args([
            "exec",
            "--cwd",
            ".",
            "--allow-env",
            "HEIMDALL_ALLOWED",
            "--",
            "sh",
            "-c",
            "printf '%s:%s' \"${HEIMDALL_ALLOWED-unset}\" \"${HEIMDALL_SECRET-unset}\"",
        ])
        .output()
        .expect("sandbox command runs");

    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), "visible:unset");
}

#[test]
fn blocklist_env_removes_denied_keys() {
    let output = sandbox()
        .env("HEIMDALL_VISIBLE", "visible")
        .env("HEIMDALL_SECRET", "hidden")
        .args([
            "exec",
            "--cwd",
            ".",
            "--deny-env",
            "HEIMDALL_SECRET",
            "--",
            "sh",
            "-c",
            "printf '%s:%s' \"${HEIMDALL_VISIBLE-unset}\" \"${HEIMDALL_SECRET-unset}\"",
        ])
        .output()
        .expect("sandbox command runs");

    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), "visible:unset");
}

#[test]
fn policy_file_controls_sandbox_request() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time is after Unix epoch")
        .as_nanos();
    let policy = std::env::temp_dir().join(format!("heimdall-policy-{stamp}.json"));
    std::fs::write(
        &policy,
        r#"{
          "cwd": ".",
          "command": ["sh", "-c", "printf '%s:%s' \"${HEIMDALL_VISIBLE-unset}\" \"${HEIMDALL_SECRET-unset}\""],
          "env": { "deny": ["HEIMDALL_SECRET"] },
          "stdio": "piped"
        }"#,
    )
    .expect("policy file is written");

    let output = sandbox()
        .env("HEIMDALL_VISIBLE", "visible")
        .env("HEIMDALL_SECRET", "hidden")
        .args(["exec", "--policy"])
        .arg(&policy)
        .output()
        .expect("sandbox command runs");
    std::fs::remove_file(&policy).expect("policy file is removed");

    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), "visible:unset");
}

#[test]
fn policy_stdin_controls_sandbox_request() {
    let mut child = sandbox()
        .env("HEIMDALL_ALLOWED", "visible")
        .env("HEIMDALL_SECRET", "hidden")
        .args(["exec", "--policy", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("sandbox command starts");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(
            br#"{
              "cwd": ".",
              "command": ["sh", "-c", "printf '%s:%s' \"${HEIMDALL_ALLOWED-unset}\" \"${HEIMDALL_SECRET-unset}\""],
              "env": { "allow": ["HEIMDALL_ALLOWED", "HEIMDALL_SECRET"], "deny": ["HEIMDALL_SECRET"] },
              "stdio": "piped"
            }"#,
        )
        .expect("policy write succeeds");

    let output = child.wait_with_output().expect("sandbox command exits");

    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), "visible:unset");
}

#[test]
fn non_zero_child_status_is_propagated() {
    let output = sandbox()
        .args(["exec", "--cwd", ".", "--", "sh", "-c", "exit 37"])
        .output()
        .expect("sandbox command runs");

    assert_eq!(output.status.code(), Some(37));
}

#[test]
fn child_stderr_is_inherited() {
    let output = sandbox()
        .args(["exec", "--cwd", ".", "--", "sh", "-c", "printf error >&2"])
        .output()
        .expect("sandbox command runs");

    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stderr), "error");
}

#[test]
fn inherited_stdio_can_read_parent_stdin() {
    let mut child = sandbox()
        .args([
            "exec",
            "--cwd",
            ".",
            "--",
            "sh",
            "-c",
            "if read line; then printf '%s' \"$line\"; else printf no-input; fi",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("sandbox command starts");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(b"got-input\n")
        .expect("stdin write succeeds");

    let output = child.wait_with_output().expect("sandbox command exits");

    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), "got-input");
}

#[test]
fn piped_stdio_uses_null_stdin() {
    let mut child = sandbox()
        .args([
            "exec",
            "--cwd",
            ".",
            "--stdio",
            "piped",
            "--",
            "sh",
            "-c",
            "if read line; then printf '%s' \"$line\"; else printf no-input; fi",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("sandbox command starts");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(b"got-input\n")
        .expect("stdin write succeeds");

    let output = child.wait_with_output().expect("sandbox command exits");

    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), "no-input");
}

#[test]
fn piped_stdio_preserves_stdout_and_stderr() {
    let output = sandbox()
        .args([
            "exec",
            "--cwd",
            ".",
            "--stdio",
            "piped",
            "--",
            "sh",
            "-c",
            "printf out; printf err >&2",
        ])
        .output()
        .expect("sandbox command runs");

    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), "out");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "err");
}

#[cfg(unix)]
#[test]
fn non_utf8_parent_environment_does_not_crash_sandbox() {
    use std::os::unix::ffi::OsStringExt;

    let output = sandbox()
        .env(
            "HEIMDALL_NON_UTF8",
            std::ffi::OsString::from_vec(vec![0xff]),
        )
        .args(["exec", "--cwd", ".", "--", "sh", "-c", "exit 0"])
        .output()
        .expect("sandbox command runs");

    assert_eq!(output.status.code(), Some(0));
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_runs_isolated_command_when_filesystem_requested() {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-smoke");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","printf isolated"],"filesystem":{{"deny":["missing"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "isolated");
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_home_dotfiles_are_readable() {
    if !bwrap_available() {
        return;
    }
    let home = std::env::var("HOME").expect("HOME is set");
    let has_gitconfig = std::path::Path::new(&home).join(".gitconfig").exists();
    let cwd = unique_temp_dir("bwrap-home-read");
    let test_cmd = format!(
        "test -r {}/.gitconfig && printf readable || printf blocked",
        home
    );
    let policy = serde_json::json!({
        "cwd": cwd,
        "command": ["sh", "-c", test_cmd],
        "filesystem": {"deny": ["missing"]},
        "stdio": "piped"
    })
    .to_string();

    let output = run_policy(&policy);
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    if has_gitconfig {
        assert_eq!(String::from_utf8_lossy(&output.stdout), "readable");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_keeps_unmatched_project_files_readonly() {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-readonly");
    std::fs::write(cwd.join("data.txt"), "old").expect("file is written");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","echo new > data.txt"],"filesystem":{{"deny":["missing"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    let host_contents = std::fs::read_to_string(cwd.join("data.txt")).expect("file is readable");
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(!output.status.success());
    assert_eq!(host_contents, "old");
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_writable_patterns_allow_edits_and_creation() {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-writable");
    std::fs::create_dir(cwd.join("work")).expect("directory is created");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","echo edited > work/new.txt"],"filesystem":{{"writable":["work"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    let host_contents =
        std::fs::read_to_string(cwd.join("work/new.txt")).expect("file is readable");
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(host_contents.trim(), "edited");
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_nested_writable_roots_stay_one_filesystem() {
    if !bwrap_available() {
        return;
    }
    let parent = unique_temp_dir("bwrap-exdev-parent");
    let child = parent.join("child");
    std::fs::create_dir(&child).expect("child directory is created");
    std::fs::write(parent.join("a"), "hi").expect("source file is written");
    let policy = serde_json::json!({
        "cwd": child,
        "command": [
            "sh",
            "-c",
            "ln ../a b && mv b renamed && printf LINK-RENAME-OK",
        ],
        "filesystem": {
            "writable": [parent, child],
        },
        "stdio": "piped",
    })
    .to_string();

    let output = run_policy(&policy);
    let linked = std::fs::read_to_string(child.join("renamed")).unwrap_or_default();
    std::fs::remove_dir_all(parent).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "LINK-RENAME-OK",
        "hardlink and rename across nested writable roots must not hit EXDEV"
    );
    assert_eq!(linked, "hi");
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_missing_absolute_deny_under_writable_blocks_creation() {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-missing-deny-under-writable");
    let writable = cwd.join("work");
    std::fs::create_dir(&writable).expect("writable directory is created");
    let denied = writable.join("blocked");
    let policy = serde_json::json!({
        "cwd": cwd,
        "command": [
            "sh",
            "-c",
            "echo allowed > work/allowed.txt; mkdir work/blocked 2>/dev/null && printf mkdir-ok || printf mkdir-blocked; (echo denied > work/blocked/file) 2>/dev/null && printf :write-ok || printf :write-blocked",
        ],
        "filesystem": {
            "deny": [denied],
            "writable": [writable],
        },
        "stdio": "piped",
    })
    .to_string();

    let output = run_policy(&policy);
    let allowed_contents =
        std::fs::read_to_string(cwd.join("work/allowed.txt")).expect("allowed file is readable");
    let denied_exists = cwd.join("work/blocked").exists();
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "mkdir-blocked:write-blocked"
    );
    assert_eq!(allowed_contents.trim(), "allowed");
    assert!(!denied_exists);
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_missing_home_deny_outside_writable_blocks_creation() {
    if !bwrap_available() {
        return;
    }
    let home = unique_home_dir("bwrap-missing-home-deny");
    let denied = home.join(".vim");
    let policy = serde_json::json!({
        "cwd": home,
        "command": [
            "sh",
            "-c",
            "mkdir ~/.vim 2>/dev/null && printf mkdir-ok || printf mkdir-blocked",
        ],
        "filesystem": {
            "deny": ["~/.vim"],
        },
        "stdio": "piped",
    })
    .to_string();

    let output = run_policy_with_home(&policy, &home);
    let denied_exists = denied.exists();
    std::fs::remove_dir_all(home).expect("home dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "mkdir-blocked");
    assert!(!denied_exists);
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_denied_home_symlink_directory_does_not_block_startup() {
    use std::os::unix::fs::symlink;

    if !bwrap_available() {
        return;
    }
    let home = unique_home_dir("bwrap-denied-home-symlink");
    let target = home.join("real-vim");
    std::fs::create_dir(&target).expect("symlink target is created");
    std::fs::write(target.join("init.vim"), "secret").expect("target file is written");
    symlink(&target, home.join(".vim")).expect("home symlink is created");
    let policy = serde_json::json!({
        "cwd": home,
        "command": [
            "sh",
            "-c",
            "cat ~/.vim/init.vim 2>/dev/null && printf leak || printf denied",
        ],
        "filesystem": {
            "deny": ["~/.vim"],
        },
        "stdio": "piped",
    })
    .to_string();

    let output = run_policy_with_home(&policy, &home);
    let host_contents = std::fs::read_to_string(target.join("init.vim"))
        .expect("host symlink target remains readable");
    std::fs::remove_dir_all(home).expect("home dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "denied");
    assert_eq!(host_contents, "secret");
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_dangling_home_symlink_writable_does_not_block_startup() {
    use std::os::unix::fs::symlink;

    if !bwrap_available() {
        return;
    }
    let home = unique_home_dir("bwrap-dangling-home-symlink");
    symlink(home.join("absent.sock"), home.join("docker.sock"))
        .expect("dangling symlink is created");
    std::fs::write(home.join("secret.txt"), "secret").expect("denied file is written");
    let policy = serde_json::json!({
        "cwd": home,
        "command": [
            "sh",
            "-c",
            "printf planned",
        ],
        "filesystem": {
            "deny": [home.join("secret.txt").to_string_lossy()],
            "writable": [home.join("docker.sock").to_string_lossy()],
        },
        "stdio": "piped",
    })
    .to_string();

    let output = run_policy_with_home(&policy, &home);
    std::fs::remove_dir_all(home).expect("home dir is removed");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr: {stderr}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "planned");
    assert_eq!(
        stderr.matches("heimdall-sandbox: writable path ").count(),
        1,
        "stderr: {stderr}"
    );
    assert!(stderr.contains("docker.sock"), "stderr: {stderr}");
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_mixed_existing_and_missing_home_denies_are_enforced() {
    if !bwrap_available() {
        return;
    }
    let home = unique_home_dir("bwrap-mixed-home-deny");
    std::fs::create_dir_all(home.join(".ssh")).expect("ssh dir is created");
    std::fs::write(home.join(".ssh/config"), "secret").expect("ssh config is written");
    let missing_denied = home.join(".vim");
    let policy = serde_json::json!({
        "cwd": home,
        "command": [
            "sh",
            "-c",
            "cat ~/.ssh/config 2>/dev/null && printf ssh-leak || printf ssh-denied; mkdir ~/.vim 2>/dev/null && printf :vim-created || printf :vim-blocked",
        ],
        "filesystem": {
            "deny": ["~/.ssh", "~/.vim"],
        },
        "stdio": "piped",
    })
    .to_string();

    let output = run_policy_with_home(&policy, &home);
    let missing_denied_exists = missing_denied.exists();
    std::fs::remove_dir_all(home).expect("home dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "ssh-denied:vim-blocked"
    );
    assert!(!missing_denied_exists);
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_missing_concrete_policy_and_optional_support_paths_do_not_block_startup() {
    if !bwrap_available() {
        return;
    }
    let home = unique_home_dir("bwrap-missing-policy-startup");
    std::fs::create_dir_all(home.join(".config")).expect("config dir is created");
    std::fs::write(home.join(".config/secret"), "secret").expect("secret is written");
    let missing_writable = home.join("missing-writable");
    let missing_restored = home.join(".config/missing-restored");
    let missing_socket = home.join("missing-agent.sock");
    let policy = serde_json::json!({
        "cwd": home,
        "command": [
            "sh",
            "-c",
            "printf started; test -e missing-writable || printf :missing-writable-skipped; cat .config/missing-restored 2>/dev/null && printf :restored-leak || printf :missing-restored-skipped; cat .config/secret 2>/dev/null && printf :secret-leak || printf :secret-denied",
        ],
        "filesystem": {
            "deny": ["~/.config", "!~/.config/missing-restored"],
            "writable": ["~/missing-writable"],
        },
        "stdio": "piped",
    })
    .to_string();

    let output = run_policy_with_linux_env(
        &policy,
        &[
            ("HOME", home.as_path()),
            ("SSH_AUTH_SOCK", missing_socket.as_path()),
        ],
    );
    let missing_writable_exists = missing_writable.exists();
    let missing_restored_exists = missing_restored.exists();
    std::fs::remove_dir_all(home).expect("home dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "started:missing-writable-skipped:missing-restored-skipped:secret-denied"
    );
    assert!(!missing_writable_exists);
    assert!(!missing_restored_exists);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn unique_socket_dir(name: &str) -> std::path::PathBuf {
    // Unix socket paths must fit sockaddr_un.sun_path, which is shorter than
    // project-scoped macOS temp directories.
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time is after Unix epoch")
        .as_nanos();
    let dir = std::path::PathBuf::from(format!("/tmp/hd-{name}-{}-{stamp}", std::process::id()));
    std::fs::create_dir(&dir).expect("socket dir is created");
    dir
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn create_unix_socket(path: &std::path::Path) -> std::os::unix::net::UnixListener {
    std::os::unix::net::UnixListener::bind(path).expect("agent socket is bound")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn isolated_policy_agent_opt_ins_expose_existing_agent_sockets() {
    if !sandbox_backend_available() {
        return;
    }
    let home = unique_home_dir("agent-opt-in");
    let socket_dir = unique_socket_dir("agent");
    let ssh_socket = socket_dir.join("ssh.sock");
    let gpg_socket = socket_dir.join("gpg.sock");
    let age_socket = socket_dir.join("age.sock");
    let gopass_socket = socket_dir.join("gp.sock");
    let ssh_listener = create_unix_socket(&ssh_socket);
    let gpg_listener = create_unix_socket(&gpg_socket);
    let age_listener = create_unix_socket(&age_socket);
    let gopass_listener = create_unix_socket(&gopass_socket);
    let policy = serde_json::json!({
        "cwd": home,
        "command": [
            "sh",
            "-c",
            "test -S \"$SSH_AUTH_SOCK\" && printf ssh; printf :; gpg=${GPG_AGENT_INFO%%:*}; test -S \"$gpg\" && printf gpg; printf :; test -S \"$AGE_AUTH_SOCK\" && printf age; printf :; test -S \"$GOPASS_AGE_AGENT_SOCK\" && printf gopass",
        ],
        "sshAgent": true,
        "gpgAgent": true,
        "ageAgent": true,
        "stdio": "piped",
    })
    .to_string();
    let mut command = sandbox();
    command
        .env("SSH_AUTH_SOCK", &ssh_socket)
        .env("GPG_AGENT_INFO", format!("{}:0:1", gpg_socket.display()))
        .env("AGE_AUTH_SOCK", &age_socket)
        .env("GOPASS_AGE_AGENT_SOCK", &gopass_socket);

    let output = run_policy_command(&policy, command);
    drop((ssh_listener, gpg_listener, age_listener, gopass_listener));
    std::fs::remove_dir_all(socket_dir).expect("socket dir is removed");
    std::fs::remove_dir_all(home).expect("home dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "ssh:gpg:age:gopass"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn home_policy(
    home: &std::path::Path,
    command: &str,
    deny: Vec<&str>,
    writable: Vec<&str>,
) -> String {
    serde_json::json!({
        "cwd": home,
        "command": ["sh", "-c", command],
        "filesystem": {
            "deny": deny,
            "writable": writable,
        },
        "stdio": "piped",
    })
    .to_string()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn setup_config_home(name: &str) -> std::path::PathBuf {
    let home = unique_home_dir(name);
    std::fs::create_dir_all(home.join(".config/nvim")).expect("nvim dir is created");
    std::fs::create_dir_all(home.join(".config/not-denied")).expect("restore dir is created");
    std::fs::create_dir_all(home.join(".config/foo")).expect("nested dir is created");
    std::fs::write(home.join(".config/nvim/init.lua"), "nvim-secret")
        .expect("nvim file is written");
    std::fs::write(home.join(".config/other"), "other-secret").expect("sibling is written");
    std::fs::write(home.join(".config/not-denied/readme"), "dir-visible")
        .expect("restore dir file is written");
    std::fs::write(home.join(".config/not-denied.txt"), "file-visible")
        .expect("restore file is written");
    std::fs::write(home.join(".config/foo/bar.json"), "nested-visible")
        .expect("nested restored file is written");
    std::fs::write(home.join(".config/foo/secret.json"), "nested-secret")
        .expect("nested sibling is written");
    home
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn denied_parent_with_redundant_denied_child_does_not_fail() {
    if !sandbox_backend_available() {
        return;
    }
    let home = setup_config_home("policy-redundant-deny");
    let policy = home_policy(
        &home,
        "cat .config/nvim/init.lua 2>/dev/null && printf leak || printf denied",
        vec!["~/.config", "~/.config/nvim"],
        Vec::new(),
    );

    let output = run_policy_with_home(&policy, &home);
    std::fs::remove_dir_all(home).expect("home dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "denied");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn negated_denied_directory_is_restored_readonly() {
    if !sandbox_backend_available() {
        return;
    }
    let home = setup_config_home("policy-negated-dir");
    let policy = home_policy(
        &home,
        "cat .config/not-denied/readme; echo new > .config/not-denied/new 2>/dev/null || printf :readonly; cat .config/nvim/init.lua 2>/dev/null && printf :nvim-leak || printf :nvim-denied; cat .config/other 2>/dev/null && printf :other-leak || printf :other-denied",
        vec!["~/.config", "~/.config/nvim", "!~/.config/not-denied"],
        Vec::new(),
    );

    let output = run_policy_with_home(&policy, &home);
    let restored_write_exists = home.join(".config/not-denied/new").exists();
    std::fs::remove_dir_all(home).expect("home dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "dir-visible:readonly:nvim-denied:other-denied"
    );
    assert!(!restored_write_exists);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn negated_denied_file_is_restored_readonly() {
    if !sandbox_backend_available() {
        return;
    }
    let home = setup_config_home("policy-negated-file");
    let policy = home_policy(
        &home,
        "cat .config/not-denied.txt; echo new > .config/not-denied.txt 2>/dev/null || printf :readonly; cat .config/other 2>/dev/null && printf :other-leak || printf :other-denied",
        vec!["~/.config", "!~/.config/not-denied.txt"],
        Vec::new(),
    );

    let output = run_policy_with_home(&policy, &home);
    let restored_contents =
        std::fs::read_to_string(home.join(".config/not-denied.txt")).expect("file is readable");
    std::fs::remove_dir_all(home).expect("home dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "file-visible:readonly:other-denied"
    );
    assert_eq!(restored_contents, "file-visible");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn nested_negated_denied_file_restores_only_that_file() {
    if !sandbox_backend_available() {
        return;
    }
    let home = setup_config_home("policy-negated-nested-file");
    let policy = home_policy(
        &home,
        "cat .config/foo/bar.json; cat .config/foo/secret.json 2>/dev/null && printf :secret-leak || printf :secret-denied; echo new > .config/foo/new.json 2>/dev/null || printf :readonly",
        vec!["~/.config", "!~/.config/foo/bar.json"],
        Vec::new(),
    );

    let output = run_policy_with_home(&policy, &home);
    let new_file_exists = home.join(".config/foo/new.json").exists();
    std::fs::remove_dir_all(home).expect("home dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "nested-visible:secret-denied:readonly"
    );
    assert!(!new_file_exists);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn writable_child_under_denied_parent_requires_writable_policy() {
    if !sandbox_backend_available() {
        return;
    }
    let home = setup_config_home("policy-explicit-writable-child");
    let policy = home_policy(
        &home,
        "echo edited > .config/not-denied/new; cat .config/other 2>/dev/null && printf :other-leak || printf :other-denied",
        vec!["~/.config"],
        vec!["~/.config/not-denied"],
    );

    let output = run_policy_with_home(&policy, &home);
    let written_contents = std::fs::read_to_string(home.join(".config/not-denied/new"))
        .expect("writable exception file is readable");
    std::fs::remove_dir_all(home).expect("home dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), ":other-denied");
    assert_eq!(written_contents.trim(), "edited");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn explicit_file_grants_preserve_write_mode_inside_a_denied_directory() {
    if !sandbox_backend_available() {
        return;
    }
    let cwd = unique_temp_dir("file-grants")
        .canonicalize()
        .expect("canonical test directory");
    let group = cwd.join("notes");
    std::fs::create_dir(&group).expect("notes directory");
    for name in ["read.txt", "write.txt", "neighbor.txt"] {
        std::fs::write(group.join(name), name).expect("fixture file");
    }
    let policy = serde_json::json!({
        "cwd": cwd,
        "command": ["sh", "-ec", concat!(
            "test \"$(cat notes/read.txt)\" = read.txt; ",
            "test \"$(cat notes/write.txt)\" = write.txt; ",
            "! (printf changed > notes/read.txt); ",
            "! (printf changed > notes/neighbor.txt); ",
            "test -z \"$(cat notes/neighbor.txt 2>/dev/null || true)\"; ",
            "printf changed > notes/write.txt; ",
            "printf available > other.txt"
        )],
        "filesystem": {
            "deny": ["notes"],
            "writable": ["."],
            "grants": {
                (group.join("read.txt").display().to_string()): "read",
                (group.join("write.txt").display().to_string()): "write"
            }
        },
        "stdio": "piped"
    });
    let output = run_policy_with_home(&policy.to_string(), &cwd);
    let read = std::fs::read_to_string(group.join("read.txt")).expect("read fixture");
    let written = std::fs::read_to_string(group.join("write.txt")).expect("write fixture");
    let neighbor = std::fs::read_to_string(group.join("neighbor.txt")).expect("neighbor fixture");
    let other = std::fs::read_to_string(cwd.join("other.txt"));
    std::fs::remove_dir_all(cwd).expect("remove test directory");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(read, "read.txt");
    assert_eq!(written, "changed");
    assert_eq!(neighbor, "neighbor.txt");
    assert_eq!(other.expect("writable worktree fixture"), "available");
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_denied_parent_allows_specific_writable_child() {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-specific-writable");
    std::fs::create_dir_all(cwd.join(".config/nvim")).expect("directory is created");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","echo edited > .config/nvim/init.vim; touch .config/other || printf blocked"],"filesystem":{{"deny":[".config"],"writable":[".config/nvim"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    let host_contents =
        std::fs::read_to_string(cwd.join(".config/nvim/init.vim")).expect("file is readable");
    let other_exists = cwd.join(".config/other").exists();
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "blocked");
    assert_eq!(host_contents.trim(), "edited");
    assert!(!other_exists);
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_broad_writable_cwd_allows_regular_writes_and_protects_control_paths() {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-broad-writable");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","echo edited > regular.txt; touch .heimdall-deny || printf deny-blocked; touch .heimdall-write || printf write-blocked; touch .heimdall-local || true; mkdir .git || true; mkdir .agents || true; mkdir .pi || true"],"filesystem":{{"writable":["."]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    let host_contents = std::fs::read_to_string(cwd.join("regular.txt")).expect("file is readable");
    let git_exists = cwd.join(".git").exists();
    let agents_exists = cwd.join(".agents").exists();
    let pi_exists = cwd.join(".pi").exists();
    let deny_exists = cwd.join(".heimdall-deny").exists();
    let write_exists = cwd.join(".heimdall-write").exists();
    let heimdall_local_exists = cwd.join(".heimdall-local").exists();
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "deny-blockedwrite-blocked"
    );
    assert_eq!(host_contents.trim(), "edited");
    assert!(!git_exists);
    assert!(!agents_exists);
    assert!(!pi_exists);
    assert!(!deny_exists);
    assert!(!write_exists);
    assert!(!heimdall_local_exists);
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_provides_private_writable_tmp() {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-private-tmp");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","tmp=$(mktemp /tmp/heimdall.XXXXXX) && printf ok > \"$tmp\" && cat \"$tmp\""],"filesystem":{{"deny":["missing"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "ok");
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_unavailable_fails_without_running_command() {
    let cwd = unique_temp_dir("bwrap-missing");
    let path = unique_temp_dir("bwrap-empty-path");
    let marker = cwd.join("marker");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","touch marker"],"filesystem":{{"deny":["missing"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let mut child = sandbox()
        .env("PATH", &path)
        .args(["exec", "--policy", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("sandbox command starts");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(policy.as_bytes())
        .expect("policy write succeeds");
    let output = child.wait_with_output().expect("sandbox command exits");
    let marker_exists = marker.exists();
    std::fs::remove_dir_all(path).expect("path dir is removed");
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert_eq!(output.status.code(), Some(2));
    assert!(!marker_exists);
    assert!(String::from_utf8_lossy(&output.stderr).contains("bubblewrap executable not found"));
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_deny_masks_env_files_and_supports_negation() {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-deny");
    std::fs::write(cwd.join(".env"), "secret").expect("file is written");
    std::fs::write(cwd.join(".env.example"), "example").expect("file is written");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","printf '%s:%s' \"$(cat .env)\" \"$(cat .env.example)\""],"filesystem":{{"deny":[".env*","!.env.example"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), ":example");
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_launches_with_more_than_4500_landlock_read_grants() {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-many-landlock-grants");
    for index in 0..4_501 {
        std::fs::File::create(cwd.join(format!("visible-{index}"))).expect("file is created");
    }
    std::fs::write(cwd.join("visible-4500"), "visible").expect("file is written");
    std::fs::write(cwd.join("secret"), "secret").expect("file is written");
    let policy = serde_json::json!({
        "cwd": cwd,
        "command": ["sh", "-c", "printf '%s:' \"$(cat secret)\"; cat visible-4500"],
        "filesystem": { "deny": ["secret"] },
        "stdio": "piped",
    })
    .to_string();

    let output = run_policy(&policy);
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b":visible");
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_reads_heimdall_fragments_from_cwd_after_json_patterns() {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-fragments");
    std::fs::write(cwd.join("secret.txt"), "secret").expect("file is written");
    std::fs::write(cwd.join("write.txt"), "old").expect("file is written");
    std::fs::write(cwd.join(".heimdall-deny"), "!secret.txt\n").expect("deny fragment is written");
    std::fs::write(cwd.join(".heimdall-write"), "write.txt\n").expect("write fragment is written");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","cat secret.txt; echo new > write.txt"],"filesystem":{{"deny":["secret.txt"],"writable":[]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    let host_contents = std::fs::read_to_string(cwd.join("write.txt")).expect("file is readable");
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "secret");
    assert_eq!(host_contents.trim(), "new");
}

#[cfg(target_os = "linux")]
#[test]
fn native_does_not_discover_pi_config() {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-pi-config");
    std::fs::create_dir(cwd.join(".pi")).expect("pi directory is created");
    std::fs::write(cwd.join("secret.txt"), "secret").expect("file is written");
    std::fs::write(
        cwd.join(".pi").join("heimdall.json"),
        r#"{"filesystem":{"deny":["secret.txt"]}}"#,
    )
    .expect("pi config is written");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","cat secret.txt"],"filesystem":{{"deny":["missing"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "secret");
}

#[cfg(target_os = "linux")]
#[test]
fn native_does_not_walk_upward_for_fragments() {
    if !bwrap_available() {
        return;
    }
    let root = unique_temp_dir("bwrap-parent-fragment");
    let cwd = root.join("subdir");
    std::fs::create_dir(&cwd).expect("subdir is created");
    std::fs::write(root.join(".heimdall-deny"), "secret.txt\n")
        .expect("parent deny fragment is written");
    std::fs::write(cwd.join("secret.txt"), "secret").expect("file is written");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","cat secret.txt"],"filesystem":{{"deny":["missing"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    std::fs::remove_dir_all(root).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "secret");
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_virtual_files_are_readable_and_readonly() {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-virtual");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","cat /tmp/heimdall-virtual; echo bad > /tmp/heimdall-virtual"],"filesystem":{{"virtual":{{"/tmp/heimdall-virtual":"virtual"}}}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(!output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), "virtual");
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_network_none_still_executes_in_isolated_path() {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-network");
    let policy = format!(
        r#"{{"cwd":"{}","network":"none","command":["sh","-c","printf net-none"],"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "net-none");
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_no_proc_policy_skips_proc_mount() {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-no-proc");
    let policy = format!(
        r#"{{"cwd":"{}","proc":"none","command":["sh","-c","test ! -e /proc/self && printf no-proc"],"filesystem":{{"deny":["missing"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "no-proc");
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_sees_host_identity_files_when_no_virtual_override() {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-identity");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","test -r /etc/passwd && test -r /etc/group && printf ok"],"filesystem":{{"deny":["missing"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "ok");
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_preserves_env_stdio_and_exit_status() {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-runtime");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","printf '%s:%s' \"${{HEIMDALL_VISIBLE-unset}}\" \"${{HEIMDALL_SECRET-unset}}\"; printf err >&2; exit 37"],"filesystem":{{"deny":["missing"]}},"env":{{"deny":["HEIMDALL_SECRET"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let mut child = sandbox()
        .env("HEIMDALL_VISIBLE", "visible")
        .env("HEIMDALL_SECRET", "hidden")
        .args(["exec", "--policy", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("sandbox command starts");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(policy.as_bytes())
        .expect("policy write succeeds");
    let output = child.wait_with_output().expect("sandbox command exits");
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert_eq!(output.status.code(), Some(37));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "visible:unset");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "err");
}

#[cfg(target_os = "linux")]
fn spawn_bubblewrap_signal_child(cwd: &std::path::Path, script: &str) -> std::process::Child {
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c",{}],"filesystem":{{"writable":["."]}},"stdio":"piped"}}"#,
        cwd.display(),
        serde_json::to_string(script).expect("script serializes")
    );
    let mut child = sandbox()
        .args(["exec", "--policy", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("sandbox command starts");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(policy.as_bytes())
        .expect("policy write succeeds");
    child
}

#[cfg(target_os = "linux")]
fn assert_bubblewrap_signal_is_forwarded(signal_name: &str, trap_name: &str, exit_code: i32) {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-signal");
    let marker = cwd.join("marker");
    let ready = cwd.join("ready");
    let script = format!(
        "trap 'printf forwarded > {}; exit {exit_code}' {trap_name}; touch {}; while true; do sleep 1; done",
        marker.display(),
        ready.display()
    );
    let mut child = spawn_bubblewrap_signal_child(&cwd, &script);

    for _ in 0..40 {
        if ready.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready.exists(), "bubblewrap child did not signal readiness");
    let kill_status = Command::new("kill")
        .args([signal_name, &child.id().to_string()])
        .status()
        .expect("kill command runs");
    assert!(kill_status.success());

    let status = child.wait().expect("sandbox command exits");
    let marker_contents = wait_for_file_contents(&marker, "forwarded");
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert_eq!(status.code(), Some(exit_code));
    assert_eq!(marker_contents, "forwarded");
}

#[cfg(target_os = "linux")]
fn assert_bubblewrap_signal_terminates_child(signal_name: &str) {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-signal-terminate");
    let ready = cwd.join("ready");
    let script = format!("touch {}; while true; do sleep 1; done", ready.display());
    let mut child = spawn_bubblewrap_signal_child(&cwd, &script);

    for _ in 0..40 {
        if ready.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready.exists(), "bubblewrap child did not signal readiness");
    let kill_status = Command::new("kill")
        .args([signal_name, &child.id().to_string()])
        .status()
        .expect("kill command runs");
    assert!(kill_status.success());

    let mut status = None;
    for _ in 0..40 {
        status = child.try_wait().expect("sandbox wait can be polled");
        if status.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(status.is_some(), "bubblewrap child did not terminate");
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_child_dies_when_parent_crashes() {
    if !bwrap_available() {
        return;
    }
    let cwd = unique_temp_dir("bwrap-parent-crash");
    let ready = cwd.join("ready");
    let marker = cwd.join("marker");
    let script = format!(
        "touch {}; sleep 2; touch {}",
        ready.display(),
        marker.display()
    );
    let mut child = spawn_bubblewrap_signal_child(&cwd, &script);

    for _ in 0..40 {
        if ready.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready.exists(), "bubblewrap child did not signal readiness");

    child.kill().expect("sandbox parent is killed");
    let _ = child.wait().expect("sandbox parent exits");
    std::thread::sleep(Duration::from_secs(3));
    let marker_exists = marker.exists();
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(!marker_exists, "bubblewrap child survived parent crash");
}

#[cfg(target_os = "linux")]
#[test]
fn sighup_is_forwarded_to_bubblewrap_process_group() {
    assert_bubblewrap_signal_is_forwarded("-HUP", "HUP", 43);
}

#[cfg(target_os = "linux")]
#[test]
fn sigint_is_forwarded_to_bubblewrap_process_group() {
    assert_bubblewrap_signal_is_forwarded("-INT", "INT", 44);
}

#[cfg(target_os = "linux")]
#[test]
fn sigquit_is_forwarded_to_bubblewrap_process_group() {
    assert_bubblewrap_signal_terminates_child("-QUIT");
}

#[cfg(target_os = "linux")]
#[test]
fn sigterm_is_forwarded_to_bubblewrap_process_group() {
    assert_bubblewrap_signal_terminates_child("-TERM");
}

#[cfg(unix)]
fn assert_signal_is_forwarded(signal_name: &str, trap_name: &str, exit_code: i32) {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time is after Unix epoch")
        .as_nanos();
    let marker = std::env::temp_dir().join(format!("heimdall-signal-{stamp}"));
    let script = format!(
        "trap 'printf forwarded > {}; exit {exit_code}' {trap_name}; while true; do sleep 1; done",
        marker.display()
    );
    let mut child = sandbox()
        .args(["exec", "--cwd", ".", "--", "sh", "-c"])
        .arg(script)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("sandbox command starts");

    std::thread::sleep(Duration::from_millis(250));
    let kill_status = Command::new("kill")
        .args([signal_name, &child.id().to_string()])
        .status()
        .expect("kill command runs");
    assert!(kill_status.success());

    let status = child.wait().expect("sandbox command exits");
    let marker_contents = std::fs::read_to_string(&marker).expect("signal marker is written");
    std::fs::remove_file(&marker).expect("signal marker is removed");

    assert_eq!(status.code(), Some(exit_code));
    assert_eq!(marker_contents, "forwarded");
}

#[cfg(unix)]
#[test]
fn sigint_is_forwarded_to_child() {
    assert_signal_is_forwarded("-INT", "INT", 41);
}

#[cfg(unix)]
#[test]
fn sigterm_is_forwarded_to_child() {
    assert_signal_is_forwarded("-TERM", "TERM", 42);
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_reads_temp_cwd_through_canonical_alias() {
    if !seatbelt_available() {
        return;
    }
    let cwd = unique_temp_dir("seatbelt-temp-alias");
    std::fs::write(cwd.join("data.txt"), "alias").expect("file is written");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","cat data.txt"],"filesystem":{{"deny":["missing"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "alias");
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_writes_temp_cwd_through_canonical_alias() {
    if !seatbelt_available() {
        return;
    }
    let cwd = unique_temp_dir("seatbelt-temp-write-alias");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","echo alias > data.txt"],"filesystem":{{"writable":["."]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    let host_contents = std::fs::read_to_string(cwd.join("data.txt")).expect("file is readable");
    std::fs::remove_dir_all(cwd).expect("temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(host_contents.trim(), "alias");
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_allows_non_cwd_temp_writes() {
    if !seatbelt_available() {
        return;
    }
    let cwd = unique_project_dir("seatbelt-temp-deny-cwd");
    let outside = unique_temp_dir("seatbelt-temp-deny-outside");
    let target = outside.join("blocked.txt");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","echo blocked > '{}'"],"filesystem":{{"deny":["missing"]}},"stdio":"piped"}}"#,
        cwd.display(),
        target.display()
    );

    let output = run_policy(&policy);
    let target_exists = target.exists();
    std::fs::remove_dir_all(cwd).expect("project temp dir is removed");
    std::fs::remove_dir_all(outside).expect("temp dir is removed");

    // Writing to a temp dir outside CWD is now allowed because /tmp and
    // /private/tmp are platform-writable defaults (matching Codex's policy).
    assert!(output.status.success());
    assert!(target_exists);
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_runs_isolated_command_when_filesystem_requested() {
    if !seatbelt_available() {
        return;
    }
    let cwd = unique_project_dir("seatbelt-smoke");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","printf isolated"],"filesystem":{{"deny":["missing"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    std::fs::remove_dir_all(cwd).expect("project temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "isolated");
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_home_dotfiles_are_readable() {
    if !seatbelt_available() {
        return;
    }
    let home = std::env::var("HOME").expect("HOME is set");
    let has_gitconfig = std::path::Path::new(&home).join(".gitconfig").exists();
    let cwd = unique_project_dir("seatbelt-home-read");
    let test_cmd = format!(
        "test -r {}/.gitconfig && printf readable || printf blocked",
        home
    );
    let policy = serde_json::json!({
        "cwd": cwd,
        "command": ["sh", "-c", test_cmd],
        "filesystem": {"deny": ["missing"]},
        "stdio": "piped"
    })
    .to_string();

    let output = run_policy(&policy);
    std::fs::remove_dir_all(cwd).expect("project temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    if has_gitconfig {
        assert_eq!(String::from_utf8_lossy(&output.stdout), "readable");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_keeps_unmatched_project_files_readonly() {
    if !seatbelt_available() {
        return;
    }
    let cwd = unique_project_dir("seatbelt-readonly");
    std::fs::write(cwd.join("data.txt"), "old").expect("file is written");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","echo new > data.txt"],"filesystem":{{"deny":["missing"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    let host_contents = std::fs::read_to_string(cwd.join("data.txt")).expect("file is readable");
    std::fs::remove_dir_all(cwd).expect("project temp dir is removed");

    assert!(!output.status.success());
    assert_eq!(host_contents, "old");
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_writable_patterns_allow_edits_and_creation() {
    if !seatbelt_available() {
        return;
    }
    let cwd = unique_project_dir("seatbelt-writable");
    std::fs::create_dir(cwd.join("work")).expect("directory is created");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","echo edited > work/new.txt"],"filesystem":{{"writable":["work"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    let host_contents =
        std::fs::read_to_string(cwd.join("work/new.txt")).expect("file is readable");
    std::fs::remove_dir_all(cwd).expect("project temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(host_contents.trim(), "edited");
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_deny_masks_env_files_and_supports_negation() {
    if !seatbelt_available() {
        return;
    }
    let cwd = unique_project_dir("seatbelt-deny");
    std::fs::write(cwd.join(".env"), "secret").expect("file is written");
    std::fs::write(cwd.join(".env.example"), "example").expect("file is written");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","cat .env 2>/dev/null || true; printf ':'; cat .env.example"],"filesystem":{{"deny":[".env*","!.env.example"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    std::fs::remove_dir_all(cwd).expect("project temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), ":example");
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_nested_env_pattern_matches_cwd_relative_paths() {
    if !seatbelt_available() {
        return;
    }
    let cwd = unique_project_dir("seatbelt-nested-env-deny");
    std::fs::create_dir_all(cwd.join("packages/api")).expect("nested directory is created");
    std::fs::write(cwd.join(".env"), "secret").expect("file is written");
    std::fs::write(cwd.join(".env.example"), "example").expect("file is written");
    std::fs::write(cwd.join("packages/api/.env.local"), "nested").expect("nested file is written");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","cat .env 2>/dev/null || printf root-blocked; printf ':'; cat packages/api/.env.local 2>/dev/null || printf nested-blocked; printf ':'; cat .env.example"],"filesystem":{{"deny":["**/.env*","!**/.env.example"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    std::fs::remove_dir_all(cwd).expect("project temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "root-blocked:nested-blocked:example"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_reads_heimdall_fragments_from_cwd_after_json_patterns() {
    if !seatbelt_available() {
        return;
    }
    let cwd = unique_project_dir("seatbelt-fragments");
    std::fs::write(cwd.join("secret.txt"), "secret").expect("file is written");
    std::fs::write(cwd.join("write.txt"), "old").expect("file is written");
    std::fs::write(cwd.join(".heimdall-deny"), "!secret.txt\n").expect("deny fragment is written");
    std::fs::write(cwd.join(".heimdall-write"), "write.txt\n").expect("write fragment is written");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","cat secret.txt; echo new > write.txt"],"filesystem":{{"deny":["secret.txt"],"writable":[]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    let host_contents = std::fs::read_to_string(cwd.join("write.txt")).expect("file is readable");
    std::fs::remove_dir_all(cwd).expect("project temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "secret");
    assert_eq!(host_contents.trim(), "new");
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_does_not_discover_pi_config() {
    if !seatbelt_available() {
        return;
    }
    let cwd = unique_project_dir("seatbelt-pi-config");
    std::fs::create_dir(cwd.join(".pi")).expect("pi directory is created");
    std::fs::write(cwd.join("secret.txt"), "secret").expect("file is written");
    std::fs::write(
        cwd.join(".pi").join("heimdall.json"),
        r#"{"filesystem":{"deny":["secret.txt"]}}"#,
    )
    .expect("pi config is written");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","cat secret.txt"],"filesystem":{{"deny":["missing"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    std::fs::remove_dir_all(cwd).expect("project temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "secret");
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_does_not_walk_upward_for_fragments() {
    if !seatbelt_available() {
        return;
    }
    let root = unique_project_dir("seatbelt-parent-fragment");
    let cwd = root.join("subdir");
    std::fs::create_dir(&cwd).expect("subdir is created");
    std::fs::write(root.join(".heimdall-deny"), "secret.txt\n")
        .expect("parent deny fragment is written");
    std::fs::write(cwd.join("secret.txt"), "secret").expect("file is written");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","cat secret.txt"],"filesystem":{{"deny":["missing"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    std::fs::remove_dir_all(root).expect("project temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "secret");
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_broad_writable_cwd_allows_regular_writes_and_protects_control_paths() {
    if !seatbelt_available() {
        return;
    }
    let cwd = unique_project_dir("seatbelt-broad-writable");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","echo edited > regular.txt; touch .heimdall-deny || printf deny-blocked; touch .heimdall-write || printf write-blocked; touch .heimdall-local || printf local-blocked; mkdir .git || printf git-blocked; mkdir .agents || printf agents-blocked; mkdir .pi || printf pi-blocked"],"filesystem":{{"writable":["."]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let output = run_policy(&policy);
    let host_contents = std::fs::read_to_string(cwd.join("regular.txt")).expect("file is readable");
    let git_exists = cwd.join(".git").exists();
    let agents_exists = cwd.join(".agents").exists();
    let pi_exists = cwd.join(".pi").exists();
    let deny_exists = cwd.join(".heimdall-deny").exists();
    let write_exists = cwd.join(".heimdall-write").exists();
    let heimdall_local_exists = cwd.join(".heimdall-local").exists();
    std::fs::remove_dir_all(cwd).expect("project temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(host_contents.trim(), "edited");
    assert!(!git_exists);
    assert!(!agents_exists);
    assert!(!pi_exists);
    assert!(!deny_exists);
    assert!(!write_exists);
    assert!(!heimdall_local_exists);
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_virtual_targets_are_readonly_and_contents_are_not_materialized() {
    if !seatbelt_available() {
        return;
    }
    let cwd = unique_project_dir("seatbelt-virtual");
    let virtual_target = cwd.join("virtual.txt");
    std::fs::write(&virtual_target, "real").expect("virtual target host file is written");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","cat virtual.txt; echo bad > virtual.txt"],"filesystem":{{"writable":["."],"virtual":{{"{}":"synthetic"}}}},"stdio":"piped"}}"#,
        cwd.display(),
        virtual_target.display()
    );

    let output = run_policy(&policy);
    let host_contents = std::fs::read_to_string(&virtual_target).expect("file is readable");
    std::fs::remove_dir_all(cwd).expect("project temp dir is removed");

    assert!(!output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), "real");
    assert_eq!(host_contents, "real");
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_network_modes_control_loopback_connections() {
    if !seatbelt_available() {
        return;
    }
    let cwd = unique_project_dir("seatbelt-network");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener binds");
    let port = listener.local_addr().expect("listener has addr").port();
    let policy_none = format!(
        r#"{{"cwd":"{}","network":"none","command":["/usr/bin/nc","-z","127.0.0.1","{}"],"stdio":"piped"}}"#,
        cwd.display(),
        port
    );
    let none_output = run_policy(&policy_none);

    let host_listener = listener.try_clone().expect("listener clones");
    let accept_thread = std::thread::spawn(move || host_listener.accept());
    let policy_host = format!(
        r#"{{"cwd":"{}","network":"host","command":["/usr/bin/nc","-z","127.0.0.1","{}"],"stdio":"piped"}}"#,
        cwd.display(),
        port
    );
    let host_output = run_policy(&policy_host);
    let _ = accept_thread.join();
    std::fs::remove_dir_all(cwd).expect("project temp dir is removed");

    assert!(!none_output.status.success());
    assert!(
        host_output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&host_output.stderr)
    );
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_preserves_env_stdio_and_exit_status() {
    if !seatbelt_available() {
        return;
    }
    let cwd = unique_project_dir("seatbelt-runtime");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","printf '%s:%s' \"${{HEIMDALL_VISIBLE-unset}}\" \"${{HEIMDALL_SECRET-unset}}\"; printf err >&2; exit 37"],"filesystem":{{"deny":["missing"]}},"env":{{"deny":["HEIMDALL_SECRET"]}},"stdio":"piped"}}"#,
        cwd.display()
    );

    let mut child = sandbox()
        .env("HEIMDALL_VISIBLE", "visible")
        .env("HEIMDALL_SECRET", "hidden")
        .args(["exec", "--policy", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("sandbox command starts");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(policy.as_bytes())
        .expect("policy write succeeds");
    let output = child.wait_with_output().expect("sandbox command exits");
    std::fs::remove_dir_all(cwd).expect("project temp dir is removed");

    assert_eq!(output.status.code(), Some(37));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "visible:unset");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "err");
}

#[cfg(target_os = "macos")]
fn assert_seatbelt_signal_is_forwarded(signal_name: &str, trap_name: &str, exit_code: i32) {
    if !seatbelt_available() {
        return;
    }
    let cwd = unique_project_dir("seatbelt-signal");
    let marker = cwd.join("marker");
    let ready = cwd.join("ready");
    let script = format!(
        "trap 'printf forwarded > {}; exit {exit_code}' {trap_name}; touch {}; while true; do sleep 1; done",
        marker.display(),
        ready.display()
    );
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c",{}],"filesystem":{{"writable":["."]}},"stdio":"piped"}}"#,
        cwd.display(),
        serde_json::to_string(&script).expect("script serializes")
    );
    let mut child = sandbox()
        .args(["exec", "--policy", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("sandbox command starts");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(policy.as_bytes())
        .expect("policy write succeeds");

    for _ in 0..40 {
        if ready.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready.exists(), "seatbelt child did not signal readiness");
    let kill_status = Command::new("kill")
        .args([signal_name, &child.id().to_string()])
        .status()
        .expect("kill command runs");
    assert!(kill_status.success());

    let status = child.wait().expect("sandbox command exits");
    let marker_contents = wait_for_file_contents(&marker, "forwarded");
    std::fs::remove_dir_all(cwd).expect("project temp dir is removed");

    assert_eq!(status.code(), Some(exit_code));
    assert_eq!(marker_contents, "forwarded");
}

#[cfg(target_os = "macos")]
#[test]
fn sighup_is_forwarded_to_seatbelt_child() {
    assert_seatbelt_signal_is_forwarded("-HUP", "HUP", 45);
}

#[cfg(target_os = "macos")]
#[test]
fn sigint_is_forwarded_to_seatbelt_child() {
    assert_seatbelt_signal_is_forwarded("-INT", "INT", 46);
}

#[cfg(target_os = "macos")]
#[test]
fn sigquit_is_forwarded_to_seatbelt_child() {
    assert_seatbelt_signal_is_forwarded("-QUIT", "QUIT", 47);
}

#[cfg(target_os = "macos")]
#[test]
fn sigterm_is_forwarded_to_seatbelt_child() {
    assert_seatbelt_signal_is_forwarded("-TERM", "TERM", 48);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn declared_empty_filesystem_confines_read_only() {
    let cwd = unique_home_dir("read-only-default");
    std::fs::write(cwd.join("readable.txt"), "data").expect("seed file written");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","cat readable.txt && printf ro > blocked.txt"],"filesystem":{{}},"stdio":"piped"}}"#,
        cwd.display()
    );

    // The declared-but-empty `filesystem` block is sandbox intent: the child
    // keeps read access to its cwd but cannot create new files in it.
    let output = run_policy(&policy);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        !output.status.success(),
        "write under a declared-empty filesystem must fail; stderr: {stderr}"
    );
    assert_eq!(stdout, "data", "cwd reads stay allowed");
    assert!(
        !cwd.join("blocked.txt").exists(),
        "no file may land in the read-only workspace"
    );
    std::fs::remove_dir_all(cwd).expect("project temp dir is removed");
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_declared_empty_filesystem_confines_read_only() {
    if !seatbelt_available() {
        return;
    }
    declared_empty_filesystem_confines_read_only();
}

#[cfg(target_os = "linux")]
#[test]
fn bubblewrap_declared_empty_filesystem_confines_read_only() {
    if !bwrap_available() {
        return;
    }
    declared_empty_filesystem_confines_read_only();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn absent_filesystem_block_runs_unsandboxed_regression() {
    let cwd = unique_home_dir("unsandboxed-regression");
    let policy = format!(
        r#"{{"cwd":"{}","command":["sh","-c","printf free > free.txt"],"stdio":"piped"}}"#,
        cwd.display()
    );

    // No filesystem key, no other isolation request: legacy policies keep
    // running without confinement.
    let output = run_policy(&policy);
    std::fs::remove_dir_all(cwd).expect("project temp dir is removed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
