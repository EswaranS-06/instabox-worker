use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
#[cfg(windows)]
use std::process::Stdio;

use anyhow::{anyhow, Result};
use tempfile::NamedTempFile;
use tokio::process::Command as TokioCommand;

#[cfg(unix)]
use std::fs::{self, Permissions};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

/// Create a directory readable/writable only by the current user.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        fs::set_permissions(path, Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    {
        set_windows_private_acl(path, true)?;
    }
    Ok(())
}

/// Atomically write a file with owner-only permissions (0o600 on Unix, user-only ACL on Windows).
pub fn write_private_file_atomic(path: &Path, content: &str) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("missing parent directory for {}", path.display()))?;
    ensure_private_dir(parent)?;

    let mut tmp = NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        tmp.as_file()
            .set_permissions(Permissions::from_mode(0o600))?;
    }
    tmp.write_all(content.as_bytes())?;
    tmp.as_file().flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| anyhow!(e.error))?;
    #[cfg(unix)]
    {
        fs::set_permissions(path, Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    {
        set_windows_private_acl(path, false)?;
    }
    Ok(())
}

#[cfg(windows)]
fn set_windows_private_acl(path: &Path, is_dir: bool) -> Result<()> {
    let user = std::env::var("USERNAME").unwrap_or_default();
    let user = user.trim();
    if user.is_empty() {
        return Ok(());
    }
    let grant = if is_dir {
        format!("{user}:(OI)(CI)F")
    } else {
        format!("{user}:F")
    };
    let out = StdCommand::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow!(
            "Failed setting private Windows ACL on {}: {}",
            path.display(),
            err.trim()
        ));
    }
    Ok(())
}

/// Resolve an executable on `PATH` (handling `.cmd`/`.bat`/`.exe` on Windows and spaces in paths).
pub fn find_executable(name: &str) -> PathBuf {
    find_executable_in_path(name, std::env::var_os("PATH").as_deref())
}

/// Resolve an executable inside an explicit `PATH`-style value.
pub fn find_executable_in_path(name: &str, path_var: Option<&std::ffi::OsStr>) -> PathBuf {
    let p = Path::new(name);
    if p.components().count() > 1 {
        return p.to_path_buf();
    }

    let Some(path_var) = path_var else {
        return PathBuf::from(name);
    };

    #[cfg(windows)]
    let exts: Vec<String> = std::env::var("PATHEXT")
        .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string())
        .split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(name);
        #[cfg(unix)]
        if is_executable_file(&candidate) {
            return candidate;
        }
        #[cfg(windows)]
        {
            if p.extension().is_some() {
                if candidate.is_file() {
                    return candidate;
                }
            } else {
                for ext in &exts {
                    let with_ext = dir.join(format!("{name}{ext}"));
                    if with_ext.is_file() {
                        return with_ext;
                    }
                    let lower_ext = dir.join(format!("{name}{}", ext.to_ascii_lowercase()));
                    if lower_ext.is_file() {
                        return lower_ext;
                    }
                }
            }
        }
    }

    PathBuf::from(name)
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
}

/// Build a `tokio::process::Command` resolving `program` on `PATH` (including `.cmd` on Windows).
pub fn tokio_command(program: &str) -> TokioCommand {
    TokioCommand::new(find_executable(program))
}

/// Build a `std::process::Command` resolving `program` on `PATH` (including `.cmd` on Windows).
pub fn std_command(program: &str) -> StdCommand {
    StdCommand::new(find_executable(program))
}

/// Send graceful interrupt (SIGINT on Unix, taskkill /T on Windows) or force kill.
pub fn terminate_process(pid: u32, force: bool) {
    #[cfg(unix)]
    unsafe {
        let sig = if force { libc::SIGKILL } else { libc::SIGINT };
        libc::kill(pid as i32, sig);
    }
    #[cfg(windows)]
    {
        let pid_str = pid.to_string();
        let mut cmd = StdCommand::new("taskkill");
        cmd.args(["/PID", &pid_str, "/T"]);
        if force {
            cmd.arg("/F");
        }
        let _ = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Check if a process with `pid` is still running.
pub fn is_process_alive(pid: u32) -> bool {
    #[cfg(unix)]
    unsafe {
        libc::kill(pid as i32, 0) == 0
    }
    #[cfg(windows)]
    {
        let filter = format!("PID eq {pid}");
        let Ok(out) = StdCommand::new("tasklist")
            .args(["/FI", &filter, "/NH"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        else {
            return false;
        };
        let stdout = String::from_utf8_lossy(&out.stdout);
        stdout.contains(&pid.to_string())
    }
}
