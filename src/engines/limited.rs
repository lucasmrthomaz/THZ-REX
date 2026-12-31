//! Bounded execution for external engines (Ghidra, rizin/radare2, jadx,
//! ilspycmd).
//!
//! Every external engine runs through [`run_limited`]: a hung engine is
//! killed at its wall-clock limit instead of blocking forever, and
//! stdout/stderr are capped so a runaway engine cannot exhaust memory.
//! Limits are per engine and can be overridden with environment variables
//! (seconds, must be a positive integer):
//!
//! - `THZ_REX_GHIDRA_TIMEOUT_SECS` (default 600)
//! - `THZ_REX_R2_TIMEOUT_SECS` (default 120)
//! - `THZ_REX_JADX_TIMEOUT_SECS` (default 300)
//! - `THZ_REX_ILSPY_TIMEOUT_SECS` (default 180)

use std::io::Read;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Wall-clock and output limits for one external engine invocation.
#[derive(Debug, Clone, Copy)]
pub struct EngineLimits {
    pub timeout: Duration,
    /// Cap applied independently to stdout and to stderr.
    pub max_output_bytes: usize,
}

fn timeout_from_env(var: &str, default_secs: u64) -> Duration {
    match std::env::var(var) {
        Ok(raw) => match raw.trim().parse::<u64>() {
            Ok(secs) if secs > 0 => Duration::from_secs(secs),
            _ => Duration::from_secs(default_secs),
        },
        Err(_) => Duration::from_secs(default_secs),
    }
}

impl EngineLimits {
    /// Ghidra headless import + analysis is the slowest engine.
    pub fn ghidra() -> Self {
        Self {
            timeout: timeout_from_env("THZ_REX_GHIDRA_TIMEOUT_SECS", 600),
            max_output_bytes: 8 * 1024 * 1024,
        }
    }

    /// rizin/radare2 one-shot command batches.
    pub fn r2() -> Self {
        Self {
            timeout: timeout_from_env("THZ_REX_R2_TIMEOUT_SECS", 120),
            max_output_bytes: 16 * 1024 * 1024,
        }
    }

    /// jadx decompiles a whole APK/DEX into a temp directory.
    pub fn jadx() -> Self {
        Self {
            timeout: timeout_from_env("THZ_REX_JADX_TIMEOUT_SECS", 300),
            max_output_bytes: 8 * 1024 * 1024,
        }
    }

    /// ilspycmd prints decompiled C# to stdout.
    pub fn ilspy() -> Self {
        Self {
            timeout: timeout_from_env("THZ_REX_ILSPY_TIMEOUT_SECS", 180),
            max_output_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Captured result of an engine that finished within its limits.
#[derive(Debug)]
pub struct LimitedOutput {
    /// Kept for callers that need the exit code; current engines only
    /// consume the captured streams.
    #[allow(dead_code)]
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Why a bounded engine invocation did not produce output.
#[derive(Debug)]
pub enum LimitedError {
    /// The engine was still running at the wall-clock limit and was killed.
    Timeout { limit: Duration },
    /// stdout or stderr exceeded the cap and the engine was killed.
    OutputTooLarge { limit_bytes: usize },
    /// The engine could not be spawned or waited on.
    Io(std::io::Error),
}

impl std::fmt::Display for LimitedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LimitedError::Timeout { limit } => {
                write!(f, "timed out after {}s and was killed", limit.as_secs())
            }
            LimitedError::OutputTooLarge { limit_bytes } => {
                write!(f, "output exceeded {limit_bytes} bytes and was killed")
            }
            LimitedError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for LimitedError {}

fn spawn_reader<R: Read + Send + 'static>(
    mut pipe: R,
    cap: usize,
    exceeded: Arc<AtomicBool>,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() + n > cap {
                        exceeded.store(true, Ordering::SeqCst);
                        // Keep draining so the child never blocks on a full
                        // pipe before the parent kills it, but retain only
                        // up to the cap.
                        let keep = cap.saturating_sub(buf.len());
                        buf.extend_from_slice(&chunk[..keep.min(n)]);
                    } else {
                        buf.extend_from_slice(&chunk[..n]);
                    }
                }
                Err(_) => break,
            }
        }
        buf
    })
}

/// Run `command` to completion, killing it at `limits.timeout` or when
/// either output stream exceeds `limits.max_output_bytes`.
///
/// Never waits without a ceiling: the wait loop polls the child and the
/// deadline, and a killed child is reaped before returning.
pub fn run_limited(command: &mut Command, limits: EngineLimits) -> Result<LimitedOutput, LimitedError> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(LimitedError::Io)?;

    let exceeded = Arc::new(AtomicBool::new(false));
    let stdout_thread = child
        .stdout
        .take()
        .map(|pipe| spawn_reader(pipe, limits.max_output_bytes, Arc::clone(&exceeded)));
    let stderr_thread = child
        .stderr
        .take()
        .map(|pipe| spawn_reader(pipe, limits.max_output_bytes, Arc::clone(&exceeded)));

    let deadline = Instant::now() + limits.timeout;
    let outcome = loop {
        if exceeded.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            break Err(LimitedError::OutputTooLarge {
                limit_bytes: limits.max_output_bytes,
            });
        }
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(LimitedError::Timeout {
                        limit: limits.timeout,
                    });
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(LimitedError::Io(e));
            }
        }
    };

    let stdout = stdout_thread
        .map(|t| t.join().unwrap_or_default())
        .unwrap_or_default();
    let stderr = stderr_thread
        .map(|t| t.join().unwrap_or_default())
        .unwrap_or_default();

    // A fast engine can exceed the cap and exit before the poll loop sees
    // the flag; the retained buffers are capped, so report it here too.
    if outcome.is_ok() && exceeded.load(Ordering::SeqCst) {
        return Err(LimitedError::OutputTooLarge {
            limit_bytes: limits.max_output_bytes,
        });
    }

    outcome.map(|status| LimitedOutput {
        status,
        stdout,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Child-process fixture: when re-invoked with this env var set, the
    /// test binary acts as a hung or flooding engine instead of running
    /// the suite. The parent test spawns `current_exe` with `--exact`.
    const CHILD_MODE_ENV: &str = "THZ_REX_LIMITED_TEST_CHILD";

    fn child_command(mode: &str) -> Command {
        let exe = std::env::current_exe().expect("current_exe");
        let mut cmd = Command::new(exe);
        cmd.args([
            "--exact",
            "engines::limited::tests::child_fixture",
            "--nocapture",
        ])
        .env(CHILD_MODE_ENV, mode);
        cmd
    }

    #[test]
    fn child_fixture() {
        match std::env::var(CHILD_MODE_ENV).ok().as_deref() {
            Some("sleep") => std::thread::sleep(Duration::from_secs(60)),
            Some("flood") => {
                use std::io::Write;
                let block = vec![b'x'; 64 * 1024];
                let mut out = std::io::stdout().lock();
                for _ in 0..64 {
                    if out.write_all(&block).is_err() {
                        break;
                    }
                }
                let _ = out.flush();
            }
            Some("echo") => println!("engine-ok"),
            _ => {}
        }
    }

    #[test]
    fn hung_engine_is_killed_at_the_limit() {
        let limits = EngineLimits {
            timeout: Duration::from_millis(300),
            max_output_bytes: 1024 * 1024,
        };
        let started = Instant::now();
        let result = run_limited(&mut child_command("sleep"), limits);
        let elapsed = started.elapsed();

        assert!(
            matches!(result, Err(LimitedError::Timeout { .. })),
            "expected Timeout, got {result:?}"
        );
        // Cut near the 300 ms limit, nowhere near the child's 60 s sleep.
        assert!(elapsed < Duration::from_secs(10), "took {elapsed:?}");
    }

    #[test]
    fn flooding_engine_is_killed_at_the_output_cap() {
        let limits = EngineLimits {
            timeout: Duration::from_secs(30),
            max_output_bytes: 4096,
        };
        let started = Instant::now();
        let result = run_limited(&mut child_command("flood"), limits);
        let elapsed = started.elapsed();

        assert!(
            matches!(
                result,
                Err(LimitedError::OutputTooLarge { limit_bytes: 4096 })
            ),
            "expected OutputTooLarge, got {result:?}"
        );
        assert!(elapsed < Duration::from_secs(10), "took {elapsed:?}");
    }

    #[test]
    fn engine_within_limits_returns_its_output() {
        let limits = EngineLimits {
            timeout: Duration::from_secs(30),
            max_output_bytes: 1024 * 1024,
        };
        let out = run_limited(&mut child_command("echo"), limits).expect("echo engine");
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("engine-ok"));
    }

    #[test]
    fn engine_defaults_are_bounded() {
        for limits in [
            EngineLimits::ghidra(),
            EngineLimits::r2(),
            EngineLimits::jadx(),
            EngineLimits::ilspy(),
        ] {
            assert!(limits.timeout > Duration::ZERO);
            assert!(limits.max_output_bytes > 0);
        }
    }
}
