//! Host-side LibRust verification matrix.
//!
//! - **Tokio** runs Docker/`in-docker.sh` cells concurrently (bounded semaphore).
//! - **Rayon** parallelizes fail-log detail extraction and KDL fragment assembly.
//!
//! This binary is intentionally outside the `no_std` purelibc workspace: it runs
//! on the developer/CI host (including macOS), not inside the Linux libc image.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rayon::prelude::*;
use tokio::process::Command;
use tokio::sync::Semaphore;

#[derive(Clone, Debug)]
struct Cell {
    platform: String,
    compiler: String,
    suite: String,
}

#[derive(Clone, Debug)]
struct CellResult {
    cell: Cell,
    status: Status,
    elapsed_sec: u64,
    detail: String,
    log_path: PathBuf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Status {
    Pass,
    Fail,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
        }
    }
}

fn usage() -> ! {
    eprintln!(
        "librust-matrix — parallel LibRust check / glibc-tests matrix\n\
         \n\
         Environment:\n\
           PLATFORMS   space-separated Docker platforms (default: linux/arm64 linux/amd64)\n\
           COMPILERS   space-separated C compilers (default: gcc clang)\n\
           SUITES      space-separated: check glibc-tests libc-test (default: check glibc-tests)\n\
           JOBS        max concurrent Docker cells (default: 2)\n\
           ROOT        repository root (default: parent of tools/librust-matrix)\n\
         \n\
         Writes TEST_RESULTS.kdl at the repository root; exit 1 if any cell fails."
    );
    std::process::exit(2);
}

fn split_ws(s: &str) -> Vec<String> {
    s.split_whitespace()
        .map(str::to_owned)
        .filter(|p| !p.is_empty())
        .collect()
}

fn kdl_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out
}

fn iso8601_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Sufficient for matrix stamps without pulling chrono.
    let days = secs / 86400;
    let rem = secs % 86400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Civil date from days since Unix epoch (proleptic Gregorian).
    let (y, m, d) = civil_from_days(i64::try_from(days).unwrap_or(0));
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Howard Hinnant’s `civil_from_days` (public domain algorithm).
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

fn default_root() -> PathBuf {
    env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .and_then(|p| {
            // target/.../librust-matrix → climb to tools/ → repo root
            p.ancestors().find_map(|a| {
                if a.join("scripts").join("in-docker.sh").is_file() {
                    Some(a.to_path_buf())
                } else {
                    None
                }
            })
        })
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(Path::parent)
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        })
}

fn extract_fail_detail(log: &str) -> String {
    let lines: Vec<&str> = log
        .lines()
        .filter(|l| {
            l.starts_with("FAIL:")
                || l.starts_with("error:")
                || l.starts_with("ok: libc-test")
                || l.starts_with("ok: glibc testsuite")
                || l.starts_with("===== GLIBC TESTSUITE REPORT")
        })
        .collect();
    let take = lines.len().saturating_sub(3);
    let detail = lines[take..].join(" ");
    let trimmed = detail.trim();
    if trimmed.is_empty() {
        String::new()
    } else {
        trimmed.to_owned()
    }
}

fn suite_command(suite: &str) -> Option<&'static [&'static str]> {
    match suite {
        "check" => Some(&["sh", "scripts/check.sh"]),
        "glibc-tests" => Some(&["sh", "scripts/run-glibc-tests.sh"]),
        "libc-test" => Some(&["sh", "scripts/run-libc-test.sh"]),
        _ => None,
    }
}

async fn run_cell(root: &Path, cell: Cell, log_path: PathBuf) -> CellResult {
    let label = format!(
        "{} / {} / {}",
        cell.platform, cell.compiler, cell.suite
    );
    println!("\n======== {label} ========");
    let start = Instant::now();

    let Some(argv) = suite_command(&cell.suite) else {
        return CellResult {
            cell,
            status: Status::Fail,
            elapsed_sec: 0,
            detail: "unknown suite".into(),
            log_path,
        };
    };

    let in_docker = root.join("scripts").join("in-docker.sh");
    let mut cmd = Command::new(&in_docker);
    cmd.current_dir(root)
        .env("PLATFORM", &cell.platform)
        .env("PURELIBC_CC_HOST", &cell.compiler)
        .args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let output = match cmd.output().await {
        Ok(o) => o,
        Err(err) => {
            let detail = format!("failed to spawn in-docker.sh: {err}");
            eprintln!("FAIL: {label} — {detail}");
            let _ = tokio::fs::write(&log_path, detail.as_bytes()).await;
            return CellResult {
                cell,
                status: Status::Fail,
                elapsed_sec: start.elapsed().as_secs(),
                detail,
                log_path,
            };
        }
    };

    let mut log_bytes = output.stdout;
    log_bytes.extend_from_slice(&output.stderr);
    let _ = tokio::fs::write(&log_path, &log_bytes).await;
    let log_text = String::from_utf8_lossy(&log_bytes).into_owned();
    let elapsed_sec = start.elapsed().as_secs().max(1);

    if output.status.success() {
        println!("ok: {label} ({elapsed_sec}s)");
        CellResult {
            cell,
            status: Status::Pass,
            elapsed_sec,
            detail: String::new(),
            log_path,
        }
    } else {
        let detail = {
            let extracted = extract_fail_detail(&log_text);
            if extracted.is_empty() {
                format!(
                    "exit {} (see matrix logs)",
                    output.status.code().unwrap_or(-1)
                )
            } else {
                extracted
            }
        };
        eprintln!("FAIL: {label} ({elapsed_sec}s) — {detail}");
        CellResult {
            cell,
            status: Status::Fail,
            elapsed_sec,
            detail,
            log_path,
        }
    }
}

fn render_run_fragment(r: &CellResult) -> String {
    let mut s = format!(
        "  run platform=\"{}\" compiler=\"{}\" suite=\"{}\" status=\"{}\" elapsed_sec={} {{\n",
        kdl_escape(&r.cell.platform),
        kdl_escape(&r.cell.compiler),
        kdl_escape(&r.cell.suite),
        r.status.as_str(),
        r.elapsed_sec
    );
    if !r.detail.is_empty() {
        s.push_str(&format!("    detail \"{}\"\n", kdl_escape(&r.detail)));
    }
    s.push_str("  }\n");
    s
}

fn write_results_kdl(
    root: &Path,
    platforms: &str,
    compilers: &str,
    suites: &str,
    results: &[CellResult],
) -> std::io::Result<()> {
    let host_os = env::consts::OS;
    let host_arch = env::consts::ARCH;
    let generated = iso8601_utc();
    let passed = results.iter().filter(|r| r.status == Status::Pass).count();
    let failed = results.len() - passed;
    let overall = if failed == 0 { "pass" } else { "fail" };

    // Rayon: assemble per-run KDL fragments in parallel, preserve input order after.
    let fragments: Vec<String> = results.par_iter().map(render_run_fragment).collect();

    let mut body = String::new();
    body.push_str("// Auto-generated by tools/librust-matrix — do not edit by hand.\n");
    body.push_str("test-results {\n");
    body.push_str(&format!("  generated \"{}\"\n", kdl_escape(&generated)));
    body.push_str(&format!("  overall \"{overall}\"\n"));
    body.push_str("  host {\n");
    body.push_str(&format!("    os \"{}\"\n", kdl_escape(host_os)));
    body.push_str(&format!("    arch \"{}\"\n", kdl_escape(host_arch)));
    body.push_str(
        "    note \"Linux builds and tests run via Docker (scripts/in-docker.sh); purelibc has no macOS syscall ABI. Parallel host runner: Tokio + Rayon.\"\n",
    );
    body.push_str("  }\n");
    body.push_str("  matrix {\n");
    body.push_str(&format!("    platforms \"{}\"\n", kdl_escape(platforms)));
    body.push_str(&format!("    compilers \"{}\"\n", kdl_escape(compilers)));
    body.push_str(&format!("    suites \"{}\"\n", kdl_escape(suites)));
    body.push_str("  }\n");
    body.push_str("  summary {\n");
    body.push_str(&format!("    total {}\n", results.len()));
    body.push_str(&format!("    passed {passed}\n"));
    body.push_str(&format!("    failed {failed}\n"));
    body.push_str("  }\n");
    for frag in &fragments {
        body.push_str(frag);
    }
    body.push_str("}\n");

    std::fs::write(root.join("TEST_RESULTS.kdl"), body)?;
    println!("\nWrote {}/TEST_RESULTS.kdl (overall={overall}, passed={passed}, failed={failed})", root.display());
    Ok(())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        usage();
    }

    let root = env::var_os("ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(default_root);
    if !root.join("scripts").join("in-docker.sh").is_file() {
        eprintln!(
            "librust-matrix: cannot find scripts/in-docker.sh under {}",
            root.display()
        );
        std::process::exit(2);
    }

    let platforms_s = env::var("PLATFORMS").unwrap_or_else(|_| "linux/arm64 linux/amd64".into());
    let compilers_s = env::var("COMPILERS").unwrap_or_else(|_| "gcc clang".into());
    let suites_s = env::var("SUITES").unwrap_or_else(|_| "check glibc-tests".into());
    let jobs: usize = env::var("JOBS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2)
        .max(1);

    let platforms = split_ws(&platforms_s);
    let compilers = split_ws(&compilers_s);
    let suites = split_ws(&suites_s);
    if platforms.is_empty() || compilers.is_empty() || suites.is_empty() {
        eprintln!("librust-matrix: PLATFORMS/COMPILERS/SUITES must be non-empty");
        std::process::exit(2);
    }
    for s in &suites {
        if suite_command(s).is_none() {
            eprintln!(
                "librust-matrix: unknown suite '{s}' (expected check, glibc-tests, or libc-test)"
            );
            std::process::exit(2);
        }
    }

    let mut cells = Vec::new();
    for platform in &platforms {
        for compiler in &compilers {
            for suite in &suites {
                cells.push(Cell {
                    platform: platform.clone(),
                    compiler: compiler.clone(),
                    suite: suite.clone(),
                });
            }
        }
    }

    let tmp = root.join(".librust-matrix-logs");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("create log dir");

    println!(
        "librust-matrix: {} cells, JOBS={jobs} (Tokio concurrency; Rayon aggregates results)",
        cells.len()
    );

    let sem = Arc::new(Semaphore::new(jobs));
    // Ensure tasks enqueue on the (FIFO) semaphore in cell order. Without this
    // gate, Tokio may poll a later spawn first and that cell can steal the only
    // permit under `JOBS=1` (e.g. glibc-tests before check).
    let start_gate = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(cells.len());

    for (idx, cell) in cells.into_iter().enumerate() {
        let root = root.clone();
        let sem = Arc::clone(&sem);
        let start_gate = Arc::clone(&start_gate);
        let log_name = format!(
            "{idx:02}-{}-{}-{}.log",
            cell.platform.replace('/', "-"),
            cell.compiler,
            cell.suite
        );
        let log_path = tmp.join(log_name);
        handles.push(tokio::spawn(async move {
            while start_gate.load(Ordering::Acquire) != idx {
                tokio::task::yield_now().await;
            }
            let _permit = sem
                .acquire()
                .await
                .expect("semaphore closed unexpectedly");
            // Allow the next cell to enqueue (or take a free permit when JOBS>1).
            start_gate.store(idx + 1, Ordering::Release);
            run_cell(&root, cell, log_path).await
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        match h.await {
            Ok(r) => results.push(r),
            Err(err) => {
                eprintln!("librust-matrix: join error: {err}");
                std::process::exit(1);
            }
        }
    }

    // Stable order: platform → compiler → suite as originally enqueued.
    // (spawn completion order may differ; we collected in join order which matches enqueue.)

    // Rayon: refresh fail details from logs in parallel (re-read for consistency).
    results.par_iter_mut().for_each(|r| {
        if r.status == Status::Fail {
            if let Ok(text) = std::fs::read_to_string(&r.log_path) {
                let extracted = extract_fail_detail(&text);
                if !extracted.is_empty() {
                    r.detail = extracted;
                }
            }
        }
    });

    if let Some(last_fail) = results.iter().rev().find(|r| r.status == Status::Fail) {
        let dest = root.join("TEST_RESULTS.last-fail.log");
        let _ = std::fs::copy(&last_fail.log_path, &dest);
    }

    if let Err(err) = write_results_kdl(&root, &platforms_s, &compilers_s, &suites_s, &results) {
        eprintln!("librust-matrix: failed to write TEST_RESULTS.kdl: {err}");
        std::process::exit(1);
    }

    let failed = results.iter().any(|r| r.status == Status::Fail);
    // Keep logs on failure for inspection; remove on full pass.
    if !failed {
        let _ = std::fs::remove_dir_all(&tmp);
        std::process::exit(0);
    }
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdl_escape_quotes_and_backslashes() {
        assert_eq!(kdl_escape(r#"a"b\c"#), r#"a\"b\\c"#);
    }

    #[test]
    fn extract_fail_detail_keeps_tail() {
        let log = "ok\nFAIL: one\nerror: two\nFAIL: three\n";
        assert_eq!(extract_fail_detail(log), "FAIL: one error: two FAIL: three");
    }
}
