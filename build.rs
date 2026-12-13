use std::process::Command;

const RELEASE_SOURCE_COMMIT: &str = "GENSYE_RELEASE_SOURCE_COMMIT";

fn main() {
    println!("cargo:rerun-if-env-changed=GENSYE_RELEASE_ID");
    println!("cargo:rerun-if-env-changed={RELEASE_SOURCE_COMMIT}");
    // Linked worktrees have a .git FILE. Watching nonexistent .git/HEAD or
    // .git/index makes Cargo rebuild this entire node on every invocation.
    // Watch the actual worktree metadata and current branch instead.
    for name in ["HEAD", "index", "packed-refs"] {
        watch_git_path(name);
    }
    if let Some(reference) = git(["symbolic-ref", "-q", "HEAD"]) {
        watch_git_path(&reference);
    }

    let commit = git(["rev-parse", "HEAD"]).unwrap_or_else(|| "unknown".to_owned());
    // Release identity describes the committed source that Cargo compiles.
    // Preserved untracked operator evidence is outside that source identity
    // and must not force an otherwise exact HEAD build to claim it is dirty.
    let dirty = git(["status", "--porcelain", "--untracked-files=no"])
        .map(|status| if status.is_empty() { "clean" } else { "dirty" })
        .unwrap_or("unknown")
        .to_owned();
    if let Some(expected) = std::env::var_os(RELEASE_SOURCE_COMMIT) {
        assert!(
            expected.as_os_str() == std::ffi::OsStr::new(&commit)
                && commit != "unknown"
                && dirty == "clean",
            "release build requires the expected clean Git commit"
        );
    }
    let release_id = std::env::var("GENSYE_RELEASE_ID").unwrap_or_else(|_| "local".to_owned());
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_owned());
    let rustc = std::env::var("RUSTC")
        .ok()
        .and_then(|rustc| command([rustc.as_str(), "--version", "--verbose"]))
        .map(|value| {
            // Public runtime metadata identifies the compiler, not the build host.
            let mut lines = value.lines();
            let first = lines.next().unwrap_or("unknown");
            std::iter::once(first)
                .chain(lines.filter(|line| {
                    ["release:", "commit-hash:", "commit-date:", "LLVM version:"]
                        .iter()
                        .any(|prefix| line.starts_with(*prefix))
                }))
                .collect::<Vec<_>>()
                .join("; ")
        })
        .unwrap_or_else(|| "unknown".to_owned());

    println!("cargo:rustc-env=GENSYE_BUILD_COMMIT={commit}");
    println!("cargo:rustc-env=GENSYE_BUILD_DIRTY={dirty}");
    println!("cargo:rustc-env=GENSYE_RELEASE_ID={release_id}");
    println!("cargo:rustc-env=GENSYE_BUILD_TARGET={target}");
    println!("cargo:rustc-env=GENSYE_RUSTC_VERBOSE={rustc}");
}

fn watch_git_path(name: &str) {
    if let Some(path) = git(["rev-parse", "--git-path", name]) {
        // A packed-only branch or absent packed-refs file must not introduce
        // another permanently missing rerun input.
        if std::path::Path::new(&path).exists() {
            println!("cargo:rerun-if-changed={path}");
        }
    }
}

fn git<const N: usize>(args: [&str; N]) -> Option<String> {
    command(std::iter::once("git").chain(args))
}

fn command<'a>(args: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let mut args = args.into_iter();
    let program = args.next()?;
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}
