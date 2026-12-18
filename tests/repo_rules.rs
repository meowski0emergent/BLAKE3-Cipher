//! Checks the repo rules from CLAUDE.md.

use std::path::Path;
use std::process::Command;

// Source tarballs and the published crate have no `.git`, nothing to check there.
fn has_git() -> bool {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(".git").exists()
}

// Rule 7: CLAUDE.md and README.md are the only documentation files.
#[test]
fn only_readme_and_claude_md_are_docs() {
    if !has_git() {
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tracked = Command::new("git")
        .arg("ls-files")
        .current_dir(root)
        .output()
        .unwrap();
    assert!(tracked.status.success());
    let allowed = ["README.md", "CLAUDE.md", ".claude/skills/ponytail/SKILL.md"];
    for file in String::from_utf8(tracked.stdout).unwrap().lines() {
        let extension = file.rsplit_once('.').map_or("", |(_, extension)| extension);
        let is_doc = extension.eq_ignore_ascii_case("md")
            || extension.eq_ignore_ascii_case("txt")
            || file.starts_with("docs/");
        assert!(
            !is_doc || allowed.contains(&file),
            "extra documentation file: {file}"
        );
    }
}

// Rule 6: no session links or Claude trailers in files or commit messages.
#[test]
fn no_claude_links_or_trailers() {
    if !has_git() {
        return;
    }
    let git = |args: &[&str]| {
        Command::new("git")
            .args(args)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .unwrap()
    };
    // Exit code 1 means that `git grep` found nothing.
    let files = git(&["grep", "-nE", "claude[.]ai/code/session_"]);
    assert_eq!(
        files.status.code(),
        Some(1),
        "session link in: {}",
        String::from_utf8_lossy(&files.stdout)
    );
    let log = git(&["log", "--format=%B"]);
    assert!(log.status.success());
    let messages = String::from_utf8(log.stdout).unwrap().to_ascii_lowercase();
    for trace in ["claude-session", "co-authored-by: claude", "claude.ai/"] {
        assert!(!messages.contains(trace), "commit message contains {trace}");
    }
}
