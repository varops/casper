//! Verify-on-stop (`verify_on_stop = on`): a turn that edited code files and
//! ran no test or build command after the last edit is asked, once, to
//! verify its work before it finishes.
//!
//! The loop watches the calls that ran: a successful `write_file`,
//! `edit_file` or `patch` on a code file marks the turn unverified; a
//! `bash` command that runs tests, a build, a type check or a linter clears
//! the mark (whatever its result: the model saw it). When the model then
//! answers without calling anything while the mark is set, the answer is
//! held and [`VERIFY_NUDGE`] goes in once; the turn ends with the answer to
//! it. The nudge is never sent twice in a turn and never when no tools are
//! offered.

#![forbid(unsafe_code)]

use crate::message::ToolCall;

/// Asked of the model when it is about to finish after editing code without
/// running anything that checks it.
pub const VERIFY_NUDGE: &str = "[Oscar: you changed code files in this turn but ran no test or \
build command after the last change. Before you finish, verify the change: run the project's \
tests or build (or the narrowest check that covers it) and fix what fails. If it cannot be \
verified here, say why in your final answer.]";

/// File extensions that count as code.
const CODE_EXTENSIONS: &[&str] = &[
    "rs", "py", "pyi", "js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts", "go", "c", "h", "cc",
    "cpp", "cxx", "hpp", "hh", "hxx", "m", "mm", "java", "kt", "kts", "scala", "swift", "rb",
    "php", "cs", "fs", "lua", "sh", "bash", "zsh", "zig", "ex", "exs", "erl", "hrl", "hs", "ml",
    "mli", "clj", "cljs", "dart", "vue", "svelte", "r", "jl", "nim", "pl", "pm", "sql", "proto",
    "groovy", "gradle", "cmake", "v", "sv", "vhd", "elm", "purs", "cr", "d",
];

/// Whether `path` names a code file (by its extension, or a build file
/// such as a Makefile or a Dockerfile).
pub fn is_code_path(path: &str) -> bool {
    let name = path
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        name.as_str(),
        "makefile" | "gnumakefile" | "dockerfile" | "justfile" | "rakefile" | "build"
    ) {
        return true;
    }
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => CODE_EXTENSIONS.contains(&ext),
        _ => false,
    }
}

/// The files a multi-file `patch` names.
fn patch_files(text: &str) -> Vec<&str> {
    text.lines()
        .filter_map(|l| {
            [
                "*** Add File:",
                "*** Update File:",
                "*** Delete File:",
                "*** Move to:",
                "+++ b/",
                "+++ ",
            ]
            .iter()
            .find_map(|h| l.strip_prefix(h))
        })
        .map(str::trim)
        .collect()
}

/// Whether `call` writes or edits a code file.
pub fn edits_code(call: &ToolCall) -> bool {
    let path = call.arguments.get("path").and_then(|v| v.as_str());
    match call.name.as_str() {
        "write_file" | "edit_file" => path.is_some_and(is_code_path),
        "patch" => {
            path.is_some_and(is_code_path)
                || call
                    .arguments
                    .get("patch")
                    .and_then(|v| v.as_str())
                    .is_some_and(|p| patch_files(p).into_iter().any(is_code_path))
        }
        _ => false,
    }
}

/// Commands that check code: tests, builds, type checks and linters, as
/// whole words (`cargo test`, `npm run build`, `pytest -q`, `make`).
const CHECKS: &[&[&str]] = &[
    &["cargo", "test"],
    &["cargo", "build"],
    &["cargo", "check"],
    &["cargo", "clippy"],
    &["cargo", "nextest"],
    &["cargo", "run"],
    &["pytest"],
    &["py.test"],
    &["unittest"],
    &["tox"],
    &["nox"],
    &["mypy"],
    &["pyright"],
    &["ruff"],
    &["flake8"],
    &["pylint"],
    &["go", "test"],
    &["go", "build"],
    &["go", "vet"],
    &["npm", "test"],
    &["npm", "run"],
    &["npm", "t"],
    &["pnpm", "test"],
    &["pnpm", "run"],
    &["pnpm", "build"],
    &["yarn", "test"],
    &["yarn", "run"],
    &["yarn", "build"],
    &["bun", "test"],
    &["bun", "run"],
    &["deno", "test"],
    &["deno", "check"],
    &["npx", "jest"],
    &["npx", "vitest"],
    &["npx", "tsc"],
    &["jest"],
    &["vitest"],
    &["mocha"],
    &["tsc"],
    &["eslint"],
    &["make"],
    &["ninja"],
    &["ctest"],
    &["cmake", "--build"],
    &["meson", "test"],
    &["meson", "compile"],
    &["mvn"],
    &["gradle"],
    &["./gradlew"],
    &["gradlew"],
    &["sbt"],
    &["dotnet", "test"],
    &["dotnet", "build"],
    &["swift", "test"],
    &["swift", "build"],
    &["xcodebuild"],
    &["rspec"],
    &["rake"],
    &["bundle", "exec"],
    &["mix", "test"],
    &["mix", "compile"],
    &["zig", "build"],
    &["zig", "test"],
    &["bazel", "test"],
    &["bazel", "build"],
    &["just"],
    &["phpunit"],
    &["composer", "test"],
    &["stack", "test"],
    &["cabal", "test"],
    &["cabal", "build"],
    &["dune", "test"],
    &["dune", "build"],
    &["luacheck"],
    &["busted"],
    &["shellcheck"],
    &["gcc"],
    &["clang"],
    &["g++"],
    &["clang++"],
    &["rustc"],
    &["javac"],
];

/// Whether a shell command runs tests, a build, a type check or a linter.
pub fn is_check_command(command: &str) -> bool {
    // Every simple command of the line (split at `&&`, `||`, `;`, `|` and
    // newlines), with leading variable assignments and wrappers skipped.
    command
        .split(['\n', ';', '|', '&', '(', ')'])
        .map(|part| {
            part.split_whitespace()
                .skip_while(|w| {
                    w.contains('=')
                        || matches!(
                            *w,
                            "time" | "env" | "sudo" | "nice" | "timeout" | "exec" | "command"
                        )
                        || w.parse::<f64>().is_ok()
                })
                .map(|w| w.trim_matches(['"', '\'']))
                .collect::<Vec<_>>()
        })
        .any(|words| {
            let first = words.first().map(|w| w.rsplit('/').next().unwrap_or(w));
            let Some(first) = first else {
                return false;
            };
            // `python -m pytest`, `python3 -m unittest`.
            if first.starts_with("python") && words.get(1) == Some(&"-m") {
                return words
                    .get(2)
                    .is_some_and(|m| matches!(*m, "pytest" | "unittest" | "mypy" | "tox"));
            }
            CHECKS.iter().any(|check| {
                let head = check[0].rsplit('/').next().unwrap_or(check[0]);
                (first == head || words[0] == check[0])
                    && check[1..]
                        .iter()
                        .enumerate()
                        .all(|(i, w)| words.get(i + 1) == Some(w))
            })
        })
}

/// Whether `call` checks code (a `bash` call running a check command).
pub fn checks_code(call: &ToolCall) -> bool {
    call.name == "bash"
        && call
            .arguments
            .get("command")
            .and_then(|v| v.as_str())
            .is_some_and(is_check_command)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(name: &str, args: serde_json::Value) -> ToolCall {
        ToolCall {
            id: "c".into(),
            name: name.into(),
            arguments: args,
        }
    }

    #[test]
    fn code_paths_are_told_apart_from_the_rest() {
        for code in [
            "src/lib.rs",
            "a/b.py",
            "x.tsx",
            "Makefile",
            "build/Dockerfile",
            "m.go",
        ] {
            assert!(is_code_path(code), "{code}");
        }
        for other in [
            "README.md",
            "notes.txt",
            "Cargo.lock",
            ".rs",
            "docs/x.json",
            "img.png",
        ] {
            assert!(!is_code_path(other), "{other}");
        }
    }

    #[test]
    fn edits_of_code_files_are_seen() {
        assert!(edits_code(&call("write_file", json!({"path": "src/a.rs"}))));
        assert!(edits_code(&call("edit_file", json!({"path": "app.py"}))));
        assert!(!edits_code(&call(
            "edit_file",
            json!({"path": "README.md"})
        )));
        assert!(!edits_code(&call("read_file", json!({"path": "src/a.rs"}))));
        let patch = "*** Begin Patch\n*** Update File: src/main.rs\n@@\n-a\n+b\n*** End Patch";
        assert!(edits_code(&call("patch", json!({"patch": patch}))));
        let docs = "*** Begin Patch\n*** Update File: docs/a.md\n*** End Patch";
        assert!(!edits_code(&call("patch", json!({"patch": docs}))));
    }

    #[test]
    fn test_and_build_commands_are_recognised() {
        for cmd in [
            "cargo test",
            "cargo test -p oscar-core --lib",
            "cd crates && cargo clippy --all-targets",
            "RUST_LOG=debug cargo nextest run",
            "python -m pytest tests/",
            "pytest -q",
            "npm run build",
            "npm test",
            "go test ./...",
            "make -j4",
            "timeout 600 cargo build --release",
            "./gradlew test",
            "tsc --noEmit",
            "/usr/bin/make check",
        ] {
            assert!(is_check_command(cmd), "{cmd}");
        }
        for cmd in [
            "ls -la",
            "git status",
            "cat Makefile",
            "echo cargo test",
            "grep -r test src",
            "rm -rf target",
            "python script.py",
        ] {
            assert!(!is_check_command(cmd), "{cmd}");
        }
        assert!(checks_code(&call("bash", json!({"command": "cargo test"}))));
        assert!(!checks_code(&call(
            "read_file",
            json!({"command": "cargo test"})
        )));
    }
}
