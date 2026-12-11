#![cfg(unix)]
//! Converted TypeScript examples run by `tear test` as a user runs them: a planted bug is found,
//! shrunk and replayed, and the fixed app passes.

mod support;

use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use support::tear_bin;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

/// The module a line imports from, read from its quoted specifier.
///
/// Only lines that name one (`from "..."`, `import("...")`, `require("...")`, a side-effect
/// `import "..."`) match, so a comment or a test name that mentions a package is not an import.
fn imported_specifier(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let quote = bytes[i];
        if quote == b'"' || quote == b'\'' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != quote {
                end += 1;
            }
            if end == bytes.len() {
                return None;
            }
            let spec = &line[start..end];
            if spec.starts_with('@') {
                let prefix = line[..i].trim_end();
                if prefix.ends_with("from")
                    || prefix.ends_with("import")
                    || prefix.ends_with("require(")
                    || prefix.contains("import(")
                    || prefix.contains("require(")
                {
                    return Some(spec);
                }
            }
            i = end + 1;
            continue;
        }
        i += 1;
    }
    None
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if matches!(
                name.as_ref(),
                "node_modules" | "dist" | "target" | ".git" | ".tear-failures"
            ) {
                continue;
            }
            collect_files(&path, out);
        } else if matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("ts" | "tsx" | "js" | "mjs" | "cjs" | "md" | "mdx")
        ) {
            out.push(path);
        }
    }
}

/// The keys of a package's `exports`, for checking a specifier is one the package publishes.
fn export_keys(pkg: &Path) -> BTreeSet<String> {
    let pkg: Value = serde_json::from_str(&fs::read_to_string(pkg).unwrap()).unwrap();
    pkg["exports"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect()
}

/// The `name` of a package.
fn package_name(pkg: &Path) -> String {
    let pkg: Value = serde_json::from_str(&fs::read_to_string(pkg).unwrap()).unwrap();
    pkg["name"].as_str().unwrap().to_owned()
}

/// Every example and every page of the book imports the package a user installs from npm,
/// `@anomaly/tear`, never the repository's internal `@tear/*` workspace names, and every
/// `@anomaly/tear/*` subpath it names is one `@anomaly/tear` (or an adapter package) publishes.
/// The private `npm/tear-local` alias serves the same subpaths from this checkout's sources.
#[test]
fn examples_and_the_book_import_only_published_package_names() {
    let root = repo();
    let mut files = Vec::new();
    collect_files(&root.join("examples"), &mut files);
    collect_files(&root.join("web/book/src"), &mut files);

    let published = export_keys(&root.join("npm/tear/package.json"));
    let alias = export_keys(&root.join("npm/tear-local/package.json"));
    let adapters: BTreeSet<String> = ["hosts/browser", "hosts/cloudflare"]
        .iter()
        .map(|p| package_name(&root.join(p).join("package.json")))
        .collect();

    let mut errors = Vec::new();
    for file in &files {
        let text = fs::read_to_string(file).unwrap();
        for (index, line) in text.lines().enumerate() {
            let Some(spec) = imported_specifier(line) else {
                continue;
            };
            let at = format!(
                "{}:{}",
                file.strip_prefix(&root).unwrap().display(),
                index + 1
            );
            if spec.starts_with("@tear/") || spec == "@tear" {
                errors.push(format!(
                    "{at}: imports internal \"{spec}\", not a name @anomaly/tear publishes"
                ));
                continue;
            }
            let key = if spec == "@anomaly/tear" {
                Some(".".to_owned())
            } else {
                spec.strip_prefix("@anomaly/tear/")
                    .map(|sub| format!("./{sub}"))
            };
            let Some(key) = key else {
                if !adapters.contains(spec) && spec.starts_with("@anomaly/tear") {
                    errors.push(format!(
                        "{at}: imports \"{spec}\", which is not a published package name"
                    ));
                }
                continue;
            };
            if !published.contains(&key) {
                errors.push(format!(
                    "{at}: \"{spec}\" is not an export of @anomaly/tear (no \"{key}\")"
                ));
            }
            if !alias.contains(&key) {
                errors.push(format!(
                    "{at}: \"{spec}\" is not served by npm/tear-local (no \"{key}\")"
                ));
            }
        }
    }
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

/// `tear --json test <file> <args...>` from the repository root.
fn tear_test(file: &str, args: &[&str]) -> (i32, Value) {
    let out = Command::new(tear_bin())
        .arg("--json")
        .arg("test")
        .arg(repo().join(file))
        .args(args)
        .current_dir(repo())
        .output()
        .unwrap();
    parse(&out)
}

fn parse(out: &Output) -> (i32, Value) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "{e}: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap_or(-1), json)
}

fn operator(report: &Value) -> &str {
    report["failure"]["origin"]["operator"]
        .as_str()
        .unwrap_or("")
}

fn token(report: &Value) -> String {
    report["failure"]["replayToken"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn step_name(step: &Value) -> String {
    if let Some(name) = step.as_str() {
        return name.to_owned();
    }
    if step.get("round").is_some() {
        return step.to_string();
    }
    for key in ["op", "kind", "type"] {
        if let Some(name) = step[key].as_str() {
            return name.to_owned();
        }
    }
    if let Some(op) = step["cache"]["op"].as_str() {
        return op.to_owned();
    }
    if let Some(kind) = step["env"]["kind"].as_str() {
        return kind.to_owned();
    }
    let object = step.as_object();
    if let Some((key, inner)) =
        object.and_then(|o| (o.len() == 1).then(|| o.iter().next()).flatten())
    {
        let inner = &inner.clone();
        if inner.get("op").is_some() || inner.get("kind").is_some() || inner.get("type").is_some() {
            return step_name(inner);
        }
        return key.clone();
    }
    object
        .and_then(|o| o.keys().next().cloned())
        .unwrap_or_default()
}

fn steps(report: &Value) -> Vec<String> {
    report["failure"]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| step_name(&s["step"]))
        .collect()
}

/// Replays the failure with the bug flags it was found with: the same identity, reproduced.
fn assert_replays(file: &str, bug_args: &[&str], report: &Value) {
    let token = token(report);
    let mut args = bug_args.to_vec();
    args.extend(["--replay", &token]);
    let (code, replayed) = tear_test(file, &args);
    assert_eq!(code, 1, "the replay passed: {replayed}");
    assert_eq!(replayed["reproducedFailure"], true, "{replayed}");
    assert_eq!(
        replayed["failure"]["origin"], report["failure"]["origin"],
        "{replayed}"
    );
    assert_eq!(
        replayed["failure"]["steps"], report["failure"]["steps"],
        "{replayed}"
    );
}

const RETRYER: &str = "examples/query-cache-ts/retryer.tear.ts";
const GC: &str = "examples/query-cache-ts/gc.tear.ts";

#[test]
fn query_cache_same_tick_cancel_is_a_round_and_the_fixed_app_passes() {
    let (code, rep) = tear_test(RETRYER, &["--runs", "20"]);
    assert_eq!(code, 0, "one call at a time, the bug never shows: {rep}");
    assert_eq!(rep["passed"], 20, "{rep}");

    let (code, rep) = tear_test(RETRYER, &["--runs", "100", "--plant-bug"]);
    assert_eq!(code, 1, "{rep}");
    assert_eq!(operator(&rep), "assert:fetch-settles", "{rep}");
    assert_eq!(rep["failure"]["kind"]["phase"], "check", "{rep}");
    assert_eq!(
        rep["failure"]["steps"][0]["step"],
        serde_json::json!({ "round": [{ "cache": { "op": "Cancel" } }, { "cache": { "op": "Fetch" } }] }),
        "{rep}"
    );
    assert_eq!(
        rep["failure"]["steps"].as_array().unwrap().len(),
        1,
        "{rep}"
    );
    assert_replays(RETRYER, &["--plant-bug"], &rep);
    let token = token(&rep);
    let (code, fixed) = tear_test(RETRYER, &["--replay", &token]);
    assert_eq!(code, 0, "the fixed cache passes the same actions: {fixed}");
    assert_eq!(fixed["reproducedFailure"], false, "{fixed}");
}

#[test]
fn query_cache_stale_timer_is_found_on_the_virtual_clock_and_replays_quickly() {
    let (code, rep) = tear_test(GC, &["--seed", "9", "--runs", "200", "--plant-bug"]);
    assert_eq!(code, 1, "{rep}");
    assert_eq!(operator(&rep), "assert:observers-agree", "{rep}");
    assert_eq!(rep["failure"]["kind"]["phase"], "check", "{rep}");
    let witness = steps(&rep);
    assert_eq!(
        witness,
        ["Unsubscribe", "Fetch", "Subscribe", "advance"],
        "{rep}"
    );
    assert_eq!(
        rep["failure"]["steps"][3]["step"],
        serde_json::json!({ "env": { "kind": "advance", "by": { "ms": 300_000 } } }),
        "{rep}"
    );
    assert_eq!(
        rep["failure"]["steps"].as_array().unwrap().len(),
        4,
        "{rep}"
    );
    assert_replays(GC, &["--plant-bug"], &rep);
    let token = token(&rep);
    let (code, replayed) = tear_test(GC, &["--plant-bug", "--replay", &token]);
    assert_eq!(code, 1, "{replayed}");
    assert_eq!(
        replayed["totalSteps"].as_u64().unwrap(),
        4,
        "five minutes of the app's time replay in a few milliseconds: {replayed}"
    );
    let (code, fixed) = tear_test(GC, &["--seed", "9", "--runs", "200"]);
    assert_eq!(code, 0, "the fixed cache passes: {fixed}");
}

#[test]
fn rare_path_ts_finds_its_bug_shrinks_it_and_replays() {
    let file = "examples/rare-path-ts/rare-path.tear.ts";
    let (code, rep) = tear_test(file, &["--seed", "3", "--runs", "300", "--plant-bug"]);
    assert_eq!(code, 1, "{rep}");
    assert_eq!(operator(&rep), "assert:reply@/committed", "{rep}");
    assert_eq!(rep["failure"]["kind"]["phase"], "reply", "{rep}");
    assert_eq!(rep["failure"]["kind"]["name"], "reply", "{rep}");
    let witness = steps(&rep);
    assert_eq!(
        witness,
        ["Begin", "Chunk", "Commit", "Begin", "Chunk", "Abort"],
        "{rep}"
    );
    assert_eq!(rep["failure"]["unshrunkSteps"], 22, "{rep}");
    assert_replays(file, &["--plant-bug"], &rep);
    let (code, fixed) = tear_test(file, &["--seed", "3", "--runs", "300"]);
    assert_eq!(code, 0, "the fixed store passes: {fixed}");
    assert_eq!(fixed["passed"], 300, "{fixed}");
}

#[test]
fn rare_path_ts_triaged_known_bug_is_masked_and_runs_under_masks_run() {
    let file = "examples/rare-path-ts/rare-path-triaged.tear.ts";
    let (code, rep) = tear_test(file, &["--seed", "3", "--runs", "300", "--plant-bug"]);
    assert_eq!(code, 0, "a masked known bug ends the trial cleanly: {rep}");
    assert!(
        rep["maskedBugs"]["abort_drops_commit"].as_u64().unwrap() > 0,
        "{rep}"
    );

    let (code, run) = tear_test(
        file,
        &[
            "--seed",
            "3",
            "--runs",
            "300",
            "--plant-bug",
            "--masks",
            "run",
        ],
    );
    assert_eq!(code, 1, "{run}");
    assert_eq!(operator(&run), "known-bug:abort_drops_commit", "{run}");
    assert_eq!(run["failure"]["kind"]["kind"], "knownBug", "{run}");
    assert_replays(file, &["--plant-bug", "--masks", "run"], &run);
}

#[test]
fn fiber_race_finds_the_lost_update_under_random_schedules() {
    let file = "examples/fiber-race/host/wallet.tear.ts";
    let bug = ["--bug-name", "lost-update"];
    let (code, rep) = tear_test(
        file,
        &[
            "--runs",
            "40",
            "--max-steps",
            "6",
            "--seed",
            "1",
            "--bug-name",
            "lost-update",
            "--schedule",
            "random",
        ],
    );
    assert_eq!(code, 1, "{rep}");
    assert_eq!(operator(&rep), "assert:reply@/balance", "{rep}");
    assert_eq!(rep["failure"]["kind"]["phase"], "reply", "{rep}");
    let witness = steps(&rep);
    assert_eq!(witness, ["Deposit", "Purchase"], "{rep}");
    assert_eq!(
        rep["failure"]["steps"][0]["step"],
        serde_json::json!({ "Deposit": { "amount": 10 } }),
        "{rep}"
    );
    assert_eq!(
        rep["failure"]["steps"][1]["step"],
        serde_json::json!({ "Purchase": { "price": 1 } }),
        "{rep}"
    );
    assert_eq!(rep["failure"]["unshrunkSteps"], 5, "{rep}");
    assert_replays(file, &bug, &rep);
    let (code, fixed) = tear_test(
        file,
        &[
            "--fixed",
            "--schedule",
            "random",
            "--runs",
            "40",
            "--max-steps",
            "6",
            "--seed",
            "1",
        ],
    );
    assert_eq!(code, 0, "the fixed wallet passes: {fixed}");
}

#[test]
fn retry_backoff_finds_an_interrupt_inside_the_backoff() {
    let file = "examples/retry-backoff/ts/retry.tear.ts";
    let (code, rep) = tear_test(file, &["--plant-bug", "--runs", "40", "--seed", "3"]);
    assert_eq!(code, 1, "{rep}");
    assert_eq!(operator(&rep), "assert:transcript@/finished/0", "{rep}");
    assert_eq!(rep["failure"]["kind"]["phase"], "reply", "{rep}");
    let witness = steps(&rep);
    assert_eq!(witness, ["Send", "llm", "Interrupt", "Read"], "{rep}");
    assert_eq!(
        rep["failure"]["steps"][3]["reply"]["busy"],
        serde_json::Value::Bool(false),
        "the Read that failed carries the host's reply: {rep}"
    );
    assert_eq!(rep["failure"]["unshrunkSteps"], 8, "{rep}");
    assert_replays(file, &["--plant-bug"], &rep);
    let (code, fixed) = tear_test(file, &["--fixed", "--runs", "40", "--seed", "3"]);
    assert_eq!(code, 0, "the fixed app passes: {fixed}");
}

#[test]
fn replica_push_replays_its_bug() {
    let file = "examples/replica-push-ts/replica.tear.ts";
    let (code, rep) = tear_test(
        file,
        &["--plant-bug", "--schedule", "random", "--runs", "300"],
    );
    assert_eq!(code, 1, "{rep}");
    assert_eq!(operator(&rep), "assert:replica@/value", "{rep}");
    assert_eq!(rep["failure"]["kind"]["phase"], "check", "{rep}");
    assert_eq!(steps(&rep), ["hold", "write", "write", "release"], "{rep}");
    assert_eq!(rep["failure"]["unshrunkSteps"], 6, "{rep}");
    assert_replays(file, &["--plant-bug"], &rep);
    let (code, fixed) = tear_test(file, &["--schedule", "random", "--runs", "100"]);
    assert_eq!(code, 0, "the fixed store passes: {fixed}");
}

/// The bank needs MySQL; without TEAR_MYSQL_URL the test says so and passes.
#[test]
fn db_gates_ts_finds_the_double_spend_and_replays() {
    if std::env::var("TEAR_MYSQL_URL").map_or(true, |url| url.is_empty()) {
        eprintln!(
            "skipping db_gates_ts_finds_the_double_spend_and_replays: TEAR_MYSQL_URL is not set"
        );
        return;
    }
    let file = "examples/db-gates-ts/bank.tear.ts";

    // With the default order the gates run one transaction to its COMMIT before the other
    // reads, so the same account is only spent once and the planted bug stays hidden.
    let (code, rep) = tear_test(file, &["--plant-bug", "--runs", "50"]);
    assert_eq!(code, 0, "the default statement order hides it: {rep}");
    assert_eq!(rep["passed"], 50, "{rep}");

    let (code, rep) = tear_test(
        file,
        &["--plant-bug", "--schedule", "random", "--runs", "100"],
    );
    assert_eq!(code, 1, "{rep}");
    assert_eq!(operator(&rep), "assert:no-overdraft", "{rep}");
    assert_eq!(rep["failure"]["kind"]["phase"], "check", "{rep}");
    let steps = rep["failure"]["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 1, "shrunk to one concurrent step: {rep}");
    let round = steps[0]["step"]["round"].as_array().unwrap();
    assert_eq!(round.len(), 2, "{rep}");
    assert!(
        round
            .iter()
            .all(|action| action["bank"]["op"].as_str() == Some("withdraw")),
        "{rep}"
    );
    assert_replays(file, &["--plant-bug"], &rep);

    let (code, fixed) = tear_test(file, &["--fixed", "--schedule", "random", "--runs", "100"]);
    assert_eq!(code, 0, "the fixed bank never overdraws: {fixed}");
    assert_eq!(fixed["passed"], 100, "{fixed}");
}

/// The bank through tear's MySQL proxy needs an owned mysqld; without TEAR_MYSQLD the test says so
/// and passes.
#[test]
fn mysql_host_ts_finds_the_double_spend_and_replays() {
    if std::env::var("TEAR_MYSQLD").map_or(true, |path| path.is_empty()) {
        eprintln!(
            "skipping mysql_host_ts_finds_the_double_spend_and_replays: TEAR_MYSQLD is not set"
        );
        return;
    }
    let file = "examples/mysql-host-ts/bank.tear.ts";

    // With the default order the gates run one transaction to its COMMIT before the other
    // reads, so the same account is only spent once and the planted bug stays hidden.
    let (code, rep) = tear_test(file, &["--plant-bug", "--runs", "50"]);
    assert_eq!(code, 0, "the default statement order hides it: {rep}");
    assert_eq!(rep["passed"], 50, "{rep}");

    let (code, rep) = tear_test(
        file,
        &["--plant-bug", "--schedule", "random", "--runs", "100"],
    );
    assert_eq!(code, 1, "{rep}");
    assert_eq!(operator(&rep), "assert:no-overdraft", "{rep}");
    assert_eq!(rep["failure"]["kind"]["phase"], "check", "{rep}");
    let steps = rep["failure"]["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 1, "shrunk to one concurrent step: {rep}");
    let round = steps[0]["step"]["round"].as_array().unwrap();
    assert_eq!(round.len(), 2, "{rep}");
    assert!(
        round
            .iter()
            .all(|action| action["bank"]["op"].as_str() == Some("withdraw")),
        "{rep}"
    );
    assert_replays(file, &["--plant-bug"], &rep);

    let (code, fixed) = tear_test(file, &["--fixed", "--schedule", "random", "--runs", "100"]);
    assert_eq!(code, 0, "the fixed bank never overdraws: {fixed}");
    assert_eq!(fixed["passed"], 100, "{fixed}");
}

/// The bank through tear's PostgreSQL proxy needs either an owned postgres binary (TEAR_POSTGRES)
/// or an existing PostgreSQL server (TEAR_POSTGRES_URL); without either the test says so and passes.
#[test]
fn postgres_host_ts_finds_the_double_spend_and_replays() {
    let has_url = std::env::var("TEAR_POSTGRES_URL").is_ok_and(|u| !u.is_empty());
    let has_bin = std::env::var("TEAR_POSTGRES").is_ok_and(|p| !p.is_empty());
    if !has_url && !has_bin {
        eprintln!(
            "skipping postgres_host_ts_finds_the_double_spend_and_replays: neither TEAR_POSTGRES_URL nor TEAR_POSTGRES is set"
        );
        return;
    }
    let file = "examples/postgres-host-ts/bank.tear.ts";

    let (code, rep) = tear_test(file, &["--plant-bug", "--runs", "30"]);
    assert_eq!(code, 0, "the default statement order hides it: {rep}");
    assert_eq!(rep["passed"], 30, "{rep}");

    let (code, rep) = tear_test(
        file,
        &["--plant-bug", "--schedule", "random", "--runs", "100"],
    );
    assert_eq!(code, 1, "{rep}");
    assert_eq!(operator(&rep), "assert:no-overdraft", "{rep}");
    assert_eq!(rep["failure"]["kind"]["phase"], "check", "{rep}");
    let steps = rep["failure"]["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 1, "shrunk to one concurrent step: {rep}");
    let round = steps[0]["step"]["round"].as_array().unwrap();
    assert_eq!(round.len(), 2, "{rep}");
    assert!(
        round
            .iter()
            .all(|action| action["bank"]["op"].as_str() == Some("withdraw")),
        "{rep}"
    );
    assert_replays(file, &["--plant-bug"], &rep);

    let (code, fixed) = tear_test(file, &["--fixed", "--schedule", "random", "--runs", "50"]);
    assert_eq!(code, 0, "the fixed bank never overdraws: {fixed}");
    assert_eq!(fixed["passed"], 50, "{fixed}");
}

#[test]
fn the_ledger_in_typescript_finds_a_lost_update_in_a_round() {
    let file = "examples/ledger/hosts/typescript/ledger.tear.ts";
    let bug = ["--bug-name", "race"];
    let (code, rep) = tear_test(file, &["--bug-name", "race", "--runs", "100"]);
    assert_eq!(code, 1, "{rep}");
    assert_eq!(operator(&rep), "assert:balance-agrees", "{rep}");
    assert_eq!(rep["failure"]["kind"]["phase"], "check", "{rep}");
    let steps = rep["failure"]["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 1, "shrunk to one round: {rep}");
    assert_eq!(
        steps[0]["step"],
        serde_json::json!({ "round": [{ "Deposit": { "n": 1 } }, { "Deposit": { "n": 1 } }] }),
        "{rep}"
    );
    assert_replays(file, &bug, &rep);
    let (code, fixed) = tear_test(file, &["--runs", "50"]);
    assert_eq!(code, 0, "the fixed ledger passes: {fixed}");
}
