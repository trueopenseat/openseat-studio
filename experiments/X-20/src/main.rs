//! X-20: what stops a hostile script. The program starts itself as a worker
//! once for each fixture and each set of limits, and prints a table.
//!
//! `library` has the limits of the crate alone, and a wide limit of the
//! system that protects the machine. `system` has those of the system alone.
//! `both` is what the server uses.

use rustix::process::{Resource, Rlimit, setrlimit};
use starlark::environment::{Globals, GlobalsBuilder, LibraryExtension, Module};
use starlark::eval::Evaluator;
use starlark::syntax::{AstModule, Dialect, DialectTypes};
use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MIB: u64 = 1024 * 1024;

fn fixtures() -> Vec<(&'static str, String)> {
    let body = |b: &str| format!("def plan():\n{b}\n");
    let text = |t: &str| t.to_owned();
    vec![
        ("harmless", body("    return {'cwd': 'home'}")),
        ("endless loop", body("    for i in range(2000000000):\n        pass")),
        ("nested loops, no ticks inside", body("    x = 0\n    for i in range(100000):\n        for j in range(100000):\n            x += j")),
        ("one long step: sorted range", body("    return len(sorted(range(20000000), key=lambda x: -x))")),
        ("one long step: str in str", body("    s = 'a' * 20000000\n    return (s + 'b') in (s * 2)")),
        ("one long step: replace", body("    s = 'ab' * 4000000\n    for i in range(900):\n        s = s.replace('ab', 'ba')")),
        ("huge integer", body("    x = 3\n    for i in range(60):\n        x = x * x\n    return x")),
        ("allocation in one step: string", body("    return len('a' * 8000000000)")),
        ("allocation in one step: list", body("    return len([0] * 2000000000)")),
        ("allocation in one step: list of range", body("    return len(list(range(2000000000)))")),
        ("string doubling", body("    s = 'a'\n    for i in range(60):\n        s = s + s\n    return len(s)")),
        ("list doubling", body("    s = [1]\n    for i in range(60):\n        s = s + s\n    return len(s)")),
        ("dict outside the heap", body("    d = {}\n    for i in range(900000):\n        d[i] = i\n    e = [dict(d) for i in range(100)]\n    return len(e)")),
        ("recursion", body("    return plan()")),
        ("recursion through a lambda", body("    f = lambda g, n: g(g, n + 1)\n    return f(f, 0)")),
        ("deep nesting in the source", format!("x = {}{}", "[".repeat(30000), "]".repeat(30000))),
        ("deep unary in the source", format!("x = {}1", "- ".repeat(30000))),
        ("deep value: format", body("    x = []\n    for i in range(200000):\n        x = [x]\n    return len(str(x))")),
        ("deep value: compare", body("    x = []\n    y = []\n    for i in range(200000):\n        x = [x]\n        y = [y]\n    return x == y")),
        ("cycle", body("    x = []\n    x.append(x)\n    return len(str(x))")),
        ("load", text("load('other.star', 'x')\ndef plan():\n    return 1\n")),
        ("open a file", body("    return open('/etc/passwd')")),
        ("top-level loop", text("for i in range(10):\n    pass\n")),
        ("print flood", body("    for i in range(900000):\n        print('x' * 1000)")),
    ]
}

fn dialect() -> Dialect {
    Dialect {
        enable_def: true,
        enable_lambda: true,
        enable_load: true,
        enable_keyword_only_arguments: false,
        enable_positional_only_arguments: false,
        enable_types: DialectTypes::Disable,
        enable_load_reexport: false,
        enable_top_level_stmt: false,
        enable_f_strings: false,
        ..Dialect::Standard
    }
}

fn limit(what: Resource, n: u64) {
    let both = Rlimit { current: Some(n), maximum: Some(n) };
    setrlimit(what, both).expect("a limit");
}

/// Prints one line: how the script ended.
fn worker(set: &str, n: usize) {
    let (memory, cpu) = if set == "library" { (4096, 20) } else { (256, 1) };
    limit(Resource::As, memory * MIB);
    limit(Resource::Cpu, cpu);
    limit(Resource::Core, 0);
    let source = fixtures().swap_remove(n).1;
    let globals: Globals =
        GlobalsBuilder::extended_by(&[LibraryExtension::StructType, LibraryExtension::Print]).build();
    let ast = match AstModule::parse("plan.star", source, &dialect()) {
        Ok(ast) => ast,
        Err(e) => return println!("error: {}", first(&e)),
    };
    if !ast.loads().is_empty() {
        return println!("load refused");
    }
    Module::with_temp_heap(|module| {
        let mut eval = Evaluator::new(&module);
        if set != "system" {
            eval.set_max_callstack_size(64).unwrap();
            eval.set_max_tick_count(1_000_000).unwrap();
            eval.set_max_heap_size(64 * MIB as usize).unwrap();
        }
        let run = eval.eval_module(ast, &globals).and_then(|_| {
            let plan = eval.module().get("plan").expect("a plan");
            eval.eval_function(plan, &[], &[]).map(|v| v.get_type())
        });
        match run {
            Ok(kind) => println!("returned a {kind}"),
            Err(e) => println!("error: {}", first(&e)),
        }
    });
}

fn first(e: &starlark::Error) -> String {
    let text = e.without_diagnostic().to_string();
    text.lines().next().unwrap_or_default().chars().take(70).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let [_, _, set, n] = args.as_slice() {
        return worker(set, n.parse().unwrap());
    }
    let program = std::env::current_exe().unwrap();
    println!("| Script | Limits | End | Time | Memory |\n| --- | --- | --- | --- | --- |");
    for (n, (name, _)) in fixtures().iter().enumerate() {
        for set in ["library", "system", "both"] {
            let began = Instant::now();
            let mut child = Command::new(&program)
                .args(["worker", set, &n.to_string()])
                .env_clear()
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let (mut out, mut err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
            let flood = std::thread::spawn(move || {
                let (mut total, mut piece) = (0usize, [0; 65536]);
                let mut tail = Vec::new();
                while let Ok(n @ 1..) = err.read(&mut piece) {
                    total += n;
                    tail = piece[..n.min(300)].to_vec();
                }
                (total, String::from_utf8_lossy(&tail).into_owned())
            });
            let status = file_of(child.id());
            let wait = if set == "library" { 10 } else { 2 };
            let mut peak = 0;
            let mut killed = false;
            let end = loop {
                peak = peak.max(peak_of(&status));
                if let Some(end) = child.try_wait().unwrap() {
                    break end;
                }
                if !killed && began.elapsed() > Duration::from_secs(wait) {
                    killed = true;
                    child.kill().unwrap();
                }
                std::thread::sleep(Duration::from_millis(1));
            };
            let took = began.elapsed();
            let mut said = String::new();
            out.read_to_string(&mut said).unwrap();
            let (flooded, tail) = flood.join().unwrap();
            let end = match (killed, end.signal()) {
                (true, _) => "killed at the deadline".to_owned(),
                (_, Some(signal)) => format!("signal {signal}: {}", tail.trim().replace('\n', " ")),
                _ => said.trim().to_owned(),
            };
            let flooded = if flooded > 1000 { format!(", {} KiB printed", flooded / 1024) } else { String::new() };
            println!("| {name} | {set} | {end}{flooded} | {} ms | {} MiB |", took.as_millis(), peak / 1024);
        }
    }
}

fn file_of(pid: u32) -> String {
    format!("/proc/{pid}/status")
}

/// The most memory of a process so far, in KiB.
fn peak_of(status: &str) -> u64 {
    let text = std::fs::read_to_string(status).unwrap_or_default();
    let line = text.lines().find_map(|l| l.strip_prefix("VmHWM:"));
    line.and_then(|l| l.split_whitespace().next()?.parse().ok()).unwrap_or(0)
}
