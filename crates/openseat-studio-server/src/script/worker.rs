//! The worker: it limits itself, reads one task, runs `plan(ctx)` once and
//! writes one answer. The language has no way to a file, the network or
//! another program (INV-EXTN-01).

use super::{Answer, MAX_DEPTH, MAX_RESULT, MAX_SOURCE, Refusal, Task};
use openseat_studio_types::frame;
use openseat_studio_types::scripted::Context;
use rustix::process::{Resource, Rlimit, setrlimit};
use serde_json::{Map, Value as Json};
use starlark::environment::{Globals, GlobalsBuilder, LibraryExtension, Module};
use starlark::eval::Evaluator;
use starlark::syntax::{AstModule, Dialect, DialectTypes};
use starlark::values::dict::DictRef;
use starlark::values::function::FUNCTION_TYPE;
use starlark::values::list::ListRef;
use starlark::values::structs::AllocStruct;
use starlark::values::{Heap, UnpackValue, Value};
use starlark::{Error, ErrorKind, PrintHandler};
use std::io::{Read, Write};
use std::process::ExitCode;

const MIB: u64 = 1024 * 1024;
/// The limits of the engine (XTND-04).
const TICKS: u64 = 1_000_000;
const HEAP: usize = 64 * MIB as usize;
const CALLS: usize = 64;
/// How much a script can print before the rest is dropped here already.
const MAX_PRINT: usize = 128 * 1024;
/// The longest reason for the log.
const MAX_WHAT: usize = 500;

/// Runs as the worker. Everything it writes to the standard output is one
/// frame.
#[must_use]
pub fn run() -> ExitCode {
    if let Err(error) = limits() {
        eprintln!("the limits of a script could not be set: {error}");
        return ExitCode::FAILURE;
    }
    let mut input = Vec::new();
    let most = frame::MAX_BODY as u64 + 4;
    if std::io::stdin().take(most).read_to_end(&mut input).is_err() {
        return ExitCode::FAILURE;
    }
    let task = match frame::split(&input) {
        Ok(Some((body, []))) => frame::decode::<Task>(body),
        _ => return ExitCode::FAILURE,
    };
    let Ok(Task { source, ctx }) = task else {
        return ExitCode::FAILURE;
    };
    let answer = plan(source, &ctx).unwrap_or_else(|(why, what)| Answer::Refused {
        why,
        what: what.chars().take(MAX_WHAT).collect(),
    });
    let written =
        frame::encode(&answer).is_ok_and(|bytes| std::io::stdout().write_all(&bytes).is_ok());
    if written {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The limits of the system, which are the ones that hold. They are set
/// before a byte of the script is read.
fn limits() -> rustix::io::Result<()> {
    let set = |what, soft, hard| {
        let limit = Rlimit {
            current: Some(soft),
            maximum: Some(hard),
        };
        setrlimit(what, limit)
    };
    set(Resource::As, 256 * MIB, 256 * MIB)?;
    // Apart, so that the signal tells this limit from a kill.
    set(Resource::Cpu, 1, 2)?;
    set(Resource::Core, 0, 0)?;
    set(Resource::Fsize, 0, 0)?;
    // No descriptor and no process beside those that are there.
    set(Resource::Nofile, 3, 3)?;
    set(Resource::Nproc, 0, 0)
}

type Refused = (Refusal, String);

/// Everything that a script may write is said here and nothing taken from the
/// engine. A `load` is read, so that it can be refused by its own name.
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

fn plan(source: String, ctx: &Context) -> Result<Answer, Refused> {
    if source.len() > MAX_SOURCE {
        return Err((Refusal::Result, "its text is too long".to_owned()));
    }
    let ast = AstModule::parse("plan.star", source, &dialect()).map_err(refused)?;
    if !ast.loads().is_empty() {
        return Err((Refusal::Load, "it loads another file".to_owned()));
    }
    let more = [LibraryExtension::StructType, LibraryExtension::Print];
    let globals: Globals = GlobalsBuilder::extended_by(&more).build();
    let printer = Printer::default();
    Module::with_temp_heap(|module| {
        let mut eval = Evaluator::new(&module);
        let set = eval
            .set_max_callstack_size(CALLS)
            .and_then(|()| eval.set_max_tick_count(TICKS))
            .and_then(|()| eval.set_max_heap_size(HEAP));
        set.map_err(|e| (Refusal::Evaluation, e.to_string()))?;
        eval.set_print_handler(&printer);
        eval.eval_module(ast, &globals).map_err(refused)?;
        let wrong = |what: &str| (Refusal::Evaluation, what.to_owned());
        let plan = eval.module().get("plan");
        let plan = plan.ok_or_else(|| wrong("it has no function plan"))?;
        if plan.get_type() != FUNCTION_TYPE {
            return Err(wrong("its plan is not a function"));
        }
        let ctx = facts(ctx, eval.heap());
        let returned = eval.eval_function(plan, &[ctx], &[]).map_err(refused)?;
        if DictRef::from_value(returned).is_none() {
            return Err(wrong("plan did not return a dict"));
        }
        let mut left = MAX_RESULT;
        match to_json(returned, 1, &mut left)? {
            Json::Object(returned) => Ok(Answer::Returned(returned)),
            _ => Err(wrong("plan did not return a dict")),
        }
    })
}

fn facts<'v>(ctx: &Context, heap: Heap<'v>) -> Value<'v> {
    heap.alloc(AllocStruct([
        ("user", heap.alloc(ctx.user.as_str())),
        ("groups", heap.alloc(ctx.groups.clone())),
        ("roles", heap.alloc(ctx.roles.clone())),
        ("preset", heap.alloc(ctx.preset.as_str())),
        ("backend_kind", heap.alloc(ctx.backend_kind.as_str())),
        ("profile", heap.alloc(ctx.profile.as_str())),
    ]))
}

/// The engine has names of its own for some limits only.
#[allow(clippy::needless_pass_by_value)]
fn refused(error: Error) -> Refused {
    let what = error.without_diagnostic().to_string();
    let why = match error.kind() {
        ErrorKind::Fail(_) => Refusal::Evaluation,
        ErrorKind::StackOverflow(_) => Refusal::Stack,
        _ if what.starts_with("Execution duration limit") => Refusal::Steps,
        _ if what.starts_with("Heap memory limit") => Refusal::Heap,
        _ => Refusal::Evaluation,
    };
    // With its line, for the operator.
    (why, error.to_string())
}

/// The returned value without the heap of the script. `left` is what may
/// still come of its JSON.
// From the Hub, crates/openseat-content/src/engine.rs (`to_json`) at 4689afc.
fn to_json(value: Value<'_>, depth: usize, left: &mut usize) -> Result<Json, Refused> {
    let result = |what: String| (Refusal::Result, what);
    let mut take = |bytes: usize| match left.checked_sub(bytes) {
        Some(rest) => {
            *left = rest;
            Ok(())
        }
        None => Err(result(format!("its answer is over {MAX_RESULT} bytes"))),
    };
    // A comma, and the brackets, quotes or digits.
    take(3)?;
    if value.is_none() {
        return Ok(Json::Null);
    }
    if let Some(known) = value.unpack_bool() {
        return Ok(Json::Bool(known));
    }
    if let Some(text) = value.unpack_str() {
        take(text.len())?;
        return Ok(Json::String(text.to_owned()));
    }
    if value.get_type() == "int" {
        return match i64::unpack_value(value) {
            Ok(Some(n)) => Ok(Json::from(n)),
            _ => Err((Refusal::Evaluation, "an integer is too large".to_owned())),
        };
    }
    if depth > MAX_DEPTH {
        return Err(result(format!("its answer is over {MAX_DEPTH} deep")));
    }
    if let Some(list) = ListRef::from_value(value) {
        let mut out = Vec::new();
        for item in list.iter() {
            out.push(to_json(item, depth + 1, left)?);
        }
        return Ok(Json::Array(out));
    }
    if let Some(dict) = DictRef::from_value(value) {
        let mut out = Map::new();
        for (key, item) in dict.iter() {
            let Some(key) = key.unpack_str() else {
                return Err((Refusal::Evaluation, "a key of a dict is no text".to_owned()));
            };
            *left = left.saturating_sub(key.len());
            out.insert(key.to_owned(), to_json(item, depth + 1, left)?);
        }
        return Ok(Json::Object(out));
    }
    let what = format!("its answer holds a value of the type {}", value.get_type());
    Err((Refusal::Evaluation, what))
}

/// Writes to the standard error, which the server reads and logs.
#[derive(Default)]
struct Printer(std::cell::Cell<usize>);

impl PrintHandler for Printer {
    fn println(&self, text: &str) -> starlark::Result<()> {
        let left = MAX_PRINT.saturating_sub(self.0.get());
        if left > 0 {
            let text = &text.as_bytes()[..text.len().min(left)];
            self.0.set(self.0.get() + text.len() + 1);
            // Where nobody reads it any more, the answer still counts.
            let _ = std::io::stderr().write_all(&[text, b"\n"].concat());
        }
        Ok(())
    }
}
