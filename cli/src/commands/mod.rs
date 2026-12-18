mod check;
mod compile;
mod completion;
mod debug;
mod deps;
mod dump;
mod extract;
mod fix;
mod fmt;
mod modules;
mod scan;

pub use check::*;
pub use compile::*;
pub use completion::*;
#[cfg(feature = "debug-cmd")]
pub use debug::*;
pub use deps::*;
pub use dump::*;
pub use extract::*;
pub use fix::*;
pub use fmt::*;
pub use modules::*;
pub use scan::*;

use std::borrow::Cow;
use std::fs;
use std::io::stdout;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail};
use clap::{
    Arg, ArgAction, ArgMatches, Command, arg, command, crate_authors,
    value_parser,
};
use crossterm::tty::IsTty;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
use yansi::Color::Green;
use yansi::Paint;

use crate::config::Config;
use crate::console::{Console, Draw};
use crate::walk::Walker;
use crate::{APP_HELP_TEMPLATE, commands, help};

use yara_x::{Compiler, IgnoredRuleReason, Rules, SourceCode};

pub fn command(name: &'static str) -> Command {
    Command::new(name).help_template(
        r#"{about-with-newline}
{usage-heading}
  {usage}

{all-args}
"#,
    )
}

pub fn cli() -> Command {
    command!()
        .about("Pattern matching and malware research tool")
        .long_about(help::APP_LONG_ABOUT)
        .author(crate_authors!("\n")) // requires `cargo` feature
        .arg_required_else_help(true)
        .arg(
            arg!(-C --config <CONFIG_FILE> "Config file")
                .value_parser(existing_path_parser)
                .long_help(help::CONFIG_FILE),
        )
        .help_template(APP_HELP_TEMPLATE)
        .subcommand_required(true)
        .subcommands(vec![
            commands::scan(),
            commands::compile(),
            commands::check(),
            #[cfg(feature = "debug-cmd")]
            commands::debug(),
            commands::dump(),
            commands::extract(),
            commands::modules(),
            commands::fmt(),
            commands::fix(),
            commands::completion(),
            commands::deps(),
        ])
}

/// Get the external variables defined in the command-line arguments via the
/// `--define` option.
fn get_external_vars(
    args: &ArgMatches,
) -> Option<Vec<(String, serde_json::Value)>> {
    args.get_many::<(String, serde_json::Value)>("define")
        .map(|var| var.cloned().collect())
}

/// Parses the arguments to the `--define` option, which have the form
/// `VAR=VALUE`.
///
/// Returns the variable name and the value as a [`serde_json::Value`].
fn external_var_parser(
    option: &str,
) -> Result<(String, serde_json::Value), anyhow::Error> {
    let (var, value) = option.split_once('=').ok_or(anyhow!(
        "the equal sign is missing, use the syntax VAR=VALUE (example: {option}=10)",
    ))?;

    let value = serde_json::from_str(value).map_err(|_| {
        anyhow!(
            "`{value}` is not a valid value, did you mean \\\"{value}\\\"?"
        )
    })?;

    Ok((var.to_string(), value))
}

/// Parses the argument to the `--module-data` option, which have the form
/// `MODULE=FILE`.
fn meta_file_value_parser(
    option: &str,
) -> Result<(String, PathBuf), anyhow::Error> {
    let (var, value) = option.split_once('=').ok_or(anyhow!(
        "the equal sign is missing, use the syntax MODULE=FILE (example: {option}=file)"
    ))?;

    let value = PathBuf::from(value);
    Ok((var.to_string(), value))
}

/// Parses a path prefixed by an optional namespace. Like this:
/// `[NAMESPACE:]PATH`.
///
/// Returns the namespace and the path. If the namespace is not provided
/// returns [`None`].
///
/// In Windows, namespaces with a single character are not allowed as they can
/// be confused with a drive letter.
fn path_with_namespace_parser(
    input: &str,
) -> Result<(Option<String>, PathBuf), anyhow::Error> {
    if let Some((namespace, path)) = input.split_once(':') {
        // In Windows a namespace with a single letter could actually be a
        // drive letter.
        #[cfg(target_os = "windows")]
        if namespace.len() == 1 {
            return Ok((None, PathBuf::from(input)));
        }
        Ok((Some(namespace.to_string()), PathBuf::from(path)))
    } else {
        Ok((None, PathBuf::from(input)))
    }
}

/// Parses a path and makes sure that it exists.
fn existing_path_parser(input: &str) -> Result<PathBuf, anyhow::Error> {
    let path = PathBuf::from(input);
    if path.try_exists()? { Ok(path) } else { Err(anyhow!("file not found")) }
}

pub fn create_compiler<'a>(
    external_vars: Option<Vec<(String, serde_json::Value)>>,
    args: &ArgMatches,
    config: &Config,
) -> Result<Compiler<'a>, anyhow::Error> {
    let mut compiler = Compiler::new();

    compiler
        .relaxed_re_syntax(
            args.try_get_one::<bool>("relaxed-re-syntax")
                .unwrap_or_default()
                .cloned()
                .unwrap_or_default(),
        )
        .colorize_errors(stdout().is_tty());

    for module in args
        .try_get_many::<String>("ignore-module")
        .unwrap_or_default()
        .into_iter()
        .flatten()
    {
        compiler.ignore_module(module);
    }

    for dir in args
        .try_get_many::<PathBuf>("include-dir")
        .unwrap_or_default()
        .into_iter()
        .flatten()
    {
        compiler.add_include_dir(dir);
    }

    let disabled_warnings: Vec<_> = args
        .try_get_many::<String>("disable-warnings")
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .chain(config.warnings.iter().filter_map(
            |(warning_id, warning_config)| {
                warning_config.disabled.then_some(warning_id)
            },
        ))
        .collect();

    // If the `disabled_warnings` vector contains "all", all warnings will
    // be disabled. Otherwise, only the warnings with codes listed in
    // `disabled_warnings` will be disabled.
    if disabled_warnings.iter().any(|w| *w == "all") {
        compiler.switch_all_warnings(false);
    } else {
        for warning in &disabled_warnings {
            compiler.switch_warning(warning, false)?;
        }
    }

    if let Some(vars) = external_vars {
        for (ident, value) in vars {
            compiler.define_global(ident.as_str(), value)?;
        }
    }

    Ok(compiler)
}

pub fn compilation_args() -> [Arg; 7] {
    [
        arg!(-d --"define")
            .help("Define external variable")
            .long_help(help::DEFINE_LONG_HELP)
            .value_name("VAR=VALUE")
            .value_parser(external_var_parser)
            .action(ArgAction::Append),
        arg!(-w --"disable-warnings" [WARNING_ID])
            .help("Disable warnings")
            .long_help(help::DISABLE_WARNINGS_LONG_HELP)
            .default_missing_value("all")
            .num_args(0..)
            .require_equals(true)
            .value_delimiter(',')
            .action(ArgAction::Append),
        arg!(--"ignore-invalid-rules")
            .help("Ignore rules that fail to compile and continue with the valid ones"),
        arg!(-I --"ignore-module" <MODULE>)
            .help("Ignore rules that use the specified module")
            .long_help(help::IGNORE_MODULE_LONG_HELP)
            .action(ArgAction::Append),
        arg!(--"include-dir" <PATH>)
            .help("Directory in which to search for included files")
            .long_help(help::INCLUDE_DIR_LONG_HELP)
            .value_parser(value_parser!(PathBuf))
            .action(ArgAction::Append),
        arg!(--"path-as-namespace")
            .help("Use file path as rule namespace"),
        arg!(--"relaxed-re-syntax")
            .help("Use a more relaxed syntax check while parsing regular expressions"),
    ]
}

pub fn compile_rules<'a, P>(
    paths: P,
    args: &ArgMatches,
    config: &Config,
) -> Result<(Rules, Vec<(String, String)>), anyhow::Error>
where
    P: Iterator<Item = &'a (Option<String>, PathBuf)>,
{
    let external_vars = get_external_vars(args);
    let ignore_invalid_rules = args.get_flag("ignore-invalid-rules");
    let mut compiler = create_compiler(external_vars, args, config)?;

    let mut console = Console::new();
    let render_period = Duration::from_millis(50);
    let mut last_render: Option<Instant> = None;

    let mut state = CompileState::new();

    for (namespace, path) in paths {
        let mut w = Walker::path(path);

        w.filter("**/*.yar");
        w.filter("**/*.yara");

        compiler.new_namespace(
            namespace
                .as_ref()
                .map(|namespace| namespace.as_str())
                .unwrap_or("default"),
        );

        if let Err(err) = w.walk(
            |file_path| {
                state.file_in_progress = Some(file_path.into());

                if let Some(console) = console.as_mut()
                    && last_render.is_none_or(|t| t.elapsed() >= render_period)
                {
                    console.draw(&state);
                    last_render = Some(Instant::now());
                }

                let src = fs::read(file_path).with_context(|| {
                    format!("can not read `{}`", file_path.display())
                })?;

                let src = SourceCode::from(src.as_slice())
                    .with_origin(file_path.to_string_lossy());

                if args.get_flag("path-as-namespace") {
                    compiler
                        .new_namespace(file_path.to_string_lossy().as_ref());
                }

                let _ = compiler.add_source(src);

                state.file_in_progress = None;

                state.num_compiled_files =
                    state.num_compiled_files.saturating_add(1);

                Ok(())
            },
            // Any error occurred during walk is aborts the walk.
            Err,
        ) {
            if let Some(mut console) = console {
                console.finish();
            }
            return Err(err);
        }
    }

    if let Some(mut console) = console {
        console.finish();
    }

    for warning in compiler.warnings() {
        eprintln!("{warning}");
    }

    for error in compiler.errors() {
        eprintln!("{error}");
    }

    let errors_found = !compiler.errors().is_empty();

    // Without `--ignore-invalid-rules` any compilation error is fatal. With the
    // flag, the rules that compiled correctly are kept (the compiler already
    // discards only the individual rules that failed) and compilation
    // continues. The errors are still reported above.
    if errors_found && !ignore_invalid_rules {
        bail!("{} error(s) found", compiler.errors().len());
    }

    let ignored_rules: Vec<(String, String)> = compiler
        .ignored_rules()
        .map(|(rule_name, reason)| {
            let reason_str = match reason {
                IgnoredRuleReason::IgnoredModule(module) => {
                    format!("depends on ignored module `{module}`")
                }
                IgnoredRuleReason::IgnoredRule(parent_rule) => {
                    format!("depends on ignored rule `{parent_rule}`")
                }
                IgnoredRuleReason::CompileError(err) => {
                    format!("error: {}", err.title())
                }
            };
            (rule_name.to_string(), reason_str)
        })
        .collect();

    let rules = compiler.build();

    Ok((rules, ignored_rules))
}

struct CompileState {
    num_compiled_files: usize,
    file_in_progress: Option<PathBuf>,
}

impl CompileState {
    fn new() -> Self {
        Self { num_compiled_files: 0, file_in_progress: None }
    }
}

impl Draw for CompileState {
    fn draw(&self, width: usize) -> String {
        if let Some(file) = &self.file_in_progress {
            // "Compiling " (10 cols) + "..." (3 cols) = 13 cols.
            let (path, _) = truncate_with_ellipsis(
                file.to_string_lossy(),
                width.saturating_sub(13),
            );
            format!("{} {}...", "Compiling".paint(Green).bold(), path)
        } else {
            String::new()
        }
    }
}

/// Truncates the string `s` to fit within the specified console width.
///
/// If `s` fits within `max_width`, it is returned unchanged along with its
/// actual display width. If `s` exceeds `max_width`, it is truncated to exactly
/// `max_width` columns, including a trailing ellipsis ("...") to indicate
/// truncation.
///
/// Note: The display width refers to the number of columns the string occupies
/// in the console—not its byte length or character count.
fn truncate_with_ellipsis(s: Cow<str>, max_width: usize) -> (Cow<str>, usize) {
    let width = s.width();

    if s.width() <= max_width {
        return (s, width);
    }

    let mut with = 0;
    let mut last_char_idx = 0;

    for (idx, c) in s.char_indices() {
        last_char_idx = idx;
        let char_width = c.width().unwrap_or(0);
        if with + char_width + 3 >= max_width {
            break;
        }
        with += char_width;
    }

    (format!("{}...", &s[..last_char_idx]).into(), with + 3)
}
