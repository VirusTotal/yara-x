
---
title: "Commands"
description: "The commands supported by the YARA-X CLI"
summary: ""
date: 2023-09-07T16:04:48+02:00
lastmod: 2023-09-07T16:04:48+02:00
draft: false
menu:
  docs:
    parent: ""
    identifier: "cli-commands"
weight: 130
toc: true
seo:
  title: "" # custom title (optional)
  description: "" # custom description (recommended)
  canonical: "" # custom canonical URL (optional)
  noindex: false # false (default) or true
---

YARA-X provides a modern command-line interface (CLI) for performing common
tasks, like scanning files with YARA rules, compiling rules, etc. This tool
is named `yr` and is always followed by a top-level command, such as [`scan`](#scan),
[`compile`](#compile), `help` and so on.

Let's see the output of `yr help`:

```
> yr help
Usage:
  yr [OPTIONS] <COMMAND>

Commands:
  scan        Scan a file or directory
  compile     Compile rules to binary form
  dump        Show the data produced by YARA modules for a file
  modules     Inspect available YARA modules
  fmt         Format YARA source files
  fix         Utilities for fixing source code
  completion  Output shell completion code for the specified shell
  deps        Show rule dependencies
  help        Print this message or the help of the given subcommand(s)

Options:
  -C, --config <CONFIG_FILE>  Config file for YARA-X
  -h, --help                  Print help
  -V, --version               Print version
```

The `--config` option goes before the command name (e.g: `yr --config my.toml fmt
rules.yar`). See [Config file]({{< ref "config.md" >}}) for more details about the
configuration file.

You can get more help for a specific command by using `yr help [COMMAND]` or
`yr [COMMAND] --help` (e.g: `yr help scan`, `yr scan --help`)

Click on the commands below to learn more about them:

* [`scan`](#scan)
* [`compile`](#compile)
* [`dump`](#dump)
* [`modules`](#modules)
* [`deps`](#deps)
* [`fmt`](#fmt)
* [`fix`](#fix)
* [`completion`](#completion)

------

## scan

This is probably the most used command in the CLI, it allows to scan a file
or directory with one or more YARA rules. The syntax for this command is:

```
yr scan [OPTIONS] <[NAMESPACE:]RULES_PATH>... <TARGET_PATH>
```

The command receives one or more `<RULES_PATH>` arguments. Each `<RULES_PATH>`
is the path of YARA source file or a directory containing source files. When
`<RULES_PATH>` is a directory YARA-X iterates the directory recursively looking
for any `*.yar` or `*.yara` files.

Each path can be prefixed with a namespace. The namespace and the path are
separated by a colon (`:`), like in `my_namespace:my_rules.yar`. All
rules in the path will be put under the specified namespace, isolated from
rules in other namespaces.

`<TARGET_PATH>` is the path of the file or directory to be scanned.

The options supported by this command are:

### --compiled-rules, -C

Indicates that `<RULES_PATH>` is a file containing compiled rules, not YARA
source code. When this flag is used you must provide a single `<RULES_PATH>`.
YARA-X can't accept multiple files that contain compiled rules, however you
can compile multiple YARA source files into a single compiled file.

YARA rules are compiled using the [compile](#compile) command.

### --count, -c

Prints the number of rules matching each file, instead of the names of the
rules. Files for which the number is zero are not printed.

### --cpu-limit \<PERCENTAGE\>

Limit the CPU usage of the scan (percentage from 1 to 99).

This option dynamically restricts CPU utilization per scan thread to the
specified percentage. The scanner achieves this by measuring the exact 
duration spent scanning each file and introducing a sleep delay before 
moving to the next file.

This is useful for running background scan tasks on production servers 
or multi-user systems without saturating CPU capacity.

### --define \<VAR=VALUE\>, -d

Defines external variables.

Examples:

```
--define some_int=1
--define some_float=3.14
--define some_bool=true
--define some_str=\"foobar\"
```

### --disable-console-logs

Disables the output produced by the [console]({{< ref "console.md" >}}) module.

### --disable-warnings[=\<WARNING_ID\>...], -w

Disables all warnings when used alone, or disable specific warnings when
followed by comma-separated list of warnings identifiers.

Disable all warnings:

```
--disable-warnings
```

Disable warning `slow_pattern`:

```
--disable-warnings=slow_pattern
```

Disable warnings `slow_pattern` and `redundant_modifier`:

```
--disable-warnings=slow_pattern,redundant_modifier
```

Equivalent to the previous one, but using `--disable-warnings` multiple times:

```
--disable-warnings=slow_pattern --disable-warnings=redundant_modifier
```

### --exclude \<PATH\>

Excludes a file or directory from the scan. When `<PATH>` is a directory, the
whole subtree is skipped without being traversed. The option can be used more
than once, and applies to `<TARGET_PATH>` itself as well as entries in a
`--scan-list`. Exclusions affect scanned files, not rule compilation.

Relative paths are resolved against the current working directory, not against
`<TARGET_PATH>`. Paths are literal, not glob patterns. Symbolic links in parent
directories are resolved when matching paths (for example, if `link` points to
`real`, excluding `link/dir` also excludes `real/dir`). The excluded file or
directory itself is never opened. On Windows, matching is case-insensitive.

```
yr scan --recursive --exclude ./files/private rules.yar ./files
yr scan --exclude ./files/excluded.bin --exclude ./files/private rules.yar ./files
```

### --fast-scan, -f

Enables fast-scan mode.

In fast-scan mode, scanning is optimized for speed by avoiding tracking multiple
matches for patterns when they are only used in simple boolean checks. The
scanner stops tracking matches for a pattern as soon as the first match is
found, provided that the pattern is not used in any context that requires
knowing all occurrences (like `#a`, `@a`, `!a`).

As a consequence, options like `--print-strings` won't output all matching
patterns, but only the first occurrence of some of the patterns.

### --ignore-invalid-rules

Ignores rules that fail to compile and continues with the valid ones.

### --ignore-module \<MODULE\>, -I

Rules that use the specified module will be ignored, as well as any rules that
depend directly or indirectly on such rules. This option can be used more than
once for ignoring different modules.

### --include-dir \<PATH\>

Directory in which to search for included files.

If not given, the current working directory is used. May be specified multiple
times; directories will be searched in order. See
[Including files]({{< ref "includes.md" >}}) for more details.

### --module-data \<MODULE=FILE\>, -x

Pass FILE's content as extra data to MODULE.

Some modules require supplementary data to work, in addition to the scanned
file. This option allows you to provide that extra data. The flag can be used
multiple times to supply data to different modules. The content of the FILE is
loaded and interpreted by the respective module.
       
```
--module-data=mymodule0=./example0.json --module-data=mymodule1=./example1.json
```

In this example, the contents of example0.json and example1.json will be passed
to mymodule0 and mymodule1, respectively.

### --negate, -n

Prints the rules that don't match instead of those that match.

### --no-mmap

Don't use memory-mapped files.

By default, large files are memory-mapped as this is typically faster than copying
file contents into memory. However, this approach has a drawback: if another process
truncates the file during scanning, a `SIGBUS` signal may occur and the YARA-X process
will crash.

This option disables memory mapping and forces the scanner to always read files into
an in-memory buffer instead.

### --max-matches-per-pattern \<MATCHES\>

Maximum number of matches per pattern.

When some pattern reaches the maximum number of occurrences it won't produce
more matches. This can affect rules that rely on the number of occurrences of
some pattern. For instance, the expression `#a > 100` will be false if this
limit is set to 100 or less. The default limit is 1000000.

### --output-format \<FORMAT\>, -o

Specify the output format. Available options are `text`, `ndjson` and `json`.
By default, the output format is `text`. The `ndjson` format, which stands for
newline-delimited JSON, presents the results as one JSON object per line, while
the `json` format outputs a single JSON object at the end of the scan. With
[`--count`](#--count--c) the output contains the number of matching rules for each
file, and `json` produces an array.

This is an example of the output produced by the `ndjson` format, where each
JSON object details the matches for a single file:

```text
{"path":"onefile.exe","rules":[{"identifier":"some_rule"}]}
{"path":"anotherfile.exe","rules":[{"identifier":"another_rule"}]}
```

Other options like `--print-strings` and `--print-meta` also affect the fields
included in the JSON output. For example, using the `--print-namespace` option
adds a "namespace" field to each rule in the `ndjson` format. The `json` format
doesn't include the namespace.

To parse the `ndjson` format, you can use the [jq](https://jqlang.github.io/jq/)
tool. For instance, to extract only the paths of the matching files, you can
run:

```shell
yr scan --output-format ndjson rules/test.yara /bin | jq .path
```

### --path-as-namespace

Use the path of each YARA source file as its namespace.

This is useful when you have multiple source files but some of them contain
rules with the same names. If you put the rules from all the files under the
same namespace, YARA is going to complain about the duplicated rule identifiers.
However, if every file is put under its own namespace the rule names won't
collide.

### --profiling

Enables the collection of performance metrics during a scan, identifying the
slowest rules. This option is particularly useful for diagnosing performance
bottlenecks and optimizing your rules.

To use this option, YARA-X must be built with the `rules-profiling` feature
enabled. Build it as follows:

```
cargo build --release --features=rules-profiling
```

When enabled, the profiling information is presented in a detailed report
format. For example:

```
«««««««««««« PROFILING INFORMATION »»»»»»»»»»»»

Slowest rules:

* rule                 : my_slow_rule
  namespace            : default
  pattern matching     : 21.433µs
  condition evaluation : 2.429054588s
  TOTAL                : 2.429076021s
```

The profiling report separates pattern matching time and condition evaluation
time:

* Pattern matching time: Indicates the time spent on scanning the input data
  for specific patterns defined in your rule.

* Condition evaluation time: Indicates the time taken to evaluate the rule’s
  condition logic.

This separation helps pinpoint whether the performance issue arises from:

* Pattern inefficiency: Rules with patterns that are very short or inefficient,
  causing slow scans.

* Complex conditions: Rules with overly complex conditions, such as loops with
  many iterations.

### --print-meta, -m

Prints the metadata associated to matching rules.

### --print-namespace, -e

Prints the namespace of matching rules.

### --print-strings[=\<N\>], -s

Prints the matching patterns or strings. The printed patterns can be optionally
limited to N bytes. By default, they are limited to 120 bytes.

Examples:

```
--print-strings
--print-strings=50
```

### --print-tags, -g

Print the tags associated to matching rules.

### --relaxed-re-syntax

Use a more relaxed syntax check while parsing regular expressions.

YARA-X enforces stricter regular expression syntax compared to YARA. For
instance, YARA accepts invalid escape sequences and treats them as literal
characters (e.g., `\R` is interpreted as a literal `R`). It also allows some
special characters to appear unescaped, inferring their meaning from the
context (e.g., `{` and `}` in `/foo{}bar/` are literal, but in `/foo{0,1}bar/`
they form the repetition operator `{0,1}`).

This setting controls whether the compiler should mimic YARA's behavior,
allowing constructs that YARA-X doesn't accept by default.

### --scan-list

Indicate that `<TARGET_PATH>` is a file containing the paths to be scanned.

`<TARGET_PATH>` must be a text file containing one path per line, or `-` for
reading the paths from the standard input. The paths must be either absolute
paths, or relative to the current directory.

### --skip-larger \<FILE_SIZE\>, -z

Skips files larger than the given size in bytes.

### --recursive[=\<MAX_DEPTH\>], -r

When `<TARGET_PATH>` is a directory, this option enables recursive scanning of
its contents. An optional `<MAX_DEPTH>` parameter can be specified to limit the
scan depth. A `MAX_DEPTH=1` value restricts the scan to direct child directories
of `<TARGET_PATH>`. If this option is not used, only the files within
`<TARGET_PATH>` will be scanned, excluding its subdirectories.

Examples:

```
--recursive
--recursive=3
```

### --tag \<TAG\>, -t

Print only the matching rules that have the given tag.

### --threads \<NUM_THREADS\>, -p

Use the specified number of threads. By default, it uses as many threads as
CPU cores.

### --timeout \<SECONDS\>, -a

Abort scanning after the given number of seconds. The timeout applies to the
entire scan operation (not per file). When the timeout is exceeded, scanning is
aborted and `yr` exits with code `124`.

------

## compile

This command allows compiling one or more YARA source files into a single binary
file. The binary file can be passed later to the [scan](#scan) command by using
the `--compiled-rules` option. This way you can compile the rules once, and
re-use them for multiple scan operations.

The syntax for this command is:

```
yr compile [OPTIONS] <[NAMESPACE:]RULES_PATH>...
```

Each `<RULES_PATH>` is the path of YARA source file or a directory containing
source files. When `<RULES_PATH>` is a directory YARA-X iterates the directory
recursively looking for any `*.yar` or `*.yara` files.

Each path can be prefixed with a namespace. The namespace and the path are
separated by a colon (`:`), like in `my_namespace:my_rules.yar`. All
rules in the path will be put under the specified namespace, isolated from
rules in other namespaces.

### --define \<VAR=VALUE\>, -d

See [--define](#--define-varvalue--d) for the scan command.

### --disable-warnings[=\<WARNING_ID\>...], -w

See [--disable-warnings](#--disable-warningswarning_id--w) for the scan command.

### --include-dir \<PATH\>

See [--include-dir](#--include-dir-path) for the scan command.

### --ignore-invalid-rules

See [--ignore-invalid-rules](#--ignore-invalid-rules) for the scan command.

### --ignore-module \<MODULE\>, -I

See [--ignore-module](#--ignore-module-module--i) for the scan command.

### --output \<OUTPUT_PATH\>, -o

Specify the path for the output binary file containing the compiled rules. By
default, it is `output.yarc`.

### --path-as-namespace

See [--path-as-namespace](#--path-as-namespace) for the scan command.

### --relaxed-re-syntax

See [--relaxed-re-syntax](#--relaxed-re-syntax) for the scan command.

------

## dump

This command allows inspecting the output produced by YARA-X modules for a
file. The syntax for this command is:

```
yr dump [OPTIONS] [FILE]
```

This command will pass the file to multiple YARA-X modules, including [pe]({{<
ref "pe.md" >}}),
[macho]({{< ref "macho.md" >}}), [elf]({{< ref "elf.md" >}}), [dotnet]({{<
ref "dotnet.md" >}}), and [lnk]({{< ref "lnk.md" >}}). The structure produced
by all these modules will be dumped to stdout in YAML format.

If the file is not provided it will be read from stdin.

### --output-format \<FORMAT\>, -o

Specify the output format. Possible values are: `json` and `yaml`. The default
value is `yaml`.

### --module \<MODULE\>, -m

Specify the modules that you are interested in. Possible values
are: `lnk`, `macho`, `elf`, `pe`, `dotnet`, `olecf`, `vba`, `crx`, `dex` and
`zip`. By default all modules are tried, but only the modules that produced some
information will appear in the output. The `olecf` and `vba` modules are still
experimental and they are not included in `yr` by default.

This option can be used multiple times for specifying more than one module.
For example:

```
yr dump --module=pe --module=dotnet <FILE>
```

### --no-colors

Turn off output colors.

By default, both YAML and JSON outputs contain colors that improve their
legibility, this option turns off colors. When the output of this command is
redirected from stdout to a file, colors are turned off automatically, even
if `--no-colors` is missing.

------

## modules

Shows information about the modules that are available in your version of `yr`.

```
yr modules <COMMAND>
```

This command has two sub-commands:

* [`list`](#list)  List the available modules
* [`documentation`](#documentation)  Print the documentation for a module

### list

Prints the name of every module included in `yr`, with a short description of
what it does.

```
> yr modules list
console  Exports functions for logging messages during rule condition evaluation.
crx      Parses Chrome Extension (CRX) packages and exposes their metadata.
cuckoo   Provides functions for matching against Cuckoo Sandbox behavior reports.
...
```

### documentation

Prints the reference documentation for a module in Markdown format, including
its fields, types, flags, constants, enums and functions. This command can be
abbreviated as `yr modules doc`.

```
yr modules documentation <MODULE>
```

The documentation is written to the standard output, so you can redirect it to
a file:

```
yr modules documentation pe > pe.md
```

------

## fmt

Format YARA source files.

This command is similar in spirit to other code formatting tools like `gofmt`
and `rustfmt`.

```
yr fmt <PATH>...
```

Each path can be either a file or directory. If a directory is used, every `.yar`
or `.yara` file contained in the directory will be formatted.

The command exits with code 1 if some file was modified, or with code 0 if all
the files were already formatted.

### --recursive[=\<MAX_DEPTH\>], -r

Walk directories recursively. When `<PATH>` is a directory, this option enables
recursive directory traversal. You can optionally specify a `MAX_DEPTH` to
limit how deep the traversal goes. For example:

```
--recursive     formats nested subdirectories, up to 1000 levels deep.
--recursive=0   formats only the files in <PATH> (no subdirectories)
--recursive=3   formats up to 3 levels deep, including nested subdirectories
```

If `--recursive` is not specified, the default behavior is equivalent to
`--recursive=0`.

### --check, -c

Run in "check" mode. Doesn't modify any file, but prints the names of the files
that would be modified. The exit code is 0 if the files are formatted correctly
and no change is necessary, or 1 if otherwise.

### --tab-size \<NUM_SPACES\>, -t

Tab size (in spaces) used in source files.

If the input contains tab characters, the formatter uses this value to determine how
many spaces each tab represents. Setting this incorrectly can lead to misaligned
formatting when the code mixes tabs and spaces.

By default, it uses 4 spaces.

------

## fix

Utilities for fixing source code.

```
yr fix [COMMAND]
```

This command has two sub-commands:

* [`encoding`](#encoding)  Convert source files to UTF-8
* [`warnings`](#warnings)  Automatically fix warnings

### encoding

Convert source files to UTF-8.

YARA-X is stricter than YARA with respect to invalid UTF-8 characters in source
code. This command allows to convert your YARA source files to UTF-8 encoding if
they are not.

```
yr fix encoding [OPTIONS] <RULES_PATH>
```

If `<RULES_PATH>` is a directory, all the `.yar` and `.yara` files in it will be
converted. Use `--recursive` for traversing its subdirectories, and `--filter` for
converting only the files that match a pattern (e.g: `--filter='**/*.rule'`). With
`--dry-run` the source files are not modified.

### warnings

This command automatically resolves fixable YARA-X warnings. It accepts the same
options as the compile command, except `--output`; however, instead of outputting a compiled rules file,
it directly modifies the source files to fix the warnings.

```
yr fix warnings [OPTIONS] <[NAMESPACE:]RULES_PATH>...
```

------

## completion

Outputs shell completion code for the specified shell.

The syntax for this command is:

```
yr completion <SHELL>
```

`<SHELL>` is one of `bash`, `elvish`, `fish`, `powershell` or `zsh`.

The command writes the completion script to the standard output, so it must be
redirected to the location where the shell looks for completions. For example:

```
yr completion bash > $(brew --prefix)/etc/bash_completion.d/yr
yr completion zsh > "${fpath[1]}/_yr"
```

------

## deps

Show rule dependencies and modules.

This command shows a tree-like structure that tells which rules depend on
other rules, and which modules are used by each rule.

For example, if you have the following rules:

```yara
import "pe"

rule rule_1 {
  condition:
    pe.is_dll()
}

rule rule_2 {
  condition:
    rule_1
}
```

The `deps` command will show:

```
 rule_1
 └─ mod: pe

 rule_2
 └─ rule_1
    └─ mod: pe
```

This indicates that `rule_2` depends on `rule_1`, which in turn uses the `pe`
module.

The syntax for this command is:

```
yr deps [OPTIONS] <RULES_PATH>
```

### --rule \<RULE_NAME\>, -r

Show information about the specified rule(s) only. If this option is not used,
the command shows information about all the rules in the file. This option can
be used multiple times.

------