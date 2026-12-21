---
title: "What the compiler says about 11,873 public rules"
description: "We compiled the full YARA Forge package with YARA-X and looked at every warning. All the rules compile, a few of them can never match, and one kind of mistake produces no warning at all."
summary: ""
date: 2026-12-19T00:00:00+01:00
lastmod: 2026-12-19T00:00:00+01:00
draft: false
weight: 50
categories: [ ]
tags: [ ]
contributors: [ "debugactiveprocess" ]
pinned: false
homepage: false
seo:
  title: ""
  description: ""
  canonical: ""
  noindex: false
---

Over the last few weeks I fixed a handful of bugs in the way YARA-X evaluates
conditions that contain undefined values. Each fix came with the same doubt:
is this a corner case that nobody hits, or are there real rules out there
that depend on it? Synthetic tests can't answer that. Only real rules can.

So I took the *full* package from [YARA Forge](https://yarahq.github.io/),
which gathers rules from more than thirty public repositories, compiled it
with YARA-X 1.25.0 and read what the compiler had to say. The package was
built on December 13, 2026 and contains 11,873 rules. This post is a summary
of what came out, and of what you can do with it.

## Method

Nothing here needs special tooling. The Python API returns every warning as
a dictionary, so counting them takes four lines:

```python
import collections, yara_x

compiler = yara_x.Compiler()
compiler.add_source(open("yara-rules-full.yar", encoding="utf-8").read())
print(collections.Counter(w["code"] for w in compiler.warnings()))
```

Each warning carries the line where it was raised, which is enough to map it
back to a rule and count affected rules, not just warnings.

## Everything compiles

The first result is the boring one, and the most important: all 11,873 rules
compile without errors, in about twenty seconds on a laptop. If your rules
work with YARA, this is what you should expect from YARA-X.

## The warnings

The compiler also produced 2,674 warnings, in 2,081 rules:

| Warning                     | Warnings | Rules |
|-----------------------------|---------:|------:|
| `deprecated_field`          |    1,715 | 1,682 |
| `text_as_hex`               |      681 |   258 |
| `duplicate_pattern_value`   |      116 |    93 |
| `non_bool_expr`             |       83 |    36 |
| `unintended_pattern_in_set` |       64 |    29 |
| `consecutive_jumps`         |        6 |     3 |
| `potentially_slow_loop`     |        4 |     4 |
| `unsatisfiable_expr`        |        3 |     3 |
| `redundant_modifier`        |        2 |     1 |

The first two rows are about style, not correctness. Every `deprecated_field`
warning comes from one field, `pe.number_of_signatures`, which YARA-X replaces
with `pe.signatures.len()`. Rules that must keep working with YARA can't use
the new form, so this is expected in a shared rule set. If your rules are
YARA-X only, `yr fix warnings` rewrites them for you.

Without those two rows, 166 rules remain. That is 1.4% of the package, a good
number for a public collection of this size. It is also where the interesting
cases are.

## Three rules and one extra digit

The three `unsatisfiable_expr` warnings are the same mistake in three rules:

```text
warning[unsatisfiable_expr]: unsatisfiable expression
  --> rules.yar:69:5
   |
69 |   ( uint32( 0 ) == 0x4464c457f ) and filesize < 200KB and all of them
   |     -----------    ----------- this integer is outside the range [0,4294967295]
   |     |
   |     this expression is an integer in the range [0,4294967295]
```

The author wanted the ELF magic number, `0x464c457f`, but the constant has one
digit too many. YARA-X tracks the range of values that every integer
expression can take, and `uint32` can't produce a 36-bit value, so the
comparison is always false. In two of the rules this check is mandatory, and
they can't match any file. In the third it is one side of an `or`, so the rule
keeps working for PE files and silently ignores ELF files.

YARA compiles the same condition without a word. The rules run, they just
never fire, and a rule that never fires doesn't generate the kind of feedback
that gets it fixed.

## Duplicates make `N of` easier than it looks

`duplicate_pattern_value` looks like housekeeping, but it can change what a
rule means:

```yara
rule example_1 {
  strings:
    $a1 = "CreateRemoteThread"
    $a2 = "CreateRemoteThread"
    $a3 = "VirtualAllocEx"
  condition:
    2 of them
}
```

A file that contains `CreateRemoteThread` and nothing else matches this rule,
because the same string satisfies both `$a1` and `$a2`. The author asked for
two indicators and gets one. Of the 93 rules with duplicated patterns, 50
also use a numeric quantifier like `2 of` or `3 of` in their condition. Those
are the ones to review first.

## The wildcard, again

The 64 `unintended_pattern_in_set` warnings are the case described in
[Beware of the wildcard]({{< ref "blog/unintended-pattern-in-set/index.md" >}}):
a set like `$s*` that also swallows `$seq1` or `$script_header`. They appear
in 29 rules. Not all of them change the result, but each deserves a second
look.

## What the compiler can't tell you

This is the case that started the whole exercise, and it produces no warning.
A simplified version:

```yara
import "pe"

rule example_2 {
  strings:
    $a = "sekurlsa::logonpasswords"
    $b = "Lists LM & NTLM credentials"
  condition:
    all of them and not pe.imphash() == "77eaeca738dd89410a432c6bd6459907"
}
```

The last clause is meant to exclude one known file. But when the scanned data
is not a PE file, this is how the condition evaluates:

| Expression                         | PE, other imphash | Not a PE    |
|------------------------------------|-------------------|-------------|
| `pe.imphash() == "77ea..."`        | false             | undefined   |
| `not pe.imphash() == "77ea..."`    | true              | undefined   |
| `all of them and not ...`          | true              | **false**   |

`not undefined` is still undefined, and `and` treats undefined as false. The
exclusion ends up excluding every script, memory dump and text file. The rule
can only match PE files, and nothing in the condition says so.

To see how common this is, I searched for negated module fields in about
78,000 rule definitions: the Forge package plus fourteen other public
repositories, with many duplicates among them. The pattern is rare: seven
distinct rules negate a module field this way, and four of
them are affected. One is tagged as a script detection and can't match a
script. All four were reported to their maintainers.

The fix is to say where the exclusion applies:

```yara
all of them and not (pe.is_pe and pe.imphash() == "77eaeca738dd89410a432c6bd6459907")
```

On non-PE data this becomes `not (false and undefined)`, which is true. The
compiler stays silent here for a good reason: a rule that only matches PE
files is perfectly legitimate, and it can't know which one you meant. The
page about [undefined values]({{< ref "undefined_values.md" >}}) describes
how they propagate through `not`, `and`, `or`, `of` and `for`.

## What to do with this

Four suggestions, in the order I would apply them to a rule repository:

1. **Run `yr check` in CI.** It exits with 0 when the rules are clean, 1 when
   there are errors and 2 when there are only warnings, so a pipeline can
   block new warnings without any extra scripting.
2. **Start with the warnings that mean "this rule is wrong".** In this data
   set those are `unsatisfiable_expr`, `unintended_pattern_in_set` and
   `duplicate_pattern_value` combined with `N of`. Together they cover fewer
   than 100 rules out of 11,873.
3. **Guard every negated module field.** If a condition has `not pe.x`,
   `not elf.x` or similar, and no check of the file format, wrap it as shown
   above or decide explicitly that the rule is for that format only.
4. **Silence what is intentional.** When a warning describes something you
   did on purpose, a
   [suppression comment]({{< ref "blog/warning-suppression-comments/index.md" >}})
   keeps the output clean, and makes the next real warning visible.

The numbers above come from rules that are already curated and filtered by
quality. Private rule sets rarely get that treatment, so I would expect them
to have more to find, not less.
