use std::io::Cursor;
use std::path::PathBuf;
use std::{fs, str};

use bstr::ByteSlice;
use pretty_assertions::assert_eq;
use rayon::prelude::*;

use yara_x_parser::cst::CSTStream;
use yara_x_parser::{Parser, Span};

use crate::tokens::{TokenStream, Tokens};
use crate::{Error, Formatter, Indentation};

#[test]
fn spacer() {
    let tests = vec![
        (
            // Spacer's input
            r#"rule test {condition  :  true}"#,
            // Spacer's expected output
            r#"rule test { condition: true }"#,
        ),
        (
            r#"  rule  test  :  tag1  tag2  {  strings : $a  =  "foo"  condition  :  true  }"#,
            r#"rule test: tag1 tag2 { strings: $a = "foo" condition: true }"#,
        ),
        (
            r#"  rule test {  strings : $a  =  {  00  01  }  condition  :  true  }"#,
            r#"rule test { strings: $a = { 00 01 } condition: true }"#,
        ),
    ];

    for t in tests {
        let mut output = Vec::new();
        let rules = t.0.as_bytes();
        let events = CSTStream::from(Parser::new(rules));
        let tokens = Tokens::new(rules, events.whitespaces(false));

        Formatter::add_spacing(tokens).write_to(&mut output).unwrap();
        assert_eq!(str::from_utf8(&output).unwrap(), t.1);
    }
}

#[test]
fn invalid_utf8() {
    let mut output = Cursor::new(Vec::new());

    match Formatter::new()
        .format(b"\xFF\xFF".as_bytes(), &mut output)
        .expect_err("expected UTF-8 error")
    {
        Error::InvalidUTF8(span) => {
            assert_eq!(span, Span(0..1))
        }
        _ => panic!(),
    }
}

#[test]
fn format() {
    let files: Vec<_> =
        globwalk::glob("src/testdata/default_tests/*.unformatted")
            .unwrap()
            .flatten()
            .map(|entry| entry.into_path())
            .collect();

    files.into_par_iter().for_each(|path| {
        let mut mint = goldenfile::Mint::new(".");
        let output_path = path.with_extension("formatted");

        let input = fs::read_to_string(&path).expect("error reading file");
        let mut output = mint.new_goldenfile(&output_path).unwrap();

        let changed = Formatter::new()
            .format(input.as_bytes(), &mut output)
            .expect("format failed");

        if !changed {
            panic!("{path:?} and {output_path:?} are equal")
        }
    });
}

#[test]
fn format_config_options() {
    // Tuples for tests. First item is the formatter config to use. Second item
    // is the unformatted test file. Third item is expected formatted file.
    let tests = vec![
        (
            Formatter::new().indent_section_headers(false),
            "generic_rule.unformatted",
            "indent_section_headers_false.formatted",
        ),
        (
            Formatter::new().indent_section_contents(false),
            "generic_rule.unformatted",
            "indent_section_contents_false.formatted",
        ),
        (
            Formatter::new().indentation(Indentation::Tabs),
            "generic_rule.unformatted",
            "indent_spaces_zero.formatted",
        ),
        (
            Formatter::new().indentation(Indentation::Spaces(1)),
            "generic_rule.unformatted",
            "indent_spaces_one.formatted",
        ),
        (
            Formatter::new().newline_before_curly_brace(true),
            "generic_rule.unformatted",
            "newline_before_curly_brace_true.formatted",
        ),
        (
            Formatter::new().empty_line_before_section_header(false),
            "generic_rule.unformatted",
            "empty_line_before_section_header_false.formatted",
        ),
        (
            Formatter::new().empty_line_after_section_header(true),
            "generic_rule.unformatted",
            "empty_line_after_section_header_true.formatted",
        ),
        (
            Formatter::new().align_metadata(false),
            "align_rule.unformatted",
            "align_metadata_false.formatted",
        ),
        (
            Formatter::new().align_patterns(false),
            "align_rule.unformatted",
            "align_patterns_false.formatted",
        ),
    ];

    let base = PathBuf::from("src/testdata/config_tests/");
    for (formatter, unformatted, formatted) in tests {
        let input = fs::read_to_string(base.join(unformatted))
            .expect("error reading unformatted file");
        let expected = fs::read_to_string(base.join(formatted))
            .expect("error reading formatted file");
        let mut output = Vec::new();

        formatter
            .format(input.as_bytes(), &mut output)
            .expect("format failed");
        assert_eq!(
            str::from_utf8(&output).unwrap(),
            expected,
            "Formatted file: {}",
            formatted
        );
    }
}

#[test]
fn format_deeply_nested_rule() {
    let deep_cond = format!("{}true{}", "(".repeat(5_000), ")".repeat(5_000));
    let input = format!(
        "rule deep {{\n  condition:\n    {deep_cond}\n}}\nrule  ok  {{condition:true}}\n"
    );

    let mut output = Vec::new();
    Formatter::new()
        .format(input.as_bytes(), &mut output)
        .expect("format failed");

    let formatted = str::from_utf8(&output).unwrap();
    // The `deep` rule's condition exceeds `MAX_CST_DEPTH` and is wrapped in an
    // `ERROR` node whose original text must be preserved verbatim, while the
    // subsequent `ok` rule is still formatted normally.
    assert!(formatted.contains(&deep_cond));
    assert!(formatted.contains("rule ok {\n  condition:\n    true\n}"));
}

#[test]
fn format_unicode_whitespace() {
    let unicode_spaces = [
        '\u{00a0}', '\u{1680}', '\u{2000}', '\u{2001}', '\u{2002}',
        '\u{2003}', '\u{2004}', '\u{2005}', '\u{2006}', '\u{2007}',
        '\u{2008}', '\u{2009}', '\u{200a}', '\u{202f}', '\u{205f}',
        '\u{3000}',
    ];

    for ws in unicode_spaces {
        let input = format!(
            "rule{ws}test{ws}{{{ws}strings:{ws}$a{ws}={ws}{{{ws}AA{ws}[{ws}1{ws}-{ws}2{ws}]{ws}BB{ws}}}{ws}condition:{ws}$a{ws}}}\n"
        );
        let mut output = Vec::new();
        let changed = Formatter::new()
            .format(input.as_bytes(), &mut output)
            .expect("format failed");

        assert!(changed);
        assert_eq!(
            str::from_utf8(&output).unwrap(),
            "rule test {\n  strings:\n    $a = { AA [1-2] BB }\n\n  condition:\n    $a\n}\n"
        );
    }

    // Characters considered whitespace by `char::is_whitespace` that are not
    // valid YARA whitespace are preserved inside `ERROR` nodes without panicking.
    for ws in ['\u{0085}', '\u{2028}', '\u{2029}'] {
        let input = format!("rule test {{ {ws}condition: true }}\n");
        let mut output = Vec::new();
        Formatter::new()
            .format(input.as_bytes(), &mut output)
            .expect("format failed");
        assert!(str::from_utf8(&output).unwrap().contains(ws));
    }
}

#[test]
fn format_comment_before_condition_is_stable() {
    let input = "rule test { condition: /* comment */ true }\n";

    for (formatter, expected) in [
        (
            Formatter::new(),
            "rule test {\n  condition:\n    /* comment */ true\n}\n",
        ),
        (
            Formatter::new().empty_line_after_section_header(true),
            "rule test {\n  condition:\n\n    /* comment */ true\n}\n",
        ),
    ] {
        let mut first = Vec::new();
        formatter.format(input.as_bytes(), &mut first).expect("format failed");
        assert_eq!(str::from_utf8(&first).unwrap(), expected);

        // Formatting the output again must not change it.
        let mut second = Vec::new();
        let changed = formatter
            .format(first.as_slice(), &mut second)
            .expect("format failed");
        assert_eq!(str::from_utf8(&second).unwrap(), expected);
        assert!(!changed);
    }
}
