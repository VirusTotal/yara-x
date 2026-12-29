/*! End-to-end tests. */
use bstr::ByteSlice;
use pretty_assertions::assert_eq;

const JUMPS_DATA: &[u8; 1664] = include_bytes!("testdata/jumps.bin");

macro_rules! test_condition {
    ($condition:literal, $data:expr, $expected_result:expr) => {{
        let mut src = String::new();

        if cfg!(feature = "test_proto2-module") {
            src.push_str(r#"import "test_proto2""#);
        }

        if cfg!(feature = "test_proto3-module") {
            src.push_str(r#"import "test_proto3""#);
        }

        src.push_str(
            format!("rule t {{condition: {} }}", $condition).as_str(),
        );

        let rules = crate::compile(src.as_str()).unwrap();

        let num_matching_rules = crate::scanner::Scanner::new(&rules)
            .scan($data)
            .expect("scan should not fail")
            .matching_rules()
            .len();

        assert_eq!(
            num_matching_rules, $expected_result as usize,
            "\n\n`{}` should be {}, but it is {}",
            $condition, $expected_result, !$expected_result
        );
    }};
}

macro_rules! condition_true {
    ($condition:literal,  $data:expr) => {{
        test_condition!($condition, $data, true);
    }};
    ($condition:literal) => {{
        test_condition!($condition, &[], true);
    }};
}

macro_rules! condition_false {
    ($condition:literal,  $data:expr) => {{
        test_condition!($condition, $data, false);
    }};
    ($condition:literal) => {{
        test_condition!($condition, &[], false);
    }};
}

macro_rules! test_rule {
    // Helper macro to avoid repetition
    (__impl $rule:expr, $data:expr, $metadata:expr, $expected_result:expr) => {{
        let rules = crate::compile($rule).unwrap();

        let mut scanner = crate::scanner::Scanner::new(&rules);

        let mut scan_options = crate::ScanOptions::new();

        for (module_name, meta) in $metadata {
            scan_options = scan_options.set_module_metadata(module_name, meta);
        }

        let num_matching_rules = scanner
            .scan_with_options($data, scan_options)
            .expect("scan should not fail")
            .matching_rules()
            .len();

        assert_eq!(
            num_matching_rules, $expected_result as usize,
            "\n\n`{}` expected {} rule(s) to match, but {} did",
            $rule, $expected_result, num_matching_rules
        );
    }};

    ($rule:expr, $data:expr, $metadata:expr, $expected_result:expr) => {{
        let arcd_meta = ($metadata).map(|(name, meta)| (name, std::sync::Arc::<[u8]>::from(meta.to_vec())));
        test_rule!(__impl $rule, $data, arcd_meta.as_ref(), $expected_result);
    }};

    ($rule:expr, $data:expr, $expected_result:expr) => {{
        test_rule!(__impl $rule, $data, [] /* no metadata */, $expected_result);
    }};

    ($rule:expr) => {{
        rule_true!($rule, &[]);
    }};
}

macro_rules! rule_true {
    ($rule:expr,  $data:expr) => {{
        test_rule!($rule, $data, true);
    }};
    ($rule:expr) => {{
        test_rule!($rule, &[], true);
    }};
}

macro_rules! rule_false {
    ($rule:expr,  $data:expr) => {{
        test_rule!($rule, $data, false);
    }};
    ($rule:expr) => {{
        test_rule!($rule, &[], false);
    }};
}

macro_rules! pattern_true {
    ($pattern:literal,  $data:expr) => {{
        rule_true!(
            format!("rule test {{ strings: $a = {} condition: $a}}", $pattern)
                .as_str(),
            $data
        );
    }};
}

macro_rules! pattern_false {
    ($pattern:literal,  $data:expr) => {{
        rule_false!(
            format!("rule test {{ strings: $a = {} condition: $a}}", $pattern)
                .as_str(),
            $data
        );
    }};
}

macro_rules! pattern_match {
    ($pattern:literal, $data:expr, $expected_result:expr) => {{
        let src =
            format!("rule test {{ strings: $a = {} condition: $a}}", $pattern);

        let rules = crate::compile(src.as_str()).unwrap();

        let mut scanner = crate::scanner::Scanner::new(&rules);
        let scan_results = scanner.scan($data).expect("scan should not fail");
        let matching_data = scan_results
            .matching_rules()
            .next()
            .expect(format!("pattern `{}` should match `{:?}`", $pattern, $data).as_str())
            .patterns()
            .next()
            .unwrap()
            .matches()
            .next()
            .unwrap()
            .data();

        assert_eq!(
            matching_data, $expected_result,
            "\n\n`{}` applied to data `{:?}` should match `{:?}`, but it is matching `{:?}`",
            $pattern, $data, $expected_result, matching_data
        );
    }};
}

pub(crate) use condition_false;
pub(crate) use condition_true;
pub(crate) use rule_false;
pub(crate) use rule_true;
pub(crate) use test_condition;
pub(crate) use test_rule;

#[test]
fn arithmetic_operations() {
    condition_true!("1 == 1");
    condition_true!("1 + 1 == 2");
    condition_true!("1 - 1 == 0");
    condition_true!("2 * 2 == 4");
    condition_true!("4 \\ 2 == 2");
    condition_true!("5 % 2 == 1");
    condition_true!("2 * (1 + 1) == 4");
    condition_true!("2 * (1 + -1) == 0");
    condition_true!("2 * -(1) == -2");
    condition_true!("(1 + 1) * 2 == (9 - 1) \\ 2 ");
    condition_true!("5 % 2 == 1");
    condition_true!("1.5 + 1.5 == 3");
    condition_true!("3 \\ 2 == 1");
    condition_true!("3.0 \\ 2 == 1.5");
    condition_true!("1 + -1 == 0");
    condition_true!("-1 + -1 == -2");
    condition_true!("4 --2 * 2 == 8");
    condition_true!("-1.0 * 1 == -1.0");
    condition_true!("1-1 == 0");
    condition_true!("-2.0-3.0 == -5");
    condition_true!("--1 == 1");
    condition_true!("--1.0 == 1.0");
    condition_true!("-1.0-1.5 == -2.5");
    condition_true!("1--1 == 2");
    condition_true!("2 * -2 == -4");
    condition_true!("-4 * 2 == -8");
    condition_true!("-4 * -4 == 16");
    condition_true!("-0x01 == -1");
    condition_true!("-0o10 == -8");
    condition_true!("0o100 == 64");
    condition_true!("0o755 == 493");
    condition_true!("1 + 2 + 3 == 6");
    condition_true!("2 - 1 - 1 == 0");
    condition_true!("2 * 3 * 4 == 24");
    condition_true!("5 \\ 2 \\ 2 == 1");
    condition_true!("7 \\ 2 \\ 2.0 == 1.5");
    condition_true!("7 % 4 % 2 == 1");
}

#[test]
fn test_comparison_operations() {
    condition_true!("2 > 1");
    condition_true!("1 < 2");
    condition_true!("2 >= 1");
    condition_true!("2 >= 2");
    condition_true!("1 <= 1");
    condition_true!("1 <= 2");
    condition_true!("1 == 1");
    condition_true!("1.5 == 1.5");
    condition_true!("1.0 == 1");
    condition_true!("1.0 != 1.000000000000001");
    condition_true!("1.0 < 1.000000000000001");

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"test_proto2.array_bool[0] == test_proto2.array_bool[0]"#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(r#"test_proto2.array_bool[0] == 0 + 0"#);

    #[cfg(feature = "test_proto2-module")]
    condition_true!(r#"2 - 1 == test_proto2.array_bool[1]"#);
}

#[test]
fn bitwise_operations() {
    condition_true!("0x55 | 0xAA == 0xFF");
    condition_true!("0x55555555 | 0xAAAAAAAA == 0xFFFFFFFF");
    condition_true!("0x55555555 | 0xAAAAAAAA == 0xFFFFFFFF");
    condition_true!("~0xAA ^ 0x5A & 0xFF == (~0xAA) ^ (0x5A & 0xFF)");
    condition_true!("~0xAA ^ 0x5A & 0xFF != 0x0F");
    condition_true!("~0x55 & 0xFF == 0xAA");
    condition_true!("1 << 0 == 1");
    condition_true!("1 >> 0 == 1");
    condition_true!("1 << 3 == 8");
    condition_true!("8 >> 2 == 2");
    condition_true!("1 << 64 == 0");
    condition_true!("1 >> 64 == 0");
    condition_true!("1 << 65 == 0");
    condition_true!("1 >> 65 == 0");
    condition_true!("1 | 3 ^ 3 != (1 | 3) ^ 3");
}

#[test]
fn string_operations() {
    condition_true!(r#""foo" == "foo""#);
    condition_true!(r#""foo\nbar" == "foo\nbar""#);
    condition_true!(r#""foo\x00bar" == "foo\x00bar""#);

    condition_true!(r#""foo" != "bar""#);
    condition_true!(r#""aab" > "aaa""#);
    condition_true!(r#""aab" >= "aaa""#);
    condition_true!(r#""aaa" >= "aaa""#);
    condition_true!(r#""aaa" < "aab""#);
    condition_true!(r#""aaa" <= "aab""#);
    condition_true!(r#""aaa" <= "aaa""#);

    condition_true!(r#""foo" contains "foo""#);
    condition_true!(r#""foo\x00" contains "\x00""#);
    condition_true!(r#""foo" contains "oo""#);
    condition_true!(r#""foo" startswith "fo""#);
    condition_true!(r#""foo" endswith "oo""#);

    condition_true!(r#""foo" icontains "FOO""#);
    condition_true!(r#""foo" icontains "OO""#);
    condition_true!(r#""CAFÉ" icontains "fé""#);
    condition_true!(r#""mañana" istartswith "MAÑ""#);
    condition_true!(r#""foo" istartswith "Fo""#);
    condition_true!(r#""foo" iendswith "OO""#);

    // Some non-ASCII characters are lowercased to ASCII (U+212A KELVIN SIGN
    // -> 'k', 'İ' -> "i\u{307}"), or change their length in bytes ('Ⱥ' -> 'ⱥ'
    // goes from 2 to 3 bytes).
    condition_true!(r#""\xE2\x84\xAAelvin" istartswith "kel""#);
    condition_true!(r#""İstanbul" istartswith "i""#);
    condition_true!(r#""Ⱥ" istartswith "ⱥ""#);
    condition_true!(r#""ABC\xE2\x84\xAA" iendswith "k""#);
    condition_true!(r#""x\xE2\x84\xAAx" icontains "k""#);
    condition_true!(r#""\xE2\x84\xAA" iequals "k""#);
    condition_true!(r#""Ⱥ" iequals "ⱥ""#);

    condition_false!(r#""foo" contains "OO""#);
    condition_false!(r#""foo" startswith "Fo""#);
    condition_false!(r#""foo" endswith "OO""#);

    condition_true!(r#""foo" iequals "FOO""#);
    condition_true!(r#""foo" iequals "FoO""#);
    condition_false!(r#""foo" iequals "bar""#);

    condition_true!(r#""foo" matches /foo/"#);
    condition_true!(r#""foo" matches /FOO/i"#);
    condition_false!(r#""foo" matches /bar/"#);

    condition_true!(r#""ABC" matches /(?-i:ABC)/i"#);
    condition_false!(r#""abc" matches /(?-i:ABC)/i"#);
    condition_false!(r#""abc" matches /(?-i)ABC/i"#);
    condition_true!(r#""Ab" matches /(?-i:A)B/i"#);
    condition_false!(r#""ab" matches /(?-i:A)B/i"#);
    condition_true!(r#""aB" matches /a(?-i:B)/i"#);
    condition_false!(r#""ab" matches /a(?-i:B)/i"#);
    condition_true!(r#""FOO" matches /(?i:foo)/"#);
    condition_true!(r#""FOO123" matches /foo123/i"#);
    condition_false!(r#""CAFÉ" matches /café/i"#);

    condition_true!(r#""xxfooxx" matches /foo/"#);
    condition_false!(r#""xxfooxx" matches /^foo/"#);
    condition_false!(r#""xxfooxx" matches /\Afoo/i"#);
    condition_false!(r#""xxfooxx" matches /foo$/"#);

    condition_true!(r#""xxFoOxx" matches /fOo/i"#);
    condition_false!(r#""xxFoOxx" matches /^fOo/i"#);
    condition_false!(r#""xxFoOxx" matches /\AfOo/i"#);
    condition_false!(r#""xxFoOxx" matches /fOo$/i"#);

    condition_true!(r#""foobar" matches /^foo/"#);
    condition_false!(r#""bar\nfoo" matches /^foo/"#);
    condition_false!(r#""bar\nfoo" matches /\Afoo/"#);

    // (?m) enables the multi-line mode, in that mode ^ matches the start of
    // a line, but \A matches the start of the haystack only.
    condition_true!(r#""bar\nfoo" matches /(?m)^foo/"#);
    condition_false!(r#""bar\nfoo" matches /(?m)\Afoo/"#);

    condition_true!(r#""foobar" matches /bar$/"#);
    condition_true!(r#""foobar" matches /^foobar$/"#);
    condition_true!(r#""foo\nbar" matches /foo.*bar/s"#);
    condition_false!(r#""foo\nbar" matches /foo.*bar/"#);
    condition_true!(r#""foobar" matches /fo{,2}bar/"#);
    condition_true!(r#""" matches /a|b|/"#);
    condition_true!(r#""タイトル" matches /タイトル/"#);
    condition_true!(r#""\xF7\xFF" matches /\xF7\xFF/"#);
    condition_true!(r#""\xe2\x28\xa1" matches /\xe2\x28\xa1/"#);

    // By default, regexps don't match unicode, each dot (.) matches
    // a single byte, not a character. By turning on unicode support
    // with the `(?u)` prefix we make the dot to match unicode
    // characters.
    condition_false!(r#""🙈🙉🙊" matches /^...$/"#);
    condition_true!(r#""🙈🙉🙊" matches /(?u)^...$/"#);
    // This doesn't match because unicode support is disabled after
    // the first dot (.).
    condition_false!(r#""🙈🙉🙊" matches /(?u)^.(?-u)..$/"#);
}

#[test]
fn boolean_operations() {
    condition_true!("true");
    condition_false!("false");
    condition_true!("true and true");
    condition_false!("true and false");
    condition_true!("false or true");
    condition_true!("not false");
    condition_false!("not true");
    condition_true!("true or (false and false)");
    condition_false!("not (true or true)");
}

#[test]
fn boolean_casting() {
    condition_true!("1");
    condition_true!("0.5");
    condition_false!("0.0");
    condition_false!("0");
    condition_true!("1 and true");
    condition_false!("0 and true");
    condition_true!("1.0 and true");
    condition_false!("0.0 and true");
    condition_true!("1 or false");
    condition_false!("0 or false");
    condition_true!("1.0 or false");
    condition_false!("0.0 or false");
    condition_true!("not 0");
    condition_false!("not 1");
    condition_true!("not 0.0");
    condition_false!("not 1.0");
    condition_true!(r#""foo""#);
    condition_false!(r#""""#);
}

#[test]
fn uintxx() {
    let data = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];

    condition_true!("uint8(0) == 0x01", &data);
    condition_true!("uint8(1) == 0x02", &data);
    condition_true!("uint8(2) == 0x03", &data);

    condition_true!("uint16(0) == 0x0201", &data);
    condition_true!("uint16(1) == 0x0302", &data);
    condition_true!("uint16(2) == 0x0403", &data);

    condition_true!("uint32(0) == 0x04030201", &data);
    condition_true!("uint32(1) == 0x05040302", &data);
    condition_true!("uint32(2) == 0x06050403", &data);

    condition_true!("uint16be(0) == 0x0102", &data);
    condition_true!("uint16be(1) == 0x0203", &data);
    condition_true!("uint16be(2) == 0x0304", &data);

    condition_true!("uint32be(0) == 0x01020304", &data);
    condition_true!("uint32be(1) == 0x02030405", &data);
    condition_true!("uint32be(2) == 0x03040506", &data);
    condition_true!("uint32be(11) == 0xffffffff", &data);

    condition_false!("uint8(20) == 0", &data);
    condition_false!("uint8(20) != 0", &data);
    condition_false!("uint16(19) == 0", &data);
    condition_false!("uint16(19) != 0", &data);
    condition_false!("uint32(17) == 0", &data);
    condition_false!("uint32(17) != 0", &data);
}

#[test]
fn intxx() {
    let data = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];

    condition_true!("int8(0) == 0x01", &data);
    condition_true!("int8(1) == 0x02", &data);
    condition_true!("int8(2) == 0x03", &data);
    condition_true!("int8(10) == -1", &data);

    condition_true!("int16(0) == 0x0201", &data);
    condition_true!("int16(1) == 0x0302", &data);
    condition_true!("int16(2) == 0x0403", &data);
    condition_true!("int16(10) == -1", &data);

    condition_true!("int32(0) == 0x04030201", &data);
    condition_true!("int32(1) == 0x05040302", &data);
    condition_true!("int32(2) == 0x06050403", &data);
    condition_true!("int32(10) == -1", &data);

    condition_true!("int16be(0) == 0x0102", &data);
    condition_true!("int16be(1) == 0x0203", &data);
    condition_true!("int16be(2) == 0x0304", &data);
    condition_true!("int16be(10) == -1", &data);

    condition_true!("int32be(0) == 0x01020304", &data);
    condition_true!("int32be(1) == 0x02030405", &data);
    condition_true!("int32be(2) == 0x03040506", &data);
    condition_true!("int32be(10) == -1", &data);

    condition_false!("int8(20) == 0", &data);
    condition_false!("int8(20) != 0", &data);
    condition_false!("int16(19) == 0", &data);
    condition_false!("int16(19) != 0", &data);
    condition_false!("int32(17) == 0", &data);
    condition_false!("int32(17) != 0", &data);
}

#[test]
fn unsigned_integers() {
    // Literals that don't fit in an i64 are unsigned.
    condition_true!("0xFFFFFFFFFFFFFFFF == 18446744073709551615");
    condition_true!("0x8000000000000000 == 9223372036854775808");
    condition_true!("0o1777777777777777777777 == 0xFFFFFFFFFFFFFFFF");

    // The minimum i64 can be written as a literal.
    condition_true!("-9223372036854775808 == -0x7FFFFFFFFFFFFFFF - 1");
    condition_true!("-9223372036854775808 < 0");

    // Comparisons between unsigned integers.
    condition_true!("0xFFFFFFFFFFFFFFFF > 0x8000000000000000");
    condition_true!("0x8000000000000000 < 0xFFFFFFFFFFFFFFFF");
    condition_true!("0xFFFFFFFFFFFFFFFF >= 0xFFFFFFFFFFFFFFFF");
    condition_true!("0x8000000000000000 <= 0xFFFFFFFFFFFFFFFF");

    // Comparisons between unsigned and signed integers are mathematically
    // correct, unsigned integers are greater than any negative integer.
    condition_true!("0xFFFFFFFFFFFFFFFF > 0x7FFFFFFFFFFFFFFF");
    condition_true!("0x8000000000000000 > 0");
    condition_true!("0xFFFFFFFFFFFFFFFF > -1");
    condition_true!("0xFFFFFFFFFFFFFFFF >= -1");
    condition_true!("0xFFFFFFFFFFFFFFFF != -1");
    condition_true!("-1 < 0xFFFFFFFFFFFFFFFF");
    condition_true!("-1 <= 0xFFFFFFFFFFFFFFFF");
    condition_true!("-1 != 0xFFFFFFFFFFFFFFFF");
    condition_false!("0xFFFFFFFFFFFFFFFF == -1");
    condition_false!("0xFFFFFFFFFFFFFFFF < -1");
    condition_false!("0xFFFFFFFFFFFFFFFF <= -1");
    condition_false!("-1 == 0xFFFFFFFFFFFFFFFF");
    condition_false!("-1 > 0xFFFFFFFFFFFFFFFF");
    condition_false!("-1 >= 0xFFFFFFFFFFFFFFFF");

    // Comparisons between unsigned integers and floats.
    condition_true!("0xFFFFFFFFFFFFFFFF > 1.0");
    condition_true!("0x8000000000000000 == 9223372036854775808.0");

    // Constant folding.
    condition_true!("0xFFFFFFFFFFFFFFFF - 1 == 0xFFFFFFFFFFFFFFFE");
    condition_true!("0x8000000000000000 - 1 == 0x7FFFFFFFFFFFFFFF");
    condition_true!(
        "0x8000000000000000 + 0x7FFFFFFFFFFFFFFF == 0xFFFFFFFFFFFFFFFF"
    );
    condition_true!("0xFFFFFFFFFFFFFFFF * 1 == 0xFFFFFFFFFFFFFFFF");
    condition_true!("0xFFFFFFFFFFFFFFFF & 0xFF == 0xFF");
    condition_true!("0xFFFFFFFFFFFFFFFF ^ 0xFF == 0xFFFFFFFFFFFFFF00");
    condition_true!("0x8000000000000000 | 1 == 0x8000000000000001");
    condition_true!("0xFFFFFFFFFFFFFFFF >> 60 == 15");
    condition_true!("0xFFFFFFFFFFFFFFFF << 4 == 0xFFFFFFFFFFFFFFF0");
    condition_true!("0x8000000000000000 + 0.0 == 9223372036854775808.0");
    condition_true!("9007199254740993 + 0 == 9007199254740993");

    // Division and modulus are unsigned.
    condition_true!(r"0xFFFFFFFFFFFFFFFF \ 2 == 0x7FFFFFFFFFFFFFFF");
    condition_true!("0xFFFFFFFFFFFFFFFF % 10 == 5");
    condition_true!(r"0x8000000000000000 \ 2.0 == 4611686018427387904.0");
    condition_true!(r"9223372036854775808.0 \ 0x8000000000000000 == 1.0");
    condition_true!(r"-1 \ 2.0 == -0.5");

    // When signed and unsigned integers are mixed, the result is unsigned,
    // regardless of the values of the signed integers. Negative integers are
    // interpreted as unsigned, so they wrap around.
    condition_true!(
        r"(4 \ 2) * (0xFFFFFFFFFFFFFFFF \ 2) == 0xFFFFFFFFFFFFFFFE"
    );
    condition_true!(
        r"(5 % 3) * (0xFFFFFFFFFFFFFFFF \ 2) == 0xFFFFFFFFFFFFFFFE"
    );
    condition_true!(
        r"(5 - 3) * (0xFFFFFFFFFFFFFFFF \ 2) == 0xFFFFFFFFFFFFFFFE"
    );
    condition_true!("0xFFFFFFFFFFFFFFFF + (-1) == 0xFFFFFFFFFFFFFFFE");
    condition_true!("(-1) + 0xFFFFFFFFFFFFFFFF == 0xFFFFFFFFFFFFFFFE");
    condition_true!("((-1) | 0x8000000000000000) == 0xFFFFFFFFFFFFFFFF");
    condition_true!(r"0xFFFFFFFFFFFFFFFF \ (-2) == 1");
    condition_true!("0xFFFFFFFFFFFFFFFF % (-2) == 1");

    // Same operations but with values not known at compile time.
    condition_true!(
        "for all x in (0xFFFFFFFFFFFFFFFF) : (
            x > 0 and x > -1 and x >= -1 and x != -1 and not x == -1 and
            -1 < x and -1 <= x and -1 != x and not -1 == x and
            x > 0x7FFFFFFFFFFFFFFF and x == 0xFFFFFFFFFFFFFFFF
        )"
    );
    condition_true!(
        r"for all x in (0xFFFFFFFFFFFFFFFF) : (
            x \ 2 == 0x7FFFFFFFFFFFFFFF and
            x \ 1.0 == 18446744073709551615.0 and
            18446744073709551615.0 \ x == 1.0 and
            x % 10 == 5 and
            x >> 60 == 15 and
            x << 4 == 0xFFFFFFFFFFFFFFF0 and
            x - 1 == 0xFFFFFFFFFFFFFFFE and
            x + 1 == 0 and
            x * 1.0 == 18446744073709551615.0 and
            x > 1.0
        )"
    );
    condition_true!(
        r"for all x in (-1) : (
            x \ 2.0 == -0.5 and
            2.0 \ x == -2.0
        )"
    );

    // Comparisons between unsigned and signed values not known at compile
    // time.
    condition_true!(
        "for all x in (0xFFFFFFFFFFFFFFFF) : (
            for all y in (-1) : (
                x > y and x >= y and x != y and not x == y and
                y < x and y <= x and y != x and not y == x
            )
        )"
    );
    condition_true!(
        "for all x in (0x8000000000000000) : (
            for all y in (1) : (x > y and y < x)
        )"
    );

    // When an unsigned integer is mixed with a signed integer the result is
    // unsigned, even if the value of the signed integer is not known at
    // compile time, or is negative.
    condition_true!(
        "for all x in (0xFFFFFFFFFFFFFFFF) : (
            for all y in (1) : (x - y == 0xFFFFFFFFFFFFFFFE and x - y > 0)
        )"
    );
    condition_true!(
        "for all x in (0xFFFFFFFFFFFFFFFF) : (
            for all y in (-1) : (
                x + y == 0xFFFFFFFFFFFFFFFE and x * y == 1 and x % y == 0
            )
        )"
    );
    condition_true!(
        r"for all i in (2..2) : (
            i * (0xFFFFFFFFFFFFFFFF \ 2) == 0xFFFFFFFFFFFFFFFE
        )"
    );

    // Shifts take the signedness of the left operand.
    condition_true!(
        "for all x in (0xFFFFFFFFFFFFFFFF) : (
            for all y in (60) : (x >> y == 15)
        )"
    );
    condition_true!(
        "for all x in (-1) : (
            for all y in (0x8000000000000000) : (x >> y == 0)
        )"
    );

    // Tuples that mix unsigned and signed integers are unsigned.
    condition_true!("for all x in (1, 0xFFFFFFFFFFFFFFFF) : (x > 0)");
    condition_true!(
        "for all x in (-5, 0xFFFFFFFFFFFFFFFF) : (x > 0xFFFFFFFFFFFFFFFA)"
    );

    // Unary minus produces a signed integer, while the bitwise not of an
    // unsigned integer is unsigned. Negating an unsigned integer greater
    // than 0x7FFFFFFFFFFFFFFF wraps around at runtime, but negating a
    // constant that produces a result that doesn't fit in a signed integer
    // is an error (e.g: `-(0xFFFFFFFFFFFFFFFF)`).
    condition_true!("for all x in (0xFFFFFFFFFFFFFFFF) : (-x == 1)");
    condition_true!("-(0x8000000000000000) == -9223372036854775808");
    condition_true!("~0xFFFFFFFFFFFFFFFF == 0");
    condition_true!("~0x7FFFFFFFFFFFFFFF == -9223372036854775808");

    // Dividing i64::MIN by -1 overflows signed 64-bit integer and evaluates
    // to undefined instead of trapping at runtime.
    condition_false!(r"-9223372036854775808 \ -1 == 0");
    condition_true!(r"not defined (-9223372036854775808 \ -1)");
    condition_true!("-9223372036854775808 % -1 == 0");

    // Dividing an unsigned integer by -1 is an unsigned division, where -1
    // is interpreted as 0xFFFFFFFFFFFFFFFF.
    condition_true!(r"0x8000000000000000 \ -1 == 0");
    condition_true!(r"0xFFFFFFFFFFFFFFFF \ -1 == 1");
}

#[test]
fn int64xx() {
    let data = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];

    condition_true!("int64(0) == 0x0807060504030201", &data);
    condition_true!("int64(1) == 0x0908070605040302", &data);
    condition_true!("int64(10) == -1", &data);
    condition_true!("int64(12) == -1", &data);
    condition_true!(r"int64(10) \ 2.0 == -0.5", &data);
    // Bytes 04 05 06 07 08 09 0A FF, the most significant byte is 0xFF.
    condition_true!("int64(3) < 0", &data);
    condition_true!("int64(3) == -0x00f5f6f7f8f9fafc", &data);

    condition_true!("int64be(0) == 0x0102030405060708", &data);
    condition_true!("int64be(1) == 0x0203040506070809", &data);
    condition_true!("int64be(10) == -1", &data);
    condition_true!("int64be(3) == 0x0405060708090aff", &data);

    // Dividing i64::MIN by -1 returns undefined.
    condition_true!(
        r"not defined (int64(0) \ -1)",
        &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80]
    );

    // Reading past the end of the data, or at a negative offset, returns
    // an undefined value.
    condition_false!("int64(13) == 0", &data);
    condition_false!("int64(13) != 0", &data);
    condition_false!("int64be(13) == 0", &data);
    condition_false!("int64be(13) != 0", &data);
    condition_false!("int64(-1) == 0", &data);
    condition_false!("int64(-1) != 0", &data);
}

#[test]
fn uint64xx() {
    let data = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];

    condition_true!("uint64(0) == 0x0807060504030201", &data);
    condition_true!("uint64(1) == 0x0908070605040302", &data);
    condition_true!("uint64(10) == 0xFFFFFFFFFFFFFFFF", &data);
    condition_true!("uint64(12) == 18446744073709551615", &data);

    // Bytes 04 05 06 07 08 09 0A FF, the most significant byte is 0xFF, but
    // the result is unsigned.
    condition_true!("uint64(3) > 0", &data);
    condition_true!("uint64(3) == 0xFF0A090807060504", &data);
    condition_true!("uint64(3) > 0x7FFFFFFFFFFFFFFF", &data);
    condition_true!("uint64(10) > -1", &data);
    condition_true!("uint64(10) >= -1", &data);
    condition_false!("uint64(10) == -1", &data);
    // `uint64` and `int64` read the same bits, but the values are different.
    condition_false!("uint64(10) == int64(10)", &data);
    condition_true!("uint64(10) > int64(10)", &data);
    condition_true!("uint64(0) == int64(0)", &data);

    // Arithmetic with unsigned results.
    condition_true!(r"uint64(10) \ uint8(0) == 0xFFFFFFFFFFFFFFFF", &data);
    condition_true!(r"uint64(10) \ 2 == 0x7FFFFFFFFFFFFFFF", &data);
    condition_true!(r"uint64(10) \ uint8(1) == 0x7FFFFFFFFFFFFFFF", &data);
    condition_true!(r"uint64(10) % uint8(9) == 5", &data);
    condition_true!("uint64(10) + uint8(0) == 0", &data);
    condition_true!("uint64(10) - uint16(0) == 0xFFFFFFFFFFFFFDFE", &data);
    condition_true!("uint64(10) - uint32(0) == 0xFFFFFFFFFBFCFDFE", &data);
    condition_true!("uint8(0) - 2 == -1", &data);
    condition_true!("uint16(0) - 0x0202 == -1", &data);
    condition_true!("uint32(0) - 0x04030202 == -1", &data);
    condition_true!("uint64(10) % 10 == 5", &data);
    condition_true!("uint64(10) >> 60 == 15", &data);
    condition_true!("uint64(10) + 1 == 0", &data);
    condition_true!("uint64(10) - 1 == 0xFFFFFFFFFFFFFFFE", &data);
    condition_true!("uint64(10) == 18446744073709551615.0", &data);
    condition_true!(r"uint64(10) \ 1.0 == 18446744073709551615.0", &data);

    condition_true!("uint64be(0) == 0x0102030405060708", &data);
    condition_true!("uint64be(1) == 0x0203040506070809", &data);
    condition_true!("uint64be(10) == 0xFFFFFFFFFFFFFFFF", &data);
    condition_true!("uint64be(3) == 0x0405060708090aff", &data);
    condition_true!("uint64be(5) == 0x060708090AFFFFFF", &data);

    // Reading past the end of the data, or at a negative offset, returns
    // an undefined value.
    condition_false!("uint64(13) == 0", &data);
    condition_false!("uint64(13) != 0", &data);
    condition_false!("uint64be(13) == 0", &data);
    condition_false!("uint64be(13) != 0", &data);
    condition_false!("uint64(-1) == 0", &data);
    condition_false!("uint64(-1) != 0", &data);
    condition_false!("uint8(0x7FFFFFFFFFFFFFFF) == 0", &data);
    condition_false!("float64(0x7FFFFFFFFFFFFFFF) == 0.0", &data);

    // Using `uint64` (> i64::MAX) or negative `int8` at runtime in
    // quantifiers, range bounds, and pattern anchors. Unsigned values greater
    // than i64::MAX behave like negative numbers in all these cases, which is
    // usually the intention when they are the result of a subtraction that
    // wrapped around.
    condition_false!("uint64(10) of (true)", &data);
    condition_false!("int8(10) of (true)", &data);
    condition_false!("for uint64(10) i in (0..1) : (true)", &data);
    condition_false!("for int8(10) i in (0..1) : (true)", &data);
    condition_false!("for any i in (0..uint64(10)) : (true)", &data);
    condition_false!("for any i in (5..uint64(10)) : (true)", &data);
    condition_false!("for any i in (uint64(10)..5) : (true)", &data);

    rule_false!(
        r#"
        rule test {
            strings:
                $a = { 01 02 }
            condition:
                uint64(10) of ($a) or int8(10) of ($a)
        }
        "#,
        &data
    );

    rule_false!(
        r#"
        rule test {
            strings:
                $a = { 01 02 }
            condition:
                $a at uint64(10) or $a in (0..uint64(10)) or #a in (0..uint64(10)) > 0
        }
        "#,
        &data
    );
}

#[test]
fn floatxx() {
    condition_true!("float32(0) == 1.0", &[0x00, 0x00, 0x80, 0x3f]);
    condition_true!("float32be(0) == 1.0", &[0x3f, 0x80, 0x00, 0x00]);

    condition_true!(
        "float32(0) == 3.1415927410125732",
        &[0xDB, 0x0F, 0x49, 0x40]
    );

    condition_true!(
        "float32be(0) == 3.1415927410125732",
        &[0x40, 0x49, 0x0F, 0xDB]
    );

    condition_true!(
        "float64be(0) == 1.0",
        &[0x3F, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    );

    condition_true!(
        "float64(0) == 1.0",
        &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x3F]
    );

    condition_true!(
        "float64be(0) == 3.141592653589793238462643",
        &[0x40, 0x09, 0x21, 0xFB, 0x54, 0x44, 0x2D, 0x18]
    );

    condition_true!(
        "float64(0) == 3.141592653589793238462643",
        &[0x18, 0x2D, 0x44, 0x54, 0xFB, 0x21, 0x09, 0x40]
    );
}

#[test]
fn for_in() {
    condition_true!("for any i in (0..1): ( 1 )");
    condition_false!("for any i in (0..1): ( 0 )");
    condition_true!(r#"for any i in (0..1): ( "a" )"#);
    condition_false!(r#"for any i in (0..1): ( "" )"#);
    condition_true!("for all i in (0..0) : ( true )");
    condition_false!("for all i in (0..0) : ( false )");
    condition_false!("for none i in (0..0) : ( true )");
    condition_true!("for none i in (0..0) : ( false )");
    condition_true!("for none i in (0..10) : ( false )");
    condition_false!("for none i in (0..10) : ( true )");
    condition_true!("for all i in (0..10) : ( true )");
    condition_false!("for all i in (0..10) : ( false )");
    condition_true!("for any i in (0..10) : ( i == 5 )");
    condition_false!("for none i in (0..10) : ( i == 5 )");
    condition_true!("for all i in (0..10) : ( i <= 10 )");
    condition_true!("for none i in (0..10) : ( i > 10 )");
    condition_true!("for all i in (3..5) : ( i >= 3 and i <= 5 )");

    // `for 0..` must behave as `for none...`
    condition_true!("for 0 i in (0..10) : ( i > 10 )");
    condition_false!("for 0 i in (0..10) : ( i == 5 )");

    condition_true!(
        "for all i in (0..10) : (
            for all j in (i..10) : (
                 j >= i
            )
        )"
    );

    condition_true!("for 1 i in (0..10) : ( i == 0 )");
    condition_true!("for 11 i in (0..10) : ( i == i )");
    condition_true!("for 1 i in (0..10) : ( i <= 1 )");
    condition_true!("for 2 i in (0..10) : ( i <= 1 )");
    condition_true!("for 1+1 i in (0..10) : ( i <= 1 )");
    condition_true!("for 50% i in (0..10) : ( i < 6 )");
    condition_false!("for 50% i in (0..10) : ( i >= 6 )");
    condition_true!("for 10% i in (0..9) : ( i == 0 )");
    condition_false!("for 11% i in (0..9) : ( i == 0 )");

    // Percentages computed at runtime can be outside the range [0, 100], and
    // `n * percentage / 100` may not fit in an i64. This must not trap. Such
    // percentages can't be satisfied, as the number of iterations that must
    // be true is either negative or larger than the number of iterations.
    condition_false!(
        "for int64(0) % i in (0..1000) : ( true )",
        &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80]
    );
    condition_false!(
        "for int64(0) % i in (0..1000) : ( true )",
        &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]
    );
    condition_false!(
        "for uint64(0) % i in (0..1000) : ( true )",
        &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
    );

    // Unsigned percentages are never negative. If `uint64(0)` was converted
    // to float as a signed integer it would be -1, `n * -1 / 100` would be
    // rounded to 0, and the loop would behave as `for none ...`.
    condition_false!(
        "for uint64(0) % i in (0..9) : ( false )",
        &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
    );

    // Negative percentages can't be satisfied either, even when
    // `n * percentage / 100` is rounded to 0, which would mean `none`.
    condition_false!("for int8(0) % i in (0..9) : ( false )", &[0xFF]);
    condition_false!("for int8(0) % i in (0..9) : ( true )", &[0xFF]);
    condition_false!("for int8(0) % i in (0..1000) : ( true )", &[0xFF]);

    // Negative quantifiers computed at runtime can't be satisfied.
    condition_false!("for int8(0) i in (0..9) : ( true )", &[0xFF]);
    condition_false!("for int8(0) i in (0..9) : ( false )", &[0xFF]);
    condition_false!("int8(0) of (true, false)", &[0xFF]);

    // If the range's lower bound is greater than the upper bound
    // the `for` loop is always false. The outer loop is only for
    // being able to write a loop with a range (i+1..i) where
    // the lower bound is greater than the higher bound, without
    // using constants. Writing a range like (2..1) is not possible
    // because it raises an error.
    condition_false!(
        "for any i in (1..1) : (
            for all j in (i + 1..i) : (
                true
            )
        )"
    );

    condition_false!(
        "for any i in (1..1) : (
            for all j in (i + 1..i) : (
                false
            )
        )"
    );

    condition_false!(
        "for any i in (1..1) : (
            for none j in (i + 1..i) : (
                true
            )
        )"
    );

    condition_false!(
        "for any i in (1..1) : (
            for none j in (i + 1..i) : (
                false
            )
        )"
    );

    // Negative lower bounds known at compile time are rejected by the
    // compiler, but the lower bound can be negative at runtime (e.g: when it
    // is computed from `filesize` or a pattern offset). In such cases the
    // loop iterates over the negative values as usual.
    condition_true!(
        "for any x in (-3) : ( for any i in (x..0) : ( i == -3 ) )"
    );
    condition_true!("for any x in (-3) : ( for 4 i in (x..0) : ( i <= 0 ) )");
    condition_true!(
        "for any i in (filesize - 10..filesize) : ( uint8(i) == 0x41 )",
        b"A"
    );

    // A negative (signed) lower bound with an unsigned upper bound that fits
    // in an `i64`.
    condition_true!(
        "for any x in (-2) : ( for 4 i in (x..uint64(0)) : ( true ) )",
        &[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    );

    // The range is empty when upper_bound < lower_bound, even if computing
    // `upper_bound - lower_bound + 1` wraps around into a positive number.
    condition_false!(
        "for any x in (0x7FFFFFFFFFFFFFFF) : (
            for any y in (-9223372036854775808) : (
                for any i in (x..y) : ( true )
            )
        )"
    );

    // Unsigned bounds greater than i64::MAX can't be represented by the loop
    // variable, so the range is empty. Usually, these bounds are the result of
    // an unsigned subtraction that wrapped around, like `x - 1` when `x` is 0.
    condition_false!(
        "for any x in (0xFFFFFFFFFFFFFFFE) : (
            for any y in (0xFFFFFFFFFFFFFFFF) : (
                for any i in (x..y) : ( true )
            )
        )"
    );
    condition_false!(
        "for any x in (0xFFFFFFFFFFFFFFFF) : (
            for any i in (0..x) : ( true )
        )"
    );
    condition_false!(
        "for any x in (0, 0xFFFFFFFFFFFFFFFF) : (
            for any i in (0..x - 1) : ( true )
        )"
    );

    // Ranges with more than i64::MAX items are iterated, even though the
    // number of items doesn't fit in an `i64`.
    condition_true!("for any i in (0..0x7FFFFFFFFFFFFFFF) : ( i == 1 )");
    condition_true!(
        "for any x in (-9223372036854775808) : (
            for any i in (x..0x7FFFFFFFFFFFFFFF) : ( i == x + 1 )
        )"
    );

    condition_true!(r#"for any e in (1,2,3) : (e == 3)"#);
    condition_true!(r#"for any e in (1+1,2+2) : (e == 2)"#);
    condition_false!(r#"for any e in (1+1,2+2) : (e == 3)"#);
    condition_true!(r#"for all e in (1+1,2+2) : (e < 5)"#);
    condition_true!(r#"for 2 s in ("foo", "bar", "baz") : (s contains "ba")"#);
    condition_true!(r#"for all x in (1.0, 2.0, 3.0) : (x >= 1.0)"#);
    condition_true!(r#"for none x in (1.0, 2.0, 3.0) : (x > 4.0)"#);

    // https://github.com/VirusTotal/yara-x/issues/87
    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"not for any i in (0..test_proto2.int64_undef) : (true)"#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"for any i in (test_proto2.int64_undef, 0, 1) : (i == 1)"#
    );
}

#[test]
fn with() {
    condition_true!(r#"with foo = 1 + 1 : (foo == 2)"#);
    condition_false!(r#"with foo = 1 + 1 : (foo == 3)"#);
    condition_true!(r#"with foo = 1 + 1, bar = 2 + 2 : (foo + bar == 6)"#);
    condition_false!(r#"with foo = 1 + 1, bar = 2 + 2 : (foo + bar == 7)"#);

    #[cfg(feature = "test_proto2-module")]
    condition_true!(r#"with foo = test_proto2.array_int64[0]: (foo == 1)"#);

    #[cfg(feature = "test_proto2-module")]
    condition_true!(r#"with foo = test_proto2.array_int64: (foo[0] == 1)"#);

    #[cfg(feature = "test_proto2-module")]
    condition_false!(
        r#"with foo = test_proto2.array_int64[test_proto2.int64_zero]: (foo == 10)"#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"with foo = test_proto2.map_string_struct["foo"].nested_int64_one: (foo == 1)"#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"with foo = test_proto2.map_string_struct: (foo["foo"].nested_int64_one== 1)"#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"with foo = test_proto2.nested: (foo.nested_int64_one == 1 )"#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_false!(
        r#"with foo = test_proto2.nested: (foo.nested_int64_one == 0 )"#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"with foo = test_proto2.uppercase("foo"): (foo == "FOO" )"#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_false!(
        r#"with foo = test_proto2.uppercase("foo"): (foo == "FoO" )"#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_false!(r#"with foo = test_proto2.undef_i64(): (foo == 1)"#);

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"not defined with foo = test_proto2.undef_i64(): (foo == 1)"#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"with
              foo = test_proto2.undef_i64(),
              bar = 1 :
           (
              not defined foo and bar == 1
           )"#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"with
              bar = test_proto2.array_string[1],
              baz = test_proto2.array_string[2]:
           (
              bar == "bar" and baz == "baz"
           )"#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"for any i in (0..1): (
             with foo = test_proto2.array_int64[i]: (foo == 1)
           )"#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"for all i in (0..0): (
             with
                foo = test_proto2.array_int64[i],
                bar = test_proto2.array_int64[i + 1] :
             (
                foo == 1 and bar == 10
             )
           )"#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_false!(
        r#"for all i in (0..2): (
            with
               foo = test_proto2.array_int64[i],
               bar = test_proto2.array_int64[i + 1] :
            (
               foo == 1 and bar == foo * 10
            )
        )"#
    );

    // Enums, enum-only namespaces, and function-only namespaces may exist only
    // at compile time, yet can still be bound to `with` variables.
    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"with foo = test_proto2.Enumeration : (foo.ITEM_1 == 1)"#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"with
              foo = test_proto2.Enumeration,
              bar = test_proto2.int32_one :
           (
              foo.ITEM_1 == bar
           )"#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"with foo = test_proto2.TopLevelEnumeration, bar = foo : (
             bar.ITEM_0x1000 == 0x1000
           )
        "#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"with foo = test_proto2.NestedProto2, bar = foo.NestedEnumeration : (
             foo.NestedEnumeration.ITEM_1 == 1 and bar.ITEM_1 == 1
           )
        "#
    );

    #[cfg(feature = "lnk-module")]
    rule_true!(
        r#"
        import "lnk"
        rule test {
          condition:
            with show = lnk.ShowCommand : ( show.NORMAL == 1 )
        }
        "#,
        &[]
    );

    #[cfg(feature = "vt-module")]
    rule_true!(
        r#"
        import "vt"
        rule test {
          condition:
            with http = vt.Http, method = http.Method : (
              http.Method.GET == method.GET
            )
        }
        "#,
        &[]
    );

    #[cfg(feature = "cuckoo-module")]
    rule_true!(
        r#"
        import "cuckoo"
        rule test {
          condition:
            with net = cuckoo.network, n = net, dns = n.dns_lookup : (
              not net.dns_lookup(/foo/) and not dns(/foo/)
            )
        }
        "#,
        &[]
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"with foo = test_proto2.add:
           (
              foo(1,2) == 3
           )
        "#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"with one = test_proto2.int32_one:
           (
             for any i in (0..1) : (
               i == one and test_proto2.add(1,2) == 3 and test_proto2.float_zero + 1 == 1.0
             )
             and for any j in (0..1) : (
               test_proto2.add(1,2) != 0 and test_proto2.float_zero + 1 == 1.0
             )
          )
        "#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"with one = test_proto2.int32_one : (
             with nested = one : (
                nested == 1
             )
           )
        "#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"with t = test_proto2 : (
             with nested = t : (
                nested.int32_one == 1
             )
           )
        "#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"with one = test_proto2.int32_one,
                two = test_proto2.add(one, 1),
                three = two + 1: (
             one == 1 and
             two == 2 and
             three == 3
           )
        "#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_true!(
        r#"with one = test_proto2.int32_one,
                two = test_proto2.add(one, 1),
                three = two + 1,
                four = 4: (

                with seven = three + four: (
                    seven == 7
                )
           )
        "#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_false!(
        r#"with undef_1 = uint32(100000),
                undef_2 = uint32(undef_1),
                one = 1: (
                undef_2 != one
           )
        "#
    );

    #[cfg(feature = "test_proto2-module")]
    condition_false!(
        r#"for any i in (1..2): (
            with undef_1 = uint32(100000),
                undef_2 = uint32(undef_1) + i,
                one = i: (
                undef_2 != one
           )
        )
        "#
    );

    condition_true!(r#"with re = /foo.*bar/ : ("foo123bar" matches re)"#);
    condition_false!(r#"with re = /foo.*bar/ : ("foo123baz" matches re)"#);
    condition_true!(r#"with re = /foobar/i : ("xxFOOBARxx" matches re)"#);
    condition_true!(r#"with r1 = /foo.*1/, r2 = r1 : ("foo_1" matches r2)"#);
    condition_true!(
        r#"with r1 = /foo.*1/, r2 = /bar.*2/ : ("bar_2" matches r1 or "bar_2" matches r2)"#
    );
}

#[test]
fn len_methods() {
    #[cfg(feature = "test_proto2-module")]
    condition_true!(r#"test_proto2.array_bool.len() == 2"#);
    condition_true!(r#"test_proto2.array_int64.len() == 3"#);
    condition_true!(r#"test_proto2.array_string.len() == 3"#);
    condition_true!(r#"test_proto2.map_int64_int64.len() == 1"#);
    condition_true!(r#"test_proto2.string_foo.len() == 3"#);
}

#[test]
fn text_patterns() {
    pattern_true!(r#""issi""#, b"mississippi");
    pattern_true!(r#""issi" ascii"#, b"mississippi");
    pattern_false!(r#""issi" wide "#, b"mississippi");
    pattern_false!(r#""ssippis""#, b"mississippi");
    pattern_true!(r#""IssI" nocase"#, b"mississippi");
    pattern_true!(r#""IssISSi" nocase"#, b"mississippi");
    pattern_false!(r#""IssISi" nocase"#, b"mississippi");

    pattern_true!(
        r#""issi" wide "#,
        b"m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00"
    );

    pattern_true!(
        r#""issi" ascii wide"#,
        b"m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00"
    );

    pattern_true!(
        r#""🙈🙉🙊""#,
        b"\xF0\x9F\x99\x88\xF0\x9F\x99\x89\xF0\x9F\x99\x8A"
    );
}

#[test]
fn hex_patterns() {
    pattern_true!(r#"{ 01 }"#, &[0x01]);
    pattern_true!(r#"{ 01 02 03 04 }"#, &[0x01, 0x02, 0x03, 0x04]);
    pattern_true!(r#"{ 01 ?? 03 04 }"#, &[0x01, 0x02, 0x03, 0x04]);

    pattern_false!(r#"{ 01 1? 03 04 }"#, &[0x01, 0x02, 0x03, 0x04]);
    pattern_true!(r#"{ 01 0? 03 04 }"#, &[0x01, 0x02, 0x03, 0x04]);
    pattern_false!(r#"{ 01 ?0 03 04 }"#, &[0x01, 0x02, 0x03, 0x04]);
    pattern_true!(r#"{ 01 ?2 03 04 }"#, &[0x01, 0x02, 0x03, 0x04]);

    pattern_true!(
        r#"{ (01 02 03 04 | 05 06 07 08) }"#,
        &[0x01, 0x02, 0x03, 0x04]
    );

    pattern_match!(
        r#"{ 01 02 03 04 (05 0? | 06 0?) }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x06, 0x07],
        &[0x01, 0x02, 0x03, 0x04, 0x06, 0x07]
    );

    pattern_match!(
        r#"{ 01 02 [-] 03 04 }"#,
        &[0x01, 0x02, 0x03, 0x04],
        &[0x01, 0x02, 0x03, 0x04]
    );

    pattern_match!(
        r#"{ 01 02 [-] 03 04 }"#,
        &[0x01, 0x02, 0xFF, 0x03, 0x04],
        &[0x01, 0x02, 0xFF, 0x03, 0x04]
    );

    pattern_match!(
        r#"{ 01 ?? 02 [-] 03 ?? 04 }"#,
        &[0x01, 0xFF, 0x02, 0x03, 0xFF, 0x04],
        &[0x01, 0xFF, 0x02, 0x03, 0xFF, 0x04]
    );

    pattern_match!(
        r#"{ 01 ?? 02 [-] 03 ?? 04 }"#,
        &[0x01, 0xFF, 0x02, 0xFF, 0x03, 0xFF, 0x04],
        &[0x01, 0xFF, 0x02, 0xFF, 0x03, 0xFF, 0x04]
    );

    pattern_match!(
        r#"{ 01 ?? 02 [-] 03 ?? 04 }"#,
        &[0x01, 0xFF, 0x02, 0xFF, 0xFF, 0x03, 0xFF, 0x04],
        &[0x01, 0xFF, 0x02, 0xFF, 0xFF, 0x03, 0xFF, 0x04]
    );

    pattern_match!(
        r#"{ 01 02 [-] 03 04 [-] 05 06 }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]
    );

    pattern_match!(
        r#"{ 01 02 [-] 03 04 [-] 05 06 }"#,
        &[0x01, 0x02, 0xFF, 0x03, 0x04, 0xFF, 0x05, 0x06],
        &[0x01, 0x02, 0xFF, 0x03, 0x04, 0xFF, 0x05, 0x06]
    );

    pattern_match!(
        r#"{ 01 02 [-] 03 04 [-] 05 06 }"#,
        &[0x01, 0x02, 0xFF, 0xFF, 0x03, 0x04, 0xFF, 0x05, 0x06],
        &[0x01, 0x02, 0xFF, 0xFF, 0x03, 0x04, 0xFF, 0x05, 0x06]
    );

    pattern_match!(
        r#"{ 01 02 [1] 03 04 [2] 05 06 }"#,
        &[0x01, 0x02, 0xFF, 0x03, 0x04, 0xFF, 0xFF, 0x05, 0x06],
        &[0x01, 0x02, 0xFF, 0x03, 0x04, 0xFF, 0xFF, 0x05, 0x06]
    );

    pattern_match!(
        r#"{ 01 02 [0-2] 03 04 05 [1] 06 07 }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0xFF, 0x06, 0x07],
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0xFF, 0x06, 0x07]
    );

    pattern_match!(
        r#"{ 01 02 [1-] 03 04 05 [1-] 06 07 }"#,
        &[0x01, 0x02, 0xFF, 0x03, 0x04, 0x05, 0xFF, 0x06, 0x07],
        &[0x01, 0x02, 0xFF, 0x03, 0x04, 0x05, 0xFF, 0x06, 0x07]
    );

    pattern_match!(
        r#"{ 01 02 [0-3] 03 04 05 [1-] 06 07 }"#,
        &[0x01, 0x02, 0xFF, 0x03, 0x04, 0x05, 0xFF, 0x06, 0x07],
        &[0x01, 0x02, 0xFF, 0x03, 0x04, 0x05, 0xFF, 0x06, 0x07]
    );

    pattern_match!(
        r#"{ 01 02 [0-3] 03 04 05 [1-] 06 07 }"#,
        &[0x01, 0x02, 0xFF, 0xFF, 0xFF, 0x03, 0x04, 0x05, 0xFF, 0x06, 0x07],
        &[0x01, 0x02, 0xFF, 0xFF, 0xFF, 0x03, 0x04, 0x05, 0xFF, 0x06, 0x07]
    );

    pattern_match!(
        r#"{ ?? 02 [0-3] 03 04 05 [1-] 06 ?? }"#,
        &[0x01, 0x02, 0xFF, 0xFF, 0xFF, 0x03, 0x04, 0x05, 0xFF, 0x06, 0x07],
        &[0x01, 0x02, 0xFF, 0xFF, 0xFF, 0x03, 0x04, 0x05, 0xFF, 0x06, 0x07]
    );

    pattern_match!(
        r#"{ ?? 02 [0-3] 03 04 05 [1-2] 06 ?? }"#,
        &[0x01, 0x02, 0xFF, 0xFF, 0xFF, 0x03, 0x04, 0x05, 0xFF, 0x06, 0x07],
        &[0x01, 0x02, 0xFF, 0xFF, 0xFF, 0x03, 0x04, 0x05, 0xFF, 0x06, 0x07]
    );

    pattern_match!(
        r#"{ 01 02 03 04 [1-2] 05 06  }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x0A, 0x0A, 0x05, 0x06],
        &[0x01, 0x02, 0x03, 0x04, 0x0A, 0x0A, 0x05, 0x06]
    );

    pattern_match!(
        r#"{ 01 02 [1-2] 03 04 05 06 }"#,
        &[0x01, 0x02, 0x0A, 0x0A, 0x03, 0x04, 0x05, 0x06],
        &[0x01, 0x02, 0x0A, 0x0A, 0x03, 0x04, 0x05, 0x06]
    );

    // Masked atom exceeding MAX_ATOMS_PER_REGEXP (16^4 = 65536) is trimmed to
    // 3 bytes (4096 atoms) and verified by FastVM.
    pattern_match!(
        r#"{ ?1 ?2 ?3 ?4 [1-2] ?5 }"#,
        &[0xA1, 0xB2, 0xC3, 0xD4, 0xFF, 0xE5],
        &[0xA1, 0xB2, 0xC3, 0xD4, 0xFF, 0xE5]
    );

    pattern_false!(
        r#"{ ?1 ?2 ?3 ?4 [1-2] ?5 }"#,
        &[0xA1, 0xB2, 0xC3, 0xD0, 0xFF, 0xE5]
    );

    // Alternation mixing an over-budget masked atom and a literal atom, with
    // both backward and forward FastVM code.
    pattern_match!(
        r#"{ 00 [1-2] (?1 ?2 ?3 ?4 | AA BB CC DD) [1-2] ?5 }"#,
        &[0x00, 0x99, 0x11, 0x22, 0x33, 0x44, 0x88, 0x75],
        &[0x00, 0x99, 0x11, 0x22, 0x33, 0x44, 0x88, 0x75]
    );

    pattern_match!(
        r#"{ 00 [1-2] (?1 ?2 ?3 ?4 | AA BB CC DD) [1-2] ?5 }"#,
        &[0x00, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0x88, 0x75],
        &[0x00, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0x88, 0x75]
    );

    pattern_false!(
        r#"{ 00 [1-2] (?1 ?2 ?3 ?4 | AA BB CC DD) [1-2] ?5 }"#,
        &[0x00, 0x99, 0x11, 0x22, 0x33, 0x40, 0x88, 0x75]
    );

    pattern_false!(
        r#"{ 00 [1-2] (?1 ?2 ?3 ?4 | AA BB CC DD) [1-2] ?5 }"#,
        &[0x01, 0x99, 0x11, 0x22, 0x33, 0x44, 0x88, 0x75]
    );

    // 65-alternative leading-wildcard hex pattern (65 * 256 = 16640 atoms)
    // narrows 2 alternatives from the start (backtrack == 1) while keeping
    // the rest untouched. Verify both trimmed and untrimmed alternatives match
    // and that the dropped leading byte and backward piece are still checked.
    let alts = (0..65_u8)
        .map(|i| format!("{:X}? 1? 80 {:02X}", i % 16, i))
        .collect::<Vec<_>>()
        .join(" | ");
    let rule = format!(
        "rule test {{ strings: $a = {{ 00 [1-2] ({alts}) [1-2] FF }} condition: $a }}"
    );
    rule_true!(
        rule.as_str(),
        &[0x00, 0x99, 0x0A, 0x1B, 0x80, 0x00, 0x88, 0xFF]
    );
    rule_true!(
        rule.as_str(),
        &[0x00, 0x99, 0x0A, 0x1B, 0x80, 0x40, 0x88, 0xFF]
    );
    rule_false!(
        rule.as_str(),
        &[0x00, 0x99, 0x1A, 0x1B, 0x80, 0x40, 0x88, 0xFF]
    );
    rule_false!(
        rule.as_str(),
        &[0x01, 0x99, 0x0A, 0x1B, 0x80, 0x40, 0x88, 0xFF]
    );

    pattern_match!(
        r#"{ 01 02 03 04 [1-2] (06 07 | 07 08) }"#,
        &[0x01, 0x02, 0x03, 0x04, 0xFF, 0x06, 0x07],
        &[0x01, 0x02, 0x03, 0x04, 0xFF, 0x06, 0x07]
    );

    pattern_match!(
        r#"{ 01 02 03 04 [1-2] (06 07 | 07 08) }"#,
        &[0x01, 0x02, 0x03, 0x04, 0xFF, 0xFF, 0x06, 0x07],
        &[0x01, 0x02, 0x03, 0x04, 0xFF, 0xFF, 0x06, 0x07]
    );

    pattern_false!(
        r#"{ 01 02 03 04 [1-2] (06 07 | 07 08) }"#,
        &[0x01, 0x02, 0x03, 0x04, 0xFF, 0xFF, 0x06, 0x06, 0x07]
    );

    pattern_match!(
        r#"{ 01 02 03 04 [1-2] (06 07 | 07 08) }"#,
        &[0x01, 0x02, 0x03, 0x04, 0xFF, 0x07, 0x08],
        &[0x01, 0x02, 0x03, 0x04, 0xFF, 0x07, 0x08]
    );

    pattern_match!(
        r#"{ 01 02 03 04 [1-2] (06 07 | 07 08) }"#,
        &[0x01, 0x02, 0x03, 0x04, 0xFF, 0xFF, 0x07, 0x08],
        &[0x01, 0x02, 0x03, 0x04, 0xFF, 0xFF, 0x07, 0x08]
    );

    pattern_match!(
        r#"{ 01 02 03 04 [1-2] (06 07 | 07 08) }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x0A, 0x07, 0x08],
        &[0x01, 0x02, 0x03, 0x04, 0x0A, 0x07, 0x08]
    );

    pattern_match!(
        r#"{ 01 02 03 04 [1-2] (06 07 | 07 08) }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x0A, 0x0A, 0x07, 0x08],
        &[0x01, 0x02, 0x03, 0x04, 0x0A, 0x0A, 0x07, 0x08]
    );

    pattern_match!(
        r#"{ (01 02 | 03 04) [1-2] 05 06 07 08 }"#,
        &[0x01, 0x02, 0xFF, 0x05, 0x06, 0x07, 0x08],
        &[0x01, 0x02, 0xFF, 0x05, 0x06, 0x07, 0x08]
    );

    pattern_match!(
        r#"{ (01 02 | 03 04) [1-2] 05 06 07 08 }"#,
        &[0x01, 0x02, 0xFF, 0xFF, 0x05, 0x06, 0x07, 0x08],
        &[0x01, 0x02, 0xFF, 0xFF, 0x05, 0x06, 0x07, 0x08]
    );

    pattern_false!(
        r#"{ (01 02 | 03 04) [1-2] 05 06 07 08 }"#,
        &[0x01, 0x02, 0x02, 0xFF, 0xFF, 0x05, 0x06, 0x07, 0x08]
    );

    pattern_match!(
        r#"{ (01 02 | 03 04) [1-2] 05 06 07 08 }"#,
        &[0x01, 0x02, 0x0A, 0x05, 0x06, 0x07, 0x08],
        &[0x01, 0x02, 0x0A, 0x05, 0x06, 0x07, 0x08]
    );

    pattern_match!(
        r#"{ (01 02 | 03 04) [1-2] 05 06 07 08 }"#,
        &[0x01, 0x02, 0x0A, 0x0A, 0x05, 0x06, 0x07, 0x08],
        &[0x01, 0x02, 0x0A, 0x0A, 0x05, 0x06, 0x07, 0x08]
    );

    pattern_match!(
        r#"{ 01 02 [0-1] 04 05 [0-2] 06 07 }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07],
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]
    );

    pattern_match!(
        r#"{ 01 02 [0-1] 04 05 [0-2] 06 07 }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0xFF, 0x06, 0x07],
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0xFF, 0x06, 0x07]
    );

    pattern_match!(
        r#"{ 01 02 [0-5] 04 05 }"#,
        &[0x01, 0x02, 0xFF, 0x03, 0x04, 0x05],
        &[0x01, 0x02, 0xFF, 0x03, 0x04, 0x05]
    );

    pattern_match!(
        r#"{ 01 02 [0-5] 04 05 }"#,
        &[0x01, 0x02, 0xFF, 0xFF, 0x03, 0x04, 0x05],
        &[0x01, 0x02, 0xFF, 0xFF, 0x03, 0x04, 0x05]
    );

    pattern_match!(
        r#"{ 01 02 [0-5] 04 05 }"#,
        &[0x01, 0x02, 0xFF, 0xFF, 0xFF, 0x03, 0x04, 0x05],
        &[0x01, 0x02, 0xFF, 0xFF, 0xFF, 0x03, 0x04, 0x05]
    );

    pattern_match!(
        r#"{ 01 02 03 [0-6] 04 05 06 }"#,
        &[0x01, 0x02, 0x03, 0xFF, 0xFF, 0xFF, 0x04, 0xFF, 0x04, 0x05, 0x06],
        &[0x01, 0x02, 0x03, 0xFF, 0xFF, 0xFF, 0x04, 0xFF, 0x04, 0x05, 0x06]
    );

    pattern_match!(
        r#"{ 01 02 [0-2] 03 [0-2] 03 }"#,
        &[0x01, 0x2, 0x03, 0x03, 0x03, 0x03],
        &[0x01, 0x2, 0x03, 0x03]
    );

    pattern_match!(
        r#"{ 01 02 [0-2] 03 [0-2] 03 }"#,
        &[0x01, 0x02, 0xFF, 0x03, 0x03, 0x03, 0x03],
        &[0x01, 0x02, 0xFF, 0x03, 0x03]
    );

    pattern_match!(
        r#"{ 01 02 [0-2] 03 [0-2] 03 }"#,
        &[0x01, 0x02, 0xFF, 0x03, 0xFF, 0x03],
        &[0x01, 0x02, 0xFF, 0x03, 0xFF, 0x03]
    );

    pattern_match!(
        r#"{ 01 02 [0-2] 03 [0-2] 04 [2-3] 04 }"#,
        &[0x01, 0x02, 0x03, 0x04, 0xFF, 0xFF, 0x04],
        &[0x01, 0x02, 0x03, 0x04, 0xFF, 0xFF, 0x04]
    );

    pattern_match!(
        r#"{ 01 02 [0-2] 03 [0-2] 04 [2-3] 04 }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x04, 0x04, 0x04],
        &[0x01, 0x02, 0x03, 0x04, 0x04, 0x04, 0x04]
    );

    pattern_match!(
        r#"{ 01 02 [0-2] 03 [0-2] 04 [2-3] 04 }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x04, 0x04, 0x04, 0x04],
        &[0x01, 0x02, 0x03, 0x04, 0x04, 0x04, 0x04]
    );

    pattern_match!(
        r#"{ 01 02 [0-2] 03 [0-2] 04 [2-3] 04 }"#,
        &[0x01, 0x02, 0xFF, 0x03, 0x04, 0x04, 0x04, 0x04],
        &[0x01, 0x02, 0xFF, 0x03, 0x04, 0x04, 0x04, 0x04]
    );

    pattern_match!(
        r#"{ 01 02 [0-2] 03 [0-2] 04 [2-3] 04 }"#,
        &[0x01, 0x02, 0xFF, 0x03, 0xFF, 0x04, 0x04, 0x04, 0x04],
        &[0x01, 0x02, 0xFF, 0x03, 0xFF, 0x04, 0x04, 0x04, 0x04]
    );

    pattern_false!(
        r#"{ 01 02 [0-2] 03 [0-2] 04 [2-3] 04 }"#,
        &[0x01, 0x02, 0xFF, 0x03, 0xFF, 0xFF, 0xFF, 0x04, 0x04, 0x04, 0x04]
    );

    pattern_match!(
        r#"{ 01 [-] [4-] [-] 02 }"#,
        &[0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0x02],
        &[0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0x02]
    );

    pattern_false!(
        r#"{ 01 [-] [5-] [-] 02 }"#,
        &[0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0x02]
    );

    pattern_false!(r#"{ 03 04 [-] 01 02 }"#, &[0x01, 0x02, 0x03, 0x04]);
    pattern_false!(r#"{ 01 02 [2-] 03 04 }"#, &[0x01, 0x02, 0xFF, 0x03, 0x04]);

    pattern_false!(
        r#"{ 01 03 03 [1-3] 03 04 05 06 07 }"#,
        &[0x01, 0x03, 0x03, 0x03, 0x04, 0x05, 0x06, 0x07]
    );

    pattern_match!(
        r#"{ 01 02 ~03 04 05 }"#,
        &[0x01, 0x02, 0xFF, 0x04, 0x05],
        &[0x01, 0x02, 0xFF, 0x04, 0x05]
    );

    pattern_match!(
        r#"{ (01 02 ~03 04 05 | 01 02 ~00 04 05) }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x05],
        &[0x01, 0x02, 0x03, 0x04, 0x05]
    );

    pattern_match!(
        r#"{ 01 02 ~?2 04 05 }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x05],
        &[0x01, 0x02, 0x03, 0x04, 0x05]
    );

    pattern_match!(
        r#"{ 01 02 ~2? 04 05 }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x05],
        &[0x01, 0x02, 0x03, 0x04, 0x05]
    );

    pattern_false!(r#"{ 01 02 ~03 04 05 }"#, &[0x01, 0x02, 0x03, 0x04, 0x05]);
    pattern_false!(r#"{ 01 02 ~?3 04 05 }"#, &[0x01, 0x02, 0x03, 0x04, 0x05]);
    pattern_false!(r#"{ 01 02 ~2? 04 05 }"#, &[0x01, 0x02, 0x20, 0x04, 0x05]);

    pattern_match!(
        r#"{ (01 02 ~0? 04 05 | 01 02 ~?2 04 05) }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x05],
        &[0x01, 0x02, 0x03, 0x04, 0x05]
    );

    pattern_match!(
        r#"{ (01|11) (02|12) (03|13) (04|14) (05|15) (06|16) (07|17) }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07],
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]
    );

    pattern_match!(
        r#"{ (01|11) (02|12) (03|13) (04|14) (05|15) (06|16) (07|17) }"#,
        &[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17],
        &[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17]
    );

    pattern_match!(
        r#"{ (01|11) (02|12) (03|13) (04|14) (05|15) (06|16) (07|17) }"#,
        &[0x01, 0x12, 0x03, 0x14, 0x05, 0x16, 0x07],
        &[0x01, 0x12, 0x03, 0x14, 0x05, 0x16, 0x07]
    );

    pattern_match!(
        r#"{ (01 02 | 11 12) (03 04 | 13 14) (05 06 | 15 16) }"#,
        &[0x01, 0x02, 0x13, 0x14, 0x05, 0x06],
        &[0x01, 0x02, 0x13, 0x14, 0x05, 0x06]
    );

    pattern_match!(
        r#"{ (01 02 | 11 12) (03 04 | 13 14) (05 06 | 15 16) 07 08 09 }"#,
        &[0x01, 0x02, 0x13, 0x14, 0x05, 0x06, 0x07, 0x08, 0x09],
        &[0x01, 0x02, 0x13, 0x14, 0x05, 0x06, 0x07, 0x08, 0x09]
    );

    pattern_match!(
        r#"{ 01 02 (03 04 | FF FF) (05 06 | FF FF) 07 08 09 }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09],
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09]
    );

    pattern_match!(
        r#"{ 01 02 (03 04 | FF FF) (05 06 | FF FF) 07 08 09 }"#,
        &[0x01, 0x02, 0xFF, 0xFF, 0xFF, 0xFF, 0x07, 0x08, 0x09],
        &[0x01, 0x02, 0xFF, 0xFF, 0xFF, 0xFF, 0x07, 0x08, 0x09]
    );

    pattern_match!(
        r#"{ 01 02 (0? | 1? | 2?) 03 04 }"#,
        &[0x01, 0x02, 0x0F, 0x03, 0x04],
        &[0x01, 0x02, 0x0F, 0x03, 0x04]
    );

    pattern_match!(
        r#"{ 01 02 (0? | 1? | 2?) 03 04 }"#,
        &[0x01, 0x02, 0x1F, 0x03, 0x04],
        &[0x01, 0x02, 0x1F, 0x03, 0x04]
    );

    pattern_match!(
        r#"{ 01 02 (0? | 1? | 2?) 03 04 }"#,
        &[0x01, 0x02, 0x0F, 0x03, 0x04],
        &[0x01, 0x02, 0x0F, 0x03, 0x04]
    );

    pattern_match!(
        r#"{ 01 02 [0-4] 03 ( 1? | 2? | 3? ) }"#,
        &[0x01, 0x02, 0xFF, 0x03, 0x11],
        &[0x01, 0x02, 0xFF, 0x03, 0x11]
    );

    pattern_match!(
        r#"{ 01 02 [0-4] 03 ( 1? | 2? | 3? ) }"#,
        &[0x01, 0x02, 0xFF, 0x03, 0x22],
        &[0x01, 0x02, 0xFF, 0x03, 0x22]
    );

    pattern_match!(
        r#"{ 01 02 [0-4] 03 ( 1? | 2? | 3? ) }"#,
        &[0x01, 0x02, 0xFF, 0x03, 0x33],
        &[0x01, 0x02, 0xFF, 0x03, 0x33]
    );

    pattern_match!(
        r#"{ 01 ?? 2? 3? }"#,
        &[0x01, 0xFF, 0x22, 0x33],
        &[0x01, 0xFF, 0x22, 0x33]
    );

    pattern_match!(
        r#"{ E8 ?? ?? [1-512] (AA | BB B?) 01 02 03 04 }"#,
        &[0xE8, 0xFF, 0xFF, 0xFF, 0xBB, 0xB1, 0x01, 0x02, 0x03, 0x04],
        &[0xE8, 0xFF, 0xFF, 0xFF, 0xBB, 0xB1, 0x01, 0x02, 0x03, 0x04]
    );

    pattern_match!(
        r#"{ E8 ?? ?? [1-512] (AA | BB B?) 01 02 03 04 }"#,
        &[0xE8, 0xFF, 0xFF, 0xFF, 0xAA, 0x01, 0x02, 0x03, 0x04],
        &[0xE8, 0xFF, 0xFF, 0xFF, 0xAA, 0x01, 0x02, 0x03, 0x04]
    );

    pattern_match!(
        r#"{ 01 02 03 04 (05 | 06 0?) }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07],
        &[0x01, 0x02, 0x03, 0x04, 0x05]
    );

    pattern_match!(
        r#"{ 01 02 03 04 (05 | 06 0?) }"#,
        &[0x01, 0x02, 0x03, 0x04, 0x06, 0x07],
        &[0x01, 0x02, 0x03, 0x04, 0x06, 0x07]
    );

    // https://github.com/VirusTotal/yara-x/issues/383
    pattern_match!(
        r#"{
            ( 2D A? FF FF FF  |
              81 E8 ( A? | B? | C? | D? ) FF  |
              81 E9 ( A? | B? | C? | D? ) FF  |
              81 EA ( A? | B? | C? | D? ) FF  |
              81 EB ( A? | B? | C? | D? ) FF  |
              81 ED ( A? | B? | C? | D? ) FF  |
              81 EE ( A? | B? | C? | D? ) FF  |
              81 EF ( A? | B? | C? | D? ) FF  |
              6A 2? 03 ?? 24 ( 58 | 59 | 5A | 5B | 5D | 5E | 5F ) |
              6A 3? 03 ?? 24 ( 58 | 59 | 5A | 5B | 5D | 5E | 5F ) |
              6A 4? 03 ?? 24 ( 58 | 59 | 5A | 5B | 5D | 5E | 5F ) |
              6A 5? 03 ?? 24 ( 58 | 59 | 5A | 5B | 5D | 5E | 5F ) |
              83 C0 ( 2? | 3? | 4? | 5? )  |
              83 C1 ( 2? | 3? | 4? | 5? )  |
              83 C2 ( 2? | 3? | 4? | 5? )  |
              83 C3 ( 2? | 3? | 4? | 5? )  |
              8D 40 ( 2? | 3? | 4? | 5? )  |
              8D 49 ( 2? | 3? | 4? | 5? )  |
              8D 6D ( 2? | 3? | 4? | 5? )  |
              8D 76 ( 2? | 3? | 4? | 5? )  |
              8D 7F ( 2? | 3? | 4? | 5? )
            )
        }"#,
        &[0x2D, 0xA0, 0xFF, 0xFF, 0xFF],
        &[0x2D, 0xA0, 0xFF, 0xFF, 0xFF]
    );

    pattern_match!(
        r#"{ 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 ?? }"#,
        &[
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
            0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13,
        ],
        &[
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
            0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13,
        ]
    );

    pattern_false!(
        r#"{ 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 ?? }"#,
        &[
            0x01, 0x02, 0x03, 0xff, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
            0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13
        ]
    );

    pattern_false!(
        r#"{ 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 ?? }"#,
        &[
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
            0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12,
        ]
    );

    // Alternations after jumps must preserve non-greedy jump priority and
    // ordered alternation regardless of alternative lengths or order.
    pattern_match!(
        r#"{ 66 6F 6F [0-2] ( 61 62 | 58 61 ) }"#,
        b"fooXab",
        b"fooXa"
    );

    pattern_match!(
        r#"{ 01 02 [0-2] ( 68 ?? ?? ?? ?? | 6A ?? ) }"#,
        &[0x01, 0x02, 0x68, 0x6A, 0x00, 0x00, 0x00],
        &[0x01, 0x02, 0x68, 0x6A, 0x00, 0x00, 0x00]
    );

    pattern_match!(
        r#"{ 01 02 [0-1] ( 03 04 | 03 ) }"#,
        &[0x01, 0x02, 0x03, 0x03, 0x04],
        &[0x01, 0x02, 0x03]
    );

    pattern_match!(
        r#"{ 01 02 03 [0-2] ( 1? | 3? ) }"#,
        &[0x01, 0x02, 0x03, 0x30, 0x10],
        &[0x01, 0x02, 0x03, 0x30]
    );
}

#[test]
fn regexp_patterns_1() {
    pattern_match!(r#"/abc/"#, b"abc", b"abc");
    pattern_false!(r#"/abc/"#, b"xbc");
    pattern_match!(r#"/abc/"#, b"xabcx", b"abc");
    pattern_match!(r#"/abc/"#, b"ababc", b"abc");
    pattern_match!(r#"/a.c/"#, b"abc", b"abc");
    pattern_false!(r#"/a.{4,5}b/"#, b"acc\nccb");
    pattern_match!(r#"/a.b/"#, b"a\rb", b"a\rb");
    pattern_match!(r#"/ab*c/"#, b"abc", b"abc");
    pattern_match!(r#"/ab*c/"#, b"ac", b"ac");
    pattern_match!(r#"/ab*bc/"#, b"abc", b"abc");
    pattern_match!(r#"/ab*bc/"#, b"abbc", b"abbc");
    pattern_match!(r#"/a.*bb/"#, b"abbbb", b"abbbb");
    pattern_match!(r#"/a.*?bbb/"#, b"abbbbbb", b"abbb");
    pattern_match!(r#"/a.*c/"#, b"ac", b"ac");
    pattern_match!(r#"/a.*c/"#, b"axyzc", b"axyzc");
    pattern_match!(r#"/ab+c/"#, b"abbc", b"abbc");
    pattern_false!(r#"/ab+c/"#, b"ac");
    pattern_match!(r#"/ab+/"#, b"abbbb", b"abbbb");
    pattern_match!(r#"/ab+?/"#, b"abbbb", b"ab");
    pattern_false!(r#"/ab+bc/"#, b"abc");
    pattern_false!(r#"/ab+bc/"#, b"abq");
    pattern_match!(r#"/a+b+c/"#, b"aabbabc", b"abc");
    pattern_false!(r#"/ab?bc/"#, b"abbbbc");
    pattern_match!(r#"/ab?c/"#, b"abc", b"abc");
    pattern_match!(r#"/ab?c/"#, b"ac", b"ac");
    pattern_match!(r#"/ab*?/"#, b"abbb", b"a");
    pattern_match!(r#"/ab??/"#, b"ab", b"a");
    pattern_match!(r#"/a(b|x)c/"#, b"abc", b"abc");
    pattern_match!(r#"/a(b|x)c/"#, b"axc", b"axc");
    pattern_match!(r#"/a(b|.)c/"#, b"axc", b"axc");
    pattern_match!(r#"/a(b|x|y)c/"#, b"ayc", b"ayc");
    pattern_match!(r#"/(a+|b)+/"#, b"a", b"a");
    pattern_match!(r#"/(a+|b)+/"#, b"aa", b"aa");
    pattern_match!(r#"/(a+|b)+/"#, b"ab", b"ab");
    pattern_match!(r#"/(a+|b)+/"#, b"aab", b"aab");
    pattern_match!(r#"/a|b|c|d|e/"#, b"e", b"e");
    pattern_match!(r#"/(a|b|c|d|e)f/"#, b"ef", b"ef");
    pattern_match!(r#"/a|b/"#, b"a", b"a");
    pattern_match!(r#"/(F?FF?|f?ff?)abcd/"#, b"fabcd", b"fabcd");
    pattern_match!(r#"/(F?FF?|f?ff?)abcd/"#, b"ffabcd", b"ffabcd");

    pattern_match!(r#"/abcd.*ef/"#, b"abcdef", b"abcdef");
    pattern_match!(r#"/ab.*cdef/"#, b"abcdef", b"abcdef");
    pattern_match!(r#"/abcd.*ef/"#, b"abcdxef", b"abcdxef");
    pattern_match!(r#"/ab.*cdef/"#, b"abxcdef", b"abxcdef");
    pattern_false!(r#"/abcd.*ef/"#, b"abcd\nef");
    pattern_false!(r#"/ab.*cdef/"#, b"ab\ncdef");
    pattern_false!(r#"/abcd.{3}aaa/"#, b"abcd\naaaaaa");
    pattern_false!(r#"/ab.{3}aaa/"#, b"ab\naaaaaa");
    pattern_match!(r#"/abcd.*ef/s"#, b"abcd\nef", b"abcd\nef");
    pattern_match!(r#"/ab.*cdef/s"#, b"ab\ncdef", b"ab\ncdef");
    pattern_match!(r#"/abcd.{3}aaa/s"#, b"abcd\naaaaaaaaa", b"abcd\naaaaa");
    pattern_match!(r#"/ab.{3}aaa/s"#, b"ab\naaaaaaaaa", b"ab\naaaaa");
    pattern_false!(r#"/abcd.{1,2}ef/"#, b"abcdef");
    pattern_false!(r#"/ab.{1,2}cdef/"#, b"abcdef");
    pattern_match!(r#"/abcd.{1,2}ef/"#, b"abcdxef", b"abcdxef");
    pattern_match!(r#"/ab.{1,2}cdef/"#, b"abxcdef", b"abxcdef");
    pattern_match!(r#"/ab.{1, 2}cdef/"#, b"abxcdef", b"abxcdef");
    pattern_match!(r#"/ab.{1 ,2}cdef/"#, b"abxcdef", b"abxcdef");
    pattern_match!(r#"/ab.{1  ,  2}cdef/"#, b"abxcdef", b"abxcdef");
    pattern_match!(r#"/a(.*)*/"#, b"a", b"a");
    pattern_match!(r#"/a(.*){2}/"#, b"a", b"a");
    pattern_match!(r#"/a(.*){2,4}/"#, b"a", b"a");
    pattern_match!(r#"/a(bb|b)b/"#, b"abbbbbbbb", b"abbb");
    pattern_match!(r#"/a(b|bb)b/"#, b"abbbbbbbb", b"abb");

    pattern_match!(
        r#"/the (caterpillar|cat)/"#,
        b"the caterpillar",
        b"the caterpillar"
    );

    pattern_match!(
        r#"/the (cat|caterpillar)/"#,
        b"the caterpillar",
        b"the cat"
    );
}

#[test]
fn regexp_patterns_2() {
    pattern_match!(r#"/.b{2}/"#, b"abb", b"abb");
    pattern_match!(r#"/.b{2,3}/"#, b"abb", b"abb");
    pattern_match!(r#"/.b{2,3}/"#, b"abbb", b"abbb");
    pattern_match!(r#"/.b{2,3}?/"#, b"abbb", b"abb");
    pattern_match!(r#"/.{2,3}c/s"#, b"abbc", b"abbc");
    pattern_match!(r#"/ab{2,3}?c/"#, b"abbbc", b"abbbc");
    pattern_match!(r#"/.b{2,3}cccc/"#, b"abbbcccc", b"abbbcccc");
    pattern_match!(r#"/.b{2,3}?cccc/"#, b"abbbcccc", b"abbbcccc");
    pattern_match!(r#"/a.b{2,3}cccc/"#, b"aabbbcccc", b"aabbbcccc");
    pattern_match!(r#"/ab{2,3}c/"#, b"abbbc", b"abbbc");
    pattern_match!(r#"/ab{2,3}?c/"#, b"abbbc", b"abbbc");
    pattern_match!(r#"/ab{0,1}?c/"#, b"abc", b"abc");
    pattern_match!(r#"/ab{,1}?c/"#, b"abc", b"abc");
    pattern_match!(r#"/a{0,1}bc/"#, b"bbc", b"bc");
    pattern_match!(r#"/ab{0,}c/"#, b"ac", b"ac");
    pattern_match!(r#"/ab{0,}c/"#, b"abc", b"abc");
    pattern_match!(r#"/ab{0,}c/"#, b"abbbc", b"abbbc");
    pattern_match!(r#"/a{0,1}?bc/"#, b"abc", b"abc");
    pattern_match!(r#"/a{0,1}?bc/"#, b"bc", b"bc");
    pattern_match!(r#"/aa{0,1}?bc/"#, b"abc", b"abc");
    pattern_match!(r#"/aa{0,1}bc/"#, b"abc", b"abc");
    pattern_match!(r#"/ab{1}c/"#, b"abc", b"abc");
    pattern_false!(r#"/ab{1}c/"#, b"abbc");
    pattern_false!(r#"/ab{1}c/"#, b"ac");
    pattern_match!(r#"/ab{1,2}c/"#, b"abbc", b"abbc");
    pattern_false!(r#"/ab{1,2}c/"#, b"abbbc");
    pattern_match!(r#"/ab{1,}c/"#, b"abbbc", b"abbbc");
    pattern_match!(r#"/ab{4,}c/"#, b"abbbbc", b"abbbbc");
    pattern_match!(r#"/ab{4,}?c/"#, b"abbbbc", b"abbbbc");
    pattern_false!(r#"/ab{1,}b/"#, b"ab");
    pattern_match!(r#"/ab{1,1}c/"#, b"abc", b"abc");
    pattern_match!(r#"/ab{0,3}c/"#, b"abbbc", b"abbbc");
    pattern_match!(r#"/ab{,3}c/"#, b"abbbc", b"abbbc");
    pattern_false!(r#"/ab{0,2}c/"#, b"abbbc");
    pattern_false!(r#"/ab{,2}c/"#, b"abbbc");
    pattern_false!(r#"/ab{4,5}c/"#, b"abbbc");
    pattern_false!(r#"/ab{3}c/"#, b"abbbbc");
    pattern_false!(r#"/ab{4}c/"#, b"abbbbbc");
    pattern_false!(r#"/ab{5}c/"#, b"abbbbbbc");
    pattern_match!(r#"/ab{0,1}/"#, b"abbbbb", b"ab");
    pattern_match!(r#"/ab{0,2}/"#, b"abbbbb", b"abb");
    pattern_match!(r#"/ab{0,3}/"#, b"abbbbb", b"abbb");
    pattern_match!(r#"/ab{0,4}/"#, b"abbbbb", b"abbbb");
    pattern_match!(r#"/ab{1,1}/"#, b"abbbbb", b"ab");
    pattern_match!(r#"/ab{1,2}/"#, b"abbbbb", b"abb");
    pattern_match!(r#"/ab{1,3}/"#, b"abbbbb", b"abbb");
    pattern_match!(r#"/ab{2,2}/"#, b"abbbbb", b"abb");
    pattern_match!(r#"/ab{2,3}/"#, b"abbbbb", b"abbb");
    pattern_match!(r#"/ab{2,4}/"#, b"abbbbc", b"abbbb");
    pattern_match!(r#"/ab{3,4}/"#, b"abbb", b"abbb");
    pattern_match!(r#"/ab{3,5}/"#, b"abbbbb", b"abbbbb");
    pattern_false!(r#"/ab{3,4}c/"#, b"abbbbbc");
    pattern_false!(r#"/ab{3,4}c/"#, b"abbc");
    pattern_false!(r#"/ab{3,5}c/"#, b"abbbbbbc");
    pattern_match!(r#"/ab{1,3}?/"#, b"abbbbb", b"ab");
    pattern_match!(r#"/ab{0,1}?/"#, b"abbbbb", b"a");
    pattern_match!(r#"/ab{0,2}?/"#, b"abbbbb", b"a");
    pattern_match!(r#"/ab{0,3}?/"#, b"abbbbb", b"a");
    pattern_match!(r#"/ab{0,4}?/"#, b"abbbbb", b"a");
    pattern_match!(r#"/ab{1,1}?/"#, b"abbbbb", b"ab");
    pattern_match!(r#"/ab{1,2}?/"#, b"abbbbb", b"ab");
    pattern_match!(r#"/ab{1,3}?/"#, b"abbbbb", b"ab");
    pattern_match!(r#"/ab{2,2}?/"#, b"abbbbb", b"abb");
    pattern_match!(r#"/ab{2,3}?/"#, b"abbbbb", b"abb");
    pattern_match!(r#"/(a{2,3}b){2,3}/"#, b"aabaaabaab", b"aabaaabaab");
    pattern_match!(r#"/(a{2,3}?b){2,3}?/"#, b"aabaaabaab", b"aabaaab");
    pattern_match!(
        r#"/(a{4,5}b){4,5}/"#,
        b"aaaabaaaabaaaaabaaaaab",
        b"aaaabaaaabaaaaabaaaaab"
    );
    pattern_false!(r#"/(a{4,5}b){4,5}/"#, b"aaaabaaaabaaaaab");
    pattern_match!(r#"/.(abc){0,1}/"#, b"xabcabcabcabc", b"xabc");
    pattern_match!(r#"/.(abc){0,2}/"#, b"xabcabcabcabc", b"xabcabc");
    pattern_match!(r#"/x{1,2}abcd/"#, b"xxxxabcd", b"xxabcd");
    pattern_match!(r#"/x{1,2}abcd/"#, b"xxxxabcd", b"xxabcd");
    // TODO
    //pattern_match!(r#"/ab{.*}/"#, b"ab{c}", b"ab{c}");
    pattern_match!(r#"/.(aa){1,2}/"#, b"aaaaaaaaaa", b"aaaaa");
    pattern_match!(r#"/a.(bc.){2}/"#, b"aabcabca", b"aabcabca");
    pattern_match!(r#"/(ab{1,2}c){1,3}/"#, b"abbcabc", b"abbcabc");
    pattern_match!(r#"/ab(c|cc){1,3}d/"#, b"abccccccd", b"abccccccd");
    // The atom is taken from inside the repetition. The optional copies
    // must not be matched both forward and backward from the atom.
    pattern_match!(r#"/a{1,2}/"#, b"aaa", b"aa");
    pattern_match!(r#"/.{1,4}/"#, b"abcdefg", b"abcd");
    pattern_match!(r#"/a{1,2}b/"#, b"aaab", b"aab");
    pattern_match!(r#"/(ab){1,2}c/"#, b"abababc", b"ababc");
    pattern_match!(r#"/(a.){2,3}x/"#, b"a1a2a3a4x", b"a2a3a4x");
    rule_true!(
        r#"rule test {
            strings: $a = /a{1,3}b/
            condition: #a == 3 and @a[1] == 3 and !a[1] == 4
        }"#,
        b"aaaaaab"
    );
    pattern_match!(r#"/abcd.{9}e/s"#, b"abcdxxxxxxxxxe", b"abcdxxxxxxxxxe");
    pattern_match!(r#"/abc.{0,3}def/s"#, b"abcdef", b"abcdef");
    pattern_match!(r#"/ab.{0,3}cdef/s"#, b"abcdef", b"abcdef");
    pattern_match!(r#"/abc.{1,3}def/s"#, b"abcxdef", b"abcxdef");
    pattern_match!(r#"/ab.{1,3}cdef/s"#, b"abxcdef", b"abxcdef");
    pattern_match!(r#"/abc.{0,3}ddd/s"#, b"abcdddddd", b"abcdddddd");
    pattern_false!(r#"/abc.{1,3}def/s"#, b"abcxxxxdef");
    pattern_false!(r#"/ab.{1,3}cdef/s"#, b"abxxxxcdef");
    pattern_match!(r"/ab(k{0}x)+c/", b"abxc", b"abxc");
    pattern_match!(r"/ab(k{0}x)+c/", b"abxxc", b"abxxc");
    pattern_match!(r#"/abc.*ddd/s"#, b"abcdddddd", b"abcdddddd");
    pattern_match!(r#"/abc.*?ddd/s"#, b"abcdddddd", b"abcddd");
    pattern_match!(r#"/abc.*ddd/s"#, b"abcabcdddddd", b"abcabcdddddd");
}

#[test]
fn regexp_patterns_3() {
    pattern_match!(r#"/.b{15}/"#, b"abbbbbbbbbbbbbbb", b"abbbbbbbbbbbbbbb");
    pattern_match!(
        r#"/.b{15,16}/"#,
        b"abbbbbbbbbbbbbbbb",
        b"abbbbbbbbbbbbbbbb"
    );
    pattern_match!(
        r#"/.b{15,16}?/"#,
        b"abbbbbbbbbbbbbbbb",
        b"abbbbbbbbbbbbbbb"
    );
    pattern_match!(
        r#"/ab{15,16}?c/"#,
        b"abbbbbbbbbbbbbbbc",
        b"abbbbbbbbbbbbbbbc"
    );
    pattern_match!(
        r#"/.b{15,16}cccc/"#,
        b"abbbbbbbbbbbbbbbbcccc",
        b"abbbbbbbbbbbbbbbbcccc"
    );
    pattern_match!(
        r#"/.b{15,16}?cccc/"#,
        b"abbbbbbbbbbbbbbbcccc",
        b"abbbbbbbbbbbbbbbcccc"
    );
    pattern_match!(
        r#"/a.b{15,16}cccc/"#,
        b"aabbbbbbbbbbbbbbbcccc",
        b"aabbbbbbbbbbbbbbbcccc"
    );
    pattern_match!(
        r#"/abcd.{0,11}efgh.{0,11}ijk/"#,
        b"abcd123456789ABefgh123456789ABijk",
        b"abcd123456789ABefgh123456789ABijk"
    );
    pattern_match!(
        r#"/abcd.{0,11}?efgh.{0,11}?ijk/"#,
        b"abcd123456789ABefgh123456789ABijk",
        b"abcd123456789ABefgh123456789ABijk"
    );
    pattern_match!(r#"/abcd.{0,11}?abcd/"#, b"abcdabcdabcd", b"abcdabcd");
    pattern_match!(r#"/abcd.{0,11}abcd/"#, b"abcdabcdabcd", b"abcdabcdabcd");
    pattern_match!(r#"/ab{2,15}c/"#, b"abbbc", b"abbbc");
    pattern_match!(r#"/ab{2,15}?c/"#, b"abbbc", b"abbbc");
    pattern_match!(r#"/ab{0,15}?c/"#, b"abc", b"abc");
    pattern_match!(r#"/ab{,15}?c/"#, b"abc", b"abc");
    pattern_match!(r#"/a{0,15}bc/"#, b"bbc", b"bc");
    pattern_match!(r#"/a{0,15}?bc/"#, b"abc", b"abc");
    pattern_match!(r#"/a{0,15}?bc/"#, b"bc", b"bc");
    pattern_match!(r#"/aa{0,15}?bc/"#, b"abc", b"abc");
    pattern_match!(r#"/aa{0,15}bc/"#, b"abc", b"abc");
    pattern_match!(r#"/ab{11}c/"#, b"abbbbbbbbbbbc", b"abbbbbbbbbbbc");
    pattern_false!(r#"/ab{11}c/"#, b"ac");
    pattern_match!(r#"/ab{11,}c/"#, b"abbbbbbbbbbbbc", b"abbbbbbbbbbbbc");
    pattern_false!(r#"/ab{11,}b/"#, b"abbbbbbbbbbb");
    pattern_match!(r#"/ab{0,11}c/"#, b"abbbbbbbbbc", b"abbbbbbbbbc");
    pattern_match!(r#"/(a{2,13}b){2,13}/"#, b"aabaaabaab", b"aabaaabaab");
    pattern_match!(r#"/(a{2,13}?b){2,13}?/"#, b"aabaaabaab", b"aabaaab");
    pattern_match!(
        r#"/(a{4,5}b){4,15}/"#,
        b"aaaabaaaabaaaaabaaaaab",
        b"aaaabaaaabaaaaabaaaaab"
    );
}

#[test]
fn regexp_patterns_4() {
    pattern_match!(r#"/a[bx]c/"#, b"abc", b"abc");
    pattern_match!(r#"/a[bx]c/"#, b"axc", b"axc");
    pattern_match!(r#"/a[0-9]*b/"#, b"ab", b"ab");
    pattern_match!(r#"/a[0-9]*b/"#, b"a0123456789b", b"a0123456789b");
    pattern_match!(r#"/[0-9a-f]+/"#, b"0123456789abcdef", b"0123456789abcdef");
    pattern_match!(r#"/[0-9a-f]+/"#, b"xyz0123456789xyz", b"0123456789");
    pattern_false!(r#"/[x-z]+/"#, b"abc");
    pattern_match!(r#"/[a-z]{1,2}ab/"#, b"xyab", b"xyab");
    pattern_match!(r#"/[a-z]{1,2}ab/"#, b"xyzab", b"yzab");
    pattern_match!(r#"/a[-]?c/"#, b"ac", b"ac");
    pattern_match!(r#"/a[-b]/"#, b"a-", b"a-");
    pattern_match!(r#"/a[-b]/"#, b"ab", b"ab");
    pattern_match!(r#"/a[b-]/"#, b"a-", b"a-");
    pattern_match!(r#"/a[b-]/"#, b"ab", b"ab");
    pattern_match!(r#"/[a-c-e]/"#, b"b", b"b");
    pattern_match!(r#"/[a-c-e]/"#, b"-", b"-");
    pattern_match!(r#"/[a-c-e]+/"#, b"abc", b"abc");
    pattern_match!(r#"/[*-_]+/"#, b"ABC", b"ABC");
    pattern_false!(r#"/[a-c-e]/"#, b"d");
    pattern_match!(r"/a[\-b]/", b"a-", b"a-");
    pattern_match!(r"/a[\-b]/", b"ab", b"ab");
    pattern_match!(r#"/a]/"#, b"a]", b"a]");
    pattern_match!(r#"/a[]]b/"#, b"a]b", b"a]b");
    pattern_match!(r#"/[a-z]-b/"#, b"c-b-c", b"c-b");
    pattern_match!(r#"/a[]-]b/"#, b"a]b", b"a]b");
    pattern_match!(r#"/a[]-]b/"#, b"a-b", b"a-b");
    pattern_match!(r"/[\.-z]+/", b"...abc", b"...abc");
    pattern_match!(r"/[\.-]+/", b"...abc", b"...");
    pattern_match!(r"/a[\]]b/", b"a]b", b"a]b");
    pattern_match!(r#"/a[^bc]d/"#, b"aed", b"aed");
    pattern_false!(r#"/a[^bc]d/"#, b"abd");
    pattern_match!(r#"/a[^-b]c/"#, b"adc", b"adc");
    pattern_false!(r#"/a[^-b]c/"#, b"a-c");
    pattern_false!(r#"/a[^]b]c/"#, b"a]c");
    pattern_match!(r#"/a[^]b]c/"#, b"adc", b"adc");
    pattern_match!(r#"/[^ab]+/"#, b"cde", b"cde");
    pattern_match!(r"/a[\s]b/", b"a b", b"a b");
    pattern_false!(r"/a[\S]b/", b"a b");
    pattern_match!(r"/a[\d]b/", b"a1b", b"a1b");
    pattern_false!(r"/a[\D]b/", b"a1b");
    pattern_match!(r"/a\sb/", b"a b", b"a b");
    pattern_match!(r"/a\sb/", b"a\tb", b"a\tb");
    pattern_match!(r"/a\sb/", b"a\rb", b"a\rb");
    pattern_match!(r"/a\sb/", b"a\nb", b"a\nb");
    pattern_match!(r"/a\sb/", b"a\x0bb", b"a\x0bb");
    pattern_match!(r"/a\sb/", b"a\x0cb", b"a\x0cb");
    pattern_false!(r"/a\Sb/", b"a b");
    pattern_false!(r"/a\Sb/", b"a\tb");
    pattern_false!(r"/a\Sb/", b"a\rb");
    pattern_false!(r"/a\Sb/", b"a\nb");
    pattern_false!(r"/a\Sb/", b"a\x0bb");
    pattern_false!(r"/a\Sb/", b"a\x0cb");
    pattern_match!(r"/a[\s]*b/", b"a \t\r\n\x0b\x0cb", b"a \t\r\n\x0b\x0cb");
    pattern_match!(r"/a[^\S]*b/", b"a \t\r\n\x0b\x0cb", b"a \t\r\n\x0b\x0cb");
    pattern_match!(r"/foo[^\s]*/", b"foobar\n", b"foobar");
    pattern_match!(r"/foo[^\s]*/", b"foobar\r\n", b"foobar");
    pattern_match!(r"/\n\r\t\f\a/", b"\n\r\t\x0c\x07", b"\n\r\t\x0c\x07");
    pattern_match!(
        r"/[\n][\r][\t][\f][\a]/",
        b"\n\r\t\x0c\x07",
        b"\n\r\t\x0c\x07"
    );
    pattern_match!(r"/foobar\n/", b"foobar\x0a", b"foobar\x0a");
    pattern_match!(r"/foo.{1,3}\n/", b"foobar\x0a", b"foobar\x0a");
    pattern_match!(r"/\x01\x02\x03/", b"\x01\x02\x03", b"\x01\x02\x03");
    pattern_match!(r"/[\x01-\x03]+/", b"\x01\x02\x03", b"\x01\x02\x03");
    pattern_false!(r"/[\x00-\x02]+/", b"\x03\x04\x05");
    pattern_match!(r"/[\x5D]/", b"]", b"]");
    pattern_match!(r"/a\wc/", b"abc", b"abc");
    pattern_match!(r"/a\wc/", b"a_c", b"a_c");
    pattern_match!(r"/a\wc/", b"a0c", b"a0c");
    pattern_false!(r"/a\wc/", b"a*c");
    pattern_match!(r"/\w+/", b"--ab_cd0123--", b"ab_cd0123");
    pattern_match!(r"/[\w]+/", b"--ab_cd0123--", b"ab_cd0123");
    pattern_match!(r"/\D+/", b"1234abc5678", b"abc");
    pattern_match!(r"/[\d]+/", b"0123456789", b"0123456789");
    pattern_match!(r"/[\D]+/", b"1234abc5678", b"abc");
    pattern_match!(r"/[\da-fA-F]+/", b"123abcDEF", b"123abcDEF");
    pattern_match!(r#"/(abc|)ef/"#, b"abcdef", b"ef");
    pattern_match!(r#"/(abc|)ef/"#, b"abcef", b"abcef");
    pattern_match!(r#"/(abc|)ef/"#, b"abcef", b"abcef");
    pattern_match!(r#"/(|abc)ef/"#, b"abcef", b"abcef");
    pattern_match!(r#"/((a)(b)c)(d)/"#, b"abcd", b"abcd");
    pattern_match!(r#"/(a|b)c*d/"#, b"abcd", b"bcd");
    pattern_match!(r#"/(ab|ab*)bc/"#, b"abc", b"abc");
    pattern_match!(r#"/a([bc]*)c*/"#, b"abc", b"abc");
    pattern_match!(r#"/a([bc]*)c*/"#, b"ac", b"ac");
    pattern_match!(r#"/a([bc]*)c*/"#, b"a", b"a");
    pattern_match!(r#"/a([bc]*)(c*d)/"#, b"abcd", b"abcd");
    pattern_match!(r#"/a([bc]+)(c*d)/"#, b"abcd", b"abcd");
    pattern_match!(r#"/a([bc]*)(c+d)/"#, b"abcd", b"abcd");
    pattern_match!(r#"/a[bcd]*dcdcde/"#, b"adcdcde", b"adcdcde");
    pattern_false!(r#"/a[bcd]+dcdcde/"#, b"adcdcde");
    pattern_match!(r"/\((.*), (.*)\)/", b"(a, b)", b"(a, b)");
    pattern_match!(r#"/whatever|   x.   x/"#, b"   xy   x", b"   xy   x");
    pattern_match!(r#"/^abc/"#, b"abc", b"abc");
    pattern_match!(r#"/^abc/"#, b"abcd", b"abc");
    pattern_false!(r#"/^abc/"#, b"xyz\nabc");
    pattern_false!(r#"/^abc/"#, b"xyz\rabc");
    pattern_false!(r#"/^abc/"#, b"xyz\r\nabc");
    pattern_false!(r#"/^abc/"#, b"xyz\n\rabc");
    pattern_false!(r#"/abc$/"#, b"abc\nxyz");
    pattern_false!(r#"/abc$/"#, b"abc\rxyz");

    pattern_match!(r#"/(?m)^abc/"#, b"xyz\nabc", b"abc");
    pattern_match!(r#"/(?m)^abc/"#, b"xyz\rabc", b"abc");
    pattern_match!(r#"/(?m)^abc/"#, b"xyz\n\rabc", b"abc");
    pattern_match!(r#"/(?m)^abc/"#, b"xyz\r\nabc", b"abc");
    pattern_match!(r#"/(?m)^\nabc/"#, b"xyz\n\nabc", b"\nabc");

    pattern_false!(r#"/(?m)abcd^xyz/"#, b"abcdxyz");
    pattern_match!(r#"/(?ms)abcd.^xyz/"#, b"abcd\nxyz", b"abcd\nxyz");

    pattern_match!(r#"/(?m)abc$/"#, b"abc\nxyz", b"abc");
    pattern_match!(r#"/(?m)abc$/"#, b"abc\rxyz", b"abc");
    pattern_match!(r#"/(?m)abc$/"#, b"abc\n\rxyz", b"abc");
    pattern_match!(r#"/(?m)abc$/"#, b"abc\r\nxyz", b"abc");
    pattern_match!(r#"/(?m)abc\n$/"#, b"abc\n\nxyz", b"abc\n");

    pattern_false!(r#"/(?m)xyz$abcd/"#, b"xyzabcd");
    pattern_match!(r#"/(?ms)xyz$.abcd/"#, b"xyz\nabcd", b"xyz\nabcd");

    pattern_false!(r#"/(?m)$(?:\t|\n)abcd/"#, b"\tabcd");
    pattern_false!(r#"/(?ms)$.{5}/"#, b"\tabcd");
    pattern_match!(r#"/(?m)$(?:\n|\r)abcd/"#, b"\nabcd", b"\nabcd");
    pattern_match!(r#"/(?m)$(?:\n|\r)abcd/"#, b"\rabcd", b"\rabcd");
    pattern_match!(r#"/(?m)$(?:\n|\r)\nabcd/"#, b"\r\nabcd", b"\r\nabcd");
    pattern_match!(r#"/(?m)$(?:\n|\r)\rabcd/"#, b"\n\rabcd", b"\n\rabcd");
    pattern_match!(r#"/(?ms)$.{5}/"#, b"\nabcd", b"\nabcd");
    pattern_match!(r#"/(?ms)$.{5}/"#, b"\rabcd", b"\rabcd");

    pattern_match!(r#"/(?m)$(?:\n|\r)1234/"#, b"\n1234", b"\n1234");
    pattern_match!(r#"/(?m)$(?:\n|\r)1234/"#, b"\r1234", b"\r1234");
    pattern_match!(r#"/(?m)$(?:\n|\r)+abcd/"#, b"\nabcd", b"\nabcd");
    pattern_match!(r#"/(?m)$(?:\n|\r)+abcd/"#, b"\rabcd", b"\rabcd");
    pattern_match!(r#"/(?m)$\r\n1234/"#, b"\r\n1234", b"\r\n1234");
    pattern_match!(r#"/(?m)$\n\r1234/"#, b"\n\r1234", b"\n\r1234");
    pattern_match!(r#"/(?m)$\nabcd/"#, b"\nabcd", b"\nabcd");
    pattern_match!(r#"/(?m)$\rabcd/"#, b"\rabcd", b"\rabcd");
    pattern_false!(r#"/(?m)$\tabcd/"#, b"\tabcd");
    pattern_false!(r#"/(?m)$(?:\t|\n)1234/"#, b"\t1234");
    pattern_false!(r#"/(?m)\r$\n1234/"#, b"\r\n1234");
    pattern_false!(r#"/(?m)\n$\r1234/"#, b"\n\r1234");

    pattern_match!(r#"/\Aabc/"#, b"abcd", b"abc");
    pattern_match!(r#"/bcd\z/"#, b"abcd", b"bcd");
    pattern_false!(r#"/^def/"#, b"abcdef");
    pattern_false!(r#"/abc^/"#, b"abc");
    pattern_false!(r#"/ab^c/"#, b"abc");
    pattern_false!(r#"/a^bcdef/"#, b"abcdef");
    pattern_false!(r#"/^(ab|cd)e/"#, b"abcde");
    pattern_match!(r#"/abc|^123/"#, b"123", b"123");
    pattern_false!(r#"/abc|^123/"#, b"x123");
    pattern_match!(r#"/abc|123$/"#, b"abcx", b"abc");
    pattern_false!(r#"/abc|123$/"#, b"123x");
    pattern_match!(r#"/^abc$/"#, b"abc", b"abc");
    pattern_false!(r#"/^abc$/"#, b"abcc");
    pattern_match!(r#"/abc$/"#, b"aabc", b"abc");
    pattern_false!(r#"/$abc/"#, b"abc");
    pattern_match!(r#"/(a|a$)bcd/"#, b"abcd", b"abcd");
    pattern_false!(r#"/(a$|a$)bcd/"#, b"abcd");
    pattern_false!(r#"/(abc$|ab$)/"#, b"abcd");
    pattern_match!(r#"/(bc+d$|ef*g.|h?i(j|k))/"#, b"effgz", b"effgz");
    pattern_match!(r#"/(bc+d$|ef*g.|h?i(j|k))/"#, b"ij", b"ij");
    pattern_false!(r#"/(bc+d$|ef*g.|h?i(j|k))/"#, b"effg");
    pattern_false!(r#"/(bc+d$|ef*g.|h?i(j|k))/"#, b"bcdd");
    pattern_match!(r#"/(bc+d$|ef*g.|h?i(j|k))/"#, b"reffgz", b"effgz");
    pattern_match!(r#"/abc(\s|$)+?/"#, b"abc", b"abc");
    pattern_match!(r#"/abc(\s|$)+/"#, b"abc", b"abc");
    pattern_match!(r#"/(\s|^)+?abc/"#, b"abc", b"abc");
    pattern_match!(r#"/(\s|^)+abc/"#, b"abc", b"abc");
}

#[test]
fn regexp_patterns_5() {
    pattern_match!(r"/\\/", b"\\", b"\\");
    pattern_match!(r"/\babc/", b"abc", b"abc");
    pattern_match!(r"/abc\b/", b"abc", b"abc");
    pattern_false!(r"/\babc/", b"1abc");
    pattern_false!(r"/\babc/", b"_abc");
    pattern_false!(r"/abc\b/", b"abc1");
    pattern_false!(r"/abc\b/", b"abc_");
    pattern_match!(r"/abc\s\b/", b"abc x", b"abc ");
    pattern_false!(r"/abc\s\b/", b"abc  ");
    pattern_match!(r"/\babc\b/", b" abc ", b"abc");
    pattern_match!(r"/\b\w\w\w\b/", b" abc ", b"abc");
    pattern_match!(r"/\w\w\w\b/", b"abcd", b"bcd");
    pattern_match!(r"/\b\w\w\w/", b"abcd", b"abc");
    pattern_false!(r"/\b\w\w\w\b/", b"abcd");
    pattern_false!(r"/\Babc/", b"abc");
    pattern_false!(r"/abc\B/", b"abc");
    pattern_match!(r"/\Babc/", b"1abc", b"abc");
    pattern_match!(r"/\Babc/", b"_abc", b"abc");
    pattern_match!(r"/abc\B/", b"abc1", b"abc");
    pattern_match!(r"/abc\B/", b"abc_", b"abc");
    pattern_false!(r"/abc\s\B/", b"abc x");
    pattern_match!(r"/abc\s\B/", b"abc  ", b"abc ");
    pattern_match!(r"/\w\w\w\B/", b"abcd", b"abc");
    pattern_match!(r"/\B\w\w\w/", b"abcd", b"bcd");
    pattern_false!(r"/\B\w\w\w\B/", b"abcd");
    pattern_match!(r"/\<abc/", b"<abc", b"<abc");
    pattern_match!(r"/\>/", b">", b">");
    pattern_match!(r"/\</", b"<", b"<");
    pattern_match!(r"/abc\>/", b"abc>", b"abc>");
    pattern_match!(r"/\b{start}abc/", b"abc", b"abc");
    pattern_match!(r"/abc\b{end}/", b"abc", b"abc");
    pattern_match!(r"/\b{start}abc/", b" abc", b"abc");
    pattern_match!(r"/abc\b{end}/", b"abc ", b"abc");
    pattern_false!(r"/\b{end}abcd/", b"abcd");
    pattern_match!(r"/\b{start-half}abc/", b"abc", b"abc");
    pattern_match!(r"/\b{start-half}abc/", b" abc", b"abc");
    pattern_match!(r"/\b{start-half} abc/", b"  abc", b" abc");
    pattern_false!(r"/\b{start-half}abc/", b"1abc");
    pattern_false!(r"/abc\b{start-half}/", b"abc");
    pattern_match!(r"/abc \b{start-half}/", b"abc 1", b"abc ");
    pattern_match!(r"/abc\b{end-half}/", b"abc", b"abc");
    pattern_match!(r"/abc\b{end-half}/", b"abc ", b"abc");
    pattern_match!(r"/abc \b{end-half}/", b"abc  ", b"abc ");
    pattern_false!(r"/abc\b{end-half}/", b"abc1");
    pattern_false!(r"/\b{end-half}abc/", b"abc");
    pattern_match!(r"/\b{end-half} abc/", b" abc", b" abc");
    pattern_false!(r"/\<abc/", b" abc");
    pattern_false!(r"/abc\>/", b"abc ");
    pattern_false!(r"/\<abc/", b"1abc");
    pattern_false!(r"/abc\>/", b"abc1");

    pattern_false!(r#"/a.b/"#, b"a\nb");
    pattern_false!(r#"/a.*b/"#, b"acc\nccb");
    pattern_match!(r#"/foo/"#, b"foo", b"foo");
    pattern_match!(r#"/bar/i"#, b"bar", b"bar");
    pattern_match!(r#"/foo|bar|baz/"#, b"foo", b"foo");
    pattern_match!(r#"/foo|bar|baz/"#, b"bar", b"bar");
    pattern_match!(r#"/foo|bar|baz/"#, b"baz", b"baz");
    pattern_true!(r#"/(foo|bar|baz)/"#, b"foo");

    pattern_false!(r#"/foo|bar|baz/"#, b"FOO");
    pattern_false!(r#"/foo|bar|baz/"#, b"BAR");
    pattern_false!(r#"/foo|bar|baz/"#, b"BAZ");

    pattern_match!(r#"/foo|bar|baz/i"#, b"foo", b"foo");
    pattern_match!(r#"/foo|bar|baz/i"#, b"bar", b"bar");
    pattern_match!(r#"/foo|bar|baz/i"#, b"baz", b"baz");

    pattern_match!(r#"/foo|bar|baz/i"#, b"FOO", b"FOO");
    pattern_match!(r#"/foo|bar|baz/i"#, b"BAR", b"BAR");
    pattern_match!(r#"/foo|bar|baz/i"#, b"BAZ", b"BAZ");

    pattern_match!(r#"/acid(p[pv]r|s[cs]a)/i"#, b"acidpvr", b"acidpvr");
    pattern_match!(r#"/acid(p[pv]r|s[cs]a)/i"#, b"ACidSSa", b"ACidSSa");

    pattern_match!(r"/foo\x01bar/", b"foo\x01bar", b"foo\x01bar");

    pattern_true!(
        r#"/🙈🙉🙊/i"#,
        b"\xF0\x9F\x99\x88\xF0\x9F\x99\x89\xF0\x9F\x99\x8A"
    );

    pattern_match!(r"/^abc \bxyz$/", b"abc xyz", b"abc xyz");
    pattern_match!(r"/^abc\b xyz$/", b"abc xyz", b"abc xyz");
    pattern_false!(r"/^abc\bxyz$/", b"abcxyz");

    pattern_match!(r"/^abc \b{start}xyz$/", b"abc xyz", b"abc xyz");
    pattern_false!(r"/^abc\b{start} xyz$/", b"abc xyz");

    pattern_match!(r"/^abc\b{end} xyz$/", b"abc xyz", b"abc xyz");
    pattern_false!(r"/^abc \b{end}xyz$/", b"abc xyz");

    pattern_match!(r"/^abc \b{start-half}xyz$/", b"abc xyz", b"abc xyz");
    pattern_match!(r"/^abc \b{start-half} xyz$/", b"abc  xyz", b"abc  xyz");
    pattern_false!(r"/^abc\b{start-half} xyz$/", b"abc xyz");

    pattern_match!(r"/^abc\b{end-half} xyz$/", b"abc xyz", b"abc xyz");
    pattern_match!(r"/^abc \b{end-half} xyz$/", b"abc  xyz", b"abc  xyz");
    pattern_false!(r"/^abc \b{end-half}xyz$/", b"abc xyz");

    pattern_match!(r"/^abc\Bxyz$/", b"abcxyz", b"abcxyz");

    // Here the Unicode mode is enabled only for "abc", for the rest of the
    // regexp Unicode is disabled
    pattern_match!(r"/(?u)^abc(?-u)\b xyz$/", b"abc xyz", b"abc xyz");
    pattern_match!(r"/^((?u)abc)\b xyz$/", b"abc xyz", b"abc xyz");
    pattern_match!(r"/^(?u:abc)\b xyz$/", b"abc xyz", b"abc xyz");
    pattern_match!(r"/(?u)^abc(?-u:\b) xyz$/", b"abc xyz", b"abc xyz");

    pattern_true!(r"/(?u)^...$/", "🙈🙉🙊".as_bytes());
    pattern_false!(r"/(?u)^.(?-u)..$/", "🙈🙉🙊".as_bytes());
    pattern_match!(r"/(?u)\d+abc/", "٠١٢abc".as_bytes(), "٠١٢abc".as_bytes());
    pattern_match!(r"/(?u)abc\d+/", "abc٠١٢".as_bytes(), "abc٠١٢".as_bytes());
    pattern_false!(r"/(?u)\d+abc/", b"xyzabc");

    // TODO: enable if we ever implement unicode support for regexps.
    //pattern_match!(r"/(?u)^abc \bxyz$/", b"abc xyz", b"abc xyz");
    //pattern_match!(r"/(?u)^abc\Bxyz$/", b"abcxyz", b"abcxyz");
    //pattern_match!(r"/(?u)^abc \b{start}xyz$/", b"abc xyz", b"abc xyz");
    //pattern_match!(r"/(?u)^abc\b{end} xyz$/", b"abc xyz", b"abc xyz");
}

#[test]
fn regexp_patterns_6() {
    rule_true!(
        r#"rule test {
            strings:
                $a = /a{1,}/
            condition:
                #a == 5
        }"#,
        b"aaaaa"
    );

    rule_true!(
        r#"rule test {
            strings:
                $a = /.b{2,3}?cccc/

            condition:
                #a == 2 and
                @a[1] == 0 and
                @a[2] == 1
        }"#,
        b"abbbcccc"
    );

    // Fixed-length non-newline jumps running backwards (`JumpExactNoNewline`).
    pattern_false!(r"/aa.{2}bbbb/", b"XXXXaa\n\nbbbb");
    pattern_match!(r"/aa.{2}bbbb/", b"\n\nXXaaXYbbbb", b"aaXYbbbb");
    pattern_false!(r"/aa.{2}cc.{2}dddd/", b"XXXXaa\n\nccXYdddd");
    pattern_match!(
        r"/aa.{2}cc.{2}dddd/",
        b"\n\nXXaaZWccXYdddd",
        b"aaZWccXYdddd"
    );

    // Non-newline variable jumps followed/preceded by a literal `\n` must not
    // cross the first `\n` to match a subsequent `\n`.
    pattern_false!(r"/abc.{0,4}\nX/", b"abc\n\nX");
    pattern_false!(r"/abc.{1,4}\nX/", b"abcy\n\nX");
    pattern_match!(r"/abc.{0,4}\n/", b"abc\n\n", b"abc\n");
    pattern_match!(r"/abc.{0,4}\nX/", b"abcxy\nX", b"abcxy\nX");

    pattern_false!(r"/X\n.{0,4}abc/", b"X\n\nabc");
    pattern_false!(r"/X\n.{1,4}abc/", b"X\n\nyabc");
    pattern_match!(r"/X\n.{0,4}abc/", b"X\nxyabc", b"X\nxyabc");

    rule_true!(
        r#"rule test {
            strings:
                $a = /\n.{0,4}abc/
            condition:
                #a == 1 and
                @a[1] == 1 and !a[1] == 4
        }"#,
        b"\n\nabc"
    );

    // Trailing jumps reaching end of input or exhausted input.
    pattern_match!(r"/abc.{0,4}/s", b"abcx", b"abcx");
    pattern_match!(r"/abc.{0,4}/s", b"abc", b"abc");
    pattern_false!(r"/abc.{1,4}/s", b"abc");
    pattern_match!(r"/abc.{0,4}?/s", b"abcx", b"abc");

    // Leading jumps reaching start of input or exhausted input at offset 0.
    rule_true!(
        r#"rule test {
            strings:
                $a = /.{0,2}aba/s
            condition:
                #a == 2 and
                @a[1] == 0 and !a[1] == 4 and
                @a[2] == 1 and !a[2] == 3
        }"#,
        b"9aba"
    );
    pattern_match!(r"/.{0,1}(CAc|B1)/s", b"B1cc9", b"B1");
    pattern_false!(r"/.{1,2}(CAc|B1)/s", b"B1cc9");

    // Edge jumps that disallow newlines.
    pattern_match!(r"/abc.{0,4}/", b"abc\n", b"abc");
    pattern_match!(r"/abc.{0,4}/", b"abcx\ny", b"abcx");
    pattern_false!(r"/abc.{2,4}/", b"abcx\nyz");

    rule_true!(
        r#"rule test {
            strings:
                $a = /.{0,4}abc/
            condition:
                #a == 1 and
                @a[1] == 1 and !a[1] == 3
        }"#,
        b"\nabc"
    );

    rule_true!(
        r#"rule test {
            strings:
                $a = /.{0,4}abc/
            condition:
                #a == 2 and
                @a[1] == 2 and !a[1] == 4 and
                @a[2] == 3 and !a[2] == 3
        }"#,
        b"y\nxabc"
    );

    pattern_false!(r"/.{2,4}abc/", b"zy\nxabc");

    // Ordered alternation with alternatives of different lengths (issue #903).
    pattern_match!(
        r"/\x63\x63.{2,2}(\x43\x31|\x00\x42|\x43)/",
        b"\x63\x63\x00\x00\x43\x31",
        b"\x63\x63\x00\x00\x43\x31"
    );
    pattern_match!(
        r"/\x39\x62\xff.{3,4}\x7f\x30(\x62|\x80|\x80\x63)/",
        b"\x39\x62\xff\x00\x00\x00\x7f\x30\x80\x63",
        b"\x39\x62\xff\x00\x00\x00\x7f\x30\x80"
    );
    pattern_match!(r"/foo(a|ab).{0,1}x/", b"fooabxx", b"fooabx");
    pattern_match!(r"/foo(ab|a).{0,1}x/", b"fooabxx", b"fooabxx");
    pattern_match!(r"/foo(ab|a)(c|bcx)/", b"fooabcx", b"fooabc");
    pattern_match!(r"/foo(a|ab)(bcx|c)/", b"fooabcx", b"fooabcx");
    pattern_match!(r"/foo.{0,2}(ab|)/", b"fooXab", b"fooXa");

    // Same-length alternations after greedy and non-greedy jumps.
    pattern_match!(r"/foo.{0,2}(ab|Xa)/", b"fooXab", b"fooXab");
    pattern_match!(r"/foo.{0,2}(Xa|ab)/", b"fooXab", b"fooXab");
    pattern_match!(r"/foo.{0,2}?(ab|Xa)/", b"fooXab", b"fooXa");
    pattern_match!(r"/foo.{0,2}?(Xa|ab)/", b"fooXab", b"fooXa");

    // Greedy non-newline jumps must still stop before the first newline.
    pattern_match!(r"/foo.{0,5}a/", b"fooabca\na", b"fooabca");
    pattern_match!(r"/foo.{0,5}\n/", b"foox\ny\n", b"foox\n");

    // Chained patterns with ordered alternation tails (issue #909).
    pattern_match!(r"/C0A.*(1x|1xy)/s", b"C0Aa\x00b1xy", b"C0Aa\x00b1x");
    pattern_match!(r"/C0A.{0,201}(1x|1xy)/s", b"C0Aa\x00b1xy", b"C0Aa\x00b1x");
    pattern_match!(
        r"/C0A.*(1x|1xy)/s wide",
        b"C\x000\x00A\x00a\x00\x00\x00b\x001\x00x\x00y\x00",
        b"C\x000\x00A\x00a\x00\x00\x00b\x001\x00x\x00"
    );
    pattern_match!(r"/C0A.*?(1xy|1x)/s", b"C0Aa\x00b1xy", b"C0Aa\x00b1xy");
    pattern_match!(r"/C0A.*?(1xy|1x)/s", b"C0Aa\x00b1xz", b"C0Aa\x00b1x");
    pattern_match!(
        r"/C0AB.{0,201}?(1xzwq|1xzw)/s",
        b"C0ABa\x00b1xzwq",
        b"C0ABa\x00b1xzwq"
    );
    pattern_match!(
        r"/C0AB.{0,201}?(1xzwq|1xzw)/s",
        b"C0ABa\x00b1xzw!",
        b"C0ABa\x00b1xzw"
    );
    pattern_match!(r"{ (31 78 79 | 31 7?) }", b"1xy", b"1xy");
    pattern_match!(r"{ (31 78 79 | 31 7?) }", b"1xz", b"1x");
    pattern_match!(r"{ (31 7? | 31 78 79) }", b"1xy", b"1x");

    // Chained patterns where a non-final piece has multiple forward match ends
    // (issue #963).
    pattern_match!(r"/AAAA.{0,11}XYZ.*XYZ/s", b"AAAAXYZXYZ", b"AAAAXYZXYZ");
    pattern_match!(
        r"/AAAA.{0,11}XYZ.{0,201}XYZ/s",
        b"AAAAXYZXYZ",
        b"AAAAXYZXYZ"
    );
    pattern_match!(r"/AAAA.{0,3}XYZ.*XYZ/s", b"AAAAXYZXYZ", b"AAAAXYZXYZ");
    pattern_match!(
        r"/AAAA[A-Z]{0,11}XYZ.*XYZ/s",
        b"AAAAXYZXYZ",
        b"AAAAXYZXYZ"
    );
    pattern_match!(r"/AAAA(Q|XYZ)?XYZ.*XYZ/s", b"AAAAXYZXYZ", b"AAAAXYZXYZ");
    pattern_match!(r"/AAAA.{0,11}XYZ.*XYZ/s", b"AAAAXYZ-XYZ", b"AAAAXYZ-XYZ");
    pattern_match!(
        r"/HEAD.*BBBB.{0,11}XYZ.*XYZ/s",
        b"HEADBBBBXYZXYZ",
        b"HEADBBBBXYZXYZ"
    );
    pattern_match!(
        r"/AAAA.{0,11}XYZ.*XYZ/s wide",
        b"A\0A\0A\0A\0X\0Y\0Z\0X\0Y\0Z\0",
        b"A\0A\0A\0A\0X\0Y\0Z\0X\0Y\0Z\0"
    );

    let data = format!("AAAAXYZXYZ{}END", "-".repeat(200));
    pattern_match!(
        r"/AAAA.{0,11}?XYZ.{0,201}?END/s",
        data.as_bytes(),
        data.as_bytes()
    );
}

#[test]
fn regexp_nocase() {
    pattern_match!(r#"/abc/ nocase"#, b"ABC", b"ABC");
    pattern_match!(r#"/a[bx]c/ nocase"#, b"ABC", b"ABC");
    pattern_match!(r#"/a[bx]c/ nocase"#, b"AXC", b"AXC");
    pattern_match!(r#"/a[0-9]*b/ nocase"#, b"AB", b"AB");
    pattern_match!(r#"/[a-z]+/ nocase"#, b"AbC", b"AbC");
    pattern_match!(r#"/(abc|xyz)+/ nocase"#, b"AbCxYz", b"AbCxYz");
    pattern_match!(r#"/(a|x)bc/ nocase"#, b"ABC", b"ABC");
    pattern_match!(r#"/(a|x)bc/ nocase"#, b"XBC", b"XBC");
    pattern_match!(r#"/abc[^d]/ nocase"#, b"abce", b"abce");
    pattern_match!(r#"/abc[^d]/ nocase"#, b"ABCE", b"ABCE");
    pattern_false!(r#"/abc[^d]/ nocase"#, b"abcd");
    pattern_false!(r#"/abc[^d]/ nocase"#, b"ABCD");
    pattern_match!(r#"/[*-_]+/ nocase"#, b"ABCDabcd1234", b"ABCDabcd1234");

    // Case-insensitivity can be turned off inside the regexp with `(?-i:...)`.
    pattern_match!(r#"/(?-i:ABC)/i"#, b"ABC", b"ABC");
    pattern_false!(r#"/(?-i:ABC)/i"#, b"abc");
    pattern_false!(r#"/(?-i:ABC)/ nocase"#, b"abc");
    pattern_false!(r#"/(?-i)ABC/i"#, b"abc");
    pattern_match!(r#"/(?-i:ABC)/i wide"#, b"A\0B\0C\0", b"A\0B\0C\0");
    pattern_false!(r#"/(?-i:ABC)/i wide"#, b"a\0b\0c\0");
    pattern_match!(r#"/(?-i:ABC|DEF)/i"#, b"DEF", b"DEF");
    pattern_false!(r#"/(?-i:ABC|DEF)/i"#, b"def");
    pattern_match!(r#"/x(?-i:ABC)/i"#, b"XABC", b"XABC");
    pattern_false!(r#"/x(?-i:ABC)/i"#, b"xabc");
    pattern_match!(
        r#"/(?-i:ABCD).{0,300}efgh/is"#,
        b"ABCD----EFGH",
        b"ABCD----EFGH"
    );
    pattern_false!(r#"/(?-i:ABCD).{0,300}efgh/is"#, b"abcd----efgh");
    pattern_false!(r#"/abcd.{0,300}(?-i:EFGH)/is"#, b"abcd----efgh");
    pattern_false!(r#"/(?-i:ABCD).{0,300}(?-i:EFGH)/is"#, b"abcd----efgh");
}

#[test]
fn regexp_wide() {
    pattern_match!(r#"/foo(a|b)/ wide"#, b"f\0o\0o\0b\0", b"f\0o\0o\0b\0");

    pattern_match!(
        r#"/foo(a|b)/ wide nocase"#,
        b"F\0o\0o\0B\0",
        b"F\0o\0o\0B\0"
    );

    pattern_match!(r#"/bar/ wide"#, b"b\0a\0r\0", b"b\0a\0r\0");
    pattern_false!(r#"/bar/ wide"#, b"b\x01a\0r\0");
    pattern_false!(r#"/bar/ wide"#, b"bar");

    pattern_false!(r#"/foobar/ wide"#, b"f\0o\0o\0b\0a\0r\x01");
    pattern_false!(r#"/foobar/i wide"#, b"f\0o\0o\0b\0a\0r\x01");

    pattern_true!(
        r#"/fo.{1,3}1234/is wide"#,
        b"f\0o\0o\x001\x002\x003\x004\0"
    );
    pattern_false!(
        r#"/fo.{1,3}1234/is wide"#,
        b"f\0x01o\0o\x01\x02\x03\x04\0"
    );

    pattern_match!(r#"/foo.*?bar/s ascii wide nocase"#, b"FOOBAR", b"FOOBAR");
    pattern_match!(r#"/foo.*?bar/s ascii wide nocase"#, b"foobar", b"foobar");

    pattern_match!(
        r#"/foo.*?bar/s wide"#,
        b"f\0o\0o\0b\0a\0r\0",
        b"f\0o\0o\0b\0a\0r\0"
    );

    pattern_match!(
        r#"/fo.bar/ wide"#,
        b"f\0o\0o\0b\0a\0r\0",
        b"f\0o\0o\0b\0a\0r\0"
    );

    pattern_match!(
        r#"/(foo|bar)+/ wide"#,
        b"f\0o\0o\0b\0a\0r\0",
        b"f\0o\0o\0b\0a\0r\0"
    );

    pattern_match!(
        r#"/foo|bar|baz/ wide"#,
        b"f\x00o\x00o\x00",
        b"f\x00o\x00o\x00"
    );

    pattern_match!(
        r#"/foo|bar|baz/ wide"#,
        b"\x00b\x00a\x00r\x00",
        b"b\x00a\x00r\x00"
    );

    pattern_match!(
        r#"/foo|bar|baz/ wide"#,
        b"b\x00a\x00z\x00",
        b"b\x00a\x00z\x00"
    );

    pattern_match!(
        r#"/bar/ wide nocase"#,
        b"B\x00A\x00R\x00",
        b"B\x00A\x00R\x00"
    );

    pattern_match!(
        r#"/foo.*?bar/s ascii wide nocase"#,
        b"F\x00O\x00O\x00B\x00A\x00R\x00",
        b"F\x00O\x00O\x00B\x00A\x00R\x00"
    );
    pattern_match!(
        r#"/foo.*?bar/s ascii wide nocase"#,
        b"f\x00o\x00o\x00b\x00a\x00r\x00",
        b"f\x00o\x00o\x00b\x00a\x00r\x00"
    );

    pattern_match!(
        r#"/foo.*?bar/s wide nocase"#,
        b"F\x00O\x00O\x00B\x00A\x00R\x00",
        b"F\x00O\x00O\x00B\x00A\x00R\x00"
    );

    pattern_match!(
        r#"/foo.*?bar/s ascii wide nocase"#,
        b"F\x00O\x00O\x00B\x00A\x00R\x00",
        b"F\x00O\x00O\x00B\x00A\x00R\x00"
    );

    pattern_match!(
        r#"/foo.*?bar/s wide"#,
        b"f\x00o\x00o\x00b\x00a\x00r\x00",
        b"f\x00o\x00o\x00b\x00a\x00r\x00"
    );

    pattern_match!(
        r#"/foo.{1,3}?bar/s wide"#,
        b"f\x00o\x00o\x00X\x00b\x00a\x00r\x00",
        b"f\x00o\x00o\x00X\x00b\x00a\x00r\x00"
    );

    pattern_match!(
        r#"/fo.{0,3}?bar/s wide"#,
        b"f\x00o\x00b\x00a\x00r\x00",
        b"f\x00o\x00b\x00a\x00r\x00"
    );

    pattern_match!(
        r#"/fo.{0,3}?bar/s wide"#,
        b"\x00f\x00o\x00b\x00a\x00r\x00",
        b"f\x00o\x00b\x00a\x00r\x00"
    );

    pattern_match!(
        r#"/fo.{0,3}?bar/s wide"#,
        b"f\x00o\x00o\x00b\x00a\x00r\x00",
        b"f\x00o\x00o\x00b\x00a\x00r\x00"
    );

    pattern_match!(
        r#"/fo.{0,3}?bar/s wide"#,
        b"f\x00o\x00o\x00o\x00b\x00a\x00r\x00",
        b"f\x00o\x00o\x00o\x00b\x00a\x00r\x00"
    );

    pattern_match!(
        r#"/foo(xxx|yyy)bazqux/ wide"#,
        b"f\x00o\x00o\x00x\x00x\x00x\x00b\x00a\x00z\x00q\x00u\x00x\x00",
        b"f\x00o\x00o\x00x\x00x\x00x\x00b\x00a\x00z\x00q\x00u\x00x\x00"
    );

    pattern_match!(
        r#"/foobar(baz|qux)/ wide"#,
        b"f\x00o\x00o\x00b\x00a\x00r\x00b\x00a\x00z\x00",
        b"f\x00o\x00o\x00b\x00a\x00r\x00b\x00a\x00z\x00"
    );

    pattern_match!(
        r"/foobar/ wide nocase",
        b"f\x00o\x00o\x00b\x00a\x00r\x00x\x01",
        b"f\x00o\x00o\x00b\x00a\x00r\x00"
    );

    pattern_match!(
        r#"/(baz|qux)foobar/ nocase wide"#,
        b"x\x01b\x00a\x00z\x00f\x00o\x00o\x00b\x00a\x00r\x00",
        b"b\x00a\x00z\x00f\x00o\x00o\x00b\x00a\x00r\x00"
    );

    pattern_match!(
        r"/https?:\/\/.{5,128}\.png/ wide",
        b"\xcc\xcch\x00t\x00t\x00p\x00s\x00:\x00/\x00/\x00f\x00o\x00o\x00b\x00a\x00r\x00/\x00b\x00a\x00z\x00.\x00p\x00n\x00g\x00\xcc\xcc",
        b"h\x00t\x00t\x00p\x00s\x00:\x00/\x00/\x00f\x00o\x00o\x00b\x00a\x00r\x00/\x00b\x00a\x00z\x00.\x00p\x00n\x00g\x00"
    );

    pattern_false!(
        r#"/foobar.[A-Z]{1}/ wide"#,
        b"f\x00o\x00o\x00b\x00a\x00r\x00\x00\x15W\x00"
    );

    pattern_false!(
        r#"/.[A-Z]{1}foobar/ wide"#,
        b"\x00\x15W\x00f\x00o\x00o\x00b\x00a\x00r\x00"
    );

    pattern_false!(r"/\bfoobar/ wide", b"x\x00f\x00o\x00o\x00b\x00a\x00r\x00");
    pattern_true!(r"/\Bfoobar/ wide", b"x\x00f\x00o\x00o\x00b\x00a\x00r\x00");
    pattern_true!(r"/\bfoobar/ wide", b"x\xFFf\x00o\x00o\x00b\x00a\x00r\x00");
    pattern_false!(r"/\Bfoobar/ wide", b"x\xFFf\x00o\x00o\x00b\x00a\x00r\x00");
    pattern_true!(
        r"/\b.foobar/ wide",
        b"x\xFF_\x00f\x00o\x00o\x00b\x00a\x00r\x00"
    );
    pattern_false!(
        r"/\B.foobar/ wide",
        b"x\xFF_\x00f\x00o\x00o\x00b\x00a\x00r\x00"
    );
    pattern_true!(
        r"/\b{start}foobar/ wide",
        b"x\xFFf\x00o\x00o\x00b\x00a\x00r\x00"
    );
    pattern_true!(
        r"/\b{start-half}foobar/ wide",
        b"x\xFFf\x00o\x00o\x00b\x00a\x00r\x00"
    );
    pattern_false!(
        r"/\b{end} foobar/ wide",
        b"x\xFF \x00f\x00o\x00o\x00b\x00a\x00r\x00"
    );
    pattern_false!(r"/foobar\b/ wide", b"f\x00o\x00o\x00b\x00a\x00r\x00x\x00");
    pattern_true!(r"/foobar\B/ wide", b"f\x00o\x00o\x00b\x00a\x00r\x00x\x00");
    pattern_true!(r"/foobar\b/ wide", b"f\x00o\x00o\x00b\x00a\x00r\x00x\xFF");
    pattern_false!(r"/foobar\B/ wide", b"f\x00o\x00o\x00b\x00a\x00r\x00x\xFF");
    pattern_true!(
        r"/foobar\b{end}/ wide",
        b"f\x00o\x00o\x00b\x00a\x00r\x00x\xFF"
    );
    pattern_true!(
        r"/foobar\b{end-half}/ wide",
        b"f\x00o\x00o\x00b\x00a\x00r\x00x\xFF"
    );
    pattern_false!(
        r"/foobar \b{start}/ wide",
        b"f\x00o\x00o\x00b\x00a\x00r\x00 \x00x\xFF"
    );
    pattern_true!(r"/foobar\b/ wide", b"f\x00o\x00o\x00b\x00a\x00r\x00x");
    pattern_false!(r"/foobar\B/ wide", b"f\x00o\x00o\x00b\x00a\x00r\x00x");
    pattern_false!(r"/^foobar/ wide", b"x\xFFf\x00o\x00o\x00b\x00a\x00r\x00");
    pattern_true!(r"/foobar$/ wide", b"f\x00o\x00o\x00b\x00a\x00r\x00");
    pattern_true!(r"/foobar$/ wide", b"f\x00o\x00o\x00b\x00a\x00r\x00x");
    pattern_false!(r"/foobar$/ wide", b"f\x00o\x00o\x00b\x00a\x00r\x00x\xFF");
    pattern_false!(
        r"/(?m)^foobar/ wide",
        b"\n\xFFf\x00o\x00o\x00b\x00a\x00r\x00"
    );
    pattern_false!(
        r"/(?m)^foobar/ wide",
        b"\r\xFFf\x00o\x00o\x00b\x00a\x00r\x00"
    );
    pattern_false!(
        r"/(?m)foobar$/ wide",
        b"f\x00o\x00o\x00b\x00a\x00r\x00\n\xFF"
    );
    pattern_false!(
        r"/(?m)foobar$/ wide",
        b"f\x00o\x00o\x00b\x00a\x00r\x00\r\xFF"
    );
    pattern_false!(
        r"/(?m)$(?:\t|\n)abcd/ wide",
        b"\t\x00a\x00b\x00c\x00d\x00"
    );
    pattern_true!(r"/(?m)$(?:\n|\r)abcd/ wide", b"\n\x00a\x00b\x00c\x00d\x00");
    pattern_true!(r"/(?m)$(?:\n|\r)abcd/ wide", b"\r\x00a\x00b\x00c\x00d\x00");
    pattern_true!(
        r"/(?m)$(?:\n|\r)\nabcd/ wide",
        b"\r\x00\n\x00a\x00b\x00c\x00d\x00"
    );
    pattern_true!(r"/(?m)$(?:\n|\r)1234/ wide", b"\n\x001\x002\x003\x004\x00");
    pattern_true!(r"/(?m)$(?:\n|\r)1234/ wide", b"\r\x001\x002\x003\x004\x00");

    pattern_false!(
        r"/foo.bar/ wide",
        b"f\x00o\x00o\x00\x00\xFFb\x00a\x00r\x00"
    );

    pattern_false!(
        r"/foo.?bar/ wide",
        b"f\x00o\x00o\x00\x00\xFFb\x00a\x00r\x00"
    );

    pattern_false!(
        r"/foo.{2,5}bar/ wide",
        b"f\x00o\x00o\x00\x00\xFFx\x00x\x00b\x00a\x00r\x00"
    );

    pattern_true!(
        r"/foo.{2,10}bar/ wide",
        b"\xFF\xFFf\x00o\x00o\x00x\x00x\x00b\x00a\x00r\x00\xFF\xFF"
    );

    pattern_false!(
        r"/bar.foo/ wide",
        b"b\x00a\x00r\x00\x00\xFFf\x00o\x00o\x00"
    );

    pattern_false!(
        r"/bar.?foo/ wide",
        b"b\x00a\x00r\x00\x00\xFFf\x00o\x00o\x00"
    );

    pattern_false!(
        r"/bar.{2,5}foo/ wide",
        b"b\x00a\x00r\x00\x00\xFFx\x00x\x00f\x00o\x00o\x00"
    );

    pattern_true!(
        r"/bar.{2,10}foo/ wide",
        b"\xFF\xFFb\x00a\x00r\x00x\x00x\x00f\x00o\x00o\x00\xFF\xFF"
    );

    pattern_false!(r"/aa.{2}bbbb/ wide", b"X\0X\0a\0a\0\n\0\n\0b\0b\0b\0b\0");
    pattern_match!(
        r"/aa.{2}bbbb/ wide",
        b"\n\0\n\0a\0a\0X\0Y\0b\0b\0b\0b\0",
        b"a\0a\0X\0Y\0b\0b\0b\0b\0"
    );
    pattern_false!(r"/abc.{0,4}\nX/ wide", b"a\0b\0c\0\n\0\n\0X\0");
    pattern_false!(r"/X\n.{0,4}abc/ wide", b"X\0\n\0\n\0a\0b\0c\0");

    // Edge jumps in wide mode, including trailing/leading odd bytes.
    pattern_match!(
        r"/abc.{0,4}/s wide",
        b"a\x00b\x00c\x00x\x00\xaa",
        b"a\x00b\x00c\x00x\x00"
    );
    pattern_match!(
        r"/abc.{0,4}/s wide",
        b"a\x00b\x00c\x00",
        b"a\x00b\x00c\x00"
    );
    pattern_match!(
        r"/.{0,2}aba/s wide",
        b"\xaa9\x00a\x00b\x00a\x00",
        b"9\x00a\x00b\x00a\x00"
    );
    pattern_match!(
        r"/.{0,1}(CAc|B1)/s wide",
        b"B\x001\x00c\x00",
        b"B\x001\x00"
    );

    // Jumps landing on the zero padding of a wide character. The byte that
    // follows the jump also occurs at odd offsets inside the jump window,
    // where it is padding and not the start of a character, so a jump that
    // stops there matches the rest of the pattern one byte off.
    pattern_match!(
        r"/009.*\x00/ wide",
        b"0\x000\x009\x00\x00\x00\xff\x00\x00\x00\x00",
        b"0\x000\x009\x00\x00\x00\xff\x00\x00\x00"
    );
    pattern_false!(
        r"/\x00b\x0a.*?\x00/s wide",
        b"\x00\x00b\x00\n\x00b\x00\x00"
    );
    pattern_false!(
        r"/.{2,4}Cb0.{1,}\x00/s wide",
        b"\x00\x000\x00C\x00b\x000\x00b\x00A\x00\x00"
    );
}

#[test]
fn wide_chained_gaps() {
    // The gaps in these patterns are large enough for splitting the pattern
    // in two. They are expressed in characters, not in bytes.
    let wide = |gap: usize| -> Vec<u8> {
        let text = format!("abcd{}wxyz", ".".repeat(gap));
        text.bytes().flat_map(|b| [b, 0]).collect()
    };

    let bounded = r#"
        rule test {
          strings: $a = /abcd.{250,300}wxyz/s wide
          condition: $a
        }"#;

    rule_false!(bounded, wide(150).as_slice());
    rule_false!(bounded, wide(249).as_slice());
    rule_true!(bounded, wide(250).as_slice());
    rule_true!(bounded, wide(300).as_slice());
    rule_false!(bounded, wide(301).as_slice());

    let unbounded = r#"
        rule test {
          strings: $a = /abcd.{250,}wxy[yz]/s wide
          condition: $a
        }"#;

    rule_false!(unbounded, wide(249).as_slice());
    rule_true!(unbounded, wide(250).as_slice());

    let ascii_wide = r#"
        rule test {
          strings: $a = /abcd.{0,300}wxyz/s ascii wide
          condition: $a
        }"#;

    rule_true!(ascii_wide, wide(300).as_slice());
    rule_true!(ascii_wide, format!("abcd{}wxyz", ".".repeat(300)).as_bytes());
    rule_false!(ascii_wide, format!("abcd{}wxyz", ".".repeat(301)).as_bytes());
}

#[test]
fn hex_large_jumps() {
    rule_true!(
        r#"rule test {
            strings:
                $a = { 61 61 61 61 [-] 62 62 62 62 [-] 63 63 63 63 [-] 64 64 64 64 }
            condition:
                #a == 4 and
                @a[1] == 0x4 and !a[1] == 0x604 and
                @a[2] == 0x24 and !a[2] == 0x5e4 and
                @a[3] == 0x44 and !a[3] == 0x5c4 and
                @a[4] == 0x324 and !a[4] == 0x2e4
        }"#,
        JUMPS_DATA.as_bytes()
    );

    rule_true!(
        r#"rule test {
            strings:
                $a = { 61 61 61 61 [0-0x1fc] 62 62 62 62 [0-0x1fc] 63 63 63 63 [0-0x1fc] 64 64 64 64 }
            condition:
                #a == 4 and
                @a[1] == 0x4 and !a[1] == 0x604 and
                @a[2] == 0x24 and !a[2] == 0x5e4 and
                @a[3] == 0x44 and !a[3] == 0x5c4 and
                @a[4] == 0x324 and !a[4] == 0x2e4
        }"#,
        JUMPS_DATA.as_bytes()
    );

    rule_true!(
        r#"rule test {
            strings:
                $a = { 61 61 61 61 [0-0x1dc] 62 62 62 62 [0-0x1fc] 63 63 63 63 [0-0x1fc] 64 64 64 64 }
            condition:
                #a == 3 and
                @a[1] == 0x24 and !a[1] == 0x5e4 and
                @a[2] == 0x44 and !a[2] == 0x5c4 and
                @a[3] == 0x324 and !a[3] == 0x2e4
        }"#,
        JUMPS_DATA.as_bytes()
    );

    rule_true!(
        r#"rule test {
            strings:
                $a = { 61 61 61 61 [0-0x1dc] 62 62 62 62 [0-0x1dc] 63 63 63 63 [0-0x1fc] 64 64 64 64 }
            condition:
                #a == 2 and
                @a[1] == 0x44 and !a[1] == 0x5c4 and
                @a[2] == 0x324 and !a[2] == 0x2e4
        }"#,
        JUMPS_DATA.as_bytes()
    );

    rule_true!(
        r#"rule test {
            strings:
                $a = { 61 61 61 61 [0-0x1bc] 62 62 62 62 [0-0x1fc] 63 63 63 63 [0-0x1fc] 64 64 64 64 }
            condition:
                #a == 2 and
                @a[1] == 0x44 and !a[1] == 0x5c4 and
                @a[2] == 0x324 and !a[2] == 0x2e4
        }"#,
        JUMPS_DATA.as_bytes()
    );

    rule_true!(
        r#"rule test {
            strings:
                $a = { 61 61 61 61 [0-0x1bc] 62 62 62 62 [0x1d-0x1fc] 63 63 63 63 [0-0x1fc] 64 64 64 64 }
            condition:
                #a == 1 and @a[1] == 0x44 and !a[1] == 0x5c4
        }"#,
        JUMPS_DATA.as_bytes()
    );

    rule_true!(
        r#"rule test {
            strings:
                $a = { 61 61 61 61 [0-0x1bc] 62 62 62 62 [0-0x1dc] 63 63 63 63 [0-0x1fc] 64 64 64 64 }
            condition:
                #a == 1 and @a[1] == 0x324 and !a[1] == 0x2e4
        }"#,
        JUMPS_DATA.as_bytes()
    );

    rule_true!(
        r#"rule test {
            strings:
                $a = { 61 61 61 61 [-] 00 00 00 00 [-] 63 63 63 63 }
            condition:
                #a == 4 and
                @a[1] == 0x4 and !a[1] == 0x404 and
                @a[2] == 0x24 and !a[2] == 0x3e4 and
                @a[3] == 0x44 and !a[3] == 0x3c4 and
                @a[4] == 0x324 and !a[4] == 0xe4
        }"#,
        JUMPS_DATA.as_bytes()
    );

    pattern_false!(
        "{ 61 61 61 61 [0-0x17b] 62 62 62 62 [-] 63 63 63 63 [-] 64 64 64 64 }",
        JUMPS_DATA.as_bytes()
    );

    pattern_true!(
        "{ 61 61 61 61 [0-0x19c] 63 [0-0x13f] 64 64 64 64 }",
        JUMPS_DATA.as_bytes()
    );

    rule_true!(
        r#"rule test {
            strings:
                $a = /aaaa.*?bbbb.*?cccc.*?dddd/s
            condition:
                #a == 4 and
                @a[1] == 0x4 and !a[1] == 0x604 and
                @a[2] == 0x24 and !a[2] == 0x5e4 and
                @a[3] == 0x44 and !a[3] == 0x5c4 and
                @a[4] == 0x324 and !a[4] == 0x2e4
        }"#,
        JUMPS_DATA.as_bytes()
    );

    rule_true!(
        r#"rule test {
                strings:
                    $a = /AAAA.*?bbbb.*?CCCC.*?DdDd/si
                condition:
                    #a == 4 and
                    @a[1] == 0x4 and !a[1] == 0x604 and
                    @a[2] == 0x24 and !a[2] == 0x5e4 and
                    @a[3] == 0x44 and !a[3] == 0x5c4 and
                    @a[4] == 0x324 and !a[4] == 0x2e4
            }"#,
        JUMPS_DATA.as_bytes()
    );

    rule_true!(
        r#"rule test {
                strings:
                    $a = /AAAA.{0,300}BD(xBDy)?/s
                condition:
                    @a[1] == 0 and !a[1] == 10
            }"#,
        b"AAAABDxBDy"
    );

    rule_true!(
        r#"rule test {
                strings:
                    $a = /dddd.{0,28}?DDDD.{0,28}?dddd/si
                condition:
                    $a
            }"#,
        JUMPS_DATA.as_bytes()
    );

    // Newline characters not allowed in jump.
    rule_false!(
        r#"rule test {
                strings:
                    $a = /dddd.{0,28}?DDDD.{0,28}?dddd/i
                condition:
                    $a
            }"#
    );
}

#[test]
fn chained_patterns_many_matches() {
    // 2-piece chained patterns (lazy and greedy) with many head matches and
    // two tails: greedy regexps must extend every match to the last tail
    // without quadratic work.
    let mut data2 = b"abcd".repeat(20_000);
    data2.extend(b"ijkl");
    data2.extend(b"ijkl");

    rule_true!(
        r#"rule test {
            strings:
                $a = /abcd.*?ijkl/s
            condition:
                #a == 20000 and
                @a[1] == 0 and !a[1] == 80004 and
                @a[20000] == 79996 and !a[20000] == 8
        }"#,
        data2.as_slice()
    );

    rule_true!(
        r#"rule test {
            strings:
                $a = /abcd.*ijkl/s
            condition:
                #a == 20000 and
                @a[1] == 0 and !a[1] == 80008 and
                @a[20000] == 79996 and !a[20000] == 12
        }"#,
        data2.as_slice()
    );

    // 3-piece chained patterns (unbounded, greedy, and bounded) with 20,000
    // matches at each of the first two pieces: level-by-level verification
    // keeps all three linear / O(N log N) instead of quadratic.
    let mut data3 = b"abcd".repeat(20_000);
    data3.extend(b"efgh".repeat(20_000));
    data3.extend(b"ijkl");
    data3.extend(b"ijkl");

    rule_true!(
        r#"rule test {
            strings:
                $a = { 61 62 63 64 [-] 65 66 67 68 [-] 69 6A 6B 6C }
            condition:
                #a == 20000 and
                @a[1] == 0 and !a[1] == 160004 and
                @a[20000] == 79996 and !a[20000] == 80008
        }"#,
        data3.as_slice()
    );

    rule_true!(
        r#"rule test {
            strings:
                $a = /abcd.*efgh.*ijkl/s
            condition:
                #a == 20000 and
                @a[1] == 0 and !a[1] == 160008 and
                @a[20000] == 79996 and !a[20000] == 80012
        }"#,
        data3.as_slice()
    );

    rule_true!(
        r#"rule test {
            strings:
                $a = { 61 62 63 64 [1000-40000] 65 66 67 68 [1000-40000] 69 6A 6B 6C }
            condition:
                #a == 2 and
                @a[1] == 79992 and !a[1] == 80012 and
                @a[2] == 79996 and !a[2] == 80008
        }"#,
        data3.as_slice()
    );
}

#[test]
fn match_at() {
    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
            condition:
                $a at 0
        }
        "#,
        b"foobar"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
                $b = "bar"
            condition:
                2 of ($a, $b) or $b at 0
        }
        "#,
        b"foobar"
    );

    rule_false!(
        r#"
        rule test {
            strings:
                $a = "foo"
            condition:
                $a at 3
        }
        "#,
        b"foobar"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
            condition:
                $a at 3
        }
        "#,
        b"barfoo"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "fofo"
            condition:
                $a at 0 and
                $a at 2 and
                $a at 4
        }
        "#,
        b"fofofofo"
    );

    rule_true!(
        r#"
        rule test1 {
            strings:
                $a = "bar"
            condition:
                $a at 0
        }

        rule test2 {
            strings:
                $a = "bar"
            condition:
                $a
        }
        "#,
        b"foobar"
    );

    #[cfg(feature = "test_proto2-module")]
    rule_false!(
        r#"
        import "test_proto2"

        rule test {
            strings:
                $a = "foo"
            condition:
                $a at test_proto2.add(-1,-1)
        }
        "#,
        b"barfoo"
    );
}

#[test]
fn match_in() {
    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
            condition:
                $a in (0..1)
        }
        "#,
        b"foobar"
    );

    rule_false!(
        r#"
        rule test {
            strings:
                $a = "foo"
            condition:
                $a in (1..6)
        }
        "#,
        b"foobar"
    );

    rule_false!(
        r#"
        rule test {
            strings:
                $a = "foo"
            condition:
                $a in (2..6)
        }
        "#,
        b"foobar"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "fofo"
            condition:
                $a in (0..1) and
                $a in (2..3) and
                $a in (4..5)
        }
        "#,
        b"fofofofo"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "sippi"
            condition:
                $a in (0..6)
        }
        "#,
        b"mississippi"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "sippi"
            condition:
                $a in (6..6)
        }
        "#,
        b"mississippi"
    );

    rule_false!(
        r#"
        rule test {
            strings:
                $a = "sippi"
            condition:
                $a in (7..20)
        }
        "#,
        b"mississippi"
    );

    #[cfg(feature = "test_proto2-module")]
    rule_true!(
        r#"
        import "test_proto2"

        rule test {
            strings:
                $a = "foo"
            condition:
                // Use the `add` function to force negative bounds in a range.
                // We can't use constants as YARA will know that they are
                // negative and raise an error. YARA is not smart enough to
                // realize that the result of `add` is negative.
                $a in (test_proto2.add(-1,0)..0)
        }
        "#,
        b"foobar"
    );

    #[cfg(feature = "test_proto2-module")]
    rule_false!(
        r#"
        import "test_proto2"

        rule test {
            strings:
                $a = "foo"
            condition:
                // Use the `add` function to force negative bounds in a range.
                // We can't use constants as YARA will know that they are
                // negative and raise an error. YARA is not smart enough to
                // realize that the result of `add` is negative.
                $a in (test_proto2.add(-1,-1)..test_proto2.add(-1,0))
        }
        "#,
        b"foobar"
    );
}

#[test]
fn match_count() {
    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
            condition:
                #a == 1
        }
        "#,
        b"foobar"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo" private
            condition:
                #a == 1
        }
        "#,
        b"foobar"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
            condition:
                #a == 2
        }
        "#,
        b"foobarfoo"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
            condition:
                #a in (0..5) == 1
        }
        "#,
        b"foobarfoo"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
            condition:
                #a in (0..6) == 2
        }
        "#,
        b"foobarfoo"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "aaaa"
            condition:
                #a == 3
        }
        "#,
        b"aaaaaa"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "aaa"
            condition:
                #a in (4..5) == 2
        }
        "#,
        b"xxxaaaaa"
    );

    #[cfg(feature = "test_proto2-module")]
    rule_false!(
        r#"
        import "test_proto2"

        rule test {
            strings:
                $a = "aaa"
            condition:
                #a in (0..test_proto2.add(-1,-1)) == 2
        }
        "#,
        b"xxxaaaaa"
    );

    #[cfg(feature = "test_proto2-module")]
    rule_false!(
        r#"
        import "test_proto2"

        rule test {
            strings:
                $a = "aaa"
            condition:
                #a in (test_proto2.add(-1,-1)..5) == 2
        }
        "#,
        b"xxxaaaaa"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
                $b = "bar"
            condition:
                for all of them : ( # == 2 )
        }
        "#,
        b"foobarfoobar"
    );
}

#[test]
fn match_offset() {
    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
                $b = "bar"
            condition:
                @a == 0 and @b == 3
        }
        "#,
        b"foobarfoobar"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
                $b = "bar"
            condition:
                @a[1] == 0 and @b[1] == 3
        }
        "#,
        b"foobarfoobar"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
                $b = "bar"
            condition:
                @a[2] == 6 and @b[2] == 9
        }
        "#,
        b"foobarfoobar"
    );

    rule_false!(
        r#"
        rule test {
            strings:
                $a = "foo"
                $b = "bar"
            condition:
                @a[3] == 0 or @b[3] == 0
        }
        "#,
        b"foobarfoobar"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
                $b = "bar"
            condition:
                for all of ($a, $b) : ( @ <= 3 )
        }
        "#,
        b"foobarfoobar"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
                $b = "bar"
            condition:
                for all of ($a, $b) : ( @[2] >= 6 )
        }
        "#,
        b"foobarfoobar"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
            condition:
                for any i in (1..#a) : ( @a[i] >= 6 )
        }
        "#,
        b"foobarfoobar"
    );

    #[cfg(feature = "test_proto2-module")]
    rule_true!(
        r#"
        import "test_proto2"

        rule test {
            strings:
                $a = "foo"
            condition:
                // The index in @a[<index>] must be 1 or more, if not
                // the result must be undefined. We use test_proto2.add(0,0)
                // because using a literal causes a compilation error when
                // the compiler notices that the index is 0.
                not defined @a[test_proto2.add(0,0)]
        }
        "#,
        b"foo"
    );
}

#[test]
fn match_length() {
    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
            condition:
                !a == 3
        }
        "#,
        b"foobarfoobar"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
            condition:
                !a[1] == 3
        }
        "#,
        b"foobarfoobar"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
            condition:
                !a[2] == 3
        }
        "#,
        b"foobarfoobar"
    );

    rule_false!(
        r#"
        rule test {
            strings:
                $a = "foo"
            condition:
                !a[3] == 3
        }
        "#,
        b"foobarfoobar"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
                $b = "bar"
            condition:
                for all of ($a, $b) : ( ! == 3 )
        }
        "#,
        b"foobarfoobar"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "foo"
                $b = "bar"
            condition:
                for all of ($a, $b) : ( ![2] == 3 )
        }
        "#,
        b"foobarfoobar"
    );

    #[cfg(feature = "test_proto2-module")]
    rule_true!(
        r#"
        import "test_proto2"

        rule test {
            strings:
                $a = "foo"
            condition:
                // The index in !a[<index>] must be 1 or more, if not
                // the result must be undefined. We use test_proto2.add(0,0)
                // because using a literal causes a compilation error when
                // the compiler notices that the index is 0.
                not defined !a[test_proto2.add(0,0)]
        }
        "#,
        b"foo"
    );
}

#[test]
fn xor() {
    pattern_true!(r#""mississippi" xor"#, b"mississippi");
    pattern_false!(r#""mississippi" xor"#, b"mississippp");
    pattern_true!(r#""mississippi" xor"#, b"lhrrhrrhqqh");
    pattern_false!(r#""mississippi" xor"#, b"lhrrhrrhqqq");
    pattern_true!(r#""ssi" xor"#, b"lhrrhrrhqqh");
    pattern_false!(r#""miss" xor fullword"#, b"lhrrhrrhqqh");
    pattern_false!(r#""ppi" xor fullword"#, b"lhrrhrrhqqh");
    pattern_false!(r#""ssi" xor fullword"#, b"lhrrhrrhqqh");
    pattern_false!(r#""ssis" xor fullword"#, b"lhrrhrrhqqh");

    pattern_true!(
        r#""mississippi" xor fullword "#,
        b"y!lhrrhrrhqqh" // "x mississippi"
    );

    pattern_true!(
        r#""mississippi" xor fullword "#,
        b"lhrrhrrhqqh!y" // "mississippi x"
    );

    pattern_false!(
        r#""mississippi" xor fullword "#,
        b"ylhrrhrrhqqh" // "xmississippi"
    );

    pattern_false!(
        r#""mississippi" xor fullword "#,
        b"lhrrhrrhqqhy" // "mississippix"
    );

    pattern_true!(r#""mississippi" xor ascii"#, b"lhrrhrrhqqh");
    pattern_true!(r#""mississippi" xor ascii wide"#, b"lhrrhrrhqqh");
    pattern_false!(r#""mississippi" xor wide"#, b"lhrrhrrhqqh");

    // YARA 4.x doesn't XOR the bytes before and after the matching
    // pattern, so `mississippi" xor(1) fullword` matches `{lhrrhrrhqqh}`.
    // In YARA-X `{lhrrhrrhqqh}` becomes `zmississipiz`, which
    // doesn't match.
    pattern_false!(
        r#""mississippi" xor(1) fullword"#,
        b"{lhrrhrrhqqh}" // zmississippiz xor 1
    );

    pattern_true!(
        r#""mississippi" xor wide"#,
        b"l\x01h\x01r\x01r\x01h\x01r\x01r\x01h\x01q\x01q\x01h\x01"
    );

    pattern_true!(
        r#""mississippi" xor fullword wide"#,
        b"l\x01h\x01r\x01r\x01h\x01r\x01r\x01h\x01q\x01q\x01h\x01"
    );

    pattern_false!(
        r#""mississippi" xor fullword wide"#,
        b"y\x01l\x01h\x01r\x01r\x01h\x01r\x01r\x01h\x01q\x01q\x01h\x01"
    );

    pattern_true!(
        r#""mississippi" xor fullword wide"#,
        b"\x01\x02l\x01h\x01r\x01r\x01h\x01r\x01r\x01h\x01q\x01q\x01h\x01"
    );

    pattern_true!(
        r#""mississippi" xor fullword wide"#,
        b"l\x01h\x01r\x01r\x01h\x01r\x01r\x01h\x01q\x01q\x01h\x01\x02\x01"
    );

    pattern_false!(
        r#""mississippi" xor fullword wide"#,
        b"l\x01h\x01r\x01r\x01h\x01r\x01r\x01h\x01q\x01q\x01h\x01y\x01"
    );

    pattern_true!(
        r#""mississippi" xor ascii wide"#,
        b"l\x01h\x01r\x01r\x01h\x01r\x01r\x01h\x01q\x01q\x01h\x01"
    );

    pattern_false!(r#""mississippi" xor(2-255)"#, b"lhrrhrrhqqh");
    pattern_true!(
        r#""mississippi" xor(255)"#,
        &[0x92, 0x96, 0x8C, 0x8C, 0x96, 0x8C, 0x8C, 0x96, 0x8F, 0x8F, 0x96]
    );
}

#[test]
fn fullword() {
    pattern_true!(r#""mississippi" fullword"#, b"mississippi");
    pattern_true!(r#""mississippi" fullword"#, b"mississippi ");
    pattern_true!(r#""mississippi" fullword"#, b" mississippi");
    pattern_true!(r#""mississippi" fullword"#, b" mississippi ");
    pattern_true!(r#""mississippi" fullword"#, b"\x00mississippi\x00");
    pattern_true!(r#""mississippi" fullword"#, b"\x01mississippi\x02");
    pattern_false!(r#""miss" fullword"#, b"mississippi");
    pattern_false!(r#""ippi" fullword"#, b"mississippi");
    pattern_false!(r#""issi" fullword"#, b"mississippi");

    pattern_true!(r#"/mississippi/ fullword"#, b"mississippi");
    pattern_true!(r#"/mississippi/ fullword"#, b"mississippi ");
    pattern_true!(r#"/mississippi/ fullword"#, b" mississippi");
    pattern_true!(r#"/mississippi/ fullword"#, b" mississippi ");
    pattern_true!(r#"/mississippi/ fullword"#, b"\x00mississippi\x00");
    pattern_true!(r#"/mississippi/ fullword"#, b"\x01mississippi\x02");
    pattern_true!(r#"/mi.*pi/ fullword"#, b"mississippi");
    pattern_true!(r#"/mi.*pi/ fullword"#, b"mississippi ");
    pattern_true!(r#"/mi.*pi/ fullword"#, b" mississippi");
    pattern_true!(r#"/mi.*pi/ fullword"#, b" mississippi ");
    pattern_true!(r#"/mi.*pi/ fullword"#, b"\x00mississippi\x00");
    pattern_true!(r#"/mi.*pi/ fullword"#, b"\x01mississippi\x02");

    pattern_true!(r#"/mississippi|missouri/ fullword"#, b"mississippi");
    pattern_false!(r#"/mississippi|missouri/ fullword"#, b"xmississippix");
    pattern_false!(r#"/ssissi/ fullword"#, b"mississippi");
    pattern_false!(r#"/ss.ssi/ fullword"#, b"mississippi");

    pattern_true!(r#"/mis.*?ppi/s fullword"#, b"mississippi");
    pattern_true!(r#"/mis.*?ss.*?ppi/s fullword"#, b"x mississippi x");

    pattern_false!(r#"/mis.*?ppi/s fullword"#, b"xmississippi");
    pattern_false!(r#"/mis.*?ppi/s fullword"#, b"mississippix");

    pattern_false!(r#"/miss/ fullword"#, b"mississippi");
    pattern_false!(r#"/issi/ fullword"#, b"mississippi");
    pattern_false!(r#"/issi/ fullword"#, b"mississippi");
    pattern_false!(r#"/miss|ippi/ fullword"#, b"mississippi");

    pattern_true!(r#"/miss|ippi/ fullword"#, b"miss issippi");
    pattern_true!(r#"/miss|ippi/ fullword"#, b"mississ ippi");

    pattern_true!("/^mississippi/ fullword", b"mississippi\tfoo");
    pattern_true!("/mississippi$/ fullword", b"foo\tmississippi");

    pattern_true!(
        r#""mississippi" wide fullword"#,
        b"m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00"
    );

    pattern_true!(
        r#""mississippi" wide fullword"#,
        b"m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00 \0x00"
    );

    pattern_true!(
        r#""mississippi" wide fullword"#,
        b" \x00m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00"
    );

    pattern_true!(
        r#""mississippi" wide fullword"#,
        b" \x00m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00 \x00"
    );

    pattern_true!(
        r#""mississippi" wide fullword"#,
        b"\x00\x00m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00\x00\x00"
    );

    pattern_true!(
        r#""mississippi" wide fullword"#,
        b"\x00m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00"
    );

    pattern_true!(
        r#""mississippi" wide fullword"#,
        b"\x00\x00m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00"
    );

    pattern_true!(
        r#""mississippi" wide fullword"#,
        b"\x00\x01m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00"
    );

    pattern_true!(
        r#""mississippi" wide fullword"#,
        b"x\x01m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00"
    );

    pattern_true!(
        r#""mississippi" wide fullword"#,
        b"m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00x\x01"
    );

    pattern_true!(
        r#""mississippi" wide fullword"#,
        b"m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00\x01\x00"
    );

    pattern_false!(
        r#""miss" wide fullword"#,
        b"m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00"
    );

    pattern_false!(
        r#""ippi" wide fullword"#,
        b"m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00"
    );

    pattern_false!(
        r#""issi" wide fullword"#,
        b"m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00"
    );

    pattern_false!(
        r#"/mis{2}/ wide fullword"#,
        b"m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00"
    );

    pattern_false!(
        r#"/ip{2}i/ wide fullword"#,
        b"m\x00i\x00s\x00s\x00i\x00s\x00s\x00i\x00p\x00p\x00i\x00"
    );

    // Regression test: verify_full_word was called with a shadowed sub-slice
    // of the scanned data (only pattern.len() bytes) instead of the full
    // scanned data. When the match occurred at a position greater than the
    // pattern length, this caused an index out-of-bounds panic.
    //
    // The regex /\x01\x02.\x04\x05/s with `fullword` is compiled as a
    // LiteralWithMask sub-pattern. Placing the matching bytes at offset 10
    // (greater than the pattern length of 5) triggers the bug because
    // verify_full_word tries to access scanned_data[9] on a 5-byte slice.
    pattern_true!(
        r#"/\x01\x02.\x04\x05/s fullword"#,
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x02\x03\x04\x05"
    );
}
#[test]
fn base64() {
    pattern_true!(
        r#""foobar" base64"#,
        b"Zm9vYmFy" // base64("foobar")
    );

    pattern_true!(
        r#""foobar" base64"#,
        b"eGZvb2Jhcg" // base64("xfoobar")
    );

    pattern_true!(
        r#""foobar" base64"#,
        b"eHhmb29iYXI" // base64("xxfoobar")
    );

    pattern_true!(
        r#""foobar" base64"#,
        b"eHh4Zm9vYmFy" // base64("xxxfoobar")
    );

    pattern_true!(
        r#""fooba" base64"#,
        b"Zm9vYmE" // base64("fooba")
    );

    pattern_true!(
        r#""fooba" base64"#,
        b"Zm9vYmE=" // base64("fooba")
    );

    pattern_true!(
        r#""fooba" base64"#,
        b"eGZvb2Jh" // base64("xfooba")
    );

    pattern_true!(
        r#""fooba" base64"#,
        b"eHhmb29iYQ" // base64("xxfooba")
    );

    pattern_true!(
        r#""foob" base64"#,
        b"Zm9vYg" // base64("foob")
    );

    pattern_true!(
        r#""foob" base64"#,
        b"Zm9vYg==" // base64("foob")
    );

    pattern_true!(
        r#""foob" base64"#,
        b"eGZvb2I" // base64("xfoob")
    );

    pattern_true!(
        r#""foob" base64"#,
        b"eHhmb29i" // base64("xxfoob")
    );

    pattern_true!(
        r#""foob" base64"#,
        b"eHhmb29i\x01" // base64("xxfoob")
    );

    pattern_true!(
        r#""foobar" base64("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")"#,
        b"Xk7tWkDw"
    );

    // When `base64` is combined with `wide` the latter if applied first,
    // so it must match base64("f\x00o\x00o\x00b\x00a\x00r\x00").
    pattern_true!(
        r#""foobar" base64 wide"#,
        b"ZgBvAG8AYgBhAHIA" // base64("f\x00o\x00o\x00b\x00a\x00r\x00")
    );

    // When `base64` is combined with `wide` the latter if applied first,
    // so it does NOT match base64("foobar").
    pattern_false!(
        r#""foobar" base64 wide"#,
        b"Zm9vYmFy" // base64("foobar")
    );

    // When `base64` is combined with both `wide` and `ascii` it should
    // match base64("f\x00o\x00o\x00b\x00a\x00r\x00") and base64("foobar").
    pattern_true!(
        r#""foobar" base64 wide ascii"#,
        b"Zm9vYmFy" // base64("foobar")
    );

    pattern_false!(r#""foobar" base64"#, b"foobar");
    pattern_false!(r#""foobar" base64 ascii"#, b"foobar");
    pattern_false!(
        r#""foobar" base64 wide"#,
        b"f\x00o\x00o\x00b\x00a\x00r\x00"
    );

    pattern_false!(
        r#""foobar" base64"#,
        b"Zm9vYmE" // base64("fooba"))
    );

    pattern_false!(
        r#""foobar" base64"#,
        b"eHhmb29iYQ" // base64("xxfooba"))
    );

    pattern_false!(
        r#""foobar" base64"#,
        b"eHhmb29i" // base64("xxfoob"))
    );

    pattern_false!(r#""foobar" base64"#, b"Zvb2Jhcg");
    pattern_false!(r#""foobar" base64"#, b"mb29iYQ");
    pattern_false!(r#""foobar" base64"#, b":::mb29iYXI");

    // In the C implementation of YARA the `base64` modifier could produce
    // false positives like this. In this implementation the issue is fixed.
    pattern_false!(
        r#""Dhis program cannow" base64"#,
        // base64("This program cannot")
        b"QVRoaXMgcHJvZ3JhbSBjYW5ub3Q"
    );

    pattern_true!(
        r#""This program cannot" base64"#,
        // base64("This program cannot")
        b"QVRoaXMgcHJvZ3JhbSBjYW5ub3Q"
    );

    pattern_true!(
        r#""foobar" base64wide"#,
        // base64("foobar") in wide form
        b"Z\x00m\x009\x00v\x00Y\x00m\x00F\x00y\x00"
    );

    pattern_true!(
        r#""foob" base64wide "#,
        // base64("foob") in wide form
        b"Z\x00m\x009\x00v\x00Y\x00g\x00"
    );

    pattern_true!(
        r#""fooba" base64wide"#,
        // base64("fooba") in wide form
        b"Z\x00m\x009\x00v\x00Y\x00m\x00E\x00=\x00"
    );

    pattern_true!(
        r#""foob" base64wide"#,
        // base64("foob") in wide form
        b"Z\x00m\x009\x00v\x00Y\x00g\x00=\x00=\x00"
    );

    // The last byte should be 0, but it's 1, so the pattern doesn't match.
    pattern_false!(
        r#""foobar" base64wide"#,
        // base64("foobar") in wide form
        b"Z\x00m\x009\x00v\x00Y\x00m\x00F\x00y\x01"
    );

    // The last zero byte is missing, so the pattern doesn't match (all three
    // padding alignments where the last searched char ends the match).
    pattern_false!(
        r#""foobar" base64wide"#,
        // base64("foobar") in wide form, without the last byte
        b"Z\x00m\x009\x00v\x00Y\x00m\x00F\x00y"
    );

    pattern_false!(
        r#""fooba" base64wide"#,
        // base64("xfooba") in wide form, without the last byte
        b"e\x00G\x00Z\x00v\x00b\x002\x00J\x00h"
    );

    pattern_false!(
        r#""foob" base64wide"#,
        // base64("xxfoob") in wide form, without the last byte
        b"e\x00H\x00h\x00m\x00b\x002\x009\x00i"
    );

    pattern_true!(
        r#""foobar" base64wide"#,
        // base64("xfoobar") in wide form
        b"e\x00G\x00Z\x00v\x00b\x002\x00J\x00h\x00c\x00g\x00"
    );

    pattern_true!(
        r#""foobar" base64wide"#,
        // base64("xxfoobar") in wide form
        b"e\x00H\x00h\x00m\x00b\x002\x009\x00i\x00Y\x00X\x00I\x00"
    );

    pattern_true!(
        r#""foobar" base64wide"#,
        // base64("xxxfoobar") in wide form
        b"e\x00H\x00h\x004\x00Z\x00m\x009\x00v\x00Y\x00m\x00F\x00y\x00"
    );

    pattern_true!(
        r#""foobar" base64wide wide"#,
        // base64("f\x00o\x00o\x00b\x00a\x00r\x00") in wide form
        b"Z\x00g\x00B\x00v\x00A\x00G\x008\x00A\x00Y\x00g\x00B\x00h\x00A\x00H\x00I\x00A\x00"
    );

    pattern_true!(
        r#""foobar" base64wide("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")"#,
        b"X\x00k\x007\x00t\x00W\x00k\x00D\x00w\x00"
    );

    pattern_true!(
        r#""foobar"
            base64wide("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
            base64("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")"#,
        b"X\x00k\x007\x00t\x00W\x00k\x00D\x00w\x00"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "mississippi" base64
            condition:
                $a at 6 and !a == 14
        }
        "#,
        // base64("the mississippi river")
        b"dGhlIG1pc3Npc3NpcHBpIHJpdmVy"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "mississippi" base64
            condition:
                $a at 7 and !a == 14
        }
        "#,
        // base64(" the mississippi river")
        b"IHRoZSBtaXNzaXNzaXBwaSByaXZlcg"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "mississippi" base64
            condition:
                $a at 8 and !a == 14
        }
        "#,
        // base64("  the mississippi river")
        b"ICB0aGUgbWlzc2lzc2lwcGkgcml2ZXI"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "mississipp" base64
            condition:
                $a at 6 and !a == 12
        }
        "#,
        // base64("the mississippi river")
        b"dGhlIG1pc3Npc3NpcHBpIHJpdmVy"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "mississipp" base64
            condition:
                $a at 7 and !a == 13
        }
        "#,
        // base64(" the mississippi river")
        b"IHRoZSBtaXNzaXNzaXBwaSByaXZlcg"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "mississipp" base64
            condition:
                $a at 8 and !a == 13
        }
        "#,
        // base64("  the mississippi river")
        b"ICB0aGUgbWlzc2lzc2lwcGkgcml2ZXI"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "mississip" base64
            condition:
                $a at 6 and !a == 11
        }
        "#,
        // base64("  the mississippi river")
        b"dGhlIG1pc3Npc3NpcHBpIHJpdmVy"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "mississip" base64
            condition:
                $a at 7 and !a == 11
        }
        "#,
        // base64(" the mississippi river")
        b"IHRoZSBtaXNzaXNzaXBwaSByaXZlcg"
    );

    rule_true!(
        r#"
        rule test {
            strings:
                $a = "mississip" base64
            condition:
                $a at 8 and !a == 12
        }
        "#,
        // base64("  the mississippi river")
        b"ICB0aGUgbWlzc2lzc2lwcGkgcml2ZXI"
    );
}

#[test]
fn filesize() {
    let rules = crate::compile(
        r#"
        rule filesize_0 {
          condition:
            filesize == 0
        }
        rule filesize_1 {
          condition:
            filesize == 1
        }
        rule filesize_2 {
          condition:
            filesize == 2
        }
        "#,
    )
    .unwrap();

    let mut scanner = crate::scanner::Scanner::new(&rules);

    assert_eq!(
        scanner
            .scan(b"")
            .expect("scan should not fail")
            .matching_rules()
            .len(),
        1
    );
    assert_eq!(
        scanner
            .scan(b"a")
            .expect("scan should not fail")
            .matching_rules()
            .len(),
        1
    );
    assert_eq!(
        scanner
            .scan(b"ab")
            .expect("scan should not fail")
            .matching_rules()
            .len(),
        1
    );
}

#[test]
fn filesize_bounds() {
    let rules = crate::compile(
        r#"
        rule test_1 {
          strings:
            $a = /foo.*bar/
          condition:
            $a and filesize > 1000
        }
        rule test_2 {
          strings:
            $a = /foo.*bar/
          condition:
            $a
        }
        "#,
    )
    .unwrap();

    let mut scanner = crate::scanner::Scanner::new(&rules);

    assert_eq!(
        scanner
            .scan(b"foobar")
            .expect("scan should not fail")
            .matching_rules()
            .len(),
        1 // test_2 matches, but test_1 do not.
    );

    // Compare filesize with float.
    let rules = crate::compile(
        r#"
        rule test_1 {
          strings:
            $a = /foo.*bar/
          condition:
            $a and filesize > 6.1
        }
        rule test_2 {
          strings:
            $a = /foo.*bar/
          condition:
            $a
        }
        "#,
    )
    .unwrap();

    let mut scanner = crate::scanner::Scanner::new(&rules);

    assert_eq!(
        scanner
            .scan(b"foobar")
            .expect("scan should not fail")
            .matching_rules()
            .len(),
        1 // test_2 matches, but test_1 do not.
    );

    let rules = crate::compile(
        r#"
        rule test {
          strings:
            $a = /foo.*bar/
          condition:
            $a and filesize == 6
        }
        "#,
    )
    .unwrap();

    let mut scanner = crate::scanner::Scanner::new(&rules);

    assert_eq!(
        scanner
            .scan(b"foobar")
            .expect("scan should not fail")
            .matching_rules()
            .len(),
        1
    );

    // Test case for https://github.com/VirusTotal/yara-x/issues/481
    crate::compile(
        r#"
        rule test_1 {
          strings:
            $a = "foobar"
            $b = /.*/
          condition:
            $a and $b and filesize >= 10
        }
        rule test_2 {
          strings:
            $a = "foobar"
          condition:
            $a and filesize <= 10
        }
        "#,
    )
    .expect_err("should fail");

    crate::compile(
        r#"
        rule test_1 {
          condition:
            filesize > 100.3
        }
        "#,
    )
    .unwrap();
}

#[test]
fn header_constraints() {
    let rules = crate::compile(
        r#"
        rule test_1 {
          strings:
            $a = /foo.*bar/
          condition:
            uint16(0) == 0x5a4d and $a
        }
        rule test_2 {
          strings:
            $a = /foo.*bar/
          condition:
            $a
        }
        "#,
    )
    .unwrap();

    let mut scanner = crate::scanner::Scanner::new(&rules);

    assert_eq!(
        scanner
            .scan(b"foobar")
            .expect("scan should not fail")
            .matching_rules()
            .len(),
        1 // test_2 matches, but test_1 do not.
    );

    let rules = crate::compile(
        r#"
        rule test {
          strings:
            $a = /foo.*bar/
          condition:
            $a and filesize == 6
        }
        "#,
    )
    .unwrap();

    let mut scanner = crate::scanner::Scanner::new(&rules);

    assert_eq!(
        scanner
            .scan(b"foobar")
            .expect("scan should not fail")
            .matching_rules()
            .len(),
        1
    );

    crate::compile(
        r#"
        rule test_1 {
          strings:
            $a = "foo"
            $b = /a*/
          condition:
            uint16(0) == 0x5a4d and $a and $b
        }
        rule test_2 {
          strings:
            $c = "bar"
          condition:
            uint16(0) == 0x5a4d and $c
        }
        "#,
    )
    .expect_err("should fail");
}

#[test]
fn for_of() {
    rule_true!(
        r#"
        rule test {
          strings:
            $a = "foo"
            $b = "bar"
          condition:
            for none of ($a, $b) : ($)
        }
        "#,
        &[]
    );

    rule_true!(
        r#"
        rule test {
          strings:
            $a = "foo"
            $b = "bar"
          condition:
            for all of them : ($)
        }
        "#,
        b"foobar"
    );

    rule_true!(
        r#"
        rule test {
          strings:
            $a = "foo"
            $b = "bar"
          condition:
            for 1 of them : ( # == 2 )
        }
        "#,
        b"foobarbar"
    );

    rule_true!(
        r#"
        rule test {
          strings:
            $a = "foo"
            $b = "bar"
          condition:
            for 1 of them : ( @ > 0 )
        }
        "#,
        b"foobarbar"
    );
}

/// Returns `len` bytes of 0x01 with each `(offset, bytes)` written into them.
fn data_with_patterns(len: usize, plants: &[(usize, &[u8])]) -> Vec<u8> {
    let mut data = vec![1_u8; len];
    for (offset, bytes) in plants {
        data[*offset..*offset + bytes.len()].copy_from_slice(bytes);
    }
    data
}

#[test]
fn of_within() {
    let three = |condition: &str| -> &'static str {
        let rule = format!(
            r#"rule test {{
                 strings:
                   $a = "foo"
                   $b = "bar"
                   $c = "baz"
                 condition:
                   {condition}
               }}"#
        );
        // Leaked on purpose: the test macros take a `&str`.
        Box::leak(rule.into_boxed_str())
    };

    // Starting offsets: foo 0, bar 50, baz 90.
    let close =
        data_with_patterns(10_000, &[(0, b"foo"), (50, b"bar"), (90, b"baz")]);

    // The distance is between starting offsets, and it's inclusive.
    rule_true!(three("all of them within 90"), &close);
    rule_false!(three("all of them within 89"), &close);
    rule_true!(three("all of them within 1KB"), &close);
    rule_true!(three("2 of them within 40"), &close);
    rule_false!(three("2 of them within 39"), &close);
    rule_true!(three("2 of ($a, $c) within 90 and $b"), &close);
    rule_false!(three("2 of ($a, $c) within 89 and $b"), &close);
    rule_true!(three("66% of them within 40"), &close);
    rule_false!(three("66% of them within 39"), &close);
    rule_true!(three("all of them within 45 + 45"), &close);
    // As documented for `of`, zero means that none of the patterns match.
    rule_false!(three("0 of them within 0"), &close);
    rule_true!(three("0 of them within 0"), &[]);

    // Patterns far from each other.
    let far = data_with_patterns(
        10_000,
        &[(0, b"foo"), (5000, b"bar"), (9000, b"baz")],
    );

    rule_false!(three("2 of them within 3999"), &far);
    rule_true!(three("2 of them within 4000"), &far);
    rule_false!(three("all of them within 8999"), &far);
    rule_true!(three("all of them"), &far);

    // Patterns with several matches: the group can be made of any of them.
    let many = data_with_patterns(
        10_000,
        &[
            (0, b"foo"),
            (3000, b"bar"),
            (5000, b"foo"),
            (5010, b"bar"),
            (5020, b"baz"),
            (7000, b"baz"),
        ],
    );

    rule_true!(three("all of them within 20"), &many);
    rule_false!(three("all of them within 19"), &many);

    // Several matches of the same pattern close to each other count as one.
    let repeated = data_with_patterns(
        10_000,
        &[
            (0, b"foo"),
            (10, b"foo"),
            (20, b"foo"),
            (5000, b"bar"),
            (9000, b"baz"),
        ],
    );

    rule_false!(three("2 of them within 100"), &repeated);
    rule_true!(three("2 of them within 5000"), &repeated);

    // `any` and `none` behave as without `within`.
    rule_true!(three("any of them within 0"), &far);
    rule_false!(three("none of them within 0"), &far);
    rule_true!(three("none of them within 0"), &[]);
    rule_false!(three("2 of them within 1000"), &[]);

    // Two identical patterns share the same pattern ID, but each one counts.
    rule_true!(
        r#"rule test {
             strings:
               $a = "foo"
               $b = "foo"
             condition:
               all of them within 0
           }"#,
        b"xxfooxx"
    );

    // The quantifier and the distance can be computed at runtime. Negative
    // values can't be satisfied.
    let mut runtime = close.clone();
    runtime[9999] = 2;
    rule_true!(three("uint8(9999) of them within 40"), &runtime);
    rule_true!(three("all of them within uint8(9999) * 45"), &runtime);
    runtime[9999] = 0xff;
    rule_false!(three("int8(9999) of them within 1000"), &runtime);
    rule_false!(three("all of them within int8(9999)"), &runtime);
}

#[test]
fn of_within_fast_scan() {
    // In fast scan mode a pattern used only in `all of them` would stop at
    // its first match. With `within` all the matches are needed: the group
    // here is made of the second "foo" and "bar".
    let rules = crate::compile(
        r#"rule test {
             strings:
               $a = "foo"
               $b = "bar"
             condition:
               all of them within 20
           }"#,
    )
    .unwrap();

    let data = data_with_patterns(
        10_000,
        &[(0, b"foo"), (5000, b"foo"), (5010, b"bar")],
    );

    let mut scanner = crate::Scanner::new(&rules);
    scanner.fast_scan(true);
    assert_eq!(scanner.scan(&data).unwrap().matching_rules().len(), 1);
}

#[test]
fn of_zero_quantifier() {
    // A quantifier of zero means that none of the items match, like `none`,
    // whatever the form of the `of` expression. This is how YARA behaves
    // since 4.3.0.
    let rule = |condition: &str| {
        format!(
            r#"rule test {{
                 strings:
                   $a = "foo"
                   $b = "bar"
                   $c = "baz"
                 condition:
                   {condition}
               }}"#
        )
    };

    for condition in [
        // Contiguous pattern IDs, evaluated with a single function call.
        "0 of them",
        "0 of ($a, $b) and #c >= 0",
        // Non-contiguous pattern IDs, evaluated with a loop.
        "0 of ($a, $c) and #b >= 0",
        "0 of them in (0..100)",
        "0 of them at 2",
        "0% of them",
        "for 0 of them : ( # > 0 )",
        // Quantifiers computed at runtime.
        "uint8(0) of them",
        "uint8(0) of ($a, $c) and #b >= 0",
    ] {
        let src = rule(condition);
        // Data where "foo" matches.
        rule_false!(src.as_str(), b"\x00xfooxx");
        // Data where nothing matches.
        rule_true!(src.as_str(), b"\x00nothing");
    }

    condition_false!("0 of (true, false)");
    condition_true!("0 of (false, false)");
    condition_false!("for 0 i in (1..3) : ( i > 0 )");
    condition_true!("for 0 i in (1..3) : ( i > 5 )");
}

#[test]
fn lazy_pattern_search() {
    // The search for patterns is triggered by the first expression that needs
    // it. In all these conditions the first one that mentions `$a` may not be
    // evaluated, and the search must be triggered by some other.
    for condition in [
        // Undefined value before the first use of `$a`.
        "uint8(filesize) == #a or $a",
        "not defined (uint8(filesize) + #a) and $a",
        "(with x = uint8(filesize) : (x == #a)) or $a",
        "(for uint8(filesize) i in (1..2) : ($a)) or $a",
        "(for any i in (uint8(filesize)..#a) : (true)) or $a",
        "(for any i in (#a..uint8(filesize)) : (true)) or $a",
        // Loops with zero iterations.
        "(for any i in (filesize..1) : ($a)) or $a",
        "(for any i in (filesize..1) : (i == #a)) or #a == 1",
        // `#a` and `@a` are evaluated in the last iteration only.
        "for all i in (0, #a) : ($a)",
        "for all i in (0, 1, @a) : (#a == 1)",
        "not for any i in (0, #a) : (#a == 0)",
        // `of` expression tuples that short-circuit before evaluating `$a`.
        "(all of (false, $a)) or $a",
        "(any of (true, $a)) and $a",
    ] {
        rule_true!(
            format!(
                r#"rule test {{
                    strings: $a = "foo"
                    condition: {condition}
                }}"#
            )
            .as_str(),
            b"foobar"
        );
    }
}

#[test]
fn of_with_undefined_anchor() {
    // `uint8(filesize)` is undefined, and therefore the whole `of` statement
    // is undefined, no matter the quantifier.
    for expr in [
        "any of them at uint8(filesize)",
        "all of them at uint8(filesize)",
        "none of them at uint8(filesize)",
        "1 of them at uint8(filesize)",
        "any of them in (0..uint8(filesize))",
        "none of them in (0..uint8(filesize))",
        "none of them in (uint8(filesize)..filesize)",
    ] {
        for condition in [
            expr.to_string(),
            format!("not {expr}"),
            format!("defined ({expr})"),
        ] {
            rule_false!(
                format!(
                    r#"
                    rule test {{
                      strings:
                        $a = "foo"
                        $b = "bar"
                      condition:
                        {condition}
                    }}
                    "#
                )
                .as_str(),
                b"foobar"
            );
        }
    }

    // The anchor is not constant, but it's defined.
    for condition in [
        "any of them at filesize - 3",
        "none of them at filesize - 1",
        "none of them in (1..filesize - 4)",
        "any of them in (filesize - 3..10)",
        "any of them in (filesize - 6..filesize - 3)",
        "(filesize - 5) of them at filesize - 3",
        "(filesize - 5) of them in (filesize - 6..filesize - 3)",
        "not none of them at filesize - 3",
        "for any i in (0..2) : (any of them in (i..filesize - 3))",
    ] {
        rule_true!(
            format!(
                r#"
                rule test {{
                  strings:
                    $a = "foo"
                    $b = "bar"
                  condition:
                    {condition}
                }}
                "#
            )
            .as_str(),
            b"foobar"
        );
    }

    // Verify `of` with a non-constant anchor works when loop hoisting shifts
    // variable indices inside `OfPatternSet`.
    let mut compiler = crate::Compiler::new();
    compiler.condition_optimization(true);
    compiler
        .add_source(
            r#"
            rule test {
              strings:
                $a = "foo"
                $b = "bar"
              condition:
                for any i in (0..2) : (any of them in (i..filesize - 3))
            }
            "#,
        )
        .unwrap();
    let rules = compiler.build();
    let mut scanner = crate::Scanner::new(&rules);
    let results = scanner.scan(b"foobar").unwrap();
    assert_eq!(results.matching_rules().len(), 1);
}

#[test]
fn of() {
    condition_true!(r#"any of (false, true)"#);
    condition_true!(r#"all of (true, true)"#);
    condition_true!(r#"none of (false, false)"#);
    condition_false!(r#"any of (false, false)"#);
    condition_false!(r#"all of (false, true)"#);

    condition_true!(r#"none of (1 == 0, 2 == 0)"#);
    condition_true!(r#"all of (1 == 1, 2 == 2)"#);

    // `uint8(filesize)` is undefined. An undefined item counts as false, no
    // matter its position in the tuple.
    condition_true!("any of (uint8(filesize) == 0, true)");
    condition_true!("any of (true, uint8(filesize) == 0)");
    condition_true!("2 of (uint8(filesize) == 0, true, true)");
    condition_true!("50% of (uint8(filesize) == 0, true)");
    condition_true!("none of (uint8(filesize) == 0, false)");
    condition_false!("any of (uint8(filesize) == 0, false)");
    condition_false!("all of (uint8(filesize) == 0, true)");
    condition_false!("none of (uint8(filesize) == 0, true)");

    condition_true!(
        r#"
        all of (
            all of (true, true),
            none of (false, false),
            any of (false, true)
        )
        "#
    );

    rule_true!(
        r#"
        rule test {
          strings:
            $a1 = "foo"
            $a2 = "bar"
            $b1 = "baz"
          condition:
            none of ($a*, $b1)
        }
        "#,
        &[]
    );

    rule_true!(
        r#"
        rule test {
          strings:
            $a1 = "foo"
            $a2 = "bar"
            $b1 = "baz"
          condition:
            none of them
        }
        "#,
        &[]
    );

    rule_true!(
        r#"
        rule test {
          strings:
            $a1 = "foo"
            $a2 = "bar"
          condition:
            0 of them
        }
        "#,
        &[]
    );

    rule_true!(
        r#"
        rule test {
          strings:
            $a1 = "foo"
            $a2 = "bar"
            $b1 = "baz"
          condition:
            all of ($a*, $b*)
        }
        "#,
        b"foobarbaz"
    );

    rule_true!(
        r#"
        rule test {
          strings:
            $ = "foo"
            $ = "bar"
            $ = "baz"
          condition:
            all of them
        }
        "#,
        b"foobarbaz"
    );

    rule_false!(
        r#"
        rule test {
          strings:
            $a1 = "foo"
            $a2 = "bar"
            $b1 = "baz"
          condition:
            all of them
        }
        "#,
        b"foobar"
    );

    rule_false!(
        r#"
        rule test {
          strings:
            $ = "foo"
            $ = "bar"
            $ = "baz"
          condition:
            all of them
        }
        "#,
        b"barbaz"
    );

    rule_false!(
        r#"
        rule test {
          strings:
            $ = "foo"
            $ = "bar"
            $ = "baz"
          condition:
            2 of them
        }
        "#,
        b"bar"
    );

    rule_false!(
        r#"
        rule test {
          strings:
            $ = "foo"
            $ = "bar"
            $ = "baz"
          condition:
            100% of them
        }
        "#,
        b"barbaz"
    );

    rule_true!(
        r#"
        rule test {
          strings:
            $ = "foo"
            $ = "bar"
            $ = "baz"
          condition:
            any of them in (3..3)
        }
        "#,
        b"barbaz"
    );

    rule_true!(
        r#"
        rule test {
          strings:
            $ = "foo"
            $ = "bar"
            $ = "baz"
          condition:
            any of them at 3
        }
        "#,
        b"barbaz"
    );

    rule_true!(
        r#"
        rule test_1 {
          strings:
            $ = "foo"
            $ = "bar"
            $ = "baz"
          condition:
            all of them
        }

        rule test_2 {
          strings:
            $ = "foo" // re-use pattern from first rule
            $ = "qux"
          condition:
            any of them
        }
        "#,
        b"foo"
    );

    rule_false!(
        r#"
        rule test_1 {
          strings:
            $ = "foo"
            $ = "bar"
            $ = "baz"
          condition:
            all of them
        }

        rule test_2 {
          strings:
            $ = "foo" // re-use pattern from first rule
            $ = "qux"
          condition:
            all of them
        }
        "#,
        b"barbaz"
    );

    rule_true!(
        r#"
        rule test {
          strings:
            $ = "foo"
          condition:
            1 of them
        }
        "#,
        b"foo"
    );

    // Pattern `$a` used in `any of ($a) at 0` and also unanchored (`or $a`).
    // `$a` must be made non-anchorable (anchor removed) and match at
    // offset > 0.
    rule_true!(
        r#"
        rule test {
          strings:
            $a = "bar"
          condition:
            any of ($a) at 0 or $a
        }
        "#,
        b"foobar"
    );

    // Pattern `$a` used in `1 of ($a) at 0` and also in `#a > 0`.
    // The match count usage `#a` must remove the anchor from `$a`.
    rule_true!(
        r#"
        rule test {
          strings:
            $a = "bar"
          condition:
            1 of ($a) at 0 or #a > 0
        }
        "#,
        b"foobar"
    );

    // Pattern `$a` anchored at offset 0 via `any of ($a) at 0`, and anchored
    // at offset 3 via `$a at 3`. Anchoring to different offsets makes `$a`
    // non-anchorable, allowing it to match at offset 3.
    rule_true!(
        r#"
        rule test {
          strings:
            $a = "bar"
          condition:
            any of ($a) at 0 or $a at 3
        }
        "#,
        b"foobar"
    );
}

#[test]
fn rule_reuse_1() {
    let rules = crate::compile(
        r#"
        rule rule_1 {
          condition:
            true
        }
        rule rule_2 {
          condition:
            rule_1
        }
        rule rule_3 {
          condition:
            rule_2
        }
        rule rule_4 {
          condition:
            rule_3
        }
        rule rule_5 {
          condition:
            rule_4
        }
        rule rule_6 {
          condition:
            rule_5
        }
        rule rule_7 {
          condition:
            rule_6
        }
        rule rule_8 {
          condition:
            rule_7
        }
        rule rule_9 {
          condition:
            rule_8
        }
        "#,
    )
    .unwrap();

    let mut scanner = crate::scanner::Scanner::new(&rules);

    assert_eq!(
        scanner
            .scan(&[])
            .expect("scan should not fail")
            .matching_rules()
            .len(),
        9
    );
}

#[test]
fn duplicate_pattern() {
    rule_true!(
        r#"rule test {
            strings:
                $a = "foo"
                $b = "foo"
            condition:
                $a and $b
        }"#,
        b"foo"
    );
}

#[test]
fn rule_reuse_2() {
    let rules = crate::compile(
        r#"
        rule rule_1 {
          condition:
            true
        }
        rule rule_2 {
          condition:
            false
        }
        rule rule_3 {
          condition:
            rule_1 and not rule_2
        }
        "#,
    )
    .unwrap();

    let mut scanner = crate::scanner::Scanner::new(&rules);

    assert_eq!(
        scanner
            .scan(&[])
            .expect("scan should not fail")
            .matching_rules()
            .len(),
        2
    );
}

#[test]
fn eight_rules() {
    let rules = crate::compile(
        r#"
        rule rule_1 {
          strings:
            $a = "foo"
          condition:
            $a
        }
        rule rule_2 {
          condition:
            false
        }
        rule rule_3 {
          condition:
            true
        }
        rule rule_4 {
          condition:
            false
        }
        rule rule_5 {
          condition:
            true
        }
        rule rule_6 {
          condition:
            false
        }
        rule rule_7 {
          condition:
            true
        }
        rule rule_8 {
          condition:
            false
        }
        "#,
    )
    .unwrap();

    let mut scanner = crate::scanner::Scanner::new(&rules);

    assert_eq!(
        scanner
            .scan(b"foo")
            .expect("scan should not fail")
            .matching_rules()
            .len(),
        4
    );
}

#[test]
fn defined_1() {
    condition_true!(r#"defined 1"#);
    condition_true!(r#"defined 1.0"#);
    condition_true!(r#"defined false"#);
    condition_true!(r#"defined "foo""#);
    condition_false!(r#"defined 1 and false"#);
    condition_true!(r#"defined (true and false)"#);
    condition_false!(r#"defined true and false"#);
}

#[test]
#[cfg(feature = "test_proto2-module")]
fn defined_2() {
    condition_false!(r#"defined test_proto2.undef_i64()"#);
    condition_true!(r#"not defined test_proto2.undef_i64()"#);
    condition_true!(
        r#"defined (for any x in (0..10) : (test_proto2.undef_i64() == 0))"#
    );
}

#[test]
#[cfg(feature = "test_proto3-module")]
fn defined_3() {
    // In modules defined with a proto3 there's no such thing as undefined
    // fields. If the field was not explicitly set to some value, it will
    // have the default value for the type.
    condition_true!(r#"defined test_proto3.int64_undef"#);
    condition_false!(r#"not defined test_proto3.int64_undef"#);
    condition_true!(r#"test_proto3.int64_undef == 0"#);
    condition_true!(r#"test_proto3.fixed64_undef == 0.0"#);
    condition_false!(r#"test_proto3.bool_undef"#);
    condition_true!(r#"not test_proto3.bool_undef"#);
    condition_true!(r#"test_proto3.string_undef == """#);
}

#[test]
#[cfg(feature = "test_proto3-module")]
fn proto3_integers() {
    // Like in proto2 modules, fields of type uint32 are promoted to signed
    // integers (their values are in the range [0, u32::MAX]), while fields of
    // type uint64 are unsigned integers.
    condition_true!(r#"test_proto3.uint32_one - 2 == -1"#);
    condition_true!(r#"test_proto3.uint64_one - 2 == 0xFFFFFFFFFFFFFFFF"#);

    // Dividing an unsigned integer by a promoted `uint32` field produces an
    // unsigned result, like with any other signed integer.
    condition_true!(
        r#"(test_proto3.uint64_zero - 1) \ test_proto3.uint32_one == 0xFFFFFFFFFFFFFFFF"#
    );
}

#[test]
#[cfg(feature = "test_proto2-module")]
fn short_circuit() {
    rule_true!(
        r#"
        import "test_proto2"
        rule test {
            strings:
                $a = "foo"
                $b = "bar"
            condition:
                (test_proto2.int32_zero == 0 and $a) and $b
        }
        "#,
        b"foobar"
    );

    rule_true!(
        r#"
        import "test_proto2"
        rule test {
            strings:
                $a = "foo"
                $b = "bar"
            condition:
                (test_proto2.int32_zero == 1 and $a) or $b
        }
        "#,
        b"foobar"
    );

    rule_true!(
        r#"
        import "test_proto2"
        rule test {
            strings:
                $a = "foo"
                $b = "bar"
            condition:
                (test_proto2.int32_zero == 0 or $a) and $b
        }
        "#,
        b"foobar"
    );

    rule_true!(
        r#"
        import "test_proto2"
        rule test {
            strings:
                $a = "foo"
                $b = "bar"
            condition:
                (test_proto2.int32_zero == 1 or $a) and $b
        }
        "#,
        b"foobar"
    );
}

#[test]
fn header_constraints_optimization() {
    // ELF magic check.
    rule_true!(
        r#"
        rule test {
            strings:
                $a = /EL(F|G)/
            condition:
                uint32(0) == 0x464c457f and $a
        }
        "#,
        b"\x7fELF\0\0\0\0"
    );

    rule_false!(
        r#"
        rule test {
            strings:
                $a = /EL(F|G)/
            condition:
                uint32(0) == 0x464c457f and $a
        }
        "#,
        b"\0\0\0\0ELF"
    );

    // PE magic check.
    rule_true!(
        r#"
        rule test {
            strings:
                $a = /P(E|F)/
            condition:
                uint16(0) == 0x5a4d and $a
        }
        "#,
        b"MZ\0\0PE"
    );

    rule_false!(
        r#"
        rule test {
            strings:
                $a = /P(E|F)/
            condition:
                uint16(0) == 0x5a4d and $a
        }
        "#,
        b"\0\0MZPE"
    );

    // Pattern at 0 check.
    rule_true!(
        r#"
        rule test {
            strings:
                $a = /M(Z|A)/
            condition:
                $a at 0
        }
        "#,
        b"MZ"
    );

    rule_false!(
        r#"
        rule test {
            strings:
                $a = /M(Z|A)/
            condition:
                $a at 0
        }
        "#,
        b"\0MZ"
    );

    // Multiple constraints combined.
    rule_true!(
        r#"
        rule test {
            strings:
                $a = /EL(F|G)/
            condition:
                uint32(0) == 0x464c457f and uint16(4) == 0x0102 and $a
        }
        "#,
        b"\x7fELF\x02\x01"
    );

    rule_false!(
        r#"
        rule test {
            strings:
                $a = /EL(F|G)/
            condition:
                uint32(0) == 0x464c457f and uint16(4) == 0x0102 and $a
        }
        "#,
        b"\x7fELF\x99\x99"
    );

    // Deduplication test: A pattern used in both a constrained and an unconstrained rule.
    // When the header does not match, only the unconstrained rule should match (exactly 1 rule).
    rule_true!(
        r#"
        rule constrained {
            strings:
                $a = /foo|bar/
            condition:
                uint32(0) == 0x464c457f and $a
        }
        rule unconstrained {
            strings:
                $a = /foo|bar/
            condition:
                $a
        }
        "#,
        b"\0\0\0\0foo"
    );

    // When the header matches, both rules should match (exactly 2 rules).
    test_rule!(
        r#"
        rule constrained {
            strings:
                $a = /foo|bar/
            condition:
                uint32(0) == 0x464c457f and $a
        }
        rule unconstrained {
            strings:
                $a = /foo|bar/
            condition:
                $a
        }
        "#,
        b"\x7fELFfoo",
        2
    );

    // Non-contiguous offsets for uint8.
    rule_true!(
        r#"
        rule constrained {
            strings:
                $a = /M(Z|A)/
            condition:
                uint8(0) == 0x00 and uint8(2) == 0x5a and $a
        }
        "#,
        b"\0MZ"
    );

    // Patterns whose on-disk bytes differ from their literal text (because of
    // the `nocase` or `wide`) must not derive a header constraint from the
    // literal text. Otherwise, `$a at 0` would wrongly require the file to
    // start with the plaintext bytes and the pattern would be pruned even
    // though it matches at offset 0.

    // `nocase`: data has a different case than the literal.
    rule_true!(
        r#"
        rule test {
            strings:
                $a = /HELLO|WORLD/ nocase
            condition:
                $a at 0
        }
        "#,
        b"hello"
    );

    // A regexp that reduces to a literal, with the `wide` modifier. For regexps
    // the `wide` transformation is applied when lowering to sub-patterns, so it
    // is not visible in the HIR and `as_literal_bytes()` returns the non-wide
    // bytes. The header constraint must still not be derived from them.
    rule_true!(
        r#"
        rule test {
            strings:
                $a = /Hello|World/ wide
            condition:
                $a at 0
        }
        "#,
        b"H\0e\0l\0l\0o\0"
    );

    // Pattern sets anchored at an offset (e.g. `any of ($a) at 0`) anchor their
    // constituent patterns to offset 0, but if a pattern is also used unanchored,
    // its anchor must be removed.
    rule_true!(
        r#"
        rule test {
            strings:
                $a = /Hello|World/
            condition:
                any of ($a) at 0 and $a
        }
        "#,
        b"Hello"
    );

    // Regression test for https://github.com/VirusTotal/yara-x/issues/771
    // A literal pattern used in both a constrained rule and an unconstrained
    // rule must not inherit the header constraint when deduplicated.
    rule_false!(
        r#"
        rule trigger {
            strings:
                $s1 = "testtest" wide ascii
            condition:
                uint16(0) == 0x5a4d and $s1
        }
        rule bug {
            strings:
                $xor = "testtest" xor ascii wide
                $plain = "testtest" ascii wide
            condition:
                $xor and not $plain
        }
        "#,
        b"testtest\nudruudru\n"
    );

    rule_true!(
        r#"
        rule trigger {
            strings:
                $s1 = "testtest" wide ascii
            condition:
                uint16(0) == 0x5a4d and $s1
        }
        rule bug {
            strings:
                $xor = "testtest" xor ascii wide
                $plain = "testtest" ascii wide
            condition:
                $xor and not $plain
        }
        "#,
        b"aksdfjlkasj\nudruudru\n"
    );
}

#[test]
fn cross_rule_constraints() {
    // 1. Header constraint propagated from referenced private rule.
    let rules = crate::compile(
        r#"
        private rule IsPE {
            condition:
                uint16(0) == 0x5A4D
        }
        rule Amadey {
            strings:
                $re = /foo|bar/
            condition:
                IsPE and any of them
        }
        "#,
    )
    .unwrap();

    // Verify header constraint is assigned to pattern.
    let constraints: Vec<_> = rules.header_constraints().collect();
    assert_eq!(constraints.len(), 1);
    assert_eq!(
        constraints[0].1,
        &crate::compiler::HeaderConstraint::Constrained(vec![0x4D, 0x5A])
    );

    // Matches with PE header
    let mut scanner = crate::Scanner::new(&rules);
    let results = scanner.scan(b"MZ\0\0foo").unwrap();
    assert_eq!(results.matching_rules().len(), 1);

    // Does not match with non-PE header (pattern is disabled)
    let results = scanner.scan(b"\0\0\0\0foo").unwrap();
    assert_eq!(results.matching_rules().len(), 0);

    // 2. Header constraint propagated from global rule without explicit reference.
    let rules = crate::compile(
        r#"
        global private rule IsPE {
            condition:
                uint16(0) == 0x5A4D
        }
        rule Amadey {
            strings:
                $re = /foo|bar/
            condition:
                any of them
        }
        "#,
    )
    .unwrap();

    let constraints: Vec<_> = rules.header_constraints().collect();
    assert_eq!(constraints.len(), 1);
    assert_eq!(
        constraints[0].1,
        &crate::compiler::HeaderConstraint::Constrained(vec![0x4D, 0x5A])
    );

    let mut scanner = crate::Scanner::new(&rules);
    let results = scanner.scan(b"MZ\0\0foo").unwrap();
    assert_eq!(results.matching_rules().len(), 1);
    let results = scanner.scan(b"\0\0\0\0foo").unwrap();
    assert_eq!(results.matching_rules().len(), 0);

    // 3. Filesize bounds propagated from referenced rule.
    let rules = crate::compile(
        r#"
        rule Small {
            condition:
                filesize < 100
        }
        rule Test {
            strings:
                $re = /foo|bar/
            condition:
                Small and $re
        }
        "#,
    )
    .unwrap();

    let bounds: Vec<_> = rules.filesize_bounds().collect();
    assert_eq!(bounds.len(), 1);
    assert_eq!(bounds[0].1, &crate::compiler::FilesizeBounds::from(..100));

    // 4. Filesize bounds propagated from global rule.
    let rules = crate::compile(
        r#"
        global rule Small {
            condition:
                filesize < 100
        }
        rule Test {
            strings:
                $re = /foo|bar/
            condition:
                $re
        }
        "#,
    )
    .unwrap();

    let bounds: Vec<_> = rules.filesize_bounds().collect();
    assert_eq!(bounds.len(), 1);
    assert_eq!(bounds[0].1, &crate::compiler::FilesizeBounds::from(..100));

    // 5. Chained rule references: A -> B -> C
    let rules = crate::compile(
        r#"
        rule A {
            condition:
                uint16(0) == 0x5A4D
        }
        rule B {
            condition:
                A and uint8(2) == 0x90
        }
        rule C {
            strings:
                $re = /foo|bar/
            condition:
                B and $re
        }
        "#,
    )
    .unwrap();

    let constraints: Vec<_> = rules.header_constraints().collect();
    assert_eq!(constraints.len(), 1);
    assert_eq!(
        constraints[0].1,
        &crate::compiler::HeaderConstraint::Constrained(vec![
            0x4D, 0x5A, 0x90
        ])
    );

    // 6. Contradictory header constraints (PE vs ELF)
    let rules = crate::compile(
        r#"
        private rule IsPE {
            condition:
                uint16(0) == 0x5A4D
        }
        private rule IsELF {
            condition:
                uint32(0) == 0x464c457f
        }
        rule Impossible {
            strings:
                $re = /foo|bar/
            condition:
                IsPE and IsELF and $re
        }
        "#,
    )
    .unwrap();

    let constraints: Vec<_> = rules.header_constraints().collect();
    assert_eq!(constraints.len(), 1);
    assert_eq!(
        constraints[0].1,
        &crate::compiler::HeaderConstraint::Unsatisfiable
    );

    let mut scanner = crate::Scanner::new(&rules);
    let results = scanner.scan(b"MZ\0\0foo").unwrap();
    assert_eq!(results.matching_rules().len(), 0);

    // 7. Multi-namespace isolation: global rule in ns1 does not affect ns2
    let mut compiler = crate::Compiler::new();
    compiler.new_namespace("ns1");
    compiler
        .add_source(
            r#"
            global rule IsPE {
                condition:
                    uint16(0) == 0x5A4D
            }
            rule Rule1 {
                strings:
                    $re1 = /foo1/
                condition:
                    $re1
            }
            "#,
        )
        .unwrap();

    compiler.new_namespace("ns2");
    compiler
        .add_source(
            r#"
            rule Rule2 {
                strings:
                    $re2 = /foo2/
                condition:
                    $re2
            }
            "#,
        )
        .unwrap();

    let rules = compiler.build();
    let constraints: std::collections::HashMap<_, _> =
        rules.header_constraints().collect();
    assert_eq!(constraints.len(), 1);
}

#[test]
fn pattern_atoms() {
    let rules = crate::compile(
        r#"
        rule rule1 {
            strings:
                $a = "ABCD"
                $b = { 01 02 03 04 }
                $c = /foobar/
            condition:
                any of them
        }
        rule rule2 {
            strings:
                $x = "WIDE" wide
                $y = "NOCASE" nocase
            condition:
                any of them
        }
        rule rule3 {
            condition:
                true
        }
        rule rule4 {
            strings:
                $anchored = "ANCHORED"
            condition:
                $anchored at 0
        }
        "#,
    )
    .unwrap();

    let mut rules_iter = rules.iter();

    // rule1
    let rule1 = rules_iter.next().unwrap();
    assert_eq!(rule1.identifier(), "rule1");
    let mut patterns = rule1.patterns();
    assert_eq!(patterns.len(), 3);

    let pattern = patterns.next().unwrap();
    assert_eq!(pattern.identifier(), "$a");
    let atoms: Vec<_> = pattern.atoms().collect();
    assert_eq!(atoms.len(), 1);
    assert_eq!(atoms[0].as_slice(), b"ABCD");
    assert_eq!(atoms[0].as_ref(), b"ABCD");
    assert_eq!(&*atoms[0], b"ABCD");

    let pattern = patterns.next().unwrap();
    assert_eq!(pattern.identifier(), "$b");
    let atoms: Vec<_> = pattern.atoms().collect();
    assert_eq!(atoms.len(), 1);
    assert_eq!(atoms[0].as_slice(), &[0x01, 0x02, 0x03, 0x04]);

    let pattern = patterns.next().unwrap();
    assert_eq!(pattern.identifier(), "$c");
    let atoms: Vec<_> = pattern.atoms().collect();
    assert_eq!(atoms.len(), 1);
    assert_eq!(atoms[0].as_slice(), b"obar");

    // rule2
    let rule2 = rules_iter.next().unwrap();
    assert_eq!(rule2.identifier(), "rule2");
    let mut patterns = rule2.patterns();

    let pattern = patterns.next().unwrap();
    assert_eq!(pattern.identifier(), "$x");
    let atoms: Vec<_> = pattern.atoms().collect();
    assert_eq!(atoms.len(), 1);
    assert_eq!(atoms[0].as_slice(), b"W\0I\0");

    let pattern = patterns.next().unwrap();
    assert_eq!(pattern.identifier(), "$y");
    let atoms = pattern.atoms();
    assert!(atoms.len() > 1);
    // ExactSizeIterator check
    assert_eq!(atoms.len(), pattern.atoms().collect::<Vec<_>>().len());
    // DoubleEndedIterator check
    let rev_atoms: Vec<_> = pattern.atoms().rev().collect();
    let mut fwd_atoms: Vec<_> = pattern.atoms().collect();
    fwd_atoms.reverse();
    assert_eq!(rev_atoms, fwd_atoms);

    // rule3 (no patterns)
    let rule3 = rules_iter.next().unwrap();
    assert_eq!(rule3.identifier(), "rule3");
    assert_eq!(rule3.patterns().len(), 0);

    // rule4 (anchored pattern has no atoms in Aho-Corasick)
    let rule4 = rules_iter.next().unwrap();
    assert_eq!(rule4.identifier(), "rule4");
    let mut patterns = rule4.patterns();
    let pattern = patterns.next().unwrap();
    assert_eq!(pattern.identifier(), "$anchored");
    assert_eq!(pattern.atoms().len(), 0);
    assert!(pattern.atoms().next().is_none());
}

#[test]
fn header_constraints_int64() {
    let rules = crate::compile(
        r#"
        rule test_le {
            strings:
                $a = /foo.*x/
            condition:
                int64(0) == -2 and $a
        }
        rule test_be {
            strings:
                $b = /bar.*y/
            condition:
                int64be(0) == 0x0102030405060708 and $b
        }
        "#,
    )
    .unwrap();

    let constraints: Vec<_> = rules.header_constraints().collect();
    assert_eq!(constraints.len(), 2);
    assert!(constraints.iter().any(|(_, c)| {
        *c == &crate::compiler::HeaderConstraint::Constrained(vec![
            0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ])
    }));
    assert!(constraints.iter().any(|(_, c)| {
        *c == &crate::compiler::HeaderConstraint::Constrained(vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        ])
    }));

    let mut scanner = crate::Scanner::new(&rules);
    let results =
        scanner.scan(b"\xFE\xFF\xFF\xFF\xFF\xFF\xFF\xFFfoox").unwrap();
    assert_eq!(results.matching_rules().len(), 1);

    let results =
        scanner.scan(b"\x01\x02\x03\x04\x05\x06\x07\x08bary").unwrap();
    assert_eq!(results.matching_rules().len(), 1);

    let results = scanner.scan(b"\0\0\0\0\0\0\0\0\0\0foox bary").unwrap();
    assert_eq!(results.matching_rules().len(), 0);
}

#[test]
fn header_constraints_uint64() {
    let rules = crate::compile(
        r#"
        rule test_le {
            strings:
                $a = /foo.*x/
            condition:
                uint64(0) == 0xFFFFFFFFFFFFFFFE and $a
        }
        rule test_be {
            strings:
                $b = /bar.*y/
            condition:
                uint64be(0) == 0x8000000000000001 and $b
        }
        "#,
    )
    .unwrap();

    let constraints: Vec<_> = rules.header_constraints().collect();
    assert_eq!(constraints.len(), 2);
    assert!(constraints.iter().any(|(_, c)| {
        *c == &crate::compiler::HeaderConstraint::Constrained(vec![
            0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ])
    }));
    assert!(constraints.iter().any(|(_, c)| {
        *c == &crate::compiler::HeaderConstraint::Constrained(vec![
            0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        ])
    }));

    let mut scanner = crate::Scanner::new(&rules);
    let results =
        scanner.scan(b"\xFE\xFF\xFF\xFF\xFF\xFF\xFF\xFFfoox").unwrap();
    assert_eq!(results.matching_rules().len(), 1);

    let results =
        scanner.scan(b"\x80\x00\x00\x00\x00\x00\x00\x01bary").unwrap();
    assert_eq!(results.matching_rules().len(), 1);

    let results = scanner.scan(b"\0\0\0\0\0\0\0\0\0\0foox bary").unwrap();
    assert_eq!(results.matching_rules().len(), 0);
}

mod within;
