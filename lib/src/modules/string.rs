use crate::mods::prelude::*;
use crate::modules::protos::string::*;

fn main(_ctx: &mut ModuleContext, _data: &[u8]) -> Result<String, ModuleError> {
    // Nothing to do, but we have to return our protobuf
    Ok(String::new())
}

/// Converts a string to an integer.
///
/// The base is determined by the string's prefix, as described in
/// [`parse_int`].
#[module_export]
fn to_int(ctx: &ScanContext, string: RuntimeString) -> Option<i64> {
    parse_int(string.to_str(ctx).ok()?, 0)
}

/// Converts a string to an integer in the given base.
#[module_export(name = "to_int")]
fn to_int_base(
    ctx: &ScanContext,
    string: RuntimeString,
    base: i64,
) -> Option<i64> {
    let base: u32 = base.try_into().ok()?;
    if base != 0 && !(2..=36).contains(&base) {
        return None;
    }
    parse_int(string.to_str(ctx).ok()?, base)
}

/// Parses an integer in the given base, optionally preceded by `+` or `-`.
///
/// If the base is 0, it is 16 when the number starts with "0x", 8 when it
/// starts with "0", and 10 in all other cases. The "0x" prefix is also
/// accepted when the base is 16. This is what YARA does, as it relies on the
/// `strtoll` function.
fn parse_int(string: &str, base: u32) -> Option<i64> {
    let (negative, number) = match string.strip_prefix('-') {
        Some(number) => (true, number),
        None => (false, string.strip_prefix('+').unwrap_or(string)),
    };

    let hex = number.strip_prefix("0x").or(number.strip_prefix("0X"));

    let (digits, base) = match (hex, base) {
        (Some(digits), 0 | 16) => (digits, 16),
        (None, 0) if number.starts_with('0') => (number, 8),
        (None, 0) => (number, 10),
        _ => (number, base),
    };

    // `from_str_radix` accepts a sign, but at this point it was already parsed.
    if digits.starts_with(['+', '-']) {
        return None;
    }

    let value = i128::from_str_radix(digits, base).ok()?;

    i64::try_from(if negative { -value } else { value }).ok()
}

/// Returns the length of the string.
#[module_export]
fn length(ctx: &ScanContext, string: RuntimeString) -> Option<i64> {
    Some(string.as_bstr(ctx).len().try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use crate::tests::rule_false;
    use crate::tests::rule_true;
    use crate::tests::test_rule;

    #[test]
    fn length() {
        rule_true!(
            r#"
            import "string"
            rule test { condition: string.length("AXsx00ERS") == 9 }"#,
            &[]
        );

        rule_false!(
            r#"
            import "string"
            rule test { condition: string.length("AXsx00ERS") > 9 }"#,
            &[]
        );

        rule_false!(
            r#"
            import "string"
            rule test { condition: string.length("AXsx00ERS") < 9 }"#,
            &[]
        );
    }

    #[test]
    fn to_int() {
        rule_true!(
            r#"
            import "string"
            rule test { condition: string.to_int("1234") == 1234 }"#,
            &[]
        );

        rule_true!(
            r#"
            import "string"
            rule test { condition: string.to_int("-10") == -10 }"#,
            &[]
        );

        rule_true!(
            r#"
            import "string"
            rule test { condition: string.to_int("A", 16) == 10 }"#,
            &[]
        );

        rule_true!(
            r#"
            import "string"
            rule test { condition: string.to_int("011", 8) == 9 }"#,
            &[]
        );

        rule_true!(
            r#"
            import "string"
            rule test { condition: string.to_int("-011", 8) == -9 }"#,
            &[]
        );

        rule_true!(
            r#"
            import "string"
            rule test { condition: string.to_int("-010") == -8 }"#,
            &[]
        );

        rule_true!(
            r#"
            import "string"
            rule test { condition: string.to_int("0x1F") == 31 }"#,
            &[]
        );

        rule_true!(
            r#"
            import "string"
            rule test { condition: string.to_int("-011", 0) == -9 }"#,
            &[]
        );

        rule_true!(
            r#"
            import "string"
            rule test { condition: string.to_int("0x1F", 16) == 31 }"#,
            &[]
        );

        rule_true!(
            r#"
            import "string"
            rule test { condition: string.to_int("0") == 0 }"#,
            &[]
        );

        rule_true!(
            r#"
            import "string"
            rule test { condition: string.to_int("-0x8000000000000000") == -9223372036854775808 }"#,
            &[]
        );

        rule_true!(
            r#"
            import "string"
            rule test { condition: not defined string.to_int("08") }"#,
            &[]
        );

        rule_true!(
            r#"
            import "string"
            rule test { condition: not defined string.to_int("0x-1") }"#,
            &[]
        );

        rule_true!(
            r#"
            import "string"
            rule test { condition: not defined string.to_int("0x8000000000000000") }"#,
            &[]
        );

        rule_true!(
            r#"
            import "string"
            rule test { condition: not defined string.to_int("1", 1) }"#,
            &[]
        );
    }
}

register_module!("string", String, main);
