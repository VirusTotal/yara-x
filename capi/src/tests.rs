use crate::compiler::{
    yrx_compiler_add_include_dir, yrx_compiler_add_source,
    yrx_compiler_add_source_with_origin, yrx_compiler_ban_module,
    yrx_compiler_build, yrx_compiler_create, yrx_compiler_define_global_bool,
    yrx_compiler_define_global_float, yrx_compiler_define_global_int,
    yrx_compiler_define_global_json, yrx_compiler_define_global_str,
    yrx_compiler_destroy, yrx_compiler_enable_feature,
    yrx_compiler_errors_json, yrx_compiler_ignore_module,
    yrx_compiler_max_warnings, yrx_compiler_new_namespace,
    yrx_compiler_warnings_json,
};
use crate::{
    YRX_BUFFER, YRX_FILE_EVENT, YRX_MATCH, YRX_METADATA, YRX_METADATA_TYPE,
    YRX_PATTERN, YRX_RESULT, YRX_RULE, yrx_buffer_destroy, yrx_compile,
    yrx_last_error, yrx_pattern_identifier, yrx_pattern_iter_matches,
    yrx_rule_identifier, yrx_rule_iter_metadata, yrx_rule_iter_patterns,
    yrx_rule_iter_tags, yrx_rule_namespace, yrx_rules_count,
    yrx_rules_deserialize, yrx_rules_destroy, yrx_rules_iter,
    yrx_rules_iter_imports, yrx_rules_serialize,
    yrx_scanner_clear_profiling_data, yrx_scanner_create, yrx_scanner_destroy,
    yrx_scanner_fast_scan, yrx_scanner_finish, yrx_scanner_iter_slowest_rules,
    yrx_scanner_max_depth, yrx_scanner_max_matches_per_pattern,
    yrx_scanner_on_console_log, yrx_scanner_on_file_scanned,
    yrx_scanner_on_matching_rule, yrx_scanner_scan, yrx_scanner_scan_block,
    yrx_scanner_scan_file, yrx_scanner_set_global_bool,
    yrx_scanner_set_global_float, yrx_scanner_set_global_int,
    yrx_scanner_set_global_json, yrx_scanner_set_global_str,
    yrx_scanner_set_module_data, yrx_scanner_set_module_output,
    yrx_scanner_set_timeout,
};

use std::ffi::{CStr, c_char, c_void};

use assert_call::{CallRecorder, call};

extern "C" fn on_rule_iter(_rule: *const YRX_RULE, user_data: *mut c_void) {
    let ptr = user_data as *mut i32;
    let count = unsafe { ptr.as_mut().unwrap() };
    *count += 1;
}

extern "C" fn on_import_iter(_module: *const c_char, user_data: *mut c_void) {
    let ptr = user_data as *mut i32;
    let count = unsafe { ptr.as_mut().unwrap() };
    *count += 1;
}

extern "C" fn on_metadata_iter(
    metadata: *const YRX_METADATA,
    user_data: *mut c_void,
) {
    let ptr = user_data as *mut i32;
    let count = unsafe { ptr.as_mut().unwrap() };
    *count += 1;
    unsafe {
        if let Some(m) = metadata.as_ref() {
            assert!(!m.identifier.is_null());
            match m.value_type {
                YRX_METADATA_TYPE::YRX_I64 => {
                    let _ = m.value.r#i64;
                }
                YRX_METADATA_TYPE::YRX_F64 => {
                    let _ = m.value.r#f64;
                }
                YRX_METADATA_TYPE::YRX_BOOLEAN => {
                    let _ = m.value.boolean;
                }
                YRX_METADATA_TYPE::YRX_STRING => {
                    assert!(!m.value.string.is_null());
                }
                YRX_METADATA_TYPE::YRX_BYTES => {
                    assert!(
                        m.value.bytes.length > 0
                            && !m.value.bytes.data.is_null()
                    );
                }
            }
        }
    }
}

extern "C" fn on_pattern_match_iter(
    match_: *const YRX_MATCH,
    user_data: *mut c_void,
) {
    let ptr = user_data as *mut i32;
    let count = unsafe { ptr.as_mut().unwrap() };
    *count += 1;
    unsafe {
        assert!((*match_).length > 0);
    }
}

extern "C" fn on_slowest_rule_iter(
    _namespace: *const c_char,
    _rule: *const c_char,
    _pattern_matching_time: f64,
    _condition_exec_time: f64,
    user_data: *mut c_void,
) {
    let ptr = user_data as *mut i32;
    let count = unsafe { ptr.as_mut().unwrap() };
    *count += 1;
}

extern "C" fn on_pattern_iter(
    pattern: *const YRX_PATTERN,
    user_data: *mut c_void,
) {
    let ptr = user_data as *mut i32;
    let count = unsafe { ptr.as_mut().unwrap() };
    *count += 1;
    unsafe {
        let mut ident_ptr = std::ptr::null();
        let mut ident_len = 0;
        assert_eq!(
            yrx_pattern_identifier(pattern, &mut ident_ptr, &mut ident_len),
            YRX_RESULT::YRX_SUCCESS
        );
        assert!(!ident_ptr.is_null() && ident_len > 0);

        let mut match_count = 0;
        assert_eq!(
            yrx_pattern_iter_matches(
                pattern,
                Some(on_pattern_match_iter),
                &mut match_count as *mut i32 as *mut c_void,
            ),
            YRX_RESULT::YRX_SUCCESS
        );
    }
}

extern "C" fn on_tag_iter(_tag: *const c_char, user_data: *mut c_void) {
    let ptr = user_data as *mut i32;
    let count = unsafe { ptr.as_mut().unwrap() };
    *count += 1;
}

extern "C" fn on_rule_match(rule: *const YRX_RULE, user_data: *mut c_void) {
    let mut ptr = std::ptr::null();
    let mut len = 0;

    unsafe {
        yrx_rule_namespace(rule, &mut ptr, &mut len);
        yrx_rule_identifier(rule, &mut ptr, &mut len);

        let mut count = 0;
        yrx_rule_iter_metadata(
            rule,
            Some(on_metadata_iter),
            &mut count as *mut i32 as *mut c_void,
        );
        // The rule has five metadata entries.
        assert_eq!(count, 5);

        let mut count = 0;
        yrx_rule_iter_patterns(
            rule,
            Some(on_pattern_iter),
            &mut count as *mut i32 as *mut c_void,
        );
        // The rule has one pattern.
        assert_eq!(count, 1);

        let mut count = 0;
        yrx_rule_iter_tags(
            rule,
            Some(on_tag_iter),
            &mut count as *mut i32 as *mut c_void,
        );
        // The rule has two tags.
        assert_eq!(count, 2);
    }

    let ptr = user_data as *mut i32;
    let matches = unsafe { ptr.as_mut().unwrap() };
    *matches += 1;
}

extern "C" fn on_rule_match_increase_counter(
    _rule: *const YRX_RULE,
    user_data: *mut c_void,
) {
    let ptr = user_data as *mut i32;
    let matches = unsafe { ptr.as_mut().unwrap() };
    *matches += 1;
}

extern "C" fn on_console_log(message: *const c_char) {
    let cstr = unsafe { CStr::from_ptr(message) };
    call!("{}", cstr.to_string_lossy());
}

#[test]
fn capi_console_log() {
    unsafe {
        let mut compiler = std::ptr::null_mut();
        yrx_compiler_create(0, &mut compiler);

        let src = cr#"
        import "console"

        rule test {
            condition:
                console.log("AXSERS")
        }
        "#;

        yrx_compiler_add_source(compiler, src.as_ptr());
        let rules = yrx_compiler_build(compiler);

        let mut scanner = std::ptr::null_mut();
        yrx_scanner_create(rules, &mut scanner);
        yrx_scanner_on_console_log(scanner, Some(on_console_log));
        let mut recorder = CallRecorder::new_local();
        yrx_scanner_scan(scanner, std::ptr::null(), 0);
        recorder.verify("AXSERS");

        yrx_rules_destroy(rules);
        yrx_scanner_destroy(scanner);
        yrx_compiler_destroy(compiler);
    }
}
#[test]
fn capi() {
    unsafe {
        let mut compiler = std::ptr::null_mut();
        yrx_compiler_create(0, &mut compiler);

        let src = cr#"
            import "pe"
            rule test : tag1 tag2 {
                meta:
                    some_int = 1
                    some_float = 1.5
                    some_bool = true
                    some_string = "foo"
                    some_bytes = "\x01\x00\x02"
                strings:
                    $foo = "foo"
                condition:
                    $foo or (
                    some_bool and
                    some_str == "some_str" and
                    some_int == 1 and
                    some_float == 1.5 and 
                    some_map.str == "foo" and
                    some_map.array[0] == 1 and
                    some_map.map.str == "bar" )
            }"#;

        let some_bool = c"some_bool";
        let some_str = c"some_str";
        let some_int = c"some_int";
        let some_float = c"some_float";
        let some_map = c"some_map";
        let some_map_value = cr#"{
           "str": "foo",
           "array": [1, 2, 3],
           "map": { "str": "bar" }
        }"#;

        yrx_compiler_define_global_int(compiler, some_int.as_ptr(), 1);
        yrx_compiler_define_global_float(compiler, some_float.as_ptr(), 1.5);
        yrx_compiler_define_global_bool(compiler, some_bool.as_ptr(), true);

        yrx_compiler_define_global_str(
            compiler,
            some_str.as_ptr(),
            some_str.as_ptr(),
        );

        yrx_compiler_define_global_json(
            compiler,
            some_map.as_ptr(),
            some_map_value.as_ptr(),
        );

        let feature = c"foo";
        yrx_compiler_enable_feature(compiler, feature.as_ptr());

        let namespace = c"foo";
        yrx_compiler_new_namespace(compiler, namespace.as_ptr());
        yrx_compiler_add_source(compiler, src.as_ptr());

        assert_eq!(yrx_last_error(), std::ptr::null());

        let mut rules = yrx_compiler_build(compiler);

        yrx_compiler_destroy(compiler);

        let mut num_rules = 0;
        yrx_rules_iter(
            rules,
            Some(on_rule_iter),
            &mut num_rules as *mut i32 as *mut c_void,
        );
        assert_eq!(num_rules, 1);
        assert_eq!(yrx_rules_count(rules), 1);

        let mut num_imports = 0;
        yrx_rules_iter_imports(
            rules,
            Some(on_import_iter),
            &mut num_imports as *mut i32 as *mut c_void,
        );
        assert_eq!(num_imports, 1);

        let mut buf: *mut YRX_BUFFER = std::ptr::null_mut();

        yrx_rules_serialize(rules, &mut buf);
        yrx_rules_deserialize((*buf).data, (*buf).length, &mut rules);
        yrx_buffer_destroy(buf);

        let mut scanner = std::ptr::null_mut();
        yrx_scanner_create(rules, &mut scanner);

        let mut matches = 0;

        yrx_scanner_set_timeout(scanner, 60);
        yrx_scanner_on_matching_rule(
            scanner,
            Some(on_rule_match),
            &mut matches as *mut i32 as *mut c_void,
        );

        yrx_scanner_scan(scanner, std::ptr::null(), 0);
        assert_eq!(matches, 1);

        matches = 0;

        // After changing the value of `some_bool` to false, the rule doesn't
        // match anymore.
        yrx_scanner_set_global_bool(scanner, some_bool.as_ptr(), false);
        yrx_scanner_scan(scanner, std::ptr::null(), 0);
        assert_eq!(matches, 0);

        // Set all variables to the expected values, and the rule should match
        // again.
        yrx_scanner_set_global_bool(scanner, some_bool.as_ptr(), true);
        yrx_scanner_set_global_int(scanner, some_int.as_ptr(), 1);
        yrx_scanner_set_global_float(scanner, some_float.as_ptr(), 1.5);

        yrx_scanner_set_global_str(
            scanner,
            some_str.as_ptr(),
            some_str.as_ptr(),
        );

        yrx_scanner_set_global_json(
            scanner,
            some_map.as_ptr(),
            some_map_value.as_ptr(),
        );

        yrx_scanner_scan(scanner, std::ptr::null(), 0);
        assert_eq!(matches, 1);

        yrx_scanner_destroy(scanner);
        yrx_rules_destroy(rules);
    }
}

#[test]
fn capi_modules() {
    unsafe {
        let mut compiler = std::ptr::null_mut();
        yrx_compiler_create(0, &mut compiler);

        let src = cr#"
        import "cuckoo"

        rule test {
            condition:
                cuckoo.network.tcp(/192\.168\.1\.1/, 443)
        }
        "#;

        let module_name = c"cuckoo";
        let module_metadata = cr#"
        {
            "network": {
                "tcp": [{ "dport": 443, "dst": "192.168.1.1" }]
            },
            "behavior": {
                "summary": {}
            }
        }
        "#;

        let module_metadata2 = cr#"
        {
            "network": {
                "tcp": [{ "dport": 443, "dst": "192.168.1.2" }]
            },
            "behavior": {
                "summary": {}
            }
        }
        "#;

        yrx_compiler_add_source(compiler, src.as_ptr());
        let rules = yrx_compiler_build(compiler);

        let mut scanner = std::ptr::null_mut();
        yrx_scanner_create(rules, &mut scanner);

        let mut matches = 0;
        yrx_scanner_on_matching_rule(
            scanner,
            Some(on_rule_match_increase_counter),
            &mut matches as *mut i32 as *mut c_void,
        );
        yrx_scanner_scan(scanner, std::ptr::null(), 0);
        assert_eq!(matches, 0);
        assert_eq!(yrx_last_error(), std::ptr::null());

        yrx_scanner_set_module_data(
            scanner,
            module_name.as_ptr(),
            module_metadata.as_ptr() as *const u8,
            module_metadata.to_bytes().len(),
        );
        yrx_scanner_scan(scanner, std::ptr::null(), 0);
        assert_eq!(matches, 1);
        assert_eq!(yrx_last_error(), std::ptr::null());

        // Module data are cleaned after scanning.
        matches = 0;
        yrx_scanner_scan(scanner, std::ptr::null(), 0);
        assert_eq!(matches, 0);
        assert_eq!(yrx_last_error(), std::ptr::null());

        // Scanning with two different module data, first is matched, second is not.
        yrx_scanner_set_module_data(
            scanner,
            module_name.as_ptr(),
            module_metadata.as_ptr() as *const u8,
            module_metadata.to_bytes().len(),
        );
        yrx_scanner_scan(scanner, std::ptr::null(), 0);
        assert_eq!(matches, 1);
        assert_eq!(yrx_last_error(), std::ptr::null());

        matches = 0;
        yrx_scanner_set_module_data(
            scanner,
            module_name.as_ptr(),
            module_metadata2.as_ptr() as *const u8,
            module_metadata2.to_bytes().len(),
        );
        yrx_scanner_scan(scanner, std::ptr::null(), 0);
        assert_eq!(matches, 0);
        assert_eq!(yrx_last_error(), std::ptr::null());

        yrx_rules_destroy(rules);
        yrx_scanner_destroy(scanner);
        yrx_compiler_destroy(compiler);
    }
}

#[test]
fn capi_blocks() {
    unsafe {
        let mut compiler = std::ptr::null_mut();
        yrx_compiler_create(0, &mut compiler);

        let src = cr#"
rule test1 { strings: $a = "foo" condition: $a }
rule test2 { strings: $a = "bar" condition: $a }
"#;
        yrx_compiler_add_source(compiler, src.as_ptr());

        let rules = yrx_compiler_build(compiler);
        yrx_compiler_destroy(compiler);

        let mut scanner = std::ptr::null_mut();
        yrx_scanner_create(rules, &mut scanner);

        let mut matches = 0;
        yrx_scanner_on_matching_rule(
            scanner,
            Some(on_rule_match_increase_counter),
            &mut matches as *mut i32 as *mut c_void,
        );

        let block1 = b"foo";
        let block2 = b"bar";

        yrx_scanner_scan_block(scanner, 0, block1.as_ptr(), block1.len());
        yrx_scanner_scan_block(scanner, 10, block2.as_ptr(), block2.len());

        yrx_scanner_finish(scanner);

        assert_eq!(matches, 2);

        // Scan again, the scanner should be reset.
        matches = 0;
        let block3 = b"foobar";
        yrx_scanner_scan_block(scanner, 0, block3.as_ptr(), block3.len());
        yrx_scanner_finish(scanner);
        assert_eq!(matches, 2);

        yrx_scanner_destroy(scanner);
        yrx_rules_destroy(rules);
    }
}

#[test]
fn capi_errors() {
    unsafe {
        let mut compiler = std::ptr::null_mut();
        yrx_compiler_create(0, &mut compiler);

        let src = c"rule test { condition: foo }";
        let origin = c"test.yar";

        assert_eq!(
            yrx_compiler_add_source_with_origin(
                compiler,
                src.as_ptr(),
                origin.as_ptr()
            ),
            YRX_RESULT::YRX_SYNTAX_ERROR
        );

        assert_eq!(
            CStr::from_ptr(yrx_last_error()),
            c"error[E009]: unknown identifier `foo`
 --> test.yar:1:24
  |
1 | rule test { condition: foo }
  |                        ^^^ this identifier has not been declared"
        );

        yrx_compiler_destroy(compiler);
    }
}

#[test]
fn capi_fast_scan() {
    unsafe {
        let mut compiler = std::ptr::null_mut();
        yrx_compiler_create(0, &mut compiler);

        let src = c"rule test { strings: $a = \"foo\" condition: $a }";
        yrx_compiler_add_source(compiler, src.as_ptr());

        let rules = yrx_compiler_build(compiler);
        yrx_compiler_destroy(compiler);

        let mut scanner = std::ptr::null_mut();
        yrx_scanner_create(rules, &mut scanner);

        // Enable fast scan mode
        yrx_scanner_fast_scan(scanner, true);

        let mut matches = 0;
        yrx_scanner_on_matching_rule(
            scanner,
            Some(on_rule_match_increase_counter),
            &mut matches as *mut i32 as *mut c_void,
        );

        let data = b"foofoofoo";
        yrx_scanner_scan(scanner, data.as_ptr(), data.len());

        assert_eq!(matches, 1);

        yrx_scanner_destroy(scanner);
        yrx_rules_destroy(rules);
    }
}

#[test]
fn capi_max_matches_per_pattern() {
    unsafe {
        let mut compiler = std::ptr::null_mut();
        yrx_compiler_create(0, &mut compiler);

        let src = c"rule test { strings: $a = \"foo\" condition: #a == 1 }";
        yrx_compiler_add_source(compiler, src.as_ptr());

        let rules = yrx_compiler_build(compiler);
        yrx_compiler_destroy(compiler);

        let mut scanner = std::ptr::null_mut();
        yrx_scanner_create(rules, &mut scanner);

        yrx_scanner_max_matches_per_pattern(scanner, 1);

        let mut matches = 0;
        yrx_scanner_on_matching_rule(
            scanner,
            Some(on_rule_match_increase_counter),
            &mut matches as *mut i32 as *mut c_void,
        );

        let data = b"foofoofoo";
        yrx_scanner_scan(scanner, data.as_ptr(), data.len());

        assert_eq!(matches, 1);

        yrx_scanner_destroy(scanner);
        yrx_rules_destroy(rules);
    }
}

#[test]
fn capi_null_args() {
    unsafe {
        assert_eq!(
            yrx_compile(std::ptr::null(), std::ptr::null_mut()),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert!(!yrx_last_error().is_null());

        assert_eq!(
            yrx_compiler_create(0, std::ptr::null_mut()),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert!(!yrx_last_error().is_null());

        assert_eq!(
            yrx_compiler_add_source(std::ptr::null_mut(), std::ptr::null()),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert!(!yrx_last_error().is_null());
        assert_eq!(
            yrx_compiler_add_source_with_origin(
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_compiler_add_include_dir(
                std::ptr::null_mut(),
                std::ptr::null()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_compiler_ignore_module(std::ptr::null_mut(), std::ptr::null()),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_compiler_ban_module(
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_compiler_max_warnings(std::ptr::null_mut(), 10),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_compiler_enable_feature(
                std::ptr::null_mut(),
                std::ptr::null()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_compiler_new_namespace(std::ptr::null_mut(), std::ptr::null()),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_compiler_define_global_str(
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_compiler_define_global_bool(
                std::ptr::null_mut(),
                std::ptr::null(),
                true
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_compiler_define_global_int(
                std::ptr::null_mut(),
                std::ptr::null(),
                0
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_compiler_define_global_float(
                std::ptr::null_mut(),
                std::ptr::null(),
                0.0
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_compiler_define_global_json(
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert!(yrx_compiler_build(std::ptr::null_mut()).is_null());
        assert_eq!(
            yrx_compiler_errors_json(
                std::ptr::null_mut(),
                &mut std::ptr::null_mut()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_compiler_errors_json(
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_compiler_warnings_json(
                std::ptr::null_mut(),
                &mut std::ptr::null_mut()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_compiler_warnings_json(
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        yrx_compiler_destroy(std::ptr::null_mut());

        assert_eq!(yrx_rules_count(std::ptr::null_mut()), -1);
        let mut buf = std::ptr::null_mut();
        assert_eq!(
            yrx_rules_serialize(std::ptr::null(), &mut buf),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_rules_serialize(std::ptr::null(), std::ptr::null_mut()),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_rules_deserialize(std::ptr::null(), 0, std::ptr::null_mut()),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_rules_iter(
                std::ptr::null(),
                Some(on_rule_iter),
                std::ptr::null_mut()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_rules_iter_imports(
                std::ptr::null(),
                Some(on_import_iter),
                std::ptr::null_mut()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        yrx_rules_destroy(std::ptr::null_mut());

        assert_eq!(
            yrx_rule_identifier(
                std::ptr::null(),
                &mut std::ptr::null(),
                &mut 0
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_rule_identifier(
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_rule_namespace(
                std::ptr::null(),
                &mut std::ptr::null(),
                &mut 0
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_rule_namespace(
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_rule_iter_metadata(
                std::ptr::null(),
                Some(on_metadata_iter),
                std::ptr::null_mut()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_rule_iter_patterns(
                std::ptr::null(),
                Some(on_pattern_iter),
                std::ptr::null_mut()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_rule_iter_tags(
                std::ptr::null(),
                Some(on_tag_iter),
                std::ptr::null_mut()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );

        assert_eq!(
            yrx_pattern_identifier(
                std::ptr::null(),
                &mut std::ptr::null(),
                &mut 0
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_pattern_identifier(
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_pattern_iter_matches(
                std::ptr::null(),
                Some(on_pattern_match_iter),
                std::ptr::null_mut()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );

        assert_eq!(
            yrx_scanner_create(
                std::ptr::null_mut(),
                &mut std::ptr::null_mut()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_create(std::ptr::null_mut(), std::ptr::null_mut()),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_set_timeout(std::ptr::null_mut(), 10),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_fast_scan(std::ptr::null_mut(), true),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_max_matches_per_pattern(std::ptr::null_mut(), 10),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_max_depth(std::ptr::null_mut(), 1),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_scan(std::ptr::null_mut(), std::ptr::null(), 0),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_scan_file(std::ptr::null_mut(), c"test".as_ptr()),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_scan_block(
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                0
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_finish(std::ptr::null_mut()),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_on_matching_rule(
                std::ptr::null_mut(),
                Some(on_rule_match_increase_counter),
                std::ptr::null_mut()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_on_file_scanned(
                std::ptr::null_mut(),
                None,
                std::ptr::null_mut()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_set_module_output(
                std::ptr::null_mut(),
                c"pe".as_ptr(),
                std::ptr::null(),
                0
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_set_module_data(
                std::ptr::null_mut(),
                c"pe".as_ptr(),
                std::ptr::null(),
                0
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_set_global_str(
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_set_global_bool(
                std::ptr::null_mut(),
                std::ptr::null(),
                true
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_set_global_int(
                std::ptr::null_mut(),
                std::ptr::null(),
                1
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_set_global_float(
                std::ptr::null_mut(),
                std::ptr::null(),
                1.0
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        assert_eq!(
            yrx_scanner_set_global_json(
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null()
            ),
            YRX_RESULT::YRX_INVALID_ARGUMENT
        );
        yrx_scanner_on_console_log(std::ptr::null_mut(), Some(on_console_log));
        let res = yrx_scanner_iter_slowest_rules(
            std::ptr::null_mut(),
            5,
            Some(on_slowest_rule_iter),
            std::ptr::null_mut(),
        );
        assert!(
            res == YRX_RESULT::YRX_INVALID_ARGUMENT
                || res == YRX_RESULT::YRX_NOT_SUPPORTED
        );
        let res = yrx_scanner_clear_profiling_data(std::ptr::null_mut());
        assert!(
            res == YRX_RESULT::YRX_INVALID_ARGUMENT
                || res == YRX_RESULT::YRX_NOT_SUPPORTED
        );
        yrx_scanner_destroy(std::ptr::null_mut());
    }
}

#[test]
fn capi_compiler_extra() {
    unsafe {
        let mut compiler = std::ptr::null_mut();
        yrx_compiler_create(0, &mut compiler);

        assert_eq!(
            yrx_compiler_add_include_dir(compiler, c"/tmp".as_ptr()),
            YRX_RESULT::YRX_SUCCESS
        );
        assert_eq!(
            yrx_compiler_ignore_module(compiler, c"pe".as_ptr()),
            YRX_RESULT::YRX_SUCCESS
        );
        assert_eq!(
            yrx_compiler_ban_module(
                compiler,
                c"elf".as_ptr(),
                c"banned".as_ptr(),
                c"elf is banned".as_ptr()
            ),
            YRX_RESULT::YRX_SUCCESS
        );
        assert_eq!(
            yrx_compiler_max_warnings(compiler, 5),
            YRX_RESULT::YRX_SUCCESS
        );

        let src = c"rule test { condition: true }";
        yrx_compiler_add_source(compiler, src.as_ptr());

        let mut err_buf = std::ptr::null_mut();
        assert_eq!(
            yrx_compiler_errors_json(compiler, &mut err_buf),
            YRX_RESULT::YRX_SUCCESS
        );
        assert!(!err_buf.is_null());
        yrx_buffer_destroy(err_buf);

        let mut warn_buf = std::ptr::null_mut();
        assert_eq!(
            yrx_compiler_warnings_json(compiler, &mut warn_buf),
            YRX_RESULT::YRX_SUCCESS
        );
        assert!(!warn_buf.is_null());
        yrx_buffer_destroy(warn_buf);

        let rules = yrx_compiler_build(compiler);
        yrx_compiler_destroy(compiler);
        yrx_rules_destroy(rules);
    }
}

#[test]
fn capi_scanner_extra() {
    unsafe {
        let mut compiler = std::ptr::null_mut();
        yrx_compiler_create(0, &mut compiler);

        let src = c"rule test { condition: true }";
        yrx_compiler_add_source(compiler, src.as_ptr());
        let rules = yrx_compiler_build(compiler);
        yrx_compiler_destroy(compiler);

        let mut scanner = std::ptr::null_mut();
        yrx_scanner_create(rules, &mut scanner);

        // Scan file (use Cargo.toml in manifest dir or current dir)
        let res = yrx_scanner_scan_file(scanner, c"Cargo.toml".as_ptr());
        assert!(
            res == YRX_RESULT::YRX_SUCCESS
                || res == YRX_RESULT::YRX_SCAN_ERROR
        );

        // Test set_module_output with invalid bytes
        assert_eq!(
            yrx_scanner_set_module_output(
                scanner,
                c"pe".as_ptr(),
                b"invalid".as_ptr(),
                7
            ),
            YRX_RESULT::YRX_SCAN_ERROR
        );

        let mut count = 0;
        let res = yrx_scanner_iter_slowest_rules(
            scanner,
            10,
            Some(on_slowest_rule_iter),
            &mut count as *mut i32 as *mut c_void,
        );
        assert!(
            res == YRX_RESULT::YRX_SUCCESS
                || res == YRX_RESULT::YRX_NOT_SUPPORTED
        );

        yrx_scanner_clear_profiling_data(scanner);

        yrx_scanner_destroy(scanner);
        yrx_rules_destroy(rules);
    }
}

#[test]
fn capi_serialization_and_compile() {
    unsafe {
        let mut rules = std::ptr::null_mut();
        assert_eq!(
            yrx_compile(c"rule test { condition: true }".as_ptr(), &mut rules),
            YRX_RESULT::YRX_SUCCESS
        );
        assert!(!rules.is_null());
        assert!(yrx_last_error().is_null());

        let mut bad_rules = rules;
        assert_eq!(
            yrx_compile(
                c"rule bad { condition: foo }".as_ptr(),
                &mut bad_rules
            ),
            YRX_RESULT::YRX_SYNTAX_ERROR
        );
        assert!(bad_rules.is_null());
        assert!(!yrx_last_error().is_null());

        // Test deserialize with invalid data
        let invalid_bytes = b"not valid yara rules";
        let mut des_rules = rules;
        assert_eq!(
            yrx_rules_deserialize(
                invalid_bytes.as_ptr(),
                invalid_bytes.len(),
                &mut des_rules
            ),
            YRX_RESULT::YRX_SERIALIZATION_ERROR
        );
        assert!(des_rules.is_null());
        assert!(!yrx_last_error().is_null());

        yrx_rules_destroy(rules);
    }
}

#[test]
fn capi_xor_key() {
    extern "C" fn on_match(match_: *const YRX_MATCH, user_data: *mut c_void) {
        let xor_key = unsafe { &mut *(user_data as *mut i16) };
        *xor_key = unsafe { (*match_).xor_key };
    }

    extern "C" fn on_pattern(
        pattern: *const YRX_PATTERN,
        user_data: *mut c_void,
    ) {
        unsafe {
            yrx_pattern_iter_matches(pattern, Some(on_match), user_data);
        }
    }

    extern "C" fn on_rule(rule: *const YRX_RULE, user_data: *mut c_void) {
        unsafe {
            yrx_rule_iter_patterns(rule, Some(on_pattern), user_data);
        }
    }

    unsafe {
        let mut rules = std::ptr::null_mut();
        assert_eq!(
            yrx_compile(
                c"rule test { strings: $a = \"foo\" xor condition: $a }"
                    .as_ptr(),
                &mut rules
            ),
            YRX_RESULT::YRX_SUCCESS
        );

        let mut scanner = std::ptr::null_mut();
        yrx_scanner_create(rules, &mut scanner);

        let mut xor_key: i16 = -1;
        yrx_scanner_on_matching_rule(
            scanner,
            Some(on_rule),
            &mut xor_key as *mut i16 as *mut c_void,
        );

        let data = b"\xCC\xC5\xC5";
        yrx_scanner_scan(scanner, data.as_ptr(), data.len());
        assert_eq!(xor_key, 0xAA);

        yrx_scanner_destroy(scanner);
        yrx_rules_destroy(rules);
    }
}

#[test]
fn capi_deep_scan() {
    #[derive(Default)]
    struct DeepScanState {
        events: Vec<String>,
        started_data: std::collections::HashMap<Option<String>, Vec<u8>>,
        scanned_data: std::collections::HashMap<Option<String>, Vec<u8>>,
        stop_on_finish: bool,
        stop_on_root_scanned: bool,
        stop_on_inner_start: bool,
    }

    extern "C" fn on_file(
        event: YRX_FILE_EVENT,
        inner_path: *const c_char,
        data: *const u8,
        len: usize,
        user_data: *mut c_void,
    ) -> bool {
        let state = unsafe { &mut *(user_data as *mut DeepScanState) };
        let inner_path_opt = if inner_path.is_null() {
            None
        } else {
            Some(
                unsafe { CStr::from_ptr(inner_path) }
                    .to_string_lossy()
                    .into_owned(),
            )
        };
        let path_display = inner_path_opt.as_deref().unwrap_or("");
        match event {
            YRX_FILE_EVENT::YRX_FILE_SCAN_STARTED => {
                let bytes =
                    unsafe { std::slice::from_raw_parts(data, len).to_vec() };
                state.events.push(format!("start:{path_display}"));
                let is_root = inner_path_opt.is_none();
                state.started_data.insert(inner_path_opt, bytes);
                !state.stop_on_inner_start || is_root
            }
            YRX_FILE_EVENT::YRX_FILE_SCANNED => {
                let bytes =
                    unsafe { std::slice::from_raw_parts(data, len).to_vec() };
                state.events.push(format!("scanned:{path_display}"));
                let is_root = inner_path_opt.is_none();
                state.scanned_data.insert(inner_path_opt, bytes);
                !state.stop_on_root_scanned || !is_root
            }
            YRX_FILE_EVENT::YRX_FILE_SCAN_FINISHED => {
                assert!(data.is_null());
                assert_eq!(len, 0);
                state.events.push(format!("finish:{path_display}"));
                !state.stop_on_finish
            }
        }
    }

    extern "C" fn on_rule(rule: *const YRX_RULE, user_data: *mut c_void) {
        let state = unsafe { &mut *(user_data as *mut DeepScanState) };
        let mut ident_ptr = std::ptr::null();
        let mut ident_len = 0;
        unsafe {
            yrx_rule_identifier(rule, &mut ident_ptr, &mut ident_len);
            let ident = std::str::from_utf8(std::slice::from_raw_parts(
                ident_ptr, ident_len,
            ))
            .unwrap();
            state.events.push(format!("match:{ident}"));
        }
    }

    let zip_data = [
        0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00, 0x33,
        0x63, 0xd0, 0x5c, 0xe7, 0xb0, 0x5a, 0x76, 0x35, 0x00, 0x00, 0x00,
        0x36, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x73, 0x75, 0x73,
        0x70, 0x69, 0x63, 0x69, 0x6f, 0x75, 0x73, 0x5f, 0x70, 0x61, 0x79,
        0x6c, 0x6f, 0x61, 0x64, 0x2e, 0x65, 0x78, 0x65, 0x0b, 0xc9, 0xc8,
        0x2c, 0x56, 0x00, 0xa2, 0x44, 0x85, 0xe2, 0xd2, 0xe2, 0x82, 0xcc,
        0xe4, 0xcc, 0xfc, 0xd2, 0x62, 0x85, 0x48, 0xc7, 0x20, 0x47, 0x85,
        0x82, 0xc4, 0xca, 0x9c, 0xfc, 0xc4, 0x14, 0x85, 0xcc, 0xbc, 0xe2,
        0xcc, 0x94, 0x54, 0xa0, 0x82, 0x28, 0xcf, 0x00, 0x85, 0xc4, 0xa2,
        0xe4, 0x8c, 0xcc, 0xb2, 0x54, 0x00, 0x50, 0x4b, 0x01, 0x02, 0x14,
        0x03, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00, 0x33, 0x63, 0xd0, 0x5c,
        0xe7, 0xb0, 0x5a, 0x76, 0x35, 0x00, 0x00, 0x00, 0x36, 0x00, 0x00,
        0x00, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x80, 0x01, 0x00, 0x00, 0x00, 0x00, 0x73, 0x75, 0x73,
        0x70, 0x69, 0x63, 0x69, 0x6f, 0x75, 0x73, 0x5f, 0x70, 0x61, 0x79,
        0x6c, 0x6f, 0x61, 0x64, 0x2e, 0x65, 0x78, 0x65, 0x50, 0x4b, 0x05,
        0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x44, 0x00,
        0x00, 0x00, 0x69, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    unsafe {
        let mut rules = std::ptr::null_mut();
        assert_eq!(
            yrx_compile(
                cr#"
                import "zip"
                rule test_pe {
                    strings:
                        $pe = "suspicious_payload"
                    condition:
                        $pe
                }
                rule dummy {
                    condition:
                        true
                }
                "#
                .as_ptr(),
                &mut rules
            ),
            YRX_RESULT::YRX_SUCCESS
        );

        let mut scanner = std::ptr::null_mut();
        yrx_scanner_create(rules, &mut scanner);

        let mut state = DeepScanState::default();
        let state_ptr = &mut state as *mut DeepScanState as *mut c_void;

        assert_eq!(
            yrx_scanner_on_file_scanned(scanner, Some(on_file), state_ptr),
            YRX_RESULT::YRX_SUCCESS
        );
        assert_eq!(
            yrx_scanner_on_matching_rule(scanner, Some(on_rule), state_ptr),
            YRX_RESULT::YRX_SUCCESS
        );

        // By default max_depth is 0, so only the root buffer (None) is scanned.
        assert_eq!(
            yrx_scanner_scan(scanner, zip_data.as_ptr(), zip_data.len()),
            YRX_RESULT::YRX_SUCCESS
        );
        assert_eq!(
            state.events,
            vec![
                "start:",
                "match:test_pe",
                "match:dummy",
                "scanned:",
                "finish:",
            ]
        );

        // Enable deep scan with max_depth = 1.
        state.events.clear();
        state.started_data.clear();
        state.scanned_data.clear();
        assert_eq!(yrx_scanner_max_depth(scanner, 1), YRX_RESULT::YRX_SUCCESS);
        assert_eq!(
            yrx_scanner_scan(scanner, zip_data.as_ptr(), zip_data.len()),
            YRX_RESULT::YRX_SUCCESS
        );
        assert_eq!(
            state.events,
            vec![
                "start:",
                "match:test_pe",
                "match:dummy",
                "scanned:",
                "start:suspicious_payload.exe",
                "match:dummy",
                "scanned:suspicious_payload.exe",
                "finish:suspicious_payload.exe",
                "finish:",
            ]
        );
        assert_eq!(state.started_data, state.scanned_data);
        assert_eq!(state.started_data[&None].as_slice(), &zip_data[..]);
        assert_eq!(
            state.started_data[&Some("suspicious_payload.exe".to_string())]
                .as_slice(),
            b"This is a suspicious YARA payload inside a ZIP archive"
        );

        // Test early abort by returning false on YRX_FILE_SCANNED for the root file.
        state.events.clear();
        state.stop_on_root_scanned = true;
        assert_eq!(
            yrx_scanner_scan(scanner, zip_data.as_ptr(), zip_data.len()),
            YRX_RESULT::YRX_SUCCESS
        );
        assert_eq!(
            state.events,
            vec!["start:", "match:test_pe", "match:dummy", "scanned:"]
        );

        // Test early abort by returning false on YRX_FILE_SCAN_STARTED for the inner file.
        state.events.clear();
        state.stop_on_root_scanned = false;
        state.stop_on_inner_start = true;
        assert_eq!(
            yrx_scanner_scan(scanner, zip_data.as_ptr(), zip_data.len()),
            YRX_RESULT::YRX_SUCCESS
        );
        assert_eq!(
            state.events,
            vec![
                "start:",
                "match:test_pe",
                "match:dummy",
                "scanned:",
                "start:suspicious_payload.exe",
            ]
        );

        // Test early abort by returning false on YRX_FILE_SCAN_FINISHED.
        state.events.clear();
        state.stop_on_inner_start = false;
        state.stop_on_finish = true;
        assert_eq!(
            yrx_scanner_scan(scanner, zip_data.as_ptr(), zip_data.len()),
            YRX_RESULT::YRX_SUCCESS
        );
        assert_eq!(
            state.events,
            vec![
                "start:",
                "match:test_pe",
                "match:dummy",
                "scanned:",
                "start:suspicious_payload.exe",
                "match:dummy",
                "scanned:suspicious_payload.exe",
                "finish:suspicious_payload.exe",
            ]
        );

        yrx_scanner_destroy(scanner);
        yrx_rules_destroy(rules);
    }
}

#[test]
fn capi_metadata_literal_nul() {
    extern "C" fn on_metadata(
        metadata: *const YRX_METADATA,
        user_data: *mut c_void,
    ) {
        let out = unsafe { &mut *(user_data as *mut Vec<(String, Vec<u8>)>) };
        let m = unsafe { metadata.as_ref().unwrap() };
        let ident = unsafe { CStr::from_ptr(m.identifier) }
            .to_str()
            .unwrap()
            .to_owned();
        assert!(matches!(m.value_type, YRX_METADATA_TYPE::YRX_BYTES));
        let bytes = unsafe {
            std::slice::from_raw_parts(
                m.value.bytes.data,
                m.value.bytes.length,
            )
        };
        out.push((ident, bytes.to_vec()));
    }

    extern "C" fn on_rule(rule: *const YRX_RULE, user_data: *mut c_void) {
        unsafe {
            assert_eq!(
                yrx_rule_iter_metadata(rule, Some(on_metadata), user_data),
                YRX_RESULT::YRX_SUCCESS
            );
        }
    }

    let compiled = yara_x::compile(
        b"rule test { meta: m = \"a\0b\" condition: true }".as_slice(),
    )
    .unwrap();
    let serialized = compiled.serialize().unwrap();

    unsafe {
        let mut rules = std::ptr::null_mut();
        assert_eq!(
            yrx_rules_deserialize(
                serialized.as_ptr(),
                serialized.len(),
                &mut rules
            ),
            YRX_RESULT::YRX_SUCCESS
        );

        let mut collected: Vec<(String, Vec<u8>)> = Vec::new();
        assert_eq!(
            yrx_rules_iter(
                rules,
                Some(on_rule),
                &mut collected as *mut Vec<(String, Vec<u8>)> as *mut c_void,
            ),
            YRX_RESULT::YRX_SUCCESS
        );

        assert_eq!(collected, vec![("m".to_string(), b"a\0b".to_vec())]);

        yrx_rules_destroy(rules);
    }
}

/// Regression test for moving `YRX_SCANNER` instances across OS threads
/// sequentially (never concurrently), as happens in Go goroutines or C thread
/// pools.
#[test]
fn capi_scanner_migrated_across_threads() {
    use std::collections::VecDeque;
    use std::sync::{Arc, Condvar, Mutex};

    struct SendPtr<T>(*mut T);
    unsafe impl<T> Send for SendPtr<T> {}

    const NUM_THREADS: usize = 8;
    const NUM_SCANNERS: usize = 8;
    const SCANS_PER_THREAD: usize = 500;

    unsafe {
        let mut rules = std::ptr::null_mut();
        assert_eq!(
            yrx_compile(
                c"import \"pe\" rule uses_pe { condition: pe.number_of_sections > 100 }".as_ptr(),
                &mut rules,
            ),
            YRX_RESULT::YRX_SUCCESS
        );

        let pool = Arc::new((
            Mutex::new(VecDeque::with_capacity(NUM_SCANNERS)),
            Condvar::new(),
        ));

        {
            let mut queue = pool.0.lock().unwrap();
            for _ in 0..NUM_SCANNERS {
                let mut scanner = std::ptr::null_mut();
                assert_eq!(
                    yrx_scanner_create(rules, &mut scanner),
                    YRX_RESULT::YRX_SUCCESS
                );
                queue.push_back(SendPtr(scanner));
            }
        }

        let handles: Vec<_> = (0..NUM_THREADS)
            .map(|_| {
                let pool = Arc::clone(&pool);
                std::thread::spawn(move || {
                    let data = b"not a PE file";
                    for _ in 0..SCANS_PER_THREAD {
                        let scanner = {
                            let mut queue = pool.0.lock().unwrap();
                            loop {
                                if let Some(s) = queue.pop_front() {
                                    break s;
                                }
                                queue = pool.1.wait(queue).unwrap();
                            }
                        };

                        assert_eq!(
                            yrx_scanner_scan(
                                scanner.0,
                                data.as_ptr(),
                                data.len(),
                            ),
                            YRX_RESULT::YRX_SUCCESS
                        );

                        {
                            let mut queue = pool.0.lock().unwrap();
                            queue.push_back(scanner);
                            pool.1.notify_one();
                        }
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().unwrap();
        }

        // Destroy scanners on the main thread (different from the worker
        // threads that populated them).
        let mut queue = pool.0.lock().unwrap();
        while let Some(scanner) = queue.pop_front() {
            yrx_scanner_destroy(scanner.0);
        }

        yrx_rules_destroy(rules);
    }
}

/// Regression test for moving `YRX_COMPILER` instances across OS threads
/// sequentially when compiling rules that import modules.
#[test]
fn capi_compiler_migrated_across_threads() {
    use std::collections::VecDeque;
    use std::ffi::CString;
    use std::sync::{Arc, Condvar, Mutex};

    struct SendPtr<T>(*mut T);
    unsafe impl<T> Send for SendPtr<T> {}

    const NUM_THREADS: usize = 8;
    const NUM_COMPILERS: usize = 8;
    const SOURCES_PER_THREAD: usize = 20;

    unsafe {
        let pool = Arc::new((
            Mutex::new(VecDeque::with_capacity(NUM_COMPILERS)),
            Condvar::new(),
        ));

        {
            let mut queue = pool.0.lock().unwrap();
            for _ in 0..NUM_COMPILERS {
                let mut compiler = std::ptr::null_mut();
                assert_eq!(
                    yrx_compiler_create(0, &mut compiler),
                    YRX_RESULT::YRX_SUCCESS
                );
                queue.push_back(SendPtr(compiler));
            }
        }

        let handles: Vec<_> = (0..NUM_THREADS)
            .map(|tid| {
                let pool = Arc::clone(&pool);
                std::thread::spawn(move || {
                    for i in 0..SOURCES_PER_THREAD {
                        let src = CString::new(format!(
                            "import \"pe\" rule r_{tid}_{i} {{ condition: pe.number_of_sections > {i} }}"
                        ))
                        .unwrap();

                        let compiler = {
                            let mut queue = pool.0.lock().unwrap();
                            loop {
                                if let Some(c) = queue.pop_front() {
                                    break c;
                                }
                                queue = pool.1.wait(queue).unwrap();
                            }
                        };

                        assert_eq!(
                            yrx_compiler_add_source(compiler.0, src.as_ptr()),
                            YRX_RESULT::YRX_SUCCESS
                        );

                        {
                            let mut queue = pool.0.lock().unwrap();
                            queue.push_back(compiler);
                            pool.1.notify_one();
                        }
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().unwrap();
        }

        let mut queue = pool.0.lock().unwrap();
        while let Some(compiler) = queue.pop_front() {
            let rules = yrx_compiler_build(compiler.0);
            assert!(!rules.is_null());
            yrx_rules_destroy(rules);
            yrx_compiler_destroy(compiler.0);
        }
    }
}
