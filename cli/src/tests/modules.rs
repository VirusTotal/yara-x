use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::Path;

use assert_cmd::{Command, cargo_bin};
use predicates::prelude::*;
use regex::Regex;

fn gfm_slug(heading: &str) -> String {
    let mut slug = String::with_capacity(heading.len());
    for ch in heading.chars() {
        if ch.is_alphanumeric() || ch == '-' || ch == '_' {
            for lower in ch.to_lowercase() {
                slug.push(lower);
            }
        } else if ch == ' ' {
            slug.push('-');
        }
    }
    slug
}

#[test]
fn modules_list_goldenfile() {
    let mut mint = goldenfile::Mint::new(".");
    let output = Command::new(cargo_bin!("yr"))
        .args(["modules", "list"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let golden_path = Path::new("src/tests/testdata/modules/list.txt");
    let mut golden_file = mint.new_goldenfile(golden_path).unwrap();
    golden_file.write_all(&output).unwrap();
}

#[test]
fn modules_doc_goldenfiles() {
    // Representative modules covering fields, nested/shared types, constants,
    // bitmask flags (including shared flag sets and explicit enum values),
    // non-inline enums, overloaded functions, namespace-flattened functions,
    // struct methods (without implicit receiver), and deprecation notices.
    let modules =
        ["crx", "cuckoo", "dotnet", "hash", "lnk", "macho", "pe", "zip"];
    let mut mint = goldenfile::Mint::new(".");

    for module in modules {
        let output = Command::new(cargo_bin!("yr"))
            .args(["modules", "doc", module])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let golden_path = Path::new("src/tests/testdata/modules")
            .join(format!("{module}.md"));
        let mut golden_file = mint.new_goldenfile(golden_path).unwrap();
        golden_file.write_all(&output).unwrap();
    }
}

#[test]
fn modules_doc_all_modules_valid_anchors() {
    let link_re = Regex::new(r"\]\(#([^)]+)\)").unwrap();

    for module in yara_x::mods::module_names() {
        let output = Command::new(cargo_bin!("yr"))
            .args(["modules", "doc", module])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let md = String::from_utf8(output).unwrap();
        assert!(
            md.starts_with(&format!("# {module}\n")),
            "expected `# {module}` header"
        );

        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut anchors = HashSet::new();
        for line in md.lines() {
            if let Some(heading) = line
                .strip_prefix('#')
                .map(|rest| rest.trim_start_matches('#'))
                .and_then(|rest| rest.strip_prefix(' '))
            {
                let base = gfm_slug(heading);
                let count = counts.entry(base.clone()).or_default();
                let slug =
                    if *count == 0 { base } else { format!("{base}-{count}") };
                *count += 1;
                anchors.insert(slug);
            }
        }

        for cap in link_re.captures_iter(&md) {
            let target = &cap[1];
            assert!(
                anchors.contains(target),
                "broken anchor `#{target}` in module `{module}`"
            );
        }
    }
}

#[test]
fn modules_doc_unknown_module() {
    Command::new(cargo_bin!("yr"))
        .args(["modules", "doc", "nonexistent"])
        .assert()
        .failure()
        .code(1)
        .stderr(
            predicate::str::contains("error: unknown module `nonexistent`")
                .and(predicate::str::contains("available modules:")),
        );
}
