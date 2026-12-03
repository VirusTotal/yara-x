use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;

use anyhow::bail;
use clap::{ArgMatches, Command, arg};
use yara_x::mods::reflect::{
    ConstValue, DeprecationNotice, Field, Func, Struct, Type,
};
use yara_x::mods::{module_definition, module_names};

use crate::help;

pub fn doc() -> Command {
    super::command("doc")
        .about("Print Markdown documentation for a YARA module")
        .long_about(help::DOC_LONG_HELP)
        .arg(arg!(<MODULE>).help("Module name"))
}

pub fn exec_doc(args: &ArgMatches) -> anyhow::Result<()> {
    let name = args.get_one::<String>("MODULE").unwrap();
    let Some(module) = module_definition(name) else {
        let available = module_names().collect::<Vec<_>>().join(", ");
        bail!("unknown module `{name}` (available modules: {available})");
    };

    print!("{}", render_module_doc(name, &module));
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum TypeKey {
    Named(String),
    Anonymous(String),
}

#[derive(Clone)]
struct OwnedFlags {
    type_name: String,
    name: String,
    is_inline: bool,
    scope: Option<String>,
    values: Vec<(String, i64)>,
}

struct FlagSetInfo {
    type_name: String,
    display_name: String,
    anchor: String,
    scope: Option<String>,
    values: Vec<(String, i64)>,
}

struct TypeInfo {
    key: TypeKey,
    display_name: String,
    anchor: String,
    part: PartitionedStruct,
}

struct FieldRow {
    name: String,
    ty: Type,
    path: String,
    flags: Option<OwnedFlags>,
    description: String,
}

struct ConstRow {
    name: String,
    ty: Type,
    value: Option<ConstValue>,
    description: String,
}

struct FuncEntry {
    name: String,
    func: Func,
}

struct EnumEntry {
    name: String,
    def: Struct,
}

struct PartitionedStruct {
    fields: Vec<FieldRow>,
    constants: Vec<ConstRow>,
    functions: Vec<FuncEntry>,
    enums: Vec<EnumEntry>,
}

fn render_module_doc(module_name: &str, root: &Struct) -> String {
    let mut root_partition = partition_struct(root, "");

    // Collect every referenced nested struct type once (BFS), deduplicating
    // shared protobuf messages by their fully-qualified type name.
    let mut seen: HashSet<TypeKey> = HashSet::new();
    if let Some(root_type_name) = root.type_name() {
        seen.insert(TypeKey::Named(root_type_name.to_string()));
    }

    let mut queue: VecDeque<(TypeKey, String, Struct)> = VecDeque::new();
    let mut collected: Vec<(TypeKey, String, PartitionedStruct)> = Vec::new();
    let mut seen_flags: HashSet<String> = HashSet::new();
    let mut collected_flags: Vec<OwnedFlags> = Vec::new();

    enqueue_partition(&root_partition, &mut seen, &mut queue);
    collect_partition_flags(
        &root_partition,
        &mut seen_flags,
        &mut collected_flags,
    );

    while let Some((key, path, def)) = queue.pop_front() {
        let part = partition_struct(&def, &path);
        enqueue_partition(&part, &mut seen, &mut queue);
        collect_partition_flags(&part, &mut seen_flags, &mut collected_flags);
        collected.push((key, path, part));
    }

    // Track flag constants and non-inline flag enums emitted under `## Flags`
    // so they are not duplicated in `## Constants` or `## Enums`.
    let mut inline_root_flags: HashSet<String> = HashSet::new();
    let mut inline_scoped_flags: HashSet<(String, String)> = HashSet::new();
    let mut non_inline_flag_scopes: HashSet<String> = HashSet::new();
    for flag_set in &collected_flags {
        if flag_set.is_inline {
            match flag_set.scope.as_deref() {
                None => {
                    for (name, _) in &flag_set.values {
                        inline_root_flags.insert(name.clone());
                    }
                }
                Some(scope) => {
                    for (name, _) in &flag_set.values {
                        inline_scoped_flags
                            .insert((scope.to_string(), name.clone()));
                    }
                }
            }
        } else if let Some(scope) = &flag_set.scope {
            non_inline_flag_scopes.insert(scope.clone());
        }
    }

    root_partition.constants.retain(|c| !inline_root_flags.contains(&c.name));
    root_partition.enums.retain(|e| !non_inline_flag_scopes.contains(&e.name));
    for (_, path, part) in &mut collected {
        part.constants.retain(|c| {
            !inline_scoped_flags.contains(&(path.clone(), c.name.clone()))
        });
        part.enums.retain(|e| {
            !non_inline_flag_scopes.contains(&join_path(path, &e.name))
        });
    }

    // Assign short, unambiguous display names to collected types.
    let mut short_counts: HashMap<String, usize> = HashMap::new();
    for (key, _, _) in &collected {
        *short_counts.entry(short_type_name(key)).or_default() += 1;
    }

    let mut stripped_counts: HashMap<String, usize> = HashMap::new();
    for (key, _, _) in &collected {
        let candidate = disambiguate_name(
            &short_type_name(key),
            full_type_name(key),
            module_name,
            &short_counts,
        );
        *stripped_counts.entry(candidate).or_default() += 1;
    }

    let mut types: Vec<TypeInfo> = collected
        .into_iter()
        .map(|(key, _, part)| {
            let candidate = disambiguate_name(
                &short_type_name(&key),
                full_type_name(&key),
                module_name,
                &short_counts,
            );
            let display_name = if stripped_counts[&candidate] > 1 {
                full_type_name(&key).to_string()
            } else {
                candidate
            };
            TypeInfo { key, display_name, anchor: String::new(), part }
        })
        .collect();

    types.sort_by(|a, b| a.display_name.cmp(&b.display_name));

    let type_names: HashMap<TypeKey, String> = types
        .iter()
        .map(|info| (info.key.clone(), info.display_name.clone()))
        .collect();

    // Assign short, unambiguous display names to collected flag sets.
    let mut flag_short_counts: HashMap<String, usize> = HashMap::new();
    for f in &collected_flags {
        *flag_short_counts.entry(f.name.clone()).or_default() += 1;
    }

    let mut flag_stripped_counts: HashMap<String, usize> = HashMap::new();
    for f in &collected_flags {
        let candidate = disambiguate_name(
            &f.name,
            &f.type_name,
            module_name,
            &flag_short_counts,
        );
        *flag_stripped_counts.entry(candidate).or_default() += 1;
    }

    let mut flags: Vec<FlagSetInfo> = collected_flags
        .into_iter()
        .map(|mut f| {
            let candidate = disambiguate_name(
                &f.name,
                &f.type_name,
                module_name,
                &flag_short_counts,
            );
            let display_name = if flag_stripped_counts[&candidate] > 1 {
                f.type_name.clone()
            } else {
                candidate
            };
            f.values.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            FlagSetInfo {
                type_name: f.type_name,
                display_name,
                anchor: String::new(),
                scope: f.scope,
                values: f.values,
            }
        })
        .collect();

    flags.sort_by(|a, b| a.display_name.cmp(&b.display_name));

    // Reserve GitHub-Flavored Markdown heading slugs in exact output order so
    // anchor links stay valid even if a type or flag name matches a section
    // title.
    let mut slug_counts: HashMap<String, usize> = HashMap::new();
    alloc_slug(module_name, &mut slug_counts);
    if !root_partition.fields.is_empty() {
        alloc_slug("Fields", &mut slug_counts);
    }
    if !root_partition.functions.is_empty() {
        alloc_slug("Functions", &mut slug_counts);
        for func_entry in &root_partition.functions {
            for sig in &func_entry.func.signatures {
                let heading = format_func_signature_plain(
                    &func_entry.name,
                    sig,
                    &type_names,
                );
                alloc_slug(&heading, &mut slug_counts);
            }
        }
    }

    let mut type_lookup: HashMap<TypeKey, (String, String)> = HashMap::new();
    if !types.is_empty() {
        alloc_slug("Types", &mut slug_counts);
        for info in &mut types {
            info.anchor = alloc_slug(&info.display_name, &mut slug_counts);
            type_lookup.insert(
                info.key.clone(),
                (info.display_name.clone(), info.anchor.clone()),
            );
            // Reserve any sub-headings emitted inside this type section.
            if !info.part.constants.is_empty() {
                alloc_slug("Constants", &mut slug_counts);
            }
            if !info.part.functions.is_empty() {
                alloc_slug("Methods", &mut slug_counts);
                for func_entry in &info.part.functions {
                    for sig in &func_entry.func.signatures {
                        let heading = format_func_signature_plain(
                            &func_entry.name,
                            sig,
                            &type_names,
                        );
                        alloc_slug(&heading, &mut slug_counts);
                    }
                }
            }
            for enum_entry in &info.part.enums {
                alloc_slug(&enum_entry.name, &mut slug_counts);
            }
        }
    }

    let mut flag_lookup: HashMap<String, (String, String)> = HashMap::new();
    if !flags.is_empty() {
        alloc_slug("Flags", &mut slug_counts);
        for info in &mut flags {
            info.anchor = alloc_slug(&info.display_name, &mut slug_counts);
            flag_lookup.insert(
                info.type_name.clone(),
                (info.display_name.clone(), info.anchor.clone()),
            );
        }
    }

    let mut out = String::new();
    writeln!(out, "# {module_name}").unwrap();

    if !root_partition.fields.is_empty() {
        writeln!(out, "\n## Fields\n").unwrap();
        write_fields_table(
            &mut out,
            &root_partition.fields,
            &type_lookup,
            &flag_lookup,
        );
    }

    if !root_partition.functions.is_empty() {
        writeln!(out, "\n## Functions").unwrap();
        write_functions(
            &mut out,
            &root_partition.functions,
            "###",
            &type_names,
        );
    }

    if !types.is_empty() {
        writeln!(out, "\n## Types").unwrap();
        for info in &types {
            writeln!(out, "\n### {}", info.display_name).unwrap();

            if !info.part.fields.is_empty() {
                writeln!(out).unwrap();
                write_fields_table(
                    &mut out,
                    &info.part.fields,
                    &type_lookup,
                    &flag_lookup,
                );
            }

            if !info.part.constants.is_empty() {
                writeln!(out, "\n#### Constants\n").unwrap();
                write_constants_table(
                    &mut out,
                    &info.part.constants,
                    &type_lookup,
                );
            }

            if !info.part.functions.is_empty() {
                writeln!(out, "\n#### Methods").unwrap();
                write_functions(
                    &mut out,
                    &info.part.functions,
                    "#####",
                    &type_names,
                );
            }

            for enum_entry in &info.part.enums {
                writeln!(out, "\n#### {}\n", enum_entry.name).unwrap();
                write_enum_table(&mut out, &enum_entry.def);
            }
        }
    }

    if !flags.is_empty() {
        writeln!(out, "\n## Flags").unwrap();
        for info in &flags {
            writeln!(out, "\n### {}\n", info.display_name).unwrap();
            write_flags_table(&mut out, module_name, info);
        }
    }

    if !root_partition.constants.is_empty() {
        writeln!(out, "\n## Constants\n").unwrap();
        write_constants_table(
            &mut out,
            &root_partition.constants,
            &type_lookup,
        );
    }

    if !root_partition.enums.is_empty() {
        writeln!(out, "\n## Enums").unwrap();
        for enum_entry in &root_partition.enums {
            writeln!(out, "\n### {}\n", enum_entry.name).unwrap();
            write_enum_table(&mut out, &enum_entry.def);
        }
    }

    out
}

fn partition_struct(s: &Struct, prefix: &str) -> PartitionedStruct {
    let mut fields = Vec::new();
    let mut constants = Vec::new();
    let mut functions = Vec::new();
    let mut enums = Vec::new();

    for field in s.fields() {
        let name = field.name();
        let path = join_path(prefix, name);
        let ty = field.ty();

        match ty {
            Type::Func(func) => {
                functions.push(FuncEntry { name: name.to_string(), func });
            }
            Type::Struct(ref sub) if sub.is_enum() => {
                enums.push(EnumEntry {
                    name: name.to_string(),
                    def: sub.clone(),
                });
            }
            Type::Struct(ref sub)
                if sub.type_name().is_none()
                    && is_func_only_namespace(sub) =>
            {
                collect_namespace_functions(sub, name, &mut functions);
            }
            Type::Struct(ref sub)
                if sub.type_name().is_none()
                    && is_enum_only_namespace(sub) =>
            {
                collect_namespace_enums(sub, name, &mut enums);
            }
            _ if field.is_const() => {
                constants.push(ConstRow {
                    name: name.to_string(),
                    value: field.const_value(),
                    ty,
                    description: format_table_doc(&field),
                });
            }
            _ => {
                let flags = field.flags().map(|f| OwnedFlags {
                    type_name: f.type_name().to_string(),
                    name: f.name().to_string(),
                    is_inline: f.is_inline(),
                    scope: f.scope().map(str::to_string),
                    values: f
                        .values()
                        .map(|(n, v)| (n.to_string(), v))
                        .collect(),
                });
                fields.push(FieldRow {
                    name: name.to_string(),
                    ty,
                    path,
                    flags,
                    description: format_table_doc(&field),
                });
            }
        }
    }

    fields.sort_by(|a, b| a.name.cmp(&b.name));
    constants.sort_by(|a, b| a.name.cmp(&b.name));
    functions.sort_by(|a, b| a.name.cmp(&b.name));
    enums.sort_by(|a, b| a.name.cmp(&b.name));

    PartitionedStruct { fields, constants, functions, enums }
}

fn is_func_only_namespace(s: &Struct) -> bool {
    let mut has_any = false;
    for field in s.fields() {
        has_any = true;
        match field.ty() {
            Type::Func(_) => {}
            Type::Struct(ref sub)
                if sub.type_name().is_none()
                    && !sub.is_enum()
                    && is_func_only_namespace(sub) => {}
            _ => return false,
        }
    }
    has_any
}

fn is_enum_only_namespace(s: &Struct) -> bool {
    let mut has_any = false;
    for field in s.fields() {
        has_any = true;
        match field.ty() {
            Type::Struct(ref sub) if sub.is_enum() => {}
            Type::Struct(ref sub)
                if sub.type_name().is_none()
                    && is_enum_only_namespace(sub) => {}
            _ => return false,
        }
    }
    has_any
}

fn collect_namespace_functions(
    s: &Struct,
    prefix: &str,
    out: &mut Vec<FuncEntry>,
) {
    for field in s.fields() {
        let name = join_path(prefix, field.name());
        match field.ty() {
            Type::Func(func) => out.push(FuncEntry { name, func }),
            Type::Struct(ref sub) => {
                collect_namespace_functions(sub, &name, out);
            }
            _ => unreachable!(),
        }
    }
}

fn collect_namespace_enums(
    s: &Struct,
    prefix: &str,
    out: &mut Vec<EnumEntry>,
) {
    for field in s.fields() {
        let name = join_path(prefix, field.name());
        match field.ty() {
            Type::Struct(ref sub) if sub.is_enum() => {
                out.push(EnumEntry { name, def: sub.clone() });
            }
            Type::Struct(ref sub) => {
                collect_namespace_enums(sub, &name, out);
            }
            _ => unreachable!(),
        }
    }
}

fn collect_partition_flags(
    part: &PartitionedStruct,
    seen: &mut HashSet<String>,
    out: &mut Vec<OwnedFlags>,
) {
    for row in &part.fields {
        if let Some(ref flags) = row.flags
            && seen.insert(flags.type_name.clone())
        {
            out.push(flags.clone());
        }
    }
}

fn enqueue_partition(
    part: &PartitionedStruct,
    seen: &mut HashSet<TypeKey>,
    queue: &mut VecDeque<(TypeKey, String, Struct)>,
) {
    for row in &part.fields {
        enqueue_type(&row.ty, &row.path, seen, queue);
    }
    for func_entry in &part.functions {
        for sig in &func_entry.func.signatures {
            for (arg_name, arg_ty) in sig.args() {
                enqueue_type(arg_ty, arg_name, seen, queue);
            }
            enqueue_type(sig.ret_type(), &func_entry.name, seen, queue);
        }
    }
}

fn enqueue_type(
    ty: &Type,
    path: &str,
    seen: &mut HashSet<TypeKey>,
    queue: &mut VecDeque<(TypeKey, String, Struct)>,
) {
    match ty {
        Type::Struct(s) if !s.is_enum() => {
            let key = struct_key(s, path);
            if seen.insert(key.clone()) {
                queue.push_back((key, path.to_string(), s.clone()));
            }
        }
        Type::Array(inner) => enqueue_type(inner, path, seen, queue),
        Type::Map(k, v) => {
            enqueue_type(k, path, seen, queue);
            enqueue_type(v, path, seen, queue);
        }
        _ => {}
    }
}

fn struct_key(s: &Struct, fallback_path: &str) -> TypeKey {
    match s.type_name() {
        Some(name) => TypeKey::Named(name.to_string()),
        None => TypeKey::Anonymous(fallback_path.to_string()),
    }
}

fn full_type_name(key: &TypeKey) -> &str {
    match key {
        TypeKey::Named(name) | TypeKey::Anonymous(name) => name.as_str(),
    }
}

fn short_type_name(key: &TypeKey) -> String {
    let full = full_type_name(key);
    full.rsplit('.').next().unwrap_or(full).to_string()
}

fn disambiguate_name(
    short: &str,
    full: &str,
    module_name: &str,
    short_counts: &HashMap<String, usize>,
) -> String {
    if short_counts.get(short).copied().unwrap_or(0) <= 1 {
        return short.to_string();
    }
    full.strip_prefix(module_name)
        .and_then(|rest| rest.strip_prefix('.'))
        .unwrap_or(full)
        .to_string()
}

fn join_path(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}.{name}")
    }
}

fn alloc_slug(heading: &str, counts: &mut HashMap<String, usize>) -> String {
    let base = gfm_slug(heading);
    let count = counts.entry(base.clone()).or_default();
    let slug = if *count == 0 { base } else { format!("{base}-{count}") };
    *count += 1;
    slug
}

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

fn write_fields_table(
    out: &mut String,
    fields: &[FieldRow],
    type_lookup: &HashMap<TypeKey, (String, String)>,
    flag_lookup: &HashMap<String, (String, String)>,
) {
    writeln!(out, "| Field | Type | Description |").unwrap();
    writeln!(out, "| --- | --- | --- |").unwrap();
    for row in fields {
        let mut ty = format_type_markdown(&row.ty, &row.path, type_lookup);
        if let Some(ref flags) = row.flags {
            let (name, anchor) = &flag_lookup[&flags.type_name];
            write!(ty, " (flags: [`{name}`](#{anchor}))").unwrap();
        }
        writeln!(out, "| `{}` | {ty} | {} |", row.name, row.description)
            .unwrap();
    }
}

fn write_flags_table(out: &mut String, module_name: &str, info: &FlagSetInfo) {
    let prefix = match info.scope.as_deref() {
        Some(scope) => format!("{module_name}.{scope}"),
        None => module_name.to_string(),
    };
    if let Some((example, _)) = info.values.first() {
        writeln!(
            out,
            "Bitmask constants exposed under `{prefix}` (e.g., `{prefix}.{example}`).\n"
        )
        .unwrap();
    }

    let width = hex_width(&info.values);
    writeln!(out, "| Name | Value |").unwrap();
    writeln!(out, "| --- | --- |").unwrap();
    for (name, value) in &info.values {
        let val = format_flag_hex(*value, width);
        writeln!(out, "| `{name}` | `{val}` |").unwrap();
    }
}

fn hex_width(values: &[(String, i64)]) -> usize {
    let max = values
        .iter()
        .filter_map(|(_, v)| u64::try_from(*v).ok())
        .max()
        .unwrap_or(0);
    match max {
        0..=0xf => 1,
        0x10..=0xff => 2,
        0x100..=0xffff => 4,
        0x1_0000..=0xffff_ffff => 8,
        _ => 16,
    }
}

fn format_flag_hex(value: i64, width: usize) -> String {
    if value < 0 {
        format!("-0x{:x}", value.unsigned_abs())
    } else {
        format!("0x{:0width$x}", value as u64)
    }
}

fn write_constants_table(
    out: &mut String,
    constants: &[ConstRow],
    type_lookup: &HashMap<TypeKey, (String, String)>,
) {
    let has_desc = constants.iter().any(|c| !c.description.is_empty());
    if has_desc {
        writeln!(out, "| Name | Type | Value | Description |").unwrap();
        writeln!(out, "| --- | --- | --- | --- |").unwrap();
    } else {
        writeln!(out, "| Name | Type | Value |").unwrap();
        writeln!(out, "| --- | --- | --- |").unwrap();
    }
    for row in constants {
        let ty = format_type_markdown(&row.ty, &row.name, type_lookup);
        let value = row
            .value
            .as_ref()
            .map(|v| format!("`{}`", escape_table_cell(&v.to_string())))
            .unwrap_or_default();
        if has_desc {
            writeln!(
                out,
                "| `{}` | {ty} | {value} | {} |",
                row.name, row.description
            )
            .unwrap();
        } else {
            writeln!(out, "| `{}` | {ty} | {value} |", row.name).unwrap();
        }
    }
}

fn write_enum_table(out: &mut String, def: &Struct) {
    let mut items: Vec<(String, Option<ConstValue>, String)> = def
        .fields()
        .map(|f| (f.name().to_string(), f.const_value(), format_table_doc(&f)))
        .collect();

    let all_int = items
        .iter()
        .all(|(_, v, _)| matches!(v, Some(ConstValue::Integer(_))));
    if all_int {
        items.sort_by(|a, b| {
            let av = match a.1 {
                Some(ConstValue::Integer(n)) => n,
                _ => unreachable!(),
            };
            let bv = match b.1 {
                Some(ConstValue::Integer(n)) => n,
                _ => unreachable!(),
            };
            av.cmp(&bv).then_with(|| a.0.cmp(&b.0))
        });
    } else {
        items.sort_by(|a, b| a.0.cmp(&b.0));
    }

    let has_desc = items.iter().any(|(_, _, d)| !d.is_empty());
    if has_desc {
        writeln!(out, "| Name | Value | Description |").unwrap();
        writeln!(out, "| --- | --- | --- |").unwrap();
    } else {
        writeln!(out, "| Name | Value |").unwrap();
        writeln!(out, "| --- | --- |").unwrap();
    }
    for (name, value, desc) in items {
        let val = value
            .map(|v| format!("`{}`", escape_table_cell(&v.to_string())))
            .unwrap_or_default();
        if has_desc {
            writeln!(out, "| `{name}` | {val} | {desc} |").unwrap();
        } else {
            writeln!(out, "| `{name}` | {val} |").unwrap();
        }
    }
}

fn write_functions(
    out: &mut String,
    functions: &[FuncEntry],
    heading_prefix: &str,
    type_names: &HashMap<TypeKey, String>,
) {
    for entry in functions {
        for sig in &entry.func.signatures {
            let signature =
                format_func_signature_plain(&entry.name, sig, type_names);
            writeln!(out, "\n{heading_prefix} `{signature}`").unwrap();
            if let Some(doc) = sig.doc() {
                let cleaned = clean_block_doc(doc);
                if !cleaned.is_empty() {
                    writeln!(out, "\n{cleaned}").unwrap();
                }
            }
        }
    }
}

fn format_func_signature_plain(
    name: &str,
    sig: &yara_x::mods::reflect::FuncSignature,
    type_names: &HashMap<TypeKey, String>,
) -> String {
    let args = sig
        .args()
        .map(|(arg_name, arg_ty)| {
            format!(
                "{arg_name}: {}",
                format_type_plain(arg_ty, arg_name, type_names)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let ret = format_type_plain(sig.ret_type(), name, type_names);
    format!("{name}({args}) -> {ret}")
}

fn format_type_plain(
    ty: &Type,
    fallback_path: &str,
    type_names: &HashMap<TypeKey, String>,
) -> String {
    match ty {
        Type::Integer => "integer".to_string(),
        Type::Float => "float".to_string(),
        Type::Bool => "bool".to_string(),
        Type::String => "string".to_string(),
        Type::Regexp => "regexp".to_string(),
        Type::Struct(s) => {
            let key = struct_key(s, fallback_path);
            type_names
                .get(&key)
                .cloned()
                .unwrap_or_else(|| short_type_name(&key))
        }
        Type::Array(inner) => {
            format!(
                "{}[]",
                format_type_plain(inner, fallback_path, type_names)
            )
        }
        Type::Map(k, v) => format!(
            "map<{}, {}>",
            format_type_plain(k, fallback_path, type_names),
            format_type_plain(v, fallback_path, type_names)
        ),
        Type::Func(_) => "function".to_string(),
    }
}

fn contains_linked_struct(
    ty: &Type,
    fallback_path: &str,
    type_lookup: &HashMap<TypeKey, (String, String)>,
) -> bool {
    match ty {
        Type::Struct(s) => {
            type_lookup.contains_key(&struct_key(s, fallback_path))
        }
        Type::Array(inner) => {
            contains_linked_struct(inner, fallback_path, type_lookup)
        }
        Type::Map(k, v) => {
            contains_linked_struct(k, fallback_path, type_lookup)
                || contains_linked_struct(v, fallback_path, type_lookup)
        }
        _ => false,
    }
}

fn format_type_markdown(
    ty: &Type,
    fallback_path: &str,
    type_lookup: &HashMap<TypeKey, (String, String)>,
) -> String {
    if !contains_linked_struct(ty, fallback_path, type_lookup) {
        let plain = match ty {
            Type::Struct(s) => {
                let key = struct_key(s, fallback_path);
                short_type_name(&key)
            }
            _ => format_type_plain(ty, fallback_path, &HashMap::new()),
        };
        return format!("`{plain}`");
    }

    match ty {
        Type::Struct(s) => {
            let key = struct_key(s, fallback_path);
            let (name, anchor) = &type_lookup[&key];
            format!("[`{name}`](#{anchor})")
        }
        Type::Array(inner) => format!(
            "{}[]",
            format_type_markdown(inner, fallback_path, type_lookup)
        ),
        Type::Map(k, v) => format!(
            "map&lt;{}, {}&gt;",
            format_type_markdown(k, fallback_path, type_lookup),
            format_type_markdown(v, fallback_path, type_lookup)
        ),
        _ => unreachable!(),
    }
}

fn format_table_doc(field: &Field<'_>) -> String {
    let mut parts = Vec::new();
    if let Some(doc) = field.doc() {
        let normalized = normalize_inline(doc);
        if !normalized.is_empty() {
            parts.push(normalized);
        }
    }
    if let Some(dep) = field.deprecation_notice() {
        parts.push(format_deprecation(dep));
    }
    parts.join(" ")
}

fn format_deprecation(dep: DeprecationNotice<'_>) -> String {
    let raw = dep.help.unwrap_or(dep.text);
    let cleaned = normalize_inline(raw);
    let trimmed = cleaned.trim_end_matches('.');
    format!("*(Deprecated: {trimmed}.)*")
}

fn normalize_inline(text: &str) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    escape_table_cell(&collapsed)
}

fn escape_table_cell(text: &str) -> String {
    text.replace('|', "\\|")
}

fn clean_block_doc(doc: &str) -> String {
    let lines: Vec<&str> = doc.lines().map(str::trim_end).collect();
    let start =
        lines.iter().position(|l| !l.is_empty()).unwrap_or(lines.len());
    let end = lines
        .iter()
        .rposition(|l| !l.is_empty())
        .map(|i| i + 1)
        .unwrap_or(start);
    let slice = &lines[start..end];

    let min_indent = slice
        .iter()
        .filter(|l| !l.is_empty())
        .map(|l| l.len() - l.trim_start().len())
        .min()
        .unwrap_or(0);

    slice
        .iter()
        .map(|l| if l.is_empty() { "" } else { &l[min_indent..] })
        .collect::<Vec<_>>()
        .join("\n")
}
