use pretty_assertions::assert_eq;
use protobuf::Enum;

use crate::modules::protos::pe::Machine;
use crate::modules::tests::create_binary_from_zipped_ihex;
use crate::tests::rule_true;
use crate::tests::test_rule;

#[test]
fn rich_signature() {
    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/079a472d22290a94ebb212aa8015cdc8dd28a968c6b4d3b88acdd58ce2d3b885.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.rich_signature.toolid(157) == 1 and 
            pe.rich_signature.toolid(157, 40219) == 1 and 
            pe.rich_signature.toolid(1, 0) > 40 and 
            pe.rich_signature.toolid(1, 0) < 45 and
            pe.rich_signature.version(30319) == 3 and
            pe.rich_signature.version(40219) == 22 and
            pe.rich_signature.version(40219, 170) == 11
        }
        "#,
        &pe
    );
}

#[test]
fn imports() {
    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/2775d97f8bdb3311ace960a42eee35dbec84b9d71a6abbacb26c14e83f5897e4.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.imports("KERNEL32.dll") == 17 and 
            pe.imports("kernel32.dll") == 17
        }
        "#,
        &pe
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.imports("KERNEL32.dll", "InterlockedExchange")
        }
        "#,
        &pe
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.imports(pe.IMPORT_DELAYED, "USER32.dll", "CreateMenu") and
            pe.imports(pe.IMPORT_ANY, "USER32.dll", "CreateMenu")
        }
        "#,
        &pe
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            not pe.imports(pe.IMPORT_STANDARD, "USER32.dll", "CreateMenu")
        }
        "#,
        &pe
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.imports(pe.IMPORT_DELAYED, "COMCTL32.dll", 17)
        }
        "#,
        &pe
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            // Matches GetModuleHandleA, GetStdHandle and CloseHandle
            pe.imports(/KERNEL32.dll/, /.*Handle/) == 3 and
            
            // Matches GetStdHandle and CloseHandle
            pe.imports(/KERNEL32.dll/, /.*Handle$/) == 2
        }
        "#,
        &pe
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            // Matches CreateMenu and DestroyMenu
            pe.imports(pe.IMPORT_DELAYED, /user32.dll/i, /.*Menu/) == 2
        }
        "#,
        &pe
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            // Matches ADVAPI32:RegOpenKeyExA, ADVAPI32:RegCloseKey and GDI32:DeleteObject.
            pe.imports(pe.IMPORT_DELAYED, /(ADVAPI|GDI)32.dll/, /^((.*Key)|(.*Object))/) == 3
        }
        "#,
        &pe
    );

    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/0ba6042247d90a187919dd88dc2d55cd882c80e5afc511c4f7b2e0e193968f7f.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.imports("kernel32.dll") == 6
        }
        "#,
        &pe
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.imports("ws2_32.dll", 20)
        }
        "#,
        &pe
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.imports(pe.IMPORT_ANY, "ws2_32.dll") == 1
        }
        "#,
        &pe
    );
}

#[test]
fn signed_fields() {
    // This file has no exports. Fields like `number_of_exports` are signed
    // integers, like in YARA, so subtracting 1 from them produces -1.
    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/2775d97f8bdb3311ace960a42eee35dbec84b9d71a6abbacb26c14e83f5897e4.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.number_of_exports - 1 == -1 and
            pe.number_of_exports - 1 < 10 and
            not for any i in (0..pe.number_of_exports - 1) : (true)
        }
        "#,
        &pe
    );
}

#[test]
fn import_rva() {
    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/0ba6042247d90a187919dd88dc2d55cd882c80e5afc511c4f7b2e0e193968f7f.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.import_rva("ws2_32.dll", 20) == 38116
        }
        "#,
        &pe
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.import_rva("kernel32.dll", "VirtualProtect") == 38072
        }
        "#,
        &pe
    );
}

#[test]
fn delayed_import_rva() {
    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/079a472d22290a94ebb212aa8015cdc8dd28a968c6b4d3b88acdd58ce2d3b885.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.delayed_import_rva("QDB.dll", 95) == 16416
        }
        "#,
        &pe
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.delayed_import_rva("QDB.dll", "ord102") == 16412
        }
        "#,
        &pe
    );
}

#[test]
fn exports() {
    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/2d80c403b5c50f8bbacb65f58e7a19f272c62d1889216b7a6f1141571ec12649.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.exports("Socks5GetCmd") and
            pe.exports(/Socks.*$/) and
            pe.exports(9)
        }
        "#,
        &pe
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.exports_index("Socks5GetCmd") == 8 and
            pe.exports_index(/Socks.*$/) == 5 and
            pe.exports_index(9) == 8 
        }
        "#,
        &pe
    );
}

#[test]
fn imphash() {
    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/c704cca0fe4c9bdee18a302952540073b860e3b4d42e081f86d27bdb1cf6ede4.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.imphash() == "1720bf764274b7a4052bbef0a71adc0d"
        }
        "#,
        &pe
    );

    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/e3d45a2865818756068757d7e319258fef40dad54532ee4355b86bc129f27345.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.imphash() == "d49b7870cb53f29ec3f42b11cc8bea8b"
        }
        "#,
        &pe
    );

    let pe = create_binary_from_zipped_ihex(
        "src/modules/lnk/tests/testdata/lnk-overlay.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            not defined pe.imphash()
        }
        "#,
        &pe
    );
}

#[test]
fn checksum() {
    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/af3f20a9272489cbef4281c8c86ad42ccfb04ccedd3ada1e8c26939c726a4c8e.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.calculate_checksum() == 0x3CE9BA
        }
        "#,
        &pe
    );

    let pe = create_binary_from_zipped_ihex(
        "src/modules/lnk/tests/testdata/lnk-overlay.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            not defined pe.calculate_checksum()
        }
        "#,
        &pe
    );
}

#[test]
fn locale_and_language() {
    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/db6a9934570fa98a93a979e7e0e218e0c9710e5a787b18c6948f2eedd9338984.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.language(0x09)  // English
        }
        "#,
        &pe
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.locale(0x0409) // English US
        }
        "#,
        &pe
    );
}

#[test]
fn is_32bits() {
    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/0ba6042247d90a187919dd88dc2d55cd882c80e5afc511c4f7b2e0e193968f7f.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.is_32bit()
        }
        "#,
        &pe
    );
}

#[test]
fn is_64bits() {
    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/2e9c671b8a0411f2b397544b368c44d7f095eb395779de0ad1ac946914dfa34c.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.is_64bit()
        }
        "#,
        &pe
    );
}

#[test]
fn is_dll() {
    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/079a472d22290a94ebb212aa8015cdc8dd28a968c6b4d3b88acdd58ce2d3b885.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.is_dll()
        }
        "#,
        &pe
    );
}

#[test]
fn section_index() {
    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/079a472d22290a94ebb212aa8015cdc8dd28a968c6b4d3b88acdd58ce2d3b885.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.section_index(".text") == 0 and
            pe.section_index(".data") == 2
        }
        "#,
        &pe
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.section_index(8192) == 3 and
            pe.section_index(8193) == 3
        }
        "#,
        &pe
    );
}

#[test]
fn image_directory_constants() {
    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.IMAGE_DIRECTORY_ENTRY_COPYRIGHT == 7 and
            pe.IMAGE_DIRECTORY_ENTRY_ARCHITECTURE == 7
        }
        "#,
        &[]
    );
}

#[test]
fn machines() {
    rule_true!(
        r#"import "pe" rule test { condition: not defined pe.machine }"#,
        &[]
    );

    let mut pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/c6f9709feccf42f2d9e22057182fe185f177fb9daaa2649b4669a24f2ee7e3ba.in.zip",
    );

    let machines: &[(&str, u16)] = &[
        ("MACHINE_UNKNOWN", 0x0000),
        ("MACHINE_TARGET_HOST", 0x0001),
        ("MACHINE_I386", 0x014c),
        ("MACHINE_R3000BE", 0x0160),
        ("MACHINE_R3000", 0x0162),
        ("MACHINE_R4000", 0x0166),
        ("MACHINE_R10000", 0x0168),
        ("MACHINE_WCEMIPSV2", 0x0169),
        ("MACHINE_ALPHA", 0x0184),
        ("MACHINE_SH3", 0x01a2),
        ("MACHINE_SH3DSP", 0x01a3),
        ("MACHINE_SH3E", 0x01a4),
        ("MACHINE_SH4", 0x01a6),
        ("MACHINE_SH5", 0x01a8),
        ("MACHINE_ARM", 0x01c0),
        ("MACHINE_THUMB", 0x01c2),
        ("MACHINE_ARMNT", 0x01c4),
        ("MACHINE_AM33", 0x01d3),
        ("MACHINE_POWERPC", 0x01f0),
        ("MACHINE_POWERPCFP", 0x01f1),
        ("MACHINE_IA64", 0x0200),
        ("MACHINE_MIPS16", 0x0266),
        ("MACHINE_ALPHA64", 0x0284),
        ("MACHINE_AXP64", 0x0284),
        ("MACHINE_MIPSFPU", 0x0366),
        ("MACHINE_MIPSFPU16", 0x0466),
        ("MACHINE_TRICORE", 0x0520),
        ("MACHINE_CEF", 0x0cef),
        ("MACHINE_EBC", 0x0ebc),
        ("MACHINE_RISCV32", 0x5032),
        ("MACHINE_RISCV64", 0x5064),
        ("MACHINE_RISCV128", 0x5128),
        ("MACHINE_LOONGARCH32", 0x6232),
        ("MACHINE_LOONGARCH64", 0x6264),
        ("MACHINE_AMD64", 0x8664),
        ("MACHINE_M32R", 0x9041),
        ("MACHINE_ARM64EC", 0xa641),
        ("MACHINE_ARM64X", 0xa64e),
        ("MACHINE_ARM64", 0xaa64),
        ("MACHINE_CEE", 0xc0ee),
    ];

    assert_eq!(machines.len(), Machine::VALUES.len());

    // COFF File Header starts 4 bytes after the PE signature at e_lfanew,
    // and Machine is its first 2-byte little-endian field.
    let offset =
        u32::from_le_bytes(pe[0x3c..0x40].try_into().unwrap()) as usize + 4;

    for (name, value) in machines {
        pe[offset..offset + 2].copy_from_slice(&value.to_le_bytes());

        let rule = format!(
            r#"import "pe" rule test {{ condition: pe.is_pe and pe.machine == pe.{name} and pe.machine == {value} }}"#
        );

        rule_true!(rule.as_str(), &pe);
    }
}

#[test]
fn rva_to_offset() {
    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/c6f9709feccf42f2d9e22057182fe185f177fb9daaa2649b4669a24f2ee7e3ba.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.rva_to_offset(4096) == 1024 and 
            pe.rva_to_offset(20481) == 17409
        }
        "#,
        &pe
    );
}

#[test]
fn offset_to_rva() {
    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/c6f9709feccf42f2d9e22057182fe185f177fb9daaa2649b4669a24f2ee7e3ba.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.offset_to_rva(0) == 0 and
            pe.offset_to_rva(512) == 512 and
            pe.offset_to_rva(1024) == 4096 and
            pe.offset_to_rva(17409) == 20481 and
            not defined pe.offset_to_rva(-1) and
            not defined pe.offset_to_rva(0x40000)
        }
        "#,
        &pe
    );
}

#[test]
fn valid_on() {
    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/079a472d22290a94ebb212aa8015cdc8dd28a968c6b4d3b88acdd58ce2d3b885.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.signatures[0].valid_on(1491955200) and 
            pe.signatures[0].valid_on(1559692799) and 
            not pe.signatures[0].valid_on(1491955199) and
            not pe.signatures[0].valid_on(1559692800)
        }
        "#,
        &pe
    );

    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/2d80c403b5c50f8bbacb65f58e7a19f272c62d1889216b7a6f1141571ec12649.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            not defined pe.signatures[0].valid_on(1491955200)
        }
        "#,
        &pe
    );
}

#[test]
fn signature_cert_table_not_at_end_of_file() {
    let pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/111aeddc6a6dbf64b28cb565aa12af9ee3cc0a56ce31e4da0068cf6b474c3288.in.zip",
    );

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.is_signed and pe.signatures[0].verified
        }
        "#,
        &pe
    );

    // Offset of the security entry in the data directory of this 32-bit PE.
    // The entry is not covered by the Authenticode hash.
    let pe_hdr = u32::from_le_bytes(pe[0x3c..0x40].try_into().unwrap());
    let entry = pe_hdr as usize + 24 + 96 + 4 * 8;

    let offset = u32::from_le_bytes(pe[entry..entry + 4].try_into().unwrap());
    let size =
        u32::from_le_bytes(pe[entry + 4..entry + 8].try_into().unwrap());

    assert_eq!(offset as usize + size as usize, pe.len());

    // Insert some data between the signed content and the certificate table,
    // and change the security entry so that it points to the new location of
    // the certificate table. The size in the entry is also increased, trying
    // to exclude the inserted data from the Authenticode hash. The resulting
    // certificate table goes beyond the end of the file, and the signature
    // must not be verified.
    let inserted = [0x41_u8; 1024];

    for tampered_size in [size + inserted.len() as u32, u32::MAX] {
        let mut tampered = pe.clone();

        tampered.splice(offset as usize..offset as usize, inserted);
        tampered[entry..entry + 4].copy_from_slice(
            &(offset + inserted.len() as u32).to_le_bytes(),
        );
        tampered[entry + 4..entry + 8]
            .copy_from_slice(&tampered_size.to_le_bytes());

        rule_true!(
            r#"
            import "pe"
            rule test {
              condition:
                pe.number_of_signatures == 1 and
                not pe.signatures[0].verified and
                not pe.is_signed
            }
            "#,
            &tampered
        );
    }
}

#[test]
fn imports_dll_name_spaces() {
    let base_pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/2775d97f8bdb3311ace960a42eee35dbec84b9d71a6abbacb26c14e83f5897e4.in.zip",
    );

    // Offset of `KERNEL32.dll\0\0` in this PE's import table.
    let needle = b"KERNEL32.dll\0\0";
    let offset = base_pe
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("KERNEL32.dll\\0\\0 not found");

    // Trailing space: accepted during parsing and matched raw (case-insensitively),
    // matching legacy YARA's behavior.
    {
        let mut pe = base_pe.clone();
        pe[offset..offset + needle.len()].copy_from_slice(b"KERNEL32.dll \0");

        rule_true!(
            r#"
            import "pe"
            rule test {
              condition:
                pe.imports("kernel32.dll ") == 17 and
                pe.imports("kernel32.dll ", "InterlockedExchange") and
                not pe.imports("kernel32.dll", "InterlockedExchange") and
                pe.imports(/kernel32\.dll\s*$/i, /InterlockedExchange/) == 1 and
                defined pe.import_rva("kernel32.dll ", "InterlockedExchange") and
                not defined pe.import_rva("kernel32.dll", "InterlockedExchange") and
                pe.import_details[0].library_name == "KERNEL32.dll "
            }
            "#,
            &pe
        );
    }

    // Interior space: accepted as a valid DLL name.
    {
        let mut pe = base_pe.clone();
        pe[offset..offset + needle.len()].copy_from_slice(b"KER EL32.dll\0\0");

        rule_true!(
            r#"
            import "pe"
            rule test {
              condition:
                pe.imports("ker el32.dll") == 17 and
                pe.imports("ker el32.dll", "InterlockedExchange") and
                not pe.imports("kernel32.dll", "InterlockedExchange") and
                defined pe.import_rva("ker el32.dll", "InterlockedExchange") and
                pe.import_details[0].library_name == "KER EL32.dll"
            }
            "#,
            &pe
        );
    }

    // Leading space: accepted during parsing and matched raw.
    {
        let mut pe = base_pe.clone();
        pe[offset..offset + needle.len()].copy_from_slice(b" KERNEL32.dll\0");

        rule_true!(
            r#"
            import "pe"
            rule test {
              condition:
                pe.imports(" kernel32.dll", "InterlockedExchange") and
                not pe.imports("kernel32.dll", "InterlockedExchange") and
                pe.import_details[0].library_name == " KERNEL32.dll"
            }
            "#,
            &pe
        );
    }

    // Delayed import with trailing space.
    let delayed_pe = create_binary_from_zipped_ihex(
        "src/modules/pe/tests/testdata/079a472d22290a94ebb212aa8015cdc8dd28a968c6b4d3b88acdd58ce2d3b885.in.zip",
    );
    let qdb_needle = b"QDB.dll\0\0";
    let qdb_offset = delayed_pe
        .windows(qdb_needle.len())
        .position(|w| w == qdb_needle)
        .expect("QDB.dll\\0\\0 not found");

    let mut pe = delayed_pe.clone();
    pe[qdb_offset..qdb_offset + qdb_needle.len()].copy_from_slice(b"QDB.dll \0");

    rule_true!(
        r#"
        import "pe"
        rule test {
          condition:
            pe.imports(pe.IMPORT_DELAYED, "QDB.dll ", 95) and
            pe.imports(pe.IMPORT_DELAYED, "QDB.dll ", "ord102") and
            not pe.imports(pe.IMPORT_DELAYED, "QDB.dll", 95) and
            pe.delayed_import_rva("QDB.dll ", 95) == 16416 and
            pe.delayed_import_rva("QDB.dll ", "ord102") == 16412 and
            not defined pe.delayed_import_rva("QDB.dll", 95)
        }
        "#,
        &pe
    );
}
