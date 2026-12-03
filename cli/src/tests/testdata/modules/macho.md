# macho

Parses Mach-O and universal (fat) binaries and exposes their headers, segments, sections, and symbols.

## Fields

| Field | Type | Description |
| --- | --- | --- |
| `build_version` | [`BuildVersion`](#buildversion) | General build version metadata block. |
| `certificates` | [`Certificate`](#certificate)[] | Cryptographic certificates validating the signature. |
| `code_signature_data` | [`LinkedItData`](#linkeditdata) | Code signature data payload block. |
| `cpusubtype` | `integer` | Specific sub-architecture variant. |
| `cputype` | `integer` | Target architecture designation. |
| `dyld_info` | [`DyldInfo`](#dyldinfo) | Dynamic loader metadata information block. |
| `dylibs` | [`Dylib`](#dylib)[] | Linked external libraries. |
| `dynamic_linker` | `string` | Standard dynamic linker specification path. |
| `dysymtab` | [`Dysymtab`](#dysymtab) | Detailed dynamic symbol table block. |
| `entitlements` | `string[]` | Defined app entitlement descriptor strings. |
| `entry_point` | `integer` | Execution entry point address. |
| `exports` | `string[]` | Standard exported symbol strings. |
| `fat_arch` | [`FatArch`](#fatarch)[] | Individual descriptors for each embedded architecture. |
| `fat_magic` | `integer` | Magic constant identifying the file as a Fat binary. |
| `file` | [`File`](#file)[] | Independent Mach-O binaries extracted from the universal Fat payload. |
| `filetype` | `integer` | Categorization of the Mach-O executable. |
| `flags` | `integer` (flags: [`FileFlag`](#fileflag)) | Global bitwise flags characterizing the binary. |
| `imports` | `string[]` | Standard imported symbol strings. |
| `linker_options` | `string[]` | Custom options passed directly to the linker. |
| `magic` | `integer` | Magic identifier indicating the file architecture. |
| `min_version` | [`MinVersion`](#minversion) | Minimum OS version requirements. |
| `ncmds` | `integer` | Number of load commands defined inside the binary. |
| `nfat_arch` | `integer` | Total count of different architectures embedded in the Fat binary. |
| `number_of_segments` | `integer` | Number of segments parsed. *(Deprecated: use `macho.segments.len()` instead.)* |
| `reserved` | `integer` | Reserved padding element. |
| `rpaths` | `string[]` | Executable run path definition strings. |
| `segments` | [`Segment`](#segment)[] | Top-level segments parsed from the binary. |
| `sizeofcmds` | `integer` | Combined byte size of all load commands. |
| `source_version` | `string` | Build source version metadata string. |
| `stack_size` | `integer` | Stack size allocation requested. |
| `symtab` | [`Symtab`](#symtab) | Standard symbol table block. |
| `uuid` | `string` | Binary UUID descriptor string. |

## Functions

### `dylib_hash() -> string`

Returns a md5 hash of the dylibs designated in the mach-o binary

### `entitlement_hash() -> string`

Returns a md5 hash of the entitlements designated in the mach-o binary

### `entry_point_for_arch(type_arg: integer, subtype_arg: integer) -> integer`

Get the real entry point offset for a specific CPU type and subtype
within a fat Mach-O binary.

Similar to `ep_for_arch_type`, but adds consideration for the CPU subtype
to allow for more precise location of the entry point.

# Arguments

* `ctx`: A mutable reference to the scanning context.
* `type_arg`: The CPU type of the desired architecture.
* `subtype_arg`: The CPU subtype of the desired architecture.

# Returns

An `Option<i64>` containing the offset of the entry point for the specified
architecture and subtype, or `None` if not found.

### `entry_point_for_arch(type_arg: integer) -> integer`

Get the real entry point offset for a specific CPU type within a fat
Mach-O binary.

It navigates through the architectures in the binary, finds the one that
matches the specified CPU type, and returns its entry point offset.

# Arguments

* `ctx`: A mutable reference to the scanning context.
* `type_arg`: The CPU type of the desired architecture.

# Returns

An `Option<i64>` containing the offset of the entry point for the specified
architecture, or `None` if not found.

### `export_hash() -> string`

Returns a md5 hash of the export symbols in the mach-o binary

### `file_index_for_arch(type_arg: integer, subtype_arg: integer) -> integer`

Get the index of a Mach-O file within a fat binary based on both
CPU type and subtype.

This function extends `file_index_type` by also considering the CPU subtype
during the search, allowing for more precise matching.

# Arguments

* `ctx`: A mutable reference to the scanning context.
* `type_arg`: The CPU type to search for.
* `subtype_arg`: The CPU subtype to search for.

# Returns

An `Option<i64>` containing the index of the matching Mach-O file, or
`None` if no match is found.

### `file_index_for_arch(type_arg: integer) -> integer`

Get the index of a Mach-O file within a fat binary based on CPU type.

This function iterates through the architecture types contained in a
Mach-O fat binary and returns the index of the file that matches the
specified CPU type.

# Arguments

* `ctx`: A mutable reference to the scanning context.
* `type_arg`: The CPU type to search for within the fat binary.

# Returns

An `Option<i64>` containing the index of the matching Mach-O file, or
`None` if no match is found.

### `has_dylib(dylib_name: string) -> bool`

Returns true if the Mach-O parsed dylibs contain `dylib_name`

`dylib_name` is case-insensitive.

### `has_entitlement(entitlement: string) -> bool`

Returns true if the Mach-O parsed entitlements contain `entitlement`

`entitlement` is case-insensitive.

### `has_export(export: string) -> bool`

Returns true if the Mach-O parsed exports contain `export`

`export` is case-insensitive

### `has_import(import: string) -> bool`

Returns true if the Mach-O parsed imports contain `import`

`import` is case-insensitive

### `has_rpath(rpath: string) -> bool`

Returns true if the Mach-O parsed rpaths contain `rpath`

`rpath` is case-insensitive.

### `import_hash() -> string`

Returns a md5 hash of the imported symbols in the mach-o binary

### `symhash() -> string`

Returns a md5 hash of specific parts of the symbol table
as defined by http://github.com/threatstream/symhash

## Types

### BuildTool

| Field | Type | Description |
| --- | --- | --- |
| `tool` | `integer` | Identifier representing the tool utilized. |
| `version` | `string` | Version string corresponding to the tool. |

### BuildVersion

| Field | Type | Description |
| --- | --- | --- |
| `minos` | `string` | Minimum OS version required as a string. |
| `ntools` | `integer` | Number of build tools embedded. |
| `platform` | `integer` | Target platform designation. |
| `sdk` | `string` | Version string of the SDK utilized. |
| `tools` | [`BuildTool`](#buildtool)[] | Information regarding individual tools utilized in the build. |

### Certificate

| Field | Type | Description |
| --- | --- | --- |
| `is_self_signed` | `bool` | True if the certificate is self-signed. |
| `issuer` | `string` | Name of the issuer of the certificate. |
| `subject` | `string` | Subject designation of the certificate. |

### DyldInfo

| Field | Type | Description |
| --- | --- | --- |
| `bind_off` | `integer` | File offset to the primary binding info. |
| `bind_size` | `integer` | Size of the binding data in bytes. |
| `export_off` | `integer` | File offset to exported symbols and data. |
| `export_size` | `integer` | Size of the export payload. |
| `lazy_bind_off` | `integer` | File offset to lazy binding definitions. |
| `lazy_bind_size` | `integer` | Size of lazy binding definitions. |
| `rebase_off` | `integer` | File offset to the rebase information. |
| `rebase_size` | `integer` | Size in bytes of the rebase payload. |
| `weak_bind_off` | `integer` | File offset to weak binding definitions. |
| `weak_bind_size` | `integer` | Size of weak binding definitions. |

### Dylib

| Field | Type | Description |
| --- | --- | --- |
| `compatibility_version` | `string` | Compatibility version requirement string. |
| `current_version` | `string` | Current version designation string. |
| `name` | `string` | Library name string. |
| `timestamp` | `integer` | Build timestamp of the dynamic library. |

### Dysymtab

| Field | Type | Description |
| --- | --- | --- |
| `extrefsymoff` | `integer` | File offset to external reference symbol entries. |
| `extreloff` | `integer` | File offset to external relocation entries. |
| `iextdefsym` | `integer` | Index of the first externally defined symbol. |
| `ilocalsym` | `integer` | Index of the first local symbol. |
| `indirectsymoff` | `integer` | File offset to indirect symbol entries. |
| `iundefsym` | `integer` | Index of the first undefined symbol. |
| `locreloff` | `integer` | File offset to local relocation elements. |
| `modtaboff` | `integer` | Physical offset to the module table. |
| `nextdefsym` | `integer` | Total count of externally defined symbols. |
| `nextrefsyms` | `integer` | Total entries for external reference symbols. |
| `nextrel` | `integer` | Count of external relocation records. |
| `nindirectsyms` | `integer` | Count of indirect symbol elements. |
| `nlocalsym` | `integer` | Total number of local symbols. |
| `nlocrel` | `integer` | Total count of local relocation entries. |
| `nmodtab` | `integer` | Total module entries in the module table. |
| `ntoc` | `integer` | Total entries within the table of contents. |
| `nundefsym` | `integer` | Total count of undefined symbols. |
| `tocoff` | `integer` | Physical file offset to the table of contents. |

### FatArch

| Field | Type | Description |
| --- | --- | --- |
| `align` | `integer` | Required byte alignment of the binary payload. |
| `cpusubtype` | `integer` | Sub-architecture designation. |
| `cputype` | `integer` | Target architecture designation of the embedded binary. |
| `offset` | `integer` | File offset referencing the start of the embedded binary. |
| `reserved` | `integer` | Reserved internal field. |
| `size` | `integer` | Size in bytes of the embedded binary payload. |

### File

| Field | Type | Description |
| --- | --- | --- |
| `build_version` | [`BuildVersion`](#buildversion) | Standard build version metadata. |
| `certificates` | [`Certificate`](#certificate)[] | Certificates verifying the code signature. |
| `code_signature_data` | [`LinkedItData`](#linkeditdata) | Linked code signature data representation. |
| `cpusubtype` | `integer` | Specific sub-architecture variant. |
| `cputype` | `integer` | Primary architecture designation of the embedded binary. |
| `dyld_info` | [`DyldInfo`](#dyldinfo) | Dynamic linker information payload. |
| `dylibs` | [`Dylib`](#dylib)[] | External dynamic libraries referenced. |
| `dynamic_linker` | `string` | Standard path of the dynamic linker. |
| `dysymtab` | [`Dysymtab`](#dysymtab) | Detailed dynamic symbol table definitions. |
| `entitlements` | `string[]` | App entitlement strings defined within the binary. |
| `entry_point` | `integer` | Execution entry point offset or address. |
| `exports` | `string[]` | Exported symbol descriptors. |
| `filetype` | `integer` | Binary file type categorization. |
| `flags` | `integer` (flags: [`FileFlag`](#fileflag)) | Bitwise flags characterizing the binary. |
| `imports` | `string[]` | Imported symbol descriptors. |
| `linker_options` | `string[]` | Linker options passed during binary assembly. |
| `magic` | `integer` | Magic identifier indicating the file architecture. |
| `min_version` | [`MinVersion`](#minversion) | Minimum OS requirement specifications. |
| `ncmds` | `integer` | Total count of load commands embedded inside the header. |
| `number_of_segments` | `integer` | Number of segments parsed from the binary. *(Deprecated: use `segments.len()` instead.)* |
| `reserved` | `integer` | Internal reserved field. |
| `rpaths` | `string[]` | Standard run paths utilized to locate libraries. |
| `segments` | [`Segment`](#segment)[] | Segments nested inside the binary. |
| `sizeofcmds` | `integer` | Combined byte size of all load commands. |
| `source_version` | `string` | Source version metadata string. |
| `stack_size` | `integer` | Size of the stack allocated by the loader. |
| `symtab` | [`Symtab`](#symtab) | Basic symbol table definitions. |
| `uuid` | `string` | Standard UUID assigned to the binary. |

### LinkedItData

| Field | Type | Description |
| --- | --- | --- |
| `dataoff` | `integer` | File offset pointing to the linked data. |
| `datasize` | `integer` | Size in bytes of the linked data payload. |

### MinVersion

| Field | Type | Description |
| --- | --- | --- |
| `device` | [`DeviceType`](#devicetype) | Target device type (e.g., MACOSX, IPHONEOS). |
| `sdk` | `string` | Version string of the SDK used to build the binary. |
| `version` | `string` | Minimum OS version string required to run the binary. |

### Nlist

| Field | Type | Description |
| --- | --- | --- |
| `n_desc` | `integer` | Description attributes of the symbol. |
| `n_sect` | `integer` | Section index associated with the symbol. |
| `n_strx` | `integer` | Index into the string table representing the symbol name. |
| `n_type` | `integer` | Symbol type flag designation. |
| `n_value` | `integer` | Value or address of the symbol. |

### Section

| Field | Type | Description |
| --- | --- | --- |
| `addr` | `integer` | Address where the section is mapped in virtual memory. |
| `align` | `integer` | Memory alignment constraint of the section. |
| `flags` | `integer` | Bitwise flags and attributes characterizing the section. |
| `nreloc` | `integer` | Total count of relocation entries. |
| `offset` | `integer` | File offset pointing to the section data. |
| `reloff` | `integer` | File offset to relocation entries. |
| `reserved1` | `integer` | First reserved padding field. |
| `reserved2` | `integer` | Second reserved padding field. |
| `reserved3` | `integer` | Third reserved padding field. |
| `sectname` | `string` | Individual section designation string. |
| `segname` | `string` | Segment name the section belongs to. |
| `size` | `integer` | Total virtual memory size occupied by the section. |

### Segment

| Field | Type | Description |
| --- | --- | --- |
| `fileoff` | `integer` | File offset pointing to the segment contents on disk. |
| `filesize` | `integer` | Total physical length of the segment inside the file. |
| `flags` | `integer` (flags: [`SegmentFlag`](#segmentflag)) | Bitwise flags controlling segment properties. |
| `initprot` | `integer` | Initial virtual memory protection applied at load time. |
| `maxprot` | `integer` | Maximum virtual memory protection state applicable. |
| `nsects` | `integer` | Number of sections contained inside the segment. |
| `sections` | [`Section`](#section)[] | Array of sections nested within the segment. |
| `segname` | `string` | Text identifier of the segment. |
| `vmaddr` | `integer` | Virtual memory address where the segment is mapped. |
| `vmsize` | `integer` | Total size of the mapped segment in virtual memory. |

### Symtab

| Field | Type | Description |
| --- | --- | --- |
| `entries` | `string[]` | Individual entries stored in the table. |
| `nlists` | [`Nlist`](#nlist)[] | Descriptive nlist entries for symbols. |
| `nsyms` | `integer` | Count of total symbols stored. |
| `stroff` | `integer` | Physical offset to the string table data. |
| `strsize` | `integer` | Size in bytes of the string table. |
| `symoff` | `integer` | Physical offset to the start of the symbol table. |

## Flags

### FileFlag

Bitmask constants exposed under `macho` (e.g., `macho.MH_NOUNDEFS`).

| Name | Value |
| --- | --- |
| `MH_NOUNDEFS` | `0x00000001` |
| `MH_INCRLINK` | `0x00000002` |
| `MH_DYLDLINK` | `0x00000004` |
| `MH_BINDATLOAD` | `0x00000008` |
| `MH_PREBOUND` | `0x00000010` |
| `MH_SPLIT_SEGS` | `0x00000020` |
| `MH_LAZY_INIT` | `0x00000040` |
| `MH_TWOLEVEL` | `0x00000080` |
| `MH_FORCE_FLAT` | `0x00000100` |
| `MH_NOMULTIDEFS` | `0x00000200` |
| `MH_NOFIXPREBINDING` | `0x00000400` |
| `MH_PREBINDABLE` | `0x00000800` |
| `MH_ALLMODSBOUND` | `0x00001000` |
| `MH_SUBSECTIONS_VIA_SYMBOLS` | `0x00002000` |
| `MH_CANONICAL` | `0x00004000` |
| `MH_WEAK_DEFINES` | `0x00008000` |
| `MH_BINDS_TO_WEAK` | `0x00010000` |
| `MH_ALLOW_STACK_EXECUTION` | `0x00020000` |
| `MH_ROOT_SAFE` | `0x00040000` |
| `MH_SETUID_SAFE` | `0x00080000` |
| `MH_NO_REEXPORTED_DYLIBS` | `0x00100000` |
| `MH_PIE` | `0x00200000` |
| `MH_DEAD_STRIPPABLE_DYLIB` | `0x00400000` |
| `MH_HAS_TLV_DESCRIPTORS` | `0x00800000` |
| `MH_NO_HEAP_EXECUTION` | `0x01000000` |
| `MH_APP_EXTENSION_SAFE` | `0x02000000` |

### SegmentFlag

Bitmask constants exposed under `macho` (e.g., `macho.SG_HIGHVM`).

| Name | Value |
| --- | --- |
| `SG_HIGHVM` | `0x1` |
| `SG_FVMLIB` | `0x2` |
| `SG_NORELOC` | `0x4` |
| `SG_PROTECTED_VERSION_1` | `0x8` |

## Constants

| Name | Type | Value |
| --- | --- | --- |
| `CPU_ARCH_ABI64` | `integer` | `16777216` |
| `CPU_SUBTYPE_386` | `integer` | `3` |
| `CPU_SUBTYPE_486` | `integer` | `4` |
| `CPU_SUBTYPE_486SX` | `integer` | `132` |
| `CPU_SUBTYPE_586` | `integer` | `5` |
| `CPU_SUBTYPE_ARM64_ALL` | `integer` | `0` |
| `CPU_SUBTYPE_ARM_ALL` | `integer` | `0` |
| `CPU_SUBTYPE_ARM_V4T` | `integer` | `5` |
| `CPU_SUBTYPE_ARM_V5` | `integer` | `7` |
| `CPU_SUBTYPE_ARM_V5TEJ` | `integer` | `7` |
| `CPU_SUBTYPE_ARM_V6` | `integer` | `6` |
| `CPU_SUBTYPE_ARM_V6M` | `integer` | `14` |
| `CPU_SUBTYPE_ARM_V7` | `integer` | `9` |
| `CPU_SUBTYPE_ARM_V7EM` | `integer` | `16` |
| `CPU_SUBTYPE_ARM_V7F` | `integer` | `10` |
| `CPU_SUBTYPE_ARM_V7K` | `integer` | `12` |
| `CPU_SUBTYPE_ARM_V7M` | `integer` | `15` |
| `CPU_SUBTYPE_ARM_V7S` | `integer` | `11` |
| `CPU_SUBTYPE_ARM_XSCALE` | `integer` | `8` |
| `CPU_SUBTYPE_CELERON` | `integer` | `103` |
| `CPU_SUBTYPE_CELERON_MOBILE` | `integer` | `119` |
| `CPU_SUBTYPE_I386_ALL` | `integer` | `3` |
| `CPU_SUBTYPE_INTEL_MODEL_ALL` | `integer` | `0` |
| `CPU_SUBTYPE_ITANIUM` | `integer` | `11` |
| `CPU_SUBTYPE_ITANIUM_2` | `integer` | `27` |
| `CPU_SUBTYPE_LIB64` | `integer` | `2147483648` |
| `CPU_SUBTYPE_MC980000_ALL` | `integer` | `0` |
| `CPU_SUBTYPE_MC98601` | `integer` | `1` |
| `CPU_SUBTYPE_PENT` | `integer` | `5` |
| `CPU_SUBTYPE_PENTII_M3` | `integer` | `54` |
| `CPU_SUBTYPE_PENTII_M5` | `integer` | `86` |
| `CPU_SUBTYPE_PENTIUM_3` | `integer` | `8` |
| `CPU_SUBTYPE_PENTIUM_3_M` | `integer` | `24` |
| `CPU_SUBTYPE_PENTIUM_3_XEON` | `integer` | `40` |
| `CPU_SUBTYPE_PENTIUM_4` | `integer` | `10` |
| `CPU_SUBTYPE_PENTIUM_4_M` | `integer` | `26` |
| `CPU_SUBTYPE_PENTIUM_M` | `integer` | `9` |
| `CPU_SUBTYPE_PENTPRO` | `integer` | `22` |
| `CPU_SUBTYPE_POWERPC_601` | `integer` | `1` |
| `CPU_SUBTYPE_POWERPC_602` | `integer` | `2` |
| `CPU_SUBTYPE_POWERPC_603` | `integer` | `3` |
| `CPU_SUBTYPE_POWERPC_603e` | `integer` | `4` |
| `CPU_SUBTYPE_POWERPC_603ev` | `integer` | `5` |
| `CPU_SUBTYPE_POWERPC_604` | `integer` | `6` |
| `CPU_SUBTYPE_POWERPC_604e` | `integer` | `7` |
| `CPU_SUBTYPE_POWERPC_620` | `integer` | `8` |
| `CPU_SUBTYPE_POWERPC_7400` | `integer` | `10` |
| `CPU_SUBTYPE_POWERPC_7450` | `integer` | `11` |
| `CPU_SUBTYPE_POWERPC_750` | `integer` | `9` |
| `CPU_SUBTYPE_POWERPC_970` | `integer` | `100` |
| `CPU_SUBTYPE_POWERPC_ALL` | `integer` | `0` |
| `CPU_SUBTYPE_SPARC_ALL` | `integer` | `0` |
| `CPU_SUBTYPE_X86_64_ALL` | `integer` | `3` |
| `CPU_SUBTYPE_XEON` | `integer` | `12` |
| `CPU_SUBTYPE_XEON_MP` | `integer` | `28` |
| `CPU_TYPE_ARM` | `integer` | `12` |
| `CPU_TYPE_ARM64` | `integer` | `16777228` |
| `CPU_TYPE_I386` | `integer` | `7` |
| `CPU_TYPE_MC680X0` | `integer` | `6` |
| `CPU_TYPE_MC88000` | `integer` | `13` |
| `CPU_TYPE_MC98000` | `integer` | `10` |
| `CPU_TYPE_MIPS` | `integer` | `8` |
| `CPU_TYPE_POWERPC` | `integer` | `18` |
| `CPU_TYPE_POWERPC64` | `integer` | `16777234` |
| `CPU_TYPE_SPARC` | `integer` | `14` |
| `CPU_TYPE_X86` | `integer` | `7` |
| `CPU_TYPE_X86_64` | `integer` | `16777223` |
| `FAT_CIGAM` | `integer` | `3199925962` |
| `FAT_CIGAM_64` | `integer` | `3216703178` |
| `FAT_MAGIC` | `integer` | `3405691582` |
| `FAT_MAGIC_64` | `integer` | `3405691583` |
| `MH_BUNDLE` | `integer` | `8` |
| `MH_CIGAM` | `integer` | `3472551422` |
| `MH_CIGAM_64` | `integer` | `3489328638` |
| `MH_CORE` | `integer` | `4` |
| `MH_DSYM` | `integer` | `10` |
| `MH_DYLIB` | `integer` | `6` |
| `MH_DYLIB_STUB` | `integer` | `9` |
| `MH_DYLINKER` | `integer` | `7` |
| `MH_EXECUTE` | `integer` | `2` |
| `MH_FVMLIB` | `integer` | `3` |
| `MH_KEXT_BUNDLE` | `integer` | `11` |
| `MH_MAGIC` | `integer` | `4277009102` |
| `MH_MAGIC_64` | `integer` | `4277009103` |
| `MH_OBJECT` | `integer` | `1` |
| `MH_PRELOAD` | `integer` | `5` |
| `SECTION_ATTRIBUTES` | `integer` | `4294967040` |
| `SECTION_TYPE` | `integer` | `255` |
| `S_16BYTE_LITERALS` | `integer` | `14` |
| `S_4BYTE_LITERALS` | `integer` | `3` |
| `S_8BYTE_LITERALS` | `integer` | `4` |
| `S_ATTR_DEBUG` | `integer` | `33554432` |
| `S_ATTR_EXT_RELOC` | `integer` | `512` |
| `S_ATTR_LIVE_SUPPORT` | `integer` | `134217728` |
| `S_ATTR_LOC_RELOC` | `integer` | `256` |
| `S_ATTR_NO_DEAD_STRIP` | `integer` | `268435456` |
| `S_ATTR_NO_TOC` | `integer` | `1073741824` |
| `S_ATTR_PURE_INSTRUCTIONS` | `integer` | `2147483648` |
| `S_ATTR_SELF_MODIFYING_CODE` | `integer` | `67108864` |
| `S_ATTR_SOME_INSTRUCTIONS` | `integer` | `1024` |
| `S_ATTR_STRIP_STATIC_SYMS` | `integer` | `536870912` |
| `S_COALESCED` | `integer` | `11` |
| `S_CSTRING_LITERALS` | `integer` | `2` |
| `S_DTRACE_DOF` | `integer` | `15` |
| `S_GB_ZEROFILL` | `integer` | `12` |
| `S_INTERPOSING` | `integer` | `13` |
| `S_LAZY_DYLIB_SYMBOL_POINTERS` | `integer` | `16` |
| `S_LAZY_SYMBOL_POINTERS` | `integer` | `7` |
| `S_LITERAL_POINTERS` | `integer` | `5` |
| `S_MOD_INIT_FUNC_POINTERS` | `integer` | `9` |
| `S_MOD_TERM_FUNC_POINTERS` | `integer` | `10` |
| `S_NON_LAZY_SYMBOL_POINTERS` | `integer` | `6` |
| `S_REGULAR` | `integer` | `0` |
| `S_SYMBOL_STUBS` | `integer` | `8` |
| `S_THREAD_LOCAL_INIT_FUNCTION_POINTERS` | `integer` | `21` |
| `S_THREAD_LOCAL_REGULAR` | `integer` | `17` |
| `S_THREAD_LOCAL_VARIABLES` | `integer` | `19` |
| `S_THREAD_LOCAL_VARIABLE_POINTERS` | `integer` | `20` |
| `S_THREAD_LOCAL_ZEROFILL` | `integer` | `18` |
| `S_ZEROFILL` | `integer` | `1` |

## Enums

### DeviceType

Constants exposed under `macho` (e.g., `macho.MACOSX`).

| Name | Value |
| --- | --- |
| `MACOSX` | `36` |
| `IPHONEOS` | `37` |
| `TVOS` | `47` |
| `WATCHOS` | `48` |
