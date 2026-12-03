# pe

## Fields

| Field | Type | Description |
| --- | --- | --- |
| `base_of_code` | `integer` | Relative virtual address (RVA) of the beginning of the code section. |
| `base_of_data` | `integer` | Relative virtual address (RVA) of the beginning of the data section. |
| `characteristics` | `integer` (flags: [`Characteristics`](#characteristics)) | Bitwise flags indicating attributes of the file (e.g., executable, DLL). |
| `checksum` | `integer` | Checksum of the image file. |
| `data_directories` | [`DirEntry`](#direntry)[] | Standard data directories array (e.g., Imports, Exports, Resources). |
| `delayed_import_details` | [`Import`](#import)[] | Delayed library and function import descriptions. |
| `dll_characteristics` | `integer` (flags: [`DllCharacteristics`](#dllcharacteristics)) | Bitwise flags indicating DLL characteristics (e.g., ASLR, DEP). |
| `dll_name` | `string` | Filename of the dynamic-link library, if the image is a DLL. |
| `entry_point` | `integer` | Entry point as a file offset. |
| `entry_point_raw` | `integer` | Entry point as it appears in the PE header (RVA). |
| `export_details` | [`Export`](#export)[] | Exported functions and symbol descriptions. |
| `export_timestamp` | `integer` | Export table timestamp, stored as a Unix epoch time. |
| `file_alignment` | `integer` | Alignment factor used for raw section data on disk (usually 512 bytes). |
| `image_base` | `integer` | Preferred load address of the image when placed in memory. |
| `image_version` | [`Version`](#version) | User-defined version of the binary image. |
| `import_details` | [`Import`](#import)[] | Standard library and function import descriptions. |
| `is_pe` | `bool` | True if the file is a valid PE binary. |
| `is_signed` | `bool` | True if the executable contains a recognized digital signature. |
| `linker_version` | [`Version`](#version) | Version of the linker used to generate the binary. |
| `loader_flags` | `integer` | Flags used by obsolete loaders. |
| `machine` | `integer` | Target architecture of the executable (e.g., x86, x64, ARM). |
| `number_of_delayed_imported_functions` | `integer` | Number of delayed imported functions across all delayed libraries. |
| `number_of_delayed_imports` | `integer` | Number of delayed imported libraries. |
| `number_of_exports` | `integer` | Number of exported symbols. |
| `number_of_imported_functions` | `integer` | Number of imported functions across all imported libraries. |
| `number_of_imports` | `integer` | Number of imported libraries. |
| `number_of_resources` | `integer` | Number of resources contained within the file. *(Deprecated: use `pe.resources.len()` instead.)* |
| `number_of_rva_and_sizes` | `integer` | Number of entries present in the data directories array. |
| `number_of_sections` | `integer` | Number of sections in the PE file. *(Deprecated: use `pe.sections.len()` instead.)* |
| `number_of_signatures` | `integer` | Number of digital signatures found in the file. *(Deprecated: use `pe.signatures.len()` instead.)* |
| `number_of_symbols` | `integer` | Number of entries found in the COFF symbol table. |
| `number_of_version_infos` | `integer` | Number of string-value pairs within the version info resource. |
| `opthdr_magic` | `integer` | Magic number used to identify the optional header structure. |
| `os_version` | [`Version`](#version) | Minimum operating system version required to run the binary. |
| `overlay` | [`Overlay`](#overlay) | Information regarding trailing data not mapped by sections. |
| `pdb_path` | `string` | File path referencing the associated PDB symbol file. |
| `pointer_to_symbol_table` | `integer` | File offset pointing to the COFF symbol table. |
| `resource_timestamp` | `integer` | Unix epoch timestamp of the resource directory. |
| `resource_version` | [`Version`](#version) | Version structure for the resource directory. |
| `resources` | [`Resource`](#resource)[] | Individual resources defined within the binary. |
| `rich_signature` | [`RichSignature`](#richsignature) | Rich header signature containing toolchain usage information. |
| `section_alignment` | `integer` | Alignment factor used for sections loaded in memory (usually 4096 bytes). |
| `sections` | [`Section`](#section)[] | Collection of sections making up the binary. |
| `signatures` | [`Signature`](#signature)[] | Set of digital signatures extracted from the file. |
| `size_of_code` | `integer` | Total size of all sections containing executable code. |
| `size_of_headers` | `integer` | Combined size of all headers up to the first section. |
| `size_of_heap_commit` | `integer` | Initial amount of physical memory committed for the default heap. |
| `size_of_heap_reserve` | `integer` | Total amount of virtual memory reserved for the default heap. |
| `size_of_image` | `integer` | Overall size of the image loaded in memory, including all headers. |
| `size_of_initialized_data` | `integer` | Total size of all sections containing initialized data. |
| `size_of_optional_header` | `integer` | Size of the optional header structure in bytes. |
| `size_of_stack_commit` | `integer` | Initial amount of physical memory committed for the stack. |
| `size_of_stack_reserve` | `integer` | Total amount of virtual memory reserved for the stack. |
| `size_of_uninitialized_data` | `integer` | Total size of all sections containing uninitialized data (BSS). |
| `subsystem` | `integer` | Subsystem required to run this binary (e.g., GUI, CUI). |
| `subsystem_version` | [`Version`](#version) | Minimum subsystem version required to run the binary. |
| `timestamp` | `integer` | Creation timestamp of the image, stored as a Unix epoch time. |
| `version_info` | `map<string, string>` | Map representation of file version information attributes. |
| `version_info_list` | [`KeyValue`](#keyvalue)[] | List containing version information attributes as key-value elements. |
| `win32_version_value` | `integer` | Reserved field, must be set to zero. |

## Functions

### `calculate_checksum() -> integer`

Returns the PE checksum, as calculated by YARA.

This is useful for comparing with the checksum appearing in the PE header
(pe.checksum) in order to verify if the actual checksum matches the one
in the header.

### `delayed_import_rva(dll_name: string, func_name: string) -> integer`

Returns the RVA of a delayed import where the DLL name matches
`dll_name` and the function name matches `func_name`.

Both `dll_name` and `func_name` are case-insensitive.

### `delayed_import_rva(dll_name: string, ordinal: integer) -> integer`

Returns the RVA of an import where the DLL name matches
`dll_name` and the ordinal number is `ordinal`.

`dll_name` is case-insensitive.

### `exports(func_name: regexp) -> bool`

Returns true if the PE file exports a function with a name that matches
the given regular expression.

### `exports(func_name: string) -> bool`

Returns true if the PE file exports a function with the given name.

### `exports(ordinal: integer) -> bool`

Returns true if the PE file exports a function with the given ordinal.

### `exports_index(func_name: regexp) -> integer`

Returns true if the PE file exports a function with a name that matches
the given regular expression.

### `exports_index(func_name: string) -> integer`

Returns true if the PE file exports a function with the given name.

### `exports_index(ordinal: integer) -> integer`

Returns true if the PE file exports a function with the given ordinal.

### `imphash() -> string`

Returns the PE import hash.

The import hash represents the MD5 checksum of the PE's import table
following a normalization process. PE files sharing the same import hash
import precisely identical functions from the same DLLs. This characteristic
often signifies file similarity, despite not being byte-for-byte identical.
For additional details, refer to:
https://www.mandiant.com/resources/blog/tracking-malware-import-hashing

The resulting hash string is consistently in lowercase.

### `import_rva(dll_name: string, func_name: string) -> integer`

Returns the RVA of an import where the DLL name matches
`dll_name` and the function name matches `func_name`.

Both `dll_name` and `func_name` are case-insensitive.

### `import_rva(dll_name: string, ordinal: integer) -> integer`

Returns the RVA of an import where the DLL name matches
`dll_name` and the ordinal number is `ordinal`.

`dll_name` is case-insensitive.

### `imports(dll_name: regexp, func_name: regexp) -> integer`

Returns the number of imported functions where the function's name matches
`func_name` and the DLL name matches `dll_name`.

Both `dll_name` and `func_name` are case-sensitive unless you use the "/i"
modifier in the regexp, as shown in the example below.

### `imports(dll_name: string, func_name: string) -> bool`

Returns true if the PE imports `func_name` from `dll_name`.

Both `func_name` and `dll_name` are case-insensitive.

### `imports(dll_name: string, ordinal: integer) -> integer`

Returns true if the PE imports `ordinal` from `dll_name`.

`dll_name` is case-insensitive.

### `imports(dll_name: string) -> integer`

Returns the number of functions imported by the PE from `dll_name`.

`dll_name` is case-insensitive.

### `imports(import_flags: integer, dll_name: regexp, func_name: regexp) -> integer`

Returns the number of imported functions where the function's name matches
`func_name` and the DLL name matches `dll_name`.

Both `dll_name` and `func_name` are case-sensitive unless you use the "/i"
modifier in the regexp, as shown in the example below. See [`imports_dll`]
for details about the `import_flags` argument.

### `imports(import_flags: integer, dll_name: string, func_name: string) -> bool`

Returns true if the PE imports `func_name` from `dll_name`.

Both `func_name` and `dll_name` are case-insensitive. See [`imports_dll`]
for details about the `import_flags` argument.

### `imports(import_flags: integer, dll_name: string, ordinal: integer) -> bool`

Returns true if the PE imports `ordinal` from `dll_name`.

`dll_name` is case-insensitive. See [`imports_dll`] for details about
the `import_flags` argument.

### `imports(import_flags: integer, dll_name: string) -> integer`

Returns the number of functions imported by the PE from `dll_name`.

`dll_name` is case-insensitive. `import_flags` specify the types of
import which should be taken into account. This value can be composed
by a bitwise OR of the following values:

* `pe.IMPORT_STANDARD` : standard import only
* `pe.IMPORT_DELAYED` : delayed imports only
* `pe.IMPORT_ANY` : both standard and delayed imports

### `is_32bit() -> bool`

Returns true if the file is a 32-bit PE.

### `is_64bit() -> bool`

Returns true if the file is a 64-bit PE.

### `is_dll() -> bool`

Returns true if the file is dynamic link library (DLL)

### `language(lang: integer) -> bool`

Returns true if the PE contains some resource with the specified language
identifier.

Language identifiers are the lowest 8-bit of locale identifiers and can
be found here:
https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/available-language-packs-for-windows?view=windows-11

### `locale(loc: integer) -> bool`

Returns true if the PE contains some resource with the specified locale
identifier.

Locale identifiers are 16-bit integers and can be found here:
https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/available-language-packs-for-windows?view=windows-11

### `offset_to_rva(offset: integer) -> integer`

Convert a file offset to a relative virtual address (RVA).

### `rva_to_offset(rva: integer) -> integer`

Convert a relative virtual address (RVA) to a file offset.

### `section_index(name: string) -> integer`

Returns the index in the section table of the first section with the given
name.

### `section_index(offset: integer) -> integer`

Returns the index in the section table of the first section that contains
the given file offset.

## Types

### Certificate

| Field | Type | Description |
| --- | --- | --- |
| `algorithm` | `string` | Public key cryptographic algorithm string. |
| `algorithm_oid` | `string` | Public key cryptographic algorithm OID. |
| `issuer` | `string` | Issuer of this individual certificate. |
| `not_after` | `integer` | End date of the certificate validity period. |
| `not_before` | `integer` | Start date of the certificate validity period. |
| `serial` | `string` | Unique serial number of the certificate. |
| `subject` | `string` | Intended subject of this certificate. |
| `thumbprint` | `string` | Thumbprint identifying the certificate. |
| `version` | `integer` | Internal format version of the certificate. |

### CounterSignature

| Field | Type | Description |
| --- | --- | --- |
| `chain` | [`Certificate`](#certificate)[] | Certificate chain associated with the countersigning entity. |
| `digest` | `string` | Hash digest of the countersignature payload. |
| `digest_alg` | `string` | Algorithm used to compute the countersignature digest. |
| `sign_time` | `integer` | Unix timestamp indicating when the signature was countersigned. |
| `verified` | `bool` | True if the countersignature successfully verified. |

### DirEntry

| Field | Type | Description |
| --- | --- | --- |
| `size` | `integer` | Size in bytes of the data directory structure. |
| `virtual_address` | `integer` | Relative virtual address of the data directory structure. |

### Export

| Field | Type | Description |
| --- | --- | --- |
| `forward_name` | `string` | Forwarder string, if the export resolves to a function in another library. |
| `name` | `string` | Name of the exported function. |
| `offset` | `integer` | Physical file offset of the exported function. |
| `ordinal` | `integer` | Ordinal index of the exported function. |
| `rva` | `integer` | Relative virtual address (RVA) pointing to the exported function. |

### Function

| Field | Type | Description |
| --- | --- | --- |
| `name` | `string` | Name of the imported function. |
| `ordinal` | `integer` | Ordinal index of the function. |
| `rva` | `integer` | Relative virtual address (RVA) or offset pointing to the function import thunk. |

### Import

| Field | Type | Description |
| --- | --- | --- |
| `functions` | [`Function`](#function)[] | Individual functions imported from the library. |
| `library_name` | `string` | Target library filename (e.g., "kernel32.dll"). |
| `number_of_functions` | `integer` | Total count of functions imported from this library. |

### KeyValue

| Field | Type | Description |
| --- | --- | --- |
| `key` | `string` | Key identifying the entry. |
| `value` | `string` | String value associated with the key. |

### Overlay

| Field | Type | Description |
| --- | --- | --- |
| `offset` | `integer` | File offset marking the start of the appended overlay content. |
| `size` | `integer` | Total size in bytes of the overlay data. |

### Resource

| Field | Type | Description |
| --- | --- | --- |
| `id` | `integer` | Unique numeric identifier of the resource. |
| `language` | `integer` | Language code assigned to the resource. |
| `language_string` | `string` | Text representation of the resource language. |
| `length` | `integer` | Size of the resource content in bytes. |
| `name_string` | `string` | Text representation of the resource name. |
| `offset` | `integer` | File offset pointing to the resource data. |
| `rva` | `integer` | Relative virtual address (RVA) of the resource data. |
| `type` | `integer` | Standard resource type classification (e.g., ICON, VERSION). |
| `type_string` | `string` | Text representation of the resource type for custom classifications. |

### RichSignature

| Field | Type | Description |
| --- | --- | --- |
| `clear_data` | `string` | Cleartext decrypted bytes of the Rich signature. |
| `key` | `integer` | Numerical XOR key utilized to decrypt the Rich signature. |
| `length` | `integer` | Total length in bytes of the Rich signature block. |
| `offset` | `integer` | Relative file offset marking the start of the Rich signature. |
| `raw_data` | `string` | Obfuscated binary bytes of the Rich signature. |
| `tools` | [`RichTool`](#richtool)[] | Individual tools and build utilities referenced in the signature. |

#### Methods

##### `toolid(toolid: integer, version: integer) -> integer`

Returns the number of toolid records matching the given toolid and version.

##### `toolid(toolid: integer) -> integer`

Returns the number of toolid records with the given toolid.

##### `version(version: integer, toolid: integer) -> integer`

Returns the number of toolid records matching the given toolid and version.

##### `version(version: integer) -> integer`

Returns the number of toolid records matching the given version.

### RichTool

| Field | Type | Description |
| --- | --- | --- |
| `times` | `integer` | Number of times the tool was invoked to build objects in the final binary. |
| `toolid` | `integer` | Identifier corresponding to the compilation tool. |
| `version` | `integer` | Internal version of the tool. |

### Section

| Field | Type | Description |
| --- | --- | --- |
| `characteristics` | `integer` (flags: [`SectionCharacteristics`](#sectioncharacteristics)) | Characteristics and access attributes of the section. |
| `full_name` | `string` | For section names longer than 8 bytes, the name in the section table (and in the `name` field) contains a forward slash (/) followed by an ASCII representation of a decimal number that is an offset into the string table. (examples: "/4", "/123") This mechanism is described in the MSDN and used by GNU compilers. When this scenario occurs, the `full_name` field holds the actual section name. In all other cases, it simply duplicates the content of the `name` field. See: https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-image_section_header#members |
| `name` | `string` | Section name as listed in the section table. The data type is `bytes` instead of `string` so that it can accommodate invalid UTF-8 content. The length is 8 bytes at most. |
| `number_of_line_numbers` | `integer` | Total count of line-number records for the section. |
| `number_of_relocations` | `integer` | Total count of relocation records for the section. |
| `pointer_to_line_numbers` | `integer` | File pointer referencing the section's line-number entries. |
| `pointer_to_relocations` | `integer` | File pointer referencing the section's relocation entries. |
| `raw_data_offset` | `integer` | File offset to the section data on disk. |
| `raw_data_size` | `integer` | Physical size of the section stored on disk. |
| `virtual_address` | `integer` | Virtual address of the section loaded in memory, relative to the image base. |
| `virtual_size` | `integer` | Total virtual size occupied by the section in memory. |

### Signature

| Field | Type | Description |
| --- | --- | --- |
| `algorithm` | `string` | Public key algorithm identifier string. |
| `algorithm_oid` | `string` | OID value representing the public key algorithm. |
| `certificates` | [`Certificate`](#certificate)[] | Certificates making up the signing chain. |
| `countersignatures` | [`CounterSignature`](#countersignature)[] | Countersignatures validating the time and source of the primary signature. |
| `digest` | `string` | Content digest generated by the signer. |
| `digest_alg` | `string` | Digest algorithm utilized in the signature process. |
| `file_digest` | `string` | Digest computed directly from the binary payload. |
| `issuer` | `string` | Issuer name specified in the certificate. |
| `not_after` | `integer` | Unix timestamp representing the end of the validity window. |
| `not_before` | `integer` | Unix timestamp representing the start of the validity window. |
| `number_of_certificates` | `integer` | Number of certificates embedded in the signature chain. |
| `number_of_countersignatures` | `integer` | Number of countersignatures associated with this signature. |
| `serial` | `string` | Serial number of the certificate. |
| `signer_info` | [`SignerInfo`](#signerinfo) | Details regarding the primary signer entity. |
| `subject` | `string` | Subject name specified in the certificate. |
| `thumbprint` | `string` | Unique thumbprint value of the certificate. |
| `verified` | `bool` | True if the cryptographic verification of the signature succeeded. |
| `version` | `integer` | Internal version format of the digital signature. |

#### Methods

##### `valid_on(timestamp: integer) -> bool`

Returns true if the signature was valid on the date indicated by `timestamp`.

### SignerInfo

| Field | Type | Description |
| --- | --- | --- |
| `chain` | [`Certificate`](#certificate)[] | Certificate chain validating the signer. |
| `digest` | `string` | Hash digest calculated by the primary signer. |
| `digest_alg` | `string` | Algorithm used to generate the signer digest. |
| `more_info` | `string` | URL containing supplemental details about the software. |
| `program_name` | `string` | Program description extracted from the SpcSpOpusInfo block. |

### Version

| Field | Type | Description |
| --- | --- | --- |
| `major` | `integer` | Major version number. |
| `minor` | `integer` | Minor version number. |

## Flags

### Characteristics

Bitmask constants exposed under `pe` (e.g., `pe.RELOCS_STRIPPED`).

| Name | Value |
| --- | --- |
| `RELOCS_STRIPPED` | `0x0001` |
| `EXECUTABLE_IMAGE` | `0x0002` |
| `LINE_NUMS_STRIPPED` | `0x0004` |
| `LOCAL_SYMS_STRIPPED` | `0x0008` |
| `AGGRESIVE_WS_TRIM` | `0x0010` |
| `LARGE_ADDRESS_AWARE` | `0x0020` |
| `BYTES_REVERSED_LO` | `0x0080` |
| `MACHINE_32BIT` | `0x0100` |
| `DEBUG_STRIPPED` | `0x0200` |
| `REMOVABLE_RUN_FROM_SWAP` | `0x0400` |
| `NET_RUN_FROM_SWAP` | `0x0800` |
| `SYSTEM` | `0x1000` |
| `DLL` | `0x2000` |
| `UP_SYSTEM_ONLY` | `0x4000` |
| `BYTES_REVERSED_HI` | `0x8000` |

### DllCharacteristics

Bitmask constants exposed under `pe` (e.g., `pe.HIGH_ENTROPY_VA`).

| Name | Value |
| --- | --- |
| `HIGH_ENTROPY_VA` | `0x0020` |
| `DYNAMIC_BASE` | `0x0040` |
| `FORCE_INTEGRITY` | `0x0080` |
| `NX_COMPAT` | `0x0100` |
| `NO_ISOLATION` | `0x0200` |
| `NO_SEH` | `0x0400` |
| `NO_BIND` | `0x0800` |
| `APPCONTAINER` | `0x1000` |
| `WDM_DRIVER` | `0x2000` |
| `GUARD_CF` | `0x4000` |
| `TERMINAL_SERVER_AWARE` | `0x8000` |

### SectionCharacteristics

Bitmask constants exposed under `pe` (e.g., `pe.SECTION_SCALE_INDEX`).

| Name | Value |
| --- | --- |
| `SECTION_SCALE_INDEX` | `0x00000001` |
| `SECTION_NO_PAD` | `0x00000008` |
| `SECTION_CNT_CODE` | `0x00000020` |
| `SECTION_CNT_INITIALIZED_DATA` | `0x00000040` |
| `SECTION_CNT_UNINITIALIZED_DATA` | `0x00000080` |
| `SECTION_LNK_OTHER` | `0x00000100` |
| `SECTION_LNK_INFO` | `0x00000200` |
| `SECTION_LNK_REMOVE` | `0x00000800` |
| `SECTION_LNK_COMDAT` | `0x00001000` |
| `SECTION_NO_DEFER_SPEC_EXC` | `0x00004000` |
| `SECTION_GPREL` | `0x00008000` |
| `SECTION_ALIGN_1BYTES` | `0x00100000` |
| `SECTION_ALIGN_2BYTES` | `0x00200000` |
| `SECTION_ALIGN_4BYTES` | `0x00300000` |
| `SECTION_ALIGN_8BYTES` | `0x00400000` |
| `SECTION_ALIGN_16BYTES` | `0x00500000` |
| `SECTION_ALIGN_32BYTES` | `0x00600000` |
| `SECTION_ALIGN_64BYTES` | `0x00700000` |
| `SECTION_ALIGN_128BYTES` | `0x00800000` |
| `SECTION_ALIGN_256BYTES` | `0x00900000` |
| `SECTION_ALIGN_512BYTES` | `0x00a00000` |
| `SECTION_ALIGN_1024BYTES` | `0x00b00000` |
| `SECTION_ALIGN_2048BYTES` | `0x00c00000` |
| `SECTION_ALIGN_4096BYTES` | `0x00d00000` |
| `SECTION_ALIGN_8192BYTES` | `0x00e00000` |
| `SECTION_ALIGN_MASK` | `0x00f00000` |
| `SECTION_LNK_NRELOC_OVFL` | `0x01000000` |
| `SECTION_MEM_DISCARDABLE` | `0x02000000` |
| `SECTION_MEM_NOT_CACHED` | `0x04000000` |
| `SECTION_MEM_NOT_PAGED` | `0x08000000` |
| `SECTION_MEM_SHARED` | `0x10000000` |
| `SECTION_MEM_EXECUTE` | `0x20000000` |
| `SECTION_MEM_READ` | `0x40000000` |
| `SECTION_MEM_WRITE` | `0x80000000` |

## Constants

| Name | Type | Value |
| --- | --- | --- |
| `IMAGE_DIRECTORY_ENTRY_ARCHITECTURE` | `integer` | `7` |
| `IMAGE_DIRECTORY_ENTRY_BASERELOC` | `integer` | `5` |
| `IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT` | `integer` | `11` |
| `IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR` | `integer` | `14` |
| `IMAGE_DIRECTORY_ENTRY_COPYRIGHT` | `integer` | `7` |
| `IMAGE_DIRECTORY_ENTRY_DEBUG` | `integer` | `6` |
| `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT` | `integer` | `13` |
| `IMAGE_DIRECTORY_ENTRY_EXCEPTION` | `integer` | `3` |
| `IMAGE_DIRECTORY_ENTRY_EXPORT` | `integer` | `0` |
| `IMAGE_DIRECTORY_ENTRY_GLOBALPTR` | `integer` | `8` |
| `IMAGE_DIRECTORY_ENTRY_IAT` | `integer` | `12` |
| `IMAGE_DIRECTORY_ENTRY_IMPORT` | `integer` | `1` |
| `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG` | `integer` | `10` |
| `IMAGE_DIRECTORY_ENTRY_RESOURCE` | `integer` | `2` |
| `IMAGE_DIRECTORY_ENTRY_SECURITY` | `integer` | `4` |
| `IMAGE_DIRECTORY_ENTRY_TLS` | `integer` | `9` |
| `IMAGE_NT_OPTIONAL_HDR32_MAGIC` | `integer` | `267` |
| `IMAGE_NT_OPTIONAL_HDR64_MAGIC` | `integer` | `523` |
| `IMAGE_ROM_OPTIONAL_HDR_MAGIC` | `integer` | `263` |
| `IMPORT_ANY` | `integer` | `3` |
| `IMPORT_DELAYED` | `integer` | `2` |
| `IMPORT_STANDARD` | `integer` | `1` |
| `MACHINE_ALPHA` | `integer` | `388` |
| `MACHINE_ALPHA64` | `integer` | `644` |
| `MACHINE_AM33` | `integer` | `467` |
| `MACHINE_AMD64` | `integer` | `34404` |
| `MACHINE_ARM` | `integer` | `448` |
| `MACHINE_ARM64` | `integer` | `43620` |
| `MACHINE_ARM64EC` | `integer` | `42561` |
| `MACHINE_ARM64X` | `integer` | `42574` |
| `MACHINE_ARMNT` | `integer` | `452` |
| `MACHINE_AXP64` | `integer` | `644` |
| `MACHINE_CEE` | `integer` | `49390` |
| `MACHINE_CEF` | `integer` | `3311` |
| `MACHINE_EBC` | `integer` | `3772` |
| `MACHINE_I386` | `integer` | `332` |
| `MACHINE_IA64` | `integer` | `512` |
| `MACHINE_LOONGARCH32` | `integer` | `25138` |
| `MACHINE_LOONGARCH64` | `integer` | `25188` |
| `MACHINE_M32R` | `integer` | `36929` |
| `MACHINE_MIPS16` | `integer` | `614` |
| `MACHINE_MIPSFPU` | `integer` | `870` |
| `MACHINE_MIPSFPU16` | `integer` | `1126` |
| `MACHINE_POWERPC` | `integer` | `496` |
| `MACHINE_POWERPCFP` | `integer` | `497` |
| `MACHINE_R10000` | `integer` | `360` |
| `MACHINE_R3000` | `integer` | `354` |
| `MACHINE_R3000BE` | `integer` | `352` |
| `MACHINE_R4000` | `integer` | `358` |
| `MACHINE_RISCV128` | `integer` | `20776` |
| `MACHINE_RISCV32` | `integer` | `20530` |
| `MACHINE_RISCV64` | `integer` | `20580` |
| `MACHINE_SH3` | `integer` | `418` |
| `MACHINE_SH3DSP` | `integer` | `419` |
| `MACHINE_SH3E` | `integer` | `420` |
| `MACHINE_SH4` | `integer` | `422` |
| `MACHINE_SH5` | `integer` | `424` |
| `MACHINE_TARGET_HOST` | `integer` | `1` |
| `MACHINE_THUMB` | `integer` | `450` |
| `MACHINE_TRICORE` | `integer` | `1312` |
| `MACHINE_UNKNOWN` | `integer` | `0` |
| `MACHINE_WCEMIPSV2` | `integer` | `361` |
| `RESOURCE_TYPE_ACCELERATOR` | `integer` | `9` |
| `RESOURCE_TYPE_ANICURSOR` | `integer` | `21` |
| `RESOURCE_TYPE_ANIICON` | `integer` | `22` |
| `RESOURCE_TYPE_BITMAP` | `integer` | `2` |
| `RESOURCE_TYPE_CURSOR` | `integer` | `1` |
| `RESOURCE_TYPE_DIALOG` | `integer` | `5` |
| `RESOURCE_TYPE_DLGINCLUDE` | `integer` | `17` |
| `RESOURCE_TYPE_FONT` | `integer` | `8` |
| `RESOURCE_TYPE_FONTDIR` | `integer` | `7` |
| `RESOURCE_TYPE_GROUP_CURSOR` | `integer` | `12` |
| `RESOURCE_TYPE_GROUP_ICON` | `integer` | `14` |
| `RESOURCE_TYPE_HTML` | `integer` | `23` |
| `RESOURCE_TYPE_ICON` | `integer` | `3` |
| `RESOURCE_TYPE_MANIFEST` | `integer` | `24` |
| `RESOURCE_TYPE_MENU` | `integer` | `4` |
| `RESOURCE_TYPE_MESSAGETABLE` | `integer` | `11` |
| `RESOURCE_TYPE_PLUGPLAY` | `integer` | `19` |
| `RESOURCE_TYPE_RCDATA` | `integer` | `10` |
| `RESOURCE_TYPE_STRING` | `integer` | `6` |
| `RESOURCE_TYPE_VERSION` | `integer` | `16` |
| `RESOURCE_TYPE_VXD` | `integer` | `20` |
| `SUBSYSTEM_EFI_APPLICATION` | `integer` | `10` |
| `SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER` | `integer` | `11` |
| `SUBSYSTEM_EFI_ROM_IMAGE` | `integer` | `13` |
| `SUBSYSTEM_EFI_RUNTIME_DRIVER` | `integer` | `12` |
| `SUBSYSTEM_NATIVE` | `integer` | `1` |
| `SUBSYSTEM_NATIVE_WINDOWS` | `integer` | `8` |
| `SUBSYSTEM_OS2_CUI` | `integer` | `5` |
| `SUBSYSTEM_POSIX_CUI` | `integer` | `7` |
| `SUBSYSTEM_UNKNOWN` | `integer` | `0` |
| `SUBSYSTEM_WINDOWS_BOOT_APPLICATION` | `integer` | `16` |
| `SUBSYSTEM_WINDOWS_CE_GUI` | `integer` | `9` |
| `SUBSYSTEM_WINDOWS_CUI` | `integer` | `3` |
| `SUBSYSTEM_WINDOWS_GUI` | `integer` | `2` |
| `SUBSYSTEM_XBOX` | `integer` | `14` |
