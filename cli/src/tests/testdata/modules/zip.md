# zip

Parses ZIP archives and exposes their entry metadata.

## Fields

| Field | Type | Description |
| --- | --- | --- |
| `entries` | [`Entry`](#entry)[] | One entry per file or directory found in the archive. |
| `is_zip` | `bool` | True if the data is a ZIP archive. |

## Types

### Entry

| Field | Type | Description |
| --- | --- | --- |
| `compressed_size` | `integer` | Size of the entry as stored in the archive, in bytes. |
| `compression` | [`Compression`](#compression) | Compression method used for the entry. |
| `file_path` | `string` | Path of the entry as stored in the archive. |
| `uncompressed_size` | `integer` | Size of the entry once decompressed, in bytes. |

## Enums

### Compression

Constants exposed under `zip` (e.g., `zip.STORED`).

| Name | Value |
| --- | --- |
| `STORED` | `0` |
| `SHRUNK` | `1` |
| `REDUCED_1` | `2` |
| `REDUCED_2` | `3` |
| `REDUCED_3` | `4` |
| `REDUCED_4` | `5` |
| `IMPLODED` | `6` |
| `DEFLATED` | `8` |
| `DEFLATE64` | `9` |
| `PKWARE_IMPLODING` | `10` |
| `BZIP2` | `12` |
| `LZMA` | `14` |
| `ZSTD` | `93` |
| `XZ` | `95` |
| `UNKNOWN` | `255` |
