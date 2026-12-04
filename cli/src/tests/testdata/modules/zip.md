# zip

Parses ZIP archives and exposes their entry metadata.

## Fields

| Field | Type | Description |
| --- | --- | --- |
| `entries` | [`Entry`](#entry)[] |  |
| `is_zip` | `bool` |  |

## Types

### Entry

| Field | Type | Description |
| --- | --- | --- |
| `compressed_size` | `integer` |  |
| `compression` | [`Compression`](#compression) |  |
| `file_path` | `string` |  |
| `uncompressed_size` | `integer` |  |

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
