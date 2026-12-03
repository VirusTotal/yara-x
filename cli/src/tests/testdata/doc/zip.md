# zip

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
| `compression` | `integer` |  |
| `file_path` | `string` |  |
| `uncompressed_size` | `integer` |  |

## Constants

| Name | Type | Value |
| --- | --- | --- |
| `BZIP2` | `integer` | `12` |
| `DEFLATE64` | `integer` | `9` |
| `DEFLATED` | `integer` | `8` |
| `IMPLODED` | `integer` | `6` |
| `LZMA` | `integer` | `14` |
| `PKWARE_IMPLODING` | `integer` | `10` |
| `REDUCED_1` | `integer` | `2` |
| `REDUCED_2` | `integer` | `3` |
| `REDUCED_3` | `integer` | `4` |
| `REDUCED_4` | `integer` | `5` |
| `SHRUNK` | `integer` | `1` |
| `STORED` | `integer` | `0` |
| `UNKNOWN` | `integer` | `255` |
| `XZ` | `integer` | `95` |
| `ZSTD` | `integer` | `93` |
