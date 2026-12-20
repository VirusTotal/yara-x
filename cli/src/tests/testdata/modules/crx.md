# crx

Parses Chrome Extension (CRX) packages and exposes their metadata.

## Fields

| Field | Type | Description |
| --- | --- | --- |
| `crx_version` | `integer` | Format version of the CRX package. |
| `description` | `string` | Processed extension description extracted from the manifest. |
| `header_size` | `integer` | Size in bytes of the binary CRX header. |
| `homepage_url` | `string` | Homepage URL string defined inside the manifest. |
| `host_permissions` | `string[]` | Required host access permissions defined inside the manifest. |
| `id` | `string` | Standard 32-character extension ID string. |
| `is_crx` | `bool` | True if the file is a valid Chrome Extension (CRX) package. |
| `minimum_chrome_version` | `string` | Minimum Chrome version requirement string from the manifest. |
| `name` | `string` | Processed extension name extracted from the manifest. |
| `optional_host_permissions` | `string[]` | Optional host access permissions defined inside the manifest. |
| `optional_permissions` | `string[]` | Optional runtime permissions defined inside the manifest. |
| `permissions` | `string[]` | Required runtime permissions defined inside the manifest. |
| `raw_description` | `string` | Raw unparsed extension description extracted from the manifest. |
| `raw_name` | `string` | Raw unparsed extension name extracted from the manifest. |
| `signatures` | [`CrxSignature`](#crxsignature)[] | Cryptographic signatures validating the package. |
| `version` | `string` | Extension version string extracted from the manifest. |

## Functions

### `permhash() -> string`

Returns the SHA-256 hash of the permissions in the manifest.

## Types

### CrxSignature

| Field | Type | Description |
| --- | --- | --- |
| `key` | `string` | Public key or identifier string used in the signature. |
| `verified` | `bool` | True if the cryptographic signature successfully verified. |
