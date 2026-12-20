# hash

Provides functions for computing MD5, SHA-1, SHA-256, CRC32, and checksum32 digests.

## Functions

### `checksum32(offset: integer, size: integer) -> integer`

Calculates the 32-bit checksum of a portion of the scanned data.

### `checksum32(s: string) -> integer`

Calculates the 32-bit checksum of a string.

### `crc32(offset: integer, size: integer) -> integer`

Calculates the CRC32 checksum of a portion of the scanned data.

### `crc32(s: string) -> integer`

Calculates the CRC32 checksum of a string.

### `md5(offset: integer, size: integer) -> string`

Calculates the MD5 hash of a portion of the scanned data.

### `md5(s: string) -> string`

Calculates the MD5 hash of a string.

### `sha1(offset: integer, size: integer) -> string`

Calculates the SHA-1 hash of a portion of the scanned data.

### `sha1(s: string) -> string`

Calculates the SHA-1 hash of a string.

### `sha256(offset: integer, size: integer) -> string`

Calculates the SHA-256 hash of a portion of the scanned data.

### `sha256(s: string) -> string`

Calculates the SHA-256 hash of a string.
