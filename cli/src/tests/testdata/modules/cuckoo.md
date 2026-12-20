# cuckoo

Provides functions for matching against Cuckoo Sandbox behavior reports.

## Functions

### `filesystem.file_access(regexp_id: regexp) -> integer`

Returns true if the Cuckoo contains some file access operation where the
file path matches the given regular expression.

### `network.dns_lookup(regexp_id: regexp) -> integer`

Returns true if the Cuckoo report contains a DNS lookup where the domain
matches the given regular expression.

### `network.host(re: regexp) -> integer`

Returns true if the Cuckoo report contains an HTTP request where the Host
header matches the given regular expression.

### `network.http_get(regexp_id: regexp) -> integer`

Returns true if the Cuckoo report contains an HTTP GET request to some URI
that matches the given regular expression.

### `network.http_post(regexp_id: regexp) -> integer`

Returns true if the Cuckoo report contains an HTTP POST request to some URI
that matches the given regular expression.

### `network.http_request(regexp_id: regexp) -> integer`

Returns true if the Cuckoo report contains an HTTP request (either, GET,
or any other method) to some URI that matches the given regular expression.

### `network.http_user_agent(regexp_id: regexp) -> integer`

Returns true if the Cuckoo report contains an HTTP where the User-Agent
header matches the given regular expression.

### `network.tcp(dst_re: regexp, port: integer) -> integer`

Returns true if the Cuckoo report contains some TCP connection to the
destination `port` where the destination domain matches the given regular
expression

### `network.udp(dst_re: regexp, port: integer) -> integer`

Returns true if the Cuckoo report contains some UDP connection to the
destination `port` where the destination domain matches the given regular
expression

### `registry.key_access(regexp_id: regexp) -> integer`

Returns true if the Cuckoo contains some registry access operation where
the registry key matches the given regular expression.

### `sync.mutex(mutex_re: regexp) -> integer`

Returns true if the Cuckoo contains some mutex operation where the name
of the mutex matches the given regular expression.
