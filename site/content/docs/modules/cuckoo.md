---
title: "cuckoo"
description: ""
summary: ""
date: 2026-11-30T12:00:00+00:00
lastmod: 2026-11-30T12:00:00+00:00
draft: false
menu:
  docs:
    parent: ""
    identifier: "cuckoo-module"
weight: 250
toc: true
seo:
  title: "" # custom title (optional)
  description: "" # custom description (recommended)
  canonical: "" # custom canonical URL (optional)
  noindex: false # false (default) or true
---

The `cuckoo` module lets you write rules based on the behavior of a file
observed in the [Cuckoo Sandbox](https://cuckoosandbox.org/), instead of on
the bytes it contains. It doesn't look at the scanned data at all. It reads
the JSON report produced by Cuckoo for that file and exposes functions that
check whether the sample resolved some domain, sent some HTTP request, created
some mutex, or accessed some file or registry key.

{{< callout context="note" title="Providing the report">}}

The Cuckoo report is passed to the module as metadata, separately from the
data being scanned. With the command-line tool, use the `--module-data`
(`-x`) option:

```shell
yr scan -x cuckoo=report.json rules.yar sample.exe
```

With the Python API, use `ScanOptions.set_module_metadata`:

```python
options = yara_x.ScanOptions()
options.set_module_metadata("cuckoo", open("report.json", "rb").read())
scanner.scan_file_with_options("sample.exe", options)
```

When no report is provided, every function in this module returns `0`. When
the report is not valid JSON, the scan fails with an error.

{{< /callout >}}

-------

## Functions

Every function returns the number of entries in the report that satisfy the
condition. In a boolean context, any value other than `0` is true, so the
functions can be used directly as conditions, but they can also be compared
with a number.

Example:

`cuckoo.network.dns_lookup(/\.example\.com$/) > 2`

### network.dns_lookup(regexp)

Returns the number of DNS lookups in the report where the domain matches
`regexp`. Both the `network.domains` section of the report and the
`network.dns` section of older reports are supported.

Example:

`cuckoo.network.dns_lookup(/checkip\.dyndns\.org/)`

### network.http_request(regexp)

Returns the number of HTTP requests, with any method, where the URI matches
`regexp`.

Example:

`cuckoo.network.http_request(/checkip\.dyndns\.org/)`

### network.http_get(regexp)

Like [network.http_request(regexp)](#networkhttp_requestregexp), but only
counts `GET` requests.

Example:

`cuckoo.network.http_get(/checkip\.dyndns\.org/)`

### network.http_post(regexp)

Like [network.http_request(regexp)](#networkhttp_requestregexp), but only
counts `POST` requests.

Example:

`cuckoo.network.http_post(/\/gate\.php$/)`

### network.http_user_agent(regexp)

Returns the number of HTTP requests where the `User-Agent` header matches
`regexp`.

Example:

`cuckoo.network.http_user_agent(/Indy Library/)`

### network.tcp(regexp, port)

Returns the number of TCP connections to the destination `port` where either
the destination IP address or the destination domain matches `regexp`.

Example:

`cuckoo.network.tcp(/^216\.146\.38\.70$/, 80)`

### network.udp(regexp, port)

Returns the number of UDP connections to the destination `port` where either
the destination IP address or the destination domain matches `regexp`.

Example:

`cuckoo.network.udp(/10\.0\.2\.\d/, 53)`

### network.host(regexp)

Returns the number of hosts contacted by the sample, as listed in the
`network.hosts` section of the report, that match `regexp`. In Cuckoo reports
these are IP addresses.

Example:

`cuckoo.network.host(/65\.55\.56\.206/)`

### sync.mutex(regexp)

Returns the number of mutexes used by the sample whose name matches `regexp`.

Example:

`cuckoo.sync.mutex(/ShimCacheMutex/)`

### filesystem.file_access(regexp)

Returns the number of files accessed by the sample whose path matches
`regexp`.

Example:

`cuckoo.filesystem.file_access(/install\.rdf$/)`

### registry.key_access(regexp)

Returns the number of registry keys accessed by the sample whose path matches
`regexp`.

Example:

`cuckoo.registry.key_access(/LanmanServer/)`
