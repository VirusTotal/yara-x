---
title: "dotnet"
description: ""
summary: ""
date: 2023-09-07T16:13:18+02:00
lastmod: 2023-09-07T16:13:18+02:00
draft: false
menu:
  docs:
    parent: ""
    identifier: "dotnet-module"
weight: 300
toc: true
seo:
  title: "" # custom title (optional)
  description: "" # custom description (recommended)
  canonical: "" # custom canonical URL (optional)
  noindex: false # false (default) or true
---

The `dotnet` module allows you to create more fine-grained rules for .NET files
by using attributes and features of the .NET file format. Let's see some
examples:

```
import "dotnet"

rule GetHashCodeMethod {
    condition:
        for any class in dotnet.classes : (
           for any method in class.methods : (
                method.name == "GetHashCode" and
                method.visibility == "public"
           )
        )
}

rule BlobStream {
    condition:
        for any stream in dotnet.streams :( 
            stream.name == "#Blob"
        )
}
```

-------

## Module structure

| Field                        | Type                              |
|------------------------------|-----------------------------------|
| is_dotnet                    | bool                              |
| module_name                  | string                            |
| version                      | string                            |
| number_of_streams            | integer                           |
| number_of_guids              | integer                           |
| number_of_resources          | integer                           |
| number_of_generic_parameters | integer                           |
| number_of_classes            | integer                           |
| number_of_assembly_refs      | integer                           |
| number_of_modulerefs         | integer                           |
| number_of_user_strings       | integer                           |
| number_of_constants          | integer                           |
| number_of_field_offsets      | integer                           |
| typelib                      | string                            |
| streams                      | [Stream](#stream) array           |
| guids                        | string array                      |
| constants                    | string array                      |
| assembly                     | [Assembly](#assembly)             |
| assembly_refs                | [AssemblyRef](#assemblyref) array |
| resources                    | [Resource](#resource) array       |
| classes                      | [Class](#class) array             |
| field_offsets                | integer array                     |
| user_strings                 | string array                      |
| modulerefs                   | string array                      |

The fields that contain the length of some array, like `number_of_streams`, are
deprecated. Use the `.len()` method instead (e.g: `dotnet.streams.len()`). The
same applies to the `number_of_` fields in [Class](#class) and [Method](#method).

### Assembly

This is the structure in the `assembly` field, which contains general
information about the .NET assembly.

| Field   | Type                |
|---------|---------------------|
| name    | string              |
| culture | string              |
| version | [Version](#version) |

#### Example

```
import "dotnet"

rule RDMCOLib {
    condition:
        dotnet.assembly.name == "Interop.RDMCOLib"
}
```

### AssemblyRef

This is the structure of each item in the `assembly_refs` array.

| Field               | Type                |
|---------------------|---------------------|
| name                | string              |
| public_key_or_token | string              |
| version             | [Version](#version) |

#### Example

```
import "dotnet"

rule WindowsFirewallHelper {
    condition:
        for any ref in dotnet.assembly_refs : (
            ref.name == "WindowsFirewallHelper" and
            ref.version.major == 4
        )
}
```

### Class

This is the structure of each item in the `classes` array.

| Field                        | Type                    |
|------------------------------|-------------------------|
| fullname                     | string                  |
| name                         | string                  |
| namespace                    | string                  |
| visibility                   | string                  |
| type                         | string                  |
| abstract                     | bool                    |
| sealed                       | bool                    |
| number_of_base_types         | integer                 |
| number_of_generic_parameters | integer                 |
| number_of_methods            | integer                 |
| base_types                   | string array            |
| generic_parameters           | string array            |
| methods                      | [Method](#method) array |

#### Example

```
import "dotnet"

rule DebugInfoInPDBAttribute {
    condition:
        for any class in dotnet.classes : (
           class.fullname == "Microsoft.VisualC.DebugInfoInPDBAttribute"
        )
}
```

### Method

This is the structure of each item in the `methods` array within each Class.

| Field                        | Type                  |
|------------------------------|-----------------------|
| name                         | string                |
| visibility                   | string                |
| abstract                     | bool                  |
| static                       | bool                  |
| virtual                      | bool                  |
| final                        | bool                  |
| return_type                  | string                |
| number_of_generic_parameters | integer               |
| number_of_parameters         | integer               |
| generic_parameters           | string array          |
| parameters                   | [Param](#param) array |

#### Example

```
import "dotnet"

rule GetHashCode {
    condition:
        for any class in dotnet.classes : (
           for any method in class.methods : (
                method.name == "GetHashCode" and
                method.visibility == "public"
           )
        )
}
```

### Param

This is the structure of each item in the `parameters` array within each Method.

| Field | Type   |
|-------|--------|
| name  | string |
| type  | string |

#### Example

```
import "dotnet"

rule FreezeEvents {
    condition:
        for any class in dotnet.classes : (
           for any method in class.methods : (
                for any param in method.parameters : (
                    param.name == "pFreezeEvents" 
                )
           )
        )
}
```

### Resource

This is the structure of each item in the `resources` array.

| Field  | Type    |
|--------|---------|
| offset | integer |
| length | integer |
| name   | string  |

#### Example

```
import "dotnet"

rule TurboPing {
    condition:
        for any res in dotnet.resources : (
           res.name startswith "TurboPing"
        )
}
```

### Stream

This is the structure of each item in the `streams` array.

| Field  | Type    |
|--------|---------|
| name   | string  |
| offset | integer |
| size   | integer |

#### Example

```
import "dotnet"

rule DarksProtector {
    condition:
        for any stream in dotnet.streams : (
           stream.name == "DarksProtector"
        )
}
```

### Version

| Field           | Type    |
|-----------------|---------|
| major           | integer |
| minor           | integer |
| build_number    | integer |
| revision_number | integer |

