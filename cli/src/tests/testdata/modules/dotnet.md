# dotnet

Parses .NET assemblies and exposes their metadata, streams, types, and resources.

## Fields

| Field | Type | Description |
| --- | --- | --- |
| `assembly` | [`Assembly`](#assembly) | Structured metadata describing the primary assembly. |
| `assembly_refs` | [`AssemblyRef`](#assemblyref)[] | External assembly elements referenced by the program. |
| `classes` | [`Class`](#class)[] | Defined classes and types structured from the program. |
| `constants` | `string[]` | Internal constants extracted from the binary. |
| `field_offsets` | `integer[]` | Relative offsets describing specific fields. |
| `guids` | `string[]` | Distinct GUID values associated with the executable. |
| `is_dotnet` | `bool` | True if the file is a valid .NET framework executable. |
| `module_name` | `string` | Module name designation extracted from the assembly. |
| `modulerefs` | `string[]` | Descriptive names of external modules imported. |
| `number_of_assembly_refs` | `integer` | Number of external assembly references declared. *(Deprecated: use `dotnet.assembly_refs.len()` instead.)* |
| `number_of_classes` | `integer` | Total count of classes extracted from the executable. *(Deprecated: use `dotnet.classes.len()` instead.)* |
| `number_of_constants` | `integer` | Number of constant elements stored inside the assembly. *(Deprecated: use `dotnet.constants.len()` instead.)* |
| `number_of_field_offsets` | `integer` | Total count of structured field offsets available. *(Deprecated: use `dotnet.field_offsets.len()` instead.)* |
| `number_of_generic_parameters` | `integer` | Count of generic parameters defined inside the assembly. |
| `number_of_guids` | `integer` | Count of unique GUIDs defined within the module. *(Deprecated: use `dotnet.guids.len()` instead.)* |
| `number_of_modulerefs` | `integer` | Number of external module references defined. *(Deprecated: use `dotnet.modulerefs.len()` instead.)* |
| `number_of_resources` | `integer` | Total number of individual resources embedded. *(Deprecated: use `dotnet.resources.len()` instead.)* |
| `number_of_streams` | `integer` | Total count of embedded streams inside the file. *(Deprecated: use `dotnet.streams.len()` instead.)* |
| `number_of_user_strings` | `integer` | Count of strings defined inside the user string heap. *(Deprecated: use `dotnet.user_strings.len()` instead.)* |
| `resources` | [`Resource`](#resource)[] | Specific resources stored directly inside the module. |
| `streams` | [`Stream`](#stream)[] | Individual streams mapped from the metadata root. |
| `typelib` | `string` | Core type library representation identifier string. |
| `user_strings` | `string[]` | String definitions extracted from the user string pool. |
| `version` | `string` | Version string of the embedded module. |

## Types

### Assembly

| Field | Type | Description |
| --- | --- | --- |
| `culture` | `string` | Standard culture setting applicable to the assembly. |
| `name` | `string` | Name of the active assembly. |
| `version` | [`Version`](#version) | Version descriptor assigned to the assembly. |

### AssemblyRef

| Field | Type | Description |
| --- | --- | --- |
| `name` | `string` | Identifier string representing the external assembly. |
| `public_key_or_token` | `string` | Cryptographic key or access token assigned to the assembly. |
| `version` | [`Version`](#version) | Standard version requirement for the referenced assembly. |

### Class

| Field | Type | Description |
| --- | --- | --- |
| `abstract` | `bool` | True if the class is marked as abstract. |
| `base_types` | `string[]` | Distinct base types inherited by this class. |
| `fullname` | `string` | Full namespace and class name descriptor. |
| `generic_parameters` | `string[]` | Defined generic parameters applicable to the class. |
| `methods` | [`Method`](#method)[] | Methods and subroutines implemented within the class. |
| `name` | `string` | Individual class designation name string. |
| `namespace` | `string` | Target namespace string containing the class. |
| `number_of_base_types` | `integer` | Count of inherited base types declared by the class. *(Deprecated: use `base_types.len()` instead.)* |
| `number_of_generic_parameters` | `integer` | Total count of generic parameters specified. *(Deprecated: use `generic_parameters.len()` instead.)* |
| `number_of_methods` | `integer` | Number of methods explicitly defined inside the class. *(Deprecated: use `methods.len()` instead.)* |
| `sealed` | `bool` | True if the class is marked as sealed. |
| `type` | `string` | Categorization of the class type. |
| `visibility` | `string` | Access visibility modifier applied to the class. |

### Method

| Field | Type | Description |
| --- | --- | --- |
| `abstract` | `bool` | True if the function is an abstract definition. |
| `final` | `bool` | True if the function is restricted as final. |
| `generic_parameters` | `string[]` | Distinct generic parameters linked to the method. |
| `name` | `string` | Individual function name string. |
| `number_of_generic_parameters` | `integer` | Count of generic parameters explicitly defined for the method. *(Deprecated: use `generic_parameters.len()` instead.)* |
| `number_of_parameters` | `integer` | Number of individual parameters passed to the method. *(Deprecated: use `parameters.len()` instead.)* |
| `parameters` | [`Param`](#param)[] | Detailed argument definitions accepted by the function. |
| `return_type` | `string` | Standard return type specification string. |
| `static` | `bool` | True if the function is marked as static. |
| `virtual` | `bool` | True if the function acts as a virtual method. |
| `visibility` | `string` | Access visibility scope applied to the method. |

### Param

| Field | Type | Description |
| --- | --- | --- |
| `name` | `string` | Target parameter identifier name string. |
| `type` | `string` | Designated parameter type string. |

### Resource

| Field | Type | Description |
| --- | --- | --- |
| `length` | `integer` | Physical length of the resource inside the binary. |
| `name` | `string` | Descriptive name string of the stored resource. |
| `offset` | `integer` | File offset marking the start of the resource data. |

### Stream

| Field | Type | Description |
| --- | --- | --- |
| `name` | `string` | Descriptive name of the metadata stream. |
| `offset` | `integer` | Address or file offset marking the beginning of the stream. |
| `size` | `integer` | Exact size of the stream inside the binary. |

### Version

| Field | Type | Description |
| --- | --- | --- |
| `build_number` | `integer` | Designated build assignment number. |
| `major` | `integer` | Major format specification number. |
| `minor` | `integer` | Minor format specification number. |
| `revision_number` | `integer` | Internal code revision tracking number. |
