# lnk

Parses Windows Shortcut (LNK) files and exposes target paths, attributes, and shell items.

## Fields

| Field | Type | Description |
| --- | --- | --- |
| `access_time` | `integer` | Time when the LNK file was last accessed. |
| `cmd_line_args` | `string` | Command-line arguments that are specified when activating the link target. |
| `common_path_suffix` | `string` | String used to construct the full path to the link target by being appended to the local_base_path field. |
| `creation_time` | `integer` | Time when the LNK file was created. |
| `drive_serial_number` | `integer` | Drive serial number of the volume the link target is stored on. |
| `drive_type` | [`DriveType`](#drivetype) | Type of drive the link is stored on. |
| `file_attributes` | `integer` | Attributes of the link target file. |
| `file_size` | `integer` | Size of the target file in bytes. The target file is the file that this link references to. If the link target file is larger than 0xFFFFFFFF, this value specifies the least significant 32 bits of the link target file size. |
| `icon_index` | `integer` | Index of the icon that is associated to the link, within an icon location. |
| `icon_location` | `string` | Location where the icon associated to the link is found. This is usually an EXE or DLL file that contains the icon among its resources. The specific icon to be used is indicated by the `icon_index` field. |
| `is_lnk` | `bool` | True if the file is a LNK file. |
| `local_base_path` | `string` | String used to construct the full path to the link target by appending the common_path_suffix field. |
| `name` | `string` | A description of the shortcut that is displayed to end users to identify the purpose of the link. |
| `overlay_offset` | `integer` | Offset within the LNK file where the overlay starts. |
| `overlay_size` | `integer` | Size in bytes of any extra data appended to the LNK file. |
| `relative_path` | `string` | Location of the link target relative to the LNK file. |
| `show_command` | [`ShowCommand`](#showcommand) | Expected window state of an application launched by this link. |
| `target_id_list` | [`ShellItem`](#shellitem)[] | Shell items parsed from the link target ID list (LINKTARGET_IDLIST). This list describes the target of the shortcut as a chain of shell items (root folder, volume, file entry, control panel item, etc.). |
| `tracker_data` | [`TrackerData`](#trackerdata) | Distributed link tracker information. |
| `volume_label` | `string` | Volume label of the drive the link target is stored on. |
| `working_dir` | `string` | Path of the working directory to be used when activating the link target. |
| `write_time` | `integer` | Time when the LNK files was last modified. |

## Types

### ShellItem

| Field | Type | Description |
| --- | --- | --- |
| `cpl_file_path` | `string` | Path to the control panel CPL file. Populated for control panel CPL file shell items (item_type CONTROL_PANEL_CPL). |
| `data` | `string` | The raw class type specific data of the shell item: all the bytes that follow the class type indicator byte. Always populated, which allows rules to match on shell items whose type is not decoded into a dedicated field below. |
| `file_entry_name` | `string` | File or directory name. Populated for file entry shell items (item_type FILE_ENTRY). |
| `item_type` | [`ShellItemType`](#shellitemtype) | Type (category) of the shell item, derived from the class type indicator byte. Always set for every shell item: when the class type indicator maps to a known category, the corresponding enum variant is used; otherwise, the raw class type indicator byte is stored as an unknown value. |
| `network_location` | `string` | Network location (usually a UNC path). Populated for network location shell items (item_type NETWORK_LOCATION). |
| `root_folder_id` | `string` | Shell folder identifier (a GUID). Populated for root folder shell items (item_type ROOT_FOLDER). |
| `volume_id` | `string` | Volume identifier (a GUID). Populated for volume shell items (item_type VOLUME) that carry an identifier instead of a name. |
| `volume_name` | `string` | Volume name. Populated for volume shell items (item_type VOLUME) that carry a name. |

### TrackerData

| Field | Type | Description |
| --- | --- | --- |
| `droid_birth_file_id` | `string` |  |
| `droid_birth_volume_id` | `string` |  |
| `droid_file_id` | `string` |  |
| `droid_volume_id` | `string` |  |
| `machine_id` | `string` |  |
| `version` | `integer` |  |

## Constants

| Name | Type | Value |
| --- | --- | --- |
| `FILE_ATTRIBUTE_ARCHIVE` | `integer` | `32` |
| `FILE_ATTRIBUTE_COMPRESSED` | `integer` | `2048` |
| `FILE_ATTRIBUTE_DIRECTORY` | `integer` | `16` |
| `FILE_ATTRIBUTE_ENCRYPTED` | `integer` | `16384` |
| `FILE_ATTRIBUTE_HIDDEN` | `integer` | `2` |
| `FILE_ATTRIBUTE_NORMAL` | `integer` | `128` |
| `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` | `integer` | `8192` |
| `FILE_ATTRIBUTE_OFFLINE` | `integer` | `4096` |
| `FILE_ATTRIBUTE_READONLY` | `integer` | `1` |
| `FILE_ATTRIBUTE_REPARSE_POINT` | `integer` | `1024` |
| `FILE_ATTRIBUTE_SPARSE_FILE` | `integer` | `512` |
| `FILE_ATTRIBUTE_SYSTEM` | `integer` | `4` |
| `FILE_ATTRIBUTE_TEMPORARY` | `integer` | `256` |
| `RESERVED_1` | `integer` | `8` |
| `RESERVED_2` | `integer` | `64` |

## Enums

### DriveType

Constants exposed under `lnk.DriveType` (e.g., `lnk.DriveType.UNKNOWN`).

| Name | Value |
| --- | --- |
| `UNKNOWN` | `0` |
| `NO_ROOT_DIR` | `1` |
| `REMOVABLE` | `2` |
| `FIXED` | `3` |
| `REMOTE` | `4` |
| `CDROM` | `5` |
| `RAMDISK` | `6` |

### ShellItemType

Constants exposed under `lnk.ShellItemType` (e.g., `lnk.ShellItemType.CONTROL_PANEL_CPL`).

| Name | Value |
| --- | --- |
| `CONTROL_PANEL_CPL` | `0` |
| `CONTROL_PANEL_CATEGORY` | `1` |
| `ROOT_FOLDER` | `31` |
| `VOLUME` | `32` |
| `FILE_ENTRY` | `48` |
| `NETWORK_LOCATION` | `64` |
| `COMPRESSED_FOLDER` | `82` |
| `URI` | `97` |
| `CONTROL_PANEL` | `113` |
| `PRINTERS` | `114` |
| `COMMON_PLACES_FOLDER` | `115` |
| `USERS_FILES_FOLDER` | `116` |

### ShowCommand

Constants exposed under `lnk.ShowCommand` (e.g., `lnk.ShowCommand.NORMAL`).

| Name | Value |
| --- | --- |
| `NORMAL` | `1` |
| `MAXIMIZED` | `3` |
| `MIN_NO_ACTIVE` | `7` |
