# YARA for Visual Studio Code

This extension brings support for the [YARA](https://virustotal.github.io/yara-x/)
language to Visual Studio Code, powered by the official YARA-X Language Server. It
provides a rich set of features to enhance your YARA rule development workflow.

## Features

*   **Syntax Highlighting**: Advanced, token-based syntax highlighting for YARA rules.
*   **Completions**: Autocompletion for modules, rule identifiers, and more.
*   **Diagnostics**: Real-time error checking and diagnostics to help you write valid rules.
*   **Hover Information**: Hover over any identifier to see its type, documentation, and other information.
*   **Go to Definition**: Navigate to the definition of a rule or pattern.
*   **Find References**: Find all references to a specific rule or identifier.
*   **Code Formatting**: Format your YARA rules according to the standard style.
*   **Rename**: Safely rename rule identifiers and variables across your files.
*   **Document outline**: See a symbol tree of your document for quick navigation.
*   **Code Actions**: Quick fixes and refactoring suggestions.

An image is worth a thousand words...

<p align="center">
<img src="images/demo.gif" width="95%" alt="Demo">
<br/>
<em>(Demo)</em>
</p>

<p align="center">
<img src="images/outline.gif" width="95%" alt="Navigation demo">
<br/>
<em>(Navigation)</em>
</p>

<p align="center">
<img src="images/quickfix.gif" width="95%" alt="Quick fix demo">
<br/>
<em>(Quick fix)</em>
</p>

## Quick Start

1.  Install the extension from the [Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=VirusTotal.yara-x-ls).
2.  Open a `.yara` or `.yar` file.
3.  The extension will automatically activate, and you can start using the features.

## Configuration

This extension provides configurations through VSCode's configuration settings. All configurations are under `YARA.*`.

```json
"YARA.ruleNameValidation": "^APT_.+$",
"YARA.metadataValidation": [
  {
    "identifier": "author",
    "required": true,
    "type": "string"
  },
  {
    "identifier": "version",
    "required": true,
    "type": "integer"
  }
]
```

### `YARA.ruleNameValidation`

Type: `string`
Default: `""` (no validation)

A regular expression that rule names must conform to. If a rule name does not match this pattern, a warning will be 
generated.

### `YARA.metadataValidation`

Type: `array` of objects
Default: `[{"identifier": "author", "required": false, "type": "string"}]`

An array of objects, where each object defines validation rules for a specific metadata field. Each object can have
the following properties:

*   `identifier` (string, required): The name of the metadata field to validate (e.g., `author`, `version`).
*   `required` (boolean, optional): If `true`, the metadata field must be present in the rule. Defaults to `false`.
*   `type` (string, optional): Specifies the expected type of the metadata value. Valid values are
    `"string"`, `"integer"`, `"float"`, `"bool"`, and `"date"`. If the value does not match the specified type, a 
    warning will be generated.
*   `format` (string, optional): When `type` is `"date"`, this property specifies the expected format of the
    date string. The format string supports specifiers like `%Y` (year), `%m` (month), `%d` (day), `%H` (hour),
    `%M` (minute), and `%S` (second). For example, for a date like `"2024-01-25"`, the format should be `"%Y-%m-%d"`.
    For more information see: https://docs.rs/chrono/latest/chrono/format/strftime/index.html
*   `regex` (string, optional): When `type` is `"string"`, this property specifies a regular expression that the
    metadata value must match. Use `^` and `$` to require a full-value match. For example,
    `"^(draft|reviewed|approved)$"` restricts the field to those values. Patterns use Rust's regex syntax.
    For more information see: https://docs.rs/regex/latest/regex/

### `YARA.documentation`

Type: `object`
Default: `{ "showRuleStringsBlock": false, "showRuleConditionBlock": false }`

Controls which sections of a rule are included in documentation popups for Hover and Code Completion:

*   `showRuleStringsBlock` (boolean, optional): If `true`, includes the rule's `strings` section in documentation. Defaults to `false`.
*   `showRuleConditionBlock` (boolean, optional): If `true`, includes the rule's `condition` section in documentation. Defaults to `false`.

For accessing these settings go to the Settings

<p align="center">
<img src="images/settings.gif" width="95%" alt="Demo">
<br/>
<em>(Demo)</em>
</p>
