/*! A Python extension module for YARA-X.

This crate implements a Python module for using YARA-X from Python. It allows
compiling YARA rules and scanning data and files with those rules. Supports
Python 3.8+.

# Usage

```python
import yara_x
rules = yara_x.compile('rule test {strings: $a = "dummy" condition: $a}')
matches = rules.scan(b'some dummy data')
```
 */

#![deny(missing_docs)]
use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::marker::PhantomPinned;
use std::ops::Deref;
use std::path::PathBuf;
use std::pin::Pin;
use std::str::FromStr;
use std::time::Duration;
use std::{io, mem};

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use protobuf::MessageDyn;
use pyo3::buffer::PyUntypedBuffer;
use pyo3::exceptions::{
    PyBufferError, PyException, PyIOError, PyOverflowError, PyTypeError,
    PyValueError,
};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{
    PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PyString,
    PyStringMethods, PyTuple, PyTzInfo,
};
use pyo3::{IntoPyObjectExt, create_exception};
use strum_macros::{Display, EnumString};

use ::yara_x as yrx;
use yara_x_fmt::Indentation;
use yara_x_parser::ast::MetaValue;

fn dict_to_json(dict: Bound<PyAny>) -> PyResult<serde_json::Value> {
    static JSON_DUMPS: PyOnceLock<Py<PyAny>> = PyOnceLock::new();
    let py = dict.py();
    let dumps = JSON_DUMPS.get_or_init(py, || {
        let json_mod = PyModule::import(py, "json").unwrap().unbind();
        json_mod.getattr(py, "dumps").unwrap()
    });
    let json_str: String = dumps.call1(py, (dict,))?.extract(py)?;
    serde_json::from_str(&json_str)
        .map_err(|err| PyValueError::new_err(err.to_string()))
}

#[derive(Debug, Clone, Display, EnumString, PartialEq)]
#[strum(ascii_case_insensitive)]
enum SupportedModules {
    #[cfg(feature = "lnk-module")]
    Lnk,
    #[cfg(feature = "macho-module")]
    Macho,
    #[cfg(feature = "elf-module")]
    Elf,
    #[cfg(feature = "pe-module")]
    Pe,
    #[cfg(feature = "dotnet-module")]
    Dotnet,
    #[cfg(feature = "crx-module")]
    Crx,
    #[cfg(feature = "dex-module")]
    Dex,
}

// These are copies from the checker in the CLI, but exposing them in the API
// for use here seems wrong. Maybe move them to a better place or just keep our
// own copies here?
fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_sha1(s: &str) -> bool {
    s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_md5(s: &str) -> bool {
    s.len() == 32 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Supported metadata types used to add linters to the compiler.
#[pyclass(from_py_object)]
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::upper_case_acronyms)]
enum MetaType {
    STRING,
    INTEGER,
    FLOAT,
    BOOL,
    SHA256,
    SHA1,
    MD5,
    HASH,
}

/// Formats YARA rules.
#[pyclass(unsendable)]
struct Formatter {
    inner: yara_x_fmt::Formatter,
}

#[pymethods]
impl Formatter {
    /// Creates a new [`Formatter`].
    ///
    /// `align_metadata` allows for aligning the equals signs in metadata definitions.
    /// `align_patterns` allows for aligning the equals signs in pattern definitions.
    /// `indent_section_headers` allows for indenting section headers.
    /// `indent_section_contents` allows for indenting section contents.
    /// `indent_spaces` is the number of spaces to use for indentation.
    /// `newline_before_curly_brace` controls whether a newline is inserted before a curly brace.
    /// `empty_line_before_section_header` controls whether an empty line is inserted before a section header.
    /// `empty_line_after_section_header` controls whether an empty line is inserted after a section header.
    #[new]
    #[pyo3(signature = (
        align_metadata = true,
        align_patterns = true,
        indent_section_headers = true,
        indent_section_contents = true,
        indent_spaces = 2,
        newline_before_curly_brace = false,
        empty_line_before_section_header = true,
        empty_line_after_section_header = false
    ))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        align_metadata: bool,
        align_patterns: bool,
        indent_section_headers: bool,
        indent_section_contents: bool,
        indent_spaces: u8,
        newline_before_curly_brace: bool,
        empty_line_before_section_header: bool,
        empty_line_after_section_header: bool,
    ) -> Self {
        Self {
            inner: yara_x_fmt::Formatter::new()
                .align_metadata(align_metadata)
                .align_patterns(align_patterns)
                .indent_section_headers(indent_section_headers)
                .indent_section_contents(indent_section_contents)
                .indentation(if indent_spaces == 0 {
                    Indentation::Tabs
                } else {
                    Indentation::Spaces(indent_spaces as usize)
                })
                .newline_before_curly_brace(newline_before_curly_brace)
                .empty_line_before_section_header(
                    empty_line_before_section_header,
                )
                .empty_line_after_section_header(
                    empty_line_after_section_header,
                ),
        }
    }

    /// Format a YARA rule
    fn format(&self, input: Py<PyAny>, output: Py<PyAny>) -> PyResult<()> {
        self.inner
            .format(PyReader::new(input)?, PyWriter::new(output)?)
            .map_err(|err| PyValueError::new_err(err.to_string()))?;

        Ok(())
    }
}

mod consts {
    use pyo3::prelude::*;
    use pyo3::sync::PyOnceLock;
    use pyo3::types::PyString;
    use pyo3::{Bound, Py, PyResult, Python, intern};

    pub fn read(py: Python<'_>) -> &Bound<'_, PyString> {
        intern!(py, "read")
    }

    pub fn write(py: Python<'_>) -> &Bound<'_, PyString> {
        intern!(py, "write")
    }

    pub fn flush(py: Python<'_>) -> &Bound<'_, PyString> {
        intern!(py, "flush")
    }

    pub fn text_io_base(py: Python<'_>) -> PyResult<&Bound<'_, PyAny>> {
        static INSTANCE: PyOnceLock<Py<PyAny>> = PyOnceLock::new();

        INSTANCE
            .get_or_try_init(py, || {
                let io = PyModule::import(py, "io")?;
                let cls = io.getattr("TextIOBase")?;
                Ok(cls.unbind())
            })
            .map(|x| x.bind(py))
    }
}

struct PyReader {
    obj: Py<PyAny>,
    is_text_io: bool,
    // Buffer to store excess bytes read from Python streams. This is necessary
    // because when reading from a TextIO object, Python's `read(n)` returns up
    // to `n` characters, which can be more than `n` bytes if there are
    // multibyte characters.
    buffer: Vec<u8>,
}

impl PyReader {
    pub fn new(obj: Py<PyAny>) -> PyResult<Self> {
        Python::attach(|py| {
            let obj_bound = obj.bind(py);

            if !obj_bound.hasattr(consts::read(py))? {
                return Err(PyTypeError::new_err(
                    "object does not have a .read() method.",
                ));
            }

            let is_text_io =
                obj_bound.is_instance(consts::text_io_base(py)?)?;

            Ok(Self { obj, is_text_io, buffer: Vec::new() })
        })
    }
}

impl Read for PyReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        // If we have leftover bytes from a previous read, consume them first.
        if !self.buffer.is_empty() {
            let n = std::cmp::min(buf.len(), self.buffer.len());
            buf[..n].copy_from_slice(&self.buffer[..n]);
            self.buffer.drain(..n);
            return Ok(n);
        }

        Python::attach(|py| {
            // Call Python `read` method. We request `buf.len()` units.
            // For text streams, this means `buf.len()` characters.
            let data =
                self.obj.call_method1(py, consts::read(py), (buf.len(),))?;

            let bytes = if self.is_text_io {
                let s = data.extract::<Cow<str>>(py)?;
                s.as_bytes().to_vec()
            } else {
                data.extract::<Cow<[u8]>>(py)?.to_vec()
            };

            if bytes.is_empty() {
                return Ok(0);
            }

            // Copy as many bytes as fit in `buf`.
            let n = std::cmp::min(buf.len(), bytes.len());
            buf[..n].copy_from_slice(&bytes[..n]);

            // If Python returned more bytes than fit in `buf` (due to multi-byte
            // characters in text mode), store the excess in our buffer.
            if n < bytes.len() {
                self.buffer.extend_from_slice(&bytes[n..]);
            }

            Ok(n)
        })
    }
}

struct PyWriter {
    obj: Py<PyAny>,
    is_text_io: bool,
    // Buffer to store incomplete UTF-8 sequences at the end of chunks.
    // This is necessary because the formatter writes data in chunks, and a
    // chunk boundary can fall in the middle of a multi-byte UTF-8 character.
    buffer: Vec<u8>,
}

impl PyWriter {
    pub fn new(obj: Py<PyAny>) -> PyResult<Self> {
        Python::attach(|py| {
            let obj_bound = obj.bind(py);

            if !obj_bound.hasattr(consts::write(py))? {
                return Err(PyTypeError::new_err(
                    "object does not have a .write() method.",
                ));
            }

            let is_text_io =
                obj_bound.is_instance(consts::text_io_base(py)?)?;

            Ok(Self { obj, is_text_io, buffer: Vec::new() })
        })
    }
}

impl Write for PyWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Python::attach(|py| {
            if !self.is_text_io {
                let arg = PyBytes::new(py, buf).into_any();
                let n =
                    self.obj.call_method1(py, consts::write(py), (arg,))?;
                return n.extract(py).map_err(io::Error::from);
            }

            // Append new data to buffer.
            self.buffer.extend_from_slice(buf);

            // Try to convert the buffered data to a valid UTF-8 string.
            match std::str::from_utf8(&self.buffer) {
                Ok(s) => {
                    let arg = PyString::new(py, s).into_any();
                    self.obj.call_method1(py, consts::write(py), (arg,))?;
                    self.buffer.clear();
                    Ok(buf.len())
                }
                Err(e) => {
                    let valid_len = e.valid_up_to();
                    if e.error_len().is_some() {
                        // Real UTF-8 error in the middle of the data.
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            e,
                        ));
                    }
                    // Incomplete UTF-8 sequence at the end of the buffer.
                    // Write the valid part and keep the incomplete part in the buffer.
                    if valid_len > 0 {
                        let s = std::str::from_utf8(&self.buffer[..valid_len])
                            .unwrap();
                        let arg = PyString::new(py, s).into_any();
                        self.obj.call_method1(
                            py,
                            consts::write(py),
                            (arg,),
                        )?;
                        self.buffer.drain(..valid_len);
                    }
                    // We return `buf.len()` because we accepted all bytes (either
                    // wrote them or buffered them).
                    Ok(buf.len())
                }
            }
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Python::attach(|py| {
            self.obj.call_method0(py, consts::flush(py))?;
            Ok(())
        })
    }
}

#[pyclass]
struct Module {
    _module: SupportedModules,
}

#[pymethods]
impl Module {
    /// Creates a new [`Module`].
    ///
    /// Type of module must be one of [`SupportedModules`]
    #[new]
    fn new(name: &str) -> PyResult<Self> {
        Ok(Self {
            _module: SupportedModules::from_str(name).map_err(|_| {
                PyValueError::new_err(format!("{name} not a supported module"))
            })?,
        })
    }

    /// Invoke the module with provided data.
    ///
    /// Returns None if the module didn't produce any output for the given data.
    #[allow(unreachable_code, unused_variables, unreachable_patterns)]
    fn invoke<'py>(
        &'py self,
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let data = Data::new(py, data)?;
        let bytes = data.as_bytes();
        let module_output: Option<Box<dyn protobuf::MessageDyn>> =
            match self._module {
                #[cfg(feature = "macho-module")]
                SupportedModules::Macho => {
                    yrx::mods::invoke_dyn::<yrx::mods::Macho>(bytes)
                }
                #[cfg(feature = "lnk-module")]
                SupportedModules::Lnk => {
                    yrx::mods::invoke_dyn::<yrx::mods::Lnk>(bytes)
                }
                #[cfg(feature = "elf-module")]
                SupportedModules::Elf => {
                    yrx::mods::invoke_dyn::<yrx::mods::ELF>(bytes)
                }
                #[cfg(feature = "pe-module")]
                SupportedModules::Pe => {
                    yrx::mods::invoke_dyn::<yrx::mods::PE>(bytes)
                }
                #[cfg(feature = "dotnet-module")]
                SupportedModules::Dotnet => {
                    yrx::mods::invoke_dyn::<yrx::mods::Dotnet>(bytes)
                }
                #[cfg(feature = "crx-module")]
                SupportedModules::Crx => {
                    yrx::mods::invoke_dyn::<yrx::mods::Crx>(bytes)
                }
                #[cfg(feature = "dex-module")]
                SupportedModules::Dex => {
                    yrx::mods::invoke_dyn::<yrx::mods::Dex>(bytes)
                }
                _ => None,
            };

        data.release(py);

        let module_output = match module_output {
            Some(output) => output,
            None => return Ok(py.None().into_bound(py)),
        };

        proto_to_json(py, module_output.as_ref())
    }
}

/// Reasons a rule can be ignored by the compiler.
#[pyclass(eq, eq_int, from_py_object)]
#[derive(PartialEq, Clone)]
enum IgnoredRuleReason {
    IgnoredModule,
    IgnoredRule,
    CompileError,
}

/// Structure that represents invalid rules by the compiler. See
/// [`Compiler::ignore_invalid_rules`].
#[pyclass]
struct IgnoredRule {
    #[pyo3(get)]
    name: String,
    #[pyo3(get)]
    message: String,
    #[pyo3(get)]
    reason: IgnoredRuleReason,
}

/// Returns the names of the supported modules.
///
/// These are the modules that can be used in `import` statements in your
/// rules.
#[pyfunction]
fn module_names<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
    PyTuple::new(py, yrx::mods::module_names().collect::<Vec<_>>())
}

/// Compiles a YARA source code producing a set of compiled [`Rules`].
///
/// This function allows compiling simple rules that don't depend on external
/// variables. For more complex use cases you will need to use a [`Compiler`].
#[pyfunction]
fn compile(src: &str) -> PyResult<Rules> {
    let rules = yrx::compile(src)
        .map_err(|err| CompileError::new_err(err.to_string()))?;

    Ok(Rules::new(rules))
}

/// Compiles YARA source code producing a set of compiled [`Rules`].
#[pyclass(unsendable)]
struct Compiler {
    inner: yrx::Compiler<'static>,
    relaxed_re_syntax: bool,
    error_on_slow_pattern: bool,
    includes_enabled: bool,
    ignore_invalid_rules: bool,
}

impl Compiler {
    fn new_inner(
        relaxed_re_syntax: bool,
        error_on_slow_pattern: bool,
        includes_enabled: bool,
    ) -> yrx::Compiler<'static> {
        let mut compiler = yrx::Compiler::new();
        compiler.relaxed_re_syntax(relaxed_re_syntax);
        compiler.error_on_slow_pattern(error_on_slow_pattern);
        compiler.enable_includes(includes_enabled);
        compiler
    }
}

#[pymethods]
impl Compiler {
    /// Creates a new [`Compiler`].
    ///
    /// The `relaxed_re_syntax` argument controls whether the compiler should
    /// adopt a more relaxed syntax check for regular expressions, allowing
    /// constructs that YARA-X doesn't accept by default.
    ///
    /// YARA-X enforces stricter regular expression syntax compared to YARA.
    /// For instance, YARA accepts invalid escape sequences and treats them
    /// as literal characters (e.g., \R is interpreted as a literal 'R'). It
    /// also allows some special characters to appear unescaped, inferring
    /// their meaning from the context (e.g., `{` and `}` in `/foo{}bar/` are
    /// literal, but in `/foo{0,1}bar/` they form the repetition operator
    /// `{0,1}`).
    ///
    /// The `error_on_slow_pattern` argument tells the compiler to treat slow
    /// patterns as errors, instead of warnings.
    ///
    /// `ignore_invalid_rules` argument tells the compiler to report reasons for
    /// ignoring invalid rules in [`Compiler::ignored_rules`].
    #[new]
    #[pyo3(signature = (relaxed_re_syntax=false, error_on_slow_pattern=false, includes_enabled=true, ignore_invalid_rules=false)
    )]
    fn new(
        relaxed_re_syntax: bool,
        error_on_slow_pattern: bool,
        includes_enabled: bool,
        ignore_invalid_rules: bool,
    ) -> Self {
        Self {
            inner: Self::new_inner(
                relaxed_re_syntax,
                error_on_slow_pattern,
                includes_enabled,
            ),
            relaxed_re_syntax,
            error_on_slow_pattern,
            includes_enabled,
            ignore_invalid_rules,
        }
    }

    /// Specify a regular expression that the compiler will enforce upon each
    /// rule name. Any rule which has a name which does not match this regex
    /// will return an InvalidRuleName warning.
    ///
    /// If the regexp does not compile a ValueError is returned.
    #[pyo3(signature = (regexp, error = false))]
    fn allowed_rule_name(
        &mut self,
        regexp: &str,
        error: bool,
    ) -> PyResult<()> {
        let mut linter = match yrx::linters::rule_name(regexp) {
            Ok(linter) => linter,
            Err(err) => return Err(PyValueError::new_err(err.to_string())),
        };
        linter = linter.error(error);
        self.inner.add_linter(linter);
        Ok(())
    }

    /// Adds a YARA source code to be compiled.
    ///
    /// This function may be invoked multiple times to add several sets of YARA
    /// rules before calling [`Compiler::build`]. If the rules provided in
    /// `src` contain errors that prevent compilation, the function will raise
    /// an exception with the first error encountered. Additionally, the
    /// compiler will store this error, along with any others discovered during
    /// compilation, which can be accessed using [`Compiler::errors`].
    ///
    /// Even if a previous invocation resulted in a compilation error, you can
    /// continue calling this function. In such cases, any rules that failed to
    /// compile will not be included in the final compiled set.
    ///
    /// The optional parameter `origin` allows to specify the origin of the
    /// source code. This usually receives the path of the file from where the
    /// code was read, but it can be any arbitrary string that conveys information
    /// about the source code's origin.
    #[pyo3(signature = (src, origin=None))]
    fn add_source(
        &mut self,
        src: &str,
        origin: Option<String>,
    ) -> PyResult<()> {
        let mut src = yrx::SourceCode::from(src);

        if let Some(origin) = origin.as_ref() {
            src = src.with_origin(origin)
        }

        match self.inner.add_source(src) {
            Ok(_) => {}
            Err(err) => {
                if !self.ignore_invalid_rules {
                    return Err(CompileError::new_err(err.to_string()));
                }
            }
        };

        Ok(())
    }

    /// Adds a directory to the list of directories where the compiler should
    /// look for included files.
    ///
    /// When an `include` statement is found, the compiler looks for the included
    /// file in the directories added with this function, in the order they were
    /// added.
    ///
    /// If this function is not called, the compiler will only look for included
    /// files in the current directory.
    ///
    /// Use [Compiler::enable_includes] for controlling whether include statements
    /// are allowed or not.
    ///
    /// # Example
    ///
    /// ```python
    /// import yara_x
    /// compiler = yara_x.Compiler()
    /// compiler.add_include_dir("/path/to/rules")
    /// compiler.add_include_dir("/another/path")
    /// ```
    fn add_include_dir(&mut self, dir: PathBuf) {
        self.inner.add_include_dir(dir);
    }

    /// Defines a global variable and sets its initial value.
    ///
    /// Global variables must be defined before calling [`Compiler::add_source`]
    /// with some YARA rule that uses the variable. The variable will retain its
    /// initial value when the [`Rules`] are used for scanning data, however
    /// each scanner can change the variable's value by calling
    /// [`crate::Scanner::set_global`].
    ///
    /// The type of `value` must be: bool, str, bytes, int, float or dict. When
    /// the value is a dict, keys must be of type string and valid YARA identifiers
    /// (the first character must be `_` or a letter, and the remaining ones must
    /// be a `_`, a letter or a digit).
    ///
    /// # Raises
    ///
    /// [TypeError](https://docs.python.org/3/library/exceptions.html#TypeError)
    /// if the type of `value` is not one of the supported ones.
    fn define_global(
        &mut self,
        ident: &str,
        value: Bound<PyAny>,
    ) -> PyResult<()> {
        let result = if value.is_exact_instance_of::<PyBool>() {
            self.inner.define_global(ident, value.extract::<bool>()?)
        } else if value.is_exact_instance_of::<PyString>() {
            self.inner.define_global(ident, value.extract::<String>()?)
        } else if value.is_exact_instance_of::<PyBytes>() {
            self.inner.define_global(ident, value.extract::<&[u8]>()?)
        } else if value.is_exact_instance_of::<PyInt>() {
            self.inner.define_global(ident, value.extract::<i64>()?)
        } else if value.is_exact_instance_of::<PyFloat>() {
            self.inner.define_global(ident, value.extract::<f64>()?)
        } else if value.is_exact_instance_of::<PyDict>() {
            self.inner.define_global(ident, dict_to_json(value)?)
        } else {
            return Err(PyTypeError::new_err(format!(
                "unsupported variable type `{}`",
                value.get_type()
            )));
        };

        result.map_err(|err| PyValueError::new_err(err.to_string()))?;

        Ok(())
    }

    /// Creates a new namespace.
    ///
    /// Further calls to [`Compiler::add_source`] will put the rules under the
    /// newly created namespace.
    fn new_namespace(&mut self, namespace: &str) {
        self.inner.new_namespace(namespace);
    }

    /// Tell the compiler that a YARA module should be ignored.
    ///
    /// Import statements for ignored modules will be ignored without errors,
    /// but a warning will be issued. Any rule that makes use of an ignored
    /// module will be also ignored, while the rest of the rules that don't
    /// rely on that module will be correctly compiled.
    fn ignore_module(&mut self, module: &str) {
        self.inner.ignore_module(module);
    }

    /// Enables or disables the inclusion of files with the `include` directive.
    ///
    /// When includes are disabled, any `include` directive encountered in the
    /// source code will be treated as an error. By default, includes are enabled.
    ///
    /// # Example
    ///
    /// ```python
    /// import yara_x
    ///
    /// compiler = yara_x.Compiler()
    /// compiler.enable_includes(False)  # Disable includes
    /// ```
    fn enable_includes(&mut self, yes: bool) {
        self.includes_enabled = yes;
        self.inner.enable_includes(yes);
    }

    /// Sets the maximum number of warnings.
    ///
    /// The compiler will report only the first `n` warnings.
    fn max_warnings(&mut self, n: usize) {
        self.inner.max_warnings(n);
    }

    /// Enables or disables ignoring invalid rules. If `True` the ignored rules
    /// and the reasons for them being ignored are available in
    /// [`Compiler::ignored_rules`] method.
    ///
    /// # Example
    /// ```python
    /// import yara_x
    ///
    /// compiler = yara_x.Compiler()
    /// compiler.ignore_invalid_rules(True)
    /// ```
    fn ignore_invalid_rules(&mut self, yes: bool) {
        self.ignore_invalid_rules = yes
    }
    /// Builds the source code previously added to the compiler.
    ///
    /// This function returns an instance of [`Rules`] containing all the rules
    /// previously added with [`Compiler::add_source`] and sets the compiler
    /// to its initial empty state.
    fn build(&mut self) -> Rules {
        let compiler = mem::replace(
            &mut self.inner,
            Self::new_inner(
                self.relaxed_re_syntax,
                self.error_on_slow_pattern,
                self.includes_enabled,
            ),
        );
        Rules::new(compiler.build())
    }

    /// Retrieves all errors generated by the compiler.
    ///
    /// This method returns every error encountered during the compilation,
    /// across all invocations of [`Compiler::add_source`].
    fn errors<'py>(&'py self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let json = PyModule::import(py, "json")?;
        let json_loads = json.getattr("loads")?;
        let errors_json = serde_json::to_string_pretty(&self.inner.errors());
        let errors_json = errors_json
            .map_err(|err| PyValueError::new_err(err.to_string()))?;
        json_loads.call((errors_json,), None)
    }

    /// Retrieves all warnings generated by the compiler.
    ///
    /// This method returns every warning encountered during the compilation,
    /// across all invocations of [`Compiler::add_source`].
    fn warnings<'py>(
        &'py self,
        py: Python<'py>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let json = PyModule::import(py, "json")?;
        let json_loads = json.getattr("loads")?;
        let warnings_json =
            serde_json::to_string_pretty(&self.inner.warnings());
        let warnings_json = warnings_json
            .map_err(|err| PyValueError::new_err(err.to_string()))?;
        json_loads.call((warnings_json,), None)
    }

    /// Retrieves all ignored rules from the compiler.
    ///
    /// Returns a list of tuples where the first item is the rule name and the
    /// second item is the reason.
    fn ignored_rules(&self) -> Vec<IgnoredRule> {
        self.inner
            .ignored_rules()
            .map(|(name, reason)| {
                let (message, reason_type) = match reason {
                    yrx::IgnoredRuleReason::IgnoredModule(module) => (
                        format!("depends on ignored module `{module}`"),
                        IgnoredRuleReason::IgnoredModule,
                    ),
                    yrx::IgnoredRuleReason::IgnoredRule(parent_rule) => (
                        format!("depends on ignored rule `{parent_rule}`"),
                        IgnoredRuleReason::IgnoredRule,
                    ),
                    yrx::IgnoredRuleReason::CompileError(err) => (
                        format!("error: {}", err.title()),
                        IgnoredRuleReason::CompileError,
                    ),
                };
                IgnoredRule {
                    name: name.to_string(),
                    message,
                    reason: reason_type,
                }
            })
            .collect()
    }

    #[pyo3(signature = (tags, error = false))]
    fn allowed_tags(
        &mut self,
        tags: Vec<String>,
        error: bool,
    ) -> PyResult<()> {
        self.inner.add_linter(yrx::linters::tags_allowed(tags).error(error));
        Ok(())
    }

    #[pyo3(signature = (regexp, error = false))]
    fn allowed_tags_regex(
        &mut self,
        regexp: String,
        error: bool,
    ) -> PyResult<()> {
        let mut linter = match yrx::linters::tag_regex(regexp) {
            Ok(linter) => linter,
            Err(err) => return Err(PyValueError::new_err(err.to_string())),
        };
        linter = linter.error(error);
        self.inner.add_linter(linter);
        Ok(())
    }

    #[pyo3(signature = (
            identifier,
            value_type,
            required = false,
            error = false,
            regexp = None
        ))]
    fn allowed_metadata(
        &mut self,
        identifier: &str,
        value_type: MetaType,
        required: bool,
        error: bool,
        regexp: Option<String>,
    ) -> PyResult<()> {
        let mut linter =
            yrx::linters::metadata(identifier).required(required).error(error);
        match value_type {
            MetaType::STRING => {
                let compiled_regex =
                    regexp
                        .as_ref()
                        .map(
                            |regexp| -> PyResult<(
                                regex::Regex,
                                regex::bytes::Regex,
                            )> {
                                Ok((
                                    regex::Regex::new(regexp.as_str())
                                        .map_err(|err| {
                                            PyValueError::new_err(
                                                err.to_string(),
                                            )
                                        })?,
                                    regex::bytes::Regex::new(regexp.as_str())
                                        .map_err(|err| {
                                            PyValueError::new_err(
                                                err.to_string(),
                                            )
                                        })?,
                                ))
                            },
                        )
                        .transpose()?;

                let message = if let Some(regexp) = regexp.clone() {
                    format!(
                        "`{identifier}` must be a string that matches `/{regexp}/`"
                    )
                } else {
                    format!("`{identifier}` must be a string")
                };
                linter = linter.validator(
                    move |meta| match (&meta.value, &compiled_regex) {
                        (MetaValue::String((s, _)), Some((regexp, _))) => {
                            regexp.is_match(s)
                        }
                        (MetaValue::Bytes((s, _)), Some((_, regexp))) => {
                            regexp.is_match(s)
                        }
                        (MetaValue::String(_), None) => true,
                        (MetaValue::Bytes(_), None) => true,
                        _ => false,
                    },
                    message,
                );
            }
            MetaType::INTEGER => {
                linter = linter.validator(
                    |meta| matches!(meta.value, MetaValue::Integer(_)),
                    format!("`{identifier}` must be an integer"),
                );
            }
            MetaType::FLOAT => {
                linter = linter.validator(
                    |meta| matches!(meta.value, MetaValue::Float(_)),
                    format!("`{identifier}` must be a float"),
                );
            }
            MetaType::BOOL => {
                linter = linter.validator(
                    |meta| matches!(meta.value, MetaValue::Bool(_)),
                    format!("`{identifier}` must be a bool"),
                );
            }
            MetaType::SHA256 => {
                linter = linter.validator(
                        |meta| matches!(meta.value, MetaValue::String((s,_)) if is_sha256(s)),
                        format!("`{identifier}` must be a SHA-256"),
                    );
            }
            MetaType::SHA1 => {
                linter = linter.validator(
                        |meta| matches!(meta.value, MetaValue::String((s,_)) if is_sha1(s)),
                        format!("`{identifier}` must be a SHA-1"),
                    );
            }
            MetaType::MD5 => {
                linter = linter.validator(
                        |meta| matches!(meta.value, MetaValue::String((s,_)) if is_md5(s)),
                        format!("`{identifier}` must be a MD5"),
                    );
            }
            MetaType::HASH => {
                linter = linter.validator(
                        |meta| matches!(meta.value, MetaValue::String((s,_)) if is_md5(s) || is_sha1(s) || is_sha256(s)),
                        format!("`{identifier}` must be a MD5, SHA-1 or SHA-256"),
                    );
            }
        }
        self.inner.add_linter(linter);
        Ok(())
    }
}

/// Optional information for the scan operation.
#[pyclass]
struct ScanOptions {
    module_metadata: HashMap<String, Vec<u8>>,
}

impl<'a> From<&'a ScanOptions> for yrx::ScanOptions<'a> {
    fn from(options: &'a ScanOptions) -> Self {
        let mut result = yrx::ScanOptions::new();
        for (module_name, metadata) in &options.module_metadata {
            result = result.set_module_metadata(
                module_name.as_str(),
                metadata.as_slice(),
            );
        }
        result
    }
}

#[pymethods]
impl ScanOptions {
    /// Creates a new [`ScanOptions`].
    #[new]
    fn new() -> Self {
        Self { module_metadata: HashMap::new() }
    }

    /// Sets the data associated with a YARA module.
    ///
    /// When scanning a file, YARA modules may require additional data that is
    /// not present in the file itself. For instance, the `cuckoo` module may
    /// need a report from Cuckoo sandbox with information about the file being
    /// scanned.
    ///
    /// This function is used for providing that data to the modules. The data
    /// is specific to the module, and each module expects a different data
    /// structure. The data is passed as raw bytes that the module is responsible
    /// to decode accordingly.
    fn set_module_metadata(
        &mut self,
        module: &str,
        metadata: Bound<PyBytes>,
    ) -> PyResult<()> {
        let metadata = metadata.extract::<Vec<u8>>()?;
        self.module_metadata.insert(module.to_string(), metadata);
        Ok(())
    }
}

/// Scans data with already compiled YARA rules.
///
/// The scanner receives a set of compiled Rules and scans data with those
/// rules. The same scanner can be used for scanning multiple files or
/// in-memory data sequentially, but you need multiple scanners for scanning
/// in parallel.
#[pyclass(unsendable)]
struct Scanner {
    // The only purpose of this field is making sure that the `Rules` object
    // is not freed while the `Scanner` object is still around. This reference
    // to the `Rules` object will keep it alive during the scanner lifetime.
    //
    // We need the `Rules` object alive because the `yrx::Scanner` holds a
    // reference to the `yrx::Rules` contained in `Rules`. This reference
    // is obtained in an unsafe manner from a pointer, for that reason the
    // `yrx::Rules` are pinned, so that they are not moved from their
    // original location and the reference remains valid.
    _rules: Py<Rules>,
    inner: yrx::Scanner<'static>,
}

impl Scanner {
    /// Runs a scan with the GIL released, so that other Python threads can keep
    /// running while the scan is in progress.
    ///
    /// `yrx::Scanner` and `yrx::ScanResults` are not `Send`, but `Python::detach`
    /// runs the closure synchronously in the current thread, so they never leave
    /// it. Callbacks invoked during the scan (like the one set with `console_log`)
    /// acquire the GIL again by themselves.
    fn scan_detached<'a, F>(
        &'a mut self,
        py: Python<'_>,
        f: F,
    ) -> PyResult<Py<ScanResults>>
    where
        F: FnOnce(
                &'a mut yrx::Scanner<'static>,
            ) -> Result<
                yrx::ScanResults<'a, 'static>,
                yrx::errors::ScanError,
            > + Send,
    {
        struct AssertSend<T>(T);
        // SAFETY: see the comment above, the value never leaves this thread.
        unsafe impl<T> Send for AssertSend<T> {}

        let scanner = AssertSend(&mut self.inner);
        let results = py
            .detach(move || {
                // Use the whole wrapper inside the closure, so that the closure
                // captures `AssertSend` and not just the non-`Send` field.
                let scanner = scanner;
                AssertSend(f(scanner.0))
            })
            .0
            .map_err(map_scan_err)?;

        scan_results_to_py(py, results)
    }
}

#[pymethods]
impl Scanner {
    /// Creates a new [`Scanner`] with a given set of [`Rules`].
    #[new]
    fn new(rules: Py<Rules>) -> Self {
        Python::attach(|py| {
            let rules_ref: &'static yrx::Rules = {
                let rules = rules.borrow(py);
                let rules_ptr: *const yrx::Rules = &rules.deref().inner.rules;
                unsafe { &*rules_ptr }
            };
            Self { _rules: rules, inner: yrx::Scanner::new(rules_ref) }
        })
    }

    /// Sets the value of a global variable.
    ///
    /// The variable must has been previously defined by calling
    /// [`Compiler::define_global`], and the type it has during the definition
    /// must match the type of the new value.
    ///
    /// The variable will retain the new value in subsequent scans, unless this
    /// function is called again for setting a new value.
    ///
    /// The type of `value` must be: `bool`, `str`, `bytes`, `int` or `float`.
    ///
    /// # Raises
    ///
    /// [TypeError](https://docs.python.org/3/library/exceptions.html#TypeError)
    /// if the type of `value` is not one of the supported ones.
    fn set_global(
        &mut self,
        ident: &str,
        value: Bound<PyAny>,
    ) -> PyResult<()> {
        let result = if value.is_exact_instance_of::<PyBool>() {
            self.inner.set_global(ident, value.extract::<bool>()?)
        } else if value.is_exact_instance_of::<PyString>() {
            self.inner.set_global(ident, value.extract::<String>()?)
        } else if value.is_exact_instance_of::<PyBytes>() {
            self.inner.set_global(ident, value.extract::<&[u8]>()?)
        } else if value.is_exact_instance_of::<PyInt>() {
            self.inner.set_global(ident, value.extract::<i64>()?)
        } else if value.is_exact_instance_of::<PyFloat>() {
            self.inner.set_global(ident, value.extract::<f64>()?)
        } else if value.is_exact_instance_of::<PyDict>() {
            self.inner.set_global(ident, dict_to_json(value)?)
        } else {
            return Err(PyTypeError::new_err(format!(
                "unsupported variable type `{}`",
                value.get_type()
            )));
        };

        result.map_err(|err| PyValueError::new_err(err.to_string()))?;

        Ok(())
    }

    /// Sets a timeout for each scan.
    ///
    /// After setting a timeout scans will abort after the specified `seconds`.
    fn set_timeout(&mut self, seconds: u64) {
        self.inner.set_timeout(Duration::from_secs(seconds));
    }

    /// Sets the maximum number of matches per pattern.
    ///
    /// When some pattern reaches the specified number of `matches` it won't
    /// produce more matches.
    fn max_matches_per_pattern(&mut self, matches: usize) {
        self.inner.max_matches_per_pattern(matches);
    }

    /// Enables or disables fast scan mode.
    ///
    /// In fast scan mode, the scanner avoids tracking matches for patterns when
    /// it is not necessary (e.g. when a rule condition only performs a simple
    /// boolean check `$a`).
    ///
    /// Note that using fast scan mode implies that not all matches will be
    /// reported. For instance, when iterating matches using [`ScanResults`],
    /// you won't get all occurrences of the pattern in the file, only the first
    /// one.
    fn fast_scan(&mut self, yes: bool) {
        self.inner.fast_scan(yes);
    }

    /// Sets a callback that is invoked every time a YARA rule calls the
    /// `console` module.
    ///
    /// The `callback` function is invoked with a string representing the
    /// message being logged. The function can print the message to stdout,
    /// append it to a file, etc. If no callback is set these messages are
    /// ignored.
    fn console_log(&mut self, callback: Py<PyAny>) -> PyResult<()> {
        if !Python::attach(|py| callback.bind(py).is_callable()) {
            return Err(PyValueError::new_err("callback is not callable"));
        }
        self.inner.console_log(move |msg| {
            let _ = Python::attach(|py| -> PyResult<Py<PyAny>> {
                callback.call1(py, (msg,))
            });
        });
        Ok(())
    }

    /// Specifies the output data structure for a module, as raw data.
    ///
    /// Each YARA module generates an output consisting of a data structure
    /// that contains information about the scanned file. This data
    /// structure is represented by a Protocol Buffer message. Typically,
    /// you won't need to provide this data yourself, as the YARA module
    /// automatically generates different outputs for each file it scans.
    ///
    /// However, there are two scenarios in which you may want to provide
    /// the output for a module yourself:
    ///
    /// 1) When the module does not produce any output on its own.
    /// 2) When you already know the output of the module for the upcoming
    ///    file to be scanned, and you prefer to reuse this data instead of
    ///    generating it again.
    ///
    /// Case 1) applies to certain modules lacking a main function, thus
    /// incapable of producing any output on their own. For such modules,
    /// you must set the output before scanning the associated data. Since
    /// the module's output typically varies with each scanned file, you
    /// need to call this function prior to each invocation of `scan`.
    /// Once `scan` is executed, the module's output is consumed and will
    /// be empty unless set again before the subsequent call.
    ///
    /// Case 2) applies when you have previously stored the module's output
    /// for certain scanned data. In such cases, when rescanning the data,
    /// you can utilize this function to supply the module's output,
    /// thereby preventing redundant computation by the module. This
    /// optimization enhances performance by eliminating the need for the
    /// module to reparse the scanned data.
    ///
    /// `module` can be either the YARA module name (i.e: "pe", "elf",
    /// "dotnet", etc.) or the fully-qualified name for the protobuf message
    /// associated to the module (i.e: "pe.PE", "elf.ELF", "dotnet.Dotnet",
    /// etc.). `data` must be the Protocol Buffer message corresponding to
    /// that module, serialized as raw bytes.
    fn set_module_output(
        &mut self,
        module: &str,
        data: Bound<PyBytes>,
    ) -> PyResult<()> {
        self.inner
            .set_module_output_raw(module, data.as_bytes())
            .map_err(map_scan_err)?;
        Ok(())
    }

    /// Scans in-memory data.
    fn scan(
        &mut self,
        py: Python<'_>,
        data: &Bound<'_, PyAny>,
    ) -> PyResult<Py<ScanResults>> {
        let data = Data::new(py, data)?;
        let result = self.scan_detached(py, |s| s.scan(data.as_bytes()));
        data.release(py);
        result
    }

    /// Like [`Scanner::scan`], but allows to specify additional scan options.
    fn scan_with_options(
        &mut self,
        py: Python<'_>,
        data: &Bound<'_, PyAny>,
        options: &ScanOptions,
    ) -> PyResult<Py<ScanResults>> {
        let data = Data::new(py, data)?;
        let options = yrx::ScanOptions::from(options);
        let result = self.scan_detached(py, |s| {
            s.scan_with_options(data.as_bytes(), options)
        });
        data.release(py);
        result
    }

    /// Scans a file.
    fn scan_file(
        &mut self,
        py: Python<'_>,
        path: PathBuf,
    ) -> PyResult<Py<ScanResults>> {
        self.scan_detached(py, |s| s.scan_file(path))
    }

    /// Like [`Scanner::scan_file`], but allows to specify additional scan options.
    fn scan_file_with_options(
        &mut self,
        py: Python<'_>,
        path: PathBuf,
        options: &ScanOptions,
    ) -> PyResult<Py<ScanResults>> {
        let options = yrx::ScanOptions::from(options);
        self.scan_detached(py, |s| s.scan_file_with_options(path, options))
    }
}

/// Results produced by a scan operation.
#[pyclass]
struct ScanResults {
    /// Vector that contains all the rules that matched during the scan.
    matching_rules: Py<PyTuple>,
    /// Tuple of (rule, pattern) tuples, one for each pattern that reached
    /// the maximum number of matches per pattern during the scan.
    max_matches_reached: Py<PyTuple>,
    /// Dictionary where keys are module names and values are other
    /// dictionaries with the information produced by the corresponding module.
    module_outputs: Py<PyDict>,
}

#[pymethods]
impl ScanResults {
    #[getter]
    /// Rules that matched during the scan.
    fn matching_rules(&self) -> Py<PyTuple> {
        Python::attach(|py| self.matching_rules.clone_ref(py))
    }

    #[getter]
    /// Patterns that reached the maximum number of matches per pattern
    /// during the scan.
    ///
    /// Each item is a `(rule, pattern)` tuple. When a pattern reaches the
    /// limit set with `Scanner.max_matches_per_pattern` (1,000,000 by
    /// default), its later matches are ignored, so conditions that depend on
    /// them (like `#a`, `@a[i]`, `$a at ...` or `$a in (...)`) may give a
    /// different result than they would with all the matches, and the result
    /// of the rule may be incorrect.
    ///
    /// Matching and non-matching rules are included, private rules and
    /// patterns too. A pattern shared by several rules (identical patterns
    /// share their matches) appears once for each of them.
    fn max_matches_reached(&self) -> Py<PyTuple> {
        Python::attach(|py| self.max_matches_reached.clone_ref(py))
    }

    #[getter]
    /// Module output from the scan.
    fn module_outputs<'py>(
        &'py self,
        py: Python<'py>,
    ) -> &'py Bound<'py, PyDict> {
        self.module_outputs.bind(py)
    }
}

/// Represents a rule that matched while scanning some data.
#[pyclass]
struct Rule {
    identifier: String,
    namespace: String,
    tags: Py<PyTuple>,
    metadata: Py<PyTuple>,
    patterns: Py<PyTuple>,
}

#[pymethods]
impl Rule {
    #[getter]
    /// Returns the rule's name.
    fn identifier(&self) -> &str {
        self.identifier.as_str()
    }

    /// Returns the rule's namespace.
    #[getter]
    fn namespace(&self) -> &str {
        self.namespace.as_str()
    }

    /// Returns the rule's tags.
    #[getter]
    fn tags(&self) -> Py<PyTuple> {
        Python::attach(|py| self.tags.clone_ref(py))
    }

    /// A tuple of pairs `(identifier, value)` with the metadata associated to
    /// the rule.
    #[getter]
    fn metadata(&self) -> Py<PyTuple> {
        Python::attach(|py| self.metadata.clone_ref(py))
    }

    /// Patterns defined by the rule.
    #[getter]
    fn patterns(&self) -> Py<PyTuple> {
        Python::attach(|py| self.patterns.clone_ref(py))
    }
}

/// Represents a pattern in a YARA rule.
#[pyclass]
struct Pattern {
    identifier: String,
    matches: Py<PyTuple>,
}

#[pymethods]
impl Pattern {
    /// Pattern identifier (e.g: '$a', '$foo').
    #[getter]
    fn identifier(&self) -> &str {
        self.identifier.as_str()
    }

    /// Matches found for this pattern.
    #[getter]
    fn matches(&self) -> Py<PyTuple> {
        Python::attach(|py| self.matches.clone_ref(py))
    }
}

/// Represents a match found for a pattern.
#[pyclass]
struct Match {
    /// Offset within the scanned data where the match occurred.
    offset: usize,
    /// Length of the match.
    length: usize,
    /// For patterns that have the `xor` modifier, contains the XOR key that
    /// applied to matching data. For any other pattern will be `None`.
    xor_key: Option<u8>,
}

#[pymethods]
impl Match {
    /// Offset where the match occurred.
    #[getter]
    fn offset(&self) -> usize {
        self.offset
    }

    /// Length of the match in bytes.
    #[getter]
    fn length(&self) -> usize {
        self.length
    }

    /// XOR key used for decrypting the data if the pattern had the xor
    /// modifier, or None if otherwise.
    #[getter]
    fn xor_key(&self) -> Option<u8> {
        self.xor_key
    }
}

/// A set of YARA rules in compiled form.
///
/// This is the result of [`Compiler::build`].
#[pyclass]
struct Rules {
    inner: Pin<Box<PinnedRules>>,
}

struct PinnedRules {
    rules: yrx::Rules,
    _pinned: PhantomPinned,
}

impl Rules {
    fn new(rules: yrx::Rules) -> Self {
        Rules {
            inner: Box::pin(PinnedRules { rules, _pinned: PhantomPinned }),
        }
    }
}

#[pyclass(unsendable)]
struct RulesIter {
    iter: Box<dyn Iterator<Item = yrx::Rule<'static, 'static>> + Send>,
    // Keep a reference to Rules to keep it alive.
    _rules: Py<Rules>,
}

#[pymethods]
impl RulesIter {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__(mut slf: PyRefMut<'_, Self>) -> PyResult<Option<Py<Rule>>> {
        let py = slf.py();
        match slf.iter.next() {
            Some(rule) => Ok(Some(rule_to_py(py, rule)?)),
            None => Ok(None),
        }
    }
}

#[pymethods]
impl Rules {
    /// Scans in-memory data with these rules.
    fn scan(
        &self,
        py: Python<'_>,
        data: &Bound<'_, PyAny>,
    ) -> PyResult<Py<ScanResults>> {
        let data = Data::new(py, data)?;
        let rules = &self.inner.rules;
        let result = py.detach(|| {
            let mut scanner = yrx::Scanner::new(rules);
            let results = scanner
                .scan(data.as_bytes())
                .map_err(|err| ScanError::new_err(err.to_string()))?;
            Python::attach(|py| scan_results_to_py(py, results))
        });
        data.release(py);
        result
    }

    /// Scans in-memory data with these rules.
    fn scan_with_options(
        &self,
        py: Python<'_>,
        data: &Bound<'_, PyAny>,
        options: &ScanOptions,
    ) -> PyResult<Py<ScanResults>> {
        let data = Data::new(py, data)?;
        let rules = &self.inner.rules;
        let options = yrx::ScanOptions::from(options);
        let result = py.detach(|| {
            let mut scanner = yrx::Scanner::new(rules);
            let results = scanner
                .scan_with_options(data.as_bytes(), options)
                .map_err(|err| ScanError::new_err(err.to_string()))?;
            Python::attach(|py| scan_results_to_py(py, results))
        });
        data.release(py);
        result
    }

    /// Serializes the rules into a file-like object.
    fn serialize_into(&self, file: Py<PyAny>) -> PyResult<()> {
        self.inner
            .rules
            .serialize_into(PyWriter::new(file)?)
            .map_err(|err| PyIOError::new_err(err.to_string()))
    }

    /// Deserializes rules from a file-like object.
    ///
    /// As long as the content was produced by `serialize_into` you are safe.
    /// But you should never attempt to deserialize content that was produced
    /// or could have been manipulated by a third party. This implies a
    /// security risk and your program may panic while scanning.
    #[staticmethod]
    fn deserialize_from(file: Py<PyAny>) -> PyResult<Py<Rules>> {
        let rules = yrx::Rules::deserialize_from(PyReader::new(file)?)
            .map_err(|err| PyIOError::new_err(err.to_string()))?;

        Python::attach(|py| Py::new(py, Rules::new(rules)))
    }

    /// Returns an iterator over the rules.
    fn __iter__(slf: PyRef<'_, Self>) -> PyResult<Py<RulesIter>> {
        let py = slf.py();

        let rules: &'static yrx::Rules =
            unsafe { mem::transmute(&slf.inner.rules) };

        let rules_iter =
            RulesIter { iter: Box::new(rules.iter()), _rules: slf.into() };

        Py::new(py, rules_iter)
    }

    /// Returns a list of modules imported by the rules.
    fn imports(&self) -> PyResult<Vec<&str>> {
        Ok(self.inner.rules.imports().collect())
    }
}

/// Data to be scanned, obtained from any object that implements the buffer
/// protocol, like `bytes`, `bytearray`, `memoryview` or `mmap`.
///
/// `bytes` objects are borrowed directly without acquiring a `Py_buffer`.
/// Other read-only buffers are scanned in place, without copying them. Writable
/// buffers are copied while the GIL is held, because once the GIL is released
/// another thread could modify them in the middle of the scan. Notice that a
/// read-only buffer is not necessarily immutable, a read-only `memoryview`
/// of a `bytearray` can still change through the `bytearray`. Callers must
/// not modify the underlying object while the scan is in progress, the same
/// way that files must not be modified while `scan_file` is scanning them.
enum Data<'a> {
    Bytes(&'a [u8]),
    Borrowed(PyUntypedBuffer),
    Copied(Vec<u8>),
}

impl<'a> Data<'a> {
    fn new(py: Python<'_>, obj: &'a Bound<'_, PyAny>) -> PyResult<Self> {
        // Fast path for `bytes`: avoids heap-allocating a `Py_buffer` and
        // acquiring/releasing it through the C API.
        if let Ok(bytes) = obj.cast_exact::<PyBytes>() {
            return Ok(Data::Bytes(bytes.as_bytes()));
        }

        let buf = PyUntypedBuffer::get(obj)?;
        let typed = match buf.as_typed::<u8>() {
            Ok(typed) => typed,
            Err(err) => {
                buf.release(py);
                return Err(err);
            }
        };

        if !typed.is_c_contiguous() {
            buf.release(py);
            return Err(PyBufferError::new_err("buffer is not contiguous"));
        }

        if typed.readonly() {
            Ok(Data::Borrowed(buf))
        } else {
            let vec = typed.to_vec(py);
            buf.release(py);
            Ok(Data::Copied(vec?))
        }
    }

    fn as_bytes(&self) -> &[u8] {
        match self {
            Data::Bytes(bytes) => bytes,
            // An empty buffer can have a null pointer, which is not valid
            // for `from_raw_parts`.
            Data::Borrowed(buf) if buf.item_count() > 0 => {
                // SAFETY: the buffer is contiguous, made of `u8` items (checked
                // via `as_typed::<u8>()`), and it stays alive while `self` is
                // borrowed. Its content must not change during the scan, see
                // the comment above.
                unsafe {
                    std::slice::from_raw_parts(
                        buf.buf_ptr() as *const u8,
                        buf.item_count(),
                    )
                }
            }
            Data::Borrowed(_) => &[],
            Data::Copied(data) => data.as_slice(),
        }
    }

    /// Explicitly releases the underlying Python buffer while the GIL is held,
    /// avoiding `Python::try_attach` in `PyUntypedBuffer::drop`.
    fn release(self, py: Python<'_>) {
        if let Data::Borrowed(buf) = self {
            buf.release(py);
        }
    }
}

fn scan_results_to_py(
    py: Python,
    scan_results: yrx::ScanResults,
) -> PyResult<Py<ScanResults>> {
    let matching_rules = scan_results
        .matching_rules()
        .map(|rule| rule_to_py(py, rule))
        .collect::<PyResult<Vec<_>>>()?;

    let max_matches_reached = scan_results
        .max_matches_reached()
        .map(|(rule, pattern)| {
            Ok(PyTuple::new(
                py,
                [
                    rule_to_py(py, rule)?.into_any(),
                    pattern_to_py(py, pattern)?.into_any(),
                ],
            )?
            .unbind())
        })
        .collect::<PyResult<Vec<_>>>()?;

    let module_outputs = PyDict::new(py);
    let outputs = scan_results.module_outputs();

    if outputs.len() > 0 {
        for (module, output) in outputs {
            module_outputs.set_item(module, proto_to_json(py, output)?)?;
        }
    }

    Py::new(
        py,
        ScanResults {
            matching_rules: PyTuple::new(py, matching_rules)?.unbind(),
            max_matches_reached: PyTuple::new(py, max_matches_reached)?
                .unbind(),
            module_outputs: module_outputs.into(),
        },
    )
}

fn rule_to_py(py: Python, rule: yrx::Rule) -> PyResult<Py<Rule>> {
    Py::new(
        py,
        Rule {
            identifier: rule.identifier().to_string(),
            namespace: rule.namespace().to_string(),
            tags: PyTuple::new(py, rule.tags().map(|tag| tag.identifier()))?
                .unbind(),
            metadata: PyTuple::new(
                py,
                rule.metadata()
                    .map(|(ident, value)| metadata_to_py(py, ident, value)),
            )?
            .unbind(),
            patterns: PyTuple::new(
                py,
                rule.patterns()
                    .map(|pattern| pattern_to_py(py, pattern))
                    .collect::<Result<Vec<_>, _>>()?,
            )?
            .unbind(),
        },
    )
}

fn metadata_to_py(
    py: Python,
    ident: &str,
    metadata: yrx::MetaValue,
) -> Py<PyTuple> {
    let value = match metadata {
        yrx::MetaValue::Integer(v) => v.into_py_any(py),
        yrx::MetaValue::Float(v) => v.into_py_any(py),
        yrx::MetaValue::Bool(v) => v.into_py_any(py),
        yrx::MetaValue::String(v) => v.into_py_any(py),
        yrx::MetaValue::Bytes(v) => v.into_py_any(py),
    }
    .unwrap();

    PyTuple::new(py, [ident.into_py_any(py).unwrap(), value]).unwrap().unbind()
}

fn pattern_to_py(py: Python, pattern: yrx::Pattern) -> PyResult<Py<Pattern>> {
    Py::new(
        py,
        Pattern {
            identifier: pattern.identifier().to_string(),
            matches: PyTuple::new(
                py,
                pattern
                    .matches()
                    .map(|match_| match_to_py(py, match_))
                    .collect::<Result<Vec<_>, _>>()?,
            )?
            .unbind(),
        },
    )
}

fn match_to_py(py: Python, match_: yrx::Match) -> PyResult<Py<Match>> {
    Py::new(
        py,
        Match {
            offset: match_.range().start,
            length: match_.range().len(),
            xor_key: match_.xor_key(),
        },
    )
}

/// Decodes the JSON output generated by YARA modules and converts it
/// into a native Python dictionary.
///
/// YARA module outputs often include values that require special handling.
/// In particular, raw byte strings—since they cannot be directly represented
/// in JSON—are encoded as base64, and timestamps are converted to `datetime`
/// objects. The JSON is produced in the default format of
/// `yara_x_proto::json::Serializer`, which wraps these values in an object
/// with a single key and a single-item list. For example:
///
/// ```json
/// "my_bytes_field": { "$bytes": ["dGhpcyBpcyB0aGUgb3JpZ2luYWwgdmFsdWU="] },
/// "my_timestamp_field": { "$timestamp": [1748591440] }
/// ```
///
/// This decoder identifies such structures, and returns a Python `bytes`
/// object with the original binary data, or a `datetime` object in UTC
/// (falling back to the raw integer if the timestamp is outside the range
/// representable by `datetime`), respectively. Any other object is returned
/// unchanged. No message or map in a module output can produce an object
/// with that exact shape, so a `map<string, string>` is never mistaken for
/// an encoded value.
#[pyclass]
struct JsonDecoder {
    epoch: Py<PyAny>,
    timedelta: Py<PyAny>,
}

impl JsonDecoder {
    fn new(py: Python<'_>) -> PyResult<Self> {
        let datetime_mod = PyModule::import(py, "datetime")?;
        let datetime_cls = datetime_mod.getattr("datetime")?;
        let timedelta = datetime_mod.getattr("timedelta")?.unbind();
        let kwargs = PyDict::new(py);
        kwargs.set_item("tzinfo", PyTzInfo::utc(py)?)?;
        let epoch = datetime_cls.call((1970, 1, 1), Some(&kwargs))?.unbind();

        Ok(JsonDecoder { epoch, timedelta })
    }
}

#[pymethods]
impl JsonDecoder {
    fn __call__<'py>(
        &self,
        py: Python<'py>,
        dict: Bound<'py, PyDict>,
    ) -> PyResult<Bound<'py, PyAny>> {
        // Encoded values are objects with a single key, whose value is a
        // list with a single item.
        let (key, value) = match dict.iter().next() {
            Some(item) if dict.len() == 1 => item,
            _ => return Ok(dict.into_any()),
        };

        let value = match value.cast::<PyList>() {
            Ok(list) if list.len() == 1 => list.get_item(0)?,
            _ => return Ok(dict.into_any()),
        };

        if key.eq("$bytes")? {
            BASE64_STANDARD
                .decode(value.cast::<PyString>()?.to_cow()?.as_bytes())
                .map_err(|err| PyValueError::new_err(err.to_string()))?
                .into_bound_py_any(py)
        } else if key.eq("$timestamp")? {
            // Compute `EPOCH + timedelta(seconds=value)` instead of calling
            // `datetime.fromtimestamp` so conversion does not depend on the
            // platform C `gmtime` range (e.g. negative timestamps or dates
            // past year 3000 on Windows). Timestamps come from the scanned
            // file (e.g. certificate validity dates in a PE signature) and
            // can still fall outside `datetime`'s `MINYEAR..=MAXYEAR` range
            // (e.g. year 0); in such cases, return the raw integer so the
            // scan does not fail.
            let to_datetime = || -> PyResult<Bound<'py, PyAny>> {
                let delta = self.timedelta.call1(py, (0, &value))?;
                self.epoch.bind(py).add(delta)
            };
            match to_datetime() {
                Ok(datetime) => Ok(datetime),
                Err(err)
                    if err.is_instance_of::<PyOverflowError>(py)
                        || err.is_instance_of::<PyValueError>(py) =>
                {
                    Ok(value)
                }
                Err(err) => Err(err),
            }
        } else {
            Ok(dict.into_any())
        }
    }
}

fn proto_to_json<'py>(
    py: Python<'py>,
    proto: &dyn MessageDyn,
) -> PyResult<Bound<'py, PyAny>> {
    let mut module_output_json = Vec::new();

    let mut serializer =
        yara_x_proto::json::Serializer::new(&mut module_output_json);

    serializer
        .serialize(proto)
        .expect("unable to serialize JSON produced by module");

    let json = PyModule::import(py, "json")?;
    let json_loads = json.getattr("loads")?;

    let kwargs = PyDict::new(py);

    // The `object_hook` argument for `json.loads` allows to pass a callable
    // that can transform JSON objects on the fly. This is used in order to
    // decode some types that are not directly representable in JSON. See the
    // documentation for JsonDecode for details.
    kwargs.set_item("object_hook", JsonDecoder::new(py)?)?;
    // By default, json.loads doesn't allow control character (\t, \n, etc)
    // in strings, we need to set strict=False to allow them.
    // https://github.com/VirusTotal/yara-x/issues/365
    kwargs.set_item("strict", false)?;

    json_loads.call((module_output_json,), Some(&kwargs))
}

create_exception!(
    yara_x,
    CompileError,
    PyException,
    "Exception raised when compilation fails"
);

create_exception!(
    yara_x,
    TimeoutError,
    PyException,
    "Exception raised when a timeout occurs during a scan"
);

create_exception!(
    yara_x,
    ScanError,
    PyException,
    "Exception raised when scanning fails"
);

fn map_scan_err(err: yrx::errors::ScanError) -> PyErr {
    match err {
        yrx::errors::ScanError::Timeout => TimeoutError::new_err("timeout"),
        err => ScanError::new_err(err.to_string()),
    }
}

/// Python module for compiling YARA rules and scanning data with them.
///
/// Usage:
///
/// >>> import yara_x
/// >>> rules = yara_x.compile('rule test {strings: $a = "dummy" condition: $a}')
/// >>> matches = rules.scan(b'some dummy data')
/// ```
#[pymodule]
fn yara_x(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("CompileError", m.py().get_type::<CompileError>())?;
    m.add("TimeoutError", m.py().get_type::<TimeoutError>())?;
    m.add("ScanError", m.py().get_type::<ScanError>())?;
    m.add_function(wrap_pyfunction!(compile, m)?)?;
    m.add_function(wrap_pyfunction!(module_names, m)?)?;
    m.add_class::<Rules>()?;
    m.add_class::<Scanner>()?;
    m.add_class::<ScanOptions>()?;
    m.add_class::<ScanResults>()?;
    m.add_class::<Compiler>()?;
    m.add_class::<Rule>()?;
    m.add_class::<Pattern>()?;
    m.add_class::<Match>()?;
    m.add_class::<Formatter>()?;
    m.add_class::<Module>()?;
    m.add_class::<MetaType>()?;
    m.add_class::<IgnoredRule>()?;
    m.add_class::<IgnoredRuleReason>()?;
    // This module still exposes unsendable classes and uses unsafe lifetime
    // extensions in the bindings, so it should not advertise free-threaded
    // safety until the API is properly audited and redesigned.
    m.gil_used(true)?;
    Ok(())
}
