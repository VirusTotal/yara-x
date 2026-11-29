use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashMap;
use std::fmt::{Debug, Display, Formatter};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use annotate_snippets::renderer::{AnsiColor, Color, DEFAULT_TERM_WIDTH};
use annotate_snippets::{AnnotationKind, Group, Origin, Snippet, renderer};
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};

use yara_x_parser::Span;

use crate::SourceCode;

pub type Level = annotate_snippets::Level<'static>;

/// Identifier for each source code file registered in a [`ReportBuilder`].
/// Each source file gets assigned its own unique `SourceId` when registered
/// via [`ReportBuilder::register_source`].
#[derive(Hash, Eq, PartialEq, Clone, Copy, Debug, Default)]
pub struct SourceId(u32);

/// A `CodeLoc` points to a fragment of source code.
///
/// It consists of a [`SourceId`] and a [`Span`], where the former identifies
/// the source file, and the latter a span of text within that source file.
///
/// The [`SourceId`] is optional, if it is [`None`] it means that the [`Span`]
/// is relative to the current source file.
#[derive(PartialEq, Debug, Clone, Eq, Default)]
pub struct CodeLoc {
    source_id: Option<SourceId>,
    span: Span,
}

impl CodeLoc {
    pub(crate) fn new(source_id: Option<SourceId>, span: Span) -> Self {
        Self { source_id, span }
    }

    pub(crate) fn source_id(&self) -> Option<SourceId> {
        self.source_id
    }
}

/// A patch that be applied for fixing a warning or error.
pub struct Patch {
    code_cache: Arc<CodeCache>,
    code_loc: CodeLoc,
    replacement: String,
}

impl Patch {
    /// Origin of the source code, as specified by [`SourceCode::with_origin`].
    pub fn origin(&self) -> Option<String> {
        self.code_cache
            .read()
            .get(&self.code_loc.source_id.unwrap())
            .unwrap()
            .origin
            .clone()
    }

    /// Span covering the portion of source code that needs to be replaced.
    pub fn span(&self) -> Span {
        self.code_loc.span.clone()
    }

    /// The new code that should replace the original one indicated by
    /// [`Patch::span`].
    pub fn replacement(&self) -> &str {
        &self.replacement
    }
}

/// Represents an error or warning report.
///
/// This structure represents the message displayed to the user when an error
/// or warning occurs. It implements the [`Display`] trait, ensuring that when
/// printed, it reflects the standard error format used by YARA-X. For example:
///
/// ```text
/// error[E006]: unexpected negative number
///  --> line:6:12
///   |
/// 6 |     $a in (-1..0)
///   |            ^^ this number can not be negative
///   |
/// ```
///
/// In addition to generating the report, this type provides access to the
/// individual components of the report, which include:
///
/// - `level`: Indicates the severity, either `Level::Error` or `Level::Warning`.
/// - `code`: A unique code that identifies the specific error or warning
///   (e.g., "E006").
/// - `title`: The title of the report (e.g., "unexpected negative number").
/// - `labels`: A collection of labels included in the report. Each label
///   contains a level, a span, and associated text.
/// - `footers`: A collection notes that appear after the end of the report.
#[derive(Clone)]
pub(crate) struct Report {
    code_cache: Arc<CodeCache>,
    with_colors: bool,
    max_width: usize,
    level: Level,
    code: &'static str,
    title: String,
    labels: Vec<(Level, CodeLoc, String)>,
    footers: Vec<(Level, String)>,
    sections: Vec<Section>,
}

#[derive(Clone)]
pub(crate) struct Section {
    level: Level,
    title: String,
    patches: Vec<(CodeLoc, String)>,
}

impl Report {
    /// Returns the report's title.
    #[inline]
    pub(crate) fn title(&self) -> &str {
        self.title.as_str()
    }

    /// Returns the spans of the report's labels.
    #[inline]
    pub(crate) fn label_spans(&self) -> impl Iterator<Item = &Span> {
        self.labels.iter().map(|(_, code_loc, _)| &code_loc.span)
    }

    /// Returns the report's labels.
    pub(crate) fn labels(&self) -> impl Iterator<Item = Label<'_>> {
        self.labels.iter().map(|(level, code_loc, text)| {
            let source_id =
                code_loc.source_id.expect("CodeLoc without source ID");

            let code_cache = self.code_cache.read();
            let cache_entry = code_cache.get(&source_id).unwrap();
            let span = code_loc.span.clone();

            let (line, column) = match cache_entry
                .byte_offset_to_line_col(span.start())
            {
                Some((line, column)) => (line, column),
                None => panic!(
                    "can't find line and column for span {span} in code:\n{}",
                    cache_entry.code
                ),
            };

            Label {
                level: level_as_text(level),
                code_origin: cache_entry.origin.clone(),
                line,
                column,
                span,
                text,
            }
        })
    }

    /// Returns the report's footers.
    #[inline]
    pub(crate) fn footers(&self) -> impl Iterator<Item = Footer<'_>> {
        self.footers
            .iter()
            .map(|(level, text)| Footer { level: level_as_text(level), text })
    }

    /// Returns all the patches in the report.
    pub(crate) fn patches(&self) -> impl Iterator<Item = Patch> + use<'_> {
        self.sections.iter().flat_map(|section| {
            section.patches.iter().map(|(code_loc, replacement)| Patch {
                code_cache: self.code_cache.clone(),
                code_loc: code_loc.clone(),
                replacement: replacement.clone(),
            })
        })
    }

    pub(crate) fn new_section<T: Into<String>>(
        &mut self,
        level: Level,
        title: T,
    ) -> &mut Self {
        self.sections.push(Section {
            level,
            title: title.into(),
            patches: vec![],
        });
        self
    }

    pub(crate) fn patch<R: Into<String>>(
        &mut self,
        code_loc: CodeLoc,
        replacement: R,
    ) -> &mut Self {
        if self.sections.is_empty() {
            self.new_section(Level::HELP, "consider the following change");
        };
        self.sections
            .last_mut()
            .unwrap()
            .patches
            .push((code_loc, replacement.into()));
        self
    }

    pub(crate) fn code_url(&self) -> Option<String> {
        match self.level {
            Level::ERROR if self.code != "E100" => Some(format!(
                "https://virustotal.github.io/yara-x/docs/errors/#{}",
                self.code
            )),
            Level::WARNING => Some(format!(
                "https://virustotal.github.io/yara-x/docs/warnings/#{}",
                self.code
            )),
            _ => None,
        }
    }
}

impl Serialize for Report {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let labels = self.labels().collect::<Vec<_>>();
        let footers = &self.footers().collect::<Vec<_>>();

        let mut s = serializer.serialize_struct("report", 4)?;

        s.serialize_field("code", &self.code)?;
        s.serialize_field("title", &self.title)?;

        // Find the first label with the same level as the report itself.
        // The report's line and column will be the line and column of
        // that label.
        if let Some(label) = labels
            .iter()
            .find(|label| label.level == level_as_text(&self.level))
        {
            s.serialize_field("line", &label.line)?;
            s.serialize_field("column", &label.column)?;
        }

        s.serialize_field("labels", &labels)?;
        s.serialize_field("footers", &footers)?;
        s.serialize_field("text", &self.to_string())?;
        s.end()
    }
}

impl PartialEq for Report {
    fn eq(&self, other: &Self) -> bool {
        self.level.eq(&other.level)
            && self.code.eq(other.code)
            && self.title.eq(&other.title)
            && self.labels.eq(&other.labels)
            && self.footers.eq(&other.footers)
    }
}

impl Eq for Report {}

impl Debug for Report {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self}")
    }
}

impl Display for Report {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let code_cache = self.code_cache.read();

        let mut title =
            self.level.clone().primary_title(&self.title).id(self.code);

        // `annotate_snippets` renders `id_url` using ANSI OSC 8 escape
        // sequences even when `Renderer::plain()` is used, so only set it
        // when `with_colors` is enabled.
        if self.with_colors
            && let Some(url) = self.code_url()
        {
            title = title.id_url(url);
        }

        let mut group = Group::with_title(title);

        let mut source_ids = Vec::new();
        for (_, label_ref, _) in &self.labels {
            let sid = label_ref.source_id.unwrap();
            if !source_ids.contains(&sid) {
                source_ids.push(sid);
            }
        }

        for source_id in source_ids {
            let cache_entry = code_cache.get(&source_id).unwrap();

            // To optimize snippet rendering for large files, we avoid passing
            // the entire source code to annotate_snippets. Instead, we find
            // the minimum and maximum byte offsets across all labels in this
            // source file, locate their enclosing lines, and slice only that
            // minimal section of code.
            let min_offset = self
                .labels
                .iter()
                .filter(|l| l.1.source_id.unwrap() == source_id)
                .map(|l| l.1.span.start())
                .min()
                .unwrap();

            let max_offset = self
                .labels
                .iter()
                .filter(|l| l.1.source_id.unwrap() == source_id)
                .map(|l| l.1.span.end())
                .max()
                .unwrap();

            let (sliced_src, line_start, slice_start) =
                get_source_slice(cache_entry, min_offset, max_offset);

            let path = cache_entry.origin.as_deref().unwrap_or("line");
            let labels = || {
                self.labels
                    .iter()
                    .filter(|l| l.1.source_id.unwrap() == source_id)
            };

            if is_snippet_too_large(sliced_src, self.max_width) {
                // Skip rendering the source snippet in extreme cases (e.g.
                // very long lines or huge slices) and report only each
                // label's location and message.
                for (level, label_ref, label) in labels() {
                    let mut origin = Origin::path(path);
                    if let Some((line, column)) = cache_entry
                        .byte_offset_to_line_col(label_ref.span.start())
                    {
                        origin = origin.line(line).char_column(column);
                    }
                    group = group.element(origin);
                    if !label.is_empty() {
                        group = group
                            .element(level.clone().message(label.as_str()));
                    }
                }
            } else {
                // Construct snippet with the sliced source and explicitly align
                // the starting line number.
                let mut snippet = Snippet::source(sliced_src)
                    .line_start(line_start)
                    .path(path);

                for (level, label_ref, label) in labels() {
                    let annotation_kind = if matches!(level, &Level::ERROR) {
                        AnnotationKind::Primary
                    } else {
                        AnnotationKind::Context
                    };

                    // Shift annotation spans relative to the start
                    // of our sliced source code.
                    let span_start =
                        label_ref.span.start().saturating_sub(slice_start);
                    let span_end =
                        label_ref.span.end().saturating_sub(slice_start);

                    snippet = snippet.annotation(
                        annotation_kind
                            .span(span_start..span_end)
                            .label(label),
                    );
                }

                group = group.element(snippet);
            }
        }

        for (level, text) in &self.footers {
            group = group.element(level.clone().message(text.as_str()));
        }

        let renderer = if self.with_colors {
            annotate_snippets::Renderer::styled()
        } else {
            annotate_snippets::Renderer::plain()
        };

        let renderer = renderer.term_width(self.max_width);

        let mut groups = vec![group];

        for section in &self.sections {
            if section.patches.is_empty() {
                continue;
            }
            let sid = section.patches[0].0.source_id.unwrap();
            let cache_entry = code_cache.get(&sid).unwrap();

            // Similarly, slice the source code around the minimum and maximum
            // patch offsets.
            let min_offset = section
                .patches
                .iter()
                .map(|(loc, _)| loc.span.start())
                .min()
                .unwrap();
            let max_offset = section
                .patches
                .iter()
                .map(|(loc, _)| loc.span.end())
                .max()
                .unwrap();

            let (sliced_src, line_start, slice_start) =
                get_source_slice(cache_entry, min_offset, max_offset);

            if is_snippet_too_large(sliced_src, self.max_width) {
                continue;
            }

            let mut snippet = Snippet::source(sliced_src)
                .line_start(line_start)
                .path(cache_entry.origin.as_deref().unwrap_or("line"));

            for (code_loc, replacement) in &section.patches {
                // Shift patch spans relative to the sliced source code.
                let span_start =
                    code_loc.span.start().saturating_sub(slice_start);
                let span_end = code_loc.span.end().saturating_sub(slice_start);

                snippet = snippet.patch(annotate_snippets::Patch::new(
                    span_start..span_end,
                    replacement,
                ))
            }

            groups.push(
                section
                    .level
                    .clone()
                    .secondary_title(&section.title)
                    .element(snippet),
            );
        }

        let text = renderer.render(&groups);

        write!(f, "{text}")
    }
}

/// Given a cache entry and byte offset range, returns the minimal source code
/// slice, its 1-based starting line number, and starting byte offset.
fn get_source_slice(
    cache_entry: &CodeCacheEntry,
    min_offset: usize,
    max_offset: usize,
) -> (&str, usize, usize) {
    let line_starts = &cache_entry.line_starts;
    let start_line_idx =
        line_starts.partition_point(|&x| x <= min_offset).saturating_sub(1);
    let end_line_idx =
        line_starts.partition_point(|&x| x <= max_offset).saturating_sub(1);

    let slice_start = line_starts[start_line_idx];
    let slice_end = if end_line_idx + 1 < line_starts.len() {
        line_starts[end_line_idx + 1]
    } else {
        cache_entry.code.len()
    };

    (
        &cache_entry.code[slice_start..slice_end],
        start_line_idx + 1,
        slice_start,
    )
}

/// Maximum byte size of a source slice rendered in a report snippet.
const MAX_SNIPPET_BYTES: usize = 32 * 1024;

/// Returns `true` if `src` is too wide or too large to render as a source
/// snippet.
///
/// `annotate_snippets` disables horizontal cropping when labels are farther
/// apart than `max_width`, and always renders lines containing patches in
/// full. Skipping the source snippet in extreme cases prevents report text
/// and rendering time from growing quadratically with line length or slice
/// size.
fn is_snippet_too_large(src: &str, max_width: usize) -> bool {
    let max_line_len = max_width.saturating_mul(4);
    src.len() > MAX_SNIPPET_BYTES
        || (src.len() > max_line_len
            && src.lines().any(|line| line.len() > max_line_len))
}

/// Represents a label in an error or warning report.
#[derive(Serialize)]
pub struct Label<'a> {
    level: &'a str,
    code_origin: Option<String>,
    line: usize,
    column: usize,
    span: Span,
    text: &'a str,
}

impl Label<'_> {
    #[inline]
    pub fn origin(&self) -> Option<&str> {
        self.code_origin.as_deref()
    }

    #[inline]
    pub fn span(&self) -> &Span {
        &self.span
    }

    #[inline]
    pub fn text(&self) -> &str {
        self.text
    }
}

/// Represents a footer in an error or warning report.
#[derive(Serialize)]
pub struct Footer<'a> {
    level: &'a str,
    text: &'a str,
}

/// Builds error and warning reports.
///
/// `ReportBuilder` helps to create error and warning reports. It stores a copy
/// of every source file registered with [register_source], and then allows
/// creating error reports with annotated code snippets obtained from those
/// source files.
///
/// [register_source]: ReportBuilder::register_source
pub struct ReportBuilder {
    with_colors: bool,
    max_width: usize,
    current_source_id: Cell<Option<SourceId>>,
    next_source_id: Cell<SourceId>,
    code_cache: Arc<CodeCache>,
}

/// A cache containing source files registered in a [`ReportBuilder`].
struct CodeCache {
    data: RwLock<HashMap<SourceId, CodeCacheEntry>>,
}

impl CodeCache {
    fn new() -> Self {
        Self { data: RwLock::new(HashMap::new()) }
    }

    pub fn read(
        &self,
    ) -> RwLockReadGuard<'_, HashMap<SourceId, CodeCacheEntry>> {
        self.data.read().unwrap()
    }

    pub fn write(
        &self,
    ) -> RwLockWriteGuard<'_, HashMap<SourceId, CodeCacheEntry>> {
        self.data.write().unwrap()
    }
}

/// Each of the entries stored in [`CodeCache`].
struct CodeCacheEntry {
    code: String,
    line_starts: Vec<usize>,
    is_ascii: bool,
    origin: Option<String>,
}

impl CodeCacheEntry {
    /// Given a position indicated as a byte offset, returns the same position
    /// as a (line, column) pair.
    fn byte_offset_to_line_col(
        &self,
        byte_offset: usize,
    ) -> Option<(usize, usize)> {
        if byte_offset > self.code.len()
            || !self.code.is_char_boundary(byte_offset)
        {
            return None;
        }

        let line = self.line_starts.partition_point(|&x| x <= byte_offset);
        let line_start = self.line_starts[line - 1];
        let col = if self.is_ascii {
            byte_offset - line_start + 1
        } else {
            self.code[line_start..byte_offset].chars().count() + 1
        };

        Some((line, col))
    }
}

impl Default for ReportBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ReportBuilder {
    pub(crate) fn origins(
        &self,
        source_ids: impl Iterator<Item = SourceId>,
    ) -> rustc_hash::FxHashMap<SourceId, String> {
        let cache = self.code_cache.read();
        let mut origins = rustc_hash::FxHashMap::default();
        for id in source_ids {
            if let Some(origin) =
                cache.get(&id).and_then(|entry| entry.origin.as_ref())
            {
                origins.entry(id).or_insert_with(|| origin.clone());
            }
        }
        origins
    }

    /// Creates a new instance of [`ReportBuilder`].
    pub fn new() -> Self {
        Self {
            with_colors: false,
            max_width: DEFAULT_TERM_WIDTH,
            current_source_id: Cell::new(None),
            next_source_id: Cell::new(SourceId(0)),
            code_cache: Arc::new(CodeCache::new()),
        }
    }

    /// Indicates whether the reports should have colors. By default, this is
    /// `false`.
    pub fn with_colors(&mut self, yes: bool) -> &mut Self {
        self.with_colors = yes;
        self
    }

    /// Sets the maximum number of columns while rendering error messages.
    ///
    /// The default value is 140.
    pub fn max_width(&mut self, width: usize) -> &mut Self {
        self.max_width = width;
        self
    }

    /// Returns the current [`SourceId`].
    ///
    /// This is the [`SourceId`] for the most recently registered source code,
    /// or the most recent call to [`ReportBuilder::set_current_source_id`].
    pub fn get_current_source_id(&self) -> Option<SourceId> {
        self.current_source_id.get()
    }

    /// Sets the current [`SourceId`] to the given one.
    pub fn set_current_source_id(&mut self, source_id: SourceId) {
        self.current_source_id.set(Some(source_id));
    }

    /// Converts a span to a [`CodeLoc`] using the current source ID.
    ///
    /// This is a convenience method that creates a [`CodeLoc`] with the current
    /// source ID and the provided span.
    pub fn span_to_code_loc(&self, span: Span) -> CodeLoc {
        CodeLoc::new(self.get_current_source_id(), span)
    }

    /// Returns the green style used in error/warning reports.
    ///
    /// This is an example of how to use it:
    ///
    /// ```text
    /// let style = report_builder.green_style();
    /// format!("lorem ipsum {style}dolor sit amet{style:#}");
    /// ```
    ///
    /// In the example above "dolor sit amet" will be painted in green, except
    /// if colors are disabled.
    pub fn green_style(&self) -> renderer::Style {
        if self.with_colors {
            renderer::Style::new()
                .fg_color(Some(Color::Ansi(AnsiColor::BrightGreen)))
        } else {
            renderer::Style::new()
        }
    }

    /// Registers a source code with the report builder.
    ///
    /// Before calling [`ReportBuilder::create_report`] for creating error
    /// reports, the source code containing the error must be registered
    /// using this function.
    ///
    /// This function allows code that is not valid UTF-8, in such cases it
    /// replaces the invalid characters with the UTF-8 replacement character.
    ///
    /// The function returns a [`SourceID`] that identifies the registered
    /// source code. The current source ID is also set to this ID.
    pub fn register_source(&self, src: &SourceCode) -> SourceId {
        let source_id = self.next_source_id.get();
        self.next_source_id.set(SourceId(source_id.0 + 1));
        self.current_source_id.set(Some(source_id));

        self.code_cache.write().entry(source_id).or_insert_with(|| {
            let s = if let Some(s) = src.valid {
                Cow::Borrowed(s)
            } else {
                String::from_utf8_lossy(src.raw.as_ref())
            };
            let code = s.replace('\t', " ");
            let line_starts = compute_line_starts(&code);
            let is_ascii = code.is_ascii();
            CodeCacheEntry {
                // Replace tab characters with a single space. This doesn't
                // affect code spans, because the number of characters remain
                // the same, but prevents error messages from being wrongly
                // formatted when they are printed.
                code,
                line_starts,
                is_ascii,
                origin: src.origin.clone(),
            }
        });

        source_id
    }

    /// Returns the fragment from the current source code indicated by `span`.
    pub fn get_snippet(&self, span: Span) -> String {
        let source_id = self.get_current_source_id().unwrap();
        let code_cache = self.code_cache.read();
        let cache_entry = code_cache.get(&source_id).unwrap();
        let src = cache_entry.code.as_str();

        src[span.range()].to_string()
    }

    /// Creates a new error or warning report.
    pub fn create_report(
        &self,
        level: Level,
        code: &'static str,
        title: String,
        labels: Vec<(Level, CodeLoc, String)>,
        footers: Vec<(Level, Option<String>)>,
    ) -> Report {
        // Make sure there's at least one label.
        assert!(!labels.is_empty());

        // Remove footers where text is None.
        let footers = footers
            .into_iter()
            .filter_map(|(level, text)| text.map(|text| (level, text)))
            .collect();

        Report {
            code_cache: self.code_cache.clone(),
            with_colors: self.with_colors,
            max_width: self.max_width,
            level,
            code,
            title,
            labels,
            footers,
            sections: Vec::new(),
        }
    }
}

fn level_as_text(level: &Level) -> &'static str {
    match *level {
        Level::ERROR => "error",
        Level::WARNING => "warning",
        Level::INFO => "info",
        Level::NOTE => "note",
        Level::HELP => "help",
        _ => panic!("unsupported level {level:?}"),
    }
}

fn compute_line_starts(text: &str) -> Vec<usize> {
    let mut line_starts = vec![0];
    for (i, c) in text.char_indices() {
        if c == '\n' {
            line_starts.push(i + 1);
        }
    }
    line_starts
}

#[cfg(test)]
mod tests {
    use crate::compiler::report::{CodeCacheEntry, compute_line_starts};

    fn helper(text: &str, offset: usize) -> Option<(usize, usize)> {
        let line_starts = compute_line_starts(text);
        let entry = CodeCacheEntry {
            code: text.to_string(),
            line_starts,
            is_ascii: text.is_ascii(),
            origin: None,
        };
        entry.byte_offset_to_line_col(offset)
    }

    #[test]
    fn byte_offset_to_line_col_single_line() {
        let text = "Hello, World!";
        assert_eq!(helper(text, 0), Some((1, 1))); // Start of the string
        assert_eq!(helper(text, 7), Some((1, 8))); // Byte offset of 'W'
        assert_eq!(helper(text, 12), Some((1, 13))); // Byte offset of '!'
    }

    #[test]
    fn byte_offset_to_line_col_multiline() {
        let text = "Hello\nRust\nWorld!";
        assert_eq!(helper(text, 0), Some((1, 1))); // First character
        assert_eq!(helper(text, 5), Some((1, 6))); // End of first line (newline)
        assert_eq!(helper(text, 6), Some((2, 1))); // Start of second line ('R')
        assert_eq!(helper(text, 9), Some((2, 4))); // Byte offset of 't' in "Rust"
        assert_eq!(helper(text, 11), Some((3, 1))); // Start of third line ('W')
    }

    #[test]
    fn byte_offset_to_line_col_empty_string() {
        let text = "";
        assert_eq!(helper(text, 0), Some((1, 1)));
    }

    #[test]
    fn byte_offset_to_line_col_out_of_bounds() {
        let text = "Hello, World!";
        assert_eq!(helper(text, text.len() + 1), None);
    }

    #[test]
    fn byte_offset_to_line_col_end_of_string() {
        let text = "Hello, World!";
        assert_eq!(helper(text, text.len()), Some((1, 14))); // Last position after '!'
    }

    #[test]
    fn byte_offset_to_line_col_multibyte_characters() {
        let text = "Hello, 你好!";
        assert_eq!(helper(text, 7), Some((1, 8))); // Position of '你'
        assert_eq!(helper(text, 8), None); // Position in the middle of '你'
        assert_eq!(helper(text, 10), Some((1, 9))); // Position of '好'
        assert_eq!(helper(text, 13), Some((1, 10))); // Position of '!'
    }

    #[test]
    fn report_skips_extreme_snippets() {
        use crate::SourceCode;
        use crate::compiler::report::{Level, ReportBuilder};
        use yara_x_parser::Span;

        let filler = "x".repeat(10000);
        let src = format!("rule ñ {{ {filler} }} rule a {{ {filler} }}");

        let builder = ReportBuilder::new();
        builder.register_source(&SourceCode::from(src.as_str()));

        let first = builder.span_to_code_loc(Span(5..7));
        let second = builder.span_to_code_loc(Span(10018..10019));

        let mut report = builder.create_report(
            Level::ERROR,
            "E012",
            "duplicate rule".to_string(),
            vec![
                (Level::ERROR, second.clone(), "duplicate".to_string()),
                (Level::NOTE, first, "declared here".to_string()),
            ],
            vec![(Level::NOTE, Some("footer note".to_string()))],
        );

        report.patch(second, "b");

        let text = report.to_string();

        // Source and patch snippets are skipped on very long lines, while the
        // title, exact file:line:column locations, label messages, and footers
        // are preserved.
        assert_eq!(
            text,
            "error[E012]: duplicate rule\n\
             --> line:1:10018\n\
             \x20= error: duplicate\n\
             ::: line:1:6\n\
             \x20= note: declared here\n\
             \x20= note: footer note"
        );
    }

    #[test]
    fn report_code_url() {
        use crate::SourceCode;
        use crate::compiler::report::{Level, ReportBuilder};
        use yara_x_parser::Span;

        let mut builder = ReportBuilder::new();
        builder.register_source(&SourceCode::from(
            "rule test { condition: true }",
        ));
        let loc = builder.span_to_code_loc(Span(0..4));

        // Without colors, OSC 8 URL sequences must not be emitted.
        let report_plain = builder.create_report(
            Level::ERROR,
            "E001",
            "syntax error".to_string(),
            vec![(Level::ERROR, loc.clone(), "error here".to_string())],
            vec![],
        );
        assert!(!report_plain.to_string().contains("\x1B]8;;"));

        // With colors enabled, error and warning codes include documentation URLs.
        builder.with_colors(true);

        let error_report = builder.create_report(
            Level::ERROR,
            "E001",
            "syntax error".to_string(),
            vec![(Level::ERROR, loc.clone(), "error here".to_string())],
            vec![],
        );
        assert!(error_report.to_string().contains(
            "\x1B]8;;https://virustotal.github.io/yara-x/docs/errors/#E001\x1B\\"
        ));

        let warning_report = builder.create_report(
            Level::WARNING,
            "slow_pattern",
            "slow pattern".to_string(),
            vec![(Level::WARNING, loc.clone(), "warning here".to_string())],
            vec![],
        );
        assert!(warning_report.to_string().contains(
            "\x1B]8;;https://virustotal.github.io/yara-x/docs/warnings/#slow_pattern\x1B\\"
        ));

        // Custom error E100 should not include a documentation URL.
        let custom_error = builder.create_report(
            Level::ERROR,
            "E100",
            "custom error".to_string(),
            vec![(Level::ERROR, loc, "custom error here".to_string())],
            vec![],
        );
        assert!(!custom_error.to_string().contains("\x1B]8;;"));
    }

    #[test]
    fn all_codes_are_documented() {
        use crate::errors::CompileError;
        use crate::warnings::Warning;
        use std::fs;
        use std::path::Path;

        let errors_md =
            Path::new("../site/content/docs/errors_and_warnings/errors.md");
        if errors_md.exists() {
            let content = fs::read_to_string(errors_md).unwrap();
            for code in CompileError::all_codes() {
                if code == "E100" {
                    continue;
                }
                let heading = format!("## {code} {{#{code}}}");
                assert!(
                    content.contains(&heading),
                    "error code `{code}` is missing `{heading}` in {errors_md:?}"
                );
            }
        }

        let warnings_md =
            Path::new("../site/content/docs/errors_and_warnings/warnings.md");
        if warnings_md.exists() {
            let content = fs::read_to_string(warnings_md).unwrap();
            for code in Warning::all_codes() {
                let heading = format!("## {code} {{#{code}}}");
                assert!(
                    content.contains(&heading),
                    "warning code `{code}` is missing `{heading}` in {warnings_md:?}"
                );
            }
        }
    }
}
