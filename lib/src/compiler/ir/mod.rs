/*! Intermediate representation (IR) for a set of YARA rules.

The IR is a tree representing a set of YARA rules. This tree is similar to the
AST, but it contains type information for expressions and identifiers, something
that the AST doesn't have. The IR is generated from the AST, and the compiled
[Rules] are generated from the IR. This means that the IR is further away from
the original source code than the AST, and closer to the emitted code. The build
process goes like:

  `source code -> CST -> AST -> IR -> compiled rules`

Contrary to the AST, the IR doesn't have a one-to-one correspondence to the
original source code, the compiler is free to transform the IR in ways that
maintain the semantics of the original source code but doesn't match the code
exactly. This could be done for example for optimization purposes. Another
example is constant folding, which is done while the IR is being built,
converting expressions like `2+2+2` into the constant `6`.

The portions of the IR representing regular expressions and hex patterns
are entrusted to the [regex_syntax] crate, particularly to its [Hir] type. This
crate parses regular expressions and produce the corresponding [Hir]. For hex
patterns the [Hir] is generated from the AST by the [`hex2hir`] module.

Using a common representation for both regular expressions and hex patterns
allows using the same regex engine for matching both types of patterns.

[Rules]: crate::compiler::Rules
[regex_syntax]: https://docs.rs/regex-syntax/latest/regex_syntax/
[Hir]: regex_syntax::hir::Hir
*/

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, Bound};
use std::fmt::{Debug, Formatter};
use std::hash::{Hash, Hasher};
use std::mem;
use std::mem::discriminant;
use std::ops::{Index, RangeInclusive};
use std::rc::Rc;

use bitflags::bitflags;
use bstr::{BString, ByteSlice};
use rustc_hash::FxHasher;
use serde::{Deserialize, Serialize};

use yara_x_parser::Span;
use yara_x_parser::ast::Ident;

use crate::compiler::context::Var;
use crate::compiler::ir::dfs::{
    DFSIter, DFSWithScopeIter, Event, EventContext, dfs_common,
};

use crate::compiler::{
    FilesizeBounds, HeaderConstraint, LiteralSetId, RegExpSetId, RuleId,
};
use crate::re;
use crate::symbols::Symbol;
use crate::types::Value::Const;
use crate::types::{FuncSignature, Type, TypeValue};
use crate::utils::cast;

pub(in crate::compiler) use ast2ir::patterns_from_ast;
pub(in crate::compiler) use ast2ir::rule_condition_from_ast;

mod ast2ir;
mod dfs;
mod hex2hir;

#[cfg(test)]
mod tests;

bitflags! {
    /// Flags associated to rule patterns.
    ///
    /// These flags roughly correspond to the allowed YARA pattern modifiers,
    /// and they are set according to the combination of modifiers that appears
    /// alongside the pattern in the source code. For text and regexp patterns,
    /// the `WideOnly` flag will be set when `wide` is used without `ascii`, and
    /// `WideAndAscii` will be set when both `wide` and `ascii` are used. When
    /// neither modifier is used (default ASCII mode) or for hex patterns,
    /// neither of these two flags is set.
    ///
    /// There are also additional flags that are not related to pattern
    /// modifiers (like: `NonAnchorable`), but convey information about the
    /// pattern itself.
    #[derive(Debug, Clone, Copy, Hash, Serialize, Deserialize, PartialEq, Eq)]
    pub struct PatternFlags: u16 {
        const WideOnly             = 0x0001;
        const WideAndAscii         = 0x0002;
        const Nocase               = 0x0004;
        const Base64               = 0x0008;
        const Base64Wide           = 0x0010;
        const Xor                  = 0x0020;
        const Fullword             = 0x0040;
        const Private              = 0x0080;
        const NonAnchorable        = 0x0100;
    }
}

/// Represents a pattern in the context of a specific rule.
///
/// It encapsulates a [`Pattern`] alongside an identifier and information
/// regarding whether the pattern is anchored. The key distinction between
/// this type and [`Pattern`] lies in the context: while the latter defines
/// a pattern in a generic context, this structure represents a pattern
/// within the confines of a specific rule. If two distinct rules declare
/// precisely the same pattern, including any modifiers, they will reference
/// the same [`Pattern`] instance.
use std::num::NonZeroU32;

pub(crate) struct PatternInRule<'src> {
    identifier: Ident<'src>,
    pattern: Pattern,
    span: Span,
    in_use: bool,
}

impl<'src> PatternInRule<'src> {
    #[inline]
    pub fn identifier(&self) -> &Ident<'src> {
        &self.identifier
    }

    #[inline]
    pub fn into_pattern(self) -> Pattern {
        self.pattern
    }

    #[inline]
    pub fn pattern(&self) -> &Pattern {
        &self.pattern
    }

    #[inline]
    pub fn pattern_mut(&mut self) -> &mut Pattern {
        &mut self.pattern
    }

    #[inline]
    pub fn span(&self) -> &Span {
        &self.span
    }

    #[inline]
    pub fn anchored_at(&self) -> Option<usize> {
        self.pattern.anchored_at()
    }

    #[inline]
    pub fn in_use(&self) -> bool {
        self.in_use
    }

    /// Anchor the pattern to a given offset. This means that the pattern can
    /// match only at that offset and nowhere else. This is a no-op for
    /// patterns that are flagged as non-anchorable.
    ///
    /// Also, if this function is called twice with different offsets, the
    /// pattern becomes non-anchorable because it can't be anchored to two
    /// different offsets.
    ///
    /// This is used when the condition contains an expression like `$a at 0`
    /// in order to indicate that the pattern (the `$a` pattern in this case)
    /// can match only at a fixed offset.
    pub fn anchor_at(&mut self, offset: usize) -> &mut Self {
        self.pattern.anchor_at(offset);
        self
    }

    /// Make the pattern non-anchorable. Any existing anchor is removed and
    /// future calls to [`PatternInRule::anchor_at`] are ignored.
    ///
    /// This function is used to indicate that a certain pattern can't be
    /// anchored at any fixed offset because it is used in ways that require
    /// finding all the possible matches. For example, in a condition like
    /// `#a > 0 and $a at 0`, the use of `#a` (which returns the number of
    /// occurrences of `$a`), makes `$a` non-anchorable because we need to find
    /// all occurrences of `$a`.
    pub fn make_non_anchorable(&mut self) -> &mut Self {
        self.pattern.make_non_anchorable();
        self
    }

    /// Marks the pattern as used.
    ///
    /// When a pattern is used in the rule's condition this function is called
    /// to indicate that the pattern is in use.
    pub fn mark_as_used(&mut self) -> &mut Self {
        self.in_use = true;
        self
    }

    /// Returns the maximum number of matches required for this pattern in
    /// fast-scan mode, or `None` if all matches must be tracked.
    #[inline]
    pub fn max_matches_in_fast_scan(&self) -> Option<NonZeroU32> {
        self.pattern.max_matches_in_fast_scan()
    }

    /// Updates the maximum number of matches required for this pattern in
    /// fast-scan mode.
    ///
    /// If both the current limit and `limit` are `Some`, the higher of the
    /// two limits is kept. If either is `None`, fast-scanning is disallowed
    /// (`None`).
    #[inline]
    pub fn update_max_matches_in_fast_scan(
        &mut self,
        limit: Option<NonZeroU32>,
    ) -> &mut Self {
        self.pattern.update_max_matches_in_fast_scan(limit);
        self
    }

    /// Disallows fast-scanning for this pattern.
    ///
    /// This is called when the pattern is used in a context that requires
    /// tracking all matches (such as offset `@a`, length `!a`, range-bounded
    /// count `#a in (..)`, anchored checks, or non-constant count comparisons).
    #[inline]
    pub fn disallow_fast_scan(&mut self) -> &mut Self {
        self.pattern.disallow_fast_scan();
        self
    }
}

/// Represents a pattern in YARA.
///
/// This type represents a pattern independently of the rule in which it was
/// declared. Multiple rules declaring exactly the same pattern will share the
/// same instance of [`Pattern`]. For representing a pattern in the context of
/// a specific rule we have [`PatternInRule`], which contains a [`Pattern`] and
/// additional information about how the pattern is used in a rule.
#[derive(Clone, Eq, Hash, PartialEq)]
pub(crate) enum Pattern {
    Text(LiteralPattern),
    Regexp(RegexpPattern),
    Hex(RegexpPattern),
}

impl Pattern {
    #[inline]
    pub fn is_regex(&self) -> bool {
        matches!(self, Pattern::Regexp(_) | Pattern::Hex(_))
    }

    #[inline]
    pub fn flags(&self) -> &PatternFlags {
        match self {
            Pattern::Text(literal) => &literal.flags,
            Pattern::Regexp(regexp) => &regexp.flags,
            Pattern::Hex(regexp) => &regexp.flags,
        }
    }

    #[inline]
    pub fn flags_mut(&mut self) -> &mut PatternFlags {
        match self {
            Pattern::Text(literal) => &mut literal.flags,
            Pattern::Regexp(regexp) => &mut regexp.flags,
            Pattern::Hex(regexp) => &mut regexp.flags,
        }
    }

    #[inline]
    pub fn anchored_at(&self) -> Option<usize> {
        match self {
            Pattern::Text(literal) => literal.anchored_at,
            Pattern::Regexp(regexp) => regexp.anchored_at,
            Pattern::Hex(regexp) => regexp.anchored_at,
        }
    }

    /// Anchor the pattern to a given offset. This means that the pattern can
    /// match only at that offset and nowhere else. This is a no-op for
    /// patterns that are flagged as non-anchorable.
    ///
    /// Also, if this function is called twice with different offsets, the
    /// pattern becomes non-anchorable because it can't be anchored to two
    /// different offsets.
    ///
    /// This is used when the condition contains an expression like `$a at 0`
    /// in order to indicate that the pattern (the `$a` pattern in this case)
    /// can match only at a fixed offset.
    pub fn anchor_at(&mut self, offset: usize) {
        let is_anchorable =
            !self.flags().contains(PatternFlags::NonAnchorable);

        let anchored_at = match self {
            Pattern::Text(literal) => &mut literal.anchored_at,
            Pattern::Regexp(regexp) => &mut regexp.anchored_at,
            Pattern::Hex(regexp) => &mut regexp.anchored_at,
        };

        match anchored_at {
            Some(o) if *o != offset => {
                *anchored_at = None;
                self.flags_mut().insert(PatternFlags::NonAnchorable);
            }
            None if is_anchorable => {
                *anchored_at = Some(offset);
            }
            _ => {}
        }
    }

    /// Make the pattern non-anchorable. Any existing anchor is removed and
    /// future calls to [`PatternInRule::anchor_at`] are ignored.
    ///
    /// This function is used to indicate that a certain pattern can't be
    /// anchored at any fixed offset because it is used in ways that require
    /// finding all the possible matches. For example, in a condition like
    /// `#a > 0 and $a at 0`, the use of `#a` (which returns the number of
    /// occurrences of `$a`), makes `$a` non-anchorable because we need to
    /// find all occurrences of `$a`.
    pub fn make_non_anchorable(&mut self) {
        match self {
            Pattern::Text(literal) => literal.anchored_at = None,
            Pattern::Regexp(regexp) => regexp.anchored_at = None,
            Pattern::Hex(regexp) => regexp.anchored_at = None,
        };
        self.flags_mut().insert(PatternFlags::NonAnchorable);
    }

    pub fn set_filesize_bounds(&mut self, bounds: &FilesizeBounds) {
        match self {
            Pattern::Text(literal) => {
                literal.filesize_bounds = bounds.clone();
            }
            Pattern::Regexp(regexp) | Pattern::Hex(regexp) => {
                regexp.filesize_bounds = bounds.clone();
            }
        }
    }

    #[inline]
    pub fn filesize_bounds(&self) -> &FilesizeBounds {
        match self {
            Pattern::Text(literal) => &literal.filesize_bounds,
            Pattern::Regexp(regexp) => &regexp.filesize_bounds,
            Pattern::Hex(regexp) => &regexp.filesize_bounds,
        }
    }

    pub fn set_header_constraints(&mut self, constraints: &HeaderConstraint) {
        match self {
            Pattern::Text(literal) => {
                literal.header_constraints = constraints.clone();
            }
            Pattern::Regexp(regexp) | Pattern::Hex(regexp) => {
                regexp.header_constraints = constraints.clone();
            }
        }
    }

    #[inline]
    pub fn header_constraints(&self) -> &HeaderConstraint {
        match self {
            Pattern::Text(literal) => &literal.header_constraints,
            Pattern::Regexp(regexp) => &regexp.header_constraints,
            Pattern::Hex(regexp) => &regexp.header_constraints,
        }
    }

    #[inline]
    pub fn max_matches_in_fast_scan(&self) -> Option<NonZeroU32> {
        match self {
            Pattern::Text(literal) => literal.max_matches_in_fast_scan,
            Pattern::Regexp(regexp) | Pattern::Hex(regexp) => {
                regexp.max_matches_in_fast_scan
            }
        }
    }

    #[inline]
    pub fn update_max_matches_in_fast_scan(
        &mut self,
        limit: Option<NonZeroU32>,
    ) {
        let current = match self {
            Pattern::Text(literal) => &mut literal.max_matches_in_fast_scan,
            Pattern::Regexp(regexp) | Pattern::Hex(regexp) => {
                &mut regexp.max_matches_in_fast_scan
            }
        };
        *current = match (*current, limit) {
            (Some(curr), Some(new)) => Some(curr.max(new)),
            _ => None,
        };
    }

    #[inline]
    pub fn disallow_fast_scan(&mut self) {
        match self {
            Pattern::Text(literal) => literal.max_matches_in_fast_scan = None,
            Pattern::Regexp(regexp) | Pattern::Hex(regexp) => {
                regexp.max_matches_in_fast_scan = None
            }
        }
    }
}

#[derive(Clone, Eq, Hash, PartialEq)]
pub(crate) struct LiteralPattern {
    pub flags: PatternFlags,
    pub text: BString,
    pub anchored_at: Option<usize>,
    pub xor_range: Option<RangeInclusive<u8>>,
    pub base64_alphabet: Option<String>,
    pub base64wide_alphabet: Option<String>,
    pub filesize_bounds: FilesizeBounds,
    pub header_constraints: HeaderConstraint,
    pub max_matches_in_fast_scan: Option<NonZeroU32>,
}

#[derive(Clone, Eq, Hash, PartialEq)]
pub(crate) struct RegexpPattern {
    pub flags: PatternFlags,
    pub hir: re::hir::Hir,
    pub anchored_at: Option<usize>,
    pub filesize_bounds: FilesizeBounds,
    pub header_constraints: HeaderConstraint,
    pub max_matches_in_fast_scan: Option<NonZeroU32>,
}

/// The index of a pattern in the rule that declares it.
///
/// The first pattern in the rule has index 0, the second has index 1, and
/// so on.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PatternIdx(usize);

impl PatternIdx {
    #[inline]
    pub fn as_usize(&self) -> usize {
        self.0
    }
}

impl From<usize> for PatternIdx {
    #[inline]
    fn from(value: usize) -> Self {
        Self(value)
    }
}

impl From<&PatternIdx> for i64 {
    #[inline]
    fn from(value: &PatternIdx) -> Self {
        value.0 as i64
    }
}

/// Identifies an expression in the IR tree.
#[derive(Clone, Copy, PartialEq, Eq, Ord, Hash, PartialOrd)]
pub(crate) struct ExprId(u32);

impl ExprId {
    pub const fn none() -> Self {
        ExprId(u32::MAX)
    }
}

impl Debug for ExprId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        if self.0 == u32::MAX {
            write!(f, "None")
        } else {
            write!(f, "{}", self.0)
        }
    }
}

impl From<usize> for ExprId {
    #[inline]
    fn from(value: usize) -> Self {
        Self(value as u32)
    }
}

#[derive(Debug)]
pub(crate) enum Error {
    NumberOutOfRange,
}

/// Intermediate representation (IR) of a rule condition.
///
/// The IR is a tree representing a rule condition. It is generated from the
/// Abstract Syntax Tree (AST), and then transformed when optimizations are
/// applied. Finally, the IR is used as input by the code emitter.
///
/// The tree is represented using a vector of [`Expr`], each expression can
/// reference other expressions (like it its operands) using an [`ExprId`],
/// which is an index in the vector.
pub(crate) struct IR {
    constant_folding: bool,
    /// The [`ExprId`] corresponding to the root node.
    root: Option<ExprId>,
    /// Vector that contains all the nodes in the IR. An [`ExprId`] is an index
    /// within this vector.
    nodes: Vec<Expr>,
    /// Vector that indicates the parent of a node. An [`ExprId`] is an index
    /// within this vector. `parents[expr_id]` returns the node of the expression
    /// identified by `expr_id`.
    parents: Vec<ExprId>,
}

impl IR {
    /// Creates a new [`IR`].
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            parents: Vec::new(),
            root: None,
            constant_folding: false,
        }
    }

    /// Enable constant folding.
    pub fn constant_folding(&mut self, yes: bool) -> &mut Self {
        self.constant_folding = yes;
        self
    }

    /// Clears the tree, removing all nodes.
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.parents.clear();
    }

    /// Given an [`ExprId`] returns a reference to the corresponding [`Expr`].
    #[inline]
    pub fn get(&self, expr_id: ExprId) -> &Expr {
        self.nodes.get(expr_id.0 as usize).unwrap()
    }

    /// Given an [`ExprId`] returns a mutable reference to the corresponding
    /// [`Expr`].
    #[inline]
    pub fn get_mut(&mut self, expr_id: ExprId) -> &mut Expr {
        self.nodes.get_mut(expr_id.0 as usize).unwrap()
    }

    pub fn replace(&mut self, expr_id: ExprId, expr: Expr) -> Expr {
        mem::replace(&mut self.nodes[expr_id.0 as usize], expr)
    }

    #[inline]
    pub fn get_parent(&self, expr_id: ExprId) -> Option<ExprId> {
        let parent = self.parents[expr_id.0 as usize];
        if parent == ExprId::none() {
            return None;
        }
        Some(parent)
    }

    #[inline]
    pub fn set_parent(&mut self, expr_id: ExprId, parent_id: ExprId) {
        self.parents[expr_id.0 as usize] = parent_id;
    }

    /// Given an expression that counts the occurrences of a pattern (`#a` or
    /// `#` inside a `for .. of` loop), determines how many matches the scanner
    /// actually needs to find in fast-scan mode.
    ///
    /// When `#a` is compared against a constant, we don't need to keep finding
    /// matches forever, once a certain number of matches is reached, finding
    /// additional matches won't change the outcome of the comparison:
    ///
    /// - For `#a < 1000` (or `#a >= 1000`), we can stop after 1000 matches.
    ///   Once 1000 matches are found, `#a < 1000` is already `false` (and
    ///   `#a >= 1000` is already `true`), and finding more matches won't
    ///   change that.
    ///
    /// - For `#a > 1000` (or `#a <= 1000`), we must find up to 1001 matches.
    ///   If we stopped at 1000, `#a` would remain at 1000 and `1000 > 1000`
    ///   would evaluate to `false` even when the file has more than 1000
    ///   matches. Finding one extra match (1001) is enough to make `#a > 1000`
    ///   evaluate to `true`.
    ///
    /// - For `#a == 1000` (or `#a != 1000`), we also need 1001 matches so
    ///   we can tell the difference between "exactly 1000 matches" and "more
    ///   than 1000 matches".
    ///
    /// - When `#a` is used directly as a boolean (e.g., `condition: #a` or
    ///   `#a and $b`), we only need **1** match to know that `#a` is non-zero.
    ///
    /// - If `#a` is used in any other way (such as `#a == #b` or `#a + 1 > 10`),
    ///   this function returns `None`, indicating that the scanner cannot stop
    ///   early and must track all matches.
    pub(crate) fn required_matches_for_count(
        &self,
        count_expr_id: ExprId,
    ) -> Option<NonZeroU32> {
        let Some(parent_id) = self.get_parent(count_expr_id) else {
            // Root condition is `#a` (evaluated as boolean `#a != 0`).
            return NonZeroU32::new(1);
        };

        let limit_i64 = match self.get(parent_id) {
            // Boolean contexts where `#a` is evaluated as `#a != 0`.
            Expr::And { .. } | Expr::Or { .. } | Expr::Not { .. } => Some(1),
            Expr::ForOf(for_of) if for_of.body == count_expr_id => Some(1),
            Expr::ForIn(for_in) if for_in.body == count_expr_id => Some(1),
            Expr::With(with) if with.body == count_expr_id => Some(1),
            Expr::OfExprTuple(of) if of.items.contains(&count_expr_id) => {
                Some(1)
            }

            // #a == K, K == #a, #a != K, K != #a -> K + 1 (to distinguish
            // count == K from count > K).
            Expr::Eq { lhs, rhs } | Expr::Ne { lhs, rhs } => {
                let other = if *lhs == count_expr_id { *rhs } else { *lhs };
                self.get(other)
                    .try_as_const_integer()
                    .map(|k| k.saturating_add(1))
            }

            // #a > K -> K + 1; K > #a (i.e. #a < K) -> K.
            Expr::Gt { lhs, rhs } => {
                if *lhs == count_expr_id {
                    self.get(*rhs)
                        .try_as_const_integer()
                        .map(|k| k.saturating_add(1))
                } else {
                    self.get(*lhs).try_as_const_integer()
                }
            }

            // #a >= K -> K; K >= #a (i.e. #a <= K) -> K + 1.
            Expr::Ge { lhs, rhs } => {
                if *lhs == count_expr_id {
                    self.get(*rhs).try_as_const_integer()
                } else {
                    self.get(*lhs)
                        .try_as_const_integer()
                        .map(|k| k.saturating_add(1))
                }
            }

            // #a < K -> K; K < #a (i.e. #a > K) -> K + 1.
            Expr::Lt { lhs, rhs } => {
                if *lhs == count_expr_id {
                    self.get(*rhs).try_as_const_integer()
                } else {
                    self.get(*lhs)
                        .try_as_const_integer()
                        .map(|k| k.saturating_add(1))
                }
            }

            // #a <= K -> K + 1; K <= #a (i.e. #a >= K) -> K.
            Expr::Le { lhs, rhs } => {
                if *lhs == count_expr_id {
                    self.get(*rhs)
                        .try_as_const_integer()
                        .map(|k| k.saturating_add(1))
                } else {
                    self.get(*lhs).try_as_const_integer()
                }
            }

            // Any other parent expression (arithmetic, non-constant comparison,
            // function argument, etc.) requires tracking all matches.
            _ => None,
        }?;

        // Clamp constants <= 0 (e.g. `#a >= 0` or `#a > -5`) to a minimum limit
        // of 1, and return `None` if the limit exceeds `u32::MAX`.
        u32::try_from(limit_i64.max(1)).ok().and_then(NonZeroU32::new)
    }

    /// Pushes an [`Expr`] into the IR tree.
    ///
    /// Returns the [`ExprId`] the identifies the pushed expression in the
    /// IR tree.
    pub fn push(&mut self, expr: Expr) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());

        self.parents.push(ExprId::none());
        self.nodes.push(expr);

        // If the original expression has children, those children were
        // pointing to some other parent, adjust the parent of the
        // children so that they point to the new location.
        for child in self.children(expr_id).collect::<Vec<ExprId>>() {
            self.parents[child.0 as usize] = expr_id;
        }

        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Increase the index of variables used by an expression (including
    /// its subexpressions) by a certain amount.
    ///
    /// The index of variables used by the expression identified by `expr_id`
    /// will be increased by `shift_amount` if the variable has an index that
    /// is larger or equal to `from_index`.
    ///
    /// The purpose of this function is displacing every variable that resides
    /// at some index and above to a higher index, creating a "hole" that can
    /// be occupied by other variables.
    pub fn shift_vars(
        &mut self,
        expr_id: ExprId,
        from_index: i32,
        shift_amount: i32,
    ) {
        self.dfs_mut(expr_id, |evt| match evt {
            Event::Enter((_, expr, _)) => {
                expr.shift_vars(from_index, shift_amount)
            }
            Event::Leave(_) => {}
        });
    }

    /// Returns the maximum variable index referenced or declared in the
    /// subtree rooted at `start`, or `None` if no variables are used.
    fn max_var_index(&self, start: ExprId) -> Option<i32> {
        self.dfs_iter(start)
            .filter_map(|evt| match evt {
                Event::Enter((_, expr, _)) => expr.max_var_index(),
                Event::Leave(_) => None,
            })
            .max()
    }

    /// Returns an iterator that performs a depth first search starting at
    /// the given node.
    pub fn dfs_iter(&self, start: ExprId) -> DFSIter<'_> {
        DFSIter::new(start, self)
    }

    /// Similar to [`IR::dfs_iter`] but returns an iterator that also can offer
    /// information about the current scopes.
    ///
    /// See [`DFSWithScopeIter`] for details.
    pub fn dfs_with_scope(&self, start: ExprId) -> DFSWithScopeIter<'_> {
        DFSWithScopeIter::new(start, self)
    }

    /// Performs a depth-first traversal of the IR tree, calling the `f`
    /// function both upon entering and leaving each node.
    pub fn dfs_mut<F>(&mut self, start: ExprId, mut f: F)
    where
        F: FnMut(Event<(ExprId, &mut Expr, EventContext)>),
    {
        let mut stack = vec![Event::Enter((start, EventContext::None))];

        while let Some(evt) = stack.pop() {
            if let Event::Enter(expr) = evt {
                stack.push(Event::Leave(expr));
            }
            f(match &evt {
                Event::Enter((expr_id, ctx)) => {
                    Event::Enter((*expr_id, self.get_mut(*expr_id), *ctx))
                }
                Event::Leave((expr_id, ctx)) => {
                    Event::Leave((*expr_id, self.get_mut(*expr_id), *ctx))
                }
            });
            if let Event::Enter((expr, ctx)) = evt {
                dfs_common(&self.nodes[expr.0 as usize], ctx, &mut stack);
            }
        }
    }

    /// Finds the first expression in DFS order starting at the `start` node
    /// that matches the given `predicate`, but avoids traversing the
    /// descendants of nodes matching the condition indicated by `prune_if`.
    pub fn dfs_find<P, C>(
        &self,
        start: ExprId,
        predicate: P,
        prune_if: C,
    ) -> Option<&Expr>
    where
        P: Fn(&Expr) -> bool,
        C: Fn(&Expr) -> bool,
    {
        let mut dfs = self.dfs_iter(start);

        while let Some(evt) = dfs.next() {
            if let Event::Enter((_, expr, _)) = evt {
                if predicate(expr) {
                    return Some(expr);
                }
                if prune_if(expr) {
                    dfs.prune();
                }
            }
        }

        None
    }

    /// Returns an iterator that yields the ancestors of the given expression.
    ///
    /// The first item yielded by the iterator is the [`ExprId`] corresponding
    /// to the parent of `expr`, and then keeps going up the ancestors chain
    /// until it reaches the root expression.
    pub fn ancestors(&self, expr: ExprId) -> Ancestors<'_> {
        Ancestors { ir: self, current: expr }
    }

    /// Returns an iterator that yields the children of the given expression.
    pub fn children(&self, expr: ExprId) -> Children<'_> {
        // The children iterator uses a DFS iterator under the hood. By using
        // the `DFSIter::prune` method we avoid traversing all the descendants
        // of the given expression and traverse only its children.
        let mut dfs = self.dfs_iter(expr);
        // The first item returned by the DFS iterator is the Event::Enter
        // that corresponds to `expr` itself, skip it.
        dfs.next();
        // Now the DFS is ready to return the first child.
        Children { dfs }
    }

    /// Computes the hash corresponding to each expression in the IR.
    ///
    /// For each expression in the IR, except constants, identifiers and
    /// `filesize`, the `f` is invoked with the [`ExprId`] and the hash
    /// corresponding to that expression.
    pub fn compute_expr_hashes<F>(&self, start: ExprId, mut f: F)
    where
        F: FnMut(ExprId, u64),
    {
        let mut hashers = Vec::new();

        // Function that decides which expressions should be ignored. Some
        // expressions are ignored because de-duplicating them doesn't make
        // sense. For instance, constants are not de-duplicated because they
        // are cheap to evaluate, and the same happens with `filesize`.
        let ignore = |expr: &Expr| {
            matches!(expr, Expr::Const(_) | Expr::Filesize | Expr::Symbol(_))
        };

        for evt in self.dfs_iter(start) {
            match evt {
                Event::Enter((_, expr, _)) => {
                    if !ignore(expr) {
                        hashers.push(FxHasher::default());
                    }
                    for h in hashers.iter_mut() {
                        expr.hash(h);
                    }
                }
                Event::Leave((expr_id, expr, _)) => {
                    if !ignore(expr) {
                        let hasher = hashers.pop().unwrap();
                        f(expr_id, hasher.finish());
                    }
                }
            }
        }
    }

    /// Traverses the IR tree identifying loop-invariant expressions that can
    /// be safely moved outside the loop they are nested in.
    ///
    /// This function returns a vector of pairs `(ExprId, ExprId)`, where the
    /// first element represents the ID of an expression that can be moved out
    /// of a loop, and the second represents the ID of the loop from which it
    /// can be moved. This always corresponds to the outermost loop in which
    /// the expression remains invariant. See: [`IR::hoisting`].
    ///
    /// # Algorithm Overview
    ///
    /// ## Step 1: Dependency Analysis
    ///
    /// - Traverse the IR tree in **Depth-First Search (DFS)** order to compute
    ///   variable dependencies for each expression.
    /// - When a node uses a variable, mark all its ancestors (up to the root)
    ///   as dependent on that variable, unless the node is already marked
    ///   dependent on a variable declared in a statement lower in the tree
    ///   (closer to the leaves).
    /// - This results in a dependency vector where each element corresponds to
    ///   an IR node, specifying the variable(s) upon which the corresponding
    ///   expression depends.
    ///
    /// ## Step 2: Hoisting candidates identification
    ///
    /// - Traverse the IR tree again in **DFS** order, processing nodes during
    ///   the "leave" event (when recursion unwinds). This ensures that nodes
    ///   closer to the leaves are visited first.
    /// - Add a node to the result vector only if its parent does not depend on
    ///   the same variable. This avoids hoisting sub-expressions that are part
    ///   of a larger expression also eligible to be hoisted from the same loop.
    /// - The number of candidates is limited to 100. Too many candidates produce
    ///   very deep IR trees with many nested `with` statement, which often
    ///   results in code that is slower than the original one.
    ///
    /// The final result is a list of loop-invariant expressions and the loops
    /// they can be hoisted from, ensuring optimal code motion without redundant
    /// or unnecessary hoisting.
    pub fn find_hoisting_candidates(&self) -> Vec<(ExprId, ExprId)> {
        // This vector contains one entry per node in the IR tree. Each entry
        // at `depends_on[expr_id]` provides information about the variable on
        // which the expression identified by `expr_id` depends.
        //
        // - If `depends_on[expr_id]` is `None`, the expression does not depend
        //   on any variable.
        //
        // - If `depends_on[expr_id]` is `Some((e, v))`, then `e` is the ExprId
        //   that identifies the expression that declared the variable, and `v`
        //   is the index of the variable on which `expr_id` depends on. If the
        //   expression depends on multiple variables, `depends_on[expr_id]`
        //   will refer to the outermost variable (i.e., the variable that
        //   corresponds to the outermost loop or with statement).
        //
        let mut depends_on = vec![None; self.nodes.len()];

        // The result is a vector of tuples (ExprId, ExprId), where the first
        // item is the expression that must be moved out of a loop, and the
        // second one is the loop from where the expression must be moved out.
        // This implies that the first expression is a sub-expression of the
        // second one.
        let mut result = Vec::new();

        let mut dfs = self.dfs_with_scope(self.root.unwrap());

        while let Some(event) = dfs.next() {
            let current_expr_id = match event {
                Event::Enter((expr_id, _)) => expr_id,
                Event::Leave(_) => continue,
            };

            let symbol = match self.get(current_expr_id) {
                Expr::Symbol(symbol)
                | Expr::PatternMatchVar { symbol, .. }
                | Expr::PatternCountVar { symbol, .. }
                | Expr::PatternOffsetVar { symbol, .. }
                | Expr::PatternLengthVar { symbol, .. } => symbol,
                _ => continue,
            };

            let var = match symbol.as_ref() {
                Symbol::Var { var, .. } => var.index(),
                _ => continue,
            };

            // Try to find the statement that declared the variable.
            let stmt_declaring_var =
                match dfs.scopes().find(|expr_id| match self.get(*expr_id) {
                    Expr::With(with) => {
                        with.declarations.iter().any(|(v, _)| v.index() == var)
                    }
                    Expr::ForIn(for_in) => {
                        for_in.variables.iter().any(|v| v.index() == var)
                    }
                    Expr::ForOf(for_of) => for_of.for_vars.item.index() == var,
                    _ => false,
                }) {
                    Some(stmt) => stmt,
                    None => continue,
                };

            // Iterate the current expression and its ancestors up to the
            // statement that declared the variable (not included), and mark
            // them as dependent on that variable. Including `current_expr_id`
            // itself is required for `Pattern*Var` nodes, which directly
            // reference `for_of.for_vars.item` without a child `Expr::Symbol`.
            for ancestor in std::iter::once(current_expr_id)
                .chain(self.ancestors(current_expr_id))
                .take_while(|ancestor| ancestor.ne(&stmt_declaring_var))
            {
                match &mut depends_on[ancestor.0 as usize] {
                    // If already depends on some variable that was defined by
                    // an inner expression, the existing dependency prevails.
                    // We rely on the fact that variables defined by an inner
                    // expression has a higher index.
                    Some((_, v)) if *v >= var => {}
                    // In all other cases, save the statement that declared the
                    // variable (either a `with` or a `for` statement), the
                    // loop that is immediately inside that statement, and the
                    // variable itself.
                    entry => *entry = Some((stmt_declaring_var, var)),
                }
            }
        }

        let mut dfs = self.dfs_with_scope(self.root.unwrap());

        while let Some(event) = dfs.next() {
            let (current_expr_id, ctx) = match event {
                Event::Enter(_) => continue,
                Event::Leave((expr_id, ctx)) => (expr_id, ctx),
            };

            match self.get(current_expr_id) {
                // Constants and `filesize` are fast and don't need to be moved
                // out of loops.
                Expr::Const(_) | Expr::Filesize | Expr::Symbol(_) => {}
                // All other expressions could be moved out of loops, except
                // those that are operands of a field access. That's because
                // the operands of a field access can depend on the results
                // produced by their siblings. For instance, in `foo[i].bar[0]`
                // `bar[0]` depends on the result produced by `foo[i]`,
                // `bar[0]` doesn't depend on `i` itself, but it depends on the
                // result of `foo[i]`, which does.
                _ if !matches!(ctx, EventContext::FieldAccess) => {
                    let current_depends_on =
                        depends_on[current_expr_id.0 as usize];

                    let parent_depends_on = self
                        .get_parent(current_expr_id)
                        .and_then(|e| depends_on[e.0 as usize]);

                    match (current_depends_on, parent_depends_on) {
                        (Some((c, _)), Some((p, _))) if c == p => continue,
                        _ => {}
                    }

                    match current_depends_on {
                        // The expression doesn't depend on any variable, move
                        // it out of the outermost loop, if any.
                        None => {
                            if let Some(outermost) = dfs.for_scopes().next() {
                                result.push((current_expr_id, outermost));
                            }
                        }
                        // The expression depends on some variable that was
                        // defined by `defining_expr`.
                        Some((defining_expr, _)) => {
                            // If the expression defining the variable is not a
                            // loop, there's nothing else to do.
                            match self.get(defining_expr) {
                                Expr::ForIn(_) => {}
                                _ => continue,
                            }
                            let mut scopes = dfs.for_scopes();
                            // Find the loop that defined the variable...
                            for expr_id in scopes.by_ref() {
                                if expr_id == defining_expr {
                                    break;
                                }
                            }
                            // .. and take the loop that is directly inside
                            // the one that defined the variable.
                            if let Some(inner_loop) = scopes.next() {
                                result.push((current_expr_id, inner_loop));
                            }
                        }
                    }

                    // Limit the number of candidates to a reasonable number.
                    if result.len() > 100 {
                        return result;
                    }
                }
                _ => {}
            }
        }

        result
    }

    /// Optimizes the IR (Intermediate Representation) by moving loop-invariant
    /// expressions outside the loop they are nested in.
    ///
    /// Loop hoisting optimizes performance by relocating expressions whose
    /// values remain constant across all iterations of the loop, thus reducing
    /// redundant calculations.
    ///
    /// For example:
    ///
    /// ```text
    /// for any i in (0..100) : (
    ///   for any j in (0..100) : (
    ///     a[j] == b[i] || func(1,2)
    ///   )
    /// )
    /// ```
    ///
    /// In this example, `a[j]` cannot be hoisted out of any loop, as it depends
    /// on `j`, which changes with each iteration of the inner loop. Conversely,
    /// `b[i]` can be hoisted out of the inner loop since it remains unchanged
    /// with respect to `j`, and `func(1,2)` can be hoisted out of both loops,
    /// as it is independent of both `i` and `j`.
    pub fn hoisting(&mut self) -> ExprId {
        for (expr_id, loop_expr_id) in self.find_hoisting_candidates() {
            let loop_parent = self.get_parent(loop_expr_id);

            let var_index =
                cast!(self.get(loop_expr_id), Expr::ForIn).for_vars.n.index();

            if var_index >= crate::wasm::MAX_VARS {
                continue;
            }

            if let Some(max_idx) = self.max_var_index(loop_expr_id)
                && max_idx >= var_index
                && max_idx + 1 >= crate::wasm::MAX_VARS
            {
                continue;
            }

            // Shift all variables with an index greater or equal than
            // var_index one position to the right in order to make room for
            // the new variable used by the `with` statement that will be
            // inserted.
            self.shift_vars(loop_expr_id, var_index, 1);

            let type_value = self.get(expr_id).type_value();
            let var = Var::new(0, type_value.ty(), var_index);

            // Replace the moved expression with variable. The moved expression
            // will be added as a declaration to the `with` statement.
            let replaced = self.replace(
                expr_id,
                Expr::Symbol(Box::new(Symbol::Var {
                    var,
                    type_value: type_value.clone(),
                })),
            );

            // The expression that initializes the variable is the one that is
            // being replaced with the variable.
            let var_init_stmt = self.push(replaced);

            // The body of the `with` statement is the loop. From now on
            // the loop's parent is the `with` statement.
            let with_stmt =
                self.with(vec![(var, var_init_stmt)], loop_expr_id);

            // The previous parent of the `with` statement becomes the parent
            // of the `with` statement, if not, the `with` statement is the new
            // root.
            if let Some(loop_parent) = loop_parent {
                self.set_parent(with_stmt, loop_parent);
                self.get_mut(loop_parent)
                    .replace_child(loop_expr_id, with_stmt);
            } else {
                self.root = Some(with_stmt);
            }
        }

        self.root.unwrap()
    }

    fn lower_bound_from_const(
        c: &TypeValue,
        inclusive: bool,
    ) -> Option<Bound<i64>> {
        // Integer constants, either signed or unsigned. Unsigned constants
        // that don't fit in an `i64` are ignored.
        if let Some(v) =
            c.try_as_const_i128().and_then(|v| i64::try_from(v).ok())
        {
            return if inclusive {
                Some(Bound::Included(v))
            } else {
                Some(Bound::Excluded(v))
            };
        }
        match c {
            TypeValue::Float { value: Const(v), .. } if v.is_finite() => {
                let floor = v.floor();
                if inclusive && floor == *v {
                    Some(Bound::Included(floor as i64))
                } else {
                    Some(Bound::Excluded(floor as i64))
                }
            }
            _ => None,
        }
    }

    fn upper_bound_from_const(
        c: &TypeValue,
        inclusive: bool,
    ) -> Option<Bound<i64>> {
        // Integer constants, either signed or unsigned. Unsigned constants
        // that don't fit in an `i64` are ignored.
        if let Some(v) =
            c.try_as_const_i128().and_then(|v| i64::try_from(v).ok())
        {
            return if inclusive {
                Some(Bound::Included(v))
            } else {
                Some(Bound::Excluded(v))
            };
        }
        match c {
            TypeValue::Float { value: Const(v), .. } if v.is_finite() => {
                let ceil = v.ceil();
                if inclusive && ceil == *v {
                    Some(Bound::Included(ceil as i64))
                } else {
                    Some(Bound::Excluded(ceil as i64))
                }
            }
            _ => None,
        }
    }

    /// Determines the constraints on `filesize` imposed by a rule condition.
    ///
    /// This function analyzes the rule’s condition to determine whether it
    /// restricts matching to files whose size falls within a specific range.
    ///
    /// For example, the condition `filesize < 10MB and $a` only matches files
    /// smaller than 10MB. In this case, the function would return bounds
    /// reflecting that limit.
    ///
    /// In contrast, the condition `filesize < 10MB or $a` does not impose a
    /// filesize constraint, since the use of `or` allows files larger than
    /// 10MB to also match.
    pub fn filesize_bounds<'a>(
        &self,
        rule_lookup: impl Fn(RuleId) -> Option<&'a FilesizeBounds>,
    ) -> FilesizeBounds {
        let mut result = FilesizeBounds::default();
        let mut dfs = self.dfs_iter(self.root.unwrap());

        while let Some(evt) = dfs.next() {
            let expr = match evt {
                Event::Enter((_, expr, _)) => expr,
                _ => continue,
            };
            match expr {
                Expr::Symbol(symbol) => {
                    if let Symbol::Rule { rule_id, .. } = symbol.as_ref()
                        && let Some(rule_bounds) = rule_lookup(*rule_id)
                    {
                        result.merge(rule_bounds);
                    }
                }
                Expr::Gt { lhs, rhs } => {
                    match (self.get(*lhs), self.get(*rhs)) {
                        // constant > filesize
                        (Expr::Const(c), Expr::Filesize) => {
                            if let Some(bound) =
                                Self::upper_bound_from_const(c, false)
                            {
                                result.min_end(bound);
                            }
                        }
                        // filesize > constant
                        (Expr::Filesize, Expr::Const(c)) => {
                            if let Some(bound) =
                                Self::lower_bound_from_const(c, false)
                            {
                                result.max_start(bound);
                            }
                        }
                        _ => {}
                    }
                }
                Expr::Ge { lhs, rhs } => {
                    match (self.get(*lhs), self.get(*rhs)) {
                        // constant >= filesize
                        (Expr::Const(c), Expr::Filesize) => {
                            if let Some(bound) =
                                Self::upper_bound_from_const(c, true)
                            {
                                result.min_end(bound);
                            }
                        }
                        // filesize >= constant
                        (Expr::Filesize, Expr::Const(c)) => {
                            if let Some(bound) =
                                Self::lower_bound_from_const(c, true)
                            {
                                result.max_start(bound);
                            }
                        }
                        _ => {}
                    }
                }
                Expr::Lt { lhs, rhs } => {
                    match (self.get(*lhs), self.get(*rhs)) {
                        // constant < filesize
                        (Expr::Const(c), Expr::Filesize) => {
                            if let Some(bound) =
                                Self::lower_bound_from_const(c, false)
                            {
                                result.max_start(bound);
                            }
                        }
                        // filesize < constant
                        (Expr::Filesize, Expr::Const(c)) => {
                            if let Some(bound) =
                                Self::upper_bound_from_const(c, false)
                            {
                                result.min_end(bound);
                            }
                        }
                        _ => {}
                    }
                }
                Expr::Le { lhs, rhs } => {
                    match (self.get(*lhs), self.get(*rhs)) {
                        // constant <= filesize
                        (Expr::Const(c), Expr::Filesize) => {
                            if let Some(bound) =
                                Self::lower_bound_from_const(c, true)
                            {
                                result.max_start(bound);
                            }
                        }
                        // filesize <= constant
                        (Expr::Filesize, Expr::Const(c)) => {
                            if let Some(bound) =
                                Self::upper_bound_from_const(c, true)
                            {
                                result.min_end(bound);
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
            if !matches!(expr, Expr::And { .. }) {
                dfs.prune();
            }
        }

        result
    }

    /// Determines the constraints on the file header imposed by a rule condition.
    ///
    /// This function analyzes the rule's condition to determine whether it
    /// restricts matching to files that start with a specific sequence of bytes.
    ///
    /// For example, the condition `uint32(0) == 0x464c457f and $a` requires that
    /// the first 4 bytes of the file are `0x7f, 0x45, 0x4c, 0x46` (little-endian).
    /// Similarly, `$a at 0` imposes a header constraint if `$a` has a known
    /// constant prefix.
    ///
    /// In contrast, the condition `uint32(0) == 0x464c457f or $a` does not impose
    /// a header constraint, since the use of `or` allows files with a different
    /// header to also match.
    pub fn header_constraints<'a>(
        &self,
        pattern_lookup: impl Fn(PatternIdx) -> &'a Pattern,
        rule_lookup: impl Fn(RuleId) -> Option<&'a HeaderConstraint>,
    ) -> HeaderConstraint {
        let mut constrained_bytes = BTreeMap::new();
        let mut unsatisfiable = false;
        let mut dfs = self.dfs_iter(self.root.unwrap());

        while let Some(evt) = dfs.next() {
            let expr = match evt {
                Event::Enter((_, expr, _)) => expr,
                _ => continue,
            };
            match expr {
                Expr::Symbol(symbol) => {
                    if let Symbol::Rule { rule_id, .. } = symbol.as_ref()
                        && let Some(rule_constraints) = rule_lookup(*rule_id)
                    {
                        match rule_constraints {
                            HeaderConstraint::Unsatisfiable => {
                                unsatisfiable = true;
                            }
                            HeaderConstraint::Constrained(bytes) => {
                                for (i, &b) in bytes.iter().enumerate() {
                                    match constrained_bytes.entry(i) {
                                        Entry::Occupied(entry) => {
                                            if *entry.get() != b {
                                                unsatisfiable = true;
                                                break;
                                            }
                                        }
                                        Entry::Vacant(entry) => {
                                            entry.insert(b);
                                        }
                                    }
                                }
                            }
                            HeaderConstraint::Unconstrained => {}
                        }
                    }
                }
                Expr::Eq { lhs, rhs } => {
                    self.extract_header_constraints_from_eq(
                        *lhs,
                        *rhs,
                        &mut constrained_bytes,
                        &mut unsatisfiable,
                    );
                }
                Expr::PatternMatch { pattern: pattern_idx, anchor } => {
                    let pattern = pattern_lookup(*pattern_idx);
                    // A pattern that has any of these flags it's not eligible
                    // as a constraint. Modifiers like `xor`, `nocase`, `wide`,
                    // `base64` and `base64wide` make the bytes that actually
                    // appear in the data differ from the literal text (they
                    // are XORed, case-folded, interleaved with zeroes or
                    // base64-encoded), so no header constraint can be derived
                    // from them.
                    let excluded_flags = PatternFlags::Xor
                        | PatternFlags::Nocase
                        | PatternFlags::WideOnly
                        | PatternFlags::WideAndAscii
                        | PatternFlags::Base64
                        | PatternFlags::Base64Wide;

                    if pattern.flags().intersects(excluded_flags) {
                        continue;
                    }

                    // Make sure that if we add a new flag in the future, we
                    // take it into account here. The new flag either makes
                    // the pattern ineligible as a header constraint (and must
                    // be added to `excluded_flags`, or it must be added to
                    // the list below.
                    debug_assert_eq!(
                        excluded_flags.complement(),
                        PatternFlags::Fullword
                            | PatternFlags::Private
                            | PatternFlags::NonAnchorable
                    );

                    if let MatchAnchor::At(offset_expr) = anchor
                        && let Some(0) =
                            self.get(*offset_expr).try_as_const_integer()
                        && let Some(pattern_bytes) = match pattern {
                            Pattern::Text(literal) => {
                                Some(literal.text.as_bytes())
                            }
                            Pattern::Regexp(re) | Pattern::Hex(re) => {
                                re.hir.as_literal_bytes()
                            }
                        }
                    {
                        for (i, &b) in pattern_bytes.iter().enumerate() {
                            match constrained_bytes.entry(i) {
                                Entry::Occupied(entry) => {
                                    if *entry.get() != b {
                                        unsatisfiable = true;
                                        break;
                                    }
                                }
                                Entry::Vacant(entry) => {
                                    entry.insert(b);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            if unsatisfiable {
                break;
            }
            if !matches!(expr, Expr::And { .. }) {
                dfs.prune();
            }
        }

        if unsatisfiable {
            return HeaderConstraint::Unsatisfiable;
        }

        // If the first byte in `constrained_bytes` is at offset 0, we can
        // return HeaderConstraint::Constrained.
        if let Some((0, _)) = constrained_bytes.first_key_value() {
            HeaderConstraint::Constrained(
                // Take only the bytes at consecutive offsets starting at 0.
                constrained_bytes
                    .into_iter()
                    .enumerate()
                    .map_while(
                        |(i, (offset, byte))| {
                            if i == offset { Some(byte) } else { None }
                        },
                    )
                    .collect(),
            )
        } else {
            HeaderConstraint::Unconstrained
        }
    }

    /// Traverses the condition IR starting at the root and invokes
    /// `f(pattern, K)` for any pattern that is unconditionally required to
    /// match at constant offset `K` for the rule condition to evaluate to
    /// `true`.
    ///
    /// For example, in `all of them and $a at 0`, `$a at 0` is a top-level
    /// conjunct, so the rule cannot match unless `$a` matches at offset 0. Even
    /// though `all of them` also references `$a` without an anchor, knowing
    /// that `$a` is required at offset 0 allows keeping `$a` anchored at 0.
    /// Conversely, in `$a at 0 or $a`, the root is an `or` expression:
    /// `$a at 0` is not a top-level requirement, so `$a` cannot be anchored.
    pub fn find_top_level_anchors(
        &self,
        mut f: impl FnMut(PatternIdx, usize),
    ) {
        // Returns true if the quantifier requires every item in `of` to match
        // (e.g., `all of ...`, `100% of ...`, `N of ...` where N >= num_items,
        // or `any of ($a)` when there is only 1 item).
        let quantifier_requires_all =
            |quantifier: &Quantifier, num_items: usize| match quantifier {
                Quantifier::All => true,
                Quantifier::Any => num_items == 1,
                Quantifier::Percentage(expr) => self
                    .get(*expr)
                    .try_as_const_integer()
                    .is_some_and(|p| p >= 100),
                Quantifier::Expr(expr) => self
                    .get(*expr)
                    .try_as_const_integer()
                    .is_some_and(|n| n >= num_items as i64),
                Quantifier::None => false,
            };

        let mut dfs = self.dfs_iter(self.root.unwrap());

        while let Some(evt) = dfs.next() {
            let (expr, ctx) = match evt {
                Event::Enter((_, expr, ctx)) => (expr, ctx),
                _ => continue,
            };

            match (expr, ctx) {
                // For `with <decls> : ( <body> )`, `dfs_iter` visits both the
                // variable declarations (`EventContext::WithDeclaration`) and
                // the body (`EventContext::Body`). Only the body determines
                // whether the `with` expression is true, so prune the
                // declaration initializers.
                (_, EventContext::WithDeclaration) => {
                    dfs.prune();
                }
                // `and` and `with` expressions must hold for their
                // operands/body to hold, so let the DFS descend into their
                // children.
                (Expr::And { .. } | Expr::With(_), _) => {}
                // An `of (<expr>, ...)` tuple whose quantifier requires all
                // items to be true (such as `all of ($a at 0, $b)`) is
                // equivalent to an `and` over its items, so let the DFS
                // descend into its children.
                (Expr::OfExprTuple(of), _)
                    if matches!(of.anchor, MatchAnchor::None)
                        && quantifier_requires_all(
                            &of.quantifier,
                            of.items.len(),
                        ) => {}
                // `$a at <const>`: `$a` is unconditionally required at
                // `<const>`.
                (
                    Expr::PatternMatch {
                        pattern,
                        anchor: MatchAnchor::At(offset_expr),
                    },
                    _,
                ) => {
                    if let Some(offset) =
                        self.get(*offset_expr).try_as_const_integer()
                        && let Ok(offset) = usize::try_from(offset)
                    {
                        f(*pattern, offset);
                    }
                    dfs.prune();
                }
                // `<quantifier> of (<pattern set>) at <const>` where the
                // quantifier requires every pattern in the set to match at
                // `<const>` (e.g., `all of ($a*) at 0` or `any of ($a) at 0`).
                (Expr::OfPatternSet(of), _) => {
                    if let OfAnchor::At { offset: offset_expr, .. } = of.anchor
                        && quantifier_requires_all(
                            &of.quantifier,
                            of.items.len(),
                        )
                        && let Some(offset) =
                            self.get(offset_expr).try_as_const_integer()
                        && let Ok(offset) = usize::try_from(offset)
                    {
                        for pattern in &of.items {
                            f(*pattern, offset);
                        }
                    }
                    dfs.prune();
                }
                // Any other expression (`or`, `not`, loops, comparisons, etc.)
                // does not unconditionally require its sub-expressions to match
                // at a fixed offset, so prune its children.
                _ => {
                    dfs.prune();
                }
            }
        }
    }

    fn extract_header_constraints_from_eq(
        &self,
        lhs: ExprId,
        rhs: ExprId,
        constrained_bytes: &mut BTreeMap<usize, u8>,
        unsatisfiable: &mut bool,
    ) {
        // The bit pattern of the constant is used, even for unsigned
        // constants greater than `i64::MAX`. If the integer read from the
        // data can't be equal to the constant (e.g: `int64(0)` compared with
        // an unsigned integer greater than `i64::MAX`), the expression is
        // unsatisfiable anyway, and the constraint is harmless.
        if let Some(val) = self.const_integer_bits(rhs)
            && self.apply_int_read_constraint(
                constrained_bytes,
                unsatisfiable,
                lhs,
                val,
            )
        {
            return;
        }
        if let Some(val) = self.const_integer_bits(lhs) {
            self.apply_int_read_constraint(
                constrained_bytes,
                unsatisfiable,
                rhs,
                val,
            );
        }
    }

    fn add_constraint(
        &self,
        constrained_bytes: &mut BTreeMap<usize, u8>,
        unsatisfiable: &mut bool,
        offset: usize,
        value: u8,
    ) {
        if *unsatisfiable {
            return;
        }
        match constrained_bytes.entry(offset) {
            Entry::Occupied(entry) => {
                if *entry.get() != value {
                    *unsatisfiable = true;
                }
            }
            Entry::Vacant(entry) => {
                entry.insert(value);
            }
        }
    }

    fn apply_int_read_constraint(
        &self,
        constrained_bytes: &mut BTreeMap<usize, u8>,
        unsatisfiable: &mut bool,
        expr_id: ExprId,
        val: i64,
    ) -> bool {
        let func_call = match self.get(expr_id) {
            Expr::FuncCall(func_call) => func_call,
            _ => return false,
        };

        // Width in bytes and endianness of each built-in function that
        // reads an integer from the scanned data.
        let (width, big_endian) = match func_call.plain_name() {
            "uint8" | "int8" | "uint8be" | "int8be" => (1, false),
            "uint16" | "int16" => (2, false),
            "uint16be" | "int16be" => (2, true),
            "uint32" | "int32" => (4, false),
            "uint32be" | "int32be" => (4, true),
            "uint64" | "int64" => (8, false),
            "uint64be" | "int64be" => (8, true),
            _ => return false,
        };

        let offset = match func_call
            .args
            .first()
            .and_then(|arg| self.get(*arg).try_as_const_integer())
            .and_then(|offset| usize::try_from(offset).ok())
        {
            Some(offset) => offset,
            None => return false,
        };

        // Take the `width` least significant bytes of `val`, in the order
        // in which they appear in the scanned data.
        let le_bytes = val.to_le_bytes();
        let be_bytes = val.to_be_bytes();
        let bytes = if big_endian {
            &be_bytes[8 - width..]
        } else {
            &le_bytes[..width]
        };

        for (i, byte) in bytes.iter().enumerate() {
            let Some(byte_offset) = offset.checked_add(i) else {
                break;
            };
            self.add_constraint(
                constrained_bytes,
                unsatisfiable,
                byte_offset,
                *byte,
            );
        }

        true
    }
}

impl IR {
    /// Creates a new [`Expr::FileSize`].
    pub fn filesize(&mut self) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Filesize);
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::Const`].
    pub fn constant(&mut self, type_value: TypeValue) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Const(type_value));
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::Symbol`].
    pub fn ident(&mut self, symbol: Symbol) -> ExprId {
        if self.constant_folding {
            let type_value = symbol.type_value();
            if type_value.is_const() {
                return self.constant(type_value.clone());
            }
        }

        let expr_id = ExprId::from(self.nodes.len());
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Symbol(Box::new(symbol)));
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::Lookup`].
    pub fn lookup(
        &mut self,
        type_value: TypeValue,
        primary: ExprId,
        index: ExprId,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[primary.0 as usize] = expr_id;
        self.parents[index.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Lookup(Box::new(Lookup {
            type_value,
            primary,
            index,
        })));
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::Not`].
    pub fn not(&mut self, operand: ExprId) -> ExprId {
        if self.constant_folding
            && let Some(v) = self.get(operand).try_as_const_bool()
        {
            return self.constant(TypeValue::const_bool_from(!v));
        }
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[operand.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Not { operand });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::And`].
    pub fn and(&mut self, mut operands: Vec<ExprId>) -> Result<ExprId, Error> {
        if self.constant_folding {
            // Retain the operands whose value is not constant, or is
            // constant but false, remove those that are known to be
            // true. True values in the list of operands don't alter
            // the result of the AND operation.
            operands.retain(|op| {
                let type_value = self.get(*op).type_value().cast_to_bool();
                !type_value.is_const() || !type_value.as_bool()
            });

            // No operands left, all were true and therefore the AND is
            // also true.
            if operands.is_empty() {
                return Ok(self.constant(TypeValue::const_bool_from(true)));
            }

            // If any of the remaining operands is constant it has to be
            // false because true values were removed, the result is false
            // regardless of the operands with unknown values.
            if operands.iter().any(|op| self.get(*op).type_value().is_const())
            {
                return Ok(self.constant(TypeValue::const_bool_from(false)));
            }
        }

        let expr_id = ExprId::from(self.nodes.len());
        for operand in operands.iter() {
            self.parents[operand.0 as usize] = expr_id;
        }
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::And { operands });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        Ok(expr_id)
    }

    /// Creates a new [`Expr::Or`].
    pub fn or(&mut self, mut operands: Vec<ExprId>) -> Result<ExprId, Error> {
        if self.constant_folding {
            // Retain the operands whose value is not constant, or is
            // constant but true, remove those that are known to be
            // false. False values in the list of operands don't alter
            // the result of the OR operation.
            operands.retain(|op| {
                let type_value = self.get(*op).type_value().cast_to_bool();
                !type_value.is_const() || type_value.as_bool()
            });

            // No operands left, all were false and therefore the OR is
            // also false.
            if operands.is_empty() {
                return Ok(self.constant(TypeValue::const_bool_from(false)));
            }

            // If any of the remaining operands is constant it has to be
            // true because false values were removed, the result is true
            // regardless of the operands with unknown values.
            if operands.iter().any(|op| self.get(*op).type_value().is_const())
            {
                return Ok(self.constant(TypeValue::const_bool_from(true)));
            }
        }

        let expr_id = ExprId::from(self.nodes.len());
        for operand in operands.iter() {
            self.parents[operand.0 as usize] = expr_id;
        }
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Or { operands });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        Ok(expr_id)
    }

    /// Creates a new [`Expr::Minus`].
    pub fn minus(&mut self, operand: ExprId) -> Result<ExprId, Error> {
        if self.constant_folding {
            let tv = self.get(operand).type_value();
            if let Some(v) = tv.try_as_const_i128() {
                // The result of negating an integer is always signed, even
                // if the operand is unsigned. Like in other arithmetic
                // operations, folding fails if the result doesn't fit in
                // the result's type, as in `-(-9223372036854775808)` or
                // `-(0xFFFFFFFFFFFFFFFF)`.
                return TypeValue::const_integer_from_i128(-v, false)
                    .map(|value| self.constant(value))
                    .ok_or(Error::NumberOutOfRange);
            } else if let TypeValue::Float { value: Const(v) } = tv {
                return Ok(self.constant(TypeValue::const_float_from(-v)));
            }
        }

        let expr_id = ExprId::from(self.nodes.len());
        self.parents[operand.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Minus {
            operand,
            is_float: matches!(self.get(operand).ty(), Type::Float),
        });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        Ok(expr_id)
    }

    /// Creates a new [`Expr::Defined`].
    pub fn defined(&mut self, operand: ExprId) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[operand.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Defined { operand });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::BitwiseNot`].
    pub fn bitwise_not(&mut self, operand: ExprId) -> ExprId {
        let type_value = self.get(operand).type_value();
        let is_unsigned = type_value.is_unsigned();

        if self.constant_folding
            && let Some(val) = self.const_integer_bits(operand)
        {
            return self.constant(TypeValue::const_integer_from_bits(
                !val,
                is_unsigned,
            ));
        }

        let expr_id = ExprId::from(self.nodes.len());
        self.parents[operand.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::BitwiseNot { is_unsigned, operand });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::BitwiseAnd`].
    pub fn bitwise_and(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        let is_unsigned = self.is_unsigned_result(&[lhs, rhs]);

        if self.constant_folding
            && let (Some(lhs_val), Some(rhs_val)) =
                (self.const_integer_bits(lhs), self.const_integer_bits(rhs))
        {
            return self.constant(TypeValue::const_integer_from_bits(
                lhs_val & rhs_val,
                is_unsigned,
            ));
        }

        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::BitwiseAnd { is_unsigned, lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::BitwiseOr`].
    pub fn bitwise_or(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        let is_unsigned = self.is_unsigned_result(&[lhs, rhs]);

        if self.constant_folding
            && let (Some(lhs_val), Some(rhs_val)) =
                (self.const_integer_bits(lhs), self.const_integer_bits(rhs))
        {
            return self.constant(TypeValue::const_integer_from_bits(
                lhs_val | rhs_val,
                is_unsigned,
            ));
        }

        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::BitwiseOr { is_unsigned, lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::BitwiseXor`].
    pub fn bitwise_xor(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        let is_unsigned = self.is_unsigned_result(&[lhs, rhs]);

        if self.constant_folding
            && let (Some(lhs_val), Some(rhs_val)) =
                (self.const_integer_bits(lhs), self.const_integer_bits(rhs))
        {
            return self.constant(TypeValue::const_integer_from_bits(
                lhs_val ^ rhs_val,
                is_unsigned,
            ));
        }

        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::BitwiseXor { is_unsigned, lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::Shl`].
    pub fn shl(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        // The signedness of the result is the signedness of the left operand.
        let is_unsigned = self.get(lhs).type_value().is_unsigned();

        if self.constant_folding
            && let (Some(lhs_val), Some(rhs_val)) = (
                self.const_integer_bits(lhs),
                self.get(rhs).type_value().try_as_const_i128(),
            )
            && rhs_val >= 0
        {
            return self.constant(TypeValue::const_integer_from_bits(
                if rhs_val >= 64 { 0 } else { lhs_val << rhs_val },
                is_unsigned,
            ));
        }

        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Shl { is_unsigned, lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::Shr`].
    pub fn shr(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        // The signedness of the result is the signedness of the left operand.
        // Unsigned integers are shifted logically, while signed integers are
        // shifted arithmetically.
        let is_unsigned = self.get(lhs).type_value().is_unsigned();

        if self.constant_folding
            && let (Some(lhs_val), Some(rhs_val)) = (
                self.const_integer_bits(lhs),
                self.get(rhs).type_value().try_as_const_i128(),
            )
            && rhs_val >= 0
        {
            let value = if rhs_val >= 64 {
                0
            } else if is_unsigned {
                ((lhs_val as u64) >> rhs_val) as i64
            } else {
                lhs_val >> rhs_val
            };
            return self.constant(TypeValue::const_integer_from_bits(
                value,
                is_unsigned,
            ));
        }

        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Shr { is_unsigned, lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::Add`].
    pub fn add(&mut self, operands: Vec<ExprId>) -> Result<ExprId, Error> {
        let is_float = operands
            .iter()
            .any(|op| matches!(self.get(*op).ty(), Type::Float));

        let is_unsigned = !is_float && self.is_unsigned_result(&operands);

        if self.constant_folding
            && let Some(value) = self.fold_arithmetic(
                operands.as_slice(),
                is_float,
                is_unsigned,
                |acc, x| acc + x,
                |acc, x| acc.checked_add(x),
            )?
        {
            return Ok(self.constant(value));
        }

        let expr_id = ExprId::from(self.nodes.len());
        for operand in operands.iter() {
            self.parents[operand.0 as usize] = expr_id;
        }
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Add { operands, is_float, is_unsigned });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        Ok(expr_id)
    }

    /// Creates a new [`Expr::Sub`].
    pub fn sub(&mut self, operands: Vec<ExprId>) -> Result<ExprId, Error> {
        let is_float = operands
            .iter()
            .any(|op| matches!(self.get(*op).ty(), Type::Float));

        let is_unsigned = !is_float && self.is_unsigned_result(&operands);

        if self.constant_folding
            && let Some(value) = self.fold_arithmetic(
                operands.as_slice(),
                is_float,
                is_unsigned,
                |acc, x| acc - x,
                |acc, x| acc.checked_sub(x),
            )?
        {
            return Ok(self.constant(value));
        }

        let expr_id = ExprId::from(self.nodes.len());
        for operand in operands.iter() {
            self.parents[operand.0 as usize] = expr_id;
        }
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Sub { operands, is_float, is_unsigned });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        Ok(expr_id)
    }

    /// Creates a new [`Expr::Mul`].
    pub fn mul(&mut self, operands: Vec<ExprId>) -> Result<ExprId, Error> {
        let is_float = operands
            .iter()
            .any(|op| matches!(self.get(*op).ty(), Type::Float));

        let is_unsigned = !is_float && self.is_unsigned_result(&operands);

        if self.constant_folding
            && let Some(value) = self.fold_arithmetic(
                operands.as_slice(),
                is_float,
                is_unsigned,
                |acc, x| acc * x,
                |acc, x| acc.checked_mul(x),
            )?
        {
            return Ok(self.constant(value));
        }

        let expr_id = ExprId::from(self.nodes.len());
        for operand in operands.iter() {
            self.parents[operand.0 as usize] = expr_id;
        }
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Mul { operands, is_float, is_unsigned });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        Ok(expr_id)
    }

    /// Creates a new [`Expr::Div`].
    pub fn div(&mut self, operands: Vec<ExprId>) -> Result<ExprId, Error> {
        let is_float = operands
            .iter()
            .any(|op| matches!(self.get(*op).ty(), Type::Float));
        let is_unsigned = !is_float && self.is_unsigned_result(&operands);

        if self.constant_folding
            && let Some(value) = self.fold_div(operands.as_slice())
        {
            return Ok(self.constant(value));
        }

        let expr_id = ExprId::from(self.nodes.len());
        for operand in operands.iter() {
            self.parents[operand.0 as usize] = expr_id;
        }
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Div { operands, is_float, is_unsigned });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        Ok(expr_id)
    }

    /// Creates a new [`Expr::Mod`].
    pub fn modulus(&mut self, operands: Vec<ExprId>) -> Result<ExprId, Error> {
        let is_unsigned = self.is_unsigned_result(&operands);

        if self.constant_folding
            && let Some(value) = self.fold_rem(operands.as_slice())
        {
            return Ok(self.constant(value));
        }

        let expr_id = ExprId::from(self.nodes.len());
        for operand in operands.iter() {
            self.parents[operand.0 as usize] = expr_id;
        }
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Mod { operands, is_unsigned });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        Ok(expr_id)
    }

    /// Creates a new [`Expr::FieldAccess`].
    pub fn field_access(&mut self, operands: Vec<ExprId>) -> ExprId {
        let type_value = self.get(*operands.last().unwrap()).type_value();

        // If the last operand is constant, the whole expression is constant.
        if self.constant_folding && type_value.is_const() {
            return self.constant(type_value.clone());
        }

        let expr_id = ExprId::from(self.nodes.len());
        for operand in operands.iter() {
            self.parents[operand.0 as usize] = expr_id;
        }
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::FieldAccess(Box::new(FieldAccess {
            operands,
            type_value,
        })));
        expr_id
    }

    /// Creates a new [`Expr::Eq`].
    pub fn eq(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Eq { lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::Ne`].
    pub fn ne(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Ne { lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::Ge`].
    pub fn ge(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Ge { lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::Gt`].
    pub fn gt(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Gt { lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::Le`].
    pub fn le(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Le { lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::Lt`].
    pub fn lt(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Lt { lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::Contains`].
    pub fn contains(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Contains { lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::IContains`].
    pub fn icontains(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::IContains { lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::StartsWith`].
    pub fn starts_with(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::StartsWith { lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::IStartsWith`].
    pub fn istarts_with(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::IStartsWith { lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::EndsWith`].
    pub fn ends_with(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::EndsWith { lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::IEndsWith`].
    pub fn iends_with(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::IEndsWith { lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::IEquals`].
    pub fn iequals(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::IEquals { lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::Matches`].
    pub fn matches(&mut self, lhs: ExprId, rhs: ExprId) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents[rhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::Matches { lhs, rhs });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::MatchesMany`].
    pub fn matches_regex_set(
        &mut self,
        lhs: ExprId,
        regex_set: RegExpSetId,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::MatchesMany { lhs, regexp_set: regex_set });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::EqMany`].
    pub fn eq_many(
        &mut self,
        lhs: ExprId,
        literal_set: LiteralSetId,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::EqMany { lhs, literal_set });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::IEqualsMany`].
    pub fn iequals_many(
        &mut self,
        lhs: ExprId,
        literal_set: LiteralSetId,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::IEqualsMany { lhs, literal_set });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::ContainsMany`].
    pub fn contains_many(
        &mut self,
        lhs: ExprId,
        literal_set: LiteralSetId,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::ContainsMany { lhs, literal_set });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::IContainsMany`].
    pub fn icontains_many(
        &mut self,
        lhs: ExprId,
        literal_set: LiteralSetId,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::IContainsMany { lhs, literal_set });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::StartsWithMany`].
    pub fn starts_with_many(
        &mut self,
        lhs: ExprId,
        literal_set: LiteralSetId,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::StartsWithMany { lhs, literal_set });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::IStartsWithMany`].
    pub fn istarts_with_many(
        &mut self,
        lhs: ExprId,
        literal_set: LiteralSetId,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::IStartsWithMany { lhs, literal_set });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::EndsWithMany`].
    pub fn ends_with_many(
        &mut self,
        lhs: ExprId,
        literal_set: LiteralSetId,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::EndsWithMany { lhs, literal_set });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::IEndsWithMany`].
    pub fn iends_with_many(
        &mut self,
        lhs: ExprId,
        literal_set: LiteralSetId,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        self.parents[lhs.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::IEndsWithMany { lhs, literal_set });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::PatternMatch`]
    pub fn pattern_match(
        &mut self,
        pattern: PatternIdx,
        anchor: MatchAnchor,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        match &anchor {
            MatchAnchor::None => {}
            MatchAnchor::At(expr) | MatchAnchor::Within(expr) => {
                self.parents[expr.0 as usize] = expr_id;
            }
            MatchAnchor::In(range) => {
                self.parents[range.lower_bound.0 as usize] = expr_id;
                self.parents[range.upper_bound.0 as usize] = expr_id;
            }
        }
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::PatternMatch { pattern, anchor });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::PatternMatchVar`]
    pub fn pattern_match_var(
        &mut self,
        symbol: Symbol,
        anchor: MatchAnchor,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        match &anchor {
            MatchAnchor::None => {}
            MatchAnchor::At(expr) | MatchAnchor::Within(expr) => {
                self.parents[expr.0 as usize] = expr_id;
            }
            MatchAnchor::In(range) => {
                self.parents[range.lower_bound.0 as usize] = expr_id;
                self.parents[range.upper_bound.0 as usize] = expr_id;
            }
        }
        self.parents.push(ExprId::none());
        self.nodes
            .push(Expr::PatternMatchVar { symbol: Box::new(symbol), anchor });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::PatternLength`]
    pub fn pattern_length(
        &mut self,
        pattern: PatternIdx,
        index: Option<ExprId>,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        if let Some(index) = &index {
            self.parents[index.0 as usize] = expr_id;
        }
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::PatternLength { pattern, index });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::PatternLengthVar`]
    pub fn pattern_length_var(
        &mut self,
        symbol: Symbol,
        index: Option<ExprId>,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        if let Some(index) = &index {
            self.parents[index.0 as usize] = expr_id;
        }
        self.parents.push(ExprId::none());
        self.nodes
            .push(Expr::PatternLengthVar { symbol: Box::new(symbol), index });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::PatternOffset`]
    pub fn pattern_offset(
        &mut self,
        pattern: PatternIdx,
        index: Option<ExprId>,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        if let Some(index) = &index {
            self.parents[index.0 as usize] = expr_id;
        }
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::PatternOffset { pattern, index });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::PatternOffsetVar`]
    pub fn pattern_offset_var(
        &mut self,
        symbol: Symbol,
        index: Option<ExprId>,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        if let Some(index) = &index {
            self.parents[index.0 as usize] = expr_id;
        }
        self.parents.push(ExprId::none());
        self.nodes
            .push(Expr::PatternOffsetVar { symbol: Box::new(symbol), index });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::PatternCount`]
    pub fn pattern_count(
        &mut self,
        pattern: PatternIdx,
        range: Option<Range>,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        if let Some(range) = &range {
            self.parents[range.lower_bound.0 as usize] = expr_id;
            self.parents[range.upper_bound.0 as usize] = expr_id;
        }
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::PatternCount { pattern, range });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::PatternCountVar`]
    pub fn pattern_count_var(
        &mut self,
        symbol: Symbol,
        range: Option<Range>,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        if let Some(range) = &range {
            self.parents[range.lower_bound.0 as usize] = expr_id;
            self.parents[range.upper_bound.0 as usize] = expr_id;
        }
        self.parents.push(ExprId::none());
        self.nodes
            .push(Expr::PatternCountVar { symbol: Box::new(symbol), range });
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::FuncCall`]
    pub fn func_call(
        &mut self,
        object: Option<ExprId>,
        args: Vec<ExprId>,
        signature: Rc<FuncSignature>,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        for arg in args.iter() {
            self.parents[arg.0 as usize] = expr_id
        }
        if let Some(obj) = &object {
            self.parents[obj.0 as usize] = expr_id;
        }
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::FuncCall(Box::new(FuncCall {
            object,
            args,
            signature,
        })));
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::OfExprTuple`]
    pub fn of_expr_tuple(
        &mut self,
        quantifier: Quantifier,
        for_vars: ForVars,
        items: Vec<ExprId>,
        anchor: MatchAnchor,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        match quantifier {
            Quantifier::Percentage(expr) | Quantifier::Expr(expr) => {
                self.parents[expr.0 as usize] = expr_id
            }
            _ => {}
        }
        for item in items.iter() {
            self.parents[item.0 as usize] = expr_id;
        }
        match &anchor {
            MatchAnchor::None => {}
            MatchAnchor::At(expr) | MatchAnchor::Within(expr) => {
                self.parents[expr.0 as usize] = expr_id;
            }
            MatchAnchor::In(range) => {
                self.parents[range.lower_bound.0 as usize] = expr_id;
                self.parents[range.upper_bound.0 as usize] = expr_id;
            }
        }
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::OfExprTuple(Box::new(OfExprTuple {
            quantifier,
            items,
            anchor,
            for_vars,
        })));
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::OfPatternSet`]
    pub fn of_pattern_set(
        &mut self,
        quantifier: Quantifier,
        for_vars: ForVars,
        items: Vec<PatternIdx>,
        anchor: OfAnchor,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        match quantifier {
            Quantifier::Percentage(expr) | Quantifier::Expr(expr) => {
                self.parents[expr.0 as usize] = expr_id
            }
            _ => {}
        }
        match &anchor {
            OfAnchor::None => {}
            OfAnchor::At { offset: expr, .. } | OfAnchor::Within(expr) => {
                self.parents[expr.0 as usize] = expr_id;
            }
            OfAnchor::In { range, .. } => {
                self.parents[range.lower_bound.0 as usize] = expr_id;
                self.parents[range.upper_bound.0 as usize] = expr_id;
            }
        }
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::OfPatternSet(Box::new(OfPatternSet {
            quantifier,
            items,
            anchor,
            for_vars,
        })));
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::ForOf`].
    pub fn for_of(
        &mut self,
        quantifier: Quantifier,
        for_vars: ForVars,
        pattern_set: Vec<PatternIdx>,
        body: ExprId,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        match quantifier {
            Quantifier::Percentage(expr) | Quantifier::Expr(expr) => {
                self.parents[expr.0 as usize] = expr_id
            }
            _ => {}
        }
        self.parents[body.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::ForOf(Box::new(ForOf {
            quantifier,
            pattern_set,
            body,
            for_vars,
        })));
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::ForIn`].
    pub fn for_in(
        &mut self,
        quantifier: Quantifier,
        variables: Vec<Var>,
        for_vars: ForVars,
        iterable: Iterable,
        body: ExprId,
    ) -> ExprId {
        let expr_id = ExprId::from(self.nodes.len());
        match quantifier {
            Quantifier::Percentage(expr) | Quantifier::Expr(expr) => {
                self.parents[expr.0 as usize] = expr_id
            }
            _ => {}
        }
        match &iterable {
            Iterable::Range(range) => {
                self.parents[range.lower_bound.0 as usize] = expr_id;
                self.parents[range.upper_bound.0 as usize] = expr_id;
            }
            Iterable::ExprTuple(exprs) => {
                for expr in exprs.iter() {
                    self.parents[expr.0 as usize] = expr_id;
                }
            }
            Iterable::Expr(expr) => {
                self.parents[expr.0 as usize] = expr_id;
            }
        }
        self.parents[body.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::ForIn(Box::new(ForIn {
            quantifier,
            variables,
            for_vars,
            iterable,
            body,
        })));
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }

    /// Creates a new [`Expr::With`].
    pub fn with(
        &mut self,
        declarations: Vec<(Var, ExprId)>,
        body: ExprId,
    ) -> ExprId {
        let type_value = self.get(body).type_value();
        let expr_id = ExprId::from(self.nodes.len());
        for (_, expr) in declarations.iter() {
            self.parents[expr.0 as usize] = expr_id;
        }
        self.parents[body.0 as usize] = expr_id;
        self.parents.push(ExprId::none());
        self.nodes.push(Expr::With(Box::new(With {
            type_value,
            declarations,
            body,
        })));
        debug_assert_eq!(self.parents.len(), self.nodes.len());
        expr_id
    }
}

impl IR {
    /// Returns true if the result of an integer operation with the given
    /// operands is an unsigned integer.
    ///
    /// The result is unsigned if at least one of the operands is unsigned,
    /// regardless of the remaining operands, which are interpreted as
    /// unsigned integers. Negative values wrap around, for instance, in
    /// `uint64(0) + (-1)` the `-1` is interpreted as `0xFFFFFFFFFFFFFFFF`.
    /// If all the operands are signed the result is signed. This is similar
    /// to the usual arithmetic conversions in C, where mixing `int64_t` and
    /// `uint64_t` produces an `uint64_t`.
    ///
    /// The results of `uint8`, `uint16` and `uint32` are promoted to signed
    /// integers, as all their values fit in an `i64`, just like C promotes
    /// integer types narrower than `int` to `int` (see
    /// [`TypeValue::is_unsigned`]). So, `uint8(0) - 2` is signed, while
    /// `uint64(0) + 1` and `uint64(0) \ uint8(1)` are unsigned.
    ///
    /// The signedness of the result depends only on the types of the
    /// operands, never on their values. This guarantees that it doesn't
    /// change depending on whether constant folding is enabled or not, or
    /// on whether the operands are constants or variables.
    pub(crate) fn is_unsigned_result(&self, operands: &[ExprId]) -> bool {
        operands
            .iter()
            .any(|operand| self.get(*operand).type_value().is_unsigned())
    }

    /// If the expression is a constant integer, returns the bit pattern of
    /// its value, regardless of its signedness.
    fn const_integer_bits(&self, expr: ExprId) -> Option<i64> {
        let tv = self.get(expr).type_value();
        if tv.is_const() { tv.try_as_integer() } else { None }
    }

    fn fold_arithmetic<F, I>(
        &mut self,
        operands: &[ExprId],
        is_float: bool,
        is_unsigned: bool,
        float_op: F,
        mut int_op: I,
    ) -> Result<Option<TypeValue>, Error>
    where
        F: FnMut(f64, f64) -> f64,
        I: FnMut(i128, i128) -> Option<i128>,
    {
        debug_assert!(!operands.is_empty());

        // Some operands are not constant, there's nothing to fold.
        if !operands.iter().all(|op| self.get(*op).type_value().is_const()) {
            return Ok(None);
        }

        if is_float {
            // Fold all operands into a single value. It's safe to call
            // unwrap because there must be at least one operand.
            let folded = operands
                .iter()
                .map(|op| {
                    let tv = self.get(*op).type_value();
                    if let Some(v) = tv.try_as_const_i128() {
                        v as f64
                    } else if let TypeValue::Float { value: Const(v) } = tv {
                        v
                    } else {
                        unreachable!()
                    }
                })
                .reduce(float_op)
                .unwrap();

            return Ok(Some(TypeValue::const_float_from(folded)));
        }

        // Integers are folded using exact arithmetic. Folding fails if the
        // result doesn't fit in the type of the result.
        let mut values = operands
            .iter()
            .map(|op| self.get(*op).type_value().try_as_const_i128().unwrap());

        // It's safe to call unwrap because there must be at least one operand.
        let first = values.next().unwrap();

        values
            .try_fold(first, &mut int_op)
            .and_then(|folded| {
                TypeValue::const_integer_from_i128(folded, is_unsigned)
            })
            .map(Some)
            .ok_or(Error::NumberOutOfRange)
    }

    fn fold_div(&self, operands: &[ExprId]) -> Option<TypeValue> {
        debug_assert!(!operands.is_empty());

        if !operands.iter().all(|op| self.get(*op).type_value().is_const()) {
            return None;
        }

        let to_f64 = |tv: &TypeValue| {
            if let Some(v) = tv.try_as_const_i128() {
                v as f64
            } else if let TypeValue::Float { value: Const(v) } = tv {
                *v
            } else {
                unreachable!()
            }
        };

        let mut acc = self.get(operands[0]).type_value();

        for (i, operand) in operands.iter().enumerate().skip(1) {
            let rhs = self.get(*operand).type_value();

            if matches!(acc.ty(), Type::Float)
                || matches!(rhs.ty(), Type::Float)
            {
                acc = TypeValue::const_float_from(to_f64(&acc) / to_f64(&rhs));
            } else {
                let lhs_bits = acc.try_as_integer()?;
                let rhs_bits = rhs.try_as_integer()?;

                // Division by zero (or signed overflow) evaluates to undefined
                // at runtime, so do not fold it into a constant.
                if self.is_unsigned_result(&operands[..=i]) {
                    let q = (lhs_bits as u64).checked_div(rhs_bits as u64)?;
                    acc = TypeValue::const_unsigned_integer_from(q);
                } else {
                    let q = lhs_bits.checked_div(rhs_bits)?;
                    acc = TypeValue::const_signed_integer_from(q);
                }
            }
        }

        Some(acc)
    }

    fn fold_rem(&self, operands: &[ExprId]) -> Option<TypeValue> {
        debug_assert!(!operands.is_empty());

        if !operands.iter().all(|op| self.get(*op).type_value().is_const()) {
            return None;
        }

        let mut acc = self.get(operands[0]).type_value();

        for (i, operand) in operands.iter().enumerate().skip(1) {
            let rhs = self.get(*operand).type_value();
            let lhs_bits = acc.try_as_integer()?;
            let rhs_bits = rhs.try_as_integer()?;

            // Modulo by zero evaluates to undefined at runtime, so do not fold
            // it into a constant.
            if rhs_bits == 0 {
                return None;
            }

            if self.is_unsigned_result(&operands[..=i]) {
                let r = (lhs_bits as u64).checked_rem(rhs_bits as u64)?;
                acc = TypeValue::const_unsigned_integer_from(r);
            } else {
                let r = lhs_bits.wrapping_rem(rhs_bits);
                acc = TypeValue::const_signed_integer_from(r);
            }
        }

        Some(acc)
    }
}

impl Debug for IR {
    #[rustfmt::skip]
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut level = 1;

        let anchor_str = |anchor: &MatchAnchor| match anchor {
            MatchAnchor::None => "",
            MatchAnchor::At(_) => " AT",
            MatchAnchor::In(_) => " IN",
            MatchAnchor::Within(_) => " WITHIN",
        };

        let range_str = |range: &Option<_>| {
            if range.is_some() { " IN" } else { "" }
        };

        let index_str = |index: &Option<_>| {
            if index.is_some() { " INDEX" } else { "" }
        };

        let mut expr_hashes = vec![0; self.nodes.len()];

        self.compute_expr_hashes(self.root.unwrap(), |expr_id, hash| {
            expr_hashes[expr_id.0 as usize] = hash;
        });

        for event in self.dfs_iter(self.root.unwrap()) {
            match event {
                Event::Leave(_) => level -= 1,
                Event::Enter((expr_id, expr,_)) => {
                    let indentation = "  ".repeat(level);
                    level += 1;
                    write!(f, "{indentation}{expr_id:?}: ")?;
                    let expr_hash = expr_hashes[expr_id.0 as usize];
                    match expr {
                        Expr::Const(c) => writeln!(f, "CONST {c}")?,
                        Expr::Filesize => writeln!(f, "FILESIZE")?,
                        Expr::Not { .. } => writeln!(f, "NOT -- hash: {expr_hash:#08x}")?,
                        Expr::And { .. } => writeln!(f, "AND -- hash: {expr_hash:#08x}")?,
                        Expr::Or { .. } => writeln!(f, "OR -- hash: {expr_hash:#08x}")?,
                        Expr::Minus { .. } => writeln!(f, "MINUS -- hash: {expr_hash:#08x}")?,
                        Expr::Add { .. } => writeln!(f, "ADD -- hash: {expr_hash:#08x}")?,
                        Expr::Sub { .. } => writeln!(f, "SUB -- hash: {expr_hash:#08x}")?,
                        Expr::Mul { .. } => writeln!(f, "MUL -- hash: {expr_hash:#08x}")?,
                        Expr::Div { .. } => writeln!(f, "DIV -- hash: {expr_hash:#08x}")?,
                        Expr::Mod { .. } => writeln!(f, "MOD -- hash: {expr_hash:#08x}")?,
                        Expr::Shl { .. } => writeln!(f, "SHL -- hash: {expr_hash:#08x}")?,
                        Expr::Shr { .. } => writeln!(f, "SHR -- hash: {expr_hash:#08x}")?,
                        Expr::Eq { .. } => writeln!(f, "EQ -- hash: {expr_hash:#08x}")?,
                        Expr::Ne { .. } => writeln!(f, "NE -- hash: {expr_hash:#08x}")?,
                        Expr::Lt { .. } => writeln!(f, "LT -- hash: {expr_hash:#08x}")?,
                        Expr::Gt { .. } => writeln!(f, "GT -- hash: {expr_hash:#08x}")?,
                        Expr::Le { .. } => writeln!(f, "LE -- hash: {expr_hash:#08x}")?,
                        Expr::Ge { .. } => writeln!(f, "GE -- hash: {expr_hash:#08x}")?,
                        Expr::BitwiseNot { .. } => writeln!(f, "BITWISE_NOT -- hash: {expr_hash:#08x}")?,
                        Expr::BitwiseAnd { .. } => writeln!(f, "BITWISE_AND -- hash: {expr_hash:#08x}")?,
                        Expr::BitwiseOr { .. } => writeln!(f, "BITWISE_OR -- hash: {expr_hash:#08x}")?,
                        Expr::BitwiseXor { .. } => writeln!(f, "BITWISE_XOR -- hash: {expr_hash:#08x}")?,
                        Expr::Contains { .. } => writeln!(f, "CONTAINS -- hash: {expr_hash:#08x}")?,
                        Expr::IContains { .. } => writeln!(f, "ICONTAINS -- hash: {expr_hash:#08x}")?,
                        Expr::StartsWith { .. } => writeln!(f, "STARTS_WITH -- hash: {expr_hash:#08x}")?,
                        Expr::IStartsWith { .. } => writeln!(f, "ISTARTS_WITH -- hash: {expr_hash:#08x}")?,
                        Expr::EndsWith { .. } => writeln!(f, "ENDS_WITH -- hash: {expr_hash:#08x}")?,
                        Expr::IEndsWith { .. } => writeln!(f, "IENDS_WITH -- hash: {expr_hash:#08x}")?,
                        Expr::IEquals { .. } => writeln!(f, "IEQUALS -- hash: {expr_hash:#08x}")?,
                        Expr::Matches { .. } => writeln!(f, "MATCHES -- hash: {expr_hash:#08x}")?,
                        Expr::MatchesMany { regexp_set, .. } => writeln!(f, "MATCHES_MANY RegexSetId({}) -- hash: {expr_hash:#08x}", usize::from(*regexp_set))?,
                        Expr::EqMany { literal_set, .. } => writeln!(f, "EQ_MANY LiteralSetId({}) -- hash: {expr_hash:#08x}", usize::from(*literal_set))?,
                        Expr::IEqualsMany { literal_set, .. } => writeln!(f, "IEQUALS_MANY LiteralSetId({}) -- hash: {expr_hash:#08x}", usize::from(*literal_set))?,
                        Expr::ContainsMany { literal_set, .. } => writeln!(f, "CONTAINS_MANY LiteralSetId({}) -- hash: {expr_hash:#08x}", usize::from(*literal_set))?,
                        Expr::IContainsMany { literal_set, .. } => writeln!(f, "ICONTAINS_MANY LiteralSetId({}) -- hash: {expr_hash:#08x}", usize::from(*literal_set))?,
                        Expr::StartsWithMany { literal_set, .. } => writeln!(f, "STARTS_WITH_MANY LiteralSetId({}) -- hash: {expr_hash:#08x}", usize::from(*literal_set))?,
                        Expr::IStartsWithMany { literal_set, .. } => writeln!(f, "ISTARTS_WITH_MANY LiteralSetId({}) -- hash: {expr_hash:#08x}", usize::from(*literal_set))?,
                        Expr::EndsWithMany { literal_set, .. } => writeln!(f, "ENDS_WITH_MANY LiteralSetId({}) -- hash: {expr_hash:#08x}", usize::from(*literal_set))?,
                        Expr::IEndsWithMany { literal_set, .. } => writeln!(f, "IENDS_WITH_MANY LiteralSetId({}) -- hash: {expr_hash:#08x}", usize::from(*literal_set))?,
                        Expr::Defined { .. } => writeln!(f, "DEFINED -- hash: {expr_hash:#08x}")?,
                        Expr::FieldAccess { .. } => writeln!(f, "FIELD_ACCESS -- hash: {expr_hash:#08x}")?,
                        Expr::With { .. } => writeln!(f, "WITH -- hash: {expr_hash:#08x}")?,
                        Expr::Symbol(symbol) => writeln!(f, "SYMBOL {symbol:?}")?,
                        Expr::OfExprTuple(_) => writeln!(f, "OF -- hash: {expr_hash:#08x}")?,
                        Expr::OfPatternSet(_) => writeln!(f, "OF -- hash: {expr_hash:#08x}")?,
                        Expr::ForOf(for_of) => {
                            writeln!(f, "FOR_OF -- hash: {expr_hash:#08x}")?;
                            writeln!(f, "{indentation}      n: {:?}", for_of.for_vars.n)?;
                            writeln!(f, "{indentation}      i: {:?}", for_of.for_vars.i)?;
                            writeln!(f, "{indentation}      max_count: {:?}", for_of.for_vars.max_count)?;
                            writeln!(f, "{indentation}      count: {:?}", for_of.for_vars.count)?;
                            writeln!(f, "{indentation}      item: {:?}", for_of.for_vars.item)?;
                        },
                        Expr::ForIn(for_in) => {
                            writeln!(f, "FOR_IN -- hash: {expr_hash:#08x}")?;
                            writeln!(f, "{indentation}      n: {:?}", for_in.for_vars.n)?;
                            writeln!(f, "{indentation}      i: {:?}", for_in.for_vars.i)?;
                            writeln!(f, "{indentation}      max_count: {:?}", for_in.for_vars.max_count)?;
                            writeln!(f, "{indentation}      count: {:?}", for_in.for_vars.count)?;
                            writeln!(f, "{indentation}      item: {:?}", for_in.for_vars.item)?;
                        },
                        Expr::Lookup(_) => writeln!(f, "LOOKUP -- hash: {expr_hash:#08x}")?,
                        Expr::FuncCall(func_call) => writeln!(f,
                            "FN_CALL {} -- hash: {:#08x}",
                            func_call.mangled_name(),
                            expr_hash
                        )?,
                        Expr::PatternMatch { pattern, anchor } => writeln!(
                            f,
                            "PATTERN_MATCH {:?}{} -- hash: {:#08x}",
                            pattern,
                            anchor_str(anchor),
                            expr_hash
                        )?,
                        Expr::PatternMatchVar { symbol, anchor } => writeln!(
                            f,
                            "PATTERN_MATCH {:?}{} -- hash: {:#08x}",
                            symbol,
                            anchor_str(anchor),
                            expr_hash
                        )?,
                        Expr::PatternCount { pattern, range } => writeln!(
                            f,
                            "PATTERN_COUNT {:?}{} -- hash: {:#08x}",
                            pattern,
                            range_str(range),
                            expr_hash
                        )?,
                        Expr::PatternCountVar { symbol, range } => writeln!(
                            f,
                            "PATTERN_COUNT {:?}{} -- hash: {:#08x}",
                            symbol,
                            range_str(range),
                            expr_hash
                        )?,
                        Expr::PatternOffset { pattern, index } => writeln!(
                            f,
                            "PATTERN_OFFSET {:?}{} -- hash: {:#08x}",
                            pattern,
                            index_str(index),
                            expr_hash
                        )?,
                        Expr::PatternOffsetVar { symbol, index } => writeln!(
                            f,
                            "PATTERN_OFFSET {:?}{} -- hash: {:#08x}",
                            symbol,
                            index_str(index),
                            expr_hash
                        )?,
                        Expr::PatternLength { pattern, index } => writeln!(
                            f,
                            "PATTERN_LENGTH {:?}{} -- hash: {:#08x}",
                            pattern,
                            index_str(index),
                            expr_hash
                        )?,
                        Expr::PatternLengthVar { symbol, index } => writeln!(
                            f,
                            "PATTERN_LENGTH {:?}{} -- hash: {:#08x}",
                            symbol,
                            index_str(index),
                            expr_hash
                        )?,
                    }
                }
            }
        }

        Ok(())
    }
}
/// Iterator that returns the ancestors for a given expression in the
/// IR tree.
///
/// The first item returned by the iterator is the parent of the original
/// expression, then the parent's parent, and so on until reaching the
/// root node.
pub(crate) struct Ancestors<'a> {
    ir: &'a IR,
    current: ExprId,
}

impl Iterator for Ancestors<'_> {
    type Item = ExprId;

    fn next(&mut self) -> Option<Self::Item> {
        if self.current == ExprId::none() {
            return None;
        }
        self.current = self.ir.parents[self.current.0 as usize];
        if self.current == ExprId::none() {
            return None;
        }
        Some(self.current)
    }
}

/// Iterator that yields the children of a given expression in the IR tree.
pub(crate) struct Children<'a> {
    dfs: DFSIter<'a>,
}

impl Iterator for Children<'_> {
    type Item = ExprId;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.dfs.next()? {
                Event::Enter((expr_id, _, _)) => {
                    self.dfs.prune();
                    return Some(expr_id);
                }
                Event::Leave(_) => {}
            }
        }
    }
}

/// Intermediate representation (IR) for an expression.
pub(crate) enum Expr {
    /// Constant value (i.e: the value is known at compile time).
    /// The value in `TypeValue` is not `None`.
    Const(TypeValue),

    /// `filesize` expression.
    Filesize,

    /// Boolean `not` expression.
    Not { operand: ExprId },

    /// Boolean `and` expression.
    And { operands: Vec<ExprId> },

    /// Boolean `or` expression.
    Or { operands: Vec<ExprId> },

    /// Arithmetic minus.
    Minus { is_float: bool, operand: ExprId },

    // In the integer operations below, `is_unsigned` indicates that the
    // result of the operation is an unsigned integer. See
    // `IR::is_unsigned_result` for the rules that determine the signedness
    // of the result.
    /// Arithmetic addition (`+`) expression.
    Add { is_float: bool, is_unsigned: bool, operands: Vec<ExprId> },

    /// Arithmetic subtraction (`-`) expression.
    Sub { is_float: bool, is_unsigned: bool, operands: Vec<ExprId> },

    /// Arithmetic multiplication (`*`) expression.
    Mul { is_float: bool, is_unsigned: bool, operands: Vec<ExprId> },

    /// Arithmetic division (`\`) expression.
    Div { is_float: bool, is_unsigned: bool, operands: Vec<ExprId> },

    /// Arithmetic modulus (`%`) expression.
    Mod { is_unsigned: bool, operands: Vec<ExprId> },

    /// Bitwise not (`~`) expression.
    BitwiseNot { is_unsigned: bool, operand: ExprId },

    /// Bitwise and (`&`) expression.
    BitwiseAnd { is_unsigned: bool, rhs: ExprId, lhs: ExprId },

    /// Bitwise shift left (`<<`) expression.
    Shl { is_unsigned: bool, rhs: ExprId, lhs: ExprId },

    /// Bitwise shift right (`>>`) expression.
    Shr { is_unsigned: bool, rhs: ExprId, lhs: ExprId },

    /// Bitwise or (`|`) expression.
    BitwiseOr { is_unsigned: bool, rhs: ExprId, lhs: ExprId },

    /// Bitwise xor (`^`) expression.
    BitwiseXor { is_unsigned: bool, rhs: ExprId, lhs: ExprId },

    /// Equal (`==`) expression.
    Eq { rhs: ExprId, lhs: ExprId },

    /// Not equal (`!=`) expression.
    Ne { rhs: ExprId, lhs: ExprId },

    /// Less than (`<`) expression.
    Lt { rhs: ExprId, lhs: ExprId },

    /// Greater than (`>`) expression.
    Gt { rhs: ExprId, lhs: ExprId },

    /// Less or equal (`<=`) expression.
    Le { rhs: ExprId, lhs: ExprId },

    /// Greater or equal (`>=`) expression.
    Ge { rhs: ExprId, lhs: ExprId },

    /// `contains` expression.
    Contains { rhs: ExprId, lhs: ExprId },

    /// `icontains` expression
    IContains { rhs: ExprId, lhs: ExprId },

    /// `startswith` expression.
    StartsWith { rhs: ExprId, lhs: ExprId },

    /// `istartswith` expression
    IStartsWith { rhs: ExprId, lhs: ExprId },

    /// `endswith` expression.
    EndsWith { rhs: ExprId, lhs: ExprId },

    /// `iendswith` expression
    IEndsWith { rhs: ExprId, lhs: ExprId },

    /// `iequals` expression.
    IEquals { rhs: ExprId, lhs: ExprId },

    /// `matches` expression.
    Matches { rhs: ExprId, lhs: ExprId },

    /// Match expression similar to `Expr::Matches` but that matches against
    /// multiple regular expressions at the same time.
    MatchesMany { lhs: ExprId, regexp_set: RegExpSetId },

    /// Equality expression similar to `Expr::Eq` that compares a string against
    /// multiple string literals.
    EqMany { lhs: ExprId, literal_set: LiteralSetId },

    /// Case-insensitive equality expression similar to `Expr::IEquals` that
    /// compares a string against multiple string literals.
    IEqualsMany { lhs: ExprId, literal_set: LiteralSetId },

    /// `contains` expression that checks a string against multiple string literals.
    ContainsMany { lhs: ExprId, literal_set: LiteralSetId },

    /// `icontains` expression that checks a string against multiple string literals.
    IContainsMany { lhs: ExprId, literal_set: LiteralSetId },

    /// `startswith` expression that checks a string against multiple string literals.
    StartsWithMany { lhs: ExprId, literal_set: LiteralSetId },

    /// `istartswith` expression that checks a string against multiple string literals.
    IStartsWithMany { lhs: ExprId, literal_set: LiteralSetId },

    /// `endswith` expression that checks a string against multiple string literals.
    EndsWithMany { lhs: ExprId, literal_set: LiteralSetId },

    /// `iendswith` expression that checks a string against multiple string literals.
    IEndsWithMany { lhs: ExprId, literal_set: LiteralSetId },

    /// A `defined` expression (e.g. `defined foo`)
    Defined { operand: ExprId },

    /// Pattern match expression (e.g. `$a`)
    PatternMatch { pattern: PatternIdx, anchor: MatchAnchor },

    /// Pattern match expression where the pattern is variable (e.g: `$`).
    PatternMatchVar { symbol: Box<Symbol>, anchor: MatchAnchor },

    /// Pattern count expression (e.g. `#a`, `#a in (0..10)`)
    PatternCount { pattern: PatternIdx, range: Option<Range> },

    /// Pattern count expression where the pattern is variable (e.g. `#`, `# in (0..10)`)
    PatternCountVar { symbol: Box<Symbol>, range: Option<Range> },

    /// Pattern offset expression (e.g. `@a`, `@a[1]`)
    PatternOffset { pattern: PatternIdx, index: Option<ExprId> },

    /// Pattern count expression where the pattern is variable (e.g. `@`, `@[1]`)
    PatternOffsetVar { symbol: Box<Symbol>, index: Option<ExprId> },

    /// Pattern length expression (e.g. `!a`, `!a[1]`)
    PatternLength { pattern: PatternIdx, index: Option<ExprId> },

    /// Pattern count expression where the pattern is variable (e.g. `!`, `![1]`)
    PatternLengthVar { symbol: Box<Symbol>, index: Option<ExprId> },

    /// A symbol can be a variable, rule, field or function.
    Symbol(Box<Symbol>),

    /// A `with <identifiers> : ...` expression. (e.g. `with $a, $b : ( ... )`)
    With(Box<With>),

    /// Field access expression (e.g. `foo.bar.baz`)
    FieldAccess(Box<FieldAccess>),

    /// Function call.
    FuncCall(Box<FuncCall>),

    /// An `of` expression with a tuple of expressions (e.g. `1 of (true, false)`).
    OfExprTuple(Box<OfExprTuple>),

    /// An `of` expression with at pattern set (e.g. `1 of ($a, $b)`, `all of them`).
    OfPatternSet(Box<OfPatternSet>),

    /// A `for <quantifier> of ...` expression. (e.g. `for any of ($a, $b) : ( ... )`)
    ForOf(Box<ForOf>),

    /// A `for <quantifier> <vars> in ...` expression. (e.g. `for all i in (1..100) : ( ... )`)
    ForIn(Box<ForIn>),

    /// Array or dictionary lookup expression (e.g. `array[1]`, `dict["key"]`)
    Lookup(Box<Lookup>),
}

/// A lookup operation in an array or dictionary.
pub(crate) struct Lookup {
    pub type_value: TypeValue,
    pub primary: ExprId,
    pub index: ExprId,
}

/// A field access expression.
pub(crate) struct FieldAccess {
    pub type_value: TypeValue,
    pub operands: Vec<ExprId>,
}

/// An expression representing a function or method call.
pub(crate) struct FuncCall {
    /// If the function is method. This is the expression that returns the
    /// object that will be used as the `self` pointer when calling the
    /// method.
    pub object: Option<ExprId>,
    /// The specific signature of the function that is being called. Due to
    /// function overloading each function can have multiple signatures.
    pub signature: Rc<FuncSignature>,
    /// The arguments passed to the function or method in this call.
    pub args: Vec<ExprId>,
}

impl FuncCall {
    /// Returns the mangled function name for this function call.
    pub fn signature(&self) -> &FuncSignature {
        self.signature.as_ref()
    }

    /// Returns the mangled function name for this function call.
    pub fn mangled_name(&self) -> &str {
        self.signature().mangled_name.as_str()
    }

    /// Returns the plain function name, without argument or return type
    /// information (i.e: everything before the `@` in the name).
    pub fn plain_name(&self) -> &str {
        self.signature().mangled_name.plain_name()
    }
}

/// An `of` expression with a tuple of expressions (e.g. `1 of (true, false)`).
pub(crate) struct OfExprTuple {
    pub quantifier: Quantifier,
    pub items: Vec<ExprId>,
    pub for_vars: ForVars,
    pub anchor: MatchAnchor,
}

/// An `of` expression with at pattern set (e.g. `1 of ($a, $b)`, `all of them`).
pub(crate) struct OfPatternSet {
    pub quantifier: Quantifier,
    pub items: Vec<PatternIdx>,
    pub for_vars: ForVars,
    pub anchor: OfAnchor,
}

/// Anchor for an [`OfPatternSet`] expression.
///
/// Each `Option<Var>` is `Some` when the corresponding anchor expression is
/// not a constant and must be evaluated once into a variable before the loop.
pub(crate) enum OfAnchor {
    None,
    At {
        offset: ExprId,
        /// Pre-evaluated offset when `offset` is not a constant.
        var: Option<Var>,
    },
    In {
        range: Range,
        /// Pre-evaluated lower bound when it is not a constant.
        lower_bound_var: Option<Var>,
        /// Pre-evaluated upper bound when it is not a constant.
        upper_bound_var: Option<Var>,
    },
    /// Maximum distance between the starting offsets of the matches. It
    /// doesn't need a variable because it's evaluated only once, there's no
    /// loop when this anchor is used.
    Within(ExprId),
}

impl OfAnchor {
    pub fn shift(&mut self, after: i32, amount: i32) {
        match self {
            Self::None | Self::Within(_) => {}
            Self::At { var, .. } => {
                if let Some(var) = var {
                    var.shift(after, amount);
                }
            }
            Self::In { lower_bound_var, upper_bound_var, .. } => {
                if let Some(var) = lower_bound_var {
                    var.shift(after, amount);
                }
                if let Some(var) = upper_bound_var {
                    var.shift(after, amount);
                }
            }
        }
    }

    pub fn max_index(&self) -> Option<i32> {
        match self {
            Self::None | Self::Within(_) => None,
            Self::At { var, .. } => var.map(|v| v.index()),
            Self::In { lower_bound_var, upper_bound_var, .. } => {
                lower_bound_var
                    .map(|v| v.index())
                    .max(upper_bound_var.map(|v| v.index()))
            }
        }
    }
}

/// A `for .. of` expression (e.g `for all of them : (..)`,
/// `for 1 of ($a,$b) : (..)`)
pub(crate) struct ForOf {
    pub quantifier: Quantifier,
    pub for_vars: ForVars,
    pub pattern_set: Vec<PatternIdx>,
    pub body: ExprId,
}

/// A `for .. in` expression (e.g `for all x in iterator : (..)`)
pub(crate) struct ForIn {
    pub quantifier: Quantifier,
    pub variables: Vec<Var>,
    pub for_vars: ForVars,
    pub iterable: Iterable,
    pub body: ExprId,
}

/// A quantifier used in `for` and `of` expressions.
pub(crate) enum Quantifier {
    None,
    All,
    Any,
    Percentage(ExprId),
    Expr(ExprId),
}

/// Variables used in `for` loop.
pub(crate) struct ForVars {
    /// Maximum number of iterations.
    pub n: Var,
    /// Current iteration number.
    pub i: Var,
    /// Number of loop iterations that must return true.
    pub max_count: Var,
    /// Number of loop iterations that actually returned true.
    pub count: Var,
    /// Variable that holds the current item.
    pub item: Var,
}

impl ForVars {
    pub fn shift(&mut self, after: i32, amount: i32) {
        self.n.shift(after, amount);
        self.i.shift(after, amount);
        self.max_count.shift(after, amount);
        self.count.shift(after, amount);
        self.item.shift(after, amount);
    }

    pub fn max_index(&self) -> i32 {
        self.n
            .index()
            .max(self.i.index())
            .max(self.max_count.index())
            .max(self.count.index())
            .max(self.item.index())
    }
}

/// A `with <identifiers> : ...` expression. (e.g. `with $a, $b : ( ... )`)
pub(crate) struct With {
    pub type_value: TypeValue,
    pub declarations: Vec<(Var, ExprId)>,
    pub body: ExprId,
}

/// In expressions like `$a at 0` and `$b in (0..10)`, this type represents the
/// anchor (e.g. `at <expr>`, `in <range>`).
///
/// The anchor is the part of the expression that restricts the offset range
/// where the match can occur.
/// (e.g. `at <expr>`, `in <range>`).
///
/// `Within` is used only in `of` expressions over pattern sets (e.g.
/// `all of them within 4KB`), and the expression is the maximum distance
/// between the starting offsets of the matches.
pub(crate) enum MatchAnchor {
    None,
    At(ExprId),
    In(Range),
    Within(ExprId),
}

/// A pair of values conforming a range (e.g. `(0..10)`).
pub(crate) struct Range {
    pub lower_bound: ExprId,
    pub upper_bound: ExprId,
}

/// Possible iterable expressions that can use in a [`ForIn`].
pub(crate) enum Iterable {
    Range(Range),
    ExprTuple(Vec<ExprId>),
    Expr(ExprId),
}

impl Iterable {
    /// Returns the number of iterations that would be performed if the value
    /// is known at compile time. Returns `None` if the number of iterations
    /// can't be known.
    pub(crate) fn num_iterations(&self, ir: &IR) -> Option<i64> {
        match self {
            Iterable::Range(range) => {
                let lower_bound = ir.get(range.lower_bound);
                let upper_bound = ir.get(range.upper_bound);

                if let (Some(lower_val), Some(upper_val)) = (
                    lower_bound.try_as_const_integer(),
                    upper_bound.try_as_const_integer(),
                ) {
                    upper_val
                        .checked_sub(lower_val)
                        .map(|d| d.saturating_add(1))
                } else {
                    None
                }
            }
            Iterable::ExprTuple(exprs) => Some(exprs.len() as i64),
            // Cannot determine the size of a generic expression/identifier
            // at this stage easily. This could be an array or map identifier.
            Iterable::Expr(_) => None,
        }
    }
}

impl Index<ExprId> for [Expr] {
    type Output = Expr;
    fn index(&self, index: ExprId) -> &Self::Output {
        self.get(index.0 as usize).unwrap()
    }
}

impl Hash for Expr {
    fn hash<H: Hasher>(&self, state: &mut H) {
        discriminant(self).hash(state);
        match self {
            Expr::Const(type_value) => type_value.hash(state),
            Expr::Symbol(symbol) => symbol.hash(state),
            Expr::PatternMatch { pattern, anchor } => {
                pattern.hash(state);
                discriminant(anchor).hash(state);
            }
            Expr::PatternMatchVar { symbol, anchor } => {
                symbol.hash(state);
                discriminant(anchor).hash(state);
            }
            Expr::PatternCount { pattern, range } => {
                pattern.hash(state);
                discriminant(range).hash(state);
            }
            Expr::PatternCountVar { symbol, range } => {
                symbol.hash(state);
                discriminant(range).hash(state);
            }
            Expr::PatternOffset { pattern, index } => {
                pattern.hash(state);
                discriminant(index).hash(state);
            }
            Expr::PatternOffsetVar { symbol, index } => {
                symbol.hash(state);
                discriminant(index).hash(state);
            }
            Expr::PatternLength { pattern, index } => {
                pattern.hash(state);
                discriminant(index).hash(state);
            }
            Expr::PatternLengthVar { symbol, index } => {
                symbol.hash(state);
                discriminant(index).hash(state);
            }
            Expr::FuncCall(func_call) => {
                func_call.signature.hash(state);
            }
            Expr::OfExprTuple(of_expr_tuple) => {
                discriminant(&of_expr_tuple.quantifier).hash(state);
                discriminant(&of_expr_tuple.anchor).hash(state);
            }
            Expr::OfPatternSet(of_pattern_set) => {
                discriminant(&of_pattern_set.quantifier).hash(state);
                discriminant(&of_pattern_set.anchor).hash(state);
                for item in of_pattern_set.items.iter() {
                    item.hash(state);
                }
            }
            Expr::ForOf(for_of) => {
                discriminant(&for_of.quantifier).hash(state);
                for item in for_of.pattern_set.iter() {
                    item.hash(state);
                }
            }
            Expr::ForIn(for_in) => {
                discriminant(&for_in.quantifier).hash(state);
                discriminant(&for_in.iterable).hash(state);
            }
            _ => {}
        }
    }
}

impl Expr {
    /// Returns the maximum variable index referenced or declared directly by
    /// this expression, or `None` if it neither declares nor references any
    /// variables.
    pub fn max_var_index(&self) -> Option<i32> {
        match self {
            Expr::Symbol(symbol)
            | Expr::PatternMatchVar { symbol, .. }
            | Expr::PatternCountVar { symbol, .. }
            | Expr::PatternOffsetVar { symbol, .. }
            | Expr::PatternLengthVar { symbol, .. } => match symbol.as_ref() {
                Symbol::Var { var, .. } => Some(var.index()),
                _ => None,
            },
            Expr::With(with) => {
                with.declarations.iter().map(|(v, _)| v.index()).max()
            }
            Expr::OfExprTuple(of) => Some(of.for_vars.max_index()),
            Expr::OfPatternSet(of) => of
                .anchor
                .max_index()
                .into_iter()
                .chain(std::iter::once(of.for_vars.max_index()))
                .max(),
            Expr::ForOf(for_of) => Some(for_of.for_vars.max_index()),
            Expr::ForIn(for_in) => for_in
                .variables
                .iter()
                .map(|v| v.index())
                .chain(std::iter::once(for_in.for_vars.max_index()))
                .max(),
            _ => None,
        }
    }

    /// Increase the index of variables used by this expression (including
    /// its subexpressions) by a certain amount.
    ///
    /// The index of variables used by the expression identified by `expr_id`
    /// will be increased by `shift_amount` if the variable has an index that
    /// is larger or equal to `from_index`.
    ///
    /// The purpose of this function is displacing every variable that resides
    /// at some index and above to a higher index, creating a "hole" that can
    /// be occupied by other variables.
    pub fn shift_vars(&mut self, from_index: i32, shift_amount: i32) {
        match self {
            Expr::Symbol(symbol)
            | Expr::PatternMatchVar { symbol, .. }
            | Expr::PatternCountVar { symbol, .. }
            | Expr::PatternOffsetVar { symbol, .. }
            | Expr::PatternLengthVar { symbol, .. } => {
                if let Symbol::Var { var, .. } = symbol.as_mut() {
                    var.shift(from_index, shift_amount)
                }
            }

            Expr::With(with) => {
                for (v, _) in with.declarations.iter_mut() {
                    v.shift(from_index, shift_amount)
                }
            }

            Expr::OfExprTuple(of) => {
                of.for_vars.shift(from_index, shift_amount);
            }

            Expr::OfPatternSet(of) => {
                of.for_vars.shift(from_index, shift_amount);
                of.anchor.shift(from_index, shift_amount);
            }

            Expr::ForOf(for_of) => {
                for_of.for_vars.shift(from_index, shift_amount);
            }

            Expr::ForIn(for_in) => {
                for v in for_in.variables.iter_mut() {
                    v.shift(from_index, shift_amount)
                }
                for_in.for_vars.shift(from_index, shift_amount);
            }

            _ => {}
        }
    }

    /// Search for a specific child of the current expression and replace it
    /// with `replacement`.
    pub fn replace_child(&mut self, child: ExprId, replacement: ExprId) {
        let replace_in_slice = |exprs: &mut [ExprId]| {
            for expr in exprs {
                if *expr == child {
                    *expr = replacement;
                }
            }
        };

        let replace_in_quantifier =
            |quantifier: &mut Quantifier| match quantifier {
                Quantifier::None | Quantifier::All | Quantifier::Any => {}
                Quantifier::Percentage(expr) | Quantifier::Expr(expr) => {
                    if *expr == child {
                        *expr = replacement;
                    }
                }
            };

        let replace_in_range = |range: &mut Range| {
            if range.lower_bound == child {
                range.lower_bound = replacement;
            }
            if range.upper_bound == child {
                range.upper_bound = replacement;
            }
        };

        let replace_in_anchor = |anchor: &mut MatchAnchor| match anchor {
            MatchAnchor::None => {}
            MatchAnchor::At(expr) | MatchAnchor::Within(expr) => {
                if *expr == child {
                    *expr = replacement;
                }
            }
            MatchAnchor::In(range) => replace_in_range(range),
        };

        match self {
            Expr::Const(_) => {}
            Expr::Filesize => {}
            Expr::Symbol(_) => {}

            Expr::Not { operand }
            | Expr::Minus { operand, .. }
            | Expr::Defined { operand }
            | Expr::BitwiseNot { operand, .. } => {
                if *operand == child {
                    *operand = replacement;
                }
            }

            Expr::And { operands }
            | Expr::Or { operands }
            | Expr::Add { operands, .. }
            | Expr::Sub { operands, .. }
            | Expr::Mul { operands, .. }
            | Expr::Div { operands, .. }
            | Expr::Mod { operands, .. } => {
                replace_in_slice(operands.as_mut_slice());
            }

            Expr::BitwiseAnd { lhs, rhs, .. }
            | Expr::Shl { lhs, rhs, .. }
            | Expr::Shr { lhs, rhs, .. }
            | Expr::BitwiseOr { lhs, rhs, .. }
            | Expr::BitwiseXor { lhs, rhs, .. }
            | Expr::Eq { lhs, rhs }
            | Expr::Ne { lhs, rhs }
            | Expr::Lt { lhs, rhs }
            | Expr::Gt { lhs, rhs }
            | Expr::Le { lhs, rhs }
            | Expr::Ge { lhs, rhs }
            | Expr::Contains { lhs, rhs }
            | Expr::IContains { lhs, rhs }
            | Expr::StartsWith { lhs, rhs }
            | Expr::IStartsWith { lhs, rhs }
            | Expr::EndsWith { lhs, rhs }
            | Expr::IEndsWith { lhs, rhs }
            | Expr::IEquals { lhs, rhs }
            | Expr::Matches { lhs, rhs } => {
                if *lhs == child {
                    *lhs = replacement;
                }
                if *rhs == child {
                    *rhs = replacement;
                }
            }
            Expr::MatchesMany { lhs, .. }
            | Expr::EqMany { lhs, .. }
            | Expr::IEqualsMany { lhs, .. }
            | Expr::ContainsMany { lhs, .. }
            | Expr::IContainsMany { lhs, .. }
            | Expr::StartsWithMany { lhs, .. }
            | Expr::IStartsWithMany { lhs, .. }
            | Expr::EndsWithMany { lhs, .. }
            | Expr::IEndsWithMany { lhs, .. } => {
                if *lhs == child {
                    *lhs = replacement;
                }
            }
            Expr::PatternMatch { anchor, .. }
            | Expr::PatternMatchVar { anchor, .. } => {
                replace_in_anchor(anchor)
            }

            Expr::PatternCount { range, .. }
            | Expr::PatternCountVar { range, .. } => {
                if let Some(range) = range {
                    replace_in_range(range)
                }
            }

            Expr::PatternOffset { index, .. }
            | Expr::PatternOffsetVar { index, .. }
            | Expr::PatternLength { index, .. }
            | Expr::PatternLengthVar { index, .. } => {
                if let Some(index) = index
                    && *index == child
                {
                    *index = replacement
                }
            }

            Expr::With(with) => {
                for (_, expr) in with.declarations.iter_mut() {
                    if *expr == child {
                        *expr = replacement
                    }
                }
                if with.body == child {
                    with.body = replacement
                }
            }

            Expr::FieldAccess(field_access) => {
                replace_in_slice(field_access.operands.as_mut_slice());
            }

            Expr::FuncCall(func_call) => {
                if let Some(expr) = &mut func_call.object
                    && *expr == child
                {
                    *expr = replacement
                }
                replace_in_slice(func_call.args.as_mut_slice());
            }

            Expr::OfExprTuple(of) => {
                replace_in_quantifier(&mut of.quantifier);
                replace_in_slice(of.items.as_mut_slice());
                replace_in_anchor(&mut of.anchor);
            }

            Expr::OfPatternSet(of) => {
                replace_in_quantifier(&mut of.quantifier);
                match &mut of.anchor {
                    OfAnchor::None => {}
                    OfAnchor::At { offset: expr, .. }
                    | OfAnchor::Within(expr) => {
                        if *expr == child {
                            *expr = replacement;
                        }
                    }
                    OfAnchor::In { range, .. } => replace_in_range(range),
                }
            }

            Expr::ForOf(for_of) => {
                replace_in_quantifier(&mut for_of.quantifier);
                if for_of.body == child {
                    for_of.body = replacement
                }
            }

            Expr::ForIn(for_in) => {
                replace_in_quantifier(&mut for_in.quantifier);
                match &mut for_in.iterable {
                    Iterable::Range(range) => replace_in_range(range),
                    Iterable::ExprTuple(exprs) => {
                        replace_in_slice(exprs.as_mut_slice())
                    }
                    Iterable::Expr(expr) => {
                        if *expr == child {
                            *expr = replacement;
                        }
                    }
                }
                if for_in.body == child {
                    for_in.body = replacement
                }
            }

            Expr::Lookup(lookup) => {
                if lookup.primary == child {
                    lookup.primary = replacement;
                }
                if lookup.index == child {
                    lookup.index = replacement;
                }
            }
        }
    }

    /// Returns the type of this expression.
    pub fn ty(&self) -> Type {
        match self {
            Expr::Const(type_value) => type_value.ty(),

            Expr::Defined { .. }
            | Expr::Not { .. }
            | Expr::And { .. }
            | Expr::Or { .. }
            | Expr::Eq { .. }
            | Expr::Ne { .. }
            | Expr::Ge { .. }
            | Expr::Gt { .. }
            | Expr::Le { .. }
            | Expr::Lt { .. }
            | Expr::Contains { .. }
            | Expr::IContains { .. }
            | Expr::StartsWith { .. }
            | Expr::IStartsWith { .. }
            | Expr::EndsWith { .. }
            | Expr::IEndsWith { .. }
            | Expr::IEquals { .. }
            | Expr::Matches { .. }
            | Expr::MatchesMany { .. }
            | Expr::EqMany { .. }
            | Expr::IEqualsMany { .. }
            | Expr::ContainsMany { .. }
            | Expr::IContainsMany { .. }
            | Expr::StartsWithMany { .. }
            | Expr::IStartsWithMany { .. }
            | Expr::EndsWithMany { .. }
            | Expr::IEndsWithMany { .. }
            | Expr::PatternMatch { .. }
            | Expr::PatternMatchVar { .. }
            | Expr::OfExprTuple(_)
            | Expr::OfPatternSet(_)
            | Expr::ForOf(_)
            | Expr::ForIn(_) => Type::Bool,

            Expr::Minus { is_float, .. } => {
                if *is_float {
                    Type::Float
                } else {
                    Type::Integer
                }
            }

            Expr::Add { is_float, .. }
            | Expr::Sub { is_float, .. }
            | Expr::Mul { is_float, .. }
            | Expr::Div { is_float, .. } => {
                if *is_float {
                    Type::Float
                } else {
                    Type::Integer
                }
            }

            Expr::Filesize
            | Expr::PatternCount { .. }
            | Expr::PatternCountVar { .. }
            | Expr::PatternOffset { .. }
            | Expr::PatternOffsetVar { .. }
            | Expr::PatternLength { .. }
            | Expr::PatternLengthVar { .. }
            | Expr::Mod { .. }
            | Expr::BitwiseNot { .. }
            | Expr::BitwiseAnd { .. }
            | Expr::BitwiseOr { .. }
            | Expr::BitwiseXor { .. }
            | Expr::Shl { .. }
            | Expr::Shr { .. } => Type::Integer,

            Expr::Symbol(symbol) => symbol.ty(),
            Expr::FieldAccess(field_access) => field_access.type_value.ty(),
            Expr::FuncCall(func_call) => func_call.signature.result.ty(),
            Expr::Lookup(lookup) => lookup.type_value.ty(),
            Expr::With(with) => with.type_value.ty(),
        }
    }

    pub fn type_value(&self) -> TypeValue {
        match self {
            Expr::Const(type_value) => type_value.clone(),

            Expr::Defined { .. }
            | Expr::Not { .. }
            | Expr::And { .. }
            | Expr::Or { .. }
            | Expr::Eq { .. }
            | Expr::Ne { .. }
            | Expr::Ge { .. }
            | Expr::Gt { .. }
            | Expr::Le { .. }
            | Expr::Lt { .. }
            | Expr::Contains { .. }
            | Expr::IContains { .. }
            | Expr::StartsWith { .. }
            | Expr::IStartsWith { .. }
            | Expr::EndsWith { .. }
            | Expr::IEndsWith { .. }
            | Expr::IEquals { .. }
            | Expr::Matches { .. }
            | Expr::MatchesMany { .. }
            | Expr::EqMany { .. }
            | Expr::IEqualsMany { .. }
            | Expr::ContainsMany { .. }
            | Expr::IContainsMany { .. }
            | Expr::StartsWithMany { .. }
            | Expr::IStartsWithMany { .. }
            | Expr::EndsWithMany { .. }
            | Expr::IEndsWithMany { .. }
            | Expr::PatternMatch { .. }
            | Expr::PatternMatchVar { .. }
            | Expr::OfExprTuple(_)
            | Expr::OfPatternSet(_)
            | Expr::ForOf(_)
            | Expr::ForIn(_) => TypeValue::unknown_bool(),

            Expr::Minus { is_float, .. } => {
                if *is_float {
                    TypeValue::unknown_float()
                } else {
                    TypeValue::unknown_signed_integer()
                }
            }

            Expr::Add { is_float, is_unsigned, .. }
            | Expr::Sub { is_float, is_unsigned, .. }
            | Expr::Mul { is_float, is_unsigned, .. }
            | Expr::Div { is_float, is_unsigned, .. } => {
                if *is_float {
                    TypeValue::unknown_float()
                } else if *is_unsigned {
                    TypeValue::unknown_unsigned_integer()
                } else {
                    TypeValue::unknown_signed_integer()
                }
            }

            Expr::Mod { is_unsigned, .. }
            | Expr::BitwiseNot { is_unsigned, .. }
            | Expr::BitwiseAnd { is_unsigned, .. }
            | Expr::BitwiseOr { is_unsigned, .. }
            | Expr::BitwiseXor { is_unsigned, .. }
            | Expr::Shl { is_unsigned, .. }
            | Expr::Shr { is_unsigned, .. } => {
                if *is_unsigned {
                    TypeValue::unknown_unsigned_integer()
                } else {
                    TypeValue::unknown_signed_integer()
                }
            }

            Expr::Filesize
            | Expr::PatternCount { .. }
            | Expr::PatternCountVar { .. }
            | Expr::PatternOffset { .. }
            | Expr::PatternOffsetVar { .. }
            | Expr::PatternLength { .. }
            | Expr::PatternLengthVar { .. } => {
                TypeValue::unknown_signed_integer()
            }

            Expr::Symbol(symbol) => symbol.type_value().clone(),
            Expr::FieldAccess(field_access) => field_access.type_value.clone(),
            Expr::FuncCall(func_call) => func_call.signature.result.clone(),
            Expr::Lookup(lookup) => lookup.type_value.clone(),
            Expr::With(with) => with.type_value.clone(),
        }
    }

    /// Panics if the expression is not [`Expr::Const`].
    pub fn as_const(&self) -> &TypeValue {
        if let Expr::Const(type_value) = self {
            type_value
        } else {
            panic!("called `as_const` on an Expr that is not Expr::Const")
        }
    }

    /// If the expression is a constant boolean, returns its value, if not
    /// returns [`None`]
    pub fn try_as_const_bool(&self) -> Option<bool> {
        if let TypeValue::Bool { value: Const(v) } = self.type_value() {
            Some(v)
        } else {
            None
        }
    }

    /// If the expression is a constant integer, returns its value, if not
    /// returns [`None`]
    ///
    /// Also returns [`None`] for unsigned constants that don't fit in an
    /// `i64`.
    pub fn try_as_const_integer(&self) -> Option<i64> {
        self.type_value()
            .try_as_const_i128()
            .and_then(|v| i64::try_from(v).ok())
    }
}
