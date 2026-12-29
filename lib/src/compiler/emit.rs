/*! This module emits the WASM code for conditions in YARA rules.

The entry point for this module is the [`emit_rule_condition`] function, which
emits the WASM a code for a single YARA rule. This function calls other
functions in the module which generate WASM code for specific kinds of
expressions or language constructs.
 */

use std::collections::VecDeque;
use std::mem::{self, size_of};
use std::ops::RangeInclusive;
use std::rc::Rc;

use bstr::ByteSlice;
use itertools::Itertools;
use rustc_hash::FxHashMap;
use walrus::ValType::{I32, I64};
use walrus::ir::ExtendedLoad::ZeroExtend;
use walrus::ir::{
    BinaryOp, InstrSeqId, InstrSeqType, LoadKind, MemArg, StoreKind, UnaryOp,
};
use walrus::{FunctionId, InstrSeqBuilder, ValType};

use crate::compiler::ir::{
    Expr, ExprId, ForIn, ForOf, IR, Iterable, MatchAnchor, OfAnchor,
    PatternIdx, Quantifier,
};
use crate::compiler::{
    FieldAccess, ForVars, LiteralId, OfExprTuple, OfPatternSet, PatternId,
    RegExpId, RuleId, RuleInfo, Var,
};
use crate::scanner::RuntimeObjectHandle;
use crate::string_pool::{BStringPool, StringPool};
use crate::symbols::Symbol;
use crate::types::Value::Const;
use crate::types::{Array, Map, Type, TypeValue};
use crate::utils::cast;
use crate::wasm;
use crate::wasm::builder::WasmModuleBuilder;
use crate::wasm::string::RuntimeString;
use crate::wasm::{
    LOOKUP_INDEXES_END, LOOKUP_INDEXES_START, MATCHING_RULES_BITMAP_BASE,
    VARS_STACK_START, WasmSymbols,
};

/// This macro emits the code for the left and right operands of some
/// operation, converting integer operands to float if the other operand
/// is a float.
macro_rules! emit_operands {
    ($ctx:ident, $ir:ident, $lhs:expr, $rhs:expr, $instr:ident) => {{
        let lhs = $lhs;
        let rhs = $rhs;

        emit_expr($ctx, $ir, lhs, $instr);

        let mut lhs_type = $ir.get(lhs).ty();
        let mut rhs_type = $ir.get(rhs).ty();

        // If the left operand is integer, but the right one is float,
        // convert the left operand to float.
        if lhs_type == Type::Integer && rhs_type == Type::Float {
            $instr.unop(int_to_float_op($ir, lhs));
            lhs_type = Type::Float;
        }

        // If the left operand is bool, promote it from i32 to i64.
        if lhs_type == Type::Bool {
            $instr.unop(UnaryOp::I64ExtendUI32);
        }

        emit_expr($ctx, $ir, rhs, $instr);

        // If the right operand is integer, but the left one is float,
        // convert the right operand to float.
        if lhs_type == Type::Float && rhs_type == Type::Integer {
            $instr.unop(int_to_float_op($ir, rhs));
            rhs_type = Type::Float;
        }

        // If the right operand is bool, promote it from i32 to i64.
        if rhs_type == Type::Bool {
            $instr.unop(UnaryOp::I64ExtendUI32);
        }

        (lhs_type, rhs_type)
    }};
}

macro_rules! emit_arithmetic_op {
    ($ctx:ident, $ir:ident, $operands:expr, $is_float:expr, $int_op:tt, $float_op:tt, $instr:ident) => {{
        let mut operands = $operands.iter();
        let first_operand = operands.next().unwrap();

        emit_expr($ctx, $ir, *first_operand, $instr);

        if $is_float && matches!($ir.get(*first_operand).ty(), Type::Integer) {
            $instr.unop(int_to_float_op($ir, *first_operand));
        }

        while let Some(operand) = operands.next() {
            emit_expr($ctx, $ir, *operand, $instr);
            if $is_float {
                if matches!($ir.get(*operand).ty(), Type::Integer) {
                    $instr.unop(int_to_float_op($ir, *operand));
                }
                $instr.binop(BinaryOp::$float_op);
            } else {
                $instr.binop(BinaryOp::$int_op);
            }
        }
    }};
}

/// Emits the code for a comparison operation.
macro_rules! emit_comparison_op {
    ($ctx:ident, $ir:ident, $lhs:expr, $rhs:expr, $int_op:tt, $float_op:tt, $str_op:expr, $instr:ident) => {{
        let lhs = $lhs;
        let rhs = $rhs;
        match emit_operands!($ctx, $ir, lhs, rhs, $instr) {
            (Type::Integer, Type::Integer)
            | (Type::Bool, Type::Integer)
            | (Type::Integer, Type::Bool) => {
                emit_int_comparison(
                    $ctx,
                    $ir,
                    lhs,
                    rhs,
                    BinaryOp::$int_op,
                    $instr,
                );
            }
            (Type::Bool, Type::Bool) => {
                $instr.binop(BinaryOp::$int_op);
            }
            (Type::Float, Type::Float) => {
                $instr.binop(BinaryOp::$float_op);
            }
            (Type::String, Type::String) => {
                $instr.call($ctx.function_id($str_op));
            }
            _ => unreachable!(),
        };
    }};
}

macro_rules! emit_shift_op {
    ($ctx:ident, $ir:ident, $lhs:expr, $rhs:expr, $int_op:tt, $instr:ident) => {{
        let lhs = $lhs;
        let rhs = $rhs;
        match emit_operands!($ctx, $ir, lhs, rhs, $instr) {
            (Type::Integer, Type::Integer) => {
                // When the left operand is >= 64, shift operations don't
                // behave in the same way in WebAssembly and YARA. In YARA,
                // 1 << 64 == 0, but in WebAssembly 1 << 64 == 1.
                // In general, X << Y behaves as X << (Y mod 64) in
                // WebAssembly, while in YARA the result is always 0 for
                // every Y >= 64. The sames applies for X >> Y.
                //
                // For that reason shift operations require some additional
                // code. The code for shift-left goes like this:
                //
                //  eval lhs
                //  eval rhs
                //  move rhs to tmp_b
                //  move lhs to tmp_a
                //  push rhs
                //  push 64
                //  is rhs less than 64?
                //  if true
                //     push lhs
                //     push rhs
                //  else
                //     push 0
                //
                $instr.local_tee($ctx.wasm_symbols.i64_tmp_b);
                $instr.binop(BinaryOp::$int_op);
                $instr.i64_const(0);
                $instr.local_get($ctx.wasm_symbols.i64_tmp_b);
                $instr.i64_const(64);
                // If the shift amount is unsigned, it must be compared as
                // unsigned, values >= 2^63 would be negative otherwise.
                if $ir.get(rhs).type_value().is_unsigned() {
                    $instr.binop(BinaryOp::I64LtU);
                } else {
                    $instr.binop(BinaryOp::I64LtS);
                }
                $instr.select(None)
            }
            _ => unreachable!(),
        };
    }};
}

macro_rules! emit_bitwise_op {
    ($ctx:ident, $ir:ident, $lhs:expr, $rhs:expr, $int_op:tt, $instr:ident) => {{
        match emit_operands!($ctx, $ir, $lhs, $rhs, $instr) {
            (Type::Integer, Type::Integer) => $instr.binop(BinaryOp::$int_op),
            _ => unreachable!(),
        };
    }};
}

/// Function that generates the `catch` block of exception handlers.
type Catch = dyn Fn(&mut EmitContext, &mut InstrSeqBuilder);

pub(crate) struct ExceptionHandler {
    /// ID of the block to jump out of when an exception occurs.
    block_id: InstrSeqId,
    /// Closure executed before jumping out of `block_id`.
    catch: Box<Catch>,
    /// True if `throw_undef` or `throw_undef_if_non_zero` was called for this
    /// handler.
    used: bool,
}

/// Structure that contains information used while emitting the code that
/// corresponds to the condition of a YARA rule.
pub(crate) struct EmitContext<'a> {
    /// Information about the rule whose condition is being emitted.
    pub current_rule: &'a RuleInfo,

    /// Table with all the symbols (functions, variables) used by WASM.
    pub wasm_symbols: &'a WasmSymbols,

    /// Map where keys are fully qualified and mangled function names, and
    /// values are the function's ID in the WASM module.
    pub wasm_exports: &'a FxHashMap<String, FunctionId>,

    /// Pool with regular expressions used in rule conditions.
    pub regexp_pool: &'a mut StringPool<RegExpId>,

    /// Sets of pattern IDs used by `within` expressions, they end up in
    /// [`crate::compiler::Rules`]. See [`emit_of_pattern_set_within`].
    pub pattern_sets: &'a mut Vec<Vec<PatternId>>,

    /// Pool with literal strings used in the rules.
    pub lit_pool: &'a mut BStringPool<LiteralId>,

    /// Stack of installed exception handlers for catching undefined values.
    pub exception_handler_stack: Vec<ExceptionHandler>,

    /// Variables currently in scope whose initializer may have thrown an
    /// undefined value exception.
    pub(crate) vars_with_undef: Vec<Var>,

    /// Controls whether [emit_lazy_call_to_search_for_patterns] needs to emit
    /// code or not.
    pub emit_search_for_pattern_stack: Vec<bool>,

    /// The lookup_list contains a sequence of field IDs that will be used
    /// in the next field lookup operation. Each field ID is accompanied by a
    /// boolean that is true if the field belongs to the root structure. Only
    /// the first item in the list can have this boolean set to true, because
    /// the remaining items are describing fields in nested structures. For
    /// instance, if `lookup_list` contains the pairs (3,true), (0,false),
    /// and (1,false), it means that lookup operation will search for field
    /// number 3 in the root structure, then field 0 in the previous one (which
    /// must be of type struct) and finally field 1 in the previous one (which
    /// must be also of type struct).
    ///
    /// See [`emit::emit_lookup_common`] for details.
    pub(crate) lookup_list: Vec<(i32, bool)>,
}

impl EmitContext<'_> {
    /// Given a function mangled name returns its id.
    ///
    /// # Panics
    ///
    /// If a no function with the given name exists.
    pub fn function_id(&self, fn_mangled_name: &str) -> FunctionId {
        *self.wasm_exports.get(fn_mangled_name).unwrap_or_else(|| {
            panic!("can't find function `{fn_mangled_name}`")
        })
    }

    /// Given the index of a pattern in the current rule, returns its
    /// [`PatternId`].
    ///
    /// The index of a pattern is the position of the pattern in the `strings`
    /// section of the rule.
    pub fn pattern_id(&self, index: PatternIdx) -> PatternId {
        self.current_rule.patterns[index.as_usize()].pattern_id
    }
}

/// Emits WASM code of a rule.
pub(crate) fn emit_rule_condition(
    ctx: &mut EmitContext,
    ir: &IR,
    rule_id: RuleId,
    condition: ExprId,
    builder: &mut WasmModuleBuilder,
) -> Result<(), wasm::builder::Error> {
    builder.emit_rule(rule_id, ctx.current_rule.is_global, |instr| {
        ctx.emit_search_for_pattern_stack.push(true);

        // Emit WASM code for the rule's condition.
        catch_undef(
            ctx,
            I32,
            instr,
            |ctx, instr| {
                emit_bool_expr(ctx, ir, condition, instr);
            },
            |_, instr| {
                instr.i32_const(0);
            },
        );

        ctx.emit_search_for_pattern_stack.pop();
        assert!(ctx.emit_search_for_pattern_stack.is_empty());
    })
}

/// Emits WASM code for `expr` into the instruction sequence `instr`.
fn emit_expr(
    ctx: &mut EmitContext,
    ir: &IR,
    expr: ExprId,
    instr: &mut InstrSeqBuilder,
) {
    match ir.get(expr) {
        Expr::Const(type_value) => match type_value {
            TypeValue::Int8(_)
            | TypeValue::Int16(_)
            | TypeValue::Int32(_)
            | TypeValue::Int64(_)
            | TypeValue::Uint8(_)
            | TypeValue::Uint16(_)
            | TypeValue::Uint32(_)
            | TypeValue::Uint64(_) => {
                instr.i64_const(type_value.as_integer());
            }
            TypeValue::Float { value: Const(value) } => {
                instr.f64_const(*value);
            }
            TypeValue::Bool { value: Const(value) } => {
                instr.i32_const((*value).into());
            }
            TypeValue::String { value: Const(value), .. } => {
                // Put the literal string in the pool, or get its ID if it was
                // already there.
                let literal_id = ctx.lit_pool.get_or_intern(value.as_bstr());

                instr
                    .i64_const(RuntimeString::Literal(literal_id).into_wasm());
            }
            TypeValue::Regexp(Some(regexp)) => {
                let re_id = ctx.regexp_pool.get_or_intern(regexp.as_str());

                instr.i32_const(re_id.into());
            }
            t => unreachable!("{:?}", t),
        },

        Expr::Filesize => {
            let tmp = ctx.wasm_symbols.i64_tmp_a;
            // Get the value of filesize from global variable.
            instr.global_get(ctx.wasm_symbols.filesize);
            // Make a copy in tmp, while leaving the value in the stack.
            instr.local_tee(tmp);
            // Compare filesize with 0.
            instr.i64_const(0);
            instr.binop(BinaryOp::I64LtS);
            // Is filesize < 0?
            instr.if_else(
                None,
                // If yes, filesize is undefined
                |then_| throw_undef(ctx, then_),
                |_| {},
            );
            // Otherwise return its value
            instr.local_get(tmp);
        }

        Expr::Symbol(symbol) => {
            match symbol.as_ref() {
                Symbol::Rule { rule_id, .. } => {
                    // Emit code that checks if a rule has matched, leaving
                    // zero or one at the top of the stack.
                    emit_check_for_rule_match(ctx, *rule_id, instr);
                }
                Symbol::Var { var, .. } => {
                    // The symbol represents a variable in WASM memory,
                    // emit code for loading its value into the stack.
                    if !matches!(var.ty(), Type::Func) {
                        load_var(ctx, instr, *var);
                    }
                }
                Symbol::Field { index, is_root, type_value, .. } => {
                    let index: i32 = (*index).try_into().unwrap();

                    match type_value {
                        TypeValue::Int8(_)
                        | TypeValue::Int16(_)
                        | TypeValue::Int32(_)
                        | TypeValue::Int64(_)
                        | TypeValue::Uint8(_)
                        | TypeValue::Uint16(_)
                        | TypeValue::Uint32(_)
                        | TypeValue::Uint64(_) => {
                            ctx.lookup_list.push((index, *is_root));
                            emit_lookup_integer(ctx, instr);
                            assert!(ctx.lookup_list.is_empty());
                        }
                        TypeValue::Float { .. } => {
                            ctx.lookup_list.push((index, *is_root));
                            emit_lookup_float(ctx, instr);
                            assert!(ctx.lookup_list.is_empty());
                        }
                        TypeValue::Bool { .. } => {
                            ctx.lookup_list.push((index, *is_root));
                            emit_lookup_bool(ctx, instr);
                            assert!(ctx.lookup_list.is_empty());
                        }
                        TypeValue::String { .. } => {
                            ctx.lookup_list.push((index, *is_root));
                            emit_lookup_string(ctx, instr);
                            assert!(ctx.lookup_list.is_empty());
                        }
                        TypeValue::Struct(_)
                        | TypeValue::Array(_)
                        | TypeValue::Map(_) => {
                            ctx.lookup_list.push((index, *is_root));
                            emit_lookup_object(ctx, instr);
                            assert!(ctx.lookup_list.is_empty());
                        }
                        TypeValue::Func(func) => {
                            // Take the first field in the lookup list and see
                            // if it belongs to the root structure. If that is
                            // the case, and this function is a method, we need
                            // to lookup the object and leave it in the stack
                            // as the first argument to the method.
                            //
                            // When the function is not a method we don't need
                            // to push any object into the stack. When the first
                            // field in the lookup list doesn't belong to the
                            // root structure, we know that the stack already
                            // contains the object.
                            if let Some((_, true)) = ctx.lookup_list.first()
                                && func.is_method()
                            {
                                emit_lookup_object(ctx, instr);
                            }
                            ctx.lookup_list.clear();
                        }
                        TypeValue::Regexp(_) => {
                            // The value of an identifier can't be a regular
                            // expression.
                            unreachable!();
                        }
                        TypeValue::Unknown => {
                            // This point should not be reached. The type of
                            // identifiers must be known during code emitting
                            // because they are resolved during the semantic
                            // check, and the AST is updated with type info.
                            unreachable!();
                        }
                    }
                }
                Symbol::Func(_) => {
                    unreachable!()
                }
            }
        }

        Expr::PatternMatch { .. } | Expr::PatternMatchVar { .. } => {
            emit_pattern_match(ctx, ir, expr, instr);
        }

        Expr::PatternCount { .. } | Expr::PatternCountVar { .. } => {
            emit_pattern_count(ctx, ir, expr, instr);
        }

        Expr::PatternOffset { .. } | Expr::PatternOffsetVar { .. } => {
            emit_pattern_offset(ctx, ir, expr, instr);
        }

        Expr::PatternLength { .. } | Expr::PatternLengthVar { .. } => {
            emit_pattern_length(ctx, ir, expr, instr);
        }

        Expr::FieldAccess(field_access) => {
            emit_field_access(ctx, ir, field_access, instr);
        }

        Expr::Defined { operand } => {
            emit_defined(ctx, ir, *operand, instr);
        }

        Expr::Not { operand } => {
            emit_not(ctx, ir, *operand, instr);
        }

        Expr::And { operands } => {
            emit_and(ctx, ir, operands.as_slice(), instr);
        }

        Expr::Or { operands } => {
            emit_or(ctx, ir, operands.as_slice(), instr);
        }

        Expr::Minus { operand, is_float } => {
            if *is_float {
                emit_expr(ctx, ir, *operand, instr);
                instr.unop(UnaryOp::F64Neg);
            } else {
                // WebAssembly does not have a i64.neg instruction, it
                // is implemented as i64.sub(0, x).
                instr.i64_const(0);
                emit_expr(ctx, ir, *operand, instr);
                instr.binop(BinaryOp::I64Sub);
            }
        }
        Expr::BitwiseNot { operand, .. } => {
            emit_expr(ctx, ir, *operand, instr);
            // WebAssembly does not have an instruction for bitwise not,
            // it is implemented as i64.xor(x, -1)
            instr.i64_const(-1);
            instr.binop(BinaryOp::I64Xor);
        }
        Expr::Add { operands, is_float, .. } => {
            emit_arithmetic_op!(
                ctx, ir, operands, *is_float, I64Add, F64Add, instr
            );
        }
        Expr::Sub { operands, is_float, .. } => {
            emit_arithmetic_op!(
                ctx, ir, operands, *is_float, I64Sub, F64Sub, instr
            );
        }
        Expr::Mul { operands, is_float, .. } => {
            emit_arithmetic_op!(
                ctx, ir, operands, *is_float, I64Mul, F64Mul, instr
            );
        }
        Expr::Div { operands, .. } => {
            emit_div(ctx, ir, operands.as_slice(), instr)
        }
        Expr::Mod { operands, .. } => {
            emit_mod(ctx, ir, operands.as_slice(), instr)
        }
        Expr::Shl { lhs, rhs, .. } => {
            emit_shift_op!(ctx, ir, *lhs, *rhs, I64Shl, instr);
        }
        Expr::Shr { lhs, rhs, is_unsigned: false } => {
            emit_shift_op!(ctx, ir, *lhs, *rhs, I64ShrS, instr);
        }
        Expr::Shr { lhs, rhs, is_unsigned: true } => {
            emit_shift_op!(ctx, ir, *lhs, *rhs, I64ShrU, instr);
        }
        Expr::BitwiseAnd { lhs, rhs, .. } => {
            emit_bitwise_op!(ctx, ir, *lhs, *rhs, I64And, instr);
        }
        Expr::BitwiseOr { lhs, rhs, .. } => {
            emit_bitwise_op!(ctx, ir, *lhs, *rhs, I64Or, instr);
        }
        Expr::BitwiseXor { lhs, rhs, .. } => {
            emit_bitwise_op!(ctx, ir, *lhs, *rhs, I64Xor, instr);
        }
        Expr::Eq { lhs, rhs } => {
            emit_comparison_op!(
                ctx,
                ir,
                *lhs,
                *rhs,
                I64Eq,
                F64Eq,
                wasm::export__str_eq.mangled_name,
                instr
            );
        }
        Expr::Ne { lhs, rhs } => {
            emit_comparison_op!(
                ctx,
                ir,
                *lhs,
                *rhs,
                I64Ne,
                F64Ne,
                wasm::export__str_ne.mangled_name,
                instr
            );
        }
        Expr::Lt { lhs, rhs } => {
            emit_comparison_op!(
                ctx,
                ir,
                *lhs,
                *rhs,
                I64LtS,
                F64Lt,
                wasm::export__str_lt.mangled_name,
                instr
            );
        }
        Expr::Gt { lhs, rhs } => {
            emit_comparison_op!(
                ctx,
                ir,
                *lhs,
                *rhs,
                I64GtS,
                F64Gt,
                wasm::export__str_gt.mangled_name,
                instr
            );
        }
        Expr::Le { lhs, rhs } => {
            emit_comparison_op!(
                ctx,
                ir,
                *lhs,
                *rhs,
                I64LeS,
                F64Le,
                wasm::export__str_le.mangled_name,
                instr
            );
        }
        Expr::Ge { lhs, rhs } => {
            emit_comparison_op!(
                ctx,
                ir,
                *lhs,
                *rhs,
                I64GeS,
                F64Ge,
                wasm::export__str_ge.mangled_name,
                instr
            );
        }
        Expr::Contains { lhs, rhs } => {
            emit_operands!(ctx, ir, *lhs, *rhs, instr);
            instr.call(
                ctx.function_id(wasm::export__str_contains.mangled_name),
            );
        }
        Expr::IContains { lhs, rhs } => {
            emit_operands!(ctx, ir, *lhs, *rhs, instr);
            instr.call(
                ctx.function_id(wasm::export__str_icontains.mangled_name),
            );
        }
        Expr::StartsWith { lhs, rhs } => {
            emit_operands!(ctx, ir, *lhs, *rhs, instr);
            instr.call(
                ctx.function_id(wasm::export__str_startswith.mangled_name),
            );
        }
        Expr::IStartsWith { lhs, rhs } => {
            emit_operands!(ctx, ir, *lhs, *rhs, instr);
            instr.call(
                ctx.function_id(wasm::export__str_istartswith.mangled_name),
            );
        }
        Expr::EndsWith { lhs, rhs } => {
            emit_operands!(ctx, ir, *lhs, *rhs, instr);
            instr.call(
                ctx.function_id(wasm::export__str_endswith.mangled_name),
            );
        }
        Expr::IEndsWith { lhs, rhs } => {
            emit_operands!(ctx, ir, *lhs, *rhs, instr);
            instr.call(
                ctx.function_id(wasm::export__str_iendswith.mangled_name),
            );
        }
        Expr::IEquals { lhs, rhs } => {
            emit_operands!(ctx, ir, *lhs, *rhs, instr);
            instr
                .call(ctx.function_id(wasm::export__str_iequals.mangled_name));
        }

        Expr::Matches { lhs, rhs } => {
            emit_operands!(ctx, ir, *lhs, *rhs, instr);
            instr
                .call(ctx.function_id(wasm::export__str_matches.mangled_name));
        }

        Expr::MatchesMany { lhs, regexp_set } => {
            emit_expr(ctx, ir, *lhs, instr);
            instr.i32_const((*regexp_set).into());
            instr.call(ctx.function_id(
                wasm::export__str_matches_regex_set.mangled_name,
            ));
        }
        Expr::EqMany { lhs, literal_set } => {
            emit_expr(ctx, ir, *lhs, instr);
            instr.i32_const((*literal_set).into());
            instr
                .call(ctx.function_id(wasm::export__str_eq_many.mangled_name));
        }
        Expr::IEqualsMany { lhs, literal_set } => {
            emit_expr(ctx, ir, *lhs, instr);
            instr.i32_const((*literal_set).into());
            instr.call(
                ctx.function_id(wasm::export__str_iequals_many.mangled_name),
            );
        }
        Expr::ContainsMany { lhs, literal_set } => {
            emit_expr(ctx, ir, *lhs, instr);
            instr.i32_const((*literal_set).into());
            instr.call(
                ctx.function_id(wasm::export__str_contains_many.mangled_name),
            );
        }
        Expr::IContainsMany { lhs, literal_set } => {
            emit_expr(ctx, ir, *lhs, instr);
            instr.i32_const((*literal_set).into());
            instr.call(
                ctx.function_id(wasm::export__str_icontains_many.mangled_name),
            );
        }
        Expr::StartsWithMany { lhs, literal_set } => {
            emit_expr(ctx, ir, *lhs, instr);
            instr.i32_const((*literal_set).into());
            instr.call(
                ctx.function_id(
                    wasm::export__str_startswith_many.mangled_name,
                ),
            );
        }
        Expr::IStartsWithMany { lhs, literal_set } => {
            emit_expr(ctx, ir, *lhs, instr);
            instr.i32_const((*literal_set).into());
            instr.call(
                ctx.function_id(
                    wasm::export__str_istartswith_many.mangled_name,
                ),
            );
        }
        Expr::EndsWithMany { lhs, literal_set } => {
            emit_expr(ctx, ir, *lhs, instr);
            instr.i32_const((*literal_set).into());
            instr.call(
                ctx.function_id(wasm::export__str_endswith_many.mangled_name),
            );
        }
        Expr::IEndsWithMany { lhs, literal_set } => {
            emit_expr(ctx, ir, *lhs, instr);
            instr.i32_const((*literal_set).into());
            instr.call(
                ctx.function_id(wasm::export__str_iendswith_many.mangled_name),
            );
        }

        Expr::Lookup(lookup) => {
            // Emit code for the primary expression (array or map) that is
            // being indexed.
            emit_expr(ctx, ir, lookup.primary, instr);
            // Emit the code for the index expression, which leaves the
            // index in the stack.
            emit_expr(ctx, ir, lookup.index, instr);
            // Emit a call instruction to the corresponding function, which
            // depends on the type of the primary expression (array or map)
            // and the type of the index expression.
            match ir.get(lookup.primary).type_value() {
                TypeValue::Array(array) => {
                    emit_array_indexing(ctx, instr, &array);
                }
                TypeValue::Map(map) => {
                    emit_map_lookup(ctx, instr, map);
                }
                _ => unreachable!(),
            };
        }

        Expr::OfPatternSet(of_pattern_set) => {
            emit_of_pattern_set(ctx, ir, of_pattern_set, instr);
        }

        Expr::OfExprTuple(of_expr_tuple) => {
            emit_of_expr_tuple(ctx, ir, of_expr_tuple, instr)
        }

        Expr::ForOf(for_of) => {
            emit_for_of_pattern_set(ctx, ir, for_of, instr);
        }

        Expr::ForIn(for_in) => match &for_in.iterable {
            Iterable::Range(_) => {
                emit_for_in_range(ctx, ir, for_in, instr);
            }
            Iterable::ExprTuple(_) => {
                emit_for_in_expr_tuple(ctx, ir, for_in, instr);
            }
            Iterable::Expr(_) => {
                emit_for_in_expr(ctx, ir, for_in, instr);
            }
        },

        Expr::FuncCall(func_call) => {
            // If this is method call, the target object (self or this in some
            // programming languages) is the first argument.
            if let Some(obj) = func_call.object {
                emit_expr(ctx, ir, obj, instr);
            }

            for expr in func_call.args.iter() {
                emit_expr(ctx, ir, *expr, instr);
            }

            if func_call.signature().result_may_be_undef() {
                emit_call_and_handle_undef(
                    ctx,
                    instr,
                    ctx.function_id(func_call.mangled_name()),
                );
            } else {
                instr.call(ctx.function_id(func_call.mangled_name()));
            }
        }

        Expr::With(with) => {
            emit_with(ctx, ir, with.declarations.as_slice(), with.body, instr);
        }
    }
}

/// Emits the code for `defined` operations.
fn emit_defined(
    ctx: &mut EmitContext,
    ir: &IR,
    operand: ExprId,
    instr: &mut InstrSeqBuilder,
) {
    // The `defined` expression is emitted as:
    //
    //   try {
    //     evaluate_operand()
    //     true
    //   } catch undefined {
    //     false
    //   }
    //
    catch_undef(
        ctx,
        I32,
        instr,
        |ctx, instr| {
            emit_bool_expr(ctx, ir, operand, instr);
            // Drop the operand's value as we are not interested in the
            // value, we are interested only in whether it's defined or
            // not.
            instr.drop();
            // Push a 1 in the stack indicating that the operand is
            // defined. This point is not reached if the operand calls
            // `throw_undef`.
            instr.i32_const(1);
        },
        |_, instr| {
            instr.i32_const(0);
        },
    );
}

/// Emits the code for `not` operations.
fn emit_not(
    ctx: &mut EmitContext,
    ir: &IR,
    operand: ExprId,
    instr: &mut InstrSeqBuilder,
) {
    emit_bool_expr(ctx, ir, operand, instr);
    instr.unop(UnaryOp::I32Eqz);
}

/// Emits the code for `and` operations.
fn emit_and(
    ctx: &mut EmitContext,
    ir: &IR,
    operands: &[ExprId],
    instr: &mut InstrSeqBuilder,
) {
    if operands.len() == 1 {
        catch_undef(
            ctx,
            I32,
            instr,
            |ctx, instr| {
                emit_bool_expr(ctx, ir, operands[0], instr);
            },
            |_, instr| {
                instr.i32_const(0);
            },
        );
        return;
    }

    // The `and` expression is emitted as:
    //
    // block $and_end (result i32) {
    //   try {
    //     result = first_operand()
    //     if !result {
    //       exit from try
    //     }
    //     result = second_operand()
    //     if !result {
    //       exit from try
    //     }
    //     ...
    //     push last_operand()
    //     br $and_end
    //   } catch undefined {
    //   }
    //   push false
    // }
    instr.block(
        I32, // the block returns a bool
        |block| {
            let and_end = block.id();
            catch_undef(
                ctx,
                None,
                block,
                |ctx, instr| {
                    for (position, operand) in operands.iter().with_position()
                    {
                        emit_bool_expr(ctx, ir, *operand, instr);
                        // For all operands except the last one, check the result
                        // and exit early from the block if it is false.
                        if !position.is_last {
                            instr.unop(UnaryOp::I32Eqz);
                            throw_undef_if_non_zero(ctx, instr);
                        }
                    }
                    instr.br(and_end);
                },
                |_, _| {},
            );
            block.i32_const(0); // push false
        },
    );
}

/// Emits the code for `or` operations.
fn emit_or(
    ctx: &mut EmitContext,
    ir: &IR,
    operands: &[ExprId],
    instr: &mut InstrSeqBuilder,
) {
    if operands.len() == 1 {
        catch_undef(
            ctx,
            I32,
            instr,
            |ctx, instr| {
                emit_bool_expr(ctx, ir, operands[0], instr);
            },
            |_, instr| {
                instr.i32_const(0);
            },
        );
        return;
    }

    // The `or` expression is emitted as:
    //
    // block $or_end (result i32) {
    //   block $or_true {
    //     try {
    //       if first_operand() {
    //         br $or_true
    //       }
    //     } catch undefined {}
    //     try {
    //       if second_operand() {
    //         br $or_true
    //       }
    //     } catch undefined {}
    //     ...
    //     push false
    //     br $or_end
    //   }
    //   push true
    // }
    instr.block(
        I32, // the block returns a bool
        |block| {
            let or_end = block.id();
            block.block(None, |or_true_block| {
                let or_true = or_true_block.id();
                let mut emit_operand = |ctx: &mut EmitContext, operand| {
                    catch_undef(
                        ctx,
                        None,
                        or_true_block,
                        |ctx, instr| {
                            emit_bool_expr(ctx, ir, operand, instr);
                            instr.br_if(or_true);
                        },
                        |_, _| {},
                    );
                };

                // The first operand is always executed; the remaining ones may
                // be skipped if an earlier operand evaluates to true.
                if let Some((first, rest)) = operands.split_first() {
                    emit_operand(ctx, *first);
                    emit_conditional(ctx, |ctx| {
                        for operand in rest {
                            emit_operand(ctx, *operand);
                        }
                    });
                }

                or_true_block.i32_const(0);
                or_true_block.br(or_end);
            });
            block.i32_const(1);
        },
    );
}

/// Returns the instruction that converts the integer produced by `expr`
/// to float, taking into account the signedness of the integer.
fn int_to_float_op(ir: &IR, expr: ExprId) -> UnaryOp {
    if ir.get(expr).type_value().is_unsigned() {
        UnaryOp::F64ConvertUI64
    } else {
        UnaryOp::F64ConvertSI64
    }
}

/// Emits the code that compares the integers (or booleans) produced by `lhs`
/// and `rhs`.
///
/// Both operands must be at the top of the stack, the left operand first.
fn emit_int_comparison(
    ctx: &mut EmitContext,
    ir: &IR,
    lhs: ExprId,
    rhs: ExprId,
    signed_op: BinaryOp,
    instr: &mut InstrSeqBuilder,
) {
    let lhs = ir.get(lhs).type_value();
    let rhs = ir.get(rhs).type_value();

    let (unsigned_op, result_if_negative) = match signed_op {
        BinaryOp::I64Eq => (BinaryOp::I64Eq, false),
        BinaryOp::I64Ne => (BinaryOp::I64Ne, true),
        BinaryOp::I64LtS => (BinaryOp::I64LtU, !lhs.is_unsigned()),
        BinaryOp::I64LeS => (BinaryOp::I64LeU, !lhs.is_unsigned()),
        BinaryOp::I64GtS => (BinaryOp::I64GtU, !rhs.is_unsigned()),
        BinaryOp::I64GeS => (BinaryOp::I64GeU, !rhs.is_unsigned()),
        _ => unreachable!(),
    };

    // Booleans and non-negative integers can be compared with both signed
    // and unsigned integers.
    let non_negative = |tv: &TypeValue| {
        matches!(tv, TypeValue::Bool { .. }) || tv.is_non_negative()
    };

    match (lhs.is_unsigned(), rhs.is_unsigned()) {
        (false, false) => {
            instr.binop(signed_op);
        }
        (true, true) => {
            instr.binop(unsigned_op);
        }
        (true, false) if non_negative(&rhs) => {
            instr.binop(unsigned_op);
        }
        (false, true) if non_negative(&lhs) => {
            instr.binop(unsigned_op);
        }
        // One operand is signed (and may be negative at runtime) and the
        // other one is unsigned. If the signed operand is negative, the
        // comparison result is known without comparing the bit patterns,
        // because any negative integer is smaller than any unsigned integer.
        (false, true) | (true, false) => {
            let signed_is_lhs = !lhs.is_unsigned();
            let lhs_tmp = ctx.wasm_symbols.i64_tmp_a;
            let rhs_tmp = ctx.wasm_symbols.i64_tmp_b;

            instr.local_set(rhs_tmp);
            instr.local_tee(lhs_tmp);
            instr.local_get(rhs_tmp);
            instr.binop(unsigned_op);

            instr.local_get(if signed_is_lhs { lhs_tmp } else { rhs_tmp });
            instr.i64_const(0);
            if result_if_negative {
                instr.binop(BinaryOp::I64LtS);
                instr.binop(BinaryOp::I32Or);
            } else {
                instr.binop(BinaryOp::I64GeS);
                instr.binop(BinaryOp::I32And);
            }
        }
    }
}

/// Emits the code for `div` operations.
fn emit_div(
    ctx: &mut EmitContext,
    ir: &IR,
    operands: &[ExprId],
    instr: &mut InstrSeqBuilder,
) {
    let first_operand = operands.first().unwrap();
    let mut is_float = matches!(ir.get(*first_operand).ty(), Type::Float);

    emit_expr(ctx, ir, *first_operand, instr);

    for (i, operand) in operands.iter().enumerate().skip(1) {
        let operand_ty = ir.get(*operand).ty();

        // The previous operand is not float but this one is float,
        // we must convert the previous operand to float. The previous
        // operand is the result of dividing all the operands before
        // this one.
        if !is_float && matches!(operand_ty, Type::Float) {
            if ir.is_unsigned_result(&operands[..i]) {
                instr.unop(UnaryOp::F64ConvertUI64);
            } else {
                instr.unop(UnaryOp::F64ConvertSI64);
            }
            is_float = true;
        }

        emit_expr(ctx, ir, *operand, instr);

        if is_float && matches!(operand_ty, Type::Integer) {
            instr.unop(int_to_float_op(ir, *operand));
        }

        if is_float {
            instr.binop(BinaryOp::F64Div);
        } else if ir.is_unsigned_result(&operands[..=i]) {
            // In integer division make sure that the divisor is not
            // zero, if that's the case the result is undefined.
            throw_undef_if_zero(ctx, instr);
            instr.binop(BinaryOp::I64DivU);
        } else {
            let lhs = ctx.wasm_symbols.i64_tmp_a;
            let rhs = ctx.wasm_symbols.i64_tmp_b;

            instr.local_set(rhs);
            instr.local_set(lhs);

            // In signed integer division the result is undefined if the
            // divisor is zero, or if the dividend is i64::MIN and the
            // divisor is -1 (which overflows i64 and traps in WASM).
            instr.local_get(rhs);
            instr.unop(UnaryOp::I64Eqz);

            instr.local_get(lhs);
            instr.i64_const(i64::MIN);
            instr.binop(BinaryOp::I64Eq);

            instr.local_get(rhs);
            instr.i64_const(-1);
            instr.binop(BinaryOp::I64Eq);

            instr.binop(BinaryOp::I32And);
            instr.binop(BinaryOp::I32Or);

            instr.if_else(
                None,
                |then_| {
                    throw_undef(ctx, then_);
                },
                |_| {},
            );

            instr.local_get(lhs);
            instr.local_get(rhs);
            instr.binop(BinaryOp::I64DivS);
        }
    }
}

/// Emits the code for `mod` operations.
fn emit_mod(
    ctx: &mut EmitContext,
    ir: &IR,
    operands: &[ExprId],
    instr: &mut InstrSeqBuilder,
) {
    let first_operand = operands.first().unwrap();

    emit_expr(ctx, ir, *first_operand, instr);

    for (i, operand) in operands.iter().enumerate().skip(1) {
        emit_expr(ctx, ir, *operand, instr);
        throw_undef_if_zero(ctx, instr);
        if ir.is_unsigned_result(&operands[..=i]) {
            instr.binop(BinaryOp::I64RemU);
        } else {
            instr.binop(BinaryOp::I64RemS);
        }
    }
}

fn emit_field_access(
    ctx: &mut EmitContext,
    ir: &IR,
    field_access: &FieldAccess,
    instr: &mut InstrSeqBuilder,
) {
    // Iterate over the operands, excluding the last one. While the operands
    // are field identifiers they are simply added to `lookup_list`, and
    // during the last call to `emit_expr` a single field lookup operation
    // will be emitted, encompassing all the lookups in a single call to
    // Rust code.
    for operand in field_access.operands.iter().dropping_back(1) {
        if let Expr::Symbol(symbol) = ir.get(*operand)
            && let Symbol::Field { index, is_root, .. } = symbol.as_ref()
        {
            ctx.lookup_list.push((*index as i32, *is_root));
            continue;
        }
        emit_expr(ctx, ir, *operand, instr);
    }

    emit_expr(ctx, ir, *field_access.operands.last().unwrap(), instr);
}

/// Emits code that ensures the pattern search phase is executed if it hasn't
/// been performed yet, invoking `search_for_patterns` when necessary.
///
/// The `search_for_patterns` function is invoked lazily during the evaluation
/// of rule conditions. When a pattern identifier (e.g., `$a`) is first used
/// in a condition, `search_for_patterns` is called, and the global variable
/// `pattern_search_done` is set to `true`. This prevents redundant calls to
/// `search_for_patterns` during subsequent evaluations.
///
/// The WASM code that checks `pattern_search_done` and triggers
/// `search_for_patterns` does not need to be emitted for every pattern
/// identifier in a condition. For example, consider the following condition:
///
/// ```text
/// $a and $b and $c
/// ```
///
/// When `$a` is encountered, the emitted code includes the check and the call
/// to `search_for_patterns`. However, for `$b` and `$c`, this code is no longer
/// needed because evaluating `$a` will already ensure the search is performed
/// if required.
///
/// A single boolean flag to track whether the call has been emitted is not
/// sufficient due to short-circuit evaluation semantics. For example:
///
/// ```text
/// (my_bool and $a) and $b
/// ```
///
/// In this case, `$a` appears first during code emission, so the call to
/// `search_for_patterns` must be emitted there. However, `$b` may still require
/// the same code because `$a` might be skipped entirely at runtime if
/// `my_bool` evaluates to `false`. Thus, we cannot rely solely on a single
/// emitted flag.
///
/// To handle this, a stack of boolean values is maintained. The top of the
/// stack indicates whether it is necessary to emit the call to
/// `search_for_patterns`. Once the call is emitted, the top value is set to
/// `false`. Whenever code that may not be executed at runtime is emitted —
/// such as the remaining operands of a short-circuiting `OR`, the body of a
/// loop that can have zero iterations, the branches of a switch, or the body
/// of a `catch_undef` that can exit early — the current top value is pushed
/// onto the stack and popped afterward. For example:
///
/// ```text
/// (for any s in pe.sections : ($a)) or $b
/// ```
///
/// If `pe.sections` is empty `$a` is never evaluated, and `$b` is the one that
/// must trigger the search. See [`emit_conditional`] and [`catch_undef`].
fn emit_lazy_call_to_search_for_patterns(
    ctx: &mut EmitContext,
    instr: &mut InstrSeqBuilder,
) {
    if *ctx.emit_search_for_pattern_stack.last().unwrap() {
        instr.global_get(ctx.wasm_symbols.pattern_search_done);
        instr.unop(UnaryOp::I32Eqz);
        instr.if_else(
            None,
            |then_| {
                then_
                    // Call `search_for_patterns`. This function will set
                    // `pattern_search_done` to true before exiting.
                    .call(ctx.function_id(
                        wasm::export__search_for_patterns.mangled_name,
                    ));
            },
            |_| {},
        );
        let top = ctx.emit_search_for_pattern_stack.last_mut().unwrap();
        *top = false;
    }
}

/// Emits code that may not be executed at runtime.
///
/// Calls to `search_for_patterns` emitted by `f` are not taken into account by
/// the code that comes after, because they are not guaranteed to be executed.
fn emit_conditional<R>(
    ctx: &mut EmitContext,
    f: impl FnOnce(&mut EmitContext) -> R,
) -> R {
    let top = *ctx.emit_search_for_pattern_stack.last().unwrap();
    ctx.emit_search_for_pattern_stack.push(top);
    let result = f(ctx);
    ctx.emit_search_for_pattern_stack.pop();
    result
}

fn emit_pattern_match(
    ctx: &mut EmitContext,
    ir: &IR,
    expr: ExprId,
    instr: &mut InstrSeqBuilder,
) {
    emit_lazy_call_to_search_for_patterns(ctx, instr);

    let anchor = match ir.get(expr) {
        // When the pattern ID is known, simply push the ID into the stack.
        Expr::PatternMatch { pattern, anchor } => {
            instr.i32_const(ctx.pattern_id(*pattern).into());
            anchor
        }
        // When the pattern ID is not known, the ID is taken from a variable.
        Expr::PatternMatchVar { symbol, anchor } => {
            if let Symbol::Var { var, .. } = symbol.as_ref() {
                load_var(ctx, instr, *var);
                // load_var returns an I64, convert it to I32 because
                // PatternId is an I32.
                instr.unop(UnaryOp::I32WrapI64);
            } else {
                unreachable!()
            }
            anchor
        }
        _ => unreachable!(),
    };

    // At this point the pattern ID is already in the stack, emit the code that
    // checks if there's a match.
    match anchor {
        MatchAnchor::None => {
            instr.call(ctx.wasm_symbols.check_for_pattern_match);
        }
        MatchAnchor::At(offset) => {
            emit_expr(ctx, ir, *offset, instr);
            instr.call(
                ctx.function_id(wasm::export__is_pat_match_at.mangled_name),
            );
        }
        MatchAnchor::In(range) => {
            emit_expr(ctx, ir, range.lower_bound, instr);
            emit_expr(ctx, ir, range.upper_bound, instr);
            instr.call(
                ctx.function_id(wasm::export__is_pat_match_in.mangled_name),
            );
        }
        // The parser accepts `within` only in `of` expressions.
        MatchAnchor::Within(_) => {
            unreachable!("`within` anchor in a single pattern match")
        }
    }
}

/// Emits the code that returns the number of matches for a pattern.
fn emit_pattern_count(
    ctx: &mut EmitContext,
    ir: &IR,
    expr: ExprId,
    instr: &mut InstrSeqBuilder,
) {
    emit_lazy_call_to_search_for_patterns(ctx, instr);

    let range = match ir.get(expr) {
        // Cases where the pattern ID is known, simply push the ID into the
        // stack.
        Expr::PatternCount { pattern, range } => {
            instr.i32_const(ctx.pattern_id(*pattern).into());
            range
        }
        Expr::PatternCountVar { symbol, range } => {
            match symbol.as_ref() {
                Symbol::Var { var, .. } => {
                    load_var(ctx, instr, *var);
                    // load_var returns an I64, convert it to I32.
                    instr.unop(UnaryOp::I32WrapI64);
                }
                _ => unreachable!(),
            }
            range
        }
        _ => unreachable!(),
    };

    match range {
        Some(range) => {
            emit_expr(ctx, ir, range.lower_bound, instr);
            emit_expr(ctx, ir, range.upper_bound, instr);
            instr.call(
                ctx.function_id(wasm::export__pat_matches_in.mangled_name),
            );
        }
        None => {
            instr
                .call(ctx.function_id(wasm::export__pat_matches.mangled_name));
        }
    }
}

/// Emits the code that returns the offset of matches for a pattern.
fn emit_pattern_offset(
    ctx: &mut EmitContext,
    ir: &IR,
    expr: ExprId,
    instr: &mut InstrSeqBuilder,
) {
    emit_lazy_call_to_search_for_patterns(ctx, instr);

    let index = match ir.get(expr) {
        // Cases where the pattern ID is known, simply push the ID into the
        // stack.
        Expr::PatternOffset { pattern, index } => {
            instr.i32_const(ctx.pattern_id(*pattern).into());
            index
        }
        Expr::PatternOffsetVar { symbol, index } => {
            match symbol.as_ref() {
                Symbol::Var { var, .. } => {
                    load_var(ctx, instr, *var);
                    // load_var returns an I64, convert it to I32.
                    instr.unop(UnaryOp::I32WrapI64);
                }
                _ => unreachable!(),
            }
            index
        }
        _ => unreachable!(),
    };

    match index {
        // The index was specified, like in `@a[2]`
        Some(index) => {
            emit_expr(ctx, ir, *index, instr);
        }
        // The index was not specified, like in `!a`, which is
        // equivalent to `@a[1]`.
        None => {
            instr.i64_const(1);
        }
    }

    emit_call_and_handle_undef(
        ctx,
        instr,
        ctx.function_id(wasm::export__pat_offset.mangled_name),
    )
}

/// Emits the code that returns the length of matches for a pattern.
fn emit_pattern_length(
    ctx: &mut EmitContext,
    ir: &IR,
    expr: ExprId,
    instr: &mut InstrSeqBuilder,
) {
    emit_lazy_call_to_search_for_patterns(ctx, instr);

    let index = match ir.get(expr) {
        // Cases where the pattern ID is known, simply push the ID into the
        // stack.
        Expr::PatternLength { pattern, index } => {
            instr.i32_const(ctx.pattern_id(*pattern).into());
            index
        }
        Expr::PatternLengthVar { symbol, index } => {
            match symbol.as_ref() {
                Symbol::Var { var, .. } => {
                    load_var(ctx, instr, *var);
                    // load_var returns an I64, convert it to I32.
                    instr.unop(UnaryOp::I32WrapI64);
                }
                _ => unreachable!(),
            }
            index
        }
        _ => unreachable!(),
    };

    match index {
        // The index was specified, like in `!a[2]`
        Some(index) => {
            emit_expr(ctx, ir, *index, instr);
        }
        // The index was not specified, like in `!a`, which is
        // equivalent to `!a[1]`.
        None => {
            instr.i64_const(1);
        }
    }

    emit_call_and_handle_undef(
        ctx,
        instr,
        ctx.function_id(wasm::export__pat_length.mangled_name),
    )
}

/// Emits the code that checks if rule has matched.
///
/// The emitted code leaves 0 or 1 at the top of the stack.
fn emit_check_for_rule_match(
    ctx: &mut EmitContext,
    rule_id: RuleId,
    instr: &mut InstrSeqBuilder,
) {
    // Starting at MATCHING_RULES_BITMAP_BASE there's a
    // bitmap where the N-th bit corresponds to the rule
    // with RuleId = N. If the bit is 1 the rule matched.
    //
    // Notice that the bits in a byte are numbered starting
    // from the least significant bit (LSB). So, the bit
    // corresponding to RuleId = 0, is the LSB of the byte
    // at MATCHING_RULES_BITMAP_BASE.
    //
    // The first thing is loading the byte where the bit
    // resides.
    instr.i32_const(rule_id.0 / 8);
    instr.load(
        ctx.wasm_symbols.main_memory,
        LoadKind::I32_8 { kind: ZeroExtend },
        MemArg {
            align: size_of::<i8>() as u32,
            offset: MATCHING_RULES_BITMAP_BASE as u64,
        },
    );

    // Compute byte & (1 << (rule_id % 8)), which clears all
    // bits except the one we are interested in.
    instr.i32_const(1 << (rule_id.0 % 8));
    instr.binop(BinaryOp::I32And);
    // Now shift the byte to the right, leaving the
    // interesting bit as the LSB. So the result is either
    // 1 or 0.
    instr.i32_const(rule_id.0 % 8);
    instr.binop(BinaryOp::I32ShrU);
}

/// Emits the code that gets an array item by index.
///
/// This function must be called right after emitting the code that leaves the
/// index in the stack. The code emitted by this function assumes that the top
/// of the stack is an i64 with the index.
fn emit_array_indexing(
    ctx: &mut EmitContext,
    instr: &mut InstrSeqBuilder,
    array: &Rc<Array>,
) {
    let func = match array.as_ref() {
        Array::Integers(_) => &wasm::export__array_indexing_integer,
        Array::Floats(_) => &wasm::export__array_indexing_float,
        Array::Bools(_) => &wasm::export__array_indexing_bool,
        Array::Strings(_) => &wasm::export__array_indexing_string,
        Array::Structs(_) => &wasm::export__array_indexing_struct,
    };

    emit_call_and_handle_undef(ctx, instr, ctx.function_id(func.mangled_name));
}

/// Emits the code that performs map lookup by index.
///
/// This function must be called right after emitting the code that leaves the
/// index in the stack. The code emitted by this function assumes that the top
/// of the stack is an i64 with the index.
///
/// The `dst_var` argument only has effect when the map values are structs.
/// If this argument is not `None`, it indicates the host-side variable where
/// the resulting structure will be stored.
///
/// # Panics
///
/// If the `dst_var` argument is not `None` for maps that don't contain structs.
fn emit_map_lookup_by_index(
    ctx: &mut EmitContext,
    instr: &mut InstrSeqBuilder,
    map: &Rc<Map>,
) {
    let func = match map.as_ref() {
        Map::IntegerKeys { deputy, .. } => {
            match deputy.as_ref().unwrap().ty() {
                Type::Integer => {
                    wasm::export__map_lookup_by_index_integer_integer
                        .mangled_name
                }
                Type::String => {
                    wasm::export__map_lookup_by_index_integer_string
                        .mangled_name
                }
                Type::Float => {
                    wasm::export__map_lookup_by_index_integer_float
                        .mangled_name
                }
                Type::Bool => {
                    wasm::export__map_lookup_by_index_integer_bool.mangled_name
                }
                Type::Struct => {
                    wasm::export__map_lookup_by_index_integer_struct
                        .mangled_name
                }
                _ => unreachable!(),
            }
        }
        Map::StringKeys { deputy, .. } => {
            match deputy.as_ref().unwrap().ty() {
                Type::Integer => {
                    wasm::export__map_lookup_by_index_string_integer
                        .mangled_name
                }
                Type::String => {
                    wasm::export__map_lookup_by_index_string_string
                        .mangled_name
                }
                Type::Float => {
                    wasm::export__map_lookup_by_index_string_float.mangled_name
                }
                Type::Bool => {
                    wasm::export__map_lookup_by_index_string_bool.mangled_name
                }
                Type::Struct => {
                    wasm::export__map_lookup_by_index_string_struct
                        .mangled_name
                }
                _ => unreachable!(),
            }
        }
    };

    instr.call(ctx.function_id(func));
}

fn emit_map_lookup(
    ctx: &mut EmitContext,
    instr: &mut InstrSeqBuilder,
    map: Rc<Map>,
) {
    match map.as_ref() {
        Map::IntegerKeys { deputy, .. } => {
            emit_map_integer_key_lookup(ctx, instr, deputy.as_ref().unwrap())
        }
        Map::StringKeys { deputy, .. } => {
            emit_map_string_key_lookup(ctx, instr, deputy.as_ref().unwrap())
        }
    }
}

fn emit_map_integer_key_lookup(
    ctx: &mut EmitContext,
    instr: &mut InstrSeqBuilder,
    map_value: &TypeValue,
) {
    let func = match map_value.ty() {
        Type::Integer => &wasm::export__map_lookup_integer_integer,
        Type::Float => &wasm::export__map_lookup_integer_float,
        Type::Bool => &wasm::export__map_lookup_integer_bool,
        Type::Struct => &wasm::export__map_lookup_integer_struct,
        Type::String => &wasm::export__map_lookup_integer_string,
        _ => unreachable!(),
    };

    emit_call_and_handle_undef(ctx, instr, ctx.function_id(func.mangled_name));
}

fn emit_map_string_key_lookup(
    ctx: &mut EmitContext,
    instr: &mut InstrSeqBuilder,
    map_value: &TypeValue,
) {
    let func = match map_value.ty() {
        Type::Integer => &wasm::export__map_lookup_string_integer,
        Type::Float => &wasm::export__map_lookup_string_float,
        Type::Bool => &wasm::export__map_lookup_string_bool,
        Type::Struct => &wasm::export__map_lookup_string_struct,
        Type::String => &wasm::export__map_lookup_string_string,
        _ => unreachable!(),
    };

    emit_call_and_handle_undef(ctx, instr, ctx.function_id(func.mangled_name));
}

fn consecutive_ranges(
    iter: impl Iterator<Item = PatternId>,
) -> impl Iterator<Item = RangeInclusive<PatternId>> {
    iter.peekable().batching(|it| {
        let start = it.next()?;
        let mut end = start;
        while let Some(&next) = it.peek() {
            if next.0 == end.0 + 1 {
                end = next;
                it.next();
            } else {
                break;
            }
        }
        Some(start..=end)
    })
}

fn emit_of_pattern_set(
    ctx: &mut EmitContext,
    ir: &IR,
    of: &OfPatternSet,
    instr: &mut InstrSeqBuilder,
) {
    // Make sure the pattern search phase is executed, as the `of` statement
    // depends on patterns.
    emit_lazy_call_to_search_for_patterns(ctx, instr);

    // Convert the pattern indexes to pattern IDs.
    let pattern_ids = of
        .items
        .iter()
        .map(|pattern_idx: &PatternIdx| ctx.pattern_id(*pattern_idx))
        .sorted();

    // Separate the pattern IDs in contiguous ranges. For instance, if we have
    // the IDs: 0,1,2,3,8,9,12,15,16, the ranges are 0..=3, 8..=9, 12..=12, and
    // 15..=16.
    let mut ranges = consecutive_ranges(pattern_ids).collect::<Vec<_>>();

    // Cases like `any of them`, `all of them` and `x of them` are special, as
    // they can be evaluated by calling a special function that receives a range
    // of pattern IDs and the minimum number of patterns in that range that must
    // match. All remaining cases must be evaluated by emitting a loop.
    match (&of.quantifier, &of.items, &of.anchor) {
        // `<quantifier> of <patterns> within <distance>`
        (_, _, OfAnchor::Within(distance)) => {
            emit_of_pattern_set_within(ctx, ir, of, *distance, instr)
        }
        // `any of them`
        (Quantifier::Any, _, OfAnchor::None) => {
            if ranges.len() == 1 {
                let range = ranges.pop().unwrap();
                let start: i32 = (*range.start()).into();
                let end: i32 = (*range.end()).into();
                if end == start {
                    instr.i32_const(start);
                    instr.call(ctx.wasm_symbols.check_for_pattern_match);
                } else {
                    instr.i32_const(start);
                    instr.i32_const(end);
                    instr.i64_const(1);
                    instr.call(ctx.function_id(
                        wasm::export__pat_range_match.mangled_name,
                    ));
                }
            } else {
                instr.block(I32, |block| {
                    let block_end = block.id();
                    block.block(None, |any_true_block| {
                        let any_true = any_true_block.id();
                        for (position, range) in ranges.iter().with_position()
                        {
                            let start: i32 = (*range.start()).into();
                            let end: i32 = (*range.end()).into();
                            // If the range contains a single PatternId, invoke
                            // `check_for_pattern_match` instead of `pat_range_match`.
                            if end == start {
                                any_true_block.i32_const(start);
                                any_true_block.call(
                                    ctx.wasm_symbols.check_for_pattern_match,
                                );
                            } else {
                                any_true_block.i32_const(start);
                                any_true_block.i32_const(end);
                                any_true_block.i64_const(1);
                                any_true_block.call(ctx.function_id(
                                    wasm::export__pat_range_match.mangled_name,
                                ));
                            }
                            // For every call, except the last one, check the result
                            // and exit early from the block if any of the patterns
                            // were found.
                            if !position.is_last {
                                any_true_block.br_if(any_true);
                            }
                        }
                        any_true_block.br(block_end);
                    });
                    block.i32_const(1);
                });
            }
        }
        // `all of them`
        (Quantifier::All, _, OfAnchor::None) => {
            if ranges.len() == 1 {
                let range = ranges.pop().unwrap();
                let start: i32 = (*range.start()).into();
                let end: i32 = (*range.end()).into();
                if end == start {
                    instr.i32_const(start);
                    instr.call(ctx.wasm_symbols.check_for_pattern_match);
                } else {
                    instr.i32_const(start);
                    instr.i32_const(end);
                    instr.i64_const(end as i64 - start as i64 + 1);
                    instr.call(ctx.function_id(
                        wasm::export__pat_range_match.mangled_name,
                    ));
                }
            } else {
                instr.block(I32, |block| {
                    let block_end = block.id();
                    block.block(None, |all_false_block| {
                        let all_false = all_false_block.id();
                        for (position, range) in ranges.iter().with_position()
                        {
                            let start: i32 = (*range.start()).into();
                            let end: i32 = (*range.end()).into();
                            if end == start {
                                all_false_block.i32_const(start);
                                all_false_block.call(
                                    ctx.wasm_symbols.check_for_pattern_match,
                                );
                            } else {
                                all_false_block.i32_const(start);
                                all_false_block.i32_const(end);
                                all_false_block
                                    .i64_const(end as i64 - start as i64 + 1);
                                all_false_block.call(ctx.function_id(
                                    wasm::export__pat_range_match.mangled_name,
                                ));
                            }
                            // For every call, except the last one, check the result
                            // and exit early from the block if some of the patterns
                            // was not found.
                            if !position.is_last {
                                all_false_block.unop(UnaryOp::I32Eqz);
                                all_false_block.br_if(all_false);
                            }
                        }
                        all_false_block.br(block_end);
                    });
                    block.i32_const(0);
                });
            }
        }
        // `n of them` but all the pattern IDs are contiguous (there's a
        // single range)
        (Quantifier::Expr(quantifier), _, OfAnchor::None)
            if ranges.len() == 1 =>
        {
            let range = ranges.pop().unwrap();
            let start: i32 = (*range.start()).into();
            let end: i32 = (*range.end()).into();
            instr.i32_const(start);
            instr.i32_const(end);
            emit_expr(ctx, ir, *quantifier, instr);
            instr.call(
                ctx.function_id(wasm::export__pat_range_match.mangled_name),
            );
        }
        // All the remaining cases are evaluated using a loop.
        _ => emit_of_pattern_set_with_loop(ctx, ir, of, instr),
    }
}

/// Emits the code for `<quantifier> of <patterns> within <distance>`.
///
/// The expression is true if there's a group of matches whose starting
/// offsets are at most `distance` bytes apart, and that contains matches of
/// at least as many distinct patterns from the set as the quantifier requires.
/// The whole check is done by the `pat_set_within` function, which receives
/// the index of the pattern set in [`crate::compiler::Rules`], the quantifier
/// and the distance.
fn emit_of_pattern_set_within(
    ctx: &mut EmitContext,
    ir: &IR,
    of: &OfPatternSet,
    distance: ExprId,
    instr: &mut InstrSeqBuilder,
) {
    let pattern_ids: Vec<PatternId> =
        of.items.iter().map(|pattern| ctx.pattern_id(*pattern)).collect();

    let set_index = ctx.pattern_sets.len();
    ctx.pattern_sets.push(pattern_ids);

    instr.i32_const(set_index.try_into().unwrap());

    // Push the quantifier and a flag that tells if it is a percentage.
    // `none of S within D` is evaluated as `not (any of S within D)`.
    match &of.quantifier {
        Quantifier::None | Quantifier::Any => {
            instr.i64_const(1);
            instr.i32_const(0);
        }
        Quantifier::All => {
            instr.i64_const(of.items.len() as i64);
            instr.i32_const(0);
        }
        Quantifier::Expr(expr) => {
            emit_expr(ctx, ir, *expr, instr);
            instr.i32_const(0);
        }
        Quantifier::Percentage(expr) => {
            emit_expr(ctx, ir, *expr, instr);
            instr.i32_const(1);
        }
    }

    emit_expr(ctx, ir, distance, instr);

    instr.call(ctx.function_id(wasm::export__pat_set_within.mangled_name));

    if matches!(of.quantifier, Quantifier::None) {
        instr.unop(UnaryOp::I32Eqz);
    }
}

fn emit_of_pattern_set_with_loop(
    ctx: &mut EmitContext,
    ir: &IR,
    of: &OfPatternSet,
    instr: &mut InstrSeqBuilder,
) {
    debug_assert!(!of.items.is_empty());

    let num_patterns = of.items.len();
    let mut patterns = of.items.iter();

    // Evaluate non-constant anchor expressions once before the loop and store
    // them in variables. This avoids re-evaluating them on every iteration and
    // ensures undefined anchors propagate out of the `of` statement instead of
    // being swallowed by the per-iteration `catch_undef` inside `emit_for`.
    match &of.anchor {
        // `Within` is handled by `emit_of_pattern_set_within`.
        OfAnchor::None | OfAnchor::Within(_) => {}
        OfAnchor::At { offset, var } => {
            if let Some(var) = var {
                set_var(ctx, instr, *var, |ctx, instr| {
                    emit_expr(ctx, ir, *offset, instr);
                });
            }
        }
        OfAnchor::In { range, lower_bound_var, upper_bound_var } => {
            if let Some(var) = lower_bound_var {
                set_var(ctx, instr, *var, |ctx, instr| {
                    emit_expr(ctx, ir, range.lower_bound, instr);
                });
            }
            if let Some(var) = upper_bound_var {
                set_var(ctx, instr, *var, |ctx, instr| {
                    emit_expr(ctx, ir, range.upper_bound, instr);
                });
            }
        }
    }

    emit_for(
        ctx,
        ir,
        &of.for_vars,
        &of.quantifier,
        |ctx, instr, n, _| {
            // Set n = number of patterns.
            set_var(ctx, instr, n, |_, instr| {
                instr.i64_const(num_patterns as i64);
            });
        },
        // Before each iteration.
        |ctx, instr, i| {
            // Get the i-th pattern ID, and store it in `of.for_vars.item`.
            set_var(ctx, instr, of.for_vars.item, |ctx, instr| {
                load_var(ctx, instr, i);
                emit_switch(ctx, I64, instr, |ctx, instr| {
                    if let Some(pattern) = patterns.next() {
                        instr.i64_const(ctx.pattern_id(*pattern).into());
                        return true;
                    }
                    false
                });
            });
        },
        // Body
        |ctx, instr| {
            // Push the pattern ID into the stack.
            load_var(ctx, instr, of.for_vars.item);
            // load_var returns an I64, convert it to I32.
            instr.unop(UnaryOp::I32WrapI64);

            match &of.anchor {
                OfAnchor::None => {
                    instr.call(ctx.wasm_symbols.check_for_pattern_match);
                }
                OfAnchor::At { offset, var } => {
                    if let Some(var) = var {
                        load_var(ctx, instr, *var);
                    } else {
                        emit_expr(ctx, ir, *offset, instr);
                    }
                    instr.call(ctx.function_id(
                        wasm::export__is_pat_match_at.mangled_name,
                    ));
                }
                OfAnchor::In { range, lower_bound_var, upper_bound_var } => {
                    if let Some(var) = lower_bound_var {
                        load_var(ctx, instr, *var);
                    } else {
                        emit_expr(ctx, ir, range.lower_bound, instr);
                    }
                    if let Some(var) = upper_bound_var {
                        load_var(ctx, instr, *var);
                    } else {
                        emit_expr(ctx, ir, range.upper_bound, instr);
                    }
                    instr.call(ctx.function_id(
                        wasm::export__is_pat_match_in.mangled_name,
                    ));
                }
                // Handled by `emit_of_pattern_set_within`.
                OfAnchor::Within(_) => unreachable!(),
            }
        },
        // After each iteration.
        |_, _, _| {},
        instr,
    );
}

fn emit_of_expr_tuple(
    ctx: &mut EmitContext,
    ir: &IR,
    of: &OfExprTuple,
    instr: &mut InstrSeqBuilder,
) {
    let num_expressions = of.items.len();
    let mut expressions = of.items.iter();

    emit_for(
        ctx,
        ir,
        &of.for_vars,
        &of.quantifier,
        |ctx, instr, n, _| {
            // Initialize `n` to number of expressions.
            set_var(ctx, instr, n, |_, instr| {
                instr.i64_const(num_expressions as i64);
            });
        },
        // Before each iteration.
        |ctx, instr, i| {
            // Execute the i-th expression and save its result in `of.for_vars.item`.
            set_var(ctx, instr, of.for_vars.item, |ctx, instr| {
                load_var(ctx, instr, i);
                emit_switch(
                    ctx,
                    of.for_vars.item.ty().into(),
                    instr,
                    |ctx, instr| {
                        if let Some(expr) = expressions.next() {
                            // An undefined item counts as false. It must be
                            // handled here, otherwise it would abort the
                            // whole `of` statement instead of this item.
                            catch_undef(
                                ctx,
                                I32,
                                instr,
                                |ctx, instr| {
                                    emit_bool_expr(ctx, ir, *expr, instr);
                                },
                                |_, instr| {
                                    instr.i32_const(0);
                                },
                            );
                            return true;
                        }
                        false
                    },
                );
            });
        },
        // Body.
        |ctx, instr| {
            load_var(ctx, instr, of.for_vars.item);
        },
        // After each iteration.
        |_, _, _| {},
        instr,
    );
}

fn emit_for_of_pattern_set(
    ctx: &mut EmitContext,
    ir: &IR,
    for_of: &ForOf,
    instr: &mut InstrSeqBuilder,
) {
    let num_patterns = for_of.pattern_set.len();
    let mut patterns = for_of.pattern_set.iter();

    emit_for(
        ctx,
        ir,
        &for_of.for_vars,
        &for_of.quantifier,
        |ctx, instr, n, _| {
            // Set n = number of patterns.
            set_var(ctx, instr, n, |_, instr| {
                instr.i64_const(num_patterns as i64);
            });
        },
        // Before each iteration.
        |ctx, instr, i| {
            // Get the i-th pattern ID, and store it in `for_of.for_vars.item`.
            set_var(ctx, instr, for_of.for_vars.item, |ctx, instr| {
                load_var(ctx, instr, i);
                emit_switch(ctx, I64, instr, |ctx, instr| {
                    if let Some(pattern) = patterns.next() {
                        instr.i64_const(ctx.pattern_id(*pattern).into());
                        return true;
                    }
                    false
                });
            });
        },
        // Body.
        |ctx, instr| {
            emit_bool_expr(ctx, ir, for_of.body, instr);
        },
        // After each iteration.
        |_, _, _| {},
        instr,
    );
}

fn emit_for_in_range(
    ctx: &mut EmitContext,
    ir: &IR,
    for_in: &ForIn,
    instr: &mut InstrSeqBuilder,
) {
    let range = cast!(&for_in.iterable, Iterable::Range);

    // A `for` loop in a range has exactly one variable.
    assert_eq!(for_in.variables.len(), 1);

    // The only variable contains the loop's next item.
    let next_item = for_in.variables[0];

    emit_for(
        ctx,
        ir,
        &for_in.for_vars,
        &for_in.quantifier,
        // Loop initialization
        |ctx, instr, n, loop_end| {
            let lower_tmp = ctx.wasm_symbols.i64_tmp_a;
            let upper_tmp = ctx.wasm_symbols.i64_tmp_b;

            // Catch undefined values in upper_bound and lower_bound
            // expressions. In such cases exit the loop with false (0).
            catch_undef(
                ctx,
                None,
                instr,
                |ctx, instr| {
                    emit_expr(ctx, ir, range.upper_bound, instr);
                    emit_expr(ctx, ir, range.lower_bound, instr);

                    // Store lower_bound in tmp_a and upper_bound in tmp_b.
                    instr.local_set(lower_tmp);
                    instr.local_set(upper_tmp);
                },
                move |_, instr| {
                    instr.i32_const(0);
                    instr.br(loop_end);
                },
            );

            // The range is empty if upper_bound < lower_bound. Checking this
            // explicitly, instead of relying on `n <= 0`, prevents
            // `upper_bound - lower_bound + 1` from wrapping around into a
            // positive number.
            instr.local_get(upper_tmp);
            instr.local_get(lower_tmp);
            instr.binop(BinaryOp::I64LtS);

            // Unsigned bounds greater than i64::MAX can't be represented by
            // the loop variable, which is a signed integer. Those bounds have
            // a negative bit pattern when interpreted as i64, and they also
            // make the range empty. This doesn't apply to signed bounds, which
            // can be negative at runtime (e.g: a lower bound computed as
            // `filesize - 10`), and in that case the loop iterates over the
            // negative values.
            //
            // Notice that saturating these bounds to i64::MAX is not a good
            // idea. In practice, they are the result of an unsigned
            // subtraction that wrapped around, like `N - 1` when `N` is zero,
            // where a negative number was intended. Saturating `(0..N - 1)` to
            // `(0..i64::MAX)` makes the loop run until the scan times out.
            for (bound, tmp) in [
                (range.lower_bound, lower_tmp),
                (range.upper_bound, upper_tmp),
            ] {
                if ir.get(bound).type_value().is_unsigned() {
                    instr.local_get(tmp);
                    instr.i64_const(0);
                    instr.binop(BinaryOp::I64LtS);
                    instr.binop(BinaryOp::I32Or);
                }
            }

            // If the range is empty, exit from the loop.
            instr.if_else(
                None,
                |then_| {
                    then_.i32_const(0);
                    then_.br(loop_end);
                },
                |_| {},
            );

            // Compute n = upper_bound - lower_bound + 1, which doesn't fit in
            // an i64 if the range has more than i64::MAX items. As upper_bound
            // is not lower than lower_bound at this point,
            // diff = upper_bound - lower_bound is exact when interpreted as
            // unsigned, and the range is too large if diff >= i64::MAX. In
            // that case n is saturated to i64::MAX.
            set_var(ctx, instr, n, |_, instr| {
                instr.i64_const(i64::MAX);
                instr.local_get(upper_tmp);
                instr.local_get(lower_tmp);
                instr.binop(BinaryOp::I64Sub);
                instr.i64_const(1);
                instr.binop(BinaryOp::I64Add);
                instr.local_get(upper_tmp);
                instr.local_get(lower_tmp);
                instr.binop(BinaryOp::I64Sub);
                instr.i64_const(i64::MAX);
                instr.binop(BinaryOp::I64GeU);
                // diff >= i64::MAX ? i64::MAX : diff + 1
                instr.select(None);
            });

            // Store lower_bound in `next_item`.
            set_var(ctx, instr, next_item, |ctx, instr| {
                instr.local_get(ctx.wasm_symbols.i64_tmp_a);
            });
        },
        // Before each iteration.
        |_, _, _| {},
        // Body.
        |ctx, instr| {
            emit_bool_expr(ctx, ir, for_in.body, instr);
        },
        // After each iteration.
        |ctx, instr, _| {
            incr_var(ctx, instr, next_item);
        },
        instr,
    );
}

fn emit_for_in_expr(
    ctx: &mut EmitContext,
    ir: &IR,
    for_in: &ForIn,
    instr: &mut InstrSeqBuilder,
) {
    let expr = cast!(for_in.iterable, Iterable::Expr);

    match ir.get(expr).ty() {
        Type::Array => {
            emit_for_in_array(ctx, ir, for_in, instr);
        }
        Type::Map => {
            emit_for_in_map(ctx, ir, for_in, instr);
        }
        _ => unreachable!(),
    }
}

fn emit_for_in_array(
    ctx: &mut EmitContext,
    ir: &IR,
    for_in: &ForIn,
    instr: &mut InstrSeqBuilder,
) {
    // A `for` loop in an array has exactly one variable.
    assert_eq!(for_in.variables.len(), 1);

    let expr = cast!(for_in.iterable, Iterable::Expr);
    let array = ir.get(expr).type_value().as_array();

    // The only variable contains the loop's next item.
    let next_item = for_in.variables[0];

    // Emit the expression that returns the array and stores a reference to
    // it in `for_in.for_vars.item`.
    set_var(ctx, instr, for_in.for_vars.item, |ctx, instr| {
        emit_expr(ctx, ir, expr, instr);
    });

    emit_for(
        ctx,
        ir,
        &for_in.for_vars,
        &for_in.quantifier,
        |ctx, instr, n, loop_end| {
            // Initialize `n` to the array's length.
            set_var(ctx, instr, n, |ctx, instr| {
                load_var(ctx, instr, for_in.for_vars.item);
                instr.call(
                    ctx.function_id(wasm::export__array_len.mangled_name),
                );
            });

            // If n <= 0, exit from the loop.
            load_var(ctx, instr, n);
            instr.i64_const(0);
            instr.binop(BinaryOp::I64LeS);
            instr.if_else(
                None,
                |then_| {
                    then_.i32_const(0);
                    then_.br(loop_end);
                },
                |_| {},
            );
        },
        // Before each iteration.
        |ctx, instr, i| {
            // Get the i-th item in the array and store it in the
            // local variable `next_item`.
            set_var(ctx, instr, next_item, |ctx, instr| {
                load_var(ctx, instr, for_in.for_vars.item);
                load_var(ctx, instr, i);
                emit_array_indexing(ctx, instr, &array);
            });
        },
        |ctx, instr| {
            emit_bool_expr(ctx, ir, for_in.body, instr);
        },
        // After each iteration.
        |_, _, _| {},
        instr,
    );
}

fn emit_for_in_map(
    ctx: &mut EmitContext,
    ir: &IR,
    for_in: &ForIn,
    instr: &mut InstrSeqBuilder,
) {
    // A `for` loop in a map has exactly two variables, one for the key
    // and the other for the value.
    assert_eq!(for_in.variables.len(), 2);

    let expr = cast!(for_in.iterable, Iterable::Expr);
    let map = ir.get(expr).type_value().as_map();

    let next_key = for_in.variables[0];
    let next_val = for_in.variables[1];

    // Emit the expression that returns the map and stores a reference to
    // it in `for_in.for_vars.item`.
    set_var(ctx, instr, for_in.for_vars.item, |ctx, instr| {
        emit_expr(ctx, ir, expr, instr);
    });

    emit_for(
        ctx,
        ir,
        &for_in.for_vars,
        &for_in.quantifier,
        |ctx, instr, n, loop_end| {
            // Initialize `n` to the map's length.
            set_var(ctx, instr, n, |ctx, instr| {
                load_var(ctx, instr, for_in.for_vars.item);
                instr
                    .call(ctx.function_id(wasm::export__map_len.mangled_name));
            });

            // If n <= 0, exit from the loop.
            load_var(ctx, instr, n);
            instr.i64_const(0);
            instr.binop(BinaryOp::I64LeS);
            instr.if_else(
                None,
                |then_| {
                    then_.i32_const(0);
                    then_.br(loop_end);
                },
                |_| {},
            );
        },
        // Before each iteration.
        |ctx, instr, i| {
            set_vars(ctx, instr, &[next_key, next_val], |ctx, instr| {
                load_var(ctx, instr, for_in.for_vars.item);
                load_var(ctx, instr, i);
                emit_map_lookup_by_index(ctx, instr, &map);
            });
        },
        // Body.
        |ctx, instr| {
            emit_bool_expr(ctx, ir, for_in.body, instr);
        },
        // After each iteration.
        |_, _, _| {},
        instr,
    );
}

fn emit_for_in_expr_tuple(
    ctx: &mut EmitContext,
    ir: &IR,
    for_in: &ForIn,
    instr: &mut InstrSeqBuilder,
) {
    // A `for` in a tuple of expressions has exactly one variable.
    assert_eq!(for_in.variables.len(), 1);

    let expressions = cast!(&for_in.iterable, Iterable::ExprTuple);

    // The only variable contains the loop's next item.
    let next_item = for_in.variables[0];

    let num_expressions = expressions.len();
    let mut expressions = expressions.iter();

    emit_for(
        ctx,
        ir,
        &for_in.for_vars,
        &for_in.quantifier,
        |ctx, instr, n, _| {
            // Initialize `n` to number of expressions.
            set_var(ctx, instr, n, |_, instr| {
                instr.i64_const(num_expressions as i64);
            });
        },
        // Before each iteration.
        |ctx, instr, i| {
            // Execute the i-th expression and save its result in `next_item`.
            // If the expression calls `throw_undef`, we capture the exception
            // and flag the `next_item` variable as undefined.
            let can_be_undef = catch_undef(
                ctx,
                None,
                instr,
                |ctx, instr| {
                    set_var(ctx, instr, next_item, |ctx, instr| {
                        load_var(ctx, instr, i);
                        emit_switch(
                            ctx,
                            next_item.ty().into(),
                            instr,
                            |ctx, instr| match expressions.next() {
                                Some(expr) => {
                                    emit_expr(ctx, ir, *expr, instr);
                                    true
                                }
                                None => false,
                            },
                        );
                    });
                    if ctx.exception_handler_stack.last().unwrap().used {
                        set_var_undef(ctx, instr, next_item, false);
                    }
                },
                move |ctx, instr| {
                    set_var_undef(ctx, instr, next_item, true);
                },
            );

            if can_be_undef {
                ctx.vars_with_undef.push(next_item);
            }
        },
        // Body.
        |ctx, instr| {
            emit_bool_expr(ctx, ir, for_in.body, instr);
            if let Some(last) = ctx.vars_with_undef.last()
                && *last == next_item
            {
                ctx.vars_with_undef.pop();
            }
        },
        // After each iteration.
        |_, _, _| {},
        instr,
    );
}

/// Emits a `for` loop.
///
/// This function allows creating different types of `for` loops by receiving
/// other functions that emit the loop initialization code, the code that gets
/// executed just before and after each iteration, and the `for` body.
///
/// `loop_init` is the function that emits the initialization code, which is
/// executed only once, before the loop itself. This code should initialize
/// the variable `n` with the total number of items in the object that is
/// being iterated. This code should not leave anything on the stack.
///
/// `before_cond` emits the code that gets executed on every iteration just
/// before the loop's body. The code produced by `before_cond` must set the
/// loop variable(s) used by the body to the value(s) corresponding to the
/// current iteration. This code should not leave anything on the stack.
///
/// `body` emits the loop's body, it should leave an I32 on the stack with
/// value 0 or 1.
///
/// `after_cond` emits the code that gets executed on every iteration after
/// the loop's body. This code should not leave anything on the stack.
#[allow(clippy::too_many_arguments)]
fn emit_for<I, B, C, A>(
    ctx: &mut EmitContext,
    ir: &IR,
    for_vars: &ForVars,
    quantifier: &Quantifier,
    loop_init: I,
    before_cond: B,
    body: C,
    after_cond: A,
    instr: &mut InstrSeqBuilder,
) where
    I: FnOnce(&mut EmitContext, &mut InstrSeqBuilder, Var, InstrSeqId),
    B: FnOnce(&mut EmitContext, &mut InstrSeqBuilder, Var),
    C: FnOnce(&mut EmitContext, &mut InstrSeqBuilder),
    A: FnOnce(&mut EmitContext, &mut InstrSeqBuilder, Var),
{
    // Variable `n` contains the maximum number of iterations.
    let n = for_vars.n;

    // Variable `i` contains the current iteration number.
    // The value of `i` is in the range 0..n-1.
    let i = for_vars.i;

    // Function that increments `i` and checks if `i` < `n` after each
    // iteration, repeating the loop while the body returns true.
    let incr_i_and_repeat =
        |ctx: &mut EmitContext,
         instr: &mut InstrSeqBuilder,
         n: Var,
         i: Var,
         loop_start: InstrSeqId| {
            // Emit code that checks if loop should finish.
            after_cond(ctx, instr, n);

            // Increment `i`.
            incr_var(ctx, instr, i);

            // Compare `i` to `n`.
            load_var(ctx, instr, i);
            load_var(ctx, instr, n);
            instr.binop(BinaryOp::I64LtS);

            // Keep iterating while i < n.
            instr.br_if(loop_start);
        };

    instr.block(I32, |instr| {
        let loop_end = instr.id();

        loop_init(ctx, instr, n, loop_end);

        // `loop_init` jumps to `loop_end` if there's nothing to iterate, so
        // the code emitted from this point on may not be executed.
        let top = *ctx.emit_search_for_pattern_stack.last().unwrap();
        ctx.emit_search_for_pattern_stack.push(top);

        // Initialize `i` to zero.
        set_var(ctx, instr, i, |_, instr| {
            instr.i64_const(0);
        });

        let p = match quantifier {
            Quantifier::Percentage(expr) => Some((expr, true)),
            Quantifier::Expr(expr) => Some((expr, false)),
            _ => None,
        };

        let (max_count, count) = match p {
            Some((quantifier, is_percentage)) => {
                // `max_count` is the number of loop iterations that must return
                // `true` for the loop to be `true`.
                let max_count = for_vars.max_count;
                // `count` is the number of loop iterations that actually
                // returned `true`. This is initially zero.
                let count = for_vars.count;

                set_var(ctx, instr, max_count, |ctx, instr| {
                    if is_percentage {
                        // Quantifier is a percentage, its final value will be
                        // n * quantifier / 100

                        // n * quantifier
                        load_var(ctx, instr, n);
                        instr.unop(UnaryOp::F64ConvertSI64);
                        emit_expr(ctx, ir, *quantifier, instr);

                        // Negative percentages (only possible when they are
                        // computed at runtime) can't be satisfied, so they are
                        // replaced with i64::MAX, which produces a `max_count`
                        // that `count` never reaches. Otherwise, when
                        // `n * percentage` is in the range (-100, 0),
                        // `max_count` would be 0, which means `none`.
                        let percentage = ir.get(*quantifier).type_value();

                        if !percentage.is_non_negative() {
                            let tmp = ctx.wasm_symbols.i64_tmp_a;
                            instr.local_tee(tmp);
                            instr.i64_const(i64::MAX);
                            instr.local_get(tmp);
                            instr.i64_const(0);
                            instr.binop(BinaryOp::I64GeS);
                            // percentage >= 0 ? percentage : i64::MAX
                            instr.select(None);
                        }

                        instr.unop(int_to_float_op(ir, *quantifier));
                        instr.binop(BinaryOp::F64Mul);

                        // / 100
                        instr.f64_const(100.0);
                        instr.binop(BinaryOp::F64Div);
                        instr.unop(UnaryOp::F64Ceil);

                        // The percentage is guaranteed to be in the range
                        // [0, 100] only when it is a constant. Percentages
                        // computed at runtime (e.g: `int64(0)%`) can have any
                        // value, and the result may not fit in an i64. In
                        // such cases `i64.trunc_f64_s` traps, but the
                        // saturating conversion produces i64::MIN or i64::MAX
                        // instead, values that `count` never reaches.
                        instr.unop(UnaryOp::I64TruncSSatF64);
                    } else {
                        // Quantifier is not a percentage, use it as is.
                        emit_expr(ctx, ir, *quantifier, instr);
                    }
                });

                // Initialize `count` to 0.
                set_var(ctx, instr, count, |_, instr| {
                    instr.i64_const(0);
                });

                (max_count, count)
            }
            _ => (
                // Not really used, but we must return something.
                Var::default(),
                Var::default(),
            ),
        };

        instr.loop_(None, |block| {
            let loop_start = block.id();

            // Emit code that advances to next item.
            before_cond(ctx, block, i);

            match quantifier {
                Quantifier::None => {
                    catch_undef(
                        ctx,
                        None,
                        block,
                        |ctx, block| {
                            body(ctx, block);
                            block.if_else(
                                None,
                                |then_| {
                                    // If the body returned true, break the loop
                                    // with result false.
                                    then_.i32_const(0);
                                    then_.br(loop_end);
                                },
                                |_| {},
                            );
                        },
                        |_, _| {},
                    );
                    incr_i_and_repeat(ctx, block, n, i, loop_start);
                }
                Quantifier::All => {
                    catch_undef(
                        ctx,
                        None,
                        block,
                        |ctx, block| {
                            body(ctx, block);
                            block.if_else(
                                None,
                                |then_| {
                                    incr_i_and_repeat(
                                        ctx, then_, n, i, loop_start,
                                    );
                                    // If this point is reached is because all
                                    // the range was iterated without the body
                                    // returning false, this means that the
                                    // whole "for" statement is true.
                                    then_.i32_const(1);
                                    then_.br(loop_end);
                                },
                                |_| {},
                            );
                        },
                        |_, _| {},
                    );
                    // If the body returned false or threw `undef`, break the
                    // loop with result false.
                    block.i32_const(0);
                    block.br(loop_end);
                }
                Quantifier::Any => {
                    catch_undef(
                        ctx,
                        None,
                        block,
                        |ctx, block| {
                            body(ctx, block);
                            block.if_else(
                                None,
                                |then_| {
                                    // If the body returned true, break the loop
                                    // with result true.
                                    then_.i32_const(1);
                                    then_.br(loop_end);
                                },
                                |_| {},
                            );
                        },
                        |_, _| {},
                    );
                    incr_i_and_repeat(ctx, block, n, i, loop_start);
                }
                Quantifier::Percentage(_) | Quantifier::Expr(_) => {
                    catch_undef(
                        ctx,
                        None,
                        block,
                        |ctx, block| {
                            body(ctx, block);
                            block.if_else(
                                None,
                                |then_| {
                                    // The body was true, increment count.
                                    incr_var(ctx, then_, count);

                                    // Is counter >= quantifier?.
                                    // Using unsigned comparison ensures that if
                                    // `max_count` is negative (or an unsigned
                                    // integer > i64::MAX), it is treated as
                                    // larger than `count` and the condition
                                    // evaluates to false.
                                    load_var(ctx, then_, count);
                                    load_var(ctx, then_, max_count);
                                    then_.binop(BinaryOp::I64GeU);

                                    then_.if_else(
                                        None,
                                        // count >= max_count
                                        |then_| {
                                            // If max_count == 0, this should be
                                            // treated as a `none` quantifier.
                                            // At this point count >= 1, so
                                            // break the loop with result false
                                            // (0). If max_count != 0 and
                                            // count >= max_count, break with
                                            // result true (1).
                                            //
                                            // `i64.ne` with 0 directly produces
                                            // the right i32: 0 when
                                            // max_count == 0, 1 when
                                            // max_count != 0.
                                            load_var(ctx, then_, max_count);
                                            then_.i64_const(0);
                                            then_.binop(BinaryOp::I64Ne);
                                            then_.br(loop_end);
                                        },
                                        |_| {},
                                    );
                                },
                                |_| {},
                            );
                        },
                        |_, _| {},
                    );

                    incr_i_and_repeat(ctx, block, n, i, loop_start);
                }
            }
        });

        ctx.emit_search_for_pattern_stack.pop();

        // If this point is reached we have iterated over the whole range 0..n
        // without breaking out of the loop early.
        match quantifier {
            Quantifier::None | Quantifier::All => {
                instr.i32_const(1);
            }
            Quantifier::Any => {
                instr.i32_const(0);
            }
            Quantifier::Percentage(_) | Quantifier::Expr(_) => {
                // If `max_count` is zero this means that all iterations
                // returned false and therefore the loop must return true. If
                // `max_count` is non-zero it means that `counter` didn't reach
                // `max_count` and the loop must return false.
                //
                // `i64.eqz` produces exactly the right i32 result:
                // 1 (true) when max_count == 0, 0 (false) otherwise.
                load_var(ctx, instr, max_count);
                instr.unop(UnaryOp::I64Eqz);
            }
        }
    });
}

/// Emits the code for a `with` statement.
///
/// Each `with` statement has a corresponding <identifier> = <expression> pair.
/// Each pair is stored in the `identifiers` and `expressions` fields of the
/// `with` statement.
/// For each pair, the code emitted by this function sets the variable
/// corresponding to the identifier to the value of the emitted expression.
/// Those variables are later used in the body of the `with` statement.
fn emit_with(
    ctx: &mut EmitContext,
    ir: &IR,
    declarations: &[(Var, ExprId)],
    body: ExprId,
    instr: &mut InstrSeqBuilder,
) {
    let vars_len = ctx.vars_with_undef.len();

    // Emit the code that sets the variables in the `with` statement.
    for (id, expr) in declarations.iter().cloned() {
        let can_be_undef = catch_undef(
            ctx,
            None,
            instr,
            |ctx, instr| {
                set_var(ctx, instr, id, |ctx, instr| {
                    emit_expr(ctx, ir, expr, instr);
                });
                if ctx.exception_handler_stack.last().unwrap().used {
                    set_var_undef(ctx, instr, id, false);
                }
            },
            move |ctx, instr| {
                set_var_undef(ctx, instr, id, true);
            },
        );

        if can_be_undef {
            ctx.vars_with_undef.push(id);
        }
    }

    // Emit the code that evaluates the body of the `with` statement.
    emit_expr(ctx, ir, body, instr);

    ctx.vars_with_undef.truncate(vars_len);
}

/// Produces a switch statement by calling a `branch_generator` function
/// multiple times.
///
/// On each call to `branch_generator` it emits the code for one of the
/// branches and returns `true`. When `branch_generator` returns `false`
/// it won't be called anymore and no more branches will be produced.
///
/// Given an iterator that returns `N` expressions ([`Expr`]), generates a
/// switch statement that takes an `i64` value from the stack (in the range
/// `0..N-1`) and executes the corresponding expression.
///
/// For `branch_generator` function that returns 3 expressions the generated
/// code looks like this:
///
/// ```text
/// i32.wrap_i64                        ;; convert the i64 at the top of the
///                                     ;; stack to i32.
/// local.set $tmp                      ;; store the i32 value in $tmp
/// block (result i64)                  ;; block @1
///   block                             ;; block @2
///     block                           ;; block @3
///       block                         ;; block @4
///         block                       ;; block @5
///           local.get $tmp            ;; put $tmp at the top of the stack
///           ;; Look for the i32 at the top of the stack (selector), and
///           ;; depending on its value jumps out of some block...
///           br_table
///                1 (;@4;)   ;; selector == 0 -> jump out of block @4
///                2 (;@3;)   ;; selector == 1 -> jump out of block @3
///                3 (;@2;)   ;; selector == 2 -> jump out of block @2
///                0 (;@5;)   ;; default       -> jump out of block @5
///
///         end                         ;; block @5
///         unreachable                 ;; if this point is reached is because
///                                     ;; the switch selector is out of range
///       end                           ;; block @4
///       ;; < code expr 0 goes here >
///       br 2 (;@1;)                   ;; exits block @1
///     end                             ;; block @3
///     ;; < code expr 1 goes here >
///     br 1 (;@1;)                     ;; exits block @1
///   end                               ;; block @2
///   ;; < code expr 2 goes here >
/// end                                 ;; block @1
///                                     ;; at this point the i64 returned by the
///                                     ;; selected expression is at the top of
///                                     ;; the stack.
/// ```
fn emit_switch<F>(
    ctx: &mut EmitContext,
    ty: ValType,
    instr: &mut InstrSeqBuilder,
    mut branch_generator: F,
) where
    F: FnMut(&mut EmitContext, &mut InstrSeqBuilder) -> bool,
{
    // Convert the i64 at the top of the stack to an i32, which is the type
    // expected by the `br_table` instruction.
    instr.unop(UnaryOp::I32WrapI64);

    // Store the i32 switch selector in a temp variable. The selector is the i32
    // value at the top of the stack that tells which expression should be
    // executed.
    instr.local_set(ctx.wasm_symbols.i32_tmp);

    // First, call `branch_generator` repeatedly to emit the instructions for
    // each branch into temporary instruction sequences.
    let mut branch_exprs = VecDeque::new();
    let mut branch_expr = instr.dangling_instr_seq(None);

    // Only one of the branches is executed.
    while emit_conditional(ctx, |ctx| branch_generator(ctx, &mut branch_expr))
    {
        branch_exprs.push_back(branch_expr.id());
        branch_expr = instr.dangling_instr_seq(None);
    }

    // In WebAssembly, `br_table` jumps to the *end* of a target block. To
    // implement a switch statement, we nest one block per branch (`@1`..`@4`
    // in the diagram above) with `br_table` at the deepest level, and place
    // each branch's code right after the `end` of its corresponding block.
    //
    // Because each block wraps the previous one, we build the structure from
    // the inside out:
    //
    // `outermost_block` is `block @1` in the diagram. It wraps the entire
    // switch statement and has return type `ty` (the type of the value left on
    // the stack by whichever branch is executed).
    let outermost_block = instr.dangling_instr_seq(ty);
    let outermost_block_id = outermost_block.id();

    // `switch_block` is `block @4` in the diagram. It is the innermost branch
    // block: jumping out of `switch_block` lands immediately before the code
    // for branch 0 (`expr 0`).
    let switch_block = instr.dangling_instr_seq(None);
    let switch_block_id = switch_block.id();

    // `block_ids` collects the target blocks for `br_table` in selector order:
    // `block_ids[0]` is `block @4` (for selector == 0), `block_ids[1]` is
    // `block @3` (for selector == 1), and so on.
    let mut block_ids = Vec::with_capacity(branch_exprs.len());

    let mut block_id = switch_block_id;

    block_ids.push(block_id);

    // Pop the last branch (`expr 2` in the diagram) so we can handle it
    // separately at the end: since it sits at the end of `outermost_block`
    // (`block @1`), it doesn't need a `br` instruction to exit the switch.
    let last_branch = branch_exprs.pop_back().unwrap();

    // Wrap each of the remaining branches (`expr 0`, `expr 1`, ...) in its
    // own enclosing block (`block @3`, `block @2`, ...) from the inside out.
    while let Some(expr_seq_id) = branch_exprs.pop_front() {
        let mut expr_instrs =
            mem::take(instr.instr_seq(expr_seq_id).instrs_mut());
        let mut branch = instr.dangling_instr_seq(None);
        // Embed the inner block (`block @4` on the first iteration, `block @3`
        // on the second, etc.). When `br_table` jumps out of that inner block,
        // execution resumes right after this instruction.
        branch.instr(walrus::ir::Block { seq: block_id });
        // Append the instructions for the current branch directly after the
        // inner block's `end`.
        branch.instrs_mut().append(&mut expr_instrs);
        // Jump out of `outermost_block` (`block @1`), leaving the branch's
        // result on the stack (like a `break` in a C switch statement).
        branch.br(outermost_block_id);
        // This enclosing block becomes the inner block for the next iteration,
        // and is also the `br_table` target for the next selector value.
        block_id = branch.id();
        block_ids.push(block_id);
    }

    // Populate `switch_block` (`block @4`) with `block @5`, which contains
    // the `br_table` dispatch. If the selector is out of range, `br_table`
    // jumps to the default target (`block @5` itself) and traps on
    // `unreachable`.
    instr
        .instr_seq(switch_block_id)
        .block(None, |block| {
            block.local_get(ctx.wasm_symbols.i32_tmp);
            block.br_table(block_ids.into(), block.id());
        })
        .unreachable();

    // Finally, assemble `outermost_block` (`block @1`): it contains the
    // outermost branch wrapper (`block @2`), followed by the instructions for
    // the last branch (`expr 2`), which naturally fall through to the end of
    // `outermost_block`.
    let mut last_branch_instrs =
        mem::take(instr.instr_seq(last_branch).instrs_mut());

    let mut outermost = instr.instr_seq(outermost_block_id);
    outermost.instr(walrus::ir::Block { seq: block_id });
    outermost.instrs_mut().append(&mut last_branch_instrs);

    instr.instr(walrus::ir::Block { seq: outermost_block_id });
}

/// Sets into a variable the value produced by a code block.
///
/// For multiple variables use [`set_vars`].
fn set_var<B>(
    ctx: &mut EmitContext,
    instr: &mut InstrSeqBuilder,
    var: Var,
    block: B,
) where
    B: FnOnce(&mut EmitContext, &mut InstrSeqBuilder),
{
    let (store_kind, alignment) = match var.ty() {
        Type::Bool | Type::Regexp => {
            (StoreKind::I32 { atomic: false }, size_of::<i32>())
        }
        Type::Float => (StoreKind::F64, size_of::<f64>()),
        Type::Integer
        | Type::String
        | Type::Struct
        | Type::Array
        | Type::Map
        | Type::Func => (StoreKind::I64 { atomic: false }, size_of::<i64>()),
        _ => unreachable!(),
    };

    // First push the offset where the variable resides in memory. This will
    // be used by the `store` instruction.
    instr.i32_const(var.index() * Var::mem_size());

    // Block that produces the value that will be stored in the variable.
    block(ctx, instr);

    // The store instruction will remove two items from the stack, the value and
    // the offset where it will be stored.
    instr.store(
        ctx.wasm_symbols.main_memory,
        store_kind,
        MemArg { align: alignment as u32, offset: VARS_STACK_START as u64 },
    );
}

/// Sets into variables the values produced by a code block.
///
/// The code block must leave in the stack as many values as the number of vars
/// and their types must match. The first variable will contain the first value
/// that was pushed into the stack.
///
/// For a single variable use [`set_var`].
fn set_vars<B>(
    ctx: &mut EmitContext,
    instr: &mut InstrSeqBuilder,
    vars: &[Var],
    block: B,
) where
    B: FnOnce(&mut EmitContext, &mut InstrSeqBuilder),
{
    // Execute the block that produces the values.
    block(ctx, instr);

    // Iterate variables in reverse order as the last variable is the one
    // at the top of the stack.
    for var in vars.iter().rev() {
        match var.ty() {
            Type::Bool | Type::Regexp => {
                // Pop the value and store it into temp variable.
                instr.local_set(ctx.wasm_symbols.i32_tmp);
                // Push the offset where the variable resides in memory.
                // The offset is always multiple of 64-bits, as each variable
                // occupies a 64-bits slot. This is true even for 32-bits
                // values like bool and RegexId.
                instr.i32_const(var.index() * Var::mem_size());
                // Push the value.
                instr.local_get(ctx.wasm_symbols.i32_tmp);
                // Store the value in memory.
                instr.store(
                    ctx.wasm_symbols.main_memory,
                    StoreKind::I32 { atomic: false },
                    MemArg {
                        align: size_of::<i32>() as u32,
                        offset: VARS_STACK_START as u64,
                    },
                );
            }
            Type::Integer
            | Type::String
            | Type::Struct
            | Type::Array
            | Type::Map
            | Type::Func => {
                instr.local_set(ctx.wasm_symbols.i64_tmp_a);
                instr.i32_const(var.index() * Var::mem_size());
                instr.local_get(ctx.wasm_symbols.i64_tmp_a);
                instr.store(
                    ctx.wasm_symbols.main_memory,
                    StoreKind::I64 { atomic: false },
                    MemArg {
                        align: size_of::<i64>() as u32,
                        offset: VARS_STACK_START as u64,
                    },
                );
            }
            Type::Float => {
                instr.local_set(ctx.wasm_symbols.f64_tmp);
                instr.i32_const(var.index() * Var::mem_size());
                instr.local_get(ctx.wasm_symbols.f64_tmp);
                instr.store(
                    ctx.wasm_symbols.main_memory,
                    StoreKind::F64,
                    MemArg {
                        align: size_of::<f64>() as u32,
                        offset: VARS_STACK_START as u64,
                    },
                );
            }
            _ => unreachable!(),
        }
    }
}

/// Loads the value of variable into the stack.
fn load_var(ctx: &mut EmitContext, instr: &mut InstrSeqBuilder, var: Var) {
    // Only check the undefined flag if this variable's initializer could
    // have thrown an undefined exception.
    if ctx.vars_with_undef.contains(&var) {
        instr.i32_const(var.index() / 8);
        instr.load(
            ctx.wasm_symbols.main_memory,
            LoadKind::I32_8 { kind: ZeroExtend },
            MemArg { align: size_of::<i8>() as u32, offset: 0 },
        );
        instr.i32_const(1 << (var.index() % 8));
        instr.binop(BinaryOp::I32And);
        instr.if_else(None, |then_| throw_undef(ctx, then_), |_| {});
    }

    // The slots where variables are stored start at offset VARS_STACK_START
    // within main memory, and are 64-bits long. Let's compute the variable's
    // offset with respect to VARS_STACK_START.
    instr.i32_const(var.index() * Var::mem_size());

    let (load_kind, alignment) = match var.ty() {
        Type::Bool | Type::Regexp => {
            (LoadKind::I32 { atomic: false }, size_of::<i32>())
        }
        Type::Float => (LoadKind::F64, size_of::<i64>()),
        Type::Integer
        | Type::String
        | Type::Struct
        | Type::Array
        | Type::Map
        | Type::Func => (LoadKind::I64 { atomic: false }, size_of::<i64>()),
        _ => unreachable!(),
    };

    instr.load(
        ctx.wasm_symbols.main_memory,
        load_kind,
        MemArg { align: alignment as u32, offset: VARS_STACK_START as u64 },
    );
}

fn set_var_undef(
    ctx: &mut EmitContext,
    instr: &mut InstrSeqBuilder,
    var: Var,
    is_undef: bool,
) {
    // Push the address of the byte where the flag is located. Push it
    // twice, one is for the load instruction and the other one is for
    // the store instruction.
    let flag_addr = var.index() / 8;
    instr.i32_const(flag_addr);
    instr.i32_const(flag_addr);
    instr.load(
        ctx.wasm_symbols.main_memory,
        LoadKind::I32_8 { kind: ZeroExtend },
        MemArg { align: size_of::<i8>() as u32, offset: 0 },
    );

    let bit = 1i32 << (var.index() % 8);

    if is_undef {
        instr.i32_const(bit);
        instr.binop(BinaryOp::I32Or);
    } else {
        instr.i32_const(!bit);
        instr.binop(BinaryOp::I32And);
    }

    instr.store(
        ctx.wasm_symbols.main_memory,
        StoreKind::I32_8 { atomic: false },
        MemArg { align: size_of::<i8>() as u32, offset: 0 },
    );
}

/// Increments a variable.
fn incr_var(ctx: &mut EmitContext, instr: &mut InstrSeqBuilder, var: Var) {
    // incr_var only works with integer variables.
    assert_eq!(var.ty(), Type::Integer);
    set_var(ctx, instr, var, |ctx, instr| {
        load_var(ctx, instr, var);
        instr.i64_const(1);
        instr.binop(BinaryOp::I64Add);
    });
}

/// Emits WASM code for boolean expression `expr` into the instruction
/// sequence `instr`. If `expr` doesn't return a boolean its result is casted
/// to a boolean as follows:
///
/// * Integer and float values are converted to `true` if they are non-zero,
///   and to `false` if they are zero.
/// * String values are `true` if they are non-empty, or `false` if they are
///   empty (e.g: "").
///
fn emit_bool_expr(
    ctx: &mut EmitContext,
    ir: &IR,
    expr: ExprId,
    instr: &mut InstrSeqBuilder,
) {
    emit_expr(ctx, ir, expr, instr);

    match ir.get(expr).ty() {
        Type::Bool => {
            // `expr` already returned a bool, nothing more to do.
        }
        Type::Integer => {
            // cast the integer to a bool.
            instr.i64_const(0);
            instr.binop(BinaryOp::I64Ne);
        }
        Type::Float => {
            // cast the float to a bool.
            instr.f64_const(0.0);
            instr.binop(BinaryOp::F64Ne);
        }
        Type::String => {
            // cast the string to a bool.
            instr.call(ctx.function_id(wasm::export__str_len.mangled_name));
            instr.i64_const(0);
            instr.binop(BinaryOp::I64Ne);
        }
        ty => unreachable!("type `{:?}` can't be casted to boolean", ty),
    }
}

/// Calls a function that may return an undefined value.
///
/// Some functions in YARA can return undefined values, for example the
/// built-in function `uint8(offset)` returns an undefined result when `offset`
/// is outside the data boundaries. The same occurs with many function
/// implemented by YARA modules.
///
/// These functions return actually a tuple `(value, is_undef)`, where
/// `is_undef` is an `i32` that will be `0` for valid values and `1` for
/// undefined values. When `is_undef` is `1` the value is ignored.
///
/// This emits code that calls the specified function, checks if its result
/// is undefined, and throws an exception if that's the case (see:
/// [`throw_undef`])
fn emit_call_and_handle_undef(
    ctx: &mut EmitContext,
    instr: &mut InstrSeqBuilder,
    fn_id: walrus::FunctionId,
) {
    // The result from this call is a tuple (value, is_undef), where
    // `is_undef` is 1 if the result is undefined. If not, `is_undef` is
    // zero and `value` contains the actual result.
    instr.call(fn_id);

    // At this point `is_undef` is at the top of the stack, lets check if
    // it is zero. This remove `is_undef` from the stack, leaving `value`
    // at the top.
    instr.if_else(
        None,
        |then_| {
            // `is_undef` is non-zero, the result is undefined, let's raise
            // an exception.
            throw_undef(ctx, then_);
        },
        |_| {
            // Intentionally empty. An `if` method would be handy, but it
            // does not exist. This however emits WebAssembly code without
            // the `else` branch.
        },
    );
}

/// Emits the code that prepares the arguments for any of the lookup functions
/// like [`wasm::lookup_integer`], [`wasm::lookup_string`], etc.
///
/// This function takes all the values in `ctx.lookup_list` and put them in
/// WASM memory starting at offset [`LOOKUP_INDEXES_START`], then it pushes the
/// number of values in the WASM stack. These values are the indexes of fields
/// within some structure. For example, suppose we have the following structure:
///
/// ```text
/// Struct {
///     some_integer_field: Integer,
///     some_struct_field: Struct {
///        inner_field_1: String,
///        inner_field_2: String,
///        inner_field_3: String,
///     }
/// }
/// ```
///
/// Field indexes are relative to the structure where they are contained, and
/// start at 0, so the index for `some_integer_field` is 0, while the index for
/// `some_struct_field` is 1. If we want to locate `inner_field_3` starting at
/// the outer struct, we must lookup `some_struct_field` first (index 1) and
/// then lookup `inner_field_3` (index 2), so `ctx.lookup_list` will contain
/// the values `0` and `3`. These two values are copied to WASM memory and then
/// the number of values (2) will be pushed into the WASM stack. These way the
/// lookup function can know how many values to read from WASM memory.
fn emit_lookup_common(ctx: &mut EmitContext, instr: &mut InstrSeqBuilder) {
    let num_lookup_indexes = ctx.lookup_list.len();
    let main_memory = ctx.wasm_symbols.main_memory;

    let root = ctx.lookup_list.first().unwrap().1;

    // At the top of the stack we have the object handler for
    // the structure containing the field identified by `index`
    // except when the field belongs to the root structure, in
    // which case we must push a null reference
    if root {
        instr.i64_const(RuntimeObjectHandle::NULL.into());
    }

    for (i, (field_index, _)) in ctx.lookup_list.drain(0..).enumerate() {
        let offset = (i * size_of::<i32>()) as i32;

        assert!(
            // Memory offset (relative to LOOKUP_INDEXES_START) must be in the
            // range 0..LOOKUP_INDEXES_END - LOOKUP_INDEXES_START.
            (0..LOOKUP_INDEXES_END - LOOKUP_INDEXES_START).contains(&offset)
        );

        instr.i32_const(offset);
        instr.i32_const(field_index);
        instr.store(
            main_memory,
            StoreKind::I32 { atomic: false },
            MemArg {
                align: size_of::<i32>() as u32,
                offset: LOOKUP_INDEXES_START as u64,
            },
        );
    }

    instr.i32_const(num_lookup_indexes as i32);
}

#[inline]
fn emit_lookup_integer(ctx: &mut EmitContext, instr: &mut InstrSeqBuilder) {
    emit_lookup_common(ctx, instr);
    emit_call_and_handle_undef(
        ctx,
        instr,
        ctx.function_id(wasm::export__lookup_integer.mangled_name),
    );
}

#[inline]
fn emit_lookup_float(ctx: &mut EmitContext, instr: &mut InstrSeqBuilder) {
    emit_lookup_common(ctx, instr);
    emit_call_and_handle_undef(
        ctx,
        instr,
        ctx.function_id(wasm::export__lookup_float.mangled_name),
    );
}

#[inline]
fn emit_lookup_bool(ctx: &mut EmitContext, instr: &mut InstrSeqBuilder) {
    emit_lookup_common(ctx, instr);
    emit_call_and_handle_undef(
        ctx,
        instr,
        ctx.function_id(wasm::export__lookup_bool.mangled_name),
    );
}

#[inline]
fn emit_lookup_string(ctx: &mut EmitContext, instr: &mut InstrSeqBuilder) {
    emit_lookup_common(ctx, instr);
    emit_call_and_handle_undef(
        ctx,
        instr,
        ctx.function_id(wasm::export__lookup_string.mangled_name),
    );
}

#[inline]
fn emit_lookup_object(ctx: &mut EmitContext, instr: &mut InstrSeqBuilder) {
    emit_lookup_common(ctx, instr);
    instr.call(ctx.function_id(wasm::export__lookup_object.mangled_name));
}

/// Emits code for catching exceptions caused by undefined values.
///
/// This function emits WebAssembly code that behaves similarly to an exception
/// handler. The code in `expr` must return a value of type `ty` which is left
/// at the top of the stack. However, at any point inside this block you can
/// use [`throw_undef`] for throwing an exception when an undefined value is
/// detected. In that case the execution flow will be interrupted at the point
/// where [`throw_undef`] was found, the code in `catch` is executed, leaving
/// its result in the stack, and the control transferred to the instruction
/// that follows after the `catch_undef` block. Notice that `expr` and `catch`
/// must return values of the same type. In a normal execution the result from
/// the `catch_undef` block is the result from `expr`, but when an exception
/// occurs the value is provided by the `catch` block.
///
/// [`catch_undef`] blocks can be nested, and in such cases the control will
/// be transferred to the end of the innermost block.
///
/// # Example
///
/// ```text
/// catch_undef(ctx, instr,
///    |ctx, block| {
///       throw_undef(ctx, block);   // The exception is raised here ...
///       block.i32_const(1);        // ... and this is not executed.
///    },
///    |catch| {
///       catch.i32_const(0);        // If an exception is raised, the result
///                                  // from `catch_undef` will be 0.
///    }
/// );
/// // ... at this point we have a zero value of type i32 at the top of the
/// // stack.
/// ```
///
fn catch_undef(
    ctx: &mut EmitContext,
    ty: impl Into<InstrSeqType>,
    instr: &mut InstrSeqBuilder,
    expr: impl FnOnce(&mut EmitContext, &mut InstrSeqBuilder),
    catch: impl Fn(&mut EmitContext, &mut InstrSeqBuilder) + 'static,
) -> bool {
    let mut block = instr.dangling_instr_seq(ty);
    let block_id = block.id();

    ctx.exception_handler_stack.push(ExceptionHandler {
        block_id,
        catch: Box::new(catch),
        used: false,
    });

    let search_pending = *ctx.emit_search_for_pattern_stack.last().unwrap();
    ctx.emit_search_for_pattern_stack.push(search_pending);

    expr(ctx, &mut block);

    let search_pending = ctx.emit_search_for_pattern_stack.pop().unwrap();

    // Pop exception handler from the stack.
    let handler = ctx.exception_handler_stack.pop().unwrap();

    // Only wrap the instructions in a WASM `block` if `throw_undef` was
    // actually called targeting this handler. Otherwise, append the
    // instructions directly to `instr` to avoid creating an unnecessary block.
    if handler.used {
        instr.instr(walrus::ir::Block { seq: block_id });
    } else {
        // Since the handler was never used, `expr` cannot exit early via an
        // exception. If it emitted a call to `search_for_patterns`, code
        // following `catch_undef` can rely on the search having already run.
        if !search_pending {
            *ctx.emit_search_for_pattern_stack.last_mut().unwrap() = false;
        }
        let mut block_instrs = mem::take(block.instrs_mut());
        instr.instrs_mut().append(&mut block_instrs);
    }

    handler.used
}

/// Throws an exception when an undefined value is found.
///
/// For more information see [`catch_undef`].
fn throw_undef(ctx: &mut EmitContext, instr: &mut InstrSeqBuilder) {
    let mut innermost_handler = ctx
        .exception_handler_stack
        .pop()
        .expect("calling `raise` from outside `try` block");

    // Put in the stack the result for the code block that we are about
    // to exit from. In WebAssembly each block has a return type, and the
    // top of the stack must be of that type when leaving that block, both
    // because the end of the block was reached or, as in this case,
    // because a `br` instruction jumped out the block. For example:
    //
    // ;; outer block returns an i32
    // (block $outer (result i32)
    //
    //   ;; inner block returns an i64
    //   (block $inner (result i64)
    //      i64.const 1      ;; this would be the result from $inner block in
    //                       ;; normal conditions, but we are about to use br
    //                       ;; for jumping out of the block.
    //      i32.const 0xBAD  ;; put an i32 in the stack, even if $inner block
    //                       ;; returns an i64 ...
    //      br $outer        ;; ... because this jumps to the end of $outer
    //                       ;; block, and $outer returns an i32.
    //    )
    //
    //    ;; the instructions below would be executed in normal conditions
    //    ;; but the `br` instruction prevents it forced an early exit.
    //
    //    i64.const 1     ;; pushes 1 in to the stack
    //    i64.eq          ;; compare the with the result from $inner block
    //
    //    ;; the result from `eq` is an i32 at the top of the stack, that
    //    ;; will be the result of $outer in normal conditions, but instead
    // .  ;; it will return 0xBAD.
    //  )
    //
    // Notice how we need to put an i32 in the stack before executing
    // `br $outer`, because that is going to be the result for the $outer
    // block.
    //
    (innermost_handler.catch)(ctx, instr);

    // Jump to the exception handler.
    instr.br(innermost_handler.block_id);

    innermost_handler.used = true;
    ctx.exception_handler_stack.push(innermost_handler);
}

/// Branches to the innermost exception handler if the `i32` at the top of the
/// stack is non-zero. The innermost handler must have return type `None`.
fn throw_undef_if_non_zero(
    ctx: &mut EmitContext,
    instr: &mut InstrSeqBuilder,
) {
    let innermost_handler = ctx
        .exception_handler_stack
        .last_mut()
        .expect("calling `raise` from outside `try` block");

    instr.br_if(innermost_handler.block_id);
    innermost_handler.used = true;
}

/// Similar to [`throw_undef`], but throws the exception if the top of the
/// stack is zero. If the top of the stack is non-zero, calling this function
/// is a no-op.
fn throw_undef_if_zero(ctx: &mut EmitContext, instr: &mut InstrSeqBuilder) {
    // Save the top of the stack into temp variable, but leave a copy in the
    // stack.
    let tmp = ctx.wasm_symbols.i64_tmp_a;
    instr.local_tee(tmp);
    // Is top of the stack zero? The comparison removes the value from the
    // stack.
    instr.unop(UnaryOp::I64Eqz);
    instr.if_else(
        None,
        |then| {
            // Is zero, throw exception
            throw_undef(ctx, then);
        },
        |_| {},
    );
    // Non-zero, put back the value into the stack.
    instr.local_get(tmp);
}
