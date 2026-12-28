use crate::compiler::RuleId;
use crate::wasm;
use rustc_hash::FxHashMap;
use std::mem;
use walrus::ValType::{F64, I32, I64};
use walrus::ir::ExtendedLoad::ZeroExtend;
use walrus::ir::{BinaryOp, Block, InstrSeqId, LoadKind, MemArg, UnaryOp};
use walrus::{
    ConstExpr, FunctionBuilder, FunctionId, GlobalId, InstrSeqBuilder,
    LocalFunction, MemoryId, Module,
};

use super::WasmSymbols;

#[derive(Debug)]
pub(crate) enum Error {
    FunctionTooLarge,
}

/// Builds the WASM module for a set of compiled rules.
///
/// The produced WASM module exports a `main` function that is the entry point
/// for the module. The `main` function calls namespaces functions, each of
/// these functions contain the logic for one or more YARA namespaces. This is
/// how the main function looks like:
///
///  ```text
/// func main {
///   ... initialization of some global variables.
///
///   call namespaces_0
///   ...
///   call namespaces_1
///   ...
///   call namespaces_N
///
///  ... returns 0 if everything went ok or 1 if a timeout occurred.
/// }
/// ```
///
/// Each of the `namespaces_X` function contains a block per YARA namespace:
///
/// ```text
/// func namespaces_0 {
///   block {              ;; block for namespace 0
///      ...
///   }
///   block {              ;; block for namespace 1
///      ...
///   }
///   ...  more blocks
/// }
/// ```
///
/// The number of YARA namespaces per `namespaces_X` function is controlled with
/// the [`WasmModuleBuilder::namespaces_per_func`] method. This has an impact
/// in the total number of functions contained in the WASM module and their
/// sizes. The least namespaces per function, the higher the number of
/// functions but the smaller their sizes. This has an effect in the module
/// compilation time, and the sweet spot seems to be around 10-20 namespaces
/// per function. Too few namespaces per function increases compilation time
/// due to the higher number of functions, too much namespaces per function
/// increases compilation because each function becomes too large and complex.
///
/// In turn, each of the namespace blocks calls one or more rules functions
/// which contains the logic for multiple YARA rules. This is how one of the
/// namespace blocks looks in details:
///
/// ```text
/// block namespaces_n {   ;; block for namespace N
///   call rules_0         ;; calls a function that contains the logic
///                        ;; for one or more rules
///   br_if namespaces_n   ;; exit the namespace block if result is 1
///   ...
///   call rules_n
///   br_if namespaces_n
/// }
/// ```
///
/// Each of the rules function contains the code for multiple YARA rules. The
/// [`WasmModuleBuilder::rules_per_func`] method controls the number of YARA
/// rules per function. As in the case of namespaces, this has an impact in
/// compilation time. This is how these functions look like:
/// ```text
/// func rules_0 {
///   ... code for rule 1
///   ... code for rule 2
///   ... code for global rule 1
///
///   ...
///   return 0
/// }
/// ```
///
/// Each of the functions containing rules (i.e: `rules_N`) return one of the
/// following values:
///
///   0 - When all global rules matched
///   1 - When some global rule didn't match
///
pub(crate) struct WasmModuleBuilder {
    module: walrus::Module,
    wasm_symbols: WasmSymbols,
    wasm_exports: FxHashMap<String, FunctionId>,
    main_func: FunctionBuilder,
    namespace_func: FunctionBuilder,
    rules_func: LocalFunction,
    namespace_block: InstrSeqId,
    num_rules: usize,
    num_namespaces: usize,
    namespaces_per_func: usize,
    rules_per_func: usize,
    rules_func_size: u64,
}

impl WasmModuleBuilder {
    const RULES_FUNC_RET: [walrus::ValType; 1] = [I32; 1];
    const MAX_FUNC_INSTRS: u64 = 300_000;

    /// Creates a new module builder.
    pub fn new() -> Self {
        let config = walrus::ModuleConfig::new();
        let mut module = walrus::Module::with_config(config);
        let mut wasm_exports = FxHashMap::default();

        for export in super::wasm_exports() {
            let ty = module.types.add(
                export.func.walrus_args().as_slice(),
                export.func.walrus_results().as_slice(),
            );
            let fully_qualified_name = export.fully_qualified_mangled_name();
            let (func_id, _) = module.add_import_func(
                export.rust_module_path,
                fully_qualified_name.as_str(),
                ty,
            );
            wasm_exports.insert(fully_qualified_name, func_id);
        }

        // The main memory and the global variables are defined by the
        // module itself instead of being imported. This way the only
        // imports are host functions, which don't belong to any particular
        // store, so the linker can be built once and shared across scanners.
        let matching_patterns_bitmap_base = module.globals.add_local(
            I32,
            true,  // mutable
            false, // shared
            ConstExpr::Value(walrus::ir::Value::I32(0)),
        );

        // `filesize` is initialized to -1 (which means undefined) because
        // the file size is not known until some data is scanned.
        let filesize = module.globals.add_local(
            I64,
            true,  // mutable
            false, // shared
            ConstExpr::Value(walrus::ir::Value::I64(-1)),
        );

        // `pattern_search_done` is set to `true` when the Aho-Corasick
        // pattern search phase has been executed.
        let pattern_search_done = module.globals.add_local(
            I32,
            true,  // mutable
            false, // shared
            ConstExpr::Value(walrus::ir::Value::I32(0)),
        );

        let main_memory = module.memories.add_local(
            false, // shared
            false, // memory64
            1, None, None,
        );

        module.exports.add(
            "matching_patterns_bitmap_base",
            matching_patterns_bitmap_base,
        );
        module.exports.add("filesize", filesize);
        module.exports.add("pattern_search_done", pattern_search_done);
        module.exports.add("main_memory", main_memory);

        // Generate the function that checks if a pattern matched.
        let check_for_pattern_match = Self::gen_check_for_pattern_match(
            &mut module,
            main_memory,
            matching_patterns_bitmap_base,
        );

        let wasm_symbols = WasmSymbols {
            main_memory,
            check_for_pattern_match,
            check_for_pattern_range: Self::gen_check_for_pattern_range(
                &mut module,
                main_memory,
                matching_patterns_bitmap_base,
            ),
            filesize,
            pattern_search_done,
            i64_tmp_a: module.locals.add(I64),
            i64_tmp_b: module.locals.add(I64),
            i32_tmp: module.locals.add(I32),
            f64_tmp: module.locals.add(F64),
        };

        let mut namespace_func =
            FunctionBuilder::new(&mut module.types, &[], &[]);

        let rules_func = FunctionBuilder::new(
            &mut module.types,
            &[],
            &Self::RULES_FUNC_RET,
        )
        .local_func(Vec::new());

        // The main function receives no arguments and returns an I32.
        let main_func = FunctionBuilder::new(&mut module.types, &[], &[I32]);
        let namespace_block = namespace_func.dangling_instr_seq(None).id();

        Self {
            module,
            wasm_symbols,
            wasm_exports,
            main_func,
            namespace_func,
            rules_func,
            namespace_block,
            num_rules: 0,
            num_namespaces: 0,
            namespaces_per_func: 10,
            rules_per_func: 10,
            rules_func_size: 0,
        }
    }

    pub fn wasm_symbols(&self) -> WasmSymbols {
        self.wasm_symbols.clone()
    }

    /// Returns a hash map where keys are fully qualified mangled function
    /// names (i.e: `my_module.my_struct.my_func@ii@i`) and values are function
    /// identifiers returned by the `walrus` crate. ([`walrus::FunctionId`]).
    pub fn wasm_exports(&self) -> FxHashMap<String, FunctionId> {
        self.wasm_exports.clone()
    }

    /// Configure the number of YARA namespaces that will be put in each
    /// WASM function.
    pub fn namespaces_per_func(&mut self, n: usize) -> &mut Self {
        self.namespaces_per_func = n;
        self
    }

    /// Configure the number of YARA rules that will be put in each WASM
    /// function.
    pub fn rules_per_func(&mut self, n: usize) -> &mut Self {
        self.rules_per_func = n;
        self
    }

    /// Emits the WASM code for a YARA rule.
    ///
    /// The `emit_condition` closure receives an [`InstrSeqBuilder`] and must
    /// emit the code for the rule's condition, leaving an i32 in the stack
    /// with value 1 or 0 indicating whether the rule matched or not.
    ///
    /// Multiple rules (up to `self.rules_per_func`) are packed into a single
    /// WASM function (`self.rules_func`), provided the total number of
    /// instructions in the function does not exceed [`Self::MAX_FUNC_INSTRS`].
    /// If adding the new rule would push the current function over that limit,
    /// `emit_rule` either:
    /// - returns [`Error::FunctionTooLarge`] if the rule alone exceeds
    ///   [`Self::MAX_FUNC_INSTRS`], or
    /// - closes the current function and re-emits the rule into a new WASM
    ///   function if the rule fits on its own.
    pub fn emit_rule(
        &mut self,
        rule_id: RuleId,
        global: bool,
        mut emit_condition: impl FnMut(&mut InstrSeqBuilder),
    ) -> Result<(), Error> {
        // If the current WASM function already holds the maximum number of
        // rules per function, close it and start a fresh one.
        if self.num_rules == self.rules_per_func {
            self.finish_rule_func();
        }

        // Record the length of the top-level instruction sequence before
        // emitting this rule. Note that `func_body().instrs().len()` only
        // counts top-level instructions in the function's entry sequence (a
        // nested `block` or `if_else` counts as a single top-level entry),
        // which is the index needed by `truncate` to roll back the rule if
        // it doesn't fit.
        let num_instrs =
            self.rules_func.builder_mut().func_body().instrs().len();

        // Total number of instructions in `self.rules_func` (across all rules
        // already emitted into it) before emitting the current rule.
        let size_before = self.rules_func_size;

        self.emit_rule_into_current_func(rule_id, global, &mut emit_condition);

        // Unlike `func_body().instrs().len()`, `self.rules_func.size()`
        // traverses all nested blocks (`if_else`, `block`, `loop`) and returns
        // the total number of WASM instructions in `self.rules_func`.
        //
        // Because `self.rules_func` can already contain instructions from
        // earlier rules (`size_before`), and `emit_rule_into_current_func`
        // just appended the current rule's instructions to `self.rules_func`,
        // `size_after` is the combined size of all rules in `self.rules_func`.
        // Subtracting `size_before` gives `rule_size`, the number of
        // instructions emitted for the current rule alone.
        let size_after = self.rules_func.size();
        let rule_size = size_after - size_before;

        // Case 1: The rule by itself exceeds `MAX_FUNC_INSTRS`. Even if put
        // into an empty function of its own, it would still be too large.
        // Revert the instructions emitted for this rule while keeping the
        // current `rules_func` open for subsequent rules.
        if rule_size > Self::MAX_FUNC_INSTRS {
            self.rules_func
                .builder_mut()
                .func_body()
                .instrs_mut()
                .truncate(num_instrs);
            return Err(Error::FunctionTooLarge);
        }

        // Case 2: The rule fits within `MAX_FUNC_INSTRS` on its own, but
        // combined with the rules already present in `self.rules_func` the
        // function exceeds `MAX_FUNC_INSTRS`. Revert the rule from the
        // current function, finish the current function with the earlier
        // rules, and re-emit this rule into a fresh `rules_func`.
        if size_after > Self::MAX_FUNC_INSTRS {
            self.rules_func
                .builder_mut()
                .func_body()
                .instrs_mut()
                .truncate(num_instrs);
            self.finish_rule_func();
            self.emit_rule_into_current_func(
                rule_id,
                global,
                &mut emit_condition,
            );
            self.num_rules = 1;
            self.rules_func_size = rule_size;
            debug_assert_eq!(self.rules_func.size(), rule_size);
            return Ok(());
        }

        // Case 3: The rule fits in the current function alongside any
        // previously emitted rules.
        self.num_rules += 1;
        self.rules_func_size = size_after;

        Ok(())
    }

    /// Starts a new namespace.
    pub fn new_namespace(&mut self) {
        self.finish_rule_func();
        self.finish_namespace_block();
        if self.num_namespaces == self.namespaces_per_func {
            self.finish_namespace_func();
            self.num_namespaces = 0;
        }
        self.num_namespaces += 1;
    }

    /// Builds the WASM module and consumes the builder.
    pub fn build(mut self) -> walrus::Module {
        self.finish_rule_func();
        self.finish_namespace_block();
        self.finish_namespace_func();

        // Emit the last instruction for the main function, which consist
        // in putting the return value in the stack. The return value is
        // always 0.
        self.main_func.func_body().i32_const(0);

        let main_func =
            self.main_func.finish(Vec::new(), &mut self.module.funcs);

        self.module.exports.add("main", main_func);

        // WasmModuleBuilder::new adds to the WASM module all the functions
        // that are labeled as #[wasm_export] or #[module_export]. However,
        // not all the functions are used in the final WASM code because
        // (ie: some YARA modules are not imported by the rules). This removes
        // the functions that are not actually used, reducing the size of the
        // compiled rules.
        walrus::passes::gc::run(&mut self.module);

        self.module
    }
}

impl WasmModuleBuilder {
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

    /// Appends the WASM instructions for a single rule to the current
    /// `self.rules_func` without checking function size limits or updating
    /// rule counters.
    ///
    /// It first invokes `emit_condition` to emit the rule's condition (which
    /// leaves an `i32` with value 0 or 1 on the stack), and then emits the
    /// branching logic that records whether the rule matched (`rule_match`)
    /// or did not match (`rule_no_match`).
    fn emit_rule_into_current_func(
        &mut self,
        rule_id: RuleId,
        global: bool,
        mut emit_condition: impl FnMut(&mut InstrSeqBuilder),
    ) {
        let rule_no_match =
            self.function_id(wasm::export__rule_no_match.mangled_name);

        let rule_match =
            self.function_id(wasm::export__rule_match.mangled_name);

        let mut instr = self.rules_func.builder_mut().func_body();

        emit_condition(&mut instr);

        // Check if the result from the condition is zero (false).
        instr.unop(UnaryOp::I32Eqz).if_else(
            None,
            |then_| {
                // The condition is false. Call `rule_no_match` if the rule is
                // a global one, or if `rules-profiling` is enabled. The purpose
                // of calling `rule_no_match` for global rules is reverting any
                // previous matches that occurred in the same namespace. For
                // non-global rules calling `rule_no_match` is not necessary,
                // unless `rules-profiling` is enabled, in that case the purpose
                // is tracking the time spent evaluating the rule.
                if global {
                    then_
                        // Call `rule_no_match`.
                        .i32_const(rule_id.into())
                        .call(rule_no_match)
                        // Return 1.
                        //
                        // By returning 1 the function that contains the logic for this
                        // rule exits immediately, preventing that any other rule in the
                        // same namespace is executed.
                        //
                        // This guarantees that any global rule that returns false, forces
                        // any other rule in the same namespace to be false.
                        .i32_const(1)
                        .return_();
                } else {
                    #[cfg(feature = "rules-profiling")]
                    then_
                        // Call `rule_no_match`.
                        .i32_const(rule_id.into())
                        .call(rule_no_match);
                }
            },
            |else_| {
                // The condition is true, call `rule_match`.
                else_.i32_const(rule_id.into()).call(rule_match);
            },
        );
    }

    fn finish_namespace_block(&mut self) {
        if !self
            .namespace_func
            .instr_seq(self.namespace_block)
            .instrs()
            .is_empty()
        {
            // Add the current block to the namespace function and create a
            // new block.
            self.namespace_func
                .func_body()
                .instr(Block { seq: self.namespace_block });

            self.namespace_block =
                self.namespace_func.dangling_instr_seq(None).id();
        }
    }

    fn finish_namespace_func(&mut self) {
        let namespace_func = mem::replace(
            &mut self.namespace_func,
            FunctionBuilder::new(&mut self.module.types, &[], &[]),
        );

        self.namespace_block =
            self.namespace_func.dangling_instr_seq(None).id();

        self.main_func.func_body().call(
            self.module.funcs.add_local(namespace_func.local_func(Vec::new())),
        );
    }

    fn finish_rule_func(&mut self) {
        let mut rule_func = mem::replace(
            &mut self.rules_func,
            FunctionBuilder::new(
                &mut self.module.types,
                &[],
                &Self::RULES_FUNC_RET,
            )
            .local_func(Vec::new()),
        );

        self.num_rules = 0;
        self.rules_func_size = 0;

        if !rule_func.builder_mut().func_body().instrs().is_empty() {
            // The last instruction in a rules function leaves a 0 in the
            // stack as its return value. This is reached only when all
            // global rules match. If any global rules doesn't match, the
            // function exits early with a return value of 1.
            rule_func.builder_mut().func_body().i32_const(0);

            let mut namespace_block =
                self.namespace_func.instr_seq(self.namespace_block);

            namespace_block.call(self.module.funcs.add_local(rule_func));

            let namespace_block_id = namespace_block.id();

            // If the rules function returned 1 is because some global rule
            // didn't match, in this case we exit early from the namespace
            // block, preventing any other rule in the namespace from being
            // executed.
            namespace_block.br_if(namespace_block_id);
        }
    }

    fn gen_check_for_pattern_match(
        module: &mut Module,
        main_memory: MemoryId,
        matching_patterns_bitmap_base: GlobalId,
    ) -> FunctionId {
        // The function receives an I32 with the pattern ID, and returns an
        // I32 with values 0 or 1.
        let mut func = FunctionBuilder::new(&mut module.types, &[I32], &[I32]);

        let pattern_id = module.locals.add(I32);
        let tmp = module.locals.add(I32);

        let mut instr = func.func_body();

        // Put the pattern ID at the top of the stack.
        instr.local_get(pattern_id);

        // Divide by pattern ID by 8 for getting the byte offset relative to
        // the start of the bitmap.
        instr.i32_const(3);
        instr.binop(BinaryOp::I32ShrU);

        // Add the base of the bitmap for getting the final memory address.
        instr.global_get(matching_patterns_bitmap_base);
        instr.binop(BinaryOp::I32Add);

        // Load the byte that contains the ID-th bit.
        instr.load(
            main_memory,
            LoadKind::I32_8 { kind: ZeroExtend },
            MemArg { align: mem::size_of::<i8>() as u32, offset: 0 },
        );

        // At this point the byte is at the top of the stack. The byte will be
        // the first argument for the I32And instruction below.

        // Put 1 in the stack. This is the first argument to I32Shl.
        instr.i32_const(1);

        // Compute pattern_id % 8 and store the result back to temp variable,
        // but leaving a copy in the stack,
        instr.local_get(pattern_id);
        instr.i32_const(8);
        instr.binop(BinaryOp::I32RemU);
        instr.local_tee(tmp);

        // Compute (1 << (rule_id % 8))
        instr.binop(BinaryOp::I32Shl);

        // Compute byte & (1 << (rule_id % 8)) which clears all the bits except
        // the one we are interested in.
        instr.binop(BinaryOp::I32And);

        // Now shift the byte to the right, leaving the
        // interesting bit as the LSB. So the result is either
        // 1 or 0.
        instr.local_get(tmp);
        instr.binop(BinaryOp::I32ShrU);

        func.finish(vec![pattern_id], &mut module.funcs)
    }

    /// Like `pat_range_match`, but for patterns whose bits fit in a single
    /// 64-bit word. Avoids calling the host for most `of` expressions.
    fn gen_check_for_pattern_range(
        module: &mut Module,
        main_memory: MemoryId,
        matching_patterns_bitmap_base: GlobalId,
    ) -> FunctionId {
        let mut func =
            FunctionBuilder::new(&mut module.types, &[I32, I64, I64], &[I32]);
        let offset = module.locals.add(I32);
        let mask = module.locals.add(I64);
        let required = module.locals.add(I64);
        let count = module.locals.add(I64);

        func.func_body()
            .global_get(matching_patterns_bitmap_base)
            .local_get(offset)
            .binop(BinaryOp::I32Add)
            .load(
                main_memory,
                LoadKind::I64 { atomic: false },
                MemArg { align: 1, offset: 0 },
            )
            .local_get(mask)
            .binop(BinaryOp::I64And)
            .unop(UnaryOp::I64Popcnt)
            .local_tee(count)
            // `0 of them` means none. Compare as unsigned so a negative
            // quantifier can never be satisfied.
            .unop(UnaryOp::I64Eqz)
            .local_get(count)
            .local_get(required)
            .binop(BinaryOp::I64GeU)
            .local_get(required)
            .unop(UnaryOp::I64Eqz)
            .select(None);

        func.finish(vec![offset, mask, required], &mut module.funcs)
    }
}
