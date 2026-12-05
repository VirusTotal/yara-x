use std::cell::{RefCell, RefMut};
#[cfg(feature = "rules-profiling")]
use std::iter;
use std::marker::PhantomData;
use std::mem::transmute;
#[cfg(feature = "rules-profiling")]
use std::ops::AddAssign;
use std::ops::ControlFlow;
use std::ops::{Deref, Range, RangeInclusive};
use std::pin::Pin;
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::{cmp, mem, thread};

use base64::Engine;
use bitvec::order::Lsb0;
use bitvec::slice::BitSlice;
use bitvec::vec::BitVec;
use bstr::{BString, ByteSlice};
use indexmap::IndexMap;
use protobuf::{MessageDyn, MessageFull};
use rustc_hash::FxHashMap;
use smallvec::SmallVec;

use crate::compiler::{
    NamespaceId, PatternId, RegExpId, RuleId, Rules, SubPattern,
    SubPatternAtom, SubPatternFlags, SubPatternId,
};
use crate::errors::VariableError;
use crate::modules::ModuleState;
use crate::re::CodeLoc;
use crate::re::fast::FastVM;
use crate::re::hir::ChainedPatternGap;
use crate::re::thompson::PikeVM;
#[cfg(feature = "rules-profiling")]
use crate::scanner::ProfilingData;
use crate::scanner::matches::{
    AddResult, Match, PatternMatches, UnconfirmedMatch, UnconfirmedMatches,
};
use crate::scanner::{DataSnippets, ScanError, ScannedData};
use crate::scanner::{HEARTBEAT_COUNTER, INIT_HEARTBEAT};
use crate::types::{Array, Map, Struct, TypeValue};
use crate::wasm::MATCHING_RULES_BITMAP_BASE;
use crate::wasm::runtime::{
    AsContextMut, Global, Instance, Store, TypedFunc, Val,
};
use crate::{Variable, wasm};

#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    )
))]
use crate::teddy;

/// Represents the states in which a scanner can be.
pub(crate) enum ScanState<'a> {
    Idle,
    Timeout,
    ScanningData(ScannedData<'a>),
    ScanningBlock((usize, &'a [u8])),
    Finished(DataSnippets<'a>),
}

impl<'a> ScanState<'a> {
    /// Returns changes the current state to [`ScanState::Idle`] and returns
    /// the previous state.
    pub fn take(&mut self) -> ScanState<'a> {
        mem::replace(self, Self::Idle)
    }
}

/// Tracks the matches found during a scan.
pub(crate) struct MatchTracker<'r> {
    /// Contains the matches found so far.
    pub pattern_matches: PatternMatches,
    /// Contains matches for subpatterns that are part of a chain but
    /// the whole chain has not been confirmed yet
    pub unconfirmed_matches: FxHashMap<SubPatternId, UnconfirmedMatches>,
    /// Patterns that have been disabled, either because they have reached
    /// the maximum number of matches or because they are meant to be ignored
    /// during this scan because they belong to some rule that we know that
    /// can't match.
    pub disabled_patterns: BitVec,
    /// Patterns that reached the maximum number of matches allowed per
    /// pattern during the current scan. Any later matches of these patterns
    /// were dropped. Each pattern appears at most once.
    pub max_matches_reached: Vec<PatternId>,
    /// When scanning in multi-block mode, records the absolute ranges of
    /// matches newly inserted or extended during the current block so
    /// [`crate::scanner::blocks::Scanner`] can extract snippets in
    /// `O(block_matches)` time without rescanning historical matches.
    pub block_matches: Option<Vec<Range<usize>>>,
    /// The rules that are being used during the scan.
    pub compiled_rules: &'r Rules,
    /// Indicates whether fast mode is enabled. In fast mode the scanner
    /// only looks for the first match of each pattern, unless the condition
    /// requires tracking all the matches (i.e: the condition relies on the
    /// total number of matches). The drawback is that the user can't retrieve
    /// all the matches for a give pattern.
    pub fast_scan: bool,
    /// When [`HEARTBEAT_COUNTER`] is greater than or equal to this value, the
    /// scan is aborted due to a timeout.
    pub deadline: u64,
}

impl MatchTracker<'_> {
    /// Returns true if the deadline for the current scan has been reached.
    #[inline]
    pub(crate) fn deadline_reached(&self) -> bool {
        HEARTBEAT_COUNTER.load(Ordering::Relaxed) >= self.deadline
    }
}

/// Structure that holds information about WASM memories and variables used
/// during the scan.
pub(crate) struct WasmState {
    pub module: Option<Instance>,
    pub main_func: Option<TypedFunc<(), i32>>,
    pub main_memory: Option<wasm::runtime::Memory>,
    pub filesize: Option<Global>,
    pub pattern_search_done: Option<Global>,
    pub store: NonNull<Store<ScanContext<'static, 'static>>>,
    pub num_rules: u32,
    pub num_patterns: u32,
}

impl WasmState {
    #[inline]
    pub(crate) fn store_mut<'a>(
        &mut self,
    ) -> &'a mut Store<ScanContext<'static, 'static>> {
        unsafe { self.store.as_mut() }
    }

    /// Returns an immutable [`BitSlice`] of length `self.num_rules` backed by
    /// the matching-rules bitmap in WASM linear memory.
    #[inline]
    pub(crate) fn rules_bitmap(&self) -> &BitSlice<u8, Lsb0> {
        let num_rules = self.num_rules as usize;
        let main_mem =
            self.main_memory.unwrap().data(unsafe { self.store.as_ref() });
        let base = MATCHING_RULES_BITMAP_BASE as usize;
        let bits = BitSlice::<u8, Lsb0>::from_slice(
            &main_mem[base..base + num_rules.div_ceil(8)],
        );
        &bits[0..num_rules]
    }

    /// Returns a mutable [`BitSlice`] of length `self.num_rules` backed by the
    /// matching-rules bitmap in WASM linear memory.
    #[inline]
    pub(crate) fn rules_bitmap_mut(&mut self) -> &mut BitSlice<u8, Lsb0> {
        let num_rules = self.num_rules as usize;
        let store = unsafe { self.store.as_mut() };
        let main_mem = self.main_memory.unwrap().data_mut(store);
        let base = MATCHING_RULES_BITMAP_BASE as usize;
        let bits = BitSlice::<u8, Lsb0>::from_slice_mut(
            &mut main_mem[base..base + num_rules.div_ceil(8)],
        );
        &mut bits[0..num_rules]
    }

    /// Returns a mutable [`BitSlice`] of length `self.num_patterns` backed by
    /// the matching-patterns bitmap in WASM linear memory (immediately
    /// following the matching-rules bitmap).
    #[inline]
    pub(crate) fn patterns_bitmap_mut(&mut self) -> &mut BitSlice<u8, Lsb0> {
        let num_rules = self.num_rules as usize;
        let num_patterns = self.num_patterns as usize;
        let store = unsafe { self.store.as_mut() };
        let main_mem = self.main_memory.unwrap().data_mut(store);
        let base = MATCHING_RULES_BITMAP_BASE as usize + num_rules.div_ceil(8);
        let bits = BitSlice::<u8, Lsb0>::from_slice_mut(
            &mut main_mem[base..base + num_patterns.div_ceil(8)],
        );
        &mut bits[0..num_patterns]
    }

    /// Zeroes both the matching-rules and matching-patterns bitmaps in WASM
    /// linear memory in a single contiguous byte fill.
    #[inline]
    pub(crate) fn clear_bitmaps(&mut self) {
        let num_rules = self.num_rules as usize;
        let num_patterns = self.num_patterns as usize;
        let store = unsafe { self.store.as_mut() };
        let mem = self.main_memory.unwrap().data_mut(store);
        let base = MATCHING_RULES_BITMAP_BASE as usize;
        let len = num_rules.div_ceil(8) + num_patterns.div_ceil(8);
        mem[base..base + len].fill(0);
    }
}

/// Structure that holds information about the current scan.
pub struct ScanContext<'r, 'd> {
    /// WASM state.
    pub(crate) wasm: WasmState,
    /// Map where keys are object handles and values are objects used during
    /// the evaluation of rule conditions. Handles are opaque integer values
    /// that can be passed to and received from WASM code. Each handle identify
    /// an object (string, struct, array or map).
    pub(crate) runtime_objects: FxHashMap<RuntimeObjectHandle, RuntimeObject>,
    /// The time that can be spent in a scan operation, including the
    /// execution of the rule conditions.
    pub(crate) scan_timeout: Option<Duration>,
    /// The number of bytes at the left and right of the matching data
    /// that is stored to provide additional context about where the match
    /// was found.
    pub(crate) match_context_size: usize,
    /// The current state of the scanner.
    pub(crate) scan_state: ScanState<'d>,
    /// Vector containing the IDs of the rules that matched, including both
    /// global and non-global ones. The rules are added first to the
    /// `matching_rules_per_ns` map, and then moved to this vector
    /// once the scan finishes.
    pub(crate) matching_rules: Vec<RuleId>,
    /// Map containing the IDs of rules that matched. Using an `IndexMap`
    /// because we want to keep the insertion order, so that rules in
    /// namespaces that were declared first, appear first in scan results.
    pub(crate) matching_rules_per_ns: IndexMap<NamespaceId, Vec<RuleId>>,
    /// Number of private rules that have matched. This will be equal to or
    /// less than the length of `matching_rules`.
    pub(crate) num_matching_private_rules: usize,
    /// Compiled rules for this scan.
    pub(crate) compiled_rules: &'r Rules,
    /// Structure that contains top-level symbols, like module names
    /// and external variables. Symbols are normally looked up in this
    /// structure, except if `current_struct` is set to some other
    /// structure that overrides `root_struct`.
    pub(crate) root_struct: Struct,
    /// Currently active structure that overrides the `root_struct` if
    /// set.
    pub(crate) current_struct: Option<Rc<Struct>>,
    /// Hash map that contains the protobuf messages returned by YARA modules.
    /// Keys are the fully qualified protobuf message name, and values are
    /// the message returned by the main function of the corresponding module.
    pub(crate) module_outputs: FxHashMap<String, Box<dyn MessageDyn>>,
    /// Hash map that contains the protobuf messages that has been explicitly
    /// provided by the user to be used as module outputs during the next scan
    /// operation. Keys are the fully qualified protobuf message names, and
    /// values are the protobuf messages set with [`Scanner::set_module_output`].
    pub(crate) user_provided_module_outputs:
        FxHashMap<String, Box<dyn MessageDyn>>,
    /// Per-scan state kept by modules (such as memoized function results and
    /// parsed module metadata). Cleared in [`Self::reset`] before every scan.
    pub(crate) module_state: RefCell<ModuleState>,
    /// Match tracker structure that holds unconfirmed and confirmed matches.
    pub(crate) tracker: MatchTracker<'r>,
    /// Engines for custom base64 alphabets used by base64 string modifiers.
    ///
    /// These engines are derived from rule literals and reused across scans.
    pub(crate) custom_base64_engine_cache:
        Vec<(u32, base64::engine::GeneralPurpose)>,
    /// Callback invoked every time a YARA rule calls `console.log`.
    pub(crate) console_log: Option<Box<dyn FnMut(String) + 'r>>,
    /// Virtual Machines used for executing regexps.
    pub(crate) vm: VM<'r>,
    /// Hash map that tracks the time spend on each pattern. Keys are pattern
    /// PatternIds and values are the cumulative time spent on verifying each
    /// pattern.
    #[cfg(feature = "rules-profiling")]
    pub(crate) time_spent_in_pattern: FxHashMap<PatternId, u64>,
    /// Time spent evaluating each rule. This vector has one entry per rule,
    /// which is the number of nanoseconds spent evaluating the rule.
    #[cfg(feature = "rules-profiling")]
    pub(crate) time_spent_in_rule: Vec<u64>,
    /// The time at which the evaluation of the current rule started.
    #[cfg(feature = "rules-profiling")]
    pub(crate) rule_execution_start_time: u64,
    /// The ID of the last rule whose condition was executed.
    #[cfg(feature = "rules-profiling")]
    pub(crate) last_executed_rule: Option<RuleId>,
    /// Clock used for measuring the time spend on each pattern.
    #[cfg(any(feature = "rules-profiling", feature = "logging"))]
    pub(crate) clock: quanta::Clock,
}

#[cfg(feature = "rules-profiling")]
impl ScanContext<'_, '_> {
    /// Returns the slowest N rules.
    ///
    /// Profiling has an accumulative effect. When the scanner is used for
    /// scanning multiple files the times add up.
    pub(crate) fn slowest_rules(&self, n: usize) -> Vec<ProfilingData<'_>> {
        debug_assert_eq!(
            self.compiled_rules.num_rules(),
            self.time_spent_in_rule.len()
        );

        let mut result = Vec::with_capacity(self.compiled_rules.num_rules());

        for (rule, condition_exec_time) in iter::zip(
            self.compiled_rules.rules().iter(),
            self.time_spent_in_rule.iter(),
        ) {
            let mut pattern_matching_time = 0;
            for p in rule.patterns.iter() {
                if let Some(d) = self.time_spent_in_pattern.get(&p.pattern_id)
                {
                    pattern_matching_time += *d;
                }
            }

            // Don't track rules that took less 100ms.
            if condition_exec_time + pattern_matching_time > 100_000_000 {
                let namespace = self
                    .compiled_rules
                    .ident_pool()
                    .get(rule.namespace_ident_id)
                    .unwrap();

                let rule = self
                    .compiled_rules
                    .ident_pool()
                    .get(rule.ident_id)
                    .unwrap();

                result.push(ProfilingData {
                    namespace,
                    rule,
                    condition_exec_time: Duration::from_nanos(
                        *condition_exec_time,
                    ),
                    pattern_matching_time: Duration::from_nanos(
                        pattern_matching_time,
                    ),
                });
            }
        }

        // Sort the results by the time spent on each rule, in descending
        // order.
        result.sort_by(|a, b| {
            let a_time = a.pattern_matching_time + a.condition_exec_time;
            let b_time = b.pattern_matching_time + b.condition_exec_time;

            b_time.cmp(&a_time)
        });
        result.truncate(n);
        result
    }

    /// Clears profiling information.
    pub(crate) fn clear_profiling_data(&mut self) {
        self.time_spent_in_rule.fill(0);
        self.time_spent_in_pattern.clear();
    }
}

impl ScanContext<'_, '_> {
    const DEFAULT_SCAN_TIMEOUT: u64 = 315_360_000;

    /// Returns a slice with the data being scanned.
    ///
    /// Returns `None` if the current scan state is not [`ScanState::ScanningData`].
    /// Particularly, if the state is [`ScanState::ScanningBlock`] the result is
    /// `None`.
    pub(crate) fn scanned_data(&self) -> Option<&[u8]> {
        match &self.scan_state {
            ScanState::ScanningData(data) => Some(data.as_ref()),
            _ => None,
        }
    }

    #[inline]
    pub(crate) fn wasm_store_mut<'a>(
        &mut self,
    ) -> &'a mut Store<ScanContext<'static, 'static>> {
        self.wasm.store_mut()
    }

    /// Returns true if the regular expression identified by the given
    /// [`RegExpId`] matches `haystack`.
    pub(crate) fn regexp_matches(
        &self,
        regexp_id: RegExpId,
        haystack: &[u8],
    ) -> bool {
        self.compiled_rules.get_regexp(regexp_id).is_match(haystack)
    }

    /// Returns true if any regular expression belonging to the given
    /// [`RegExpSetId`] matches `haystack`.
    pub(crate) fn regex_set_matches(
        &self,
        set_id: crate::compiler::RegExpSetId,
        haystack: &[u8],
    ) -> bool {
        // The compiled set automaton is cached on the shared `Rules`, so it is
        // built once and reused by every scanner. If the set could not be
        // compiled into a single automaton, fall back to matching each
        // individual regexp.
        if let Some(regex_set) = self.compiled_rules.get_regex_set(set_id) {
            return regex_set.is_match(haystack);
        }

        self.compiled_rules.get_regex_set_ids(set_id).is_some_and(|re_ids| {
            re_ids.iter().any(|&re_id| self.regexp_matches(re_id, haystack))
        })
    }

    /// Returns the protobuf struct produced by a module.
    ///
    /// The main function of a module returns a protobuf message with data
    /// produced by the module for the current scan. Accessing this data
    /// from some other function exported by the module is useful in certain
    /// cases, and that's the purpose of this function.
    ///
    /// This function is generic over `T`, where `T` is some protobuf message
    /// type.
    ///
    /// # Example
    ///
    /// ```ignore
    /// use crate::modules::protos::my_module::MyModuleProto;
    /// let module_data: MyModuleProto = ctx.module_data::<MyModuleProto>()
    /// ```
    pub(crate) fn module_output<T: MessageFull>(&self) -> Option<&T> {
        let m = self.module_outputs.get(T::descriptor().full_name())?.as_ref();
        <dyn MessageDyn>::downcast_ref(m)
    }

    /// Returns the state of type `T` kept by a module for the current scan.
    ///
    /// Initialized with `T::default()` on first access unless the module's
    /// `main` function already populated it via `ModuleContext::module_state`.
    #[allow(dead_code)]
    pub(crate) fn module_state<T>(&self) -> RefMut<'_, T>
    where
        T: Default + Send + Sync + 'static,
    {
        RefMut::map(self.module_state.borrow_mut(), ModuleState::get_mut)
    }

    pub(crate) fn console_log(&mut self, message: String) {
        if let Some(console_log) = &mut self.console_log {
            console_log(message)
        }
    }

    /// Sets the value of a global variable.
    pub(crate) fn set_global<T: TryInto<Variable>>(
        &mut self,
        ident: &str,
        value: T,
    ) -> Result<&mut Self, VariableError>
    where
        VariableError: From<<T as TryInto<Variable>>::Error>,
    {
        if let Some(field) = self.root_struct.field_by_name_mut(ident) {
            let variable: Variable = value.try_into()?;
            let type_value: TypeValue = variable.into();
            // The new type must match the old one.
            if type_value.eq_type(field.type_value()) {
                *field.type_value_mut() = type_value;
            } else {
                return Err(VariableError::InvalidType {
                    variable: ident.to_string(),
                    expected_type: field.type_value().ty().to_string(),
                    actual_type: type_value.ty().to_string(),
                });
            }
        } else {
            return Err(VariableError::Undefined(ident.to_string()));
        }

        Ok(self)
    }

    #[inline]
    fn store_rc<T>(
        &mut self,
        rc: Rc<T>,
        wrap: fn(Rc<T>) -> RuntimeObject,
    ) -> RuntimeObjectHandle {
        let handle = RuntimeObjectHandle(Rc::as_ptr(&rc) as i64);
        self.runtime_objects.entry(handle).or_insert_with(|| wrap(rc));
        handle
    }

    pub(crate) fn store_struct(
        &mut self,
        s: Rc<Struct>,
    ) -> RuntimeObjectHandle {
        self.store_rc(s, RuntimeObject::Struct)
    }

    pub(crate) fn store_array(&mut self, a: Rc<Array>) -> RuntimeObjectHandle {
        self.store_rc(a, RuntimeObject::Array)
    }

    pub(crate) fn store_map(&mut self, m: Rc<Map>) -> RuntimeObjectHandle {
        self.store_rc(m, RuntimeObject::Map)
    }

    pub(crate) fn store_string(
        &mut self,
        s: Rc<BString>,
    ) -> RuntimeObjectHandle {
        self.store_rc(s, RuntimeObject::String)
    }

    /// Gets the value of the global variable `filesize`.
    pub(crate) fn get_filesize(&mut self) -> i64 {
        self.wasm.filesize.unwrap().get(self.wasm_store_mut()).i64().unwrap()
    }

    /// Set the value of the global variable `filesize`.
    pub(crate) fn set_filesize(&mut self, filesize: i64) {
        self.wasm
            .filesize
            .unwrap()
            .set(self.wasm_store_mut(), Val::I64(filesize))
            .unwrap();
    }

    /// Sets the value of the flag that indicates if the pattern search
    /// phase was already executed.
    pub(crate) fn set_pattern_search_done(&mut self, done: bool) {
        self.wasm
            .pattern_search_done
            .unwrap()
            .set(self.wasm_store_mut(), Val::I32(done as i32))
            .unwrap();
    }

    /// Sets a timeout for scan operations.
    pub(crate) fn set_timeout(&mut self, timeout: Duration) -> &mut Self {
        self.scan_timeout = Some(timeout);
        self
    }

    /// Returns true if the deadline for the current scan has been reached.
    #[inline]
    pub(crate) fn deadline_reached(&self) -> bool {
        self.tracker.deadline_reached()
    }

    /// Invokes the main function, which evaluates the rules' conditions. It
    /// calls ScanContext::search_for_patterns (which does the Aho-Corasick
    /// scanning) only if necessary.
    ///
    /// This will return [ScanError::Timeout], if a timeout occurs while
    /// searching for patterns or evaluating the conditions.
    pub(crate) fn eval_conditions(&mut self) -> Result<(), ScanError> {
        // Save the time in which the evaluation started.
        #[cfg(feature = "rules-profiling")]
        {
            self.rule_execution_start_time = self.clock.raw();
        }
        // Invoke the main function, which evaluates the rules' conditions. It
        // calls ScanContext::search_for_patterns (which does the Aho-Corasick
        // scanning) only if necessary.
        //
        // This will return Err(ScanError::Timeout), when the scan timeout is
        // reached while WASM code is being executed.
        let store = self.wasm_store_mut();
        let eval_result =
            self.wasm.main_func.as_ref().unwrap().call(store, ());

        #[cfg(feature = "rules-profiling")]
        if eval_result.is_err() {
            // If a timeout occurs, the methods `ctx.track_rule_no_match` or
            // `ctx.track_rule_match` may not be invoked for the currently
            // executing rule. This means that the time spent within that rule
            // has not been recorded yet, so we need to update it here.
            //
            // The ID of the rule that was running during the timeout can be
            // determined as the one immediately following the last executed
            // rule, based on the assumption that rules are processed in a
            // strictly ascending ID order.
            //
            // Additionally, if the timeout happens after `ctx.last_executed_rule`
            // has been updated with the last rule ID, we might end up calling
            // `update_time_spent_in_rule` with an ID that is off by one.
            // However, this function is designed to handle such cases
            // gracefully.
            self.update_time_spent_in_rule(
                self.last_executed_rule
                    .map_or(RuleId::from(0), |rule_id| rule_id.next()),
            );
        }

        #[cfg(all(feature = "rules-profiling", feature = "logging"))]
        {
            let most_expensive_rules = self.slowest_rules(10);
            if !most_expensive_rules.is_empty() {
                log::info!("Most expensive rules:");
                for profiling_data in most_expensive_rules {
                    log::info!("+ namespace: {}", profiling_data.namespace);
                    log::info!("  rule: {}", profiling_data.rule);
                    log::info!(
                        "  pattern matching time: {:?}",
                        profiling_data.pattern_matching_time
                    );
                    log::info!(
                        "  condition execution time: {:?}",
                        profiling_data.condition_exec_time
                    );
                }
            }
        }

        // `matching_rules` must be empty at this point. Matching rules were
        // being tracked by the `matching_rules_per_ns` map, but we are about
        // to move them to `matching_rules` while leaving the map empty.
        assert!(self.matching_rules.is_empty());

        // Move the matching rules to the `matching_rules` vector, leaving the
        // `matching_rules_per_ns` map empty.
        for rules in self.matching_rules_per_ns.values_mut() {
            for rule_id in rules.drain(0..) {
                self.matching_rules.push(rule_id);
            }
        }

        // The WASM code that evaluates the conditions returns
        // `ScanError::Timeout` if a timeout occurs during its execution.
        // However, a timeout may also happen while `search_for_patterns`
        // is running. In that case, the function returns `Ok(0)` but the
        // scan state is updated to `ScanState::Timeout`.
        match eval_result {
            Ok(0) => match self.scan_state {
                ScanState::Timeout => Err(ScanError::Timeout),
                _ => Ok(()),
            },
            Ok(v) => panic!("WASM main returned: {v}"),
            Err(err) if err.is::<ScanError>() => {
                Err(err.downcast::<ScanError>().unwrap())
            }
            Err(err) => panic!(
                "unexpected error while executing WASM main function: {err}"
            ),
        }
    }

    /// Resets the scan context to its initial state, making it ready for
    /// another scan.
    ///
    /// This clears all the information generated during the previous scan and
    /// resets the deadline for timeouts.
    pub(crate) fn reset(&mut self) {
        self.scan_state = ScanState::Idle;

        // Free all runtime objects left around by previous scans.
        self.runtime_objects.clear();

        // Clear the set that tracks the patterns that has been disabled.
        self.tracker.disabled_patterns.fill(false);
        self.tracker.max_matches_reached.clear();

        self.tracker.unconfirmed_matches.clear();
        if let Some(bm) = &mut self.tracker.block_matches {
            bm.clear();
        }
        self.num_matching_private_rules = 0;

        // Clear the value of `current_struct` as it may contain a reference
        // to some struct.
        self.current_struct = None;

        // Clear module outputs from previous scans.
        self.module_outputs.clear();

        // Discard per-scan module state from previous scans.
        self.module_state.get_mut().clear();

        // Move the matching rules to the `matching_rules` vector, leaving the
        // `matching_rules_per_ns` map empty.
        for rules in self.matching_rules_per_ns.values_mut() {
            for rule_id in rules.drain(0..) {
                self.matching_rules.push(rule_id);
            }
        }

        // If some pattern or rule matched, clear the matches. Notice that a
        // rule may match without any pattern being matched, because there
        // are rules without patterns, or that match if the pattern is not
        // found.
        if !self.tracker.pattern_matches.is_empty()
            || !self.matching_rules.is_empty()
        {
            self.tracker.pattern_matches.clear();
            self.matching_rules.clear();
            self.wasm.clear_bitmaps();
        }

        // Timeout in seconds. This is either the value provided by the user or
        // 315.360.000 which is the number of seconds in a year. Using u64::MAX
        // doesn't work because this value is added to the current epoch, and
        // will cause an overflow. We need an integer large enough, but that
        // has room before the u64 limit is reached. For this same reason if
        // the user specifies a value larger than 315.360.000 we limit it to
        // 315.360.000 anyway. One year should be enough, I hope you don't plan
        // to run a YARA scan that takes longer.
        let timeout_secs =
            self.scan_timeout.map_or(Self::DEFAULT_SCAN_TIMEOUT, |t| {
                cmp::min(
                    t.as_secs_f32().ceil() as u64,
                    Self::DEFAULT_SCAN_TIMEOUT,
                )
            });

        self.tracker.deadline =
            HEARTBEAT_COUNTER.load(Ordering::Relaxed) + timeout_secs;

        let wasm_store = self.wasm_store_mut();

        // Sets the deadline for the WASM store. The WASM main function
        // will abort if the deadline is reached while the function is being
        // executed.
        wasm_store.set_epoch_deadline(timeout_secs);
        wasm_store.epoch_deadline_callback(|_| Err(ScanError::Timeout.into()));

        // If some timeout was specified, start the heartbeat thread, if
        // not previously started. The heartbeat thread increments the WASM
        // engine epoch and HEARTBEAT_COUNTER every second. There's a single
        // instance of this thread, independently of the number of concurrent
        // scans.
        if self.scan_timeout.is_some() {
            INIT_HEARTBEAT.call_once(|| {
                thread::spawn(|| {
                    loop {
                        thread::sleep(Duration::from_secs(1));
                        wasm::get_engine().increment_epoch();
                        HEARTBEAT_COUNTER
                            .try_update(
                                Ordering::SeqCst,
                                Ordering::SeqCst,
                                |x| Some(x + 1),
                            )
                            .unwrap();
                    }
                });
            });
        }
    }

    /// Update the time spent in the rule with the given ID, the time is
    /// increased by the time elapsed since `rule_execution_start_time`.
    #[cfg(feature = "rules-profiling")]
    pub(crate) fn update_time_spent_in_rule(&mut self, rule_id: RuleId) {
        // The RuleId is not guaranteed to be a valid one. It may be larger
        // than the last RuleId, so we can't assume that the `get_mut` will
        // be successful.
        if let Some(time_spend_in_rule) =
            self.time_spent_in_rule.get_mut::<usize>(rule_id.into())
        {
            time_spend_in_rule.add_assign(self.clock.delta_as_nanos(
                self.rule_execution_start_time,
                self.clock.raw(),
            ));
        }
    }

    /// Called during the scan process when a rule didn't match.
    pub(crate) fn track_rule_no_match(&mut self, rule_id: RuleId) {
        #[cfg(feature = "rules-profiling")]
        {
            self.last_executed_rule = Some(rule_id);
            self.update_time_spent_in_rule(rule_id);
        }

        let rule = self.compiled_rules.get(rule_id);

        // If the rule is global, all the rules in the same namespace that
        // matched previously must be removed from the `matching_rules_per_ns`
        // map. Also, their corresponding bits in the matching rules bitmap must
        // be cleared, and `num_matching_private_rules` must be decremented if
        // the rule was private.
        if rule.is_global
            && let Some(rules) =
                self.matching_rules_per_ns.get_mut(&rule.namespace_id)
        {
            let bits = self.wasm.rules_bitmap_mut();

            for rule_id in rules.drain(0..) {
                if self.compiled_rules.get(rule_id).is_private {
                    self.num_matching_private_rules -= 1;
                }
                bits.set(rule_id.into(), false);
            }
        }

        // Save the time in which the evaluation of the next rule started.
        #[cfg(feature = "rules-profiling")]
        {
            self.rule_execution_start_time = self.clock.raw();
        }
    }

    /// Called during the scan process when a rule has matched for tracking
    /// the matching rules.
    pub(crate) fn track_rule_match(&mut self, rule_id: RuleId) {
        #[cfg(feature = "rules-profiling")]
        {
            self.last_executed_rule = Some(rule_id);
            self.update_time_spent_in_rule(rule_id);
        }

        let rule = self.compiled_rules.get(rule_id);

        #[cfg(feature = "logging")]
        log::debug!(
            "Rule match: {}:{}  {:?}",
            self.compiled_rules
                .ident_pool()
                .get(rule.namespace_ident_id)
                .unwrap(),
            self.compiled_rules.ident_pool().get(rule.ident_id).unwrap(),
            rule_id,
        );

        self.matching_rules_per_ns
            .entry(rule.namespace_id)
            .or_default()
            .push(rule_id);

        if rule.is_private {
            self.num_matching_private_rules += 1;
        }

        // The RuleId-th bit in the `rule_matches` bit vector is set to 1.
        self.wasm.rules_bitmap_mut().set(rule_id.into(), true);

        // Save the time in which the evaluation of the next rule started.
        #[cfg(feature = "rules-profiling")]
        {
            self.rule_execution_start_time = self.clock.raw();
        }
    }

    /// The Aho-Corasick search loop.
    pub(crate) fn ac_search_loop(
        &mut self,
        base: usize,
        data: &[u8],
    ) -> Result<(), ScanError> {
        let ac = self.compiled_rules.ac_automaton();

        #[cfg(feature = "logging")]
        let mut atom_matches = 0_usize;

        match &ac.teddy {
            // Use the Teddy algorithm if it was possible to create a Teddy
            // matcher and the data being scanned is long enough.
            Some(teddy) if data.len() >= teddy.minimum_len() => {
                match teddy.find_overlapping(
                    data,
                    0,
                    |m| -> ControlFlow<ScanError> {
                        if self.deadline_reached() {
                            return ControlFlow::Break(ScanError::Timeout);
                        }
                        #[cfg(feature = "logging")]
                        {
                            atom_matches += 1;
                        }
                        let match_offset =
                            m.start() as usize - data.as_ptr() as usize;

                        self.handle_atom_match(
                            m.pattern() as usize,
                            match_offset,
                            base,
                            data,
                        );

                        ControlFlow::Continue(())
                    },
                ) {
                    ControlFlow::Continue(_) => {}
                    ControlFlow::Break(err) => {
                        return Err(err);
                    }
                }
            }
            // Otherwise use the Aho-Corasick algorithm.
            _ => {
                for ac_match in ac.daachorse.find_overlapping_iter(data) {
                    if self.deadline_reached() {
                        return Err(ScanError::Timeout);
                    }
                    #[cfg(feature = "logging")]
                    {
                        atom_matches += 1;
                    }
                    self.handle_atom_match(
                        ac_match.value() as usize,
                        ac_match.start(),
                        base,
                        data,
                    );
                }
            }
        }

        #[cfg(feature = "logging")]
        log::info!("Atom matches: {}", atom_matches);

        // The deadline may have been reached while verifying the last atom
        // match (for instance inside `verify_chain_of_matches` or
        // `verify_regexp`), leaving matches only partially updated.
        if self.deadline_reached() {
            return Err(ScanError::Timeout);
        }

        Ok(())
    }

    #[inline(always)]
    fn handle_atom_match(
        &mut self,
        atom_idx: usize,
        match_start: usize,
        base: usize,
        scanned_data: &[u8],
    ) {
        let atoms = self.compiled_rules.atoms();
        let atom = unsafe { atoms.get_unchecked(atom_idx) };

        // Subtract the backtrack value from the offset where the atom
        // matched. If the result is negative the atom can't be inside
        // the scanned data and therefore is not a match.
        let atom_pos = if let Some(atom_pos) =
            match_start.checked_sub(atom.backtrack())
        {
            atom_pos
        } else {
            return;
        };

        let sub_pattern_id = atom.sub_pattern_id();
        let (pattern_id, sub_pattern) =
            &self.compiled_rules.get_sub_pattern(sub_pattern_id);

        if self.tracker.disabled_patterns[usize::from(*pattern_id)] {
            return;
        }

        #[cfg(feature = "rules-profiling")]
        let verification_start = self.clock.raw();

        #[cfg(feature = "exact-atoms")]
        if atom.is_exact() {
            let flags = match sub_pattern {
                SubPattern::Literal { flags, .. }
                | SubPattern::LiteralChainHead { flags, .. }
                | SubPattern::LiteralChainTail { flags, .. }
                | SubPattern::LiteralWithMask { flags, .. }
                | SubPattern::Regexp { flags, .. }
                | SubPattern::RegexpChainHead { flags, .. }
                | SubPattern::RegexpChainTail { flags, .. } => flags,
                _ => unreachable!(),
            };

            let match_range = atom_pos..atom_pos + atom.len();

            if verify_full_word(scanned_data, &match_range, *flags, None) {
                handle_sub_pattern_match(
                    &mut self.tracker,
                    &mut self.wasm,
                    sub_pattern_id,
                    sub_pattern,
                    *pattern_id,
                    Match::with_base(base, match_range),
                );
            }

            #[cfg(feature = "rules-profiling")]
            {
                let time_spent = self
                    .clock
                    .delta_as_nanos(verification_start, self.clock.raw());

                self.time_spent_in_pattern
                    .entry(*pattern_id)
                    .and_modify(|t| {
                        t.add_assign(time_spent);
                    })
                    .or_insert(time_spent);
            }

            return;
        }

        match sub_pattern {
            SubPattern::Literal { pattern, flags, .. }
            | SubPattern::LiteralChainHead { pattern, flags, .. } => {
                let pattern = self
                    .compiled_rules
                    .literal_pool()
                    .get_bytes(*pattern)
                    .unwrap();

                if verify_literal(pattern, scanned_data, atom_pos, *flags) {
                    handle_sub_pattern_match(
                        &mut self.tracker,
                        &mut self.wasm,
                        sub_pattern_id,
                        sub_pattern,
                        *pattern_id,
                        Match::with_base(
                            base,
                            atom_pos..atom_pos + pattern.len(),
                        ),
                    );
                }
            }
            SubPattern::LiteralChainTail {
                pattern,
                chained_to,
                gap,
                flags,
            } => {
                if within_valid_distance(
                    &self.tracker,
                    *chained_to,
                    base + atom_pos,
                    gap,
                ) {
                    let pattern = self
                        .compiled_rules
                        .literal_pool()
                        .get_bytes(*pattern)
                        .unwrap();

                    if verify_literal(pattern, scanned_data, atom_pos, *flags)
                    {
                        handle_sub_pattern_match(
                            &mut self.tracker,
                            &mut self.wasm,
                            sub_pattern_id,
                            sub_pattern,
                            *pattern_id,
                            Match::with_base(
                                base,
                                atom_pos..atom_pos + pattern.len(),
                            ),
                        );
                    }
                }
            }
            SubPattern::LiteralWithMask { pattern, mask, flags } => {
                let pattern = self
                    .compiled_rules
                    .literal_pool()
                    .get_bytes(*pattern)
                    .unwrap();

                let mask = self
                    .compiled_rules
                    .literal_pool()
                    .get_bytes(*mask)
                    .unwrap();

                debug_assert_eq!(pattern.len(), mask.len());

                let match_range = atom_pos..atom_pos + pattern.len();

                match scanned_data.get(match_range.start..match_range.end) {
                    Some(match_data)
                        if verify_literal_with_mask(
                            match_data, pattern, mask,
                        ) && (!flags.intersects(
                            SubPatternFlags::FullwordLeft
                                | SubPatternFlags::FullwordRight,
                        ) || verify_full_word(
                            scanned_data,
                            &match_range,
                            *flags,
                            None,
                        )) =>
                    {
                        handle_sub_pattern_match(
                            &mut self.tracker,
                            &mut self.wasm,
                            sub_pattern_id,
                            sub_pattern,
                            *pattern_id,
                            Match::with_base(base, match_range),
                        );
                    }
                    _ => {}
                };
            }
            SubPattern::Regexp { flags, .. }
            | SubPattern::RegexpChainHead { flags, .. } => verify_regexp(
                &mut self.vm,
                scanned_data,
                atom_pos,
                atom,
                *flags,
                |match_range| {
                    if self.tracker.deadline_reached() {
                        return ControlFlow::Break(());
                    }
                    handle_sub_pattern_match(
                        &mut self.tracker,
                        &mut self.wasm,
                        sub_pattern_id,
                        sub_pattern,
                        *pattern_id,
                        Match::with_base(base, match_range),
                    );
                    if self.tracker.deadline_reached() {
                        ControlFlow::Break(())
                    } else {
                        ControlFlow::Continue(())
                    }
                },
            ),
            SubPattern::RegexpChainTail { chained_to, gap, flags } => {
                // Skip invoking the regexp VM unless `chained_to` already has
                // an unconfirmed match within a reachable distance of the
                // candidate tail match start.
                //
                // When `bck_code` is `None`, any match verified from `atom_pos`
                // starts at `base + atom_pos` exactly. Otherwise, backward
                // matching is bounded by both `atom_pos` and the VM's scan
                // limit (doubled in wide mode for `PikeVM`, which counts
                // 2-byte wide characters).
                let max_start = base + atom_pos;
                let min_start = if atom.bck_code().is_some() {
                    base + atom_pos
                        .saturating_sub(self.vm.max_bck_scan_bytes(*flags))
                } else {
                    max_start
                };

                if within_valid_distance_range(
                    &self.tracker,
                    *chained_to,
                    min_start..=max_start,
                    gap,
                ) {
                    verify_regexp(
                        &mut self.vm,
                        scanned_data,
                        atom_pos,
                        atom,
                        *flags,
                        |match_range| {
                            if self.tracker.deadline_reached() {
                                return ControlFlow::Break(());
                            }
                            handle_sub_pattern_match(
                                &mut self.tracker,
                                &mut self.wasm,
                                sub_pattern_id,
                                sub_pattern,
                                *pattern_id,
                                Match::with_base(base, match_range),
                            );
                            if self.tracker.deadline_reached() {
                                ControlFlow::Break(())
                            } else {
                                ControlFlow::Continue(())
                            }
                        },
                    );
                }
            }

            SubPattern::Xor { pattern, flags } => {
                let pattern = self
                    .compiled_rules
                    .literal_pool()
                    .get_bytes(*pattern)
                    .unwrap();

                if let Some(key) =
                    verify_xor(pattern, scanned_data, atom_pos, atom, *flags)
                {
                    handle_sub_pattern_match(
                        &mut self.tracker,
                        &mut self.wasm,
                        sub_pattern_id,
                        sub_pattern,
                        *pattern_id,
                        Match::with_base(
                            base,
                            atom_pos..atom_pos + pattern.len(),
                        )
                        .xor_key(key),
                    );
                }
            }

            SubPattern::Base64 { pattern, padding }
            | SubPattern::Base64Wide { pattern, padding } => {
                if let Some(match_range) = verify_base64(
                    self.compiled_rules
                        .literal_pool()
                        .get_bytes(*pattern)
                        .unwrap(),
                    scanned_data,
                    (*padding).into(),
                    atom_pos,
                    &base64::engine::general_purpose::STANDARD_NO_PAD,
                    matches!(sub_pattern, SubPattern::Base64Wide { .. }),
                ) {
                    handle_sub_pattern_match(
                        &mut self.tracker,
                        &mut self.wasm,
                        sub_pattern_id,
                        sub_pattern,
                        *pattern_id,
                        Match::with_base(base, match_range),
                    );
                }
            }

            SubPattern::CustomBase64 { pattern, alphabet, padding }
            | SubPattern::CustomBase64Wide { pattern, alphabet, padding } => {
                let alphabet_id = (*alphabet).into();
                let compiled_rules = self.compiled_rules;
                let base64_engine = custom_base64_engine(
                    &mut self.custom_base64_engine_cache,
                    alphabet_id,
                    || {
                        let alphabet = compiled_rules
                            .literal_pool()
                            .get_str(*alphabet)
                            .unwrap();
                        let alphabet =
                            base64::alphabet::Alphabet::new(alphabet).unwrap();
                        base64::engine::GeneralPurpose::new(
                            &alphabet,
                            base64::engine::general_purpose::NO_PAD,
                        )
                    },
                );

                if let Some(match_range) = verify_base64(
                    self.compiled_rules
                        .literal_pool()
                        .get_bytes(*pattern)
                        .unwrap(),
                    scanned_data,
                    (*padding).into(),
                    atom_pos,
                    base64_engine,
                    matches!(sub_pattern, SubPattern::CustomBase64Wide { .. }),
                ) {
                    handle_sub_pattern_match(
                        &mut self.tracker,
                        &mut self.wasm,
                        sub_pattern_id,
                        sub_pattern,
                        *pattern_id,
                        Match::with_base(base, match_range),
                    );
                }
            }
        };

        #[cfg(feature = "rules-profiling")]
        {
            let time_spent = self
                .clock
                .delta_as_nanos(verification_start, self.clock.raw());

            self.time_spent_in_pattern
                .entry(*pattern_id)
                .and_modify(|t| {
                    t.add_assign(time_spent);
                })
                .or_insert(time_spent);
        }
    }

    /// Search for patterns in the scanned data.
    ///
    /// The pattern search phase is when YARA scans the data looking for the
    /// patterns declared in rules. All the patterns are searched simultaneously
    /// using the Aho-Corasick algorithm. This phase is triggered lazily during
    /// the evaluation of the rule conditions, when some of the conditions need
    /// to know if a pattern matched or not.
    ///
    /// This function won't be called if the conditions can be fully evaluated
    /// without looking for any of the patterns. If it must be called, it will be
    /// called only once.
    ///
    /// In case of timeout, this function returns [ScanError::Timeout] and sets
    /// the scan state to [ScanState::Timeout].
    pub(crate) fn search_for_patterns(&mut self) -> Result<(), ScanError> {
        #[cfg(any(feature = "rules-profiling", feature = "logging"))]
        let scan_start = self.clock.raw();

        // Take ownership of the scan state, while searching for
        // the patterns, `self.scan_state` is left as `Idle`.
        let state = self.scan_state.take();

        let (base, data, block_scanning_mode) = match &state {
            ScanState::ScanningData(data) => (0, data.as_ref(), false),
            ScanState::ScanningBlock((base, data)) => (*base, *data, true),
            _ => panic!(),
        };

        if !block_scanning_mode {
            let filesize = self.get_filesize();
            for (pattern_id, bounds) in self.compiled_rules.filesize_bounds() {
                if !bounds.contains(filesize) {
                    self.tracker
                        .disabled_patterns
                        .set(usize::from(*pattern_id), true);
                }
            }
        }

        if base == 0 {
            for (pattern_id, constraints) in
                self.compiled_rules.header_constraints()
            {
                if !constraints.is_satisfied(data) {
                    self.tracker
                        .disabled_patterns
                        .set(usize::from(*pattern_id), true);
                }
            }
        }

        // Verify the anchored pattern first. These are patterns that can
        // match at a single known offset within the data.
        self.verify_anchored_patterns(base, data);

        let result = match self.ac_search_loop(base, data) {
            Ok(_) => {
                self.scan_state = state;
                Ok(())
            }
            Err(ScanError::Timeout) => {
                self.scan_state = ScanState::Timeout;
                Err(ScanError::Timeout)
            }
            _ => unreachable!(),
        };

        // Indicate that the pattern search phase was already done.
        self.set_pattern_search_done(true);

        #[cfg(any(feature = "rules-profiling", feature = "logging"))]
        let scan_end = self.clock.raw();

        // Adjust the rule evaluation start time to exclude the time spent
        // searching for patterns. Since the `search_for_pattern` function
        // is invoked lazily during the evaluation of some rule, the overall
        // evaluation time for that rule may appear longer. To ensure that
        // search time is not attributed to the rule, we need to adjust
        // `rule_evaluation_start_time` accordingly.
        #[cfg(feature = "rules-profiling")]
        {
            self.rule_execution_start_time +=
                scan_end.saturating_sub(scan_start);
        }

        #[cfg(feature = "logging")]
        {
            log::info!(
                "Scan time: {:?}",
                self.clock.delta(scan_start, scan_end)
            );
        }

        result
    }

    fn verify_anchored_patterns(&mut self, base: usize, data: &[u8]) {
        for (sub_pattern_id, (pattern_id, sub_pattern)) in self
            .compiled_rules
            .anchored_sub_patterns()
            .iter()
            .map(|id| (id, self.compiled_rules.get_sub_pattern(*id)))
        {
            if self.tracker.disabled_patterns[usize::from(*pattern_id)] {
                continue;
            }
            match sub_pattern {
                SubPattern::Literal {
                    pattern,
                    flags,
                    anchored_at: Some(offset),
                    ..
                } => {
                    // Make the offset relative to the block's base. If an
                    // overflow occurs is because the block's base is larger
                    // than the offset, in such cases the match can't occur.
                    if let (offset, false) = offset.overflowing_sub(base) {
                        let pattern = self
                            .compiled_rules
                            .literal_pool()
                            .get_bytes(*pattern)
                            .unwrap();

                        if verify_literal(pattern, data, offset, *flags) {
                            handle_sub_pattern_match(
                                &mut self.tracker,
                                &mut self.wasm,
                                *sub_pattern_id,
                                sub_pattern,
                                *pattern_id,
                                Match::with_base(
                                    base,
                                    offset..offset + pattern.len(),
                                ),
                            );
                        }
                    }
                }
                _ => unreachable!(),
            }
        }
    }
}

/// Verifies if a literal `pattern` matches at `match_start` in `scanned_data`.
fn verify_literal(
    pattern: &[u8],
    scanned_data: &[u8],
    match_start: usize,
    flags: SubPatternFlags,
) -> bool {
    // Offset where the match should end (exclusive).
    let Some(match_end) = match_start.checked_add(pattern.len()) else {
        return false;
    };

    // The match can not end past the end of the scanned data.
    if match_end > scanned_data.len() {
        return false;
    }

    if flags.intersects(
        SubPatternFlags::FullwordLeft | SubPatternFlags::FullwordRight,
    ) && !verify_full_word(
        scanned_data,
        &(match_start..match_end),
        flags,
        None,
    ) {
        return false;
    }

    if flags.contains(SubPatternFlags::Nocase) {
        pattern.eq_ignore_ascii_case(&scanned_data[match_start..match_end])
    } else {
        &scanned_data[match_start..match_end] == pattern.as_bytes()
    }
}

#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    )
))]
#[inline(always)]
unsafe fn verify_literal_with_mask_simd<V: teddy::vector::Vector>(
    data: &[u8],
    pattern: &[u8],
    mask: &[u8],
) -> bool {
    let len = data.len();
    debug_assert!(len <= u16::MAX as usize);

    unsafe {
        if len <= 16 {
            let mut d_bytes = [0_u8; 16];
            let mut m_bytes = [0_u8; 16];
            let mut p_bytes = [0_u8; 16];

            d_bytes[..len].copy_from_slice(data);
            p_bytes[..len].copy_from_slice(&pattern[..len]);
            m_bytes[..len].copy_from_slice(&mask[..len]);

            let data = V::load_unaligned(d_bytes.as_ptr());
            let pattern = V::load_unaligned(p_bytes.as_ptr());
            let mask = V::load_unaligned(m_bytes.as_ptr());
            let eq = data.and(mask).cmpeq(pattern);

            eq.cmpeq(V::splat(0x00)).is_zero()
        } else {
            let verify_chunk = |offset: usize| -> bool {
                let data = V::load_unaligned(data[offset..].as_ptr());
                let pattern = V::load_unaligned(pattern[offset..].as_ptr());
                let mask = V::load_unaligned(mask[offset..].as_ptr());
                let eq = data.and(mask).cmpeq(pattern);

                eq.cmpeq(V::splat(0x00)).is_zero()
            };

            let mut offset = 0;

            while offset + 16 <= len {
                if !verify_chunk(offset) {
                    return false;
                }
                offset += 16;
            }

            !(offset < len && !verify_chunk(len - 16))
        }
    }
}

fn verify_literal_with_mask(data: &[u8], pattern: &[u8], mask: &[u8]) -> bool {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    unsafe {
        verify_literal_with_mask_simd::<core::arch::x86_64::__m128i>(
            data, pattern, mask,
        )
    }

    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    unsafe {
        verify_literal_with_mask_simd::<core::arch::aarch64::uint8x16_t>(
            data, pattern, mask,
        )
    }

    #[cfg(not(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        )
    )))]
    {
        for ((&d, &m), &t) in data.iter().zip(mask).zip(pattern) {
            if (d & m) != t {
                return false;
            }
        }
        true
    }
}

/// Returns true if the match delimited by `match_range` is a full word match.
/// This means that the bytes before the range's start and after the range's
/// end are both non-alphanumeric.
fn verify_full_word(
    scanned_data: &[u8],
    match_range: &Range<usize>,
    flags: SubPatternFlags,
    xor_key: Option<u8>,
) -> bool {
    let xor_key = xor_key.unwrap_or(0);

    if flags.contains(SubPatternFlags::Wide) {
        if flags.contains(SubPatternFlags::FullwordLeft)
            && match_range.start >= 2
            && (scanned_data[match_range.start - 1] ^ xor_key) == 0
            && (scanned_data[match_range.start - 2] ^ xor_key)
                .is_ascii_alphanumeric()
        {
            return false;
        }
        if flags.contains(SubPatternFlags::FullwordRight)
            && match_range.end + 1 < scanned_data.len()
            && (scanned_data[match_range.end + 1] ^ xor_key) == 0
            && (scanned_data[match_range.end] ^ xor_key)
                .is_ascii_alphanumeric()
        {
            return false;
        }
    } else {
        if flags.contains(SubPatternFlags::FullwordLeft)
            && match_range.start >= 1
            && (scanned_data[match_range.start - 1] ^ xor_key)
                .is_ascii_alphanumeric()
        {
            return false;
        }
        if flags.contains(SubPatternFlags::FullwordRight)
            && match_range.end < scanned_data.len()
            && (scanned_data[match_range.end] ^ xor_key)
                .is_ascii_alphanumeric()
        {
            return false;
        }
    }

    true
}

/// Verifies a chained pattern when its final piece (`tail_sub_pattern_id`)
/// matches at `tail_match`, and records every complete match found.
///
/// Patterns with large gaps (e.g. `{ 01 02 [-] 03 04 [-] 05 06 }` or
/// `/foo.*bar/s`) are compiled into a linear chain of sub-patterns:
///
/// ```text
///   S_0 --(gap_1)--> S_1 --(gap_2)--> ... --(gap_{k-1})--> S_{k-1}
///   head             middle pieces                         tail (LastInChain)
/// ```
///
/// Matches of `S_0 .. S_{k-2}` are accumulated in `tracker.unconfirmed_matches`
/// as scanning proceeds left-to-right. When `S_{k-1}` matches, this function
/// walks the chain backwards one level at a time to find every unconfirmed
/// match in `S_0` that has at least one valid path to `tail_match`, and records
/// each complete match `head.start..tail_match.end` via [`track_match`].
///
/// # Level-by-level traversal and complexity
///
/// Checking every match of one piece against every match of the next piece
/// would take `O(N * M)` time (quadratic on chains of 3+ pieces). Instead,
/// notice that when stepping backwards from one piece to the previous one, we
/// don't care *which* match at the next piece we connect to—only whether *at
/// least one* valid match exists—because the final reported match is always
/// `head.start..tail_match.end`.
///
/// Consider a 3-piece pattern `A <gap> B <gap> C` where `C` just matched and
/// we already know three matches of `B`—starting at offsets **100, 150, and
/// 200** (`current_starts = [100, 150, 200]`)—can reach `C`. Now we want to
/// check a match of `A` ending at offset **135**:
///
/// * **Unbounded gap** (e.g. `A [10-] B`, so `B` must start at `>= 135 + 10
///   = 145`):
///   We only need to check the **largest** start offset in `current_starts`
///   (**200**). If `200 >= 145`, `A` connects; if even the rightmost offset
///   were `< 145`, no smaller offset could work either. Computing the maximum
///   once and checking each `A` with one comparison takes `O(N + M)` total.
///
/// * **Bounded gap** (e.g. `A [10-20] B`, so `B` must start in
///   `(135 + 10)..=(135 + 20)`, i.e. `145..=155`):
///   After sorting `current_starts` once (`[100, 150, 200]`), binary search
///   (`partition_point`) jumps straight to the **first** offset `>= 145`,
///   which is **150**:
///   - Anything before `150` (`100`) is too close (`< 145`).
///   - Anything after `150` (`200`) is even further away (`>= 150`).
///
///   So `150` is the only element we have to test against the upper bound
///   `155`. Since `150 <= 155`, `A` connects (whereas if the first offset
///   `>= 145` had been `200`, no offset could fall in `145..=155`). Sorting
///   once and binary-searching once per `A` takes `O((N + M) log M)` total.
///   When `current_starts` has a single element (all 2-piece chains and the
///   first step from `tail_match`), we skip sorting and test it directly in
///   `O(1)`.
///
/// # `chain_length` tracking and greedy vs. non-greedy chains
///
/// Every unconfirmed match starts with `chain_length == 0`. When a match in
/// `S_{k-1-d}` (at distance `d` from the tail, with `current_chain_length == d`)
/// connects to `S_{k-d}`, its `chain_length` is raised to `d + 1`.
///
/// * Non-greedy chains leave `chain_length` intact after verification. On a
///   subsequent tail match, any previously used match already has
///   `chain_length == d + 1 > d` and is skipped, keeping the shortest
///   (earliest-ending) match for each head offset.
/// * Greedy chains must allow later tail matches to re-traverse the chain
///   and extend existing matches. Once the head is reached, `chain_length` is
///   reset to `0` across all sub-patterns in the chain in a single pass at the
///   end (rather than once per confirmed head).
///
/// # Timeouts
///
/// The scan deadline is checked at each level and periodically inside the
/// per-match loops. If the deadline expires mid-verification, this function
/// returns early; [`ScanContext::ac_search_loop`] checks the deadline again
/// after the search loop so a partial update is never returned as `Ok`.
fn verify_chain_of_matches(
    tracker: &mut MatchTracker,
    wasm_state: &mut WasmState,
    pattern_id: PatternId,
    tail_sub_pattern_id: SubPatternId,
    tail_match: Match,
) {
    // Sub-pattern currently being stepped back from (starts at `S_{k-1}`).
    let mut current_id = tail_sub_pattern_id;

    // Start offsets of matches at `current_id` known to reach `tail_match`.
    // Stack-allocated (`SmallVec`) so common chains with <= 8 matches per
    // level avoid heap allocation altogether.
    let mut current_starts: SmallVec<[usize; 8]> =
        SmallVec::from_slice(&[tail_match.range.start]);

    // Scratch buffer collecting the start offsets of matches at the previous
    // level (`chained_to`) that connect to `current_starts`; swapped into
    // `current_starts` at the end of each iteration.
    let mut next_starts: SmallVec<[usize; 8]> = SmallVec::new();

    // Distance in hops from `tail_sub_pattern_id` to `current_id`, starting at
    // 1 for `S_{k-1}` itself. Matches at `chained_to` are eligible iff their
    // `chain_length <= current_chain_length`, and are promoted to
    // `current_chain_length + 1` once linked.
    let mut current_chain_length = 1usize;

    // Copy the deadline out of `tracker` so it can be checked while holding a
    // mutable borrow on `tracker.unconfirmed_matches`.
    let deadline = tracker.deadline;

    // Set to `Some(S_{k-2})` when the tail is greedy, identifying the start of
    // the chain whose `chain_length` values must be reset if a head is reached.
    let mut tail_chained_to: Option<SubPatternId> = None;

    // Becomes `true` if at least one match in `S_0` completes the chain.
    let mut head_reached = false;

    loop {
        if HEARTBEAT_COUNTER.load(Ordering::Relaxed) >= deadline {
            return;
        }

        // Look up the predecessor sub-pattern (`chained_to`) and allowed gap
        // between `chained_to` and `current_id`.
        let (chained_to, gap) = match &tracker
            .compiled_rules
            .get_sub_pattern(current_id)
            .1
        {
            SubPattern::LiteralChainTail {
                chained_to, gap, flags, ..
            }
            | SubPattern::RegexpChainTail { chained_to, gap, flags, .. } => {
                if flags.contains(SubPatternFlags::LastInChain)
                    && flags.contains(SubPatternFlags::GreedyRegexp)
                {
                    tail_chained_to = Some(*chained_to);
                }
                (*chained_to, gap)
            }
            _ => unreachable!(),
        };

        // Check whether `chained_to` is the head of the chain (`S_0`). If so,
        // `head_replace_if_longer` holds `Some(greedy)` for `track_match`;
        // otherwise `None` indicates an intermediate piece (`S_1 .. S_{k-2}`).
        let (_, prev_sub_pattern) =
            tracker.compiled_rules.get_sub_pattern(chained_to);

        let head_replace_if_longer = match prev_sub_pattern {
            SubPattern::LiteralChainHead { flags, .. }
            | SubPattern::RegexpChainHead { flags, .. } => {
                Some(flags.contains(SubPatternFlags::GreedyRegexp))
            }
            SubPattern::LiteralChainTail { .. }
            | SubPattern::RegexpChainTail { .. } => None,
            _ => unreachable!(),
        };

        let Some(unconfirmed_matches) =
            tracker.unconfirmed_matches.get_mut(&chained_to)
        else {
            break;
        };

        // Prepare `current_starts` for fast per-match gap queries across this
        // level:
        // - Unbounded gaps only need the largest start offset in
        //   `current_starts` (if `max_start` cannot satisfy `>= gap_min`, no
        //   smaller start offset can either).
        // - Bounded gaps with multiple candidate starts sort and deduplicate
        //   `current_starts` once so each match can binary-search it.
        let max_start = match gap {
            ChainedPatternGap::Unbounded(_) => {
                debug_assert!(!current_starts.is_empty());
                current_starts.iter().copied().max().unwrap()
            }
            ChainedPatternGap::Bounded(_) => {
                if current_starts.len() > 1 {
                    current_starts.sort_unstable();
                    current_starts.dedup();
                }
                0
            }
        };

        next_starts.clear();

        for (idx, m) in unconfirmed_matches.iter_mut().enumerate() {
            // Poll the deadline every 1,024 entries so a huge unconfirmed
            // match list cannot run past the timeout.
            if (idx & 0x3ff) == 0
                && HEARTBEAT_COUNTER.load(Ordering::Relaxed) >= deadline
            {
                return;
            }

            // Skip matches already linked to a chain of at least this depth
            // (from an earlier tail in a non-greedy chain).
            if m.chain_length > current_chain_length {
                continue;
            }

            // Test whether `m` (ending at `m.range.end`) can connect to at
            // least one start offset `s` in `current_starts` within `gap`.
            // All arithmetic is overflow-safe and rejects `s < m.range.end`.
            let matches_gap = match gap {
                ChainedPatternGap::Unbounded(_) => max_start
                    .checked_sub(m.range.end)
                    .is_some_and(|d| gap.contains(d)),
                // Single-start fast path (all 2-piece chains and the first hop
                // from `tail_match`): check the sole offset directly.
                ChainedPatternGap::Bounded(_) if current_starts.len() == 1 => {
                    current_starts[0]
                        .checked_sub(m.range.end)
                        .is_some_and(|d| gap.contains(d))
                }
                ChainedPatternGap::Bounded(range) => {
                    let gap_min = *range.start() as usize;
                    let gap_max = *range.end() as usize;
                    // Find the smallest `s` in sorted `current_starts` with
                    // `s >= m.range.end + gap_min`. A valid `s` exists in
                    // `[end + gap_min, end + gap_max]` iff that smallest `s`
                    // satisfies `s - end <= gap_max` (which cannot underflow
                    // because `s >= end + gap_min >= end`).
                    m.range.end.checked_add(gap_min).is_some_and(|lo| {
                        let pos = current_starts.partition_point(|&s| s < lo);
                        current_starts
                            .get(pos)
                            .is_some_and(|&s| s - m.range.end <= gap_max)
                    })
                }
            };

            if matches_gap {
                m.chain_length = current_chain_length + 1;
                next_starts.push(m.range.start);
            }
        }

        // If `chained_to` was the head (`S_0`), record a confirmed match for
        // each matched head offset (collected in `next_starts` above so we
        // don't borrow `tracker.unconfirmed_matches` while calling
        // `track_match`) and stop walking.
        if let Some(replace_if_longer) = head_replace_if_longer {
            for (idx, start) in next_starts.iter().copied().enumerate() {
                if (idx & 0x3ff) == 0 && tracker.deadline_reached() {
                    return;
                }
                track_match(
                    tracker,
                    wasm_state,
                    pattern_id,
                    Match::new(start..tail_match.range.end),
                    replace_if_longer,
                );
                head_reached = true;
            }
            break;
        }

        // No match at `chained_to` connected to `current_starts`, so no path
        // can reach `S_0`.
        if next_starts.is_empty() {
            break;
        }

        // Advance one level closer to `S_0`, reusing the two buffers.
        mem::swap(&mut current_starts, &mut next_starts);
        current_id = chained_to;
        current_chain_length += 1;
    }

    if !head_reached {
        return;
    }

    // At least one match reached `S_0`. For greedy chains (`tail_chained_to` is
    // `Some`), reset `chain_length` to 0 across every sub-pattern from
    // `S_{k-2}` down to `S_0` so a later tail match can re-verify the chain
    // and extend the recorded matches. Doing this once after the walk finishes
    // is equivalent to resetting on every confirmed head—because `S_0` is only
    // processed after all intermediate levels—but avoids O(N^2) resets.
    let mut next_pattern_id = tail_chained_to;
    while let Some(id) = next_pattern_id {
        if let Some(unconfirmed_matches) =
            tracker.unconfirmed_matches.get_mut(&id)
        {
            unconfirmed_matches.iter_mut().for_each(|m| m.chain_length = 0);
        }
        let (_, sub_pattern) = tracker.compiled_rules.get_sub_pattern(id);
        next_pattern_id = sub_pattern.chained_to();
    }
}

/// When some `atom` belonging to a regexp is found at `match_start`, verify
/// that the regexp actually matches.
///
/// This function can produce multiple matches; `f` is called for every
/// match found until it returns [`ControlFlow::Break`].
fn verify_regexp(
    vm: &mut VM,
    scanned_data: &[u8],
    match_start: usize,
    atom: &SubPatternAtom,
    flags: SubPatternFlags,
    mut f: impl FnMut(Range<usize>) -> ControlFlow<()>,
) {
    let mut fwd_match_len = None;
    let (bck_data, fwd_data) = scanned_data.split_at(match_start);

    // If the atom has some forward code, that's the code that should execute
    // the VM for matching the portion that pattern that comes after the atom.
    // The type of VM used depends on whether the pattern was compiled for the
    // faster and less general FastVM, or for the slower but more general
    // PikeVM.
    if let Some(fwd_code) = atom.fwd_code() {
        // Both PikeVM and FastVM respect path priority order (ordered
        // alternation and greedy/non-greedy jumps), so returning
        // `ControlFlow::Break(())` selects the winning match in both engines.
        vm.try_match(fwd_code, fwd_data, bck_data, flags, |match_len| {
            fwd_match_len = Some(match_len);
            ControlFlow::Break(())
        });
    } else {
        fwd_match_len = Some(atom.len());
    }

    let Some(fwd_match_len) = fwd_match_len else {
        return;
    };

    if let Some(bck_code) = atom.bck_code() {
        vm.try_match(bck_code, fwd_data, bck_data, flags, |bck_match_len| {
            let range =
                match_start - bck_match_len..match_start + fwd_match_len;
            if verify_full_word(scanned_data, &range, flags, None) {
                f(range)
            } else {
                ControlFlow::Continue(())
            }
        });
    } else {
        let range = match_start..match_start + fwd_match_len;
        if verify_full_word(scanned_data, &range, flags, None) {
            let _ = f(range);
        }
    }
}

/// Verifies that `pattern` actually matches in XORed form at `match_start`
/// within `scanned_data`.
///
/// Returns the XOR key if the match was confirmed, or [`None`] if otherwise.
fn verify_xor(
    pattern: &[u8],
    scanned_data: &[u8],
    match_start: usize,
    atom: &SubPatternAtom,
    flags: SubPatternFlags,
) -> Option<u8> {
    // Offset where the match should end (exclusive).
    let match_end = match_start + pattern.len();

    // The match can not end past the end of the scanned data.
    if match_end > scanned_data.len() {
        return None;
    }

    // The atom that matched is the result of XORing the pattern with some
    // key. The key can be obtained by XORing some byte in the atom with
    // the corresponding byte in the pattern.
    let key = atom.as_slice()[0] ^ pattern[atom.backtrack()];

    let match_range = match_start..match_end;

    if !verify_full_word(scanned_data, &match_range, flags, Some(key)) {
        return None;
    }

    let candidate = &scanned_data[match_start..match_end];

    if key == 0 {
        if pattern != candidate {
            return None;
        }
    } else if !xor_slices_eq(pattern, candidate, key) {
        return None;
    }

    Some(key)
}

#[inline]
fn xor_slices_eq(pattern: &[u8], candidate: &[u8], key: u8) -> bool {
    debug_assert_eq!(pattern.len(), candidate.len());

    if pattern.len() < 8 {
        let key_word = u32::from_ne_bytes([key; 4]);
        let (pattern_chunks, pattern_remainder) = pattern.as_chunks::<4>();
        let (candidate_chunks, candidate_remainder) =
            candidate.as_chunks::<4>();

        for (pattern, candidate) in pattern_chunks.iter().zip(candidate_chunks)
        {
            let pattern = u32::from_ne_bytes(*pattern);
            let candidate = u32::from_ne_bytes(*candidate);
            if pattern != candidate ^ key_word {
                return false;
            }
        }

        return pattern_remainder
            .iter()
            .zip(candidate_remainder)
            .all(|(pattern, candidate)| *pattern == (*candidate ^ key));
    }

    let key_word = u64::from_ne_bytes([key; 8]);
    let (pattern_chunks, pattern_remainder) = pattern.as_chunks::<8>();
    let (candidate_chunks, candidate_remainder) = candidate.as_chunks::<8>();

    for (pattern, candidate) in pattern_chunks.iter().zip(candidate_chunks) {
        let pattern = u64::from_ne_bytes(*pattern);
        let candidate = u64::from_ne_bytes(*candidate);
        if pattern != candidate ^ key_word {
            return false;
        }
    }

    pattern_remainder
        .iter()
        .zip(candidate_remainder)
        .all(|(pattern, candidate)| *pattern == (*candidate ^ key))
}

/// Verifies that `pattern` actually matches in base64 form at `match_start`
/// within `scanned_data`.
///
/// Returns the range where the match was found or [`None`] if otherwise.
fn verify_base64(
    pattern: &[u8],
    scanned_data: &[u8],
    padding: usize,
    match_start: usize,
    base64_engine: &base64::engine::GeneralPurpose,
    wide: bool,
) -> Option<Range<usize>> {
    // The pattern is passed to this function in its original form, before
    // being encoded as base64. Compute the size of the pattern once it is
    // encoded as base64.
    let len = base64::encoded_len(pattern.len(), false)?;

    // A portion of the pattern in base64 form was found at `match_start`,
    // but decoding the base64 string starting at that offset is not ok
    // because some characters may have been removed from both the left
    // and the right sides of the base64 string that has been found. For
    // example, for the pattern "foobar" one of the base64 patterns that
    // are searched for is "Zvb2Jhc", but once this pattern is found in
    // the scanned data we can't simply decode that string and expect
    // to find "foobar" in the decoded data.
    //
    // What we must do is use two more characters from the left, and one
    // more from the right of "Zvb2Jhc", like for example "eGZvb2Jhcg",
    // which is decoded as "xfoobar". The actual number of additional
    // characters that must be used from the left and right of the pattern
    // found depends on the padding and the rest of dividing the pattern's
    // length by 4. The table below covers all possible cases using the
    // plain text patterns "foobar", "fooba" and "foob".
    //
    // padding          base64                      len (mod 4)
    //    0   foobar    Zm9vYmFy    len(b64(foobar))  8 (0)  [Zm9vYmFy]
    //    0   fooba     Zm9vYmE     len(b64(fooba))   7 (3)  [Zm9vYm]E
    //    0   foob      Zm9vYg      len(b64(foob))    6 (2)  [Zm9vY]g
    //
    //    1   xfoobar   eGZvb2Jhcg  len(b64(foobar))  8 (0)  eG[Zvb2Jhc]g
    //    1   xfooba    eGZvb2Jh    len(b64(fooba))   7 (3)  eG[Zvb2Jh]
    //    1   xfoob     eGZvb2I     len(b64(foob))    6 (2)  eG[Zvb2]I
    //
    //    2   xxfoobar  eHhmb29iYXI len(b64(foobar))  8 (0)  eHh[mb29iYX]I
    //    2   xxfooba   eHhmb29iYQ  len(b64(fooba))   7 (3)  eHh[mb29iY]Q
    //    2   xxfoob    eHhmb29i    len(b64(foob))    6 (2)  eHh[mb29i]
    //
    // In the rightmost column the portion of the base64 pattern that is
    // searched using the Aho-Corasick algorithm is enclosed in [].
    let (mut decode_start_delta, mut decode_len, mut match_len) = match padding
    {
        0 => match len % 4 {
            0 => (0, len, len),
            2 => (0, len + 2, len - 1),
            3 => (0, len + 1, len - 1),
            _ => unreachable!(),
        },
        1 => match len % 4 {
            0 => (2, len + 4, len - 1),
            2 => (2, len + 2, len - 2),
            3 => (2, len + 1, len - 1),
            _ => unreachable!(),
        },
        2 => match len % 4 {
            0 => (3, len + 4, len - 1),
            2 => (3, len + 2, len - 1),
            3 => (3, len + 5, len - 1),
            _ => unreachable!(),
        },
        _ => unreachable!(),
    };

    // In wide mode each base64 character is two bytes long, adjust
    // decode_start_delta and lengths accordingly.
    if wide {
        decode_start_delta *= 2;
        decode_len *= 2;
        match_len *= 2;
    }

    let match_end = match_start.checked_add(match_len)?;

    // The match must lie completely within the scanned data. In wide mode
    // the data may end right after the last base64 character, before the
    // zero byte that completes it. In such cases there's no match because
    // of the missing zero byte.
    if match_end > scanned_data.len() {
        return None;
    }

    // decode_range is the range within the scanned data that we are going
    // to decode as base64. It starts at match_start - decode_start_delta,
    // but if match_start < decode_start_delta this is not a real match.
    let mut decode_range = if let (decode_start, false) =
        match_start.overflowing_sub(decode_start_delta)
    {
        decode_start..decode_start + decode_len
    } else {
        return None;
    };

    // If the end of decode_range is past the end of the scanned data
    // truncate it to scanned_data_len.
    if decode_range.end > scanned_data.len() {
        decode_range.end = scanned_data.len();
    }

    let mut ascii_storage: SmallVec<[u8; 256]> = SmallVec::new();

    let encoded = if wide {
        // Collect the ASCII characters at even positions and make sure
        // that bytes at odd positions are zeroes.
        for (i, b) in scanned_data[decode_range].iter().enumerate() {
            if i.is_multiple_of(2) {
                // Padding (=) is not added to ASCII string.
                if *b != b'=' {
                    ascii_storage.push(*b)
                }
            } else if *b != 0 {
                return None;
            }
        }
        ascii_storage.as_slice()
    } else {
        let s = &scanned_data[decode_range];

        // Strip padding if present.
        if s.ends_with_str(b"==") {
            &s[0..s.len().saturating_sub(2)]
        } else if s.ends_with_str(b"=") {
            &s[0..s.len().saturating_sub(1)]
        } else {
            s
        }
    };

    let mut decoded: SmallVec<[u8; 256]> =
        smallvec::smallvec![0; base64::decoded_len_estimate(encoded.len())];

    let decoded_len =
        base64_engine.decode_slice(encoded, &mut decoded).ok()?;

    decoded.truncate(decoded_len);

    // If the decoding was successful, ignore the padding and compare to the
    // expected pattern.
    let decoded_pattern = decoded.get(padding..padding + pattern.len())?;

    if pattern.eq(decoded_pattern) {
        Some(match_start..match_end)
    } else {
        None
    }
}

fn handle_sub_pattern_match(
    tracker: &mut MatchTracker,
    wasm_state: &mut WasmState,
    sub_pattern_id: SubPatternId,
    sub_pattern: &SubPattern,
    pattern_id: PatternId,
    match_: Match,
) {
    match sub_pattern {
        SubPattern::Literal { .. }
        | SubPattern::LiteralWithMask { .. }
        | SubPattern::Xor { .. }
        | SubPattern::Base64 { .. }
        | SubPattern::Base64Wide { .. }
        | SubPattern::CustomBase64 { .. }
        | SubPattern::CustomBase64Wide { .. } => {
            track_match(tracker, wasm_state, pattern_id, match_, false);
        }
        SubPattern::Regexp { flags, .. } => {
            track_match(
                tracker,
                wasm_state,
                pattern_id,
                match_,
                flags.contains(SubPatternFlags::GreedyRegexp),
            );
        }
        SubPattern::LiteralChainHead { .. }
        | SubPattern::RegexpChainHead { .. } => {
            track_unconfirmed_match(
                tracker,
                sub_pattern_id,
                UnconfirmedMatch { range: match_.range, chain_length: 0 },
            );
        }
        SubPattern::LiteralChainTail { chained_to, gap, flags, .. }
        | SubPattern::RegexpChainTail { chained_to, gap, flags, .. } => {
            if within_valid_distance(
                tracker,
                *chained_to,
                match_.range.start,
                gap,
            ) {
                if flags.contains(SubPatternFlags::LastInChain) {
                    verify_chain_of_matches(
                        tracker,
                        wasm_state,
                        pattern_id,
                        sub_pattern_id,
                        match_,
                    );
                } else {
                    track_unconfirmed_match(
                        tracker,
                        sub_pattern_id,
                        UnconfirmedMatch {
                            range: match_.range,
                            chain_length: 0,
                        },
                    );
                }
            }
        }
    }
}

#[inline]
fn track_unconfirmed_match(
    tracker: &mut MatchTracker,
    sub_pattern_id: SubPatternId,
    unconfirmed_match: UnconfirmedMatch,
) {
    let unconfirmed_matches =
        tracker.unconfirmed_matches.entry(sub_pattern_id).or_default();

    unconfirmed_matches.push(unconfirmed_match);

    #[cfg(feature = "logging")]
    if unconfirmed_matches.len() % 100_000 == 0 {
        let (rule, pattern) = tracker
            .compiled_rules
            .get_rule_and_pattern_by_sub_pattern_id(sub_pattern_id)
            .unwrap();

        log::warn!(
            "Pattern `{}` in rule `{}:{}` grew to {} unconfirmed matches",
            tracker.compiled_rules.ident_pool().get(pattern.ident_id).unwrap(),
            tracker
                .compiled_rules
                .ident_pool()
                .get(rule.namespace_ident_id)
                .unwrap(),
            tracker.compiled_rules.ident_pool().get(rule.ident_id).unwrap(),
            unconfirmed_matches.len()
        );
    }
}

fn track_match(
    tracker: &mut MatchTracker,
    wasm_state: &mut WasmState,
    pattern_id: PatternId,
    match_: Match,
    replace_if_longer: bool,
) {
    wasm_state.patterns_bitmap_mut().set(pattern_id.into(), true);

    let mut disable_pattern = false;
    let match_range = match_.range.clone();

    match tracker.pattern_matches.add(pattern_id, match_, replace_if_longer) {
        AddResult::Inserted(current_matches) => {
            if let Some(block_matches) = &mut tracker.block_matches {
                block_matches.push(match_range);
            }
            #[cfg(feature = "logging")]
            if current_matches % 100_000 == 0 {
                let (rule, pattern) = tracker
                    .compiled_rules
                    .get_rule_and_pattern_by_pattern_id(pattern_id)
                    .unwrap();

                log::warn!(
                    "Pattern `{}` in rule `{}:{}` grew to {} matches",
                    tracker
                        .compiled_rules
                        .ident_pool()
                        .get(pattern.ident_id)
                        .unwrap(),
                    tracker
                        .compiled_rules
                        .ident_pool()
                        .get(rule.namespace_ident_id)
                        .unwrap(),
                    tracker
                        .compiled_rules
                        .ident_pool()
                        .get(rule.ident_id)
                        .unwrap(),
                    current_matches
                );
            }
            // If we are in fast-scan mode, and the current number of matches
            // for the pattern already equals or exceeds maximum matches, then
            // the pattern can be disabled.
            if tracker.fast_scan
                && let Some(max_matches) =
                    tracker.compiled_rules.fast_scan_max_matches(pattern_id)
                && current_matches >= max_matches.get() as usize
            {
                disable_pattern = true;
            }
        }
        AddResult::MaxMatchesReached => {
            // The pattern is disabled below, so this rarely happens more than
            // once per pattern, and the list is usually empty or very short.
            if !tracker.max_matches_reached.contains(&pattern_id) {
                tracker.max_matches_reached.push(pattern_id);
            }
            disable_pattern = true;
        }
        AddResult::Updated { extended } => {
            if extended && let Some(block_matches) = &mut tracker.block_matches
            {
                block_matches.push(match_range);
            }
        }
    }

    if disable_pattern {
        tracker.disabled_patterns.set(usize::from(pattern_id), true);
    }
}

/// Returns true if a sub-pattern starting at `match_start` can be chained to
/// a previous match of `chained_to` within the allowed `gap`.
#[inline]
fn within_valid_distance(
    tracker: &MatchTracker,
    chained_to: SubPatternId,
    match_start: usize,
    gap: &ChainedPatternGap,
) -> bool {
    within_valid_distance_range(
        tracker,
        chained_to,
        match_start..=match_start,
        gap,
    )
}

/// Returns true if a sub-pattern starting anywhere in `match_start_range` can
/// be chained to a previous match of `chained_to` within the allowed `gap`.
///
/// Patterns containing large gaps (e.g., `/foo.{300,400}bar/` or
/// `{ 01 02 [300-400] 03 04 }`) are split into chained sub-patterns (`S1` ->
/// `S2`) separated by `gap`. A match of `S2` starting at offset `s` can chain
/// to a previous unconfirmed match `m` of `S1` only if `s` comes at or after
/// `m.range.end` and the byte distance `s - m.range.end` satisfies `gap`:
///
/// Why a range of start offsets instead of a single offset?
///
/// * When `S2` is a literal ([`SubPattern::LiteralChainTail`]) or an
///   already-verified match, `s` is known exactly, so [`within_valid_distance`]
///   passes `s..=s`.
/// * When `S2` is a regexp ([`SubPattern::RegexpChainTail`]) and an atom from
///   the middle or end of `S2` is found at `atom_pos`, the exact start offset
///   `s` of `S2` is not known until the regexp VM runs `bck_code` backwards
///   from `atom_pos`. However, `s` is guaranteed to lie within
///   `min_start..=max_start` (bounded by `atom_pos` on the right and by the
///   VM's backward scan limit on the left).
///
/// Passing `min_start..=max_start` acts as a fast pre-filter before invoking
/// the regexp VM:
///
/// * If this function returns `false`, **no** match verified from `atom_pos`
///   can possibly chain to any prior match of `chained_to`, so VM execution
///   can be skipped safely.
/// * If this function returns `true` for a non-singleton `match_start_range`,
///   a valid chain is *possible* but not yet guaranteed; once the VM finds the
///   actual `match_.range.start`, [`within_valid_distance`] verifies the exact
///   gap.
#[inline]
fn within_valid_distance_range(
    tracker: &MatchTracker,
    chained_to: SubPatternId,
    match_start_range: RangeInclusive<usize>,
    gap: &ChainedPatternGap,
) -> bool {
    tracker.unconfirmed_matches.get(&chained_to).is_some_and(|matches| {
        matches.has_match_within_gap(match_start_range, gap)
    })
}

fn custom_base64_engine(
    cache: &mut Vec<(u32, base64::engine::GeneralPurpose)>,
    alphabet_id: u32,
    build_engine: impl FnOnce() -> base64::engine::GeneralPurpose,
) -> &base64::engine::GeneralPurpose {
    // Custom alphabets are uncommon and usually few per ruleset. A small Vec
    // avoids rebuilding decode tables in the hot path without adding hash-map
    // overhead to every candidate verification.
    let cached_index = cache.iter().position(|(id, _)| *id == alphabet_id);
    if let Some(index) = cached_index {
        return &cache[index].1;
    }

    cache.push((alphabet_id, build_engine()));
    &cache.last().unwrap().1
}

/// Virtual Machines used for evaluating regular expressions.
///
/// [`PikeVM`] allows executing all regular expressions, but it's slower.
/// [`FastVM`] is faster, but can execute only a subset of the regular
/// expressions, particularly those derived from hex patterns.
pub(crate) struct VM<'r> {
    pike_vm: PikeVM<'r>,
    fast_vm: FastVM<'r>,
}

impl<'r> VM<'r> {
    /// Creates a new [`VM`] bound to the compiled regexp bytecode `code`.
    fn new(code: &'r [u8]) -> Self {
        Self { pike_vm: PikeVM::new(code), fast_vm: FastVM::new(code) }
    }

    /// Executes `code` against `fwd_data` / `bck_data`, dispatching to
    /// [`FastVM`] when [`SubPatternFlags::FastRegexp`] is set or [`PikeVM`]
    /// otherwise.
    #[inline(always)]
    fn try_match<C: CodeLoc>(
        &mut self,
        code: C,
        fwd_data: &[u8],
        bck_data: &[u8],
        flags: SubPatternFlags,
        f: impl FnMut(usize) -> ControlFlow<()>,
    ) {
        let wide = flags.contains(SubPatternFlags::Wide);
        if flags.contains(SubPatternFlags::FastRegexp) {
            let greedy = flags.contains(SubPatternFlags::GreedyRegexp);
            let input = if code.backwards() { bck_data } else { fwd_data };
            self.fast_vm.try_match(code, input, wide, greedy, f);
        } else {
            self.pike_vm.try_match(code, fwd_data, bck_data, wide, f);
        }
    }

    /// Returns the maximum number of haystack bytes the selected VM may scan
    /// backwards from an atom.
    #[inline]
    fn max_bck_scan_bytes(&self, flags: SubPatternFlags) -> usize {
        if flags.contains(SubPatternFlags::FastRegexp) {
            self.fast_vm.get_scan_limit() as usize
        } else if flags.contains(SubPatternFlags::Wide) {
            // `PikeVM::scan_limit` counts 2-byte wide characters rather than
            // raw bytes when `Wide` is set.
            (self.pike_vm.get_scan_limit() as usize) * 2
        } else {
            self.pike_vm.get_scan_limit() as usize
        }
    }
}

/// A runtime object is a struct, array, map or string used during the
/// evaluation of a rule condition. Instances of these types can't cross the
/// WASM-Rust boundary, as integers and floats can do. Therefore, they are
/// stored in a hash map in [`ScanContext`], using a [`RuntimeObjectHandler`]
/// as the key that identifies each object. Handlers are actually 64-bits
/// integers that can cross the WASM-Rust boundary, and used to retrieve the
/// original object from [`ScanContext`].
pub(crate) enum RuntimeObject {
    Struct(Rc<Struct>),
    Array(Rc<Array>),
    Map(Rc<Map>),
    String(Rc<BString>),
}

impl RuntimeObject {
    pub fn as_struct(&self) -> Rc<Struct> {
        if let Self::Struct(s) = self {
            s.clone()
        } else {
            panic!(
                "calling `as_struct` in a RuntimeObject that is not a struct"
            )
        }
    }

    pub fn as_array(&self) -> Rc<Array> {
        if let Self::Array(a) = self {
            a.clone()
        } else {
            panic!(
                "calling `as_array` in a RuntimeObject that is not an array"
            )
        }
    }

    pub fn as_map(&self) -> Rc<Map> {
        if let Self::Map(m) = self {
            m.clone()
        } else {
            panic!("calling `as_map` in a RuntimeObject that is not a map")
        }
    }
}

/// A runtime object handle is an opaque integer value that identifies a
/// runtime object.
#[derive(Copy, Clone, Hash, Eq, PartialEq, Default)]
pub(crate) struct RuntimeObjectHandle(i64);

impl RuntimeObjectHandle {
    pub(crate) const NULL: Self = RuntimeObjectHandle(-1);
}

impl From<RuntimeObjectHandle> for i64 {
    fn from(value: RuntimeObjectHandle) -> Self {
        value.0
    }
}

impl From<i64> for RuntimeObjectHandle {
    fn from(value: i64) -> Self {
        Self(value)
    }
}

/// Owns a heap-pinned WASM [`Store`] and its embedded [`ScanContext`], tying
/// their lifetime to `'r` (the lifetime of the compiled [`Rules`] and any
/// `console_log` callback stored in the context).
///
/// [`Store`] requires a `'static` state type, so [`ScanContext<'r, '_>`] has
/// its lifetimes erased to `'static` on construction and restored when
/// borrowed via [`Self::get`] and [`Self::get_mut`]. Keeping both
/// transmutations inside this type ensures `'r` can never be separated from
/// the underlying store and borrows cannot outlive `&self` / `&mut self`.
///
/// `_ctx` uses `PhantomData<ScanContext<'r, 'static>>` (rather than
/// `PhantomData<&'r Rules>`) so the drop checker knows that dropping
/// [`PinnedScanContext`] drops a [`ScanContext<'r, '_>`] — including any
/// `console_log` callback whose destructor may access data borrowed for `'r`.
pub(crate) struct PinnedScanContext<'r> {
    store: Pin<Box<Store<ScanContext<'static, 'static>>>>,
    _ctx: PhantomData<ScanContext<'r, 'static>>,
}

impl<'r> PinnedScanContext<'r> {
    /// Creates a new [`PinnedScanContext`] initialized for `rules`.
    pub(crate) fn new(rules: &'r Rules) -> Self {
        crate::init_logger();

        let num_rules = rules.num_rules() as u32;
        let num_patterns = rules.num_patterns() as u32;

        let ctx = ScanContext {
            runtime_objects: FxHashMap::default(),
            compiled_rules: rules,
            console_log: None,
            current_struct: None,
            scan_timeout: None,
            match_context_size: 0,
            scan_state: ScanState::Idle,
            root_struct: rules.globals().make_root(),
            matching_rules: Vec::new(),
            matching_rules_per_ns: IndexMap::new(),
            num_matching_private_rules: 0,
            wasm: WasmState {
                module: None,
                main_memory: None,
                main_func: None,
                filesize: None,
                pattern_search_done: None,
                store: NonNull::dangling(),
                num_rules,
                num_patterns,
            },
            module_outputs: FxHashMap::default(),
            user_provided_module_outputs: FxHashMap::default(),
            module_state: RefCell::new(ModuleState::default()),
            tracker: MatchTracker {
                pattern_matches: PatternMatches::new(),
                unconfirmed_matches: FxHashMap::default(),
                disabled_patterns: BitVec::repeat(
                    false,
                    num_patterns as usize,
                ),
                max_matches_reached: Vec::new(),
                block_matches: None,
                compiled_rules: rules,
                fast_scan: false,
                deadline: 0,
            },
            vm: VM::new(rules.re_code()),
            custom_base64_engine_cache: Vec::new(),
            #[cfg(feature = "rules-profiling")]
            time_spent_in_pattern: FxHashMap::default(),
            #[cfg(feature = "rules-profiling")]
            time_spent_in_rule: vec![0; num_rules as usize],
            #[cfg(feature = "rules-profiling")]
            rule_execution_start_time: 0,
            #[cfg(feature = "rules-profiling")]
            last_executed_rule: None,
            #[cfg(any(feature = "rules-profiling", feature = "logging"))]
            clock: quanta::Clock::new(),
        };

        // The ScanContext structure belongs to the WASM store, but at the same
        // time the context must have a reference to the store because it is
        // required for accessing the WASM memory from code that only has a
        // reference to ScanContext. This kind of circular data structures are
        // not natural to Rust, and they can be achieved either by using unsafe
        // pointers, or by using Rc::Weak. In this case we are storing a pointer
        // to the store in ScanContext. The store is put into a pinned box in order
        // to make sure that it doesn't move from its original memory address and
        // the pointer remains valid.
        //
        // Also, the `Store` type requires a type T that is static, therefore
        // we are forced to transmute the ScanContext<'r> into ScanContext<'static>.
        // This is safe to do because the Store only lives for the time that
        // the scanner lives, and `_ctx: PhantomData<ScanContext<'r, 'static>>`
        // tells the drop checker that dropping `PinnedScanContext<'r>` drops
        // a `ScanContext<'r, '_>` — ensuring `'r` (both the rules and anything
        // borrowed by a `console_log` callback) strictly outlives the scanner.
        let mut wasm_store = Box::pin(Store::new(
            wasm::get_engine(),
            unsafe {
                transmute::<ScanContext<'r, '_>, ScanContext<'static, 'static>>(
                    ctx,
                )
            },
        ));

        // Initialize the ScanContext.wasm.store pointer that was initially
        // dangling.
        wasm_store.data_mut().wasm.store =
            NonNull::from(wasm_store.as_ref().deref());

        // Instantiate the module. This takes the wasm code provided by the
        // `wasm_mod` function and links its imported functions with the
        // implementations that YARA provides.
        let wasm_instance = wasm::get_linker()
            .instantiate(wasm_store.as_context_mut(), rules.wasm_mod())
            .unwrap();

        // Compute the base offset for the bitmap that contains matching
        // information for patterns. This bitmap has 1 bit per pattern, the
        // N-th bit is set if pattern with PatternId = N matched. The bitmap
        // starts right after the bitmap that contains matching information
        // for rules.
        let matching_patterns_bitmap_base =
            MATCHING_RULES_BITMAP_BASE as u32 + num_rules.div_ceil(8);

        // Compute the required memory size in 64KB pages.
        let mem_size = u32::div_ceil(
            matching_patterns_bitmap_base + num_patterns.div_ceil(8),
            65536,
        );

        // The main memory and the global variables are defined and exported by
        // the module itself, see `WasmModuleBuilder::new`.
        let main_memory = wasm_instance
            .get_memory(wasm_store.as_context_mut(), "main_memory")
            .unwrap();

        if mem_size > 1 {
            main_memory
                .grow(wasm_store.as_context_mut(), (mem_size - 1) as u64)
                .unwrap();
        }

        wasm_instance
            .get_global(
                wasm_store.as_context_mut(),
                "matching_patterns_bitmap_base",
            )
            .unwrap()
            .set(
                wasm_store.as_context_mut(),
                Val::I32(matching_patterns_bitmap_base as i32),
            )
            .unwrap();

        let filesize = wasm_instance
            .get_global(wasm_store.as_context_mut(), "filesize")
            .unwrap();

        let pattern_search_done = wasm_instance
            .get_global(wasm_store.as_context_mut(), "pattern_search_done")
            .unwrap();

        // Obtain a reference to the "main" function exported by the module.
        let main_fn = wasm_instance
            .get_typed_func::<(), i32>(wasm_store.as_context_mut(), "main")
            .unwrap();

        let ctx = wasm_store.data_mut();

        ctx.wasm.module = Some(wasm_instance);
        ctx.wasm.main_memory = Some(main_memory);
        ctx.wasm.main_func = Some(main_fn);
        ctx.wasm.filesize = Some(filesize);
        ctx.wasm.pattern_search_done = Some(pattern_search_done);

        Self { store: wasm_store, _ctx: PhantomData }
    }

    /// Returns a reference to the underlying [`ScanContext`].
    #[cfg(feature = "rules-profiling")]
    #[inline]
    pub(crate) fn get<'d>(&'d self) -> &'d ScanContext<'r, 'd> {
        // SAFETY: `self._ctx` guarantees `'r` strictly outlives `self`, and
        // both the reference lifetime and scanned-data lifetime `'d` are
        // bounded by `&'d self`.
        unsafe {
            transmute::<&ScanContext<'static, 'static>, &ScanContext<'r, 'd>>(
                self.store.data(),
            )
        }
    }

    /// Returns a mutable reference to the underlying [`ScanContext`].
    #[inline]
    pub(crate) fn get_mut<'d>(&'d mut self) -> &'d mut ScanContext<'r, 'd> {
        // SAFETY: `self._ctx` guarantees `'r` strictly outlives `self`, and
        // both the exclusive borrow and scanned-data lifetime `'a` are bounded
        // by `&'d mut self`, preventing aliasing borrows.
        unsafe {
            transmute::<
                &mut ScanContext<'static, 'static>,
                &mut ScanContext<'r, 'd>,
            >(self.store.data_mut())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{SubPatternFlags, verify_literal};

    #[test]
    fn verify_literal_overflow() {
        assert!(!verify_literal(
            b"ab",
            b"abcdef",
            usize::MAX,
            SubPatternFlags::empty(),
        ));
    }
}
