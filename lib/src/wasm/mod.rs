/*! WASM runtime

During the compilation process the condition associated to each YARA rule is
translated into WebAssembly (WASM) code. Depending on the selected target, this
code is later executed either by embedded [wasmtime](https://wasmtime.dev/) or
by YARA-X's browser-oriented custom WASM runtime shim.

For each instance of [`crate::compiler::Rules`] the compiler creates a WASM
module. This WASM module works in close collaboration with YARA's Rust code for
evaluating the rule's conditions. For example, the WASM module exports a
function called `main`, which contains the code that evaluates the conditions
of all the compiled rules. This WASM function is called by YARA at scan time,
and the WASM code calls back the Rust [`rule_match`] function for notifying
YARA about matching rules. The WASM module calls Rust functions in many other
cases, for example when it needs to call YARA built-in functions like
`uint8(...)`, or functions implemented by YARA modules.

WASM and Rust code also share information via WASM global variables and by
sharing memory. For example, the value for YARA's `filesize` keyword is
stored in a WASM global variable that is initialized by Rust code, and read
by WASM code when `filesize` is used in the condition.

# Memory layout

The memory of these WASM modules is organized as follows.

```text
  ┌──────────────────────────┐ 0
  │ Variable undefined flags │
  ├──────────────────────────┤ VARS_STACK_START
  │ Variable #0              │
  │ Variable #1              │
  : ...                      :
  │ Variable #n              │
  : ...                      :
  │                          │
  ├──────────────────────────┤ LOOKUP_INDEXES_START
  │ Field lookup indexes     │
  ├──────────────────────────┤ MATCHING_RULES_BITMAP_BASE
  │ Matching rules bitmap    │
  │                          │
  :                          :
  │                          │
  ├──────────────────────────┤
  │ Matching patterns bitmap │
  │                          │
  :                          :
  │                          │
  └──────────────────────────┘
```

# Variable undefined flags

The first few bytes in WASM memory contains a bitmap where each bit indicates
whether one of the variables is undefined or not. The bitmap is 128-bits long,
which is also the number of variable that follow the bitmap in memory. When
some variable is flagged as undefined (the corresponding bit in the bitmap is
set) the value of the variable is ignored.

# Field lookup

While evaluating rule condition's, the WASM code needs to obtain from YARA the
values stored in structures, maps and arrays. In order to minimize the number
of calls from WASM to Rust, these field lookups are performed in bulk. For
example, suppose that a YARA module named `some_module` exports a structure
named `some_struct` that has an integer field named `some_int`. For accessing,
that field in a YARA rule you would write `some_module.some_struct.some_int`.
The WASM code for obtaining the value of `some_int` consists in a single call
to the [`lookup_integer`] function. This functions receives a series of field
indexes: the index of `some_module` within the global structure, the index
of `some_struct` within `some_module`, and finally the index of `some_int`,
within `some_struct`. These indexes are stored starting at offset 1024 in
the WASM module's main memory (see "Memory layout") before calling
[`lookup_integer`], while the global variable `lookup_num_lookup_indexes` says
how many indexes to lookup.

See the [`lookup_field`] function.

 */
use std::any::{TypeId, type_name};
use std::borrow::Cow;
use std::mem;
use std::ops::RangeInclusive;
use std::rc::Rc;
use std::sync::{LazyLock, OnceLock};

use bstr::{BString, ByteSlice};
use rustc_hash::FxHashMap;
use smallvec::{SmallVec, smallvec};
use yara_x_macros::wasm_export;

use crate::compiler::{LiteralId, PatternId, RegExpId, RuleId};
use crate::scanner::{RuntimeObjectHandle, ScanContext};
use crate::types::{
    Array, Func, FuncSignature, Map, Struct, TypeValue, Value,
};
use crate::wasm::runtime::{
    AsContext, AsContextMut, Caller, Config, Engine, FuncType, Linker,
    Trampoline, TrampolineResult, ValRaw, ValType,
};
use crate::wasm::string::RuntimeString;
use crate::wasm::string::String as _;
use crate::{ScanError, wasm};

pub(crate) mod builder;
pub(crate) mod runtime;
pub(crate) mod string;

/// Maximum number of variables.
pub(crate) const MAX_VARS: i32 = 2048;
/// Offset in module's main memory where the space for variables start.
/// The space that goes from 0 to VARS_STACK_START is dedicated to the flags
/// that indicate whether a variable is undefined. That's why this space
/// is MAX_VARS / 8 bytes, we only need a bit per variable.
pub(crate) const VARS_STACK_START: i32 = MAX_VARS / 8;
/// Offset in module's main memory where the space for variables end.
pub(crate) const VARS_STACK_END: i32 = VARS_STACK_START + MAX_VARS * 8;

/// Offset in module's main memory where the space for lookup indexes start.
pub(crate) const LOOKUP_INDEXES_START: i32 = VARS_STACK_END;
/// Offset in module's main memory where the space for lookup indexes end.
pub(crate) const LOOKUP_INDEXES_END: i32 = LOOKUP_INDEXES_START + 1024;

/// Offset in module's main memory where resides the bitmap that tells if a
/// rule matches or not. This bitmap contains one bit per rule, if the N-th
/// bit is set, it indicates that the rule with RuleId = N matched.
pub(crate) const MATCHING_RULES_BITMAP_BASE: i32 = LOOKUP_INDEXES_END;

inventory::collect!(WasmExport);

/// Returns an iterator of [`WasmExport`] structs that describes the functions
/// that are callable from WASM code.
///
/// Module exports (`WasmExportKind::Module`) that do not belong to any
/// registered YARA module are excluded so orphaned `#[module_export]`
/// functions cannot collide with built-in or internal WASM imports.
pub(crate) fn wasm_exports() -> impl Iterator<Item = &'static WasmExport> {
    inventory::iter::<WasmExport>().filter(|export| {
        export.kind != WasmExportKind::Module
            || export.owner_module().is_some()
    })
}

/// Describes the kind and visibility scope of a [`WasmExport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WasmExportKind {
    /// Internal runtime helper callable only from compiler-emitted WASM code,
    /// never visible to YARA rules.
    Internal,
    /// Global built-in YARA function visible in all rules without importing a
    /// module (e.g: `uint8`, `uint16`, `float32`).
    Builtin,
    /// Top-level function exported by a YARA module via `#[module_export]`.
    Module,
    /// Method of some YARA type or protobuf structure, holding the target
    /// type's name (e.g: `"RuntimeString"`, `"my_module.MyStruct"`).
    Method(&'static str),
}

/// Describes a function that is exported to WASM code.
#[allow(rustdoc::private_intra_doc_links)]
pub struct WasmExport {
    /// Function's name.
    pub name: &'static str,
    /// Optional alternate name (alias) for the function.
    pub alias: Option<&'static str>,
    /// Function's mangled name. The mangled name contains information about
    /// the function's arguments and return type. For additional details see
    /// [`crate::types::MangledFnName`].
    pub mangled_name: &'static str,
    /// Kind and visibility scope of the exported function.
    pub kind: WasmExportKind,
    /// Path of the module where the function resides. This an absolute path
    /// that includes the crate name (e.g: yara_x::modules::test_proto2)
    pub rust_module_path: &'static str,
    /// Controls whether imported module state must be synchronized before
    /// and/or after invoking the callback from generated WASM code.
    pub sync_flags: u32,
    /// Reference to some type that implements the WasmExportedFn trait.
    pub func: &'static (dyn WasmExportedFn + Send + Sync),
    /// Function's documentation description.
    pub description: Option<Cow<'static, str>>,
}

impl WasmExport {
    /// Returns an iterator over the names under which this function is
    /// exposed, starting with [`Self::name`] followed by [`Self::alias`] if
    /// present.
    pub fn names(&self) -> impl Iterator<Item = &'static str> {
        std::iter::once(self.name).chain(self.alias)
    }

    /// Returns the fully qualified name for a #[wasm_export] function.
    ///
    /// The fully qualified name includes not only the function's name, but
    /// also the module's name (e.g: `my_module.my_struct.my_func@ii@i`)
    pub(crate) fn fully_qualified_mangled_name(&self) -> String {
        if let Some(module) = self.owner_module() {
            return format!("{}.{}", module.name(), self.mangled_name);
        }
        self.mangled_name.to_owned()
    }

    /// Returns the registered YARA module that this export belongs to, if
    /// any.
    ///
    /// Only [`WasmExportKind::Module`] exports belong to a module, and only if
    /// defined in the module's `rust_module_name`, which is the Rust module
    /// where `register_module!` was invoked.
    pub(crate) fn owner_module(
        &self,
    ) -> Option<&'static dyn crate::modules::RegisteredModule> {
        if self.kind != WasmExportKind::Module {
            return None;
        }
        crate::modules::registered_modules().find(|module| {
            module.rust_module_name() == Some(self.rust_module_path)
        })
    }

    /// Returns true if this export comes from YARA itself as a global
    /// built-in function, not from a YARA module, method, or internal helper.
    pub fn builtin(&self) -> bool {
        self.kind == WasmExportKind::Builtin
    }

    /// Returns a hash map with all function exported to WASM that match the
    /// given predicate.
    ///
    /// Keys are function names (including any aliases) and values are [`Func`]
    /// structures. Overloaded functions appear in the map as a single entry
    /// where the [`Func`] has multiple signatures.
    pub(crate) fn get_functions<P>(
        predicate: P,
    ) -> FxHashMap<&'static str, Func>
    where
        P: FnMut(&&WasmExport) -> bool,
    {
        let mut functions: FxHashMap<&'static str, Func> =
            FxHashMap::default();

        // Iterate over the WASM exports looking for those that match the
        // predicate. Add them to `functions` map under their primary name and
        // any aliases, or update the `Func` object with an additional
        // signature if the function is overloaded.
        for export in wasm_exports().filter(predicate) {
            let mangled_name = export.fully_qualified_mangled_name();
            let description = export.description.clone();
            for name in export.names() {
                // If the function was already present in the map is because it
                // has multiple signatures. If that's the case, add more
                // signatures to the existing `Func` object.
                if let Some(function) = functions.get_mut(name) {
                    let mut signature =
                        FuncSignature::from(mangled_name.clone());
                    signature.doc = description.clone();
                    function.add_signature(signature);
                } else {
                    let mut func = Func::from(mangled_name.clone());
                    // Update the description for the first and only signature
                    // in the function.
                    let signature = func.signatures_mut().get_mut(0).unwrap();
                    // It's safe to get a mutable reference to the signature
                    // with Rc::get_mut because the Rc was just created and
                    // there's a single reference to it.
                    let signature = Rc::get_mut(signature).unwrap();
                    signature.doc = description.clone();
                    functions.insert(name, func);
                }
            }
        }

        functions
    }

    /// Returns the methods implemented for the type with the given name.
    ///
    /// `type_name` is one of the strings passed in the `method_of` field to
    /// the `module_export` macro. For instance, in the example below we
    /// specify that `some_method` is a method of `my_module.MyStructure`. If
    /// we call `get_methods` with `"my_module.MyStructure"` it returns
    /// a hash map that contains a [`Func`] describing `some_method`.
    ///
    /// ```text
    /// #[module_export(method_of = "my_module.MyStructure")]
    /// fn some_method(...) { ... }
    /// ```
    pub(crate) fn get_methods(
        type_name: &str,
    ) -> FxHashMap<&'static str, Func> {
        WasmExport::get_functions(
            |export| matches!(export.kind, WasmExportKind::Method(name) if name == type_name),
        )
    }
}

/// Trait implemented for all types that represent a function exported to WASM.
///
/// Implementors of this trait are [`WasmExportedFn0`], [`WasmExportedFn1`],
/// [`WasmExportedFn2`], etc. Each of these types is a generic type that
/// represents all functions with 0, 1, and 2 arguments respectively.
pub trait WasmExportedFn {
    /// Returns the function that will be passed to the selected runtime linker
    /// while linking the WASM code to this function.
    fn trampoline(&'static self) -> Trampoline<ScanContext<'static, 'static>>;

    /// Returns a [`Vec<ValType>`] with the types of the function's
    /// arguments
    fn wasmtime_args(&'static self) -> Vec<ValType>;

    /// Returns a [`Vec<ValType>`] with the types of the function's
    /// return values.
    fn wasmtime_results(&'static self) -> WasmResultArray<ValType>;

    /// Returns a [`Vec<walrus::ValType>`] with the types of the function's
    /// arguments
    fn walrus_args(&'static self) -> Vec<walrus::ValType> {
        self.wasmtime_args().iter().map(wasmtime_to_walrus).collect()
    }

    /// Returns a [`Vec<walrus::ValType>`] with the types of the function's
    /// return values.
    fn walrus_results(&'static self) -> WasmResultArray<walrus::ValType> {
        self.wasmtime_results().iter().map(wasmtime_to_walrus).collect()
    }
}

const MAX_RESULTS: usize = 4;
type WasmResultArray<T> = SmallVec<[T; MAX_RESULTS]>;

/// A trait for converting raw values received from WASM code into Rust types.
///
/// Functions decorated with `#[wasm_export]` must have arguments of some type
/// `T` so that [`WasmArg<T>`] is implemented for [`ValRaw`].
///
/// By implementing [`WasmArg<T>`] for [`ValRaw`], the raw values received from
/// WASM code can be converted into Rust type `T`.
trait WasmArg<T> {
    fn raw_into(self, _: &mut ScanContext) -> T;
}

impl WasmArg<i64> for ValRaw {
    #[inline]
    fn raw_into(self, _: &mut ScanContext) -> i64 {
        self.get_i64()
    }
}

impl WasmArg<i32> for ValRaw {
    #[inline]
    fn raw_into(self, _: &mut ScanContext) -> i32 {
        self.get_i32()
    }
}

impl WasmArg<f64> for ValRaw {
    #[inline]
    fn raw_into(self, _: &mut ScanContext) -> f64 {
        f64::from_bits(self.get_f64())
    }
}

impl WasmArg<f32> for ValRaw {
    #[inline]
    fn raw_into(self, _: &mut ScanContext) -> f32 {
        f32::from_bits(self.get_f32())
    }
}

impl WasmArg<bool> for ValRaw {
    #[inline]
    fn raw_into(self, _: &mut ScanContext) -> bool {
        self.get_i32() == 1
    }
}

impl WasmArg<RuleId> for ValRaw {
    #[inline]
    fn raw_into(self, _: &mut ScanContext) -> RuleId {
        RuleId::from(self.get_i32())
    }
}

impl WasmArg<PatternId> for ValRaw {
    #[inline]
    fn raw_into(self, _: &mut ScanContext) -> PatternId {
        PatternId::from(self.get_i32())
    }
}

impl WasmArg<LiteralId> for ValRaw {
    #[inline]
    fn raw_into(self, _: &mut ScanContext) -> LiteralId {
        LiteralId::from(self.get_i32())
    }
}

impl WasmArg<RegExpId> for ValRaw {
    #[inline]
    fn raw_into(self, _: &mut ScanContext) -> RegExpId {
        RegExpId::from(self.get_i32())
    }
}

impl WasmArg<RuntimeString> for ValRaw {
    #[inline]
    fn raw_into(self, ctx: &mut ScanContext) -> RuntimeString {
        RuntimeString::from_wasm(ctx, self.get_i64())
    }
}

impl WasmArg<Rc<Array>> for ValRaw {
    #[inline]
    fn raw_into(self, ctx: &mut ScanContext) -> Rc<Array> {
        let handle = RuntimeObjectHandle::from(self.get_i64());
        ctx.runtime_objects.get(&handle).unwrap().as_array()
    }
}

impl WasmArg<Rc<Map>> for ValRaw {
    #[inline]
    fn raw_into(self, ctx: &mut ScanContext) -> Rc<Map> {
        let handle = RuntimeObjectHandle::from(self.get_i64());
        ctx.runtime_objects.get(&handle).unwrap().as_map()
    }
}

impl WasmArg<Rc<Struct>> for ValRaw {
    #[inline]
    fn raw_into(self, ctx: &mut ScanContext) -> Rc<Struct> {
        let handle = RuntimeObjectHandle::from(self.get_i64());
        ctx.runtime_objects.get(&handle).unwrap().as_struct()
    }
}

impl WasmArg<Option<Rc<Struct>>> for ValRaw {
    #[inline]
    fn raw_into(self, ctx: &mut ScanContext) -> Option<Rc<Struct>> {
        let handle = RuntimeObjectHandle::from(self.get_i64());
        if handle == RuntimeObjectHandle::NULL {
            return None;
        }
        Some(ctx.runtime_objects.get(&handle).unwrap().as_struct())
    }
}

/// A trait for converting a function result into an array of [`ValRaw`] values
/// suitable to be passed to WASM code.
///
/// Functions with the `#[wasm_export]` attribute must return a type that
/// implements this trait.
pub(crate) trait WasmResult {
    /// Returns the WASM values representing this result.
    fn values(self, _: &mut ScanContext) -> WasmResultArray<ValRaw>;

    /// Returns the WASM types that conform this result.
    fn types() -> WasmResultArray<ValType>;
}

impl WasmResult for () {
    fn values(self, _: &mut ScanContext) -> WasmResultArray<ValRaw> {
        smallvec![]
    }

    fn types() -> WasmResultArray<ValType> {
        smallvec![]
    }
}

macro_rules! impl_wasm_result_for_int {
    ($($ty:ty),*) => {
        $(
            impl WasmResult for $ty {
                fn values(self, _: &mut ScanContext) -> WasmResultArray<ValRaw> {
                    smallvec![ValRaw::i64(self as i64)]
                }

                fn types() -> WasmResultArray<ValType> {
                    smallvec![ValType::I64]
                }
            }
        )*
    };
}

impl_wasm_result_for_int!(i8, i16, i32, i64, u8, u16, u32, u64);

impl WasmResult for f32 {
    fn values(self, _: &mut ScanContext) -> WasmResultArray<ValRaw> {
        smallvec![ValRaw::f32(f32::to_bits(self))]
    }

    fn types() -> WasmResultArray<ValType> {
        smallvec![ValType::F32]
    }
}

impl WasmResult for f64 {
    fn values(self, _: &mut ScanContext) -> WasmResultArray<ValRaw> {
        smallvec![ValRaw::f64(f64::to_bits(self))]
    }

    fn types() -> WasmResultArray<ValType> {
        smallvec![ValType::F64]
    }
}

impl WasmResult for bool {
    fn values(self, _: &mut ScanContext) -> WasmResultArray<ValRaw> {
        smallvec![ValRaw::i32(self as i32)]
    }

    fn types() -> WasmResultArray<ValType> {
        smallvec![ValType::I32]
    }
}

impl<S: wasm::string::String> WasmResult for S {
    fn values(self, ctx: &mut ScanContext) -> WasmResultArray<ValRaw> {
        smallvec![ValRaw::i64(self.into_wasm_with_ctx(ctx))]
    }

    fn types() -> WasmResultArray<ValType> {
        smallvec![ValType::I64]
    }
}

impl WasmResult for RuntimeObjectHandle {
    fn values(self, _: &mut ScanContext) -> WasmResultArray<ValRaw> {
        smallvec![ValRaw::i64(self.into())]
    }

    fn types() -> WasmResultArray<ValType> {
        smallvec![ValType::I64]
    }
}

impl WasmResult for Rc<BString> {
    fn values(self, ctx: &mut ScanContext) -> WasmResultArray<ValRaw> {
        let s = RuntimeString::Rc(self);
        smallvec![ValRaw::i64(s.into_wasm_with_ctx(ctx))]
    }

    fn types() -> WasmResultArray<ValType> {
        smallvec![ValType::I64]
    }
}

impl WasmResult for Rc<Struct> {
    fn values(self, ctx: &mut ScanContext) -> WasmResultArray<ValRaw> {
        let handle = ctx.store_struct(self);
        smallvec![ValRaw::i64(handle.into())]
    }

    fn types() -> WasmResultArray<ValType> {
        smallvec![ValType::I64]
    }
}

impl<A, B> WasmResult for (A, B)
where
    A: WasmResult,
    B: WasmResult,
{
    fn values(self, ctx: &mut ScanContext) -> WasmResultArray<ValRaw> {
        let mut result = self.0.values(ctx);
        result.extend(self.1.values(ctx));
        result
    }

    fn types() -> WasmResultArray<ValType> {
        let mut result = A::types();
        result.extend(B::types());
        result
    }
}

impl<T> WasmResult for Option<T>
where
    T: WasmResult + Default,
{
    fn values(self, ctx: &mut ScanContext) -> WasmResultArray<ValRaw> {
        match self {
            Some(value) => {
                let mut result = value.values(ctx);
                result.push(ValRaw::i32(0));
                result
            }
            None => {
                let mut result = T::default().values(ctx);
                result.push(ValRaw::i32(1));
                result
            }
        }
    }

    fn types() -> WasmResultArray<ValType> {
        let mut result = T::types();
        result.push(ValType::I32);
        result
    }
}

fn wasmtime_to_walrus(ty: &ValType) -> walrus::ValType {
    #[allow(unreachable_patterns)]
    match ty {
        ValType::I64 => walrus::ValType::I64,
        ValType::I32 => walrus::ValType::I32,
        ValType::F64 => walrus::ValType::F64,
        ValType::F32 => walrus::ValType::F32,
        _ => unreachable!(),
    }
}

#[allow(clippy::if_same_then_else)]
fn type_id_to_wasmtime(
    type_id: TypeId,
    type_name: &'static str,
) -> &'static [ValType] {
    if type_id == TypeId::of::<i64>() {
        return &[ValType::I64];
    } else if type_id == TypeId::of::<i32>() {
        return &[ValType::I32];
    } else if type_id == TypeId::of::<f64>() {
        return &[ValType::F64];
    } else if type_id == TypeId::of::<f32>() {
        return &[ValType::F32];
    } else if type_id == TypeId::of::<bool>() {
        return &[ValType::I32];
    } else if type_id == TypeId::of::<LiteralId>() {
        return &[ValType::I32];
    } else if type_id == TypeId::of::<PatternId>() {
        return &[ValType::I32];
    } else if type_id == TypeId::of::<RuleId>() {
        return &[ValType::I32];
    } else if type_id == TypeId::of::<RegExpId>() {
        return &[ValType::I32];
    } else if type_id == TypeId::of::<()>() {
        return &[];
    } else if type_id == TypeId::of::<RuntimeString>() {
        return &[ValType::I64];
    } else if type_id == TypeId::of::<Option<Rc<Struct>>>() {
        return &[ValType::I64];
    } else if type_id == TypeId::of::<Rc<Struct>>() {
        return &[ValType::I64];
    } else if type_id == TypeId::of::<Rc<Array>>() {
        return &[ValType::I64];
    } else if type_id == TypeId::of::<Rc<Map>>() {
        return &[ValType::I64];
    }
    panic!("type `{type_name}` can't be an argument")
}

/// Macro that creates types [`WasmExportedFn0`], [`WasmExportedFn1`], etc,
/// and implements the [`WasmExportedFn`] trait for them.
macro_rules! impl_wasm_exported_fn {
    ($name:ident $($args:ident)*) => {
        #[allow(dead_code)]
        #[allow(missing_docs)]
        pub struct $name <$($args,)* R>
        where
            $($args: 'static,)*
            R: 'static,
        {
            pub target_fn: &'static (dyn Fn(&mut Caller<'_, ScanContext>, $($args),*) -> R
                          + Send
                          + Sync
                          + 'static),
        }

        #[allow(dead_code)]
        impl<$($args,)* R> WasmExportedFn for $name<$($args,)* R>
        where
            $(ValRaw: WasmArg<$args>,)*
            R: WasmResult,
        {
            #[allow(unused_mut)]
            fn wasmtime_args(&'static self) -> Vec<ValType> {
                let mut result = Vec::new();
                $(
                    result.extend_from_slice(type_id_to_wasmtime(
                        TypeId::of::<$args>(),
                        type_name::<$args>(),
                    ));
                )*
                result
            }

            fn wasmtime_results(&'static self) -> WasmResultArray<ValType> {
                R::types()
            }

            #[allow(unused_assignments)]
            #[allow(unused_variables)]
            #[allow(non_snake_case)]
            #[allow(unused_mut)]
            fn trampoline(&'static self) -> Trampoline<ScanContext<'static, 'static>> {
                Box::new(
                    |mut caller: Caller<'_, ScanContext>,
                     args_and_results: &mut [ValRaw]|
                     -> TrampolineResult {
                        let mut i = 0;
                        $(
                            let $args = args_and_results[i].raw_into(caller.data_mut());
                            i += 1;
                        )*

                        let result = (self.target_fn)(&mut caller, $($args),*);

                        // The WASM runtime checks the epoch deadline only at
                        // function entries and loop headers, not when the
                        // WASM code calls a host function. A condition can be
                        // a long sequence of calls to expensive functions
                        // without any loop in between, so the deadline must
                        // also be checked here. Otherwise, such a condition
                        // keeps running long after the timeout has expired.
                        if caller.data().deadline_reached() {
                            return Err(ScanError::Timeout.into());
                        }

                        let result = result.values(caller.data_mut());

                        let result_slice = result.as_slice();
                        let num_results = result_slice.len();

                        args_and_results[0..num_results].clone_from_slice(result_slice);

                        TrampolineResult::Ok(())
                    },
                )
            }
        }
    };
}

// Generate multiple structures implementing the WasmExportedFn trait,
// each for a different number of arguments. The WasmExportedFn0 is a generic
// type that represents all exported functions that have no arguments,
// WasmExportedFn1 represents functions with 1 argument, and so on.
impl_wasm_exported_fn!(WasmExportedFn0);
impl_wasm_exported_fn!(WasmExportedFn1 A1);
impl_wasm_exported_fn!(WasmExportedFn2 A1 A2);
impl_wasm_exported_fn!(WasmExportedFn3 A1 A2 A3);
impl_wasm_exported_fn!(WasmExportedFn4 A1 A2 A3 A4);

/// Table with identifiers of variables and memories shared by the WASM
/// module with the host.
#[derive(Clone)]
pub(crate) struct WasmSymbols {
    /// The WASM module's main memory.
    pub main_memory: walrus::MemoryId,

    /// Function that checks if a pattern matched or not. This function
    /// receives the pattern ID and returns a boolean.
    pub check_for_pattern_match: walrus::FunctionId,

    /// Global variable that contains the value for `filesize`.
    pub filesize: walrus::GlobalId,

    /// Global variable that is set to true after the pattern search phase
    /// has been executed. In this phase the data is scanned looking for
    /// all the patterns at the same time using the Aho-Corasick algorithm.
    /// However, this phase is executed lazily, when rule conditions are
    /// evaluated and some of them needs to know if a pattern matched or not.
    pub pattern_search_done: walrus::GlobalId,

    /// Local variables used for temporary storage.
    pub i64_tmp_a: walrus::LocalId,
    pub i64_tmp_b: walrus::LocalId,
    pub i32_tmp: walrus::LocalId,
    pub f64_tmp: walrus::LocalId,
}

pub(crate) static CONFIG: LazyLock<Config> = LazyLock::new(|| {
    let mut config = Config::default();
    // Wasmtime produces a nasty warning when linked against musl. The
    // warning can be fixed by disabling native unwind information.
    //
    // More details:
    //
    // https://github.com/bytecodealliance/wasmtime/issues/8897
    // https://github.com/VirusTotal/yara-x/issues/181
    //
    #[cfg(target_env = "musl")]
    config.native_unwind_info(false);

    #[cfg(feature = "pulley")]
    {
        #[cfg(target_pointer_width = "64")]
        config.target("pulley64").unwrap();
        #[cfg(target_pointer_width = "32")]
        config.target("pulley32").unwrap();
    }

    config.cranelift_opt_level(runtime::OptLevel::SpeedAndSize);
    config.epoch_interruption(true);

    // 16MB should be enough for each WASM module. Each module needs a
    // fixed amount of memory that is only a few KB long, plus a variable
    // amount that depends on the number of rules and patterns (1 bit per
    // rule and 1 bit per pattern). With 16MB there's enough space for
    // millions of rules and patterns. By default, this is 4GB in 64-bits
    // systems, which causes a reservation of 4GB of virtual address space
    // (not physical RAM) per module (and therefore per Scanner). In some
    // scenarios where virtual address space is limited (i.e: Docker
    // instances) this is problematic. See:
    // https://github.com/VirusTotal/yara-x/issues/292
    config.memory_reservation(0x1000000);

    // WASM memory won't grow, there's no need to allocate space for
    // future grow.
    config.memory_reservation_for_growth(0);

    // As the memory can't grow, it won't move. By explicitly indicating
    // this, modules can be compiled with static knowledge the base pointer
    // of linear memory never changes to enable optimizations.
    config.memory_may_move(false);

    config
});

/// The global WASM engine used everywhere.
///
/// The engine is initialized once, the first time that it is used,
/// and then reused. It needs to be mutable so that the [`free_engine`]
/// can destroy it.
static mut ENGINE: OnceLock<Engine> = OnceLock::new();

/// Returns the global WASM engine used everywhere.
pub(crate) fn get_engine<'a>() -> &'a Engine {
    unsafe {
        // Static mutable references are dangerous and should be used
        // with care, that's why the compiler has the static_mut_refs
        // warning. Here it's safe to have a mutable static reference
        // to the engine, because this reference is mutated only once
        // when the engine is initialized, and then again if `free_engine`
        // is called.
        #[allow(static_mut_refs)]
        ENGINE.get_or_init(|| Engine::new(&CONFIG).unwrap())
    }
}

/// Frees the global WASM engine.
///
/// This function only needs to be called in a very specific scenario:
/// when YARA-X is used as a dynamically loaded library (`.so`, `.dll`,
/// `.dylib`) **and** that library must be unloaded at runtime.
///
/// Its primary purpose is to remove the process-wide signal handlers
/// installed by the WASM engine.
///
/// # Safety
///
/// This function is **unsafe** to call under normal circumstances. It has
/// strict preconditions that must be met:
///
/// - There must be no other active `wasmtime` engines in the process. This
///   applies not only to clones of this engine (which should not exist),
///   but to *any* `wasmtime` engine, since global state shared by all
///   engines is torn down.
///
/// - On Unix platforms, no other signal handlers may have been installed
///   for signals intercepted by `wasmtime`. If other handlers have been set,
///   `wasmtime` cannot reliably restore the original state, which may lead
///   to undefined behavior.
pub(crate) unsafe fn free_engine() {
    // `unload_process_handlers` is called only in the platforms where
    // wasmtime actually installs signal handlers. See:
    // https://github.com/bytecodealliance/wasmtime/blob/9362e47987363c350a8d9d09aa56677425496fb7/crates/wasmtime/build.rs#L20
    #[cfg(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "s390x",
    ))]
    {
        #[allow(static_mut_refs)]
        unsafe {
            // The linker holds a reference to the engine, it must be
            // dropped first, as `unload_process_handlers` requires the
            // engine to be the only remaining reference.
            LINKER.take();
            ENGINE.take().unwrap().unload_process_handlers()
        }
    }
}

/// Linker with the host functions exported to WASM code.
///
/// Building the linker requires registering every function exported to
/// WASM code, which is expensive and produces the same result every time.
/// For this reason, the linker is built only once and shared by every
/// scanner. It needs to be mutable so that [`free_engine`] can destroy it.
static mut LINKER: OnceLock<Linker<ScanContext<'static, 'static>>> =
    OnceLock::new();

/// Returns the global linker with the host functions exported to WASM code.
pub(crate) fn get_linker<'a>() -> &'a Linker<ScanContext<'static, 'static>> {
    unsafe {
        // See the comment in `get_engine`.
        #[allow(static_mut_refs)]
        LINKER.get_or_init(new_linker)
    }
}

fn new_linker() -> Linker<ScanContext<'static, 'static>> {
    let engine = get_engine();
    let mut linker = Linker::<ScanContext<'static, 'static>>::new(engine);

    for export in wasm_exports() {
        let func_type = FuncType::new(
            engine,
            export.func.wasmtime_args(),
            export.func.wasmtime_results(),
        );
        // Using `func_new_unchecked` instead of `func_new` makes function
        // calls from WASM to Rust around 3x faster.
        unsafe {
            linker
                .func_new_unchecked(
                    export.rust_module_path,
                    export.fully_qualified_mangled_name().as_str(),
                    func_type,
                    export.sync_flags,
                    export.func.trampoline(),
                )
                .unwrap();
        }
    }

    linker
}

/// Invoked from WASM for triggering the pattern search phase.
#[wasm_export(sync = "both")]
pub(crate) fn search_for_patterns(caller: &mut Caller<'_, ScanContext>) {
    // The WASM runtime and `search_for_patterns` each track timeouts
    // independently: the runtime uses epoch deadlines, while
    // `search_for_patterns` relies on the global HEARTBEAT_COUNTER.
    // This means `search_for_patterns` may time out first, while the
    // WASM runtime has not yet hit its own deadline (though it soon
    // will).
    //
    // If a timeout occurred during `search_for_patterns`, force the
    // WASM runtime to raise its own timeout by setting the epoch
    // deadline to 0 (immediate expiry). This forces the WASM runtime
    // to abort the execution of rule conditions as soon as possible
    // after the timeout was detected by `search_for_patterns`.
    if matches!(
        caller.data_mut().search_for_patterns(),
        Err(ScanError::Timeout)
    ) {
        caller.as_context_mut().set_epoch_deadline(0);
    }
}

/// Invoked from WASM to notify when a rule matches.
#[wasm_export(sync = "both")]
pub(crate) fn rule_match(
    caller: &mut Caller<'_, ScanContext>,
    rule_id: RuleId,
) {
    caller.data_mut().track_rule_match(rule_id);
}

/// Invoked from WASM to notify when a rule doesn't match.
#[wasm_export(sync = "both")]
pub(crate) fn rule_no_match(
    caller: &mut Caller<'_, ScanContext>,
    rule_id: RuleId,
) {
    caller.data_mut().track_rule_no_match(rule_id);
}

/// Invoked from WASM to ask whether a pattern matches at a given file
/// offset.
///
/// Returns true if the pattern identified by `pattern_id` matches at `offset`,
/// or false if otherwise.
#[wasm_export(sync = "none")]
pub(crate) fn is_pat_match_at(
    caller: &mut Caller<'_, ScanContext>,
    pattern_id: PatternId,
    offset: i64,
) -> bool {
    // Matches can't occur at negative offsets or offsets larger than
    // usize::MAX.
    let Ok(offset) = usize::try_from(offset) else {
        return false;
    };
    if let Some(matches) =
        caller.data().tracker.pattern_matches.get(pattern_id)
    {
        matches.search(offset).is_ok()
    } else {
        false
    }
}

/// Invoked from WASM to ask whether a pattern matches at some offset within
/// a given range.
///
/// Returns true if the pattern identified by `pattern_id` matches at some
/// offset in the range [`lower_bound`, `upper_bound`], both inclusive.
#[wasm_export(sync = "none")]
pub(crate) fn is_pat_match_in(
    caller: &mut Caller<'_, ScanContext>,
    pattern_id: PatternId,
    lower_bound: i64,
    upper_bound: i64,
) -> bool {
    if let Some(matches) =
        caller.data().tracker.pattern_matches.get(pattern_id)
    {
        matches.matches_in_range(lower_bound..=upper_bound).is_positive()
    } else {
        false
    }
}

/// Invoked from WASM to ask if at least `required` of the patterns in the
/// range `pattern_id_start..=pattern_id_end` (inclusive) match.
///
/// A `required` of zero means that none of the patterns can match, as in
/// `0 of them`, which is equivalent to `none of them`.
#[wasm_export(sync = "none")]
pub(crate) fn pat_range_match(
    caller: &mut Caller<'_, ScanContext>,
    pattern_id_start: PatternId,
    pattern_id_end: PatternId,
    required: i64,
) -> bool {
    assert!(pattern_id_start <= pattern_id_end);

    // TODO: We could use RangeInclusive<PatternId>, but iterating over it
    // requires that PatternId implements `iter::Step` which is currently a
    // nightly-only experimental API:
    // https://doc.rust-lang.org/std/iter/trait.Step.html
    let range: RangeInclusive<usize> =
        pattern_id_start.into()..=pattern_id_end.into();

    // Negative values, which are possible only when the quantifier is computed
    // at runtime (e.g: `int8(0) of ($a, $b)`), can't be satisfied. The same
    // applies to unsigned quantifiers greater than i64::MAX, which are received
    // here as negative numbers, and to values that don't fit in `usize`.
    let Ok(required) = usize::try_from(required) else {
        return false;
    };

    let ctx = caller.data();

    if ctx.tracker.pattern_matches.is_empty() {
        return required == 0;
    }

    let mut num_matches = 0;

    for pattern_id in range {
        let match_found = ctx
            .tracker
            .pattern_matches
            .get(pattern_id.into())
            .is_some_and(|matches| matches.len() > 0);

        if match_found {
            num_matches += 1;
        }
    }

    // `0 of them` means that no pattern matches, like `none of them`, which
    // is how the other `of` expressions behave too.
    if required == 0 {
        return num_matches == 0;
    }

    num_matches >= required
}

/// Invoked from WASM to ask for the number of matches for a pattern.
#[wasm_export(sync = "none")]
pub(crate) fn pat_matches(
    caller: &mut Caller<'_, ScanContext>,
    pattern_id: PatternId,
) -> i64 {
    if let Some(matches) =
        caller.data().tracker.pattern_matches.get(pattern_id)
    {
        matches.len().try_into().unwrap()
    } else {
        0
    }
}

/// Invoked from WASM to ask for the number of matches of a given pattern
/// within some offset range.
///
/// Returns the number of matches for the pattern identified by `pattern_id`
/// that start in the range [`lower_bound`, `upper_bound`], both inclusive.
#[wasm_export(sync = "none")]
pub(crate) fn pat_matches_in(
    caller: &mut Caller<'_, ScanContext>,
    pattern_id: PatternId,
    lower_bound: i64,
    upper_bound: i64,
) -> i64 {
    if let Some(matches) =
        caller.data().tracker.pattern_matches.get(pattern_id)
    {
        matches.matches_in_range(lower_bound..=upper_bound)
    } else {
        0
    }
}

/// Invoked from WASM for evaluating `<quantifier> of <patterns> within <expr>`.
///
/// Returns true if there's a group of matches whose starting offsets are at
/// most `distance` bytes apart, and that contains matches of at least
/// `required` distinct patterns from the pattern set with index `set` (see
/// [`crate::compiler::Rules::get_pattern_set`]).
///
/// If `is_percentage` is not zero, `quantifier` is a percentage of the number
/// of patterns in the set, rounded up. Otherwise it is the number of required
/// patterns. Negative quantifiers or distances (only possible when they are
/// computed at runtime) can't be satisfied. As documented for `of`, a
/// quantifier of zero means that none of the patterns can match.
#[wasm_export(sync = "none")]
pub(crate) fn pat_set_within(
    caller: &mut Caller<'_, ScanContext>,
    set: i32,
    quantifier: i64,
    is_percentage: i32,
    distance: i64,
) -> bool {
    use std::cmp::Reverse;
    use std::collections::{BinaryHeap, VecDeque};

    let ctx = caller.data();

    let Some(pattern_ids) = usize::try_from(set)
        .ok()
        .and_then(|set| ctx.compiled_rules.get_pattern_set(set))
    else {
        unreachable!("invalid pattern set index: {set}")
    };

    let (Ok(quantifier), Ok(distance)) =
        (usize::try_from(quantifier), usize::try_from(distance))
    else {
        return false;
    };

    let required = if is_percentage != 0 {
        (pattern_ids.len() as f64 * quantifier as f64 / 100.0).ceil() as usize
    } else {
        quantifier
    };

    if required > pattern_ids.len() {
        return false;
    }

    // One list of matches per member of the set. The same pattern ID can
    // appear more than once in the set (e.g. two identical patterns in a
    // rule share the same ID), each occurrence counts as a different member.
    let members: Vec<&[crate::scanner::Match]> = pattern_ids
        .iter()
        .map(|pattern_id| {
            ctx.tracker
                .pattern_matches
                .get(*pattern_id)
                .map_or(&[][..], |matches| matches.as_slice())
        })
        .collect();

    let members_with_matches =
        members.iter().filter(|matches| !matches.is_empty()).count();

    if required == 0 {
        return members_with_matches == 0;
    }

    if members_with_matches < required {
        return false;
    }

    if required == 1 {
        return true;
    }

    // Merge the members' match lists (each one sorted by offset) in a single
    // pass, keeping in `window` the matches whose offsets are within
    // `distance` of the latest one, and counting how many distinct members
    // are in the window.
    let mut heap: BinaryHeap<Reverse<(usize, usize, usize)>> = members
        .iter()
        .enumerate()
        .filter_map(|(member, matches)| {
            matches.first().map(|m| Reverse((m.range.start, member, 0)))
        })
        .collect();

    let mut window: VecDeque<(usize, usize)> = VecDeque::new();
    let mut matches_in_window = vec![0_usize; members.len()];
    let mut members_in_window = 0;

    while let Some(Reverse((offset, member, index))) = heap.pop() {
        if let Some(next) = members[member].get(index + 1) {
            heap.push(Reverse((next.range.start, member, index + 1)));
        }

        window.push_back((offset, member));
        matches_in_window[member] += 1;
        if matches_in_window[member] == 1 {
            members_in_window += 1;
        }

        while let Some(&(first_offset, first_member)) = window.front() {
            if offset - first_offset <= distance {
                break;
            }
            window.pop_front();
            matches_in_window[first_member] -= 1;
            if matches_in_window[first_member] == 0 {
                members_in_window -= 1;
            }
        }

        if members_in_window >= required {
            return true;
        }
    }

    false
}

/// Invoked from WASM to ask for the offset where a pattern matched
///
/// Returns the length for the index-th occurrence of the pattern identified
/// by `pattern_id`. The index is 1-based. Returns `None` if the pattern
/// has not matched or there are less than `index` matches.
#[wasm_export(sync = "none")]
pub(crate) fn pat_length(
    caller: &mut Caller<'_, ScanContext>,
    pattern_id: PatternId,
    index: i64,
) -> Option<i64> {
    if let Some(matches) =
        caller.data().tracker.pattern_matches.get(pattern_id)
    {
        let index: usize = index.try_into().ok()?;
        // Index is 1-based, convert it to 0-based before calling `matches.get`
        let m = matches.get(index.checked_sub(1)?)?;
        Some(ExactSizeIterator::len(&m.range) as i64)
    } else {
        None
    }
}

/// Invoked from WASM to ask for the length of some pattern match
///
/// Returns the offset for the index-th occurrence of the pattern identified
/// by `pattern_id`. The index is 1-based. Returns `None` if the pattern
/// has not matched or there are less than `index` matches.
#[wasm_export(sync = "none")]
pub(crate) fn pat_offset(
    caller: &mut Caller<'_, ScanContext>,
    pattern_id: PatternId,
    index: i64,
) -> Option<i64> {
    if let Some(matches) =
        caller.data().tracker.pattern_matches.get(pattern_id)
    {
        let index: usize = index.try_into().ok()?;
        // Index is 1-based, convert it to 0-based before calling `matches.get`
        let m = matches.get(index.checked_sub(1)?)?;
        Some(m.range.start as i64)
    } else {
        None
    }
}

/// Called from WASM to obtain the length of a string.
#[wasm_export(name = "len", method_of = "RuntimeString", sync = "none")]
pub(crate) fn string_len(
    caller: &mut Caller<'_, ScanContext>,
    string: RuntimeString,
) -> i64 {
    string.as_bstr(caller.as_context().data()).len() as i64
}

/// Called from WASM to obtain the length of an array.
#[wasm_export(name = "len", method_of = "Array", sync = "none")]
pub(crate) fn array_len(
    _: &mut Caller<'_, ScanContext>,
    array: Rc<Array>,
) -> i64 {
    array.len() as i64
}

/// Called from WASM to obtain the length of a map.
#[wasm_export(name = "len", method_of = "Map", sync = "none")]
pub(crate) fn map_len(_: &mut Caller<'_, ScanContext>, map: Rc<Map>) -> i64 {
    map.len() as i64
}

/// Given a structure and a series of fields indexes, walks the structure
/// looking for the final field.
///
/// For example, suppose that we have a structure that has two fields, the
/// first one is an integer and the second one is another struct, which in
/// turns have another integer field:
///
/// {
///   integer_field,
///   struct_field: {
///      integer_field
///   }
/// }
///
/// For locating the integer field in the inner structure, we can start at the
/// outer structure and pass the following sequence of field indexes: 1, 0. The
/// first value (1) is the index of `struct_field` within the outer structure,
/// as this field is another structure, we can continue looking for fields, and
/// the next value (0) is the index of `integer_field` within the inner
/// structure. So starting at the outer structure and following the path: 1,0 we
/// reach the inner `integer_field`.
///
/// The initial structure is the one passed in the `structure` argument, or the
/// root structure if this argument is `None`.
///
/// The sequence of indexes is stored in WASM main memory, starting at
/// `LOOKUP_INDEXES_START`, and the number of indexes is indicated by the
/// argument `num_lookup_indexes`.
fn lookup_field(
    caller: &mut Caller<'_, ScanContext>,
    structure: Option<Rc<Struct>>,
    num_lookup_indexes: i32,
) -> TypeValue /* TODO: make this a &TypeValue? */ {
    assert!(num_lookup_indexes > 0);

    let mut store_ctx = caller.as_context_mut();

    let mem_ptr = store_ctx
        .data_mut()
        .wasm
        .main_memory
        .unwrap()
        .data_ptr(&mut store_ctx);

    let lookup_indexes_ptr =
        unsafe { mem_ptr.offset(LOOKUP_INDEXES_START as isize) };

    let lookup_indexes = unsafe {
        std::slice::from_raw_parts::<i32>(
            lookup_indexes_ptr as *const i32,
            num_lookup_indexes as usize,
        )
    };

    // If the passed structure is None, it means that we should start the
    // at the root structure.
    let mut structure =
        structure.as_deref().unwrap_or(&store_ctx.data().root_struct);

    let mut final_field = None;

    for field_index in lookup_indexes {
        // Integers in WASM memory are always stored as little-endian
        // regardless of the endianness of the host platform. If we
        // are in a big-endian platform the integers needs to be swapped
        // for obtaining the original value.
        let field_index = if cfg!(target_endian = "big") {
            field_index.swap_bytes()
        } else {
            *field_index
        };

        let field = structure
            .field_by_index(field_index as usize)
            .unwrap_or_else(|| {
                panic!(
                    "expecting field with index {field_index} in {structure:#?}"
                )
            });

        final_field = Some(field);

        if let TypeValue::Struct(s) = field.type_value() {
            structure = s
        }
    }

    final_field.unwrap().type_value().clone()
}

/// Lookup a field of string type and returns its value.
///
/// See [`lookup_field`].
#[wasm_export(sync = "before")]
pub(crate) fn lookup_string(
    caller: &mut Caller<'_, ScanContext>,
    structure: Option<Rc<Struct>>,
    num_lookup_indexes: i32,
) -> Option<RuntimeString> {
    match lookup_field(caller, structure, num_lookup_indexes) {
        TypeValue::String { value: Value::Var(s), .. } => {
            Some(RuntimeString::Rc(s))
        }
        TypeValue::String { value: Value::Const(s), .. } => {
            Some(RuntimeString::Rc(s))
        }
        TypeValue::String { value: Value::Unknown, .. } => None,
        _ => unreachable!(),
    }
}

/// Lookup a value in a struct, and put its value in a variable.
///
/// See [`lookup_field`].
#[wasm_export(sync = "before")]
pub(crate) fn lookup_object(
    caller: &mut Caller<'_, ScanContext>,
    structure: Option<Rc<Struct>>,
    num_lookup_indexes: i32,
) -> RuntimeObjectHandle {
    let type_value = lookup_field(caller, structure, num_lookup_indexes);
    let ctx = caller.data_mut();
    match type_value {
        TypeValue::Struct(s) => ctx.store_struct(s),
        TypeValue::Array(a) => ctx.store_array(a),
        TypeValue::Map(m) => ctx.store_map(m),
        _ => unreachable!(),
    }
}

macro_rules! gen_lookup_fn {
    ($name:ident, $return_type:ty, $extract_fn:ident) => {
        #[wasm_export(sync = "before")]
        pub(crate) fn $name(
            caller: &mut Caller<'_, ScanContext>,
            structure: Option<Rc<Struct>>,
            num_lookup_indexes: i32,
        ) -> Option<$return_type> {
            lookup_field(caller, structure, num_lookup_indexes).$extract_fn()
        }
    };
}

gen_lookup_fn!(lookup_integer, i64, try_as_integer);
gen_lookup_fn!(lookup_float, f64, try_as_float);
gen_lookup_fn!(lookup_bool, bool, try_as_bool);

macro_rules! gen_array_indexing_fn {
    ($name:ident, $fn:ident, $return_type:ty) => {
        #[wasm_export(sync = "none")]
        pub(crate) fn $name(
            _: &mut Caller<'_, ScanContext>,
            array: Rc<Array>,
            index: i64,
        ) -> Option<$return_type> {
            let index = usize::try_from(index).ok()?;
            array.$fn().get(index).copied()
        }
    };
}

gen_array_indexing_fn!(array_indexing_integer, as_integer_array, i64);
gen_array_indexing_fn!(array_indexing_float, as_float_array, f64);
gen_array_indexing_fn!(array_indexing_bool, as_bool_array, bool);

#[wasm_export(sync = "none")]
#[rustfmt::skip]
pub(crate) fn array_indexing_string(
    _: &mut Caller<'_, ScanContext>,
    array: Rc<Array>,
    index: i64,
) -> Option<Rc<BString>> {
    let index = usize::try_from(index).ok()?;
    array
        .as_string_array()
        .get(index)
        .cloned()
}

#[wasm_export(sync = "none")]
#[rustfmt::skip]
pub(crate) fn array_indexing_struct(
    _: &mut Caller<'_, ScanContext>,
    array: Rc<Array>,
    index: i64,
) -> Option<Rc<Struct>> {
    let index = usize::try_from(index).ok()?;
    array
        .as_struct_array()
        .get(index)
        .cloned()
}

macro_rules! gen_map_lookup_fn {
    ($name:ident, i64, i64) => {
        gen_map_lookup_fn!($name, i64, i64, with_integer_keys, as_integer);
    };
    ($name:ident, i64, f64) => {
        gen_map_lookup_fn!($name, i64, f64, with_integer_keys, as_float);
    };
    ($name:ident, i64, bool) => {
        gen_map_lookup_fn!($name, i64, bool, with_integer_keys, as_bool);
    };
    ($name:ident, RuntimeString, i64) => {
        gen_map_lookup_fn!(
            $name,
            RuntimeString,
            i64,
            with_string_keys,
            as_integer
        );
    };
    ($name:ident, RuntimeString, f64) => {
        gen_map_lookup_fn!(
            $name,
            RuntimeString,
            f64,
            with_string_keys,
            as_float
        );
    };
    ($name:ident, RuntimeString, bool) => {
        gen_map_lookup_fn!(
            $name,
            RuntimeString,
            bool,
            with_string_keys,
            as_bool
        );
    };
    ($name:ident, i64, $return_type:ty, $with:ident, $as:ident) => {
        #[wasm_export(sync = "none")]
        pub(crate) fn $name(
            _: &mut Caller<'_, ScanContext>,
            map: Rc<Map>,
            key: i64,
        ) -> Option<$return_type> {
            map.$with().get(&key).map(|v| v.$as())
        }
    };
    ($name:ident, RuntimeString, $return_type:ty, $with:ident, $as:ident) => {
        #[wasm_export(sync = "none")]
        pub(crate) fn $name(
            caller: &mut Caller<'_, ScanContext>,
            map: Rc<Map>,
            key: RuntimeString,
        ) -> Option<$return_type> {
            let key = key.as_bstr(caller.data());
            map.$with().get(key).map(|v| v.$as())
        }
    };
}

#[rustfmt::skip]
gen_map_lookup_fn!(
    map_lookup_string_integer,
    RuntimeString,
    i64
);

#[rustfmt::skip]
gen_map_lookup_fn!(
    map_lookup_string_float,
    RuntimeString,
    f64
);

#[rustfmt::skip]
gen_map_lookup_fn!(
    map_lookup_string_bool,
    RuntimeString,
    bool
);

#[rustfmt::skip]
gen_map_lookup_fn!(
    map_lookup_integer_integer,
    i64,
    i64
);

#[rustfmt::skip]
gen_map_lookup_fn!(
    map_lookup_integer_float,
    i64,
    f64
);

#[rustfmt::skip]
gen_map_lookup_fn!(
    map_lookup_integer_bool,
    i64,
    bool
);

#[wasm_export(sync = "none")]
pub(crate) fn map_lookup_integer_string(
    _: &mut Caller<'_, ScanContext>,
    map: Rc<Map>,
    key: i64,
) -> Option<Rc<BString>> {
    map.with_integer_keys().get(&key).map(|s| s.as_string())
}

#[wasm_export(sync = "none")]
pub(crate) fn map_lookup_string_string(
    caller: &mut Caller<'_, ScanContext>,
    map: Rc<Map>,
    key: RuntimeString,
) -> Option<Rc<BString>> {
    let key = key.as_bstr(caller.data());
    map.with_string_keys().get(key).map(|s| s.as_string())
}

#[wasm_export(sync = "none")]
pub(crate) fn map_lookup_integer_struct(
    _: &mut Caller<'_, ScanContext>,
    map: Rc<Map>,
    key: i64,
) -> Option<Rc<Struct>> {
    map.with_integer_keys().get(&key).map(|v| v.as_struct())
}

#[wasm_export(sync = "none")]
pub(crate) fn map_lookup_string_struct(
    caller: &mut Caller<'_, ScanContext>,
    map: Rc<Map>,
    key: RuntimeString,
) -> Option<Rc<Struct>> {
    let key = key.as_bstr(caller.data());
    map.with_string_keys().get(key).map(|v| v.as_struct())
}

macro_rules! gen_map_lookup_by_index_fn {
    ($name:ident, RuntimeString, $val:ty, $with:ident, $as:ident) => {
        #[wasm_export(sync = "none")]
        pub(crate) fn $name(
            _: &mut Caller<'_, ScanContext>,
            map: Rc<Map>,
            index: i64,
        ) -> (Rc<BString>, $val) {
            map.with_string_keys()
                .get_index(index as usize)
                .map(|(key, value)| (Rc::new(key.clone()), value.$as()))
                .unwrap()
        }
    };
    ($name:ident, $key:ty, $val:ty, $with:ident, $as:ident) => {
        #[wasm_export(sync = "none")]
        pub(crate) fn $name(
            _: &mut Caller<'_, ScanContext>,
            map: Rc<Map>,
            index: i64,
        ) -> ($key, $val) {
            map.$with()
                .get_index(index as usize)
                .map(|(key, value)| (*key, value.$as()))
                .unwrap()
        }
    };
}

#[rustfmt::skip]
gen_map_lookup_by_index_fn!(
    map_lookup_by_index_integer_integer,
    i64,
    i64,
    with_integer_keys,
    as_integer
);

#[rustfmt::skip]
gen_map_lookup_by_index_fn!(
    map_lookup_by_index_integer_float,
    i64,
    f64,
    with_integer_keys,
    as_float
);

#[rustfmt::skip]
gen_map_lookup_by_index_fn!(
    map_lookup_by_index_integer_bool,
    i64,
    bool,
    with_integer_keys,
    as_bool
);

#[rustfmt::skip]
gen_map_lookup_by_index_fn!(
    map_lookup_by_index_string_integer,
    RuntimeString,
    i64,
    with_string_keys,
    as_integer
);

#[rustfmt::skip]
gen_map_lookup_by_index_fn!(
    map_lookup_by_index_string_float,
    RuntimeString,
    f64,
    with_string_keys,
    as_float
);

#[rustfmt::skip]
gen_map_lookup_by_index_fn!(
    map_lookup_by_index_string_bool,
    RuntimeString,
    bool,
    with_string_keys,
    as_bool
);

#[wasm_export(sync = "none")]
pub(crate) fn map_lookup_by_index_integer_string(
    _: &mut Caller<'_, ScanContext>,
    map: Rc<Map>,
    index: i64,
) -> (i64, Rc<BString>) {
    map.with_integer_keys()
        .get_index(index as usize)
        .map(|(key, value)| (*key, value.as_string()))
        .unwrap()
}

#[wasm_export(sync = "none")]
pub(crate) fn map_lookup_by_index_string_string(
    _: &mut Caller<'_, ScanContext>,
    map: Rc<Map>,
    index: i64,
) -> (Rc<BString>, Rc<BString>) {
    map.with_string_keys()
        .get_index(index as usize)
        .map(|(key, value)| {
            (Rc::new(key.as_bstr().to_owned()), value.as_string())
        })
        .unwrap()
}

#[wasm_export(sync = "none")]
pub(crate) fn map_lookup_by_index_integer_struct(
    _: &mut Caller<'_, ScanContext>,
    map: Rc<Map>,
    index: i64,
) -> (i64, Rc<Struct>) {
    map.with_integer_keys()
        .get_index(index as usize)
        .map(|(key, value)| (*key, value.as_struct()))
        .unwrap()
}

#[wasm_export(sync = "none")]
pub(crate) fn map_lookup_by_index_string_struct(
    _: &mut Caller<'_, ScanContext>,
    map: Rc<Map>,
    index: i64,
) -> (Rc<BString>, Rc<Struct>) {
    map.with_string_keys()
        .get_index(index as usize)
        .map(|(key, value)| {
            (Rc::new(key.as_bstr().to_owned()), value.as_struct())
        })
        .unwrap()
}

macro_rules! gen_str_cmp_fn {
    ($name:ident, $op:tt) => {
        #[wasm_export(sync = "none")]
        pub(crate) fn $name(
            caller: &mut Caller<'_, ScanContext>,
            lhs: RuntimeString,
            rhs: RuntimeString,
        ) -> bool {
            lhs.$op(&rhs, caller.data())
        }
    };
}

gen_str_cmp_fn!(str_eq, eq);
gen_str_cmp_fn!(str_ne, ne);
gen_str_cmp_fn!(str_lt, lt);
gen_str_cmp_fn!(str_gt, gt);
gen_str_cmp_fn!(str_le, le);
gen_str_cmp_fn!(str_ge, ge);

macro_rules! gen_str_op_fn {
    ($name:ident, $op:tt, $case_insensitive:literal) => {
        #[wasm_export(sync = "none")]
        pub(crate) fn $name(
            caller: &mut Caller<'_, ScanContext>,
            lhs: RuntimeString,
            rhs: RuntimeString,
        ) -> bool {
            lhs.$op(&rhs, caller.data(), $case_insensitive)
        }
    };
}

gen_str_op_fn!(str_contains, contains, false);
gen_str_op_fn!(str_startswith, starts_with, false);
gen_str_op_fn!(str_endswith, ends_with, false);
gen_str_op_fn!(str_icontains, contains, true);
gen_str_op_fn!(str_istartswith, starts_with, true);
gen_str_op_fn!(str_iendswith, ends_with, true);
gen_str_op_fn!(str_iequals, equals, true);

macro_rules! gen_str_op_many_fn {
    ($name:ident, $op:tt, $case_insensitive:literal) => {
        #[wasm_export(sync = "none")]
        pub(crate) fn $name(
            caller: &mut Caller<'_, ScanContext>,
            lhs: RuntimeString,
            literal_set: i32,
        ) -> bool {
            lhs.$op(
                crate::compiler::LiteralSetId::from(literal_set),
                caller.data(),
                $case_insensitive,
            )
        }
    };
}

gen_str_op_many_fn!(str_eq_many, equals_many, false);
gen_str_op_many_fn!(str_iequals_many, equals_many, true);
gen_str_op_many_fn!(str_contains_many, contains_many, false);
gen_str_op_many_fn!(str_icontains_many, contains_many, true);
gen_str_op_many_fn!(str_startswith_many, starts_with_many, false);
gen_str_op_many_fn!(str_istartswith_many, starts_with_many, true);
gen_str_op_many_fn!(str_endswith_many, ends_with_many, false);
gen_str_op_many_fn!(str_iendswith_many, ends_with_many, true);

#[wasm_export(sync = "none")]
pub(crate) fn str_len(
    caller: &mut Caller<'_, ScanContext>,
    s: RuntimeString,
) -> i64 {
    s.len(caller.data()) as i64
}

#[wasm_export(sync = "none")]
pub(crate) fn str_matches(
    caller: &mut Caller<'_, ScanContext>,
    lhs: RuntimeString,
    rhs: RegExpId,
) -> bool {
    let ctx = caller.data();
    ctx.regexp_matches(rhs, lhs.as_bstr(ctx))
}

#[wasm_export(sync = "none")]
pub(crate) fn str_matches_regex_set(
    caller: &mut Caller<'_, ScanContext>,
    lhs: RuntimeString,
    regex_set: i32,
) -> bool {
    let ctx = caller.data();
    ctx.regex_set_matches(
        crate::compiler::RegExpSetId::from(regex_set),
        lhs.as_bstr(ctx),
    )
}

macro_rules! gen_int_fn {
    ($name:ident, $return_type:ty, $from_fn:ident) => {
        #[wasm_export(builtin = true, sync = "none")]
        pub(crate) fn $name(
            caller: &mut Caller<'_, ScanContext>,
            offset: i64,
        ) -> Option<$return_type> {
            let offset = usize::try_from(offset).ok()?;
            caller
                .data()
                .scanned_data()?
                .get(
                    offset
                        ..offset.checked_add(mem::size_of::<$return_type>())?,
                )
                .map(|bytes| {
                    <$return_type>::$from_fn(bytes.try_into().unwrap())
                })
        }
    };
}

gen_int_fn!(uint8, u8, from_le_bytes);
gen_int_fn!(uint16, u16, from_le_bytes);
gen_int_fn!(uint32, u32, from_le_bytes);
gen_int_fn!(uint64, u64, from_le_bytes);
gen_int_fn!(uint8be, u8, from_be_bytes);
gen_int_fn!(uint16be, u16, from_be_bytes);
gen_int_fn!(uint32be, u32, from_be_bytes);
gen_int_fn!(uint64be, u64, from_be_bytes);

gen_int_fn!(int8, i8, from_le_bytes);
gen_int_fn!(int16, i16, from_le_bytes);
gen_int_fn!(int32, i32, from_le_bytes);
gen_int_fn!(int64, i64, from_le_bytes);
gen_int_fn!(int8be, i8, from_be_bytes);
gen_int_fn!(int16be, i16, from_be_bytes);
gen_int_fn!(int32be, i32, from_be_bytes);
gen_int_fn!(int64be, i64, from_be_bytes);

macro_rules! gen_float_fn {
    ($name:ident, $return_type:ty, $from_fn:ident) => {
        #[wasm_export(builtin = true, sync = "none")]
        pub(crate) fn $name(
            caller: &mut Caller<'_, ScanContext>,
            offset: i64,
        ) -> Option<f64> {
            let offset = usize::try_from(offset).ok()?;
            caller
                .data()
                .scanned_data()?
                .get(
                    offset
                        ..offset.checked_add(mem::size_of::<$return_type>())?,
                )
                .map(|bytes| {
                    <$return_type>::$from_fn(bytes.try_into().unwrap()) as f64
                })
        }
    };
}

gen_float_fn!(float32, f32, from_le_bytes);
gen_float_fn!(float64, f64, from_le_bytes);
gen_float_fn!(float32be, f32, from_be_bytes);
gen_float_fn!(float64be, f64, from_be_bytes);

#[cfg(test)]
mod tests {
    use crate::mods::prelude::*;

    // An unowned `#[module_export]` defined inside the `yara_x` crate itself
    // (outside `yara_x::modules::`) still has `WasmExportKind::Module` and
    // must never become a global built-in.
    #[module_export]
    fn internal_crate_orphan_fn(_ctx: &ScanContext, a: i64) -> i64 {
        a + 1
    }

    #[test]
    fn in_crate_module_export_is_not_builtin() {
        assert_eq!(
            export____thunk__internal_crate_orphan_fn.kind,
            WasmExportKind::Module
        );
        assert!(!export____thunk__internal_crate_orphan_fn.builtin());

        let err = crate::compile(
            r#"rule test { condition: internal_crate_orphan_fn(1) == 2 }"#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("unknown identifier `internal_crate_orphan_fn`"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn export_kinds_match_roles() {
        assert_eq!(
            super::export__search_for_patterns.kind,
            WasmExportKind::Internal
        );
        assert!(!super::export__search_for_patterns.builtin());

        assert_eq!(super::export__uint8.kind, WasmExportKind::Builtin);
        assert!(super::export__uint8.builtin());

        assert_eq!(
            super::export__string_len.kind,
            WasmExportKind::Method("RuntimeString")
        );
        assert!(!super::export__string_len.builtin());
    }

    /// Test method with an alias.
    #[module_export(
        name = "contains_item",
        alias = "has_item",
        method_of = "test_alias.DummyStruct"
    )]
    fn dummy_contains_item(_ctx: &ScanContext, _x: i64) -> bool {
        true
    }

    #[test]
    fn method_alias_in_get_methods() {
        assert_eq!(
            export____thunk__dummy_contains_item.alias,
            Some("has_item")
        );
        let names: Vec<_> =
            export____thunk__dummy_contains_item.names().collect();
        assert_eq!(names, vec!["contains_item", "has_item"]);

        let methods = WasmExport::get_methods("test_alias.DummyStruct");
        let primary = methods.get("contains_item").unwrap();
        let alias = methods.get("has_item").unwrap();

        assert_eq!(primary, alias);
        assert!(alias.is_method());
        assert_eq!(
            alias.signatures()[0].mangled_name.as_str(),
            "test_alias.DummyStruct::contains_item@_x:i64@b"
        );
        assert_eq!(
            alias.signatures()[0].doc.as_deref(),
            Some(" Test method with an alias.")
        );
    }
}
