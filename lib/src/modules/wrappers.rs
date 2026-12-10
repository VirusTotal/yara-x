use std::rc::Rc;

use bstr::{BStr, BString, ByteSlice};

use crate::types::{self, TypeValue};

/// A read-only handle to a YARA structure passed to an external module
/// function via `#[module_export]`.
#[derive(Clone, Debug)]
pub struct StructRef(pub(crate) Rc<types::Struct>);

impl StructRef {
    /// Returns the value of the field with the given `name`, or `None` if no
    /// such field exists.
    pub fn field_by_name(&self, name: &str) -> Option<FieldValue> {
        self.0.field_by_name(name).map(|f| FieldValue::from(f.type_value()))
    }
}

/// A read-only handle to a YARA array passed to an external module function
/// via `#[module_export]`.
#[derive(Clone)]
pub struct ArrayRef(pub(crate) Rc<types::Array>);

impl ArrayRef {
    /// Returns the number of elements in the array.
    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the array contains no elements.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.len() == 0
    }

    /// Returns the elements as an integer slice if this is an integer array.
    pub fn as_integers(&self) -> Option<&[i64]> {
        match self.0.as_ref() {
            types::Array::Integers(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    /// Returns the elements as a float slice if this is a float array.
    pub fn as_floats(&self) -> Option<&[f64]> {
        match self.0.as_ref() {
            types::Array::Floats(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    /// Returns the elements as a boolean slice if this is a boolean array.
    pub fn as_bools(&self) -> Option<&[bool]> {
        match self.0.as_ref() {
            types::Array::Bools(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    /// Returns the elements as a string slice if this is a string array.
    pub fn as_strings(&self) -> Option<&[Rc<BString>]> {
        match self.0.as_ref() {
            types::Array::Strings(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    /// Returns an iterator over the structs if this is a struct array.
    pub fn structs(
        &self,
    ) -> Option<impl ExactSizeIterator<Item = Rc<StructRef>> + '_> {
        match self.0.as_ref() {
            types::Array::Structs(v) => {
                Some(v.iter().map(|s| Rc::new(StructRef(s.clone()))))
            }
            _ => None,
        }
    }
}

/// A read-only handle to a YARA map passed to an external module function
/// via `#[module_export]`.
#[derive(Clone)]
pub struct MapRef(pub(crate) Rc<types::Map>);

impl MapRef {
    /// Returns the number of entries in the map.
    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the map contains no entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.len() == 0
    }

    /// Looks up an entry by integer key, returning `None` if absent or if the
    /// map does not use integer keys.
    pub fn get_by_int(&self, key: i64) -> Option<FieldValue> {
        match self.0.as_ref() {
            types::Map::IntegerKeys { map, .. } => {
                map.get(&key).map(FieldValue::from)
            }
            _ => None,
        }
    }

    /// Looks up an entry by string key, returning `None` if absent or if the
    /// map does not use string keys.
    pub fn get_by_str(&self, key: &str) -> Option<FieldValue> {
        match self.0.as_ref() {
            types::Map::StringKeys { map, .. } => {
                map.get(key.as_bytes().as_bstr()).map(FieldValue::from)
            }
            _ => None,
        }
    }

    /// Iterates over `(key, value)` pairs if the map uses integer keys.
    pub fn int_entries(
        &self,
    ) -> Option<impl ExactSizeIterator<Item = (i64, FieldValue)> + '_> {
        match self.0.as_ref() {
            types::Map::IntegerKeys { map, .. } => {
                Some(map.iter().map(|(k, v)| (*k, FieldValue::from(v))))
            }
            _ => None,
        }
    }

    /// Iterates over `(key, value)` pairs if the map uses string keys.
    pub fn str_entries(
        &self,
    ) -> Option<impl ExactSizeIterator<Item = (&BStr, FieldValue)> + '_> {
        match self.0.as_ref() {
            types::Map::StringKeys { map, .. } => Some(
                map.iter().map(|(k, v)| (k.0.as_bstr(), FieldValue::from(v))),
            ),
            _ => None,
        }
    }
}

/// Read-only value of a field in a [`StructRef`] or entry in a [`MapRef`].
#[derive(Clone)]
pub enum FieldValue {
    /// Unset or unknown value.
    Unknown,
    /// Boolean value.
    Bool(bool),
    /// Signed 64-bit integer value.
    Integer(i64),
    /// 64-bit floating point value.
    Float(f64),
    /// Byte string value.
    String(Rc<BString>),
    /// Nested structure.
    Struct(Rc<StructRef>),
    /// Array value.
    Array(Rc<ArrayRef>),
    /// Map value.
    Map(Rc<MapRef>),
}

impl FieldValue {
    /// Returns the boolean value if this is [`FieldValue::Bool`].
    pub fn try_as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(*v),
            _ => None,
        }
    }

    /// Returns the integer value if this is [`FieldValue::Integer`].
    pub fn try_as_integer(&self) -> Option<i64> {
        match self {
            Self::Integer(v) => Some(*v),
            _ => None,
        }
    }

    /// Returns the float value if this is [`FieldValue::Float`].
    pub fn try_as_float(&self) -> Option<f64> {
        match self {
            Self::Float(v) => Some(*v),
            _ => None,
        }
    }

    /// Returns the string value if this is [`FieldValue::String`].
    pub fn try_as_string(&self) -> Option<&BString> {
        match self {
            Self::String(v) => Some(v.as_ref()),
            _ => None,
        }
    }

    /// Returns the struct handle if this is [`FieldValue::Struct`].
    pub fn try_as_struct(&self) -> Option<Rc<StructRef>> {
        match self {
            Self::Struct(v) => Some(v.clone()),
            _ => None,
        }
    }

    /// Returns the array handle if this is [`FieldValue::Array`].
    pub fn try_as_array(&self) -> Option<Rc<ArrayRef>> {
        match self {
            Self::Array(v) => Some(v.clone()),
            _ => None,
        }
    }

    /// Returns the map handle if this is [`FieldValue::Map`].
    pub fn try_as_map(&self) -> Option<Rc<MapRef>> {
        match self {
            Self::Map(v) => Some(v.clone()),
            _ => None,
        }
    }
}

impl From<&TypeValue> for FieldValue {
    fn from(tv: &TypeValue) -> Self {
        if let Some(v) = tv.try_as_bool() {
            Self::Bool(v)
        } else if let Some(v) = tv.try_as_integer() {
            Self::Integer(v)
        } else if let Some(v) = tv.try_as_float() {
            Self::Float(v)
        } else if let Some(v) = tv.try_as_string() {
            Self::String(v)
        } else if let Some(v) = tv.try_as_struct() {
            Self::Struct(Rc::new(StructRef(v)))
        } else if let Some(v) = tv.try_as_array() {
            Self::Array(Rc::new(ArrayRef(v)))
        } else if let Some(v) = tv.try_as_map() {
            Self::Map(Rc::new(MapRef(v)))
        } else {
            Self::Unknown
        }
    }
}
