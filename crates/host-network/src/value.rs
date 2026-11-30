//! The values that NetworkManager's settings have.
//!
//! [`Value`] keeps the exact D-Bus type of everything, because NetworkManager refuses settings of another
//! type, and because settings that this library does not know have to survive a change. It can be stored as
//! JSON, with its type.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value as Json, json};
use zbus::{Array, Dict, ObjectPath, Signature, Structure, Variant};

use crate::error::{Error, Result};

/// A value with its D-Bus type.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `b`
    Bool(bool),
    /// `y`
    Byte(u8),
    /// `n`
    I16(i16),
    /// `q`
    U16(u16),
    /// `i`
    I32(i32),
    /// `u`
    U32(u32),
    /// `x`
    I64(i64),
    /// `t`
    U64(u64),
    /// `d`
    F64(f64),
    /// `s`
    Text(String),
    /// `o`
    Path(String),
    /// `g`
    Signature(Signature),
    /// `a` and the type of its items
    List {
        /// The type of every item.
        of: Signature,
        /// The items.
        items: Vec<Self>,
    },
    /// `a{..}`
    Dict {
        /// The type of every key.
        key: Signature,
        /// The type of every value.
        value: Signature,
        /// The entries, in the order that the service gave them.
        entries: Vec<(Self, Self)>,
    },
    /// `(..)`
    Struct(Vec<Self>),
    /// `v`, a value that knows its type
    Variant(Box<Self>),
}

impl Value {
    /// A list of bytes, such as the name of a WiFi network.
    #[must_use]
    pub fn bytes(bytes: &[u8]) -> Self {
        Self::List {
            of: Signature::U8,
            items: bytes.iter().copied().map(Self::Byte).collect(),
        }
    }

    /// A list of texts.
    pub fn texts<T: Into<String>>(texts: impl IntoIterator<Item = T>) -> Self {
        Self::List {
            of: Signature::Str,
            items: texts
                .into_iter()
                .map(|text| Self::Text(text.into()))
                .collect(),
        }
    }

    /// A list of sets of named values, such as addresses.
    #[must_use]
    pub fn records(records: Vec<Vec<(&str, Self)>>) -> Self {
        let record = |fields: Vec<(&str, Self)>| Self::Dict {
            key: Signature::Str,
            value: Signature::Variant,
            entries: fields
                .into_iter()
                .map(|(name, value)| (Self::Text(name.to_owned()), Self::Variant(Box::new(value))))
                .collect(),
        };
        Self::List {
            of: Signature::dict(Signature::Str, Signature::Variant),
            items: records.into_iter().map(record).collect(),
        }
    }

    /// The text, if this is one.
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) | Self::Path(text) => Some(text),
            _ => None,
        }
    }

    /// The truth value, if this is one.
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// The whole number, if this is one.
    #[must_use]
    pub fn as_integer(&self) -> Option<i128> {
        match *self {
            Self::Byte(value) => Some(value.into()),
            Self::I16(value) => Some(value.into()),
            Self::U16(value) => Some(value.into()),
            Self::I32(value) => Some(value.into()),
            Self::U32(value) => Some(value.into()),
            Self::I64(value) => Some(value.into()),
            Self::U64(value) => Some(value.into()),
            _ => None,
        }
    }

    /// The items, if this is a list.
    #[must_use]
    pub fn as_list(&self) -> Option<&[Self]> {
        match self {
            Self::List { items, .. } => Some(items),
            _ => None,
        }
    }

    /// The bytes, if this is a list of them.
    #[must_use]
    pub fn as_bytes(&self) -> Option<Vec<u8>> {
        let Self::List {
            of: Signature::U8,
            items,
        } = self
        else {
            return None;
        };
        items
            .iter()
            .map(|item| match item {
                Self::Byte(byte) => Some(*byte),
                _ => None,
            })
            .collect()
    }

    /// An entry of a set of named values. Looks into variants.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Self> {
        let Self::Dict { entries, .. } = self else {
            return None;
        };
        let (_, value) = entries
            .iter()
            .find(|(key, _)| key.as_text() == Some(name))?;
        Some(match value {
            Self::Variant(inner) => inner,
            other => other,
        })
    }

    /// Whether this says nothing: no text, no items.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Text(text) => text.is_empty(),
            Self::List { items, .. } => items.is_empty(),
            Self::Dict { entries, .. } => entries.is_empty(),
            _ => false,
        }
    }

    /// The D-Bus type.
    #[must_use]
    pub fn signature(&self) -> Signature {
        match self {
            Self::Bool(_) => Signature::Bool,
            Self::Byte(_) => Signature::U8,
            Self::I16(_) => Signature::I16,
            Self::U16(_) => Signature::U16,
            Self::I32(_) => Signature::I32,
            Self::U32(_) => Signature::U32,
            Self::I64(_) => Signature::I64,
            Self::U64(_) => Signature::U64,
            Self::F64(_) => Signature::F64,
            Self::Text(_) => Signature::Str,
            Self::Path(_) => Signature::ObjectPath,
            Self::Signature(_) => Signature::Signature,
            Self::List { of, .. } => Signature::array(of.clone()),
            Self::Dict { key, value, .. } => Signature::dict(key.clone(), value.clone()),
            Self::Struct(fields) => {
                Signature::structure(fields.iter().map(Self::signature).collect::<Vec<_>>())
            }
            Self::Variant(_) => Signature::Variant,
        }
    }

    /// Reads a value that came over D-Bus.
    ///
    /// # Errors
    ///
    /// For file descriptors, which settings do not have.
    pub fn from_variant(variant: &Variant<'_>) -> Result<Self> {
        Ok(match variant {
            Variant::U8(value) => Self::Byte(*value),
            Variant::Bool(value) => Self::Bool(*value),
            Variant::I16(value) => Self::I16(*value),
            Variant::U16(value) => Self::U16(*value),
            Variant::I32(value) => Self::I32(*value),
            Variant::U32(value) => Self::U32(*value),
            Variant::I64(value) => Self::I64(*value),
            Variant::U64(value) => Self::U64(*value),
            Variant::F64(value) => Self::F64(*value),
            Variant::Str(value) => Self::Text(value.to_string()),
            Variant::Signature(value) => Self::Signature(value.clone()),
            Variant::ObjectPath(value) => Self::Path(value.to_string()),
            Variant::Variant(inner) => Self::Variant(Box::new(Self::from_variant(inner)?)),
            Variant::Array(array) => Self::List {
                of: array.element_signature().clone(),
                items: array
                    .iter()
                    .map(Self::from_variant)
                    .collect::<Result<_>>()?,
            },
            Variant::Dict(dict) => {
                let Signature::Dict { key, value } = dict.signature() else {
                    return Err(Error::unexpected("a D-Bus dictionary", dict.signature()));
                };
                Self::Dict {
                    key: key.signature().clone(),
                    value: value.signature().clone(),
                    entries: dict
                        .iter()
                        .map(|(key, value)| {
                            Ok((Self::from_variant(key)?, Self::from_variant(value)?))
                        })
                        .collect::<Result<_>>()?,
                }
            }
            Variant::Structure(structure) => Self::Struct(
                structure
                    .fields()
                    .iter()
                    .map(Self::from_variant)
                    .collect::<Result<_>>()?,
            ),
            Variant::Fd(_) => {
                return Err(Error::unexpected(
                    "a D-Bus value",
                    "it is a file descriptor",
                ));
            }
        })
    }

    /// The value in the form that D-Bus takes.
    ///
    /// # Errors
    ///
    /// When parts of it have another type than the whole says.
    pub fn to_variant(&self) -> Result<Variant<'static>> {
        let malformed = |error: zbus::Error| Error::unexpected("a value", error);
        Ok(match self {
            Self::Bool(value) => Variant::Bool(*value),
            Self::Byte(value) => Variant::U8(*value),
            Self::I16(value) => Variant::I16(*value),
            Self::U16(value) => Variant::U16(*value),
            Self::I32(value) => Variant::I32(*value),
            Self::U32(value) => Variant::U32(*value),
            Self::I64(value) => Variant::I64(*value),
            Self::U64(value) => Variant::U64(*value),
            Self::F64(value) => Variant::F64(*value),
            Self::Text(text) => Variant::Str(text.clone().into()),
            Self::Path(path) => {
                Variant::ObjectPath(ObjectPath::try_from(path.clone()).map_err(malformed)?)
            }
            Self::Signature(signature) => Variant::Signature(signature.clone()),
            Self::List { of, items } => {
                let mut array = Array::new(of);
                for item in items {
                    array.append(item.to_variant()?).map_err(malformed)?;
                }
                Variant::Array(array)
            }
            Self::Dict {
                key,
                value,
                entries,
            } => {
                let mut dict = Dict::new(key, value);
                for (key, value) in entries {
                    dict.append(key.to_variant()?, value.to_variant()?)
                        .map_err(malformed)?;
                }
                Variant::Dict(dict)
            }
            Self::Struct(fields) => {
                let mut builder = Structure::builder();
                for field in fields {
                    builder.push_value(field.to_variant()?);
                }
                Variant::Structure(builder.build().map_err(malformed)?)
            }
            Self::Variant(inner) => Variant::Variant(Box::new(inner.to_variant()?)),
        })
    }

    /// The value as JSON, without its type. Variants keep theirs.
    fn data(&self) -> Json {
        match self {
            Self::Bool(value) => json!(value),
            Self::Byte(value) => json!(value),
            Self::I16(value) => json!(value),
            Self::U16(value) => json!(value),
            Self::I32(value) => json!(value),
            Self::U32(value) => json!(value),
            Self::I64(value) => json!(value),
            Self::U64(value) => json!(value),
            Self::F64(value) => json!(value),
            Self::Text(text) | Self::Path(text) => json!(text),
            Self::Signature(signature) => json!(signature.to_string()),
            Self::List { items, .. } => items.iter().map(Self::data).collect(),
            Self::Dict { entries, .. } => entries
                .iter()
                .map(|(key, value)| json!([key.data(), value.data()]))
                .collect(),
            Self::Struct(fields) => fields.iter().map(Self::data).collect(),
            Self::Variant(inner) => inner.typed(),
        }
    }

    fn typed(&self) -> Json {
        json!({ "type": self.signature().to_string(), "value": self.data() })
    }

    /// Reads what [`Value::data`] wrote.
    fn from_data(signature: &Signature, data: &Json) -> Option<Self> {
        Some(match signature {
            Signature::Bool => Self::Bool(data.as_bool()?),
            Signature::U8 => Self::Byte(data.as_u64()?.try_into().ok()?),
            Signature::I16 => Self::I16(data.as_i64()?.try_into().ok()?),
            Signature::U16 => Self::U16(data.as_u64()?.try_into().ok()?),
            Signature::I32 => Self::I32(data.as_i64()?.try_into().ok()?),
            Signature::U32 => Self::U32(data.as_u64()?.try_into().ok()?),
            Signature::I64 => Self::I64(data.as_i64()?),
            Signature::U64 => Self::U64(data.as_u64()?),
            Signature::F64 => Self::F64(data.as_f64()?),
            Signature::Str => Self::Text(data.as_str()?.to_owned()),
            Signature::ObjectPath => Self::Path(data.as_str()?.to_owned()),
            Signature::Signature => Self::Signature(data.as_str()?.parse().ok()?),
            Signature::Variant => Self::Variant(Box::new(Self::from_typed(data.as_object()?)?)),
            Signature::Array(of) => Self::List {
                of: of.signature().clone(),
                items: data
                    .as_array()?
                    .iter()
                    .map(|item| Self::from_data(of.signature(), item))
                    .collect::<Option<_>>()?,
            },
            Signature::Dict { key, value } => {
                let entry = |entry: &Json| {
                    let [entry_key, entry_value] = entry.as_array()?.as_slice() else {
                        return None;
                    };
                    Some((
                        Self::from_data(key.signature(), entry_key)?,
                        Self::from_data(value.signature(), entry_value)?,
                    ))
                };
                Self::Dict {
                    key: key.signature().clone(),
                    value: value.signature().clone(),
                    entries: data.as_array()?.iter().map(entry).collect::<Option<_>>()?,
                }
            }
            Signature::Structure(fields) => {
                let data = data.as_array()?;
                let types: Vec<_> = fields.iter().collect();
                if types.len() != data.len() {
                    return None;
                }
                let fields = types.into_iter().zip(data);
                Self::Struct(
                    fields
                        .map(|(signature, field)| Self::from_data(signature, field))
                        .collect::<Option<_>>()?,
                )
            }
            _ => return None,
        })
    }

    fn from_typed(object: &Map<String, Json>) -> Option<Self> {
        let signature: Signature = object.get("type")?.as_str()?.parse().ok()?;
        Self::from_data(&signature, object.get("value")?)
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool(value) => f.write_str(if *value { "yes" } else { "no" }),
            Self::Text(text) | Self::Path(text) => f.write_str(text),
            Self::Variant(inner) => inner.fmt(f),
            Self::F64(value) => value.fmt(f),
            Self::Signature(signature) => signature.fmt(f),
            Self::List { items, .. } => list(f, items),
            Self::Struct(fields) => list(f, fields),
            Self::Dict { entries, .. } => {
                for (at, (key, value)) in entries.iter().enumerate() {
                    write!(f, "{}{key}={value}", if at == 0 { "" } else { " " })?;
                }
                Ok(())
            }
            other => match other.as_integer() {
                Some(value) => value.fmt(f),
                None => Ok(()),
            },
        }
    }
}

fn list(f: &mut fmt::Formatter<'_>, items: &[Value]) -> fmt::Result {
    for (at, item) in items.iter().enumerate() {
        write!(f, "{}{item}", if at == 0 { "" } else { ", " })?;
    }
    Ok(())
}

impl Serialize for Value {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.typed().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let object = Map::deserialize(deserializer)?;
        Self::from_typed(&object)
            .ok_or_else(|| serde::de::Error::custom("the value does not match its type"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use zbus::OwnedVariant;
    use zbus::wire::serialized::Context;
    use zbus::wire::{LE, to_bytes};

    fn samples() -> Vec<Value> {
        vec![
            Value::Bool(true),
            Value::Byte(7),
            Value::I16(-3),
            Value::U16(3),
            Value::I32(-999),
            Value::U32(24),
            Value::I64(-1),
            Value::U64(u64::MAX),
            Value::F64(0.5),
            Value::Text("text".to_owned()),
            Value::Path("/a/path".to_owned()),
            Value::Signature("aau".parse().unwrap()),
            Value::bytes(b"network"),
            Value::bytes(b""),
            Value::texts(["a", "b"]),
            Value::texts::<String>([]),
            Value::records(vec![
                vec![
                    ("address", Value::Text("192.0.2.1".to_owned())),
                    ("prefix", Value::U32(24)),
                ],
                vec![],
            ]),
            Value::records(vec![]),
            Value::List {
                of: "au".parse().unwrap(),
                items: vec![Value::List {
                    of: Signature::U32,
                    items: vec![Value::U32(1), Value::U32(2)],
                }],
            },
            Value::List {
                of: "(ayuay)".parse().unwrap(),
                items: vec![Value::Struct(vec![
                    Value::bytes(&[1]),
                    Value::U32(64),
                    Value::bytes(&[]),
                ])],
            },
            Value::Dict {
                key: Signature::Str,
                value: Signature::Str,
                entries: vec![(Value::Text("k".to_owned()), Value::Text("v".to_owned()))],
            },
            Value::Variant(Box::new(Value::U32(1))),
        ]
    }

    #[test]
    fn values_survive_json() {
        for value in samples() {
            let text = serde_json::to_string(&value).unwrap();
            let read: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(read, value, "{text}");
        }
    }

    #[test]
    fn values_survive_the_wire() {
        for value in samples() {
            let sent = HashMap::from([("value", value.to_variant().unwrap())]);
            let bytes = to_bytes(Context::new(LE, 0), &sent).unwrap();
            let (read, _): (HashMap<String, OwnedVariant>, _) = bytes.deserialize().unwrap();
            assert_eq!(Value::from_variant(&read["value"]).unwrap(), value);
        }
    }

    #[test]
    fn json_of_another_type_is_refused() {
        for text in [
            r#"{"type":"u","value":-1}"#,
            r#"{"type":"y","value":256}"#,
            r#"{"type":"as","value":["a",1]}"#,
            r#"{"type":"(su)","value":["a"]}"#,
            r#"{"type":"a{sv}","value":[["a"]]}"#,
            r#"{"type":"nonsense","value":1}"#,
            r#"{"value":1}"#,
        ] {
            assert!(serde_json::from_str::<Value>(text).is_err(), "{text}");
        }
    }

    #[test]
    fn mixed_lists_are_refused() {
        let mixed = Value::List {
            of: Signature::U32,
            items: vec![Value::Text("no number".to_owned())],
        };
        assert!(mixed.to_variant().is_err());
    }

    #[test]
    fn fields_are_found_behind_variants() {
        let records = Value::records(vec![vec![("prefix", Value::U32(24))]]);
        let first = &records.as_list().unwrap()[0];
        assert_eq!(first.get("prefix"), Some(&Value::U32(24)));
        assert_eq!(first.get("missing"), None);
        assert_eq!(first.to_string(), "prefix=24");
    }

    #[test]
    fn bytes_are_read_back() {
        assert_eq!(Value::bytes(b"abc").as_bytes().unwrap(), b"abc");
        assert_eq!(Value::texts(["abc"]).as_bytes(), None);
    }
}
