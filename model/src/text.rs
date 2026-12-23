//! Field elements and secrets as decimal text in JSON, for `#[serde(with = "text")]`.
use crate::field::{parse, Fr};
use num_bigint::BigUint;
use serde::{de::Error, Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

pub trait Text: Sized {
    fn write(&self) -> Value;
    fn read(value: &Value) -> Option<Self>;
}

impl Text for Fr {
    fn write(&self) -> Value {
        self.to_string().into()
    }
    fn read(value: &Value) -> Option<Self> {
        parse(value.as_str()?).ok()
    }
}

impl Text for BigUint {
    fn write(&self) -> Value {
        self.to_string().into()
    }
    fn read(value: &Value) -> Option<Self> {
        value.as_str()?.parse().ok()
    }
}

impl Text for usize {
    fn write(&self) -> Value {
        (*self).into()
    }
    fn read(value: &Value) -> Option<Self> {
        value.as_u64()?.try_into().ok()
    }
}

impl<A: Text, B: Text> Text for (A, B) {
    fn write(&self) -> Value {
        vec![self.0.write(), self.1.write()].into()
    }
    fn read(value: &Value) -> Option<Self> {
        match &value.as_array()?[..] {
            [a, b] => Some((A::read(a)?, B::read(b)?)),
            _ => None,
        }
    }
}

impl<T: Text> Text for Vec<T> {
    fn write(&self) -> Value {
        self.iter().map(T::write).collect()
    }
    fn read(value: &Value) -> Option<Self> {
        value.as_array()?.iter().map(T::read).collect()
    }
}

impl<T: Text> Text for Option<T> {
    fn write(&self) -> Value {
        self.as_ref().map_or(Value::Null, T::write)
    }
    fn read(value: &Value) -> Option<Self> {
        match value {
            Value::Null => Some(None),
            x => T::read(x).map(Some),
        }
    }
}

pub fn serialize<T: Text, S: Serializer>(value: &T, to: S) -> Result<S::Ok, S::Error> {
    value.write().serialize(to)
}

pub fn deserialize<'de, T: Text, D: Deserializer<'de>>(from: D) -> Result<T, D::Error> {
    T::read(&Value::deserialize(from)?).ok_or_else(|| D::Error::custom("not a decimal in range"))
}
