//! The CBOR shape of op values (docs/adr/0046), on `minicbor`.
//!
//! A value is written the way its Rust type is laid out, with no names:
//!
//! - records (structs, tuples) as arrays, fields in declaration order;
//! - enum choices as a bare number when they hold nothing, else as
//!   `[choice, …what it holds]`;
//! - absent (`None`, `()`) as `null`;
//! - a non-empty run of bytes (`Vec<u8>`, `[u8; N]`, ids) as a byte
//!   string; text as text; integers as integers;
//! - maps with their keys sorted by their encoded bytes.
//!
//! Everything is written in RFC 8949's core deterministic form (§4.2.1),
//! and [`check_deterministic`] refuses anything else on reading. Floats
//! and tags are never written and never read.

use minicbor::data::Type;
use minicbor::{Decoder, Encoder};
use serde::de::{self, DeserializeSeed, IntoDeserializer, Visitor};
use serde::ser::{self, Serialize};

/// Why a value couldn't be written or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Error(pub(crate) String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl ser::Error for Error {
    fn custom<T: std::fmt::Display>(msg: T) -> Self {
        Error(msg.to_string())
    }
}

impl de::Error for Error {
    fn custom<T: std::fmt::Display>(msg: T) -> Self {
        Error(msg.to_string())
    }
}

impl From<minicbor::decode::Error> for Error {
    fn from(e: minicbor::decode::Error) -> Self {
        Error(e.to_string())
    }
}

type Result<T> = std::result::Result<T, Error>;

/// Appends `v`'s CBOR to `out`.
pub(crate) fn write<T: Serialize + ?Sized>(out: &mut Vec<u8>, v: &T) -> Result<()> {
    v.serialize(&mut Ser::new(out))
}

/// `v` as CBOR.
pub(crate) fn to_vec<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write(&mut out, v)?;
    Ok(out)
}

/// Reads one `T` from exactly `bytes`.
pub(crate) fn from_slice<'de, T: de::Deserialize<'de>>(bytes: &'de [u8]) -> Result<T> {
    let mut de = De {
        dec: Decoder::new(bytes),
    };
    let v = T::deserialize(&mut de)?;
    if de.dec.position() != bytes.len() {
        return Err(Error("trailing bytes".into()));
    }
    Ok(v)
}

fn enc(out: &mut Vec<u8>) -> Encoder<&mut Vec<u8>> {
    Encoder::new(out)
}

// Writing to a `Vec` can't fail.
fn ok<E>(r: std::result::Result<E, minicbor::encode::Error<core::convert::Infallible>>) {
    r.map(|_| ()).expect("writing to a Vec can't fail");
}

struct Ser<'a> {
    out: &'a mut Vec<u8>,
    /// The value was a single `u8`: runs of them become byte strings.
    byte: Option<u8>,
}

impl<'a> Ser<'a> {
    fn new(out: &'a mut Vec<u8>) -> Self {
        Ser { out, byte: None }
    }
}

/// Collects the items of an array, a map or an enum choice, then writes
/// them with their count.
struct Compound<'a> {
    out: &'a mut Vec<u8>,
    /// The choice number, for an enum choice.
    choice: Option<u32>,
    items: Vec<Vec<u8>>,
    /// Each item, if every one was a `u8` so far.
    bytes: Option<Vec<u8>>,
    map: bool,
}

impl<'a> Compound<'a> {
    fn new(out: &'a mut Vec<u8>, choice: Option<u32>, map: bool) -> Self {
        Compound {
            out,
            choice,
            items: Vec::new(),
            bytes: Some(Vec::new()),
            map,
        }
    }

    fn push<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<()> {
        let mut buf = Vec::new();
        let mut s = Ser::new(&mut buf);
        v.serialize(&mut s)?;
        match (s.byte, &mut self.bytes) {
            (Some(b), Some(bytes)) => bytes.push(b),
            _ => self.bytes = None,
        }
        self.items.push(buf);
        Ok(())
    }

    fn finish(self) -> Result<()> {
        let Compound {
            out,
            choice,
            mut items,
            bytes,
            map,
        } = self;
        if map {
            // Pairs sorted by the key's bytes; a key may come once.
            let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            let mut it = items.into_iter();
            while let (Some(k), Some(v)) = (it.next(), it.next()) {
                pairs.push((k, v));
            }
            pairs.sort();
            if pairs.windows(2).any(|w| w[0].0 == w[1].0) {
                return Err(Error("a map key comes twice".into()));
            }
            ok(enc(out).map(pairs.len() as u64));
            for (k, v) in pairs {
                out.extend(k);
                out.extend(v);
            }
            return Ok(());
        }
        match (choice, bytes) {
            (None, Some(bytes)) if !bytes.is_empty() => ok(enc(out).bytes(&bytes)),
            (None, _) => {
                ok(enc(out).array(items.len() as u64));
                for i in items {
                    out.extend(i);
                }
            }
            (Some(c), _) => {
                {
                    let mut e = enc(out);
                    ok(e.array(items.len() as u64 + 1));
                    ok(e.u32(c));
                }
                for i in items.drain(..) {
                    out.extend(i);
                }
            }
        }
        Ok(())
    }
}

macro_rules! compound {
    ($trait:ident, $method:ident $(, $key:ident)?) => {
        impl ser::$trait for Compound<'_> {
            type Ok = ();
            type Error = Error;
            fn $method<T: Serialize + ?Sized>(&mut self, $($key: &'static str,)? v: &T) -> Result<()> {
                $(let _ = $key;)?
                self.push(v)
            }
            fn end(self) -> Result<()> {
                self.finish()
            }
        }
    };
}

compound!(SerializeSeq, serialize_element);
compound!(SerializeTuple, serialize_element);
compound!(SerializeTupleStruct, serialize_field);
compound!(SerializeTupleVariant, serialize_field);
compound!(SerializeStruct, serialize_field, _key);
compound!(SerializeStructVariant, serialize_field, _key);

impl ser::SerializeMap for Compound<'_> {
    type Ok = ();
    type Error = Error;
    fn serialize_key<T: Serialize + ?Sized>(&mut self, k: &T) -> Result<()> {
        self.push(k)
    }
    fn serialize_value<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<()> {
        self.push(v)
    }
    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl<'a, 'b> ser::Serializer for &'b mut Ser<'a> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Compound<'b>;
    type SerializeTuple = Compound<'b>;
    type SerializeTupleStruct = Compound<'b>;
    type SerializeTupleVariant = Compound<'b>;
    type SerializeMap = Compound<'b>;
    type SerializeStruct = Compound<'b>;
    type SerializeStructVariant = Compound<'b>;

    fn is_human_readable(&self) -> bool {
        false
    }
    fn serialize_bool(self, v: bool) -> Result<()> {
        ok(enc(self.out).bool(v));
        Ok(())
    }
    fn serialize_i8(self, v: i8) -> Result<()> {
        self.serialize_i64(v.into())
    }
    fn serialize_i16(self, v: i16) -> Result<()> {
        self.serialize_i64(v.into())
    }
    fn serialize_i32(self, v: i32) -> Result<()> {
        self.serialize_i64(v.into())
    }
    fn serialize_i64(self, v: i64) -> Result<()> {
        ok(enc(self.out).i64(v));
        Ok(())
    }
    fn serialize_u8(self, v: u8) -> Result<()> {
        self.byte = Some(v);
        self.serialize_u64(v.into())
    }
    fn serialize_u16(self, v: u16) -> Result<()> {
        self.serialize_u64(v.into())
    }
    fn serialize_u32(self, v: u32) -> Result<()> {
        self.serialize_u64(v.into())
    }
    fn serialize_u64(self, v: u64) -> Result<()> {
        ok(enc(self.out).u64(v));
        Ok(())
    }
    fn serialize_f32(self, _: f32) -> Result<()> {
        Err(Error("no floats".into()))
    }
    fn serialize_f64(self, _: f64) -> Result<()> {
        Err(Error("no floats".into()))
    }
    fn serialize_char(self, v: char) -> Result<()> {
        self.serialize_str(v.encode_utf8(&mut [0; 4]))
    }
    fn serialize_str(self, v: &str) -> Result<()> {
        ok(enc(self.out).str(v));
        Ok(())
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<()> {
        ok(enc(self.out).bytes(v));
        Ok(())
    }
    fn serialize_none(self) -> Result<()> {
        ok(enc(self.out).null());
        Ok(())
    }
    fn serialize_some<T: Serialize + ?Sized>(self, v: &T) -> Result<()> {
        v.serialize(self)
    }
    fn serialize_unit(self) -> Result<()> {
        self.serialize_none()
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<()> {
        self.serialize_none()
    }
    fn serialize_unit_variant(self, _: &'static str, i: u32, _: &'static str) -> Result<()> {
        self.serialize_u64(i.into())
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _: &'static str, v: &T) -> Result<()> {
        v.serialize(self)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        i: u32,
        _: &'static str,
        v: &T,
    ) -> Result<()> {
        let mut c = Compound::new(self.out, Some(i), false);
        c.push(v)?;
        c.finish()
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Compound<'b>> {
        Ok(Compound::new(self.out, None, false))
    }
    fn serialize_tuple(self, _: usize) -> Result<Compound<'b>> {
        Ok(Compound::new(self.out, None, false))
    }
    fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Compound<'b>> {
        Ok(Compound::new(self.out, None, false))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        i: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Compound<'b>> {
        Ok(Compound::new(self.out, Some(i), false))
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Compound<'b>> {
        Ok(Compound::new(self.out, None, true))
    }
    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Compound<'b>> {
        Ok(Compound::new(self.out, None, false))
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        i: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Compound<'b>> {
        Ok(Compound::new(self.out, Some(i), false))
    }
}

pub(crate) struct De<'de> {
    pub(crate) dec: Decoder<'de>,
}

impl<'de> De<'de> {
    fn array(&mut self) -> Result<u64> {
        self.dec
            .array()?
            .ok_or_else(|| Error("indefinite length".into()))
    }

    fn uint(&mut self) -> Result<u64> {
        match self.dec.datatype()? {
            Type::U8 | Type::U16 | Type::U32 | Type::U64 => Ok(self.dec.u64()?),
            t => Err(Error(format!("expected a number, found {t}"))),
        }
    }

    fn int(&mut self) -> Result<i64> {
        match self.dec.datatype()? {
            Type::U8 | Type::U16 | Type::U32 | Type::U64 => {
                i64::try_from(self.dec.u64()?).map_err(|_| Error("number too large".into()))
            }
            Type::I8 | Type::I16 | Type::I32 | Type::I64 => Ok(self.dec.i64()?),
            t => Err(Error(format!("expected a number, found {t}"))),
        }
    }

    /// The items of an array, or the bytes of a byte string (a run of
    /// `u8`s).
    fn seq<V: Visitor<'de>>(&mut self, len: Option<u64>, visitor: V) -> Result<V::Value> {
        if self.dec.datatype()? == Type::Bytes {
            let bytes = self.dec.bytes()?;
            if len.is_some_and(|l| l != bytes.len() as u64) {
                return Err(Error("wrong length".into()));
            }
            return visitor.visit_seq(de::value::SeqDeserializer::<_, Error>::new(
                bytes.iter().copied(),
            ));
        }
        let n = self.array()?;
        if len.is_some_and(|l| l != n) {
            return Err(Error("wrong length".into()));
        }
        self.items(n, visitor)
    }

    fn items<V: Visitor<'de>>(&mut self, n: u64, visitor: V) -> Result<V::Value> {
        let mut access = Items { de: self, left: n };
        let v = visitor.visit_seq(&mut access)?;
        if access.left != 0 {
            return Err(Error("too many items".into()));
        }
        Ok(v)
    }
}

struct Items<'a, 'de> {
    de: &'a mut De<'de>,
    left: u64,
}

impl<'de> de::SeqAccess<'de> for Items<'_, 'de> {
    type Error = Error;
    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        seed.deserialize(&mut *self.de).map(Some)
    }
    fn size_hint(&self) -> Option<usize> {
        usize::try_from(self.left).ok()
    }
}

impl<'de> de::MapAccess<'de> for Items<'_, 'de> {
    type Error = Error;
    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        seed.deserialize(&mut *self.de).map(Some)
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value> {
        seed.deserialize(&mut *self.de)
    }
}

/// An enum choice: a bare number, or `[choice, …]` with `left` items
/// after the number.
struct Choice<'a, 'de> {
    de: &'a mut De<'de>,
    choice: u32,
    left: Option<u64>,
}

impl<'de> de::EnumAccess<'de> for Choice<'_, 'de> {
    type Error = Error;
    type Variant = Self;
    fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self)> {
        let v = seed.deserialize(IntoDeserializer::<Error>::into_deserializer(self.choice))?;
        Ok((v, self))
    }
}

impl<'de> de::VariantAccess<'de> for Choice<'_, 'de> {
    type Error = Error;
    fn unit_variant(self) -> Result<()> {
        match self.left {
            None => Ok(()),
            Some(_) => Err(Error("a choice that holds nothing is a bare number".into())),
        }
    }
    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value> {
        if self.left != Some(1) {
            return Err(Error("wrong length".into()));
        }
        seed.deserialize(self.de)
    }
    fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value> {
        if self.left != Some(len as u64) {
            return Err(Error("wrong length".into()));
        }
        self.de.items(len as u64, visitor)
    }
    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        self.tuple_variant(fields.len(), visitor)
    }
}

macro_rules! uint {
    ($method:ident, $visit:ident, $t:ty) => {
        fn $method<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
            let n = self.uint()?;
            v.$visit(<$t>::try_from(n).map_err(|_| Error("number too large".into()))?)
        }
    };
}

macro_rules! int {
    ($method:ident, $visit:ident, $t:ty) => {
        fn $method<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
            let n = self.int()?;
            v.$visit(<$t>::try_from(n).map_err(|_| Error("number too large".into()))?)
        }
    };
}

impl<'de> de::Deserializer<'de> for &mut De<'de> {
    type Error = Error;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        match self.dec.datatype()? {
            Type::Bool => v.visit_bool(self.dec.bool()?),
            Type::Null => {
                self.dec.null()?;
                v.visit_unit()
            }
            Type::U8 | Type::U16 | Type::U32 | Type::U64 => v.visit_u64(self.dec.u64()?),
            Type::I8 | Type::I16 | Type::I32 | Type::I64 => v.visit_i64(self.dec.i64()?),
            Type::String => v.visit_borrowed_str(self.dec.str()?),
            Type::Bytes => v.visit_borrowed_bytes(self.dec.bytes()?),
            Type::Array => {
                let n = self.array()?;
                self.items(n, v)
            }
            Type::Map => {
                let n = self
                    .dec
                    .map()?
                    .ok_or_else(|| Error("indefinite length".into()))?;
                let mut access = Items { de: self, left: n };
                v.visit_map(&mut access)
            }
            t => Err(Error(format!("unsupported item {t}"))),
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        v.visit_bool(self.dec.bool()?)
    }

    uint!(deserialize_u8, visit_u8, u8);
    uint!(deserialize_u16, visit_u16, u16);
    uint!(deserialize_u32, visit_u32, u32);
    uint!(deserialize_u64, visit_u64, u64);
    int!(deserialize_i8, visit_i8, i8);
    int!(deserialize_i16, visit_i16, i16);
    int!(deserialize_i32, visit_i32, i32);
    int!(deserialize_i64, visit_i64, i64);

    fn deserialize_f32<V: Visitor<'de>>(self, _: V) -> Result<V::Value> {
        Err(Error("no floats".into()))
    }
    fn deserialize_f64<V: Visitor<'de>>(self, _: V) -> Result<V::Value> {
        Err(Error("no floats".into()))
    }
    fn deserialize_char<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let s = self.dec.str()?;
        let mut chars = s.chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) => v.visit_char(c),
            _ => Err(Error("expected one character".into())),
        }
    }
    fn deserialize_str<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        v.visit_borrowed_str(self.dec.str()?)
    }
    fn deserialize_string<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        self.deserialize_str(v)
    }
    fn deserialize_bytes<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        v.visit_borrowed_bytes(self.dec.bytes()?)
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        self.deserialize_bytes(v)
    }
    fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        if self.dec.datatype()? == Type::Null {
            self.dec.null()?;
            v.visit_none()
        } else {
            v.visit_some(self)
        }
    }
    fn deserialize_unit<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        self.dec.null()?;
        v.visit_unit()
    }
    fn deserialize_unit_struct<V: Visitor<'de>>(self, _: &'static str, v: V) -> Result<V::Value> {
        self.deserialize_unit(v)
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        v: V,
    ) -> Result<V::Value> {
        v.visit_newtype_struct(self)
    }
    fn deserialize_seq<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        self.seq(None, v)
    }
    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, v: V) -> Result<V::Value> {
        self.seq(Some(len as u64), v)
    }
    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        len: usize,
        v: V,
    ) -> Result<V::Value> {
        self.seq(Some(len as u64), v)
    }
    fn deserialize_map<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let n = self
            .dec
            .map()?
            .ok_or_else(|| Error("indefinite length".into()))?;
        let mut access = Items { de: self, left: n };
        v.visit_map(&mut access)
    }
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        v: V,
    ) -> Result<V::Value> {
        let n = self.array()?;
        if n != fields.len() as u64 {
            return Err(Error("wrong number of fields".into()));
        }
        self.items(n, v)
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        v: V,
    ) -> Result<V::Value> {
        let (choice, left) = if self.dec.datatype()? == Type::Array {
            let n = self.array()?;
            if n < 2 {
                return Err(Error("wrong length".into()));
            }
            (self.uint()?, Some(n - 1))
        } else {
            (self.uint()?, None)
        };
        let choice = u32::try_from(choice).map_err(|_| Error("unknown choice".into()))?;
        v.visit_enum(Choice {
            de: self,
            choice,
            left,
        })
    }
    fn deserialize_identifier<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        v.visit_u64(self.uint()?)
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        self.dec.skip()?;
        v.visit_unit()
    }
}

/// How deep items may nest.
const MAX_DEPTH: usize = 32;

/// Checks that `bytes` is exactly one item in the core deterministic form
/// of RFC 8949 §4.2.1, within what ops use: integers and lengths in their
/// shortest form, definite lengths, map keys in order and unique, text
/// valid UTF-8, no tags, no floats, no simple values but false, true and
/// null.
pub(crate) fn check_deterministic(bytes: &[u8]) -> Result<()> {
    let end = item(bytes, 0, 0)?;
    if end != bytes.len() {
        return Err(Error("trailing bytes".into()));
    }
    Ok(())
}

/// The end of the item at `at`.
pub(crate) fn item_end(bytes: &[u8], at: usize) -> Result<usize> {
    item(bytes, at, 0)
}

fn item(b: &[u8], at: usize, depth: usize) -> Result<usize> {
    if depth > MAX_DEPTH {
        return Err(Error("nested too deep".into()));
    }
    let bad = |m: &str| Err(Error(m.into()));
    let ib = *b.get(at).ok_or_else(|| Error("cut short".into()))?;
    let (major, info) = (ib >> 5, ib & 0x1f);
    let (arg, mut pos) = {
        let width = match info {
            0..=23 => 0,
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            31 => return bad("indefinite length"),
            _ => return bad("reserved additional information"),
        };
        if major == 7 {
            // Only false, true and null.
            return match info {
                20..=22 => Ok(at + 1),
                _ => bad("floats and simple values aren't used"),
            };
        }
        let start = at + 1;
        let raw = b
            .get(start..start + width)
            .ok_or_else(|| Error("cut short".into()))?;
        let arg = if width == 0 {
            u64::from(info)
        } else {
            raw.iter().fold(0u64, |a, &x| (a << 8) | u64::from(x))
        };
        let min = match width {
            1 => 24,
            2 => 0x100,
            4 => 0x1_0000,
            8 => 0x1_0000_0000,
            _ => 0,
        };
        if arg < min {
            return bad("not in shortest form");
        }
        (arg, start + width)
    };
    match major {
        0 | 1 => Ok(pos),
        2 | 3 => {
            let len = usize::try_from(arg).map_err(|_| Error("too long".into()))?;
            let end = pos
                .checked_add(len)
                .filter(|&e| e <= b.len())
                .ok_or_else(|| Error("cut short".into()))?;
            if major == 3 && std::str::from_utf8(&b[pos..end]).is_err() {
                return bad("text isn't UTF-8");
            }
            Ok(end)
        }
        4 => {
            for _ in 0..arg {
                pos = item(b, pos, depth + 1)?;
            }
            Ok(pos)
        }
        5 => {
            let mut last: Option<&[u8]> = None;
            for _ in 0..arg {
                let key_end = item(b, pos, depth + 1)?;
                let key = &b[pos..key_end];
                if last.is_some_and(|l| l >= key) {
                    return bad("map keys out of order");
                }
                last = Some(key);
                pos = item(b, key_end, depth + 1)?;
            }
            Ok(pos)
        }
        _ => bad("tags aren't used"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn integers_and_text_match_rfc_8949_appendix_a() {
        let cases: &[(u64, &str)] = &[
            (0, "00"),
            (1, "01"),
            (10, "0a"),
            (23, "17"),
            (24, "1818"),
            (25, "1819"),
            (100, "1864"),
            (1000, "1903e8"),
            (1_000_000, "1a000f4240"),
            (1_000_000_000_000, "1b000000e8d4a51000"),
            (u64::MAX, "1bffffffffffffffff"),
        ];
        for &(n, h) in cases {
            assert_eq!(to_vec(&n).unwrap(), hex(h), "{n}");
            assert_eq!(from_slice::<u64>(&hex(h)).unwrap(), n);
            check_deterministic(&hex(h)).unwrap();
        }
        assert_eq!(to_vec(&-1i64).unwrap(), hex("20"));
        assert_eq!(to_vec(&-10i64).unwrap(), hex("29"));
        assert_eq!(to_vec(&-100i64).unwrap(), hex("3863"));
        assert_eq!(to_vec(&-1000i64).unwrap(), hex("3903e7"));
        assert_eq!(to_vec(&false).unwrap(), hex("f4"));
        assert_eq!(to_vec(&true).unwrap(), hex("f5"));
        assert_eq!(to_vec(&None::<u8>).unwrap(), hex("f6"));
        assert_eq!(to_vec("").unwrap(), hex("60"));
        assert_eq!(to_vec("a").unwrap(), hex("6161"));
        assert_eq!(to_vec("IETF").unwrap(), hex("6449455446"));
        assert_eq!(to_vec("\u{00fc}").unwrap(), hex("62c3bc"));
        assert_eq!(to_vec(&[1u32, 2, 3]).unwrap(), hex("83010203"));
        assert_eq!(to_vec(&Vec::<u32>::new()).unwrap(), hex("80"));
        assert_eq!(to_vec(&[1u8, 2, 3, 4]).unwrap(), hex("4401020304"));
    }

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    enum Shape {
        Nothing,
        One(u8),
        Pair(u16, String),
        Named { a: bool, b: Option<u8> },
    }

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct Record {
        n: u32,
        shapes: Vec<Shape>,
        id: [u8; 4],
        blob: Vec<u8>,
        map: std::collections::BTreeMap<String, u8>,
    }

    #[test]
    fn records_are_arrays_and_choices_are_numbers() {
        assert_eq!(to_vec(&Shape::Nothing).unwrap(), hex("00"));
        assert_eq!(to_vec(&Shape::One(5)).unwrap(), hex("820105"));
        assert_eq!(
            to_vec(&Shape::Pair(2, "x".into())).unwrap(),
            hex("8302026178")
        );
        assert_eq!(
            to_vec(&Shape::Named { a: true, b: None }).unwrap(),
            hex("8303f5f6")
        );
        let r = Record {
            n: 7,
            shapes: vec![Shape::Nothing, Shape::One(1)],
            id: [9, 9, 9, 9],
            blob: vec![],
            map: [("bb".to_string(), 1), ("a".to_string(), 2)].into(),
        };
        let bytes = to_vec(&r).unwrap();
        // [7, [0, [1, 1]], h'09090909', [], {"a": 2, "bb": 1}]
        assert_eq!(bytes, hex("85078200820101440909090980a261610262626201"));
        check_deterministic(&bytes).unwrap();
        assert_eq!(from_slice::<Record>(&bytes).unwrap(), r);
    }

    #[test]
    fn wrong_shapes_are_refused() {
        // A choice that holds nothing written as an array.
        assert!(from_slice::<Shape>(&hex("8100")).is_err());
        // A record with a missing field.
        assert!(from_slice::<(u8, u8)>(&hex("8101")).is_err());
        // Trailing bytes.
        assert!(from_slice::<u8>(&hex("0101")).is_err());
        // A float.
        assert!(from_slice::<u64>(&hex("f93c00")).is_err());
    }

    #[test]
    fn only_the_deterministic_form_passes() {
        for bad in [
            "1817",           // 23 in two bytes
            "190017",         // in three
            "5f4101ff",       // indefinite bytes
            "9f01ff",         // indefinite array
            "a2616201616101", // keys out of order
            "a2616101616101", // a key twice
            "c11a514b67b0",   // a tag
            "f93c00",         // a float
            "f7",             // undefined
            "62c328",         // not UTF-8
            "43010203ff",     // trailing
            "4301",           // cut short
        ] {
            assert!(check_deterministic(&hex(bad)).is_err(), "{bad}");
        }
        check_deterministic(&hex("a2616101616202")).unwrap();
    }
}
