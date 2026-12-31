//! A strict, deterministic CBOR value codec.
//!
//! Implements exactly the rules `docs/PROTOCOL_ENCODING_V0.md` § 1.1 names (E-1 through E-9): a
//! restricted subset of CBOR in which every value has exactly one valid encoding, and a decoder
//! rejects anything else rather than repairing it (§ 1.2 — non-canonical input is a parse error,
//! never re-canonicalized).
//!
//! Hand-written rather than built on a general CBOR library's "canonical" mode: `docs/ADR/
//! 0003-canonical-serialization.md` deliberately does not depend on a library getting this right,
//! and the restricted subset here is small enough to specify and verify exhaustively (it excludes
//! floats and tags per E-5/E-6, and negative integers, since no current SatBraid type needs one —
//! extend `Value` when one does, following the same minimal-length discipline). This is a data
//! format, not cryptography, so ADR-0007's "use reviewed libraries" rule for cryptography does not
//! apply here the way it does to [`super::hash`]'s use of `sha2`.

use thiserror::Error;

/// A canonical CBOR value: exactly the shapes `docs/PROTOCOL_ENCODING_V0.md` § 1 permits.
///
/// No floats (E-5), no tags (E-6), no negative integers (not currently needed by any SatBraid
/// type — see the module docs). `Map`'s entries may be supplied in any order; [`encode`] sorts
/// them by their own canonical encoded bytes (E-3) and rejects a duplicate key (E-4) rather than
/// silently dropping one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// An unsigned integer.
    Uint(u64),
    /// A byte string.
    Bytes(Vec<u8>),
    /// A UTF-8 text string.
    Text(String),
    /// An array of values, in order.
    Array(Vec<Value>),
    /// A map. Order as supplied; [`encode`] canonicalizes it.
    Map(Vec<(Value, Value)>),
    /// A boolean.
    Bool(bool),
    /// The null value. Distinct from CBOR's `undefined`, which E-9 forbids entirely.
    Null,
}

/// Maximum number of array/map containers permitted on any path through a value.
///
/// Scalars have depth zero. A top-level empty array or map has depth one. This local resource
/// limit applies identically to [`encode`] and [`decode`]; it does not change the canonical bytes
/// of any accepted value.
pub const MAX_NESTING_DEPTH: usize = 64;

/// Maximum length in bytes permitted for a single [`Value::Bytes`] or [`Value::Text`].
///
/// `docs/PROTOCOL_ENCODING_V0.md` § 7 names "maximum sizes" for length-prefixed fields as an open
/// point: every such field needs a declared maximum, or a peer can be made to allocate an
/// attacker-chosen amount of memory for one field, up to whatever the transport lets through — the
/// existing "declared length must fit in the remaining input" check (which already rejects an
/// impossible count before allocating) only bounds a field by the size of the whole message, not
/// by any fixed cap. Like [`MAX_NESTING_DEPTH`], this is a local implementation resource limit,
/// identical for [`encode`] and [`decode`], and does not change canonical bytes for accepted
/// values; peers may enforce a lower limit at their own trust boundary. 1 MiB comfortably covers
/// every field this protocol currently defines (identifiers, descriptions, signatures) with
/// headroom, without being large enough to make a single field a practical memory-exhaustion
/// vector on its own.
pub const MAX_STRING_LEN: usize = 1 << 20;

/// Maximum number of elements permitted in a single [`Value::Array`], or entries in a single
/// [`Value::Map`].
///
/// Same rationale as [`MAX_STRING_LEN`]: an element count is itself a length-prefixed field, and
/// without a cap a peer can be made to allocate one `Vec` entry per attacker-chosen count. 4096
/// comfortably exceeds any collection this protocol currently defines (contract milestones, offer
/// fields) while still bounding worst-case allocation to a small multiple of that count.
pub const MAX_COLLECTION_LEN: usize = 4096;

impl Drop for Value {
    fn drop(&mut self) {
        // Decoded values cannot exceed MAX_NESTING_DEPTH, but callers can construct deeper trees
        // directly. Drain those trees iteratively so rejecting one during encode cannot merely
        // move the stack-exhaustion risk into recursive enum destruction.
        let mut pending = Vec::new();
        drain_children(self, &mut pending);
        while let Some(mut value) = pending.pop() {
            drain_children(&mut value, &mut pending);
        }
    }
}

fn drain_children(value: &mut Value, pending: &mut Vec<Value>) {
    match value {
        Value::Array(items) => pending.append(items),
        Value::Map(entries) => {
            for (key, value) in std::mem::take(entries) {
                pending.push(key);
                pending.push(value);
            }
        }
        Value::Uint(_) | Value::Bytes(_) | Value::Text(_) | Value::Bool(_) | Value::Null => {}
    }
}

/// Why encoding a [`Value`] failed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum EncodeError {
    /// A [`Value::Map`] contained two entries whose keys encode to the same canonical bytes
    /// (E-4). Never silently resolved by keeping one — the caller constructed an invalid map.
    #[error("map contains a duplicate key")]
    DuplicateMapKey,
    /// An array or map would exceed [`MAX_NESTING_DEPTH`].
    #[error("value exceeds the maximum nesting depth of {MAX_NESTING_DEPTH}")]
    NestingTooDeep,
    /// A [`Value::Bytes`] or [`Value::Text`] would exceed [`MAX_STRING_LEN`].
    #[error("byte or text string exceeds the maximum length of {MAX_STRING_LEN}")]
    StringTooLong,
    /// A [`Value::Array`] or [`Value::Map`] would exceed [`MAX_COLLECTION_LEN`] elements/entries.
    #[error("array or map exceeds the maximum length of {MAX_COLLECTION_LEN}")]
    CollectionTooLong,
}

/// Why decoding bytes into a [`Value`] failed.
///
/// Canonical-profile violations are never repaired — see the module docs on rejection versus
/// re-canonicalization. [`DecodeError::NestingTooDeep`] instead reports the codec's local resource
/// limit.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// The input ended before a complete value could be read.
    #[error("unexpected end of input")]
    UnexpectedEnd,
    /// An integer or length prefix did not use the shortest possible form (E-2).
    #[error("integer or length was not encoded in its minimal form")]
    NonMinimalInteger,
    /// An indefinite-length array, map, byte string or text string appeared (E-1).
    #[error("indefinite-length item is not permitted")]
    IndefiniteLength,
    /// A map's keys were not in strictly ascending order of their canonical bytes (E-3).
    #[error("map keys are not in canonical sorted order")]
    UnsortedMapKeys,
    /// A map contained the same key twice (E-4).
    #[error("map contains a duplicate key")]
    DuplicateMapKey,
    /// A floating-point value appeared (E-5).
    #[error("floating-point values are not permitted")]
    FloatNotPermitted,
    /// A CBOR tag appeared (E-6).
    #[error("tags are not permitted")]
    TagNotPermitted,
    /// A text string's bytes were not well-formed UTF-8 (E-7).
    #[error("text string is not well-formed UTF-8")]
    InvalidUtf8,
    /// Bytes remained after a complete top-level value was read (E-8).
    #[error("trailing bytes after the top-level item")]
    TrailingData,
    /// CBOR's `undefined` simple value appeared (E-9).
    #[error("`undefined` is not permitted")]
    UndefinedNotPermitted,
    /// An array or map exceeded [`MAX_NESTING_DEPTH`].
    #[error("value exceeds the maximum nesting depth of {MAX_NESTING_DEPTH}")]
    NestingTooDeep,
    /// A byte or text string's declared length exceeded [`MAX_STRING_LEN`].
    #[error("byte or text string exceeds the maximum length of {MAX_STRING_LEN}")]
    StringTooLong,
    /// An array or map's declared length exceeded [`MAX_COLLECTION_LEN`].
    #[error("array or map exceeds the maximum length of {MAX_COLLECTION_LEN}")]
    CollectionTooLong,
    /// A major type or simple-value encoding this profile does not define at all (e.g. a
    /// reserved additional-info value, or a simple value other than `false`/`true`/`null`).
    #[error("encoding is not part of the canonical profile")]
    Unsupported,
}

// Major types, per the CBOR data model (RFC 8949 § 3).
const MAJOR_UINT: u8 = 0;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_TAG: u8 = 6;
const MAJOR_SIMPLE_OR_FLOAT: u8 = 7;

const SIMPLE_FALSE: u64 = 20;
const SIMPLE_TRUE: u64 = 21;
const SIMPLE_NULL: u64 = 22;
const SIMPLE_UNDEFINED: u64 = 23;

/// Encodes `value` to canonical bytes.
///
/// # Errors
///
/// Returns [`EncodeError::DuplicateMapKey`] if any [`Value::Map`] in `value` contains two entries
/// whose keys encode to the same bytes, or [`EncodeError::NestingTooDeep`] if the value exceeds
/// [`MAX_NESTING_DEPTH`].
pub fn encode(value: &Value) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::new();
    encode_into(value, &mut out, 0)?;
    Ok(out)
}

fn encode_into(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), EncodeError> {
    match value {
        Value::Uint(n) => encode_head(out, MAJOR_UINT, *n),
        Value::Bytes(bytes) => {
            if bytes.len() > MAX_STRING_LEN {
                return Err(EncodeError::StringTooLong);
            }
            encode_head(out, MAJOR_BYTES, len_as_u64(bytes.len()));
            out.extend_from_slice(bytes);
        }
        Value::Text(text) => {
            let bytes = text.as_bytes();
            if bytes.len() > MAX_STRING_LEN {
                return Err(EncodeError::StringTooLong);
            }
            encode_head(out, MAJOR_TEXT, len_as_u64(bytes.len()));
            out.extend_from_slice(bytes);
        }
        Value::Array(items) => {
            if items.len() > MAX_COLLECTION_LEN {
                return Err(EncodeError::CollectionTooLong);
            }
            let child_depth = next_container_depth(depth)?;
            encode_head(out, MAJOR_ARRAY, len_as_u64(items.len()));
            for item in items {
                encode_into(item, out, child_depth)?;
            }
        }
        Value::Map(entries) => encode_map(entries, out, next_container_depth(depth)?)?,
        Value::Bool(b) => encode_head(
            out,
            MAJOR_SIMPLE_OR_FLOAT,
            if *b { SIMPLE_TRUE } else { SIMPLE_FALSE },
        ),
        Value::Null => encode_head(out, MAJOR_SIMPLE_OR_FLOAT, SIMPLE_NULL),
    }
    Ok(())
}

fn next_container_depth(depth: usize) -> Result<usize, EncodeError> {
    let next = depth.checked_add(1).ok_or(EncodeError::NestingTooDeep)?;
    if next > MAX_NESTING_DEPTH {
        return Err(EncodeError::NestingTooDeep);
    }
    Ok(next)
}

fn len_as_u64(len: usize) -> u64 {
    // On any platform this workspace targets, usize fits in u64; a length that did not would
    // already have exhausted addressable memory long before reaching this function.
    u64::try_from(len).unwrap_or(u64::MAX)
}

fn encode_map(
    entries: &[(Value, Value)],
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), EncodeError> {
    if entries.len() > MAX_COLLECTION_LEN {
        return Err(EncodeError::CollectionTooLong);
    }
    let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
    for (key, val) in entries {
        let mut key_bytes = Vec::new();
        encode_into(key, &mut key_bytes, depth)?;
        let mut val_bytes = Vec::new();
        encode_into(val, &mut val_bytes, depth)?;
        encoded.push((key_bytes, val_bytes));
    }
    encoded.sort_by(|a, b| a.0.cmp(&b.0));
    for window in encoded.windows(2) {
        if window[0].0 == window[1].0 {
            return Err(EncodeError::DuplicateMapKey);
        }
    }

    encode_head(out, MAJOR_MAP, len_as_u64(encoded.len()));
    for (key_bytes, val_bytes) in encoded {
        out.extend_from_slice(&key_bytes);
        out.extend_from_slice(&val_bytes);
    }
    Ok(())
}

/// Writes a CBOR head (major type + argument) in its minimal form.
fn encode_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let major_bits = major << 5;
    if value <= 23 {
        out.push(major_bits | u8::try_from(value).unwrap_or(23));
    } else if value <= u64::from(u8::MAX) {
        out.push(major_bits | 24);
        out.push(u8::try_from(value).unwrap_or(u8::MAX));
    } else if value <= u64::from(u16::MAX) {
        out.push(major_bits | 25);
        out.extend_from_slice(&(u16::try_from(value).unwrap_or(u16::MAX)).to_be_bytes());
    } else if value <= u64::from(u32::MAX) {
        out.push(major_bits | 26);
        out.extend_from_slice(&(u32::try_from(value).unwrap_or(u32::MAX)).to_be_bytes());
    } else {
        out.push(major_bits | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

/// Decodes exactly one canonical value from `bytes`, rejecting anything left over (E-8).
///
/// # Errors
///
/// See [`DecodeError`] for canonical-profile violations and the local nesting resource limit.
pub fn decode(bytes: &[u8]) -> Result<Value, DecodeError> {
    let mut pos = 0usize;
    let value = decode_value(bytes, &mut pos, 0)?;
    if pos != bytes.len() {
        return Err(DecodeError::TrailingData);
    }
    Ok(value)
}

/// One CBOR head, decoded and checked for minimality.
struct Head {
    major: u8,
    /// The argument value. For major types 2/3/4/5 this is a length; for 0 it is the integer
    /// itself; for 7 it is the simple-value number.
    value: u64,
}

fn decode_head(bytes: &[u8], pos: &mut usize) -> Result<Head, DecodeError> {
    let initial = *bytes.get(*pos).ok_or(DecodeError::UnexpectedEnd)?;
    *pos = pos.checked_add(1).ok_or(DecodeError::Unsupported)?;
    let major = initial >> 5;
    let info = initial & 0x1f;

    // Major type 7's additional-info values name simple values and float widths, not an integer
    // argument — decoding them through the same "minimal integer" path as every other major type
    // would (and, before this fix, did) misreport a float's bit pattern as a non-minimal integer
    // whenever that pattern happened to be numerically small. Handle major type 7 on its own.
    if major == MAJOR_SIMPLE_OR_FLOAT {
        let value = match info {
            0..=23 => u64::from(info),
            24 => {
                read_array::<1>(bytes, pos)?;
                return Err(DecodeError::Unsupported);
            }
            25 => {
                read_array::<2>(bytes, pos)?;
                return Err(DecodeError::FloatNotPermitted);
            }
            26 => {
                read_array::<4>(bytes, pos)?;
                return Err(DecodeError::FloatNotPermitted);
            }
            27 => {
                read_array::<8>(bytes, pos)?;
                return Err(DecodeError::FloatNotPermitted);
            }
            28..=30 => return Err(DecodeError::Unsupported),
            31 => return Err(DecodeError::IndefiniteLength),
            _ => return Err(DecodeError::Unsupported),
        };
        return Ok(Head { major, value });
    }

    let value = match info {
        0..=23 => u64::from(info),
        24 => {
            let byte = read_array::<1>(bytes, pos)?[0];
            let v = u64::from(byte);
            if v < 24 {
                return Err(DecodeError::NonMinimalInteger);
            }
            v
        }
        25 => {
            let raw = read_array::<2>(bytes, pos)?;
            let v = u64::from(u16::from_be_bytes(raw));
            if v <= u64::from(u8::MAX) {
                return Err(DecodeError::NonMinimalInteger);
            }
            v
        }
        26 => {
            let raw = read_array::<4>(bytes, pos)?;
            let v = u64::from(u32::from_be_bytes(raw));
            if v <= u64::from(u16::MAX) {
                return Err(DecodeError::NonMinimalInteger);
            }
            v
        }
        27 => {
            let raw = read_array::<8>(bytes, pos)?;
            let v = u64::from_be_bytes(raw);
            if v <= u64::from(u32::MAX) {
                return Err(DecodeError::NonMinimalInteger);
            }
            v
        }
        28..=30 => return Err(DecodeError::Unsupported),
        // 31: indefinite-length marker for major types 2-5 — this profile has no context in
        // which it is valid (E-1).
        31 => return Err(DecodeError::IndefiniteLength),
        _ => return Err(DecodeError::Unsupported),
    };

    Ok(Head { major, value })
}

fn read_array<const N: usize>(bytes: &[u8], pos: &mut usize) -> Result<[u8; N], DecodeError> {
    let end = pos.checked_add(N).ok_or(DecodeError::UnexpectedEnd)?;
    let slice = bytes.get(*pos..end).ok_or(DecodeError::UnexpectedEnd)?;
    let array = <[u8; N]>::try_from(slice).unwrap_or([0; N]);
    *pos = end;
    Ok(array)
}

fn decode_value(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<Value, DecodeError> {
    let head = decode_head(bytes, pos)?;
    match head.major {
        MAJOR_UINT => Ok(Value::Uint(head.value)),
        MAJOR_BYTES => {
            let len = usize_from_u64(head.value)?;
            if len > MAX_STRING_LEN {
                return Err(DecodeError::StringTooLong);
            }
            let end = pos.checked_add(len).ok_or(DecodeError::UnexpectedEnd)?;
            let slice = bytes.get(*pos..end).ok_or(DecodeError::UnexpectedEnd)?;
            let out = slice.to_vec();
            *pos = end;
            Ok(Value::Bytes(out))
        }
        MAJOR_TEXT => {
            let len = usize_from_u64(head.value)?;
            if len > MAX_STRING_LEN {
                return Err(DecodeError::StringTooLong);
            }
            let end = pos.checked_add(len).ok_or(DecodeError::UnexpectedEnd)?;
            let slice = bytes.get(*pos..end).ok_or(DecodeError::UnexpectedEnd)?;
            let text = std::str::from_utf8(slice)
                .map_err(|_| DecodeError::InvalidUtf8)?
                .to_owned();
            *pos = end;
            Ok(Value::Text(text))
        }
        MAJOR_ARRAY => {
            let child_depth = next_decode_container_depth(depth)?;
            let len = usize_from_u64(head.value)?;
            if len > MAX_COLLECTION_LEN {
                return Err(DecodeError::CollectionTooLong);
            }
            // Each item needs at least one byte, even null or an empty container.
            if len > bytes.get(*pos..).ok_or(DecodeError::UnexpectedEnd)?.len() {
                return Err(DecodeError::UnexpectedEnd);
            }
            let mut items = Vec::with_capacity(len.min(1024));
            for _ in 0..len {
                items.push(decode_value(bytes, pos, child_depth)?);
            }
            Ok(Value::Array(items))
        }
        MAJOR_MAP => {
            let child_depth = next_decode_container_depth(depth)?;
            let len = usize_from_u64(head.value)?;
            if len > MAX_COLLECTION_LEN {
                return Err(DecodeError::CollectionTooLong);
            }
            // Each pair needs at least a key byte and a value byte. Divide rather
            // than multiplying an adversary-supplied count, which could overflow.
            if len > bytes.get(*pos..).ok_or(DecodeError::UnexpectedEnd)?.len() / 2 {
                return Err(DecodeError::UnexpectedEnd);
            }
            let mut entries = Vec::with_capacity(len.min(1024));
            let mut previous_key_bytes: Option<&[u8]> = None;
            for _ in 0..len {
                let key_start = *pos;
                let key = decode_value(bytes, pos, child_depth)?;
                // Recursive decoding already validated canonicality. Compare the
                // original bytes without allocating and encoding the key again.
                let key_bytes = bytes
                    .get(key_start..*pos)
                    .ok_or(DecodeError::UnexpectedEnd)?;
                if let Some(previous) = previous_key_bytes {
                    match previous.cmp(key_bytes) {
                        std::cmp::Ordering::Less => {}
                        std::cmp::Ordering::Equal => return Err(DecodeError::DuplicateMapKey),
                        std::cmp::Ordering::Greater => return Err(DecodeError::UnsortedMapKeys),
                    }
                }
                previous_key_bytes = Some(key_bytes);
                let value = decode_value(bytes, pos, child_depth)?;
                entries.push((key, value));
            }
            Ok(Value::Map(entries))
        }
        MAJOR_TAG => Err(DecodeError::TagNotPermitted),
        MAJOR_SIMPLE_OR_FLOAT => match head.value {
            SIMPLE_FALSE => Ok(Value::Bool(false)),
            SIMPLE_TRUE => Ok(Value::Bool(true)),
            SIMPLE_NULL => Ok(Value::Null),
            SIMPLE_UNDEFINED => Err(DecodeError::UndefinedNotPermitted),
            // 24 (1-byte simple value), and the float widths (25/26/27) already parsed as
            // integers by `decode_head` — every one of them is a float or unsupported simple
            // value in this profile.
            _ => Err(DecodeError::FloatNotPermitted),
        },
        _ => Err(DecodeError::Unsupported),
    }
}

fn next_decode_container_depth(depth: usize) -> Result<usize, DecodeError> {
    let next = depth.checked_add(1).ok_or(DecodeError::NestingTooDeep)?;
    if next > MAX_NESTING_DEPTH {
        return Err(DecodeError::NestingTooDeep);
    }
    Ok(next)
}

fn usize_from_u64(value: u64) -> Result<usize, DecodeError> {
    usize::try_from(value).map_err(|_| DecodeError::Unsupported)
}

/// Linear lookup by key over a decoded [`Value::Map`]'s entries, for tests that want to assert on
/// a specific key rather than positional order. Not used by the codec itself — [`Value::Map`]
/// preserves insertion/decoded order, which is what canonical-order verification needs.
#[cfg(test)]
pub(crate) fn map_lookup<'a>(entries: &'a [(Value, Value)], key: &Value) -> Option<&'a Value> {
    entries
        .iter()
        .find_map(|(k, v)| if k == key { Some(v) } else { None })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{
        decode, encode, DecodeError, EncodeError, Value, MAX_COLLECTION_LEN, MAX_NESTING_DEPTH,
        MAX_STRING_LEN,
    };

    fn nested_arrays(depth: usize) -> Value {
        let mut value = Value::Null;
        for _ in 0..depth {
            value = Value::Array(vec![value]);
        }
        value
    }

    #[test]
    fn nesting_limit_accepts_the_boundary_and_preserves_canonical_bytes() {
        let value = nested_arrays(MAX_NESTING_DEPTH);
        let bytes = encode(&value).unwrap();
        assert_eq!(bytes.len(), MAX_NESTING_DEPTH + 1);
        assert_eq!(decode(&bytes).unwrap(), value);
    }

    #[test]
    fn nesting_limit_rejects_one_container_past_the_boundary() {
        let value = nested_arrays(MAX_NESTING_DEPTH + 1);
        assert_eq!(encode(&value), Err(EncodeError::NestingTooDeep));

        let mut bytes = vec![0x81; MAX_NESTING_DEPTH + 1];
        bytes.push(0xf6);
        assert_eq!(decode(&bytes), Err(DecodeError::NestingTooDeep));
    }

    #[test]
    fn nesting_limit_counts_map_keys_and_values() {
        let nested_key = Value::Map(vec![(nested_arrays(MAX_NESTING_DEPTH), Value::Null)]);
        assert_eq!(encode(&nested_key), Err(EncodeError::NestingTooDeep));

        let nested_value = Value::Map(vec![(Value::Uint(0), nested_arrays(MAX_NESTING_DEPTH))]);
        assert_eq!(encode(&nested_value), Err(EncodeError::NestingTooDeep));
    }

    #[test]
    fn deeply_nested_caller_value_is_dropped_iteratively() {
        let value = nested_arrays(100_000);
        assert_eq!(encode(&value), Err(EncodeError::NestingTooDeep));
        drop(value);
    }

    #[test]
    fn string_len_limit_accepts_the_boundary_and_preserves_canonical_bytes() {
        let value = Value::Bytes(vec![0xab; MAX_STRING_LEN]);
        let bytes = encode(&value).unwrap();
        assert_eq!(decode(&bytes).unwrap(), value);

        let value = Value::Text("a".repeat(MAX_STRING_LEN));
        let bytes = encode(&value).unwrap();
        assert_eq!(decode(&bytes).unwrap(), value);
    }

    #[test]
    fn string_len_limit_rejects_one_byte_past_the_boundary() {
        let value = Value::Bytes(vec![0xab; MAX_STRING_LEN + 1]);
        assert_eq!(encode(&value), Err(EncodeError::StringTooLong));

        let value = Value::Text("a".repeat(MAX_STRING_LEN + 1));
        assert_eq!(encode(&value), Err(EncodeError::StringTooLong));

        // Decode side: a declared length one past the limit is rejected before the input is
        // even checked for having that many bytes actually present.
        let mut bytes = vec![0x5a, 0x00, 0x10, 0x00, 0x01]; // major 2 (bytes), 4-byte length = 2^20 + 1
        bytes.extend(std::iter::repeat(0u8).take(4));
        assert_eq!(decode(&bytes), Err(DecodeError::StringTooLong));
    }

    #[test]
    fn collection_len_limit_accepts_the_boundary_and_preserves_canonical_bytes() {
        let value = Value::Array(vec![Value::Null; MAX_COLLECTION_LEN]);
        let bytes = encode(&value).unwrap();
        assert_eq!(decode(&bytes).unwrap(), value);

        let value = Value::Map(
            (0..MAX_COLLECTION_LEN)
                .map(|i| {
                    (
                        Value::Uint(u64::try_from(i).unwrap()),
                        Value::Uint(u64::try_from(i).unwrap()),
                    )
                })
                .collect(),
        );
        let bytes = encode(&value).unwrap();
        assert_eq!(decode(&bytes).unwrap(), value);
    }

    #[test]
    fn collection_len_limit_rejects_one_element_past_the_boundary() {
        let value = Value::Array(vec![Value::Null; MAX_COLLECTION_LEN + 1]);
        assert_eq!(encode(&value), Err(EncodeError::CollectionTooLong));

        let value = Value::Map(
            (0..MAX_COLLECTION_LEN + 1)
                .map(|i| {
                    (
                        Value::Uint(u64::try_from(i).unwrap()),
                        Value::Uint(u64::try_from(i).unwrap()),
                    )
                })
                .collect(),
        );
        assert_eq!(encode(&value), Err(EncodeError::CollectionTooLong));

        // Decode side: an array whose declared length is one past the limit is rejected before
        // any item bytes are even read. Length 4097 = 0x1001, minimal 2-byte form (additional
        // info 25) since it exceeds u8::MAX but fits u16::MAX.
        let bytes = vec![0x99, 0x10, 0x01];
        assert_eq!(decode(&bytes), Err(DecodeError::CollectionTooLong));
    }

    #[test]
    fn impossible_container_counts_are_rejected() {
        for bytes in [
            vec![0x82, 0xf6],
            vec![0xa1, 0x00],
            vec![0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            vec![0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ] {
            assert!(decode(&bytes).is_err());
        }
        assert_eq!(decode(&[0x82, 0xf6]), Err(DecodeError::UnexpectedEnd));
        assert_eq!(decode(&[0xa1, 0x00]), Err(DecodeError::UnexpectedEnd));
    }

    #[test]
    fn compound_map_keys_use_canonical_wire_order() {
        let canonical = [0xa2, 0x80, 0xf6, 0x81, 0x00, 0xf6];
        let decoded = decode(&canonical).unwrap();
        assert_eq!(encode(&decoded).unwrap(), canonical);
        assert_eq!(
            decode(&[0xa2, 0x81, 0x00, 0xf6, 0x80, 0xf6]),
            Err(DecodeError::UnsortedMapKeys)
        );
        assert_eq!(
            decode(&[0xa2, 0x80, 0xf6, 0x80, 0xf6]),
            Err(DecodeError::DuplicateMapKey)
        );
    }

    #[test]
    fn uint_round_trips_at_every_minimal_boundary() {
        for n in [
            0u64,
            23,
            24,
            255,
            256,
            65_535,
            65_536,
            u64::from(u32::MAX),
            u64::from(u32::MAX) + 1,
            u64::MAX,
        ] {
            let bytes = encode(&Value::Uint(n)).unwrap();
            assert_eq!(decode(&bytes).unwrap(), Value::Uint(n), "n={n}");
            // Canonicity: re-encoding what we decoded reproduces the same bytes.
            assert_eq!(encode(&decode(&bytes).unwrap()).unwrap(), bytes);
        }
    }

    #[test]
    fn bytes_text_array_map_and_bool_null_round_trip() {
        let value = Value::Array(vec![
            Value::Bytes(vec![1, 2, 3]),
            Value::Text("hello".to_owned()),
            Value::Map(vec![
                (Value::Uint(2), Value::Bool(true)),
                (Value::Uint(1), Value::Null),
            ]),
            Value::Bool(false),
            Value::Null,
        ]);
        let bytes = encode(&value).unwrap();
        let decoded = decode(&bytes).unwrap();
        // Map key order is canonicalized on encode (sorted by key bytes: Uint(1) < Uint(2)).
        let Value::Array(items) = &decoded else {
            unreachable!()
        };
        let Value::Map(map_entries) = &items[2] else {
            unreachable!()
        };
        assert_eq!(map_entries[0].0, Value::Uint(1));
        assert_eq!(map_entries[1].0, Value::Uint(2));
        assert_eq!(encode(&decoded).unwrap(), bytes);
    }

    #[test]
    fn duplicate_map_key_is_rejected_at_encode_time() {
        let value = Value::Map(vec![
            (Value::Uint(1), Value::Bool(true)),
            (Value::Uint(1), Value::Bool(false)),
        ]);
        assert!(encode(&value).is_err());
    }

    // ---- Negative vectors, docs/PROTOCOL_ENCODING_V0.md § 8 item 4 ----

    #[test]
    fn non_minimal_integer_is_rejected() {
        // 0 encoded as a 1-byte-follows form (major 0, info 24, byte 0x00) instead of direct 0x00.
        let non_minimal = [0x18, 0x00];
        assert_eq!(decode(&non_minimal), Err(DecodeError::NonMinimalInteger));
    }

    #[test]
    fn non_minimal_two_byte_integer_is_rejected() {
        // 255 (fits in 1 byte) encoded via the 2-byte form (major 0, info 25).
        let non_minimal = [0x19, 0x00, 0xff];
        assert_eq!(decode(&non_minimal), Err(DecodeError::NonMinimalInteger));
    }

    #[test]
    fn indefinite_length_array_is_rejected() {
        // Major type 4 (array), additional info 31 (indefinite).
        let indefinite = [0x9f];
        assert_eq!(decode(&indefinite), Err(DecodeError::IndefiniteLength));
    }

    #[test]
    fn unsorted_map_keys_are_rejected() {
        // A map { 2: true, 1: null } written directly in that (wrong) order.
        let mut bytes = vec![0xa2]; // map, 2 entries
        bytes.extend(encode(&Value::Uint(2)).unwrap());
        bytes.extend(encode(&Value::Bool(true)).unwrap());
        bytes.extend(encode(&Value::Uint(1)).unwrap());
        bytes.extend(encode(&Value::Null).unwrap());
        assert_eq!(decode(&bytes), Err(DecodeError::UnsortedMapKeys));
    }

    #[test]
    fn duplicate_map_keys_on_the_wire_are_rejected() {
        let mut bytes = vec![0xa2]; // map, 2 entries
        bytes.extend(encode(&Value::Uint(1)).unwrap());
        bytes.extend(encode(&Value::Bool(true)).unwrap());
        bytes.extend(encode(&Value::Uint(1)).unwrap());
        bytes.extend(encode(&Value::Bool(false)).unwrap());
        assert_eq!(decode(&bytes), Err(DecodeError::DuplicateMapKey));
    }

    #[test]
    fn a_float_is_rejected() {
        // Major type 7, additional info 26 (single-precision float), 4 bytes of 0.0f32.
        let float = [0xfa, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(decode(&float), Err(DecodeError::FloatNotPermitted));
    }

    #[test]
    fn a_tag_is_rejected() {
        // Major type 6 (tag), tag number 0, over a text string. Tag itself is already rejected
        // before the tagged value is even inspected.
        let mut bytes = vec![0xc0]; // tag(0)
        bytes.extend(encode(&Value::Text("2013-03-21T20:04:00Z".to_owned())).unwrap());
        assert_eq!(decode(&bytes), Err(DecodeError::TagNotPermitted));
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        let mut bytes = encode(&Value::Uint(1)).unwrap();
        bytes.push(0xff);
        assert_eq!(decode(&bytes), Err(DecodeError::TrailingData));
    }

    #[test]
    fn malformed_utf8_text_is_rejected() {
        // Major type 3 (text string), length 1, followed by an invalid UTF-8 continuation byte.
        let malformed = [0x61, 0x80];
        assert_eq!(decode(&malformed), Err(DecodeError::InvalidUtf8));
    }

    #[test]
    fn undefined_is_rejected() {
        // Major type 7, additional info 23 (undefined).
        let undefined = [0xf7];
        assert_eq!(decode(&undefined), Err(DecodeError::UndefinedNotPermitted));
    }

    #[test]
    fn map_lookup_finds_a_present_key_and_not_an_absent_one() {
        let entries = vec![(Value::Uint(1), Value::Bool(true))];
        assert_eq!(
            super::map_lookup(&entries, &Value::Uint(1)),
            Some(&Value::Bool(true))
        );
        assert_eq!(super::map_lookup(&entries, &Value::Uint(2)), None);
    }
}
