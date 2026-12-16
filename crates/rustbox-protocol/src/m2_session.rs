//! Winbox M2 session layer: catalog cache, request multiplexer, and the
//! `as-value` fallback parser.

use std::{
    borrow::Cow,
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc::{self, UnboundedReceiver, UnboundedSender},
    time::Duration,
};

use crate::{
    m2::{
        value_to_string, M2Catalog, M2Entry, M2Key, M2Message, M2Plan, M2Value, M2Verb, NS_SESSION,
        NS_SYSTEM, NS_USER,
    },
    session::{ApiReply, ProtocolError, RosAttributes, SessionError},
    transport::{read_m2_frame, write_m2_frame, BackendError, BackendStream, RouterBackend},
    version::RouterVersion,
    winbox::EncryptedStream,
};

use flate2::read::{GzDecoder, ZlibDecoder};

/// Client-side cancel command used when the catalog has no cancel opcode.
pub const SYS_CMD_CANCEL: u32 = 0xFFFF_FFFF;
/// Command code used by the terminal script fallback.
pub const SYS_CMD_EXEC: u32 = 0;
/// Terminal script handler path.
pub const TERMINAL_TO: [u32; 2] = [1, 4];
/// mepty terminal handler.
pub const MEPTY_TO: [u32; 1] = [76];
/// mepty open/login command.
pub const MEPTY_LOGIN: u32 = 0x000A_0065;
/// mepty data/ACK command.
pub const MEPTY_DATA: u32 = 0x000A_0067;
/// Source handler path used by RustBox requests.
pub const CLIENT_FROM: [u32; 2] = [0, 0];

/// Mproxy static-file service handler.
pub const MPROXY_TO: [u32; 2] = [2, 2];
/// Mproxy open command (`SYS_CMD`).
pub const MPROXY_OPEN_STATIC: u32 = 7;
/// Mproxy read command (`SYS_CMD`).
pub const MPROXY_READ: u32 = 4;
/// Mproxy close command (`SYS_CMD`).
pub const MPROXY_CLOSE: u32 = 5;
/// Mproxy user key carrying the file name on open.
pub const MPROXY_KEY_FILE: u16 = 1;
/// Mproxy user key carrying the read size on read.
pub const MPROXY_KEY_CHUNK: u16 = 2;
/// Mproxy read chunk size.
pub const MPROXY_CHUNK: u32 = 32_768;
/// Maximum bytes accepted from one bundle.
pub const MPROXY_MAX_BUNDLE: usize = 32 * 1024 * 1024;
/// Maximum bytes accepted from one refresh.
pub const MPROXY_MAX_REFRESH: usize = 64 * 1024 * 1024;

/// `SYS_CMD` get-one.
pub const M2_CMD_GET_ONE: u32 = 0x00FE_0002;
/// `SYS_CMD` set.
pub const M2_CMD_SET: u32 = 0x00FE_0003;
/// `SYS_CMD` getall.
pub const M2_CMD_GETALL: u32 = 0x00FE_0004;
/// Get-singleton command (`type:'item'` holder windows).
pub const M2_CMD_GET_SINGLETON: u32 = 0x00FE_000D;
/// `SYS_CMD` add.
pub const M2_CMD_ADD: u32 = 0x00FE_0005;
/// `SYS_CMD` remove.
pub const M2_CMD_REMOVE: u32 = 0x00FE_0006;

/// Session-namespace key holding the getall record message-array.
pub const SESSION_RECORD_ARRAY: M2Key = M2Key::new(NS_SESSION, 0x0002);
/// Session-namespace key carrying u32 continuation metadata.
pub const SESSION_CONT_U32: M2Key = M2Key::new(NS_SESSION, 0x0003);
/// Session-namespace key carrying a message-array continuation.
pub const SESSION_CONT_ARRAY: M2Key = M2Key::new(NS_SESSION, 0x0015);
/// Session-namespace `RecordKey.Flags` key used by getall.
pub const M2_RECORD_FLAGS_KEY: u16 = 0x000C;
/// Getall `RecordKey.Flags` value.
pub const M2_GETALL_FLAGS: u32 = 0x1000_0005;

/// Per-refresh catalog statistics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JgRefreshReport {
    /// Plugin entries discovered in the mproxy list.
    pub plugins: usize,
    /// Bundles opened successfully.
    pub opened: usize,
    /// Bundles decoded successfully.
    pub decoded: usize,
    /// Total catalog entries after merge.
    pub entries: usize,
    /// Total compressed bytes transferred.
    pub bytes: usize,
    /// All `.jg` bundles decoded and every inheritance reference resolved.
    pub complete: bool,
    /// Inheritance references whose defining anchor was not found.
    pub unresolved: Vec<String>,
    /// Label/anchor registrations that disagreed (first or generic wins).
    /// Entries carry a `[category]` prefix (see `merge_parsed_bundles`).
    pub conflicts: Vec<String>,
    /// Fields with a static (array- or object-form) enum definition.
    pub static_enums: usize,
    /// Fields whose options come from a live referenced handler.
    pub dynamic_enums: usize,
    /// Dynamic references whose handler is absent from the merged catalog,
    /// plus runtime-computed (`queryenum`-family) option sources. Kept
    /// separate from `unresolved` (inheritance) and from `complete`.
    pub unresolved_dynamic: Vec<String>,
    /// Schema coverage of the merged catalog (handlers/schemas/fields).
    pub coverage: JgCoverageReport,
    /// Per-plugin measured coverage (one row per `.jg` plugin).
    pub per_plugin: Vec<JgPluginCoverage>,
}

/// Measured schema coverage of a merged catalog. Handler completeness
/// (`decoded == plugins`) and schema completeness are independent: a
/// catalog can be handler-complete while field/dynamic coverage is partial.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JgCoverageReport {
    /// Handler entries in the catalog.
    pub handlers: usize,
    /// Entries carrying at least one field declaration.
    pub schemas: usize,
    /// Total field declarations across entries.
    pub fields: usize,
    /// Fields with static enum definitions.
    pub static_enums: usize,
    /// Fields with dynamic (referenced-handler) option sources.
    pub dynamic_enums: usize,
    /// Fields whose options could not be resolved (runtime-computed
    /// wrappers or missing referenced handlers).
    pub unresolved_dynamic: usize,
    /// Field declarations by JG UI-semantic type.
    pub semantic_types: std::collections::BTreeMap<String, usize>,
    /// Recognized predicate kinds by name (`slot`, `number`, …;
    /// unrecognized kinds counted under their declared name).
    pub predicate_forms: std::collections::BTreeMap<String, usize>,
    /// Fields with compound declarations (element/parts/list types).
    pub compound_fields: usize,
    /// QuickSet item windows in the catalog.
    pub quickset_items: usize,
    /// Named conditions in the catalog.
    pub conditions: usize,
}

/// Per-plugin measured coverage from parsed (pre-merge) bundle entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JgPluginCoverage {
    /// Plugin display name (`name`).
    pub name: String,
    /// Version-stamped bundle file (`unique`).
    pub unique: String,
    /// Bundles decoded successfully for this plugin.
    pub decoded: bool,
    /// Map entries carrying their own handler address.
    pub handlers: usize,
    /// Entries carrying at least one field declaration.
    pub schemas: usize,
    /// Field declarations in this bundle's parsed entries.
    pub fields: usize,
    /// Static enum definitions.
    pub static_enums: usize,
    /// Dynamic enum declarations.
    pub dynamic_enums: usize,
    /// Runtime-computed (`queryenum`-family) option sources.
    pub unresolved: usize,
    /// QuickSet item windows in this bundle.
    pub quickset_items: usize,
}

/// One handler reference extracted from a decoded `.jg` bundle.
///
/// `sys_to` is empty for inherit-only windows (`inherit:'iface'` with
/// no own `path:`); those resolve against the bundle that defines the
/// anchor via `generic:'<anchor>'` in a second pass.
#[derive(Debug, Clone, PartialEq)]
pub struct JgParsedEntry {
    /// Normalized catalog label (`/interface`, `/wifi/configuration`).
    pub path: String,
    /// Handler `SYS_TO` when the node carries its own `path:[...]`.
    pub sys_to: Vec<u32>,
    /// Anchor this node defines (`generic:'iface'`), if any.
    pub generic: Option<String>,
    /// Anchor this node inherits (`inherit:'iface'`), if any.
    pub inherit: Option<String>,
    /// Field definitions declared inside this map node (including
    /// nested opt/tab wrappers), in declaration order.
    pub fields: Vec<JgFieldDef>,
    /// Plugin `unique` file name this entry was decoded from (set by the
    /// refresher; empty for direct `decode_jg_bundle` callers).
    pub source: String,
    /// Ancestor menu labels (outer to inner) enclosing this map node.
    /// Provenance/context only: the canonical `path` label is unchanged.
    pub hierarchy: Vec<String>,
    /// Declared label field for referenced rows (`nameval:'Name'`),
    /// normalized to an API name. `None` when absent or non-string.
    pub nameval: Option<String>,
    /// Declared `autorefresh:<ms>` on the map node, when present.
    pub autorefresh: Option<u32>,
    /// Declared `refreshfilter:<bits>` on the map node, when present.
    pub refreshfilter: Option<u32>,
    /// Declared `typeon:'<field>'` discriminator, when present.
    pub typeon: Option<String>,
    /// Named `type:'cond'` conditions declared inside this map node.
    pub conditions: HashMap<String, JgCondition>,
    /// Non-string `nameval` concat expression, when declared.
    pub nameval_expr: Option<JgNamevalExpr>,
    /// Declared subtype discriminator value (`typevalue:N` on
    /// inherit windows, e.g. Ethernet typevalue 1 on `iface`).
    pub typevalue: Option<i64>,
    /// Declared map `title:` label, when present.
    pub title: Option<String>,
}

/// One plugin entry in the mproxy list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JgPlugin {
    /// Descriptive plugin name.
    pub name: String,
    /// Unique version-stamped file name used for retrieval.
    pub unique: String,
}

/// Errors from the `RBJG1` catalog codec.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum JgError {
    /// Magic prefix did not match.
    #[error("bad RBJG1 magic")]
    BadMagic,
    /// Data ended early.
    #[error("truncated RBJG1 data")]
    Truncated,
    /// A count or string length exceeded the safety limit.
    #[error("RBJG1 size limit exceeded")]
    TooLarge,
    /// A path or field name was not UTF-8.
    #[error("invalid UTF-8 in RBJG1 data")]
    Utf8,
}

/// Full M2 key id of a record's own id (`.id`, namespace 0xFE key 1).
/// Dynamic-enum option values are the referenced row's id at this key.
pub const JG_RECORD_ID_KEY: u32 = 0x00FE_0001;

/// A single enumerated value as declared in JG metadata.
///
/// Numeric keys are stored exactly as declared (object-form keys in the
/// 7.20.8 bundles are unsigned decimals, including values above
/// `i32::MAX` such as `4294967295`); matching also tries the signed
/// `i32` wrap so a declared `-1` matches wire `4294967295`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum JgEnumValue {
    /// Numeric enum value (array index or object-form key).
    Number(i64),
    /// String enum value (quoted object-form key; not observed in the
    /// 7.20.8 bundles, accepted by the parser for completeness).
    Text(String),
}

impl JgEnumValue {
    /// Exact numeric match, with signed-`i32` wrap fallback.
    pub fn matches_number(&self, value: i64) -> bool {
        match self {
            JgEnumValue::Number(declared) => {
                *declared == value || *declared == (value as i32 as i64)
            }
            JgEnumValue::Text(_) => false,
        }
    }

    /// Match against a wire value (numeric exact, then `i32` wrap;
    /// strings against `Str` wire values).
    pub fn matches_wire(&self, value: &M2Value) -> bool {
        match (self, value) {
            (JgEnumValue::Text(text), M2Value::Str(wire)) => text == wire,
            (JgEnumValue::Number(_), _) => {
                wire_as_i64(value).is_some_and(|v| self.matches_number(v))
            }
            _ => false,
        }
    }
}

/// One `(value, label)` member of a static enum definition. The label is
/// the raw JG string; labels are not rewritten (RouterOS prints several
/// vocabularies in their declared case, e.g. DNS record types).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JgEnumVariant {
    /// Declared enum value.
    pub value: JgEnumValue,
    /// Display/API label.
    pub label: String,
}

/// A static enum definition from either JG map form:
/// array-form `map:[...]` (index = value) or object-form
/// `map:{<key>:'<label>', ...}` (key = value, possibly sparse).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JgEnumDefinition {
    /// Members in declaration order.
    pub variants: Vec<JgEnumVariant>,
    /// `enumfilter` member restrictions, when declared. Empty = every
    /// member offered unconditionally.
    pub filters: Vec<JgEnumFilter>,
}

impl JgEnumDefinition {
    /// Label for a wire value, if the value is a declared member.
    pub fn label_for_wire(&self, value: &M2Value) -> Option<&str> {
        self.variants
            .iter()
            .find(|v| v.value.matches_wire(value))
            .map(|v| v.label.as_str())
    }

    /// Label for an exact numeric value (with wrap fallback).
    pub fn label_for_number(&self, value: i64) -> Option<&str> {
        self.variants
            .iter()
            .find(|v| v.value.matches_number(value))
            .map(|v| v.label.as_str())
    }
}

/// One `enumfilter` member restriction (`{id:N, pred:{...}}`, or no
/// `pred` for always-offered). Evaluated against a context record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JgEnumFilter {
    /// Declared member id this filter governs.
    pub id: i64,
    /// Predicate gating the member; `None` = always offered.
    pub pred: Option<JgPredicate>,
}

/// A typed JG predicate expression (webfig `pred.*` kinds observed in
/// the 7.20.8 bundles). Evaluation is three-state; unrecognized kinds
/// are preserved verbatim as `Unknown{kind, raw}` and never evaluated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JgPredicate {
    /// `{type:'bool',value:0|1}` — truthiness of the operand, inverted
    /// when no `value` is set (webfig `pred.bool.isTrue`).
    Bool {
        /// Declared `value:` (set = match truthiness; absent = negate).
        value: Option<bool>,
    },
    /// `{type:'number',value:[candidates]}` — operand equals a candidate.
    Number {
        /// Declared candidate values.
        values: Vec<i64>,
    },
    /// `{type:'bitmap',mask:M,value:V}` — `(operand & M) == V`.
    Bitmap {
        /// Declared bit mask.
        mask: i64,
        /// Declared required masked value.
        value: i64,
    },
    /// `{type:'string',value:'...'}` — exact string equality.
    Str {
        /// Declared comparison string.
        value: String,
    },
    /// `{type:'not',pred:{...}}` — logical negation.
    Not(Box<JgPredicate>),
    /// `{type:'or',pred:[{...},...]}` — logical disjunction.
    Or(Vec<JgPredicate>),
    /// `{type:'slot',pred:{...},slot:'<name>'}` — inner predicate over
    /// the named sibling/candidate field instead of the operand itself.
    Slot {
        /// Slot field name as declared.
        slot: String,
        /// Inner predicate applied to the slot value.
        pred: Box<JgPredicate>,
    },
    /// Any other `pred` kind (e.g. `syscap`, `board`, `addon`,
    /// `quickset`, `arch`, `supportmsgid` in 7.20.8): preserved, never
    /// evaluated.
    Unknown {
        /// Declared `type:` string.
        kind: String,
        /// Bounded raw source snippet.
        raw: String,
    },
}

/// Three-state predicate outcome. `Unknown` is never treated as true.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JgPredResult {
    /// Definitely holds.
    True,
    /// Definitely does not hold.
    False,
    /// Cannot be decided from available context.
    Unknown,
}

/// One clause of a `type:'cond'` node: `{on:'<label>', pred:{...}}`.
/// A missing `on` means the clause is about the router, not the row
/// (evaluates Unknown in row contexts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JgConditionClause {
    /// Field label this clause reads (`on:'Autoneg'`), if any.
    pub on: Option<String>,
    /// Clause predicate, if any.
    pub pred: Option<JgPredicate>,
}

/// A named `type:'cond'` condition declared inside a window
/// (`c:[{on:...,pred:...}]`, all clauses required, optional `oron:`
/// fallback condition name). Fields reference it via `on:'<name>'`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JgCondition {
    /// Fallback condition named by `oron:`, if any.
    pub oron: Option<String>,
    /// Clauses in declaration order (AND semantics).
    pub clauses: Vec<JgConditionClause>,
}

/// Evaluation context for predicates: named canonical values of one
/// record (or candidate option row). Missing names stay missing —
/// evaluation reports Unknown instead of inventing values.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JgEvalContext {
    /// Field API name (or declared slot label) → canonical value.
    pub values: HashMap<String, JgValue>,
}

impl JgEvalContext {
    /// Context from decoded record fields (canonical values).
    pub fn from_fields(fields: &[JgRecordField]) -> Self {
        let mut values = HashMap::new();
        for field in fields {
            if let Some(name) = &field.name {
                values.insert(name.clone(), field.value.clone());
            }
        }
        Self { values }
    }

    /// Context from a formatted row (`RosAttributes`): numeric and
    /// boolean strings become canonical numbers/bools, the rest stay
    /// strings. Used for candidate option rows and wire rows.
    pub fn from_attributes(row: &crate::session::RosAttributes) -> Self {
        let mut values = HashMap::new();
        for (key, text) in row {
            let value = if text == "true" {
                JgValue::Bool(true)
            } else if text == "false" {
                JgValue::Bool(false)
            } else if let Ok(n) = text.parse::<i64>() {
                JgValue::U32(n as u32)
            } else if let Ok(n) = text.parse::<u64>() {
                JgValue::U64(n)
            } else {
                JgValue::Str(text.clone())
            };
            values.insert(key.clone(), value);
        }
        Self { values }
    }

    /// Overlay one context onto another (this wins on conflicts).
    pub fn overlay(&self, other: &JgEvalContext) -> JgEvalContext {
        let mut values = other.values.clone();
        values.extend(self.values.iter().map(|(k, v)| (k.clone(), v.clone())));
        JgEvalContext { values }
    }
}

/// Evaluate a predicate against an operand value (webfig
/// `pred.*.isTrue` semantics mirrored from the bundles):
/// `bool` truthiness (inverted without `value`), `number` candidate
/// membership (missing operand reads 0), `bitmap` masked equality,
/// `string` equality (missing reads ""), `not`, `or`, and `slot`
/// indirection through the context. Depth and operation count are
/// bounded; anything undecidable is `Unknown`.
pub fn eval_predicate(
    pred: &JgPredicate,
    operand: Option<&JgValue>,
    ctx: &JgEvalContext,
) -> JgPredResult {
    fn truthy(value: Option<&JgValue>) -> Option<bool> {
        match value {
            None => Some(false),
            Some(JgValue::Bool(b)) => Some(*b),
            Some(JgValue::Str(s)) => Some(!s.is_empty()),
            Some(v) => numeric(v).map(|n| n != 0),
        }
    }
    fn numeric(value: &JgValue) -> Option<i64> {
        match value {
            JgValue::Bool(b) => Some(i64::from(*b)),
            JgValue::U32(v) => Some(i64::from(*v)),
            JgValue::U64(v) => i64::try_from(*v).ok(),
            JgValue::Enum { value, .. } => match value {
                JgEnumValue::Number(n) => Some(*n),
                JgEnumValue::Text(_) => None,
            },
            JgValue::Duration { ticks, .. } => Some(*ticks),
            JgValue::FixedPoint { raw, .. } => Some(*raw),
            JgValue::BigNumber(text) => text.parse::<i64>().ok(),
            JgValue::U32Array(values) => values.first().map(|v| i64::from(*v)),
            JgValue::U64Array(values) => values.first().and_then(|v| i64::try_from(*v).ok()),
            JgValue::List(values) => values.first().and_then(numeric),
            _ => None,
        }
    }
    fn go(
        pred: &JgPredicate,
        operand: Option<&JgValue>,
        ctx: &JgEvalContext,
        depth: usize,
        budget: &mut usize,
    ) -> JgPredResult {
        if depth > 16 || *budget == 0 {
            return JgPredResult::Unknown;
        }
        *budget -= 1;
        match pred {
            JgPredicate::Bool { value } => match truthy(operand) {
                None => JgPredResult::Unknown,
                Some(t) => {
                    let holds = value.map_or(!t, |want| t == want);
                    if holds {
                        JgPredResult::True
                    } else {
                        JgPredResult::False
                    }
                }
            },
            JgPredicate::Number { values } => {
                let n = match operand {
                    None => 0,
                    Some(v) => match numeric(v) {
                        Some(n) => n,
                        None => return JgPredResult::Unknown,
                    },
                };
                if values.contains(&n) {
                    JgPredResult::True
                } else {
                    JgPredResult::False
                }
            }
            JgPredicate::Bitmap { mask, value } => {
                let n = match operand {
                    None => 0,
                    Some(v) => match numeric(v) {
                        Some(n) => n,
                        None => return JgPredResult::Unknown,
                    },
                };
                if n & mask == *value {
                    JgPredResult::True
                } else {
                    JgPredResult::False
                }
            }
            JgPredicate::Str { value } => {
                let actual = match operand {
                    None => "",
                    Some(JgValue::Str(s)) => s.as_str(),
                    Some(_) => return JgPredResult::Unknown,
                };
                if actual == value {
                    JgPredResult::True
                } else {
                    JgPredResult::False
                }
            }
            JgPredicate::Not(inner) => match go(inner, operand, ctx, depth + 1, budget) {
                JgPredResult::True => JgPredResult::False,
                JgPredResult::False => JgPredResult::True,
                JgPredResult::Unknown => JgPredResult::Unknown,
            },
            JgPredicate::Or(alternatives) => {
                let mut unknown = false;
                for alt in alternatives {
                    match go(alt, operand, ctx, depth + 1, budget) {
                        JgPredResult::True => return JgPredResult::True,
                        JgPredResult::Unknown => unknown = true,
                        JgPredResult::False => {}
                    }
                }
                if unknown {
                    JgPredResult::Unknown
                } else {
                    JgPredResult::False
                }
            }
            JgPredicate::Slot { slot, pred } => {
                let slot_value = ctx.values.get(slot).or_else(|| {
                    // Slot labels are display labels ('Type'); also try
                    // the API-normalized field name.
                    ctx.values.get(&jg_api_name(slot))
                });
                match slot_value {
                    Some(v) => go(pred, Some(v), ctx, depth + 1, budget),
                    None => JgPredResult::Unknown,
                }
            }
            JgPredicate::Unknown { .. } => JgPredResult::Unknown,
        }
    }
    let mut budget = 256usize;
    go(pred, operand, ctx, 0, &mut budget)
}

/// Evaluate every clause of a condition against a record context
/// (AND semantics; `on` labels resolve to context values, with the
/// field's declared `def` fallback supplied through `defs`).
/// `oron` fallback chains are followed with a cycle guard. Any
/// undecidable clause makes the result `Unknown`, never `True`.
pub fn eval_condition(
    condition: &JgCondition,
    conditions: &HashMap<String, JgCondition>,
    ctx: &JgEvalContext,
    defs: &HashMap<u32, JgFieldDef>,
) -> JgPredResult {
    fn go(
        condition: &JgCondition,
        conditions: &HashMap<String, JgCondition>,
        ctx: &JgEvalContext,
        defs: &HashMap<u32, JgFieldDef>,
        seen: &mut Vec<String>,
    ) -> JgPredResult {
        let mut own = JgPredResult::True;
        for clause in &condition.clauses {
            let result = match (&clause.on, &clause.pred) {
                (None, _) => JgPredResult::Unknown,
                (Some(label), None) => match ctx.values.get(label) {
                    Some(_) => JgPredResult::True,
                    None => JgPredResult::Unknown,
                },
                (Some(label), Some(pred)) => {
                    let operand = ctx
                        .values
                        .get(label)
                        .or_else(|| ctx.values.get(&jg_api_name(label)));
                    let operand = operand.or_else(|| {
                        // Declared-default fallback by API name.
                        defs.values()
                            .find(|d| d.name == jg_api_name(label))
                            .and_then(|d| d.default_value.as_ref())
                    });
                    eval_predicate(pred, operand, ctx)
                }
            };
            match result {
                JgPredResult::False => {
                    own = JgPredResult::False;
                    break;
                }
                JgPredResult::Unknown => own = JgPredResult::Unknown,
                JgPredResult::True => {}
            }
        }
        if own == JgPredResult::True {
            return own;
        }
        if let Some(oron) = &condition.oron {
            if !seen.contains(oron) && seen.len() < 8 {
                if let Some(fallback) = conditions.get(oron) {
                    seen.push(oron.clone());
                    let other = go(fallback, conditions, ctx, defs, seen);
                    if other == JgPredResult::True {
                        return JgPredResult::True;
                    }
                    if own == JgPredResult::False && other == JgPredResult::False {
                        return JgPredResult::False;
                    }
                }
            }
        }
        own
    }
    go(condition, conditions, ctx, defs, &mut Vec::new())
}

/// A live option source declared as
/// `values:{type:'dynamic',path:[<handler>...]}` (possibly nested in
/// `defenum`/`pair` wrappers). Option values are the referenced rows'
/// `.id` (`JG_RECORD_ID_KEY`); labels come from the referenced table's
/// `name` field, else its declared `nameval` field — resolved against
/// the catalog at lookup time, never invented here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JgDynamicOptionSource {
    /// Referenced handler addresses in declaration order, deduplicated.
    /// `pair` wrappers declare several tables tried in order.
    pub handlers: Vec<Vec<u32>>,
    /// Per-handler `pred:` filter parallel to `handlers` (`None` entry
    /// = that table is offered unfiltered). Predicates gate candidate
    /// rows of their handler during context-aware resolution; plain
    /// retrieval stays unfiltered and values stay raw.
    pub handler_predicates: Vec<Option<JgPredicate>>,
    /// Static sentinel members from wrapping `defenum`/`pair` nodes
    /// (e.g. `defid:0,defname:'auto'`, `map:{0:'none'}`). A declared
    /// static member wins over the live lookup for its value.
    pub fallback_variants: Vec<JgEnumVariant>,
}

impl JgDynamicOptionSource {
    /// Whether any referenced handler carries a `pred:` filter.
    pub fn has_predicates(&self) -> bool {
        self.handler_predicates.iter().any(Option::is_some)
    }
}

/// Where a field's allowed values come from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum JgOptionSource {
    /// No enumeration declared.
    #[default]
    None,
    /// Static members declared in the bundle.
    Static(JgEnumDefinition),
    /// Members read live from referenced handler(s).
    Dynamic(JgDynamicOptionSource),
    /// Runtime-computed source (`queryenum`/`offsetenum`/`slotenum`/
    /// `remapenum`) that cannot be resolved statically. The string
    /// preserves the declared handler/parameters for diagnosis.
    Unresolved(String),
}

impl JgOptionSource {
    /// Declared static members (including dynamic fallback sentinels).
    pub fn static_variants(&self) -> &[JgEnumVariant] {
        match self {
            JgOptionSource::Static(def) => &def.variants,
            JgOptionSource::Dynamic(source) => &source.fallback_variants,
            JgOptionSource::None | JgOptionSource::Unresolved(_) => &[],
        }
    }

    /// Whether this source references live handler(s).
    pub fn is_dynamic(&self) -> bool {
        matches!(self, JgOptionSource::Dynamic(_))
    }
}

/// A `nameval` display expression: either one field reference or a
/// `concat` of two sub-expressions (`{type:'concat',first:..,second:..,
/// sep:..}` — observed with nested concats, e.g. address:port labels).
/// Field references store API-normalized names and resolve against the
/// referenced row at lookup time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JgNamevalExpr {
    /// Single field reference (API name).
    Field(String),
    /// Two-part concatenation with declared separator.
    Concat {
        /// First sub-expression.
        first: Box<JgNamevalExpr>,
        /// Second sub-expression.
        second: Box<JgNamevalExpr>,
        /// Declared `sep:`.
        sep: String,
    },
    /// Malformed/unsupported declaration preserved as bounded raw text.
    Raw(String),
}

impl JgNamevalExpr {
    /// Evaluate against a formatted row. Any missing field makes the
    /// whole expression unresolved (`None`) — no invented label.
    pub fn eval(&self, row: &crate::session::RosAttributes) -> Option<String> {
        match self {
            JgNamevalExpr::Field(name) => row.get(name).cloned(),
            JgNamevalExpr::Concat { first, second, sep } => {
                Some(format!("{}{}{}", first.eval(row)?, sep, second.eval(row)?))
            }
            JgNamevalExpr::Raw(_) => None,
        }
    }
}

/// One QuickSet/singleton item window (`type:'item'` with its own
/// `path:[...]`), parsed separately from handler map entries but
/// sharing field/eval types. Items are read with get-singleton
/// (`0xFE000D`), never written by RustBox.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JgQuickSetItem {
    /// Handler address (`SYS_TO`).
    pub sys_to: Vec<u32>,
    /// Declared `name:` label, when present.
    pub name: Option<String>,
    /// Declared `title:` label, when present.
    pub title: Option<String>,
    /// Enclosing menu `group:` label, when present.
    pub group: Option<String>,
    /// Declared `autorefresh:<ms>`.
    pub autorefresh: Option<u32>,
    /// Field declarations inside the item window.
    pub fields: Vec<JgFieldDef>,
    /// Named conditions declared inside the item window.
    pub conditions: HashMap<String, JgCondition>,
    /// Nested item windows declared inside this item.
    pub children: Vec<JgQuickSetItem>,
    /// Plugin `unique` this item was decoded from (refresh-set).
    pub source: String,
}

/// One JG field definition extracted from a bundle declaration.
///
/// JG declares fields as `{name:'MTU',type:'opt',c:[{type:'number',
/// id:'u10064'}]}`: the `id` string's first letter is the wire ftype
/// (webfig `id2int`: b/u/q/a/s/m/r scalars, uppercase = arrays) and
/// the hex suffix is the full M2 key id — namespace in bits 16+, e.g.
/// `u10064` → key `0x00010064` (namespace 1, key 0x64), `r3e9` →
/// `0x000003E9` (namespace 0), `bfe0008` → `0x00FE0008`.
#[derive(Debug, Clone, PartialEq)]
pub struct JgFieldDef {
    /// Full M2 key id `(namespace << 16) | key`.
    pub key: u32,
    /// Canonical API name (lowercase, spaces → `-`).
    pub name: String,
    /// Wire ftype from the JG id prefix letter (0=bool, 1=u32, 2=u64,
    /// 3=addr6, 4=string, 5=message, 6=raw; +16 = array forms).
    /// `0xFF` when unknown (e.g. loaded from an RBJG1 cache).
    pub ftype: u8,
    /// JG UI-semantic type (`number`, `macaddr`, `enm`, `flag`, …).
    pub ui_type: String,
    /// Declared read-only (`ro:1`).
    pub read_only: bool,
    /// Enumeration source (static map, dynamic reference, or unresolved
    /// runtime-computed wrapper). Replaces the legacy index-label list;
    /// array-form labels are `Static` with `Number(index)` values.
    pub options: JgOptionSource,
    /// Declared `scale:N` (wire counts in 1/N-second or 1/N units for
    /// `interval`/`fixedpoint`/`dateandtime` fields). `1` when absent.
    pub scale: u32,
    /// Declared `postfix:'<unit>'` (`s`, `ms`, `mA`, `%`, `hex`, …).
    pub postfix: String,
    /// Declared `relative:1` (`dateandtime` on the router uptime clock
    /// instead of the epoch).
    pub relative: bool,
    /// Sibling key declared by `maskid:'…'` (netmask/prefix companion).
    pub mask_key: Option<u32>,
    /// Sibling key declared by `highid:'…'` (number-range high end).
    pub high_key: Option<u32>,
    /// Condition label declared by `on:'<cond>'`, when present.
    pub on: Option<String>,
    /// Declared default value (`def:N` numeric or `def:'...'` string),
    /// used as the operand fallback in condition evaluation.
    pub default_value: Option<JgValue>,
    /// Element definition for list/compound fields, captured from the
    /// unnamed `c:[{type:'enm',...}]` child when declared.
    pub element: Option<Box<JgFieldDef>>,
    /// Tuple part definitions when this field is a `tuple` (children
    /// also exist as their own record fields on the wire).
    pub parts: Vec<JgFieldDef>,
    /// Declared `sep:'...'` separator (tuple/nameval contexts).
    pub sep: Option<String>,
    /// Declared `range:1` on a multinetwork element (address range
    /// rather than prefix rendering).
    pub range: bool,
}

impl JgFieldDef {
    /// Wrap a bare `fullkey → name` pair (legacy/RBJG1 or static catalogs).
    pub fn named(key: u32, name: impl Into<String>) -> Self {
        Self {
            key,
            name: name.into(),
            ftype: 0xFF,
            ui_type: String::new(),
            read_only: false,
            options: JgOptionSource::None,
            scale: 1,
            postfix: String::new(),
            relative: false,
            mask_key: None,
            high_key: None,
            on: None,
            default_value: None,
            element: None,
            parts: Vec::new(),
            sep: None,
            range: false,
        }
    }

    /// Static variants surviving this field's `enumfilter`
    /// restrictions in `ctx` (members without a filter always survive;
    /// `Unknown` predicate state excludes the member — an undecidable
    /// choice is never silently offered).
    pub fn filtered_variants(&self, ctx: &JgEvalContext) -> Vec<JgEnumVariant> {
        let JgOptionSource::Static(def) = &self.options else {
            return self.options.static_variants().to_vec();
        };
        def.variants
            .iter()
            .filter(|variant| {
                def.filters.iter().all(|filter| {
                    let id_matches = match (&variant.value, filter.id) {
                        (JgEnumValue::Number(n), id) => *n == id || *n as i32 as i64 == id,
                        _ => false,
                    };
                    if !id_matches {
                        return true;
                    }
                    match &filter.pred {
                        None => true,
                        Some(pred) => eval_predicate(pred, None, ctx) == JgPredResult::True,
                    }
                })
            })
            .cloned()
            .collect()
    }

    /// Static label for a wire value under this field's declared options
    /// (static members and dynamic fallback sentinels), if any.
    pub fn enum_label_for(&self, value: &M2Value) -> Option<String> {
        self.options
            .static_variants()
            .iter()
            .find(|v| v.value.matches_wire(value))
            .map(|v| v.label.clone())
    }
}

/// One cached handler entry.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JgEntry {
    /// `SYS_TO` handler path.
    pub sys_to: Vec<u32>,
    /// Full field key id to schema definition.
    pub fields: HashMap<u32, JgFieldDef>,
    /// Attribute name to full field key id.
    pub reverse_fields: HashMap<String, u32>,
    /// Declared `nameval` label field (API name) for rows of this table
    /// when referenced by dynamic enums; `None` when undeclared.
    pub nameval: Option<String>,
    /// Declared `autorefresh:<ms>`; the window carries live/dynamic data.
    pub autorefresh: Option<u32>,
    /// Losing handler candidates for this path from label conflicts,
    /// in first-seen order. The winning `sys_to` stays canonical; these
    /// are preserved for diagnosis instead of being discarded.
    pub alternates: Vec<Vec<u32>>,
    /// Named conditions declared inside the winning window.
    pub conditions: HashMap<String, JgCondition>,
    /// Ancestor menu hierarchy of the winning registration.
    pub hierarchy: Vec<String>,
    /// Plugin `unique` the winning registration was decoded from.
    pub source: String,
    /// Non-string `nameval` expression (concat), when declared.
    pub nameval_expr: Option<JgNamevalExpr>,
    /// Subtype discriminator value (`typevalue:N`), when declared.
    pub type_value: Option<i64>,
    /// Subtype labels declared by inherit windows that merged into
    /// this entry (`typevalue` -> API label), in first-seen order.
    pub type_labels: Vec<(i64, String)>,
}

/// Cached Winbox schema catalog.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JgCatalog {
    entries: HashMap<String, JgEntry>,
    /// QuickSet/singleton item windows (`type:'item'`), deduplicated
    /// by `(sys_to, title/name)`; separate from handler entries.
    quickset: Vec<JgQuickSetItem>,
}

const JG_MAGIC: &[u8; 5] = b"RBJG1";
const JG2_MAGIC: &[u8; 5] = b"RBJG2";
const JG3_MAGIC: &[u8; 5] = b"RBJG3";
const JG4_MAGIC: &[u8; 5] = b"RBJG4";
const JG5_MAGIC: &[u8; 5] = b"RBJG5";
const JG6_MAGIC: &[u8; 5] = b"RBJG6";
const JG_MAX_ENTRIES: u32 = 4096;
const JG_MAX_VEC: u32 = 1024;
const JG_MAX_STRING: u32 = 1 << 20;

impl JgCatalog {
    /// Empty catalog.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register or replace one handler (legacy name-only fields).
    pub fn insert(
        &mut self,
        path: impl Into<String>,
        sys_to: Vec<u32>,
        fields: HashMap<u32, String>,
    ) {
        let defs = fields
            .into_iter()
            .map(|(key, name)| (key, JgFieldDef::named(key, name)))
            .collect();
        self.insert_entry(
            path,
            JgEntry {
                sys_to,
                fields: defs,
                reverse_fields: HashMap::new(),
                nameval: None,
                autorefresh: None,
                alternates: Vec::new(),
                conditions: HashMap::new(),
                hierarchy: Vec::new(),
                source: String::new(),
                nameval_expr: None,
                type_value: None,
                type_labels: Vec::new(),
            },
        );
    }

    /// Register or replace one handler with full schema definitions.
    /// The reverse map is built in key order (smallest key wins a
    /// duplicated name) so reloads are deterministic.
    pub fn insert_entry(&mut self, path: impl Into<String>, mut entry: JgEntry) {
        let mut ids: Vec<u32> = entry.fields.keys().copied().collect();
        ids.sort_unstable();
        entry.reverse_fields = HashMap::new();
        for id in ids {
            let name = entry.fields[&id].name.clone();
            entry.reverse_fields.entry(name).or_insert(id);
        }
        self.entries.insert(path.into(), entry);
    }

    /// Look up a handler.
    pub fn get(&self, path: &str) -> Option<&JgEntry> {
        self.entries.get(path)
    }

    /// Resolve an API path (with optional `/print` verb), preferring the
    /// plural list entry over singular menu entries.
    pub fn resolve(&self, api_path: &str) -> Option<&JgEntry> {
        self.resolve_all(api_path).into_iter().next()
    }

    /// Strict resolution for the domain layer: like [`Self::resolve`],
    /// but returns `None` (explicit ambiguity, never an arbitrary
    /// pick) when the two best candidates tie on the full ranking
    /// key while carrying different handlers. Same-handler aliases
    /// sharing a handler are not ambiguous.
    pub fn resolve_strict(&self, api_path: &str) -> Option<&JgEntry> {
        let ranked = self.resolve_ranked(api_path);
        let (first_path, first) = ranked.first()?;
        if let Some((second_path, second)) = ranked.get(1) {
            if second.sys_to != first.sys_to {
                let wanted = stem_path(api_path);
                let wanted_key = wanted.trim_end_matches('s');
                if Self::candidate_key(first_path, wanted_key)
                    == Self::candidate_key(second_path, wanted_key)
                {
                    return None;
                }
            }
        }
        Some(first)
    }

    /// Ranking key for flexible candidates (smaller is better):
    /// exact plural-normalized stem, suffix match, prefix match,
    /// plural list, then specificity. Suffix beats prefix beats
    /// segment-contained: catalog labels are left-truncated
    /// (`/bridge/port` for `/interface/bridge/port`), so a suffix
    /// candidate is more specific than a prefix candidate
    /// (`/interface/bridge`), and a longer suffix (`/bridge/port`)
    /// is more specific than a shorter one (`/port`).
    fn candidate_key(
        path: &str,
        wanted_key: &str,
    ) -> (bool, bool, bool, bool, std::cmp::Reverse<usize>) {
        let stem = stem_path(path);
        let stem_key = stem.trim_end_matches('s');
        let is_suffix = wanted_key.ends_with(stem_key);
        let is_prefix = wanted_key.starts_with(stem_key);
        // Specificity only counts for suffix/prefix candidates;
        // segment-contained candidates of any length stay tied.
        let specificity = if is_suffix || is_prefix {
            stem_key.len()
        } else {
            0
        };
        (
            stem_key != wanted_key,
            !is_suffix,
            !is_prefix,
            !path.trim_end_matches('/').ends_with('s'),
            std::cmp::Reverse(specificity),
        )
    }

    /// All matching handlers, best first.
    ///
    /// Exact stem matches come before substring matches, and a plural list
    /// entry (`/interfaces`) is preferred over a singular one.
    pub fn resolve_all(&self, api_path: &str) -> Vec<&JgEntry> {
        self.resolve_ranked(api_path)
            .into_iter()
            .map(|(_, entry)| entry)
            .collect()
    }

    fn resolve_ranked(&self, api_path: &str) -> Vec<(&String, &JgEntry)> {
        let wanted = stem_path(api_path);
        let wanted_segments: Vec<String> = api_path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .map(|segment| segment.trim_end_matches('s').to_ascii_lowercase())
            .collect();

        let mut matches: Vec<(&String, &JgEntry)> = self
            .entries
            .iter()
            .filter(|(path, _)| {
                let candidate = stem_path(path);
                if wanted == candidate
                    || wanted.starts_with(&format!("{candidate}/"))
                    || candidate.starts_with(&format!("{wanted}/"))
                {
                    return true;
                }
                path.rsplit('/')
                    .find(|segment| !segment.is_empty())
                    .map(|segment| segment.trim_end_matches('s').to_ascii_lowercase())
                    .is_some_and(|segment| wanted_segments.contains(&segment))
            })
            .collect();

        // Sort by plural-normalized stem equality so `/interfaces`
        // deterministically prefers the exact `/interface` entry over
        // segment matches like `/pim/interface`, regardless of
        // HashMap iteration order.
        let wanted_key = wanted.trim_end_matches('s');
        matches.sort_by(|a, b| {
            Self::candidate_key(a.0, wanted_key)
                .cmp(&Self::candidate_key(b.0, wanted_key))
                .then_with(|| a.0.cmp(b.0))
        });
        matches
    }

    /// Entry registered for an exact handler address. When several
    /// paths share one handler (aliases), the lexicographically first
    /// path wins so the result is iteration-order independent.
    pub fn by_handler(&self, sys_to: &[u32]) -> Option<&JgEntry> {
        self.paths()
            .into_iter()
            .find_map(|path| self.entries.get(&path).filter(|e| e.sys_to == sys_to))
    }

    /// All QuickSet item windows (parents before children, in merge order).
    pub fn quickset_items(&self) -> &[JgQuickSetItem] {
        &self.quickset
    }

    /// First QuickSet item registered for an exact handler address.
    pub fn item_by_handler(&self, sys_to: &[u32]) -> Option<&JgQuickSetItem> {
        self.quickset.iter().find(|item| item.sys_to == sys_to)
    }

    /// Subtype label for a `typevalue` discriminator (e.g. Ethernet
    /// windows carry `typevalue:1`): the catalog path's last segment
    /// of the entry declaring that value. Deterministic (sorted paths).
    pub fn subtype_label(&self, type_value: i64) -> Option<String> {
        if let Some(path) = self.paths().into_iter().find(|path| {
            self.entries.get(path).and_then(|entry| entry.type_value) == Some(type_value)
        }) {
            return Some(
                path.trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
                    .to_string(),
            );
        }
        for path in self.paths() {
            if let Some(entry) = self.entries.get(&path) {
                if let Some((_, label)) = entry
                    .type_labels
                    .iter()
                    .find(|(code, _)| *code == type_value)
                {
                    return Some(label.clone());
                }
            }
        }
        None
    }

    /// Exact-stem entry lookup (no flexible substring matching).
    pub fn get_exact(&self, path: &str) -> Option<&JgEntry> {
        self.entries.get(&stem_path(path))
    }

    /// QuickSet item whose label matches the last segment of a
    /// requested API path (`/system/clock` -> item titled `Clock`).
    pub fn item_for_path(&self, path: &str) -> Option<&JgQuickSetItem> {
        let wanted = path
            .trim_end_matches('/')
            .rsplit('/')
            .find(|s| !s.is_empty())?
            .trim_end_matches('s')
            .to_ascii_lowercase();
        self.quickset.iter().find(|item| {
            let label = item
                .title
                .as_deref()
                .or(item.name.as_deref())
                .unwrap_or_default();
            jg_label(label)
                .trim_start_matches('/')
                .trim_end_matches('s')
                == wanted
                || jg_api_name(label) == wanted
        })
    }

    /// Handler addresses present in the catalog.
    fn handler_set(&self) -> std::collections::HashSet<Vec<u32>> {
        self.entries.values().map(|e| e.sys_to.clone()).collect()
    }

    /// Dynamic references that cannot be resolved against this catalog:
    /// runtime-computed sources and handlers absent from the catalog.
    /// Sorted and deduplicated; provenance (source/hierarchy) preserved
    /// where the parsed entry carried it.
    pub fn unresolved_dynamic_sources(&self) -> Vec<String> {
        let handlers = self.handler_set();
        let mut out: Vec<String> = Vec::new();
        let mut paths: Vec<&String> = self.entries.keys().collect();
        paths.sort();
        for path in paths {
            let entry = &self.entries[path];
            let mut defs: Vec<&JgFieldDef> = entry.fields.values().collect();
            defs.sort_by_key(|d| (d.name.clone(), d.key));
            for def in defs {
                match &def.options {
                    JgOptionSource::Unresolved(reason) => {
                        out.push(format!(
                            "[unresolved-dynamic] {path}#{}: {reason}",
                            def.name
                        ));
                    }
                    JgOptionSource::Dynamic(source) => {
                        for handler in &source.handlers {
                            if !handlers.contains(handler) {
                                out.push(format!(
                                    "[unresolved-dynamic] {path}#{}: handler {handler:?} not in catalog",
                                    def.name
                                ));
                            }
                        }
                        if source.handlers.is_empty() {
                            out.push(format!(
                                "[unresolved-dynamic] {path}#{}: dynamic source without handler",
                                def.name
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Coverage counts over the merged catalog.
    pub fn coverage(&self) -> JgCoverageReport {
        fn count_pred(pred: &JgPredicate, forms: &mut std::collections::BTreeMap<String, usize>) {
            let kind = match pred {
                JgPredicate::Bool { .. } => "bool",
                JgPredicate::Number { .. } => "number",
                JgPredicate::Bitmap { .. } => "bitmap",
                JgPredicate::Str { .. } => "string",
                JgPredicate::Not(_) => "not",
                JgPredicate::Or(_) => "or",
                JgPredicate::Slot { .. } => "slot",
                JgPredicate::Unknown { kind, .. } => kind.as_str(),
            };
            *forms.entry(kind.to_string()).or_default() += 1;
            match pred {
                JgPredicate::Not(inner) | JgPredicate::Slot { pred: inner, .. } => {
                    count_pred(inner, forms)
                }
                JgPredicate::Or(alts) => {
                    for alt in alts {
                        count_pred(alt, forms);
                    }
                }
                _ => {}
            }
        }
        fn count_def_preds(
            def: &JgFieldDef,
            forms: &mut std::collections::BTreeMap<String, usize>,
        ) {
            match &def.options {
                JgOptionSource::Static(map) => {
                    for filter in &map.filters {
                        if let Some(pred) = &filter.pred {
                            count_pred(pred, forms);
                        }
                    }
                }
                JgOptionSource::Dynamic(source) => {
                    for pred in source.handler_predicates.iter().flatten() {
                        count_pred(pred, forms);
                    }
                }
                _ => {}
            }
            if let Some(element) = &def.element {
                count_def_preds(element, forms);
            }
        }
        let mut report = JgCoverageReport {
            handlers: self.entries.len(),
            quickset_items: self.quickset.len(),
            ..Default::default()
        };
        for entry in self.entries.values() {
            if !entry.fields.is_empty() {
                report.schemas += 1;
            }
            report.fields += entry.fields.len();
            report.conditions += entry.conditions.len();
            for condition in entry.conditions.values() {
                for clause in &condition.clauses {
                    if let Some(pred) = &clause.pred {
                        count_pred(pred, &mut report.predicate_forms);
                    }
                }
            }
            for def in entry.fields.values() {
                match &def.options {
                    JgOptionSource::Static(_) => report.static_enums += 1,
                    JgOptionSource::Dynamic(_) => report.dynamic_enums += 1,
                    JgOptionSource::Unresolved(_) => report.unresolved_dynamic += 1,
                    JgOptionSource::None => {}
                }
                if def.element.is_some()
                    || !def.parts.is_empty()
                    || matches!(
                        def.ui_type.as_str(),
                        "tuple"
                            | "multinumber"
                            | "multibignumber"
                            | "multinetwork"
                            | "multinetwork6"
                            | "multimacnetwork"
                            | "multi"
                            | "multistring"
                            | "multiipaddr"
                            | "multiip6addr"
                            | "multinumberrange"
                            | "numberrangelist"
                            | "multituple"
                    )
                {
                    report.compound_fields += 1;
                }
                count_def_preds(def, &mut report.predicate_forms);
                if !def.ui_type.is_empty() {
                    *report
                        .semantic_types
                        .entry(def.ui_type.clone())
                        .or_default() += 1;
                }
            }
        }
        for item in &self.quickset {
            report.conditions += item.conditions.len();
            for field in &item.fields {
                count_def_preds(field, &mut report.predicate_forms);
            }
            for condition in item.conditions.values() {
                for clause in &condition.clauses {
                    if let Some(pred) = &clause.pred {
                        count_pred(pred, &mut report.predicate_forms);
                    }
                }
            }
        }
        report.unresolved_dynamic += self
            .unresolved_dynamic_sources()
            .iter()
            .filter(|line| line.contains("not in catalog"))
            .count();
        report
    }

    /// All cached menu paths, sorted.
    pub fn paths(&self) -> Vec<String> {
        let mut paths: Vec<String> = self.entries.keys().cloned().collect();
        paths.sort();
        paths
    }

    /// Number of cached handlers.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when nothing is cached.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Encode as `RBJG6` (RBJG5 plus entry subtype labels).
    /// `RBJG1`-`RBJG5` caches still decode.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(JG6_MAGIC);
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());

        let mut paths: Vec<&String> = self.entries.keys().collect();
        paths.sort();
        for path in paths {
            let entry = &self.entries[path];
            write_string(&mut out, path);
            write_handler(&mut out, &entry.sys_to);
            write_opt_string(&mut out, entry.nameval.as_deref());
            write_opt_u32(&mut out, entry.autorefresh);
            out.extend_from_slice(&(entry.alternates.len() as u32).to_le_bytes());
            for alt in &entry.alternates {
                write_handler(&mut out, alt);
            }
            write_condition_map(&mut out, &entry.conditions);
            write_string_vec(&mut out, &entry.hierarchy);
            write_string(&mut out, &entry.source);
            write_nameval_expr(&mut out, entry.nameval_expr.as_ref());
            match entry.type_value {
                Some(value) => {
                    out.push(1);
                    out.extend_from_slice(&value.to_le_bytes());
                }
                None => out.push(0),
            }
            out.extend_from_slice(&(entry.type_labels.len() as u32).to_le_bytes());
            for (code, label) in &entry.type_labels {
                out.extend_from_slice(&code.to_le_bytes());
                write_string(&mut out, label);
            }
            out.extend_from_slice(&(entry.fields.len() as u32).to_le_bytes());
            let mut fields: Vec<&JgFieldDef> = entry.fields.values().collect();
            fields.sort_by_key(|def| def.key);
            for def in fields {
                write_field(&mut out, def, 0);
            }
        }
        out.extend_from_slice(&(self.quickset.len() as u32).to_le_bytes());
        for item in &self.quickset {
            write_item(&mut out, item, 0);
        }
        out
    }

    /// Decode `RBJG1` through `RBJG6`, rejecting truncation and
    /// oversized counts. RBJG2 index-label lists become array-form
    /// static variants (`Number(index)`); RBJG1 fields are name-only.
    pub fn decode(data: &[u8]) -> Result<Self, JgError> {
        let mut reader = Reader::new(data);
        let magic = reader.take(5)?;
        let version = if magic == JG6_MAGIC {
            6
        } else if magic == JG5_MAGIC {
            5
        } else if magic == JG4_MAGIC {
            4
        } else if magic == JG3_MAGIC {
            3
        } else if magic == JG2_MAGIC {
            2
        } else if magic == JG_MAGIC {
            1
        } else {
            return Err(JgError::BadMagic);
        };
        let count = reader.u32()?;
        if count > JG_MAX_ENTRIES {
            return Err(JgError::TooLarge);
        }

        let mut catalog = Self::new();
        for _ in 0..count {
            let path = reader.string()?;
            let sys_to = read_handler(&mut reader)?;
            let (mut nameval, mut autorefresh, mut alternates) = (None, None, Vec::new());
            let (mut conditions, mut hierarchy, mut source, mut nameval_expr) =
                (HashMap::new(), Vec::new(), String::new(), None);
            if version >= 3 {
                nameval = read_opt_string(&mut reader)?;
                autorefresh = read_opt_u32(&mut reader)?;
                let alt_count = reader.u32()?;
                if alt_count > JG_MAX_VEC {
                    return Err(JgError::TooLarge);
                }
                for _ in 0..alt_count {
                    alternates.push(read_handler(&mut reader)?);
                }
            }
            if version >= 4 {
                conditions = read_condition_map(&mut reader)?;
                hierarchy = read_string_vec(&mut reader)?;
                source = reader.string()?;
                nameval_expr = read_nameval_expr(&mut reader)?;
            }
            let mut type_value = None;
            if version >= 5 && reader.take(1)?[0] != 0 {
                type_value = Some(read_i64(&mut reader)?);
            }
            let mut type_labels = Vec::new();
            if version == 6 {
                let label_count = reader.u32()?;
                if label_count > JG_MAX_VEC {
                    return Err(JgError::TooLarge);
                }
                for _ in 0..label_count {
                    let code = read_i64(&mut reader)?;
                    let label = reader.string()?;
                    type_labels.push((code, label));
                }
            }
            let field_count = reader.u32()?;
            if field_count > JG_MAX_VEC {
                return Err(JgError::TooLarge);
            }
            let mut fields: HashMap<u32, JgFieldDef> = HashMap::new();
            for _ in 0..field_count {
                let def = read_field_def(&mut reader, version, 0)?;
                fields.insert(def.key, def);
            }
            catalog.insert_entry(
                path,
                JgEntry {
                    sys_to,
                    fields,
                    reverse_fields: HashMap::new(),
                    nameval,
                    autorefresh,
                    alternates,
                    conditions,
                    hierarchy,
                    source,
                    nameval_expr,
                    type_value,
                    type_labels,
                },
            );
        }
        if version >= 4 {
            let item_count = reader.u32()?;
            if item_count > JG_MAX_ENTRIES {
                return Err(JgError::TooLarge);
            }
            for _ in 0..item_count {
                catalog.quickset.push(read_item(&mut reader, 0)?);
            }
        }

        Ok(catalog)
    }
}

/// Strip a trailing verb (`/print`, `/add`, ...) and normalize case.
/// Parse the mproxy plugin list: JSON-ish `{ crc: ..., size: ..., name: "x.jg", unique: "x-hash.jg", version: "7.20.8" }` records.
///
/// The wire value may be hex-encoded (`raw:7B20...`); decode that first.
pub fn parse_jg_plugin_list(raw: &[u8]) -> Vec<JgPlugin> {
    let mut text = match String::from_utf8_lossy(raw) {
        Cow::Borrowed(s) if s.starts_with("raw:") => hex_decode(&s[4..])
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default(),
        other => other.into_owned(),
    };
    // A leading `true` is the boolean reply flag echoed before the payload.
    if let Some(rest) = text.strip_prefix("true") {
        text = rest.to_string();
    }
    let mut plugins = Vec::new();
    // Records are `{ ... },` separated; also tolerate bare `{ ... }` blocks.
    let mut rest = text.as_str();
    while let Some(start) = rest.find('{') {
        let Some(end) = rest[start..].find('}') else {
            break;
        };
        let record = &rest[start..start + end + 1];
        if let Some(name) = extract_json_field(record, "name") {
            // Prefer the version-stamped unique filename; fall back to name.
            let unique = extract_json_field(record, "unique").unwrap_or_else(|| name.clone());
            if !unique.is_empty() {
                plugins.push(JgPlugin { name, unique });
            }
        }
        rest = &rest[start + end + 1..];
    }
    plugins
}

/// Extract `"key": "value"` from a small JSON-ish record, tolerating
/// optional spacing around the colon.
fn extract_json_field(record: &str, key: &str) -> Option<String> {
    // Find the key without requiring quotes, then scan forward for the value.
    let key_pos = record.find(key)?;
    let rest = &record[key_pos + key.len()..];
    let colon = rest.find(':')?;
    let rest = rest[colon + 1..].trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// Decode a hex string into bytes.
fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    let hex = hex.trim();
    if hex.len() % 2 != 0 {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

/// Decode one JG bundle (gzip or zlib) into catalog entries.
///
/// Returns `(path, entry)` pairs. Truncated compression streams fail.
pub fn decode_jg_bundle(raw: &[u8]) -> Result<Vec<JgParsedEntry>, String> {
    Ok(decode_jg_bundle_full(raw)?.0)
}

/// Full bundle decode: handler map entries plus QuickSet item windows.
pub fn decode_jg_bundle_full(
    raw: &[u8],
) -> Result<(Vec<JgParsedEntry>, Vec<JgQuickSetItem>), String> {
    if raw.len() > MPROXY_MAX_BUNDLE {
        return Err(String::from("bundle exceeds size limit"));
    }
    let decoded = decode_compressed(raw)?;
    parse_jg_entries(&decoded)
}

fn decode_compressed(raw: &[u8]) -> Result<Vec<u8>, String> {
    // A leading `true` is the boolean reply flag echoed before the payload.
    let raw = raw.strip_prefix(b"true").unwrap_or(raw);
    if raw.starts_with(&[0x1F, 0x8B]) {
        use std::io::Read;
        let mut decoder = GzDecoder::new(raw);
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|err| format!("gzip decode failed: {err}"))?;
        Ok(out)
    } else if raw.len() >= 2 && raw[0] == 0x78 {
        use std::io::Read;
        let mut decoder = ZlibDecoder::new(raw);
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|err| format!("zlib decode failed: {err}"))?;
        Ok(out)
    } else {
        Ok(raw.to_vec())
    }
}

/// Parse Winbox `.jg` JS object-literal bundles into catalog entries.
///
/// A bundle is a JS array of menu objects. Each `type:'map'` node may
/// carry its own `path:[a,b]` handler address; entries are keyed by the
/// node's `name:` (falling back to `title:`), normalized to an API-like
/// path (`WiFi Configuration` becomes `/wifi/configuration`). Objects
/// whose `path:` belongs to a nested value (`type:'dynamic'` enums,
/// `doit`/`query` nodes) are not list handlers and are skipped. Maps
/// inheriting a definition (`inherit:'iface'`) carry no own `path:` in
/// the inheriting bundle; their handler is registered by the bundle
/// that defines the `type:'map'` node with an explicit path.
/// Assemble a field's option source from gathered `values:` evidence
/// (shared by real fields and unnamed element children).
fn build_jg_option_source(
    variants: &[JgEnumVariant],
    defenum_variant: Option<&JgEnumVariant>,
    handlers: &[Vec<u32>],
    preds: &[Option<JgPredicate>],
    query: bool,
    filters: &[JgEnumFilter],
) -> JgOptionSource {
    let mut all_variants = variants.to_vec();
    if let Some(sentinel) = defenum_variant {
        if !all_variants.iter().any(|v| v.value == sentinel.value) {
            all_variants.insert(0, sentinel.clone());
        }
    }
    if query {
        JgOptionSource::Unresolved(format!(
            "runtime-computed enum (queryenum family) handlers={handlers:?}"
        ))
    } else if !handlers.is_empty() {
        let mut handler_predicates: Vec<Option<JgPredicate>> =
            handlers.iter().map(|_| None).collect();
        for (idx, (handler, pred)) in handlers.iter().zip(preds.iter()).enumerate() {
            let _ = handler;
            if idx < handler_predicates.len() && handler_predicates[idx].is_none() {
                handler_predicates[idx] = pred.clone();
            }
        }
        JgOptionSource::Dynamic(JgDynamicOptionSource {
            handlers: handlers.to_vec(),
            handler_predicates,
            fallback_variants: all_variants,
        })
    } else if !all_variants.is_empty() {
        JgOptionSource::Static(JgEnumDefinition {
            variants: all_variants,
            filters: filters.to_vec(),
        })
    } else {
        JgOptionSource::None
    }
}

fn parse_jg_entries(data: &[u8]) -> Result<(Vec<JgParsedEntry>, Vec<JgQuickSetItem>), String> {
    let text = String::from_utf8_lossy(data);
    let chars: Vec<char> = text.chars().collect();

    #[derive(Default)]
    struct Frame {
        start: usize,
        name: Option<String>,
        title: Option<String>,
        typ: Option<String>,
        generic: Option<String>,
        inherit: Option<String>,
        id: Option<String>,
        ro: bool,
        relative: bool,
        scale: Option<u32>,
        postfix: Option<String>,
        mask_id: Option<String>,
        high_id: Option<String>,
        nameval: Option<String>,
        nameval_expr: Option<JgNamevalExpr>,
        autorefresh: Option<u32>,
        refreshfilter: Option<u32>,
        typeon: Option<String>,
        defenum_id: Option<i64>,
        defenum_name: Option<String>,
        on_label: Option<String>,
        oron: Option<String>,
        typevalue: Option<i64>,
        group: Option<String>,
        sep: Option<String>,
        range_flag: bool,
        def_value_num: Option<i64>,
        def_value_str: Option<String>,
        // Predicate-node capture.
        slot: Option<String>,
        str_value: Option<String>,
        num_value: Option<i64>,
        pred_mask: Option<i64>,
        pred_numbers: Vec<i64>,
        child_preds: Vec<JgPredicate>,
        filter_id: Option<i64>,
        enum_filters: Vec<JgEnumFilter>,
        cond_clauses: Vec<JgConditionClause>,
        conditions_accum: HashMap<String, JgCondition>,
        // Concat nameval capture.
        concat_first: Option<JgNamevalExpr>,
        concat_second: Option<JgNamevalExpr>,
        // Option metadata gathered from this node's `values:` subtree,
        // propagated to the enclosing field node on close.
        enum_variants: Vec<JgEnumVariant>,
        dynamic_handlers: Vec<Vec<u32>>,
        dynamic_preds: Vec<Option<JgPredicate>>,
        dynamic_query: bool,
        defenum_variant: Option<JgEnumVariant>,
        fields_accum: Vec<JgFieldDef>,
        element_accum: Vec<JgFieldDef>,
        items_accum: Vec<JgQuickSetItem>,
        path: Option<Vec<u32>>,
        pending_key: Option<String>,
    }
    enum Container {
        Obj(Box<Frame>),
        Arr,
    }

    let mut entries: Vec<JgParsedEntry> = Vec::new();
    let mut root_items: Vec<JgQuickSetItem> = Vec::new();
    let mut stack: Vec<Container> = Vec::new();
    let mut i = 0usize;
    let len = chars.len();

    // Skip whitespace.
    macro_rules! skip_ws {
        () => {
            while i < len && chars[i].is_whitespace() {
                i += 1;
            }
        };
    }

    while i < len {
        match chars[i] {
            '{' => {
                // Object-form static map: `map:{<key>:'<label>',...}`.
                // Parse the pairs inline (keys are values, not indexes);
                // do not push a frame. Observed in 7.20.8 bundles: all
                // keys unsigned decimals, some above i32::MAX.
                let is_object_map = matches!(stack.last_mut(), Some(Container::Obj(frame)) if frame.pending_key.as_deref() == Some("map"));
                if is_object_map {
                    i += 1; // consume '{'
                    let mut variants: Vec<JgEnumVariant> = Vec::new();
                    loop {
                        skip_ws!();
                        while i < len && (chars[i] == ',' || chars[i].is_whitespace()) {
                            i += 1;
                        }
                        if i >= len {
                            break;
                        }
                        if chars[i] == '}' {
                            i += 1;
                            break;
                        }
                        // Key: quoted string or signed decimal.
                        let key_value: Option<JgEnumValue> = if chars[i] == '"' || chars[i] == '\''
                        {
                            let quote = chars[i];
                            i += 1;
                            let mut text = String::new();
                            while i < len {
                                let ch = chars[i];
                                if ch == '\\' && i + 1 < len {
                                    text.push(chars[i + 1]);
                                    i += 2;
                                    continue;
                                }
                                if ch == quote {
                                    break;
                                }
                                text.push(ch);
                                i += 1;
                            }
                            i += 1;
                            Some(JgEnumValue::Text(text))
                        } else {
                            let start = i;
                            if chars[i] == '-' {
                                i += 1;
                            }
                            while i < len && chars[i].is_ascii_digit() {
                                i += 1;
                            }
                            if i == start || (i == start + 1 && chars[start] == '-') {
                                None
                            } else {
                                let text: String = chars[start..i].iter().collect();
                                text.parse::<i64>().ok().map(JgEnumValue::Number)
                            }
                        };
                        skip_ws!();
                        if i < len && chars[i] == ':' {
                            i += 1;
                        }
                        skip_ws!();
                        // Value: quoted label (the observed form). Other
                        // values are skipped token-wise, pair dropped.
                        let mut label: Option<String> = None;
                        if i < len && (chars[i] == '"' || chars[i] == '\'') {
                            let quote = chars[i];
                            i += 1;
                            let mut text = String::new();
                            while i < len {
                                let ch = chars[i];
                                if ch == '\\' && i + 1 < len {
                                    text.push(chars[i + 1]);
                                    i += 2;
                                    continue;
                                }
                                if ch == quote {
                                    break;
                                }
                                text.push(ch);
                                i += 1;
                            }
                            i += 1;
                            label = Some(text);
                        } else {
                            while i < len && chars[i] != ',' && chars[i] != '}' {
                                i += 1;
                            }
                        }
                        if let (Some(value), Some(label)) = (key_value, label) {
                            variants.push(JgEnumVariant { value, label });
                        }
                    }
                    if let Some(Container::Obj(frame)) = stack.last_mut() {
                        frame.enum_variants = variants;
                        frame.pending_key = None;
                    }
                    continue;
                }
                // (`pred:` children attach on close — see '}' arm.)
                let mut frame = Box::<Frame>::default();
                frame.start = i;
                stack.push(Container::Obj(frame));
                i += 1;
            }
            '}' => {
                if let Some(Container::Obj(mut frame)) = stack.pop() {
                    // Parent context (pending key / type) before mutation.
                    let (parent_pending, parent_typ) = stack
                        .iter()
                        .rev()
                        .find_map(|c| match c {
                            Container::Obj(p) => Some((p.pending_key.clone(), p.typ.clone())),
                            Container::Arr => None,
                        })
                        .unwrap_or_default();
                    let raw_snippet: String = chars
                        .iter()
                        .skip(frame.start)
                        .take(i.saturating_sub(frame.start) + 1)
                        .take(512)
                        .collect();
                    // Predicate nodes: recognized kinds build a typed
                    // predicate; any object closing as a `pred:` value
                    // whose kind is unrecognized is preserved as Unknown.
                    let pred_kind = frame.typ.clone();
                    let is_known_pred = matches!(
                        pred_kind.as_deref(),
                        Some("bool" | "number" | "bitmap" | "string" | "not" | "or" | "slot")
                    );
                    let built_pred: Option<JgPredicate> = if is_known_pred {
                        let first_child = frame.child_preds.first().cloned();
                        Some(match pred_kind.as_deref() {
                            Some("bool") => JgPredicate::Bool {
                                value: frame.num_value.map(|v| v != 0),
                            },
                            Some("number") => JgPredicate::Number {
                                values: frame.pred_numbers.clone(),
                            },
                            Some("bitmap") => JgPredicate::Bitmap {
                                mask: frame.pred_mask.unwrap_or(0),
                                value: frame.num_value.unwrap_or(0),
                            },
                            Some("string") => JgPredicate::Str {
                                value: frame.str_value.clone().unwrap_or_default(),
                            },
                            Some("not") => match first_child {
                                Some(inner) => JgPredicate::Not(Box::new(inner)),
                                None => JgPredicate::Unknown {
                                    kind: String::from("not"),
                                    raw: raw_snippet.clone(),
                                },
                            },
                            Some("or") => JgPredicate::Or(frame.child_preds.clone()),
                            Some("slot") => match first_child {
                                Some(inner) => JgPredicate::Slot {
                                    slot: frame.slot.clone().unwrap_or_default(),
                                    pred: Box::new(inner),
                                },
                                None => JgPredicate::Unknown {
                                    kind: String::from("slot"),
                                    raw: raw_snippet.clone(),
                                },
                            },
                            _ => unreachable!(),
                        })
                    } else if parent_pending.as_deref() == Some("pred") {
                        Some(JgPredicate::Unknown {
                            kind: pred_kind.clone().unwrap_or_default(),
                            raw: raw_snippet.clone(),
                        })
                    } else {
                        None
                    };
                    if let Some(pred) = &built_pred {
                        if let Some(Container::Obj(parent)) = stack
                            .iter_mut()
                            .rev()
                            .find(|c| matches!(c, Container::Obj(_)))
                        {
                            parent.child_preds.push(pred.clone());
                        }
                    }
                    // enumfilter member: `{id:N, pred:{...}}` under an
                    // enumfilter frame.
                    if parent_typ.as_deref() == Some("enumfilter") {
                        if let Some(filter_id) = frame.filter_id {
                            if let Some(Container::Obj(parent)) = stack
                                .iter_mut()
                                .rev()
                                .find(|c| matches!(c, Container::Obj(_)))
                            {
                                parent.enum_filters.push(JgEnumFilter {
                                    id: filter_id,
                                    pred: frame.child_preds.first().cloned(),
                                });
                            }
                        }
                    }
                    // Condition clause under a `cond` frame.
                    if parent_typ.as_deref() == Some("cond")
                        && (frame.on_label.is_some() || !frame.child_preds.is_empty())
                    {
                        if let Some(Container::Obj(parent)) = stack
                            .iter_mut()
                            .rev()
                            .find(|c| matches!(c, Container::Obj(_)))
                        {
                            parent.cond_clauses.push(JgConditionClause {
                                on: frame.on_label.clone(),
                                pred: frame.child_preds.first().cloned(),
                            });
                        }
                    }
                    // `cond` node itself: register in this frame's
                    // accumulated conditions.
                    if frame.typ.as_deref() == Some("cond") {
                        let cond_name = frame
                            .name
                            .clone()
                            .filter(|n| !n.is_empty())
                            .or_else(|| frame.title.clone());
                        if let Some(cond_name) = cond_name {
                            frame.conditions_accum.entry(cond_name).or_insert_with(|| {
                                JgCondition {
                                    oron: frame.oron.clone(),
                                    clauses: frame.cond_clauses.clone(),
                                }
                            });
                        }
                    }
                    // Concat expression pieces.
                    if frame.typ.as_deref() == Some("concat") {
                        let expr = match (&frame.concat_first, &frame.concat_second) {
                            (Some(first), Some(second)) => JgNamevalExpr::Concat {
                                first: Box::new(first.clone()),
                                second: Box::new(second.clone()),
                                sep: frame.sep.clone().unwrap_or_else(|| String::from(",")),
                            },
                            _ => JgNamevalExpr::Raw(raw_snippet.clone()),
                        };
                        if let Some(Container::Obj(parent)) = stack
                            .iter_mut()
                            .rev()
                            .find(|c| matches!(c, Container::Obj(_)))
                        {
                            match parent_pending.as_deref() {
                                Some("nameval") => parent.nameval_expr = Some(expr),
                                Some("first") => parent.concat_first = Some(expr),
                                Some("second") => parent.concat_second = Some(expr),
                                _ => {}
                            }
                        }
                    }
                    // Gather this node's own option-source evidence:
                    // `dynamic` nodes contribute their `path:` handler
                    // with their `pred:` (if any), `queryenum`-family
                    // nodes mark a runtime source, `defenum` contributes
                    // one sentinel member.
                    if frame.typ.as_deref() == Some("dynamic") {
                        if let Some(handler) = &frame.path {
                            if !handler.is_empty() {
                                frame.dynamic_handlers.push(handler.clone());
                                frame.dynamic_preds.push(frame.child_preds.first().cloned());
                            }
                        }
                    }
                    if matches!(
                        frame.typ.as_deref(),
                        Some("queryenum" | "offsetenum" | "slotenum" | "remapenum")
                    ) {
                        frame.dynamic_query = true;
                        if let Some(handler) = &frame.path {
                            if !handler.is_empty() && !frame.dynamic_handlers.contains(handler) {
                                frame.dynamic_handlers.push(handler.clone());
                                frame.dynamic_preds.push(None);
                            }
                        }
                    }
                    if frame.typ.as_deref() == Some("defenum") {
                        if let (Some(id), Some(name)) = (frame.defenum_id, &frame.defenum_name) {
                            frame.defenum_variant = Some(JgEnumVariant {
                                value: JgEnumValue::Number(id),
                                label: name.clone(),
                            });
                        }
                    }
                    // Unnamed element child (`c:[{type:'enm',...}]` of a
                    // list/tuple field): capture as a pseudo definition.
                    let pseudo_element: Option<JgFieldDef> = if frame.id.is_none() {
                        let typ = frame.typ.clone().unwrap_or_default();
                        let options = build_jg_option_source(
                            &frame.enum_variants,
                            frame.defenum_variant.as_ref(),
                            &frame.dynamic_handlers,
                            &frame.dynamic_preds,
                            frame.dynamic_query,
                            &frame.enum_filters,
                        );
                        let scalarish = matches!(
                            typ.as_str(),
                            "enm"
                                | "number"
                                | "integer"
                                | "fixedpoint"
                                | "interval"
                                | "string"
                                | "secret"
                                | "ipaddr"
                                | "ip6addr"
                                | "macaddr"
                                | "network"
                                | "network6"
                                | "bignumber"
                                | "bigbytes"
                                | "bigbitrate"
                                | "bigdecimal"
                                | "bytes"
                                | "bool"
                                | "flag"
                                | "dateandtime"
                                | "age"
                                | "decimal"
                                | "kbytes"
                                | "timezone"
                                | "clocktime"
                                | "clockdate"
                                | "netmask"
                                | "tuple"
                                | "addr"
                                | "union"
                        );
                        if scalarish || options != JgOptionSource::None {
                            Some(JgFieldDef {
                                key: u32::MAX,
                                name: String::new(),
                                ftype: 0xFF,
                                ui_type: typ,
                                read_only: frame.ro,
                                options,
                                scale: frame.scale.unwrap_or(1),
                                postfix: frame.postfix.clone().unwrap_or_default(),
                                relative: frame.relative,
                                mask_key: frame
                                    .mask_id
                                    .as_deref()
                                    .and_then(|r| decode_jg_id(r).map(|(k, _)| k)),
                                high_key: frame
                                    .high_id
                                    .as_deref()
                                    .and_then(|r| decode_jg_id(r).map(|(k, _)| k)),
                                on: frame.on_label.clone(),
                                default_value: frame.def_value_num.map(|n| {
                                    if n >= 0 && n <= i64::from(u32::MAX) {
                                        JgValue::U32(n as u32)
                                    } else {
                                        JgValue::U64(n as u64)
                                    }
                                }),
                                element: None,
                                parts: if frame.typ.as_deref() == Some("tuple") {
                                    frame.fields_accum.clone()
                                } else {
                                    Vec::new()
                                },
                                sep: frame.sep.clone(),
                                range: frame.range_flag,
                            })
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    // QuickSet item window.
                    let own_item: Option<JgQuickSetItem> = if frame.typ.as_deref() == Some("item") {
                        frame.path.as_ref().map(|sys_to| {
                            let mut seen = std::collections::HashSet::new();
                            let fields: Vec<JgFieldDef> = frame
                                .fields_accum
                                .iter()
                                .filter(|d| seen.insert(d.key))
                                .cloned()
                                .collect();
                            let group = stack.iter().rev().find_map(|c| match c {
                                Container::Obj(a) => a.group.clone(),
                                Container::Arr => None,
                            });
                            JgQuickSetItem {
                                sys_to: sys_to.clone(),
                                name: frame.name.clone(),
                                title: frame.title.clone(),
                                group,
                                autorefresh: frame.autorefresh,
                                fields,
                                conditions: frame.conditions_accum.clone(),
                                children: frame.items_accum.clone(),
                                source: String::new(),
                            }
                        })
                    } else {
                        None
                    };
                    // Option metadata captured on a values/wrapper object
                    // belongs to the enclosing field node. Field nodes
                    // themselves consume it below, so propagation into
                    // ancestors happens only for non-field frames.
                    let is_field_node = frame.id.is_some();
                    if !is_field_node {
                        if let Some(Container::Obj(parent)) = stack
                            .iter_mut()
                            .rev()
                            .find(|c| matches!(c, Container::Obj(_)))
                        {
                            parent
                                .enum_variants
                                .extend(frame.enum_variants.iter().cloned());
                            for (handler, pred) in frame
                                .dynamic_handlers
                                .iter()
                                .zip(frame.dynamic_preds.iter())
                            {
                                let pair_exists = parent
                                    .dynamic_handlers
                                    .iter()
                                    .zip(parent.dynamic_preds.iter())
                                    .any(|(h, p)| h == handler && p == pred);
                                if !pair_exists {
                                    parent.dynamic_handlers.push(handler.clone());
                                    parent.dynamic_preds.push(pred.clone());
                                }
                            }
                            parent
                                .enum_filters
                                .extend(frame.enum_filters.iter().cloned());
                            parent.dynamic_query |= frame.dynamic_query;
                            if parent.defenum_variant.is_none() {
                                parent.defenum_variant = frame.defenum_variant.clone();
                            }
                            if let Some(pseudo) = &pseudo_element {
                                parent.element_accum.push(pseudo.clone());
                            }
                            if frame.typ.as_deref() != Some("item") {
                                parent.items_accum.extend(frame.items_accum.iter().cloned());
                            }
                            if let Some(item) = &own_item {
                                parent.items_accum.push(item.clone());
                            }
                        } else {
                            root_items.extend(frame.items_accum.iter().cloned());
                            if let Some(item) = &own_item {
                                root_items.push(item.clone());
                            }
                        }
                    } else if let Some(item) = &own_item {
                        root_items.push(item.clone());
                    }
                    // A field declaration: build its definition now that
                    // ancestors are visible for name resolution.
                    let own_def = frame.id.as_deref().and_then(|id_str| {
                        let (full_key, ftype) = decode_jg_id(id_str)?;
                        let label = frame
                            .title
                            .clone()
                            .filter(|t| !t.is_empty())
                            .filter(|t| frame.name.as_deref() != Some(t.as_str()))
                            .or_else(|| frame.name.clone())
                            .or_else(|| {
                                stack.iter().rev().find_map(|c| match c {
                                    Container::Obj(ancestor) => ancestor
                                        .title
                                        .clone()
                                        .filter(|t| !t.is_empty())
                                        .or_else(|| ancestor.name.clone()),
                                    Container::Arr => None,
                                })
                            })?;
                        let api_name = jg_api_name(&label);
                        if api_name.is_empty() {
                            return None;
                        }
                        // Unified option source via the shared builder;
                        // list fields inherit the element's source when
                        // they declare none of their own.
                        let element = frame.element_accum.first().cloned().map(Box::new);
                        let mut options = build_jg_option_source(
                            &frame.enum_variants,
                            frame.defenum_variant.as_ref(),
                            &frame.dynamic_handlers,
                            &frame.dynamic_preds,
                            frame.dynamic_query,
                            &frame.enum_filters,
                        );
                        if options == JgOptionSource::None {
                            if let Some(element) = &element {
                                options = element.options.clone();
                            }
                        }
                        let parts = if frame.typ.as_deref() == Some("tuple") {
                            let mut seen = std::collections::HashSet::new();
                            frame
                                .fields_accum
                                .iter()
                                .filter(|d| seen.insert(d.key))
                                .cloned()
                                .collect()
                        } else {
                            Vec::new()
                        };
                        Some(JgFieldDef {
                            key: full_key,
                            name: api_name,
                            ftype,
                            ui_type: frame.typ.clone().unwrap_or_default(),
                            read_only: frame.ro,
                            options,
                            scale: frame.scale.unwrap_or(1),
                            postfix: frame.postfix.clone().unwrap_or_default(),
                            relative: frame.relative,
                            mask_key: frame
                                .mask_id
                                .as_deref()
                                .and_then(|raw| decode_jg_id(raw).map(|(key, _)| key)),
                            high_key: frame
                                .high_id
                                .as_deref()
                                .and_then(|raw| decode_jg_id(raw).map(|(key, _)| key)),
                            on: frame.on_label.clone(),
                            default_value: frame
                                .def_value_num
                                .map(|n| {
                                    if n >= 0 && n <= i64::from(u32::MAX) {
                                        JgValue::U32(n as u32)
                                    } else {
                                        JgValue::U64(n as u64)
                                    }
                                })
                                .or_else(|| frame.def_value_str.clone().map(JgValue::Str)),
                            element,
                            parts,
                            sep: frame.sep.clone(),
                            range: frame.range_flag,
                        })
                    });
                    if frame.typ.as_deref() == Some("map")
                        && (frame.path.is_some() || frame.inherit.is_some())
                    {
                        let sys_to = frame.path.clone().unwrap_or_default();
                        let entry_title = frame.title.clone();
                        let label_src = frame
                            .name
                            .filter(|name| !name.is_empty())
                            .or(entry_title.clone().filter(|title| !title.is_empty()));
                        let label = label_src.map(|name| jg_label(&name)).unwrap_or_else(|| {
                            if sys_to.is_empty() {
                                String::from("/unknown")
                            } else if sys_to.len() > 1 {
                                format!("/{}/{}", sys_to[0], sys_to[1])
                            } else {
                                format!("/{}", sys_to[0])
                            }
                        });
                        let mut seen_keys = std::collections::HashSet::new();
                        let fields: Vec<JgFieldDef> = frame
                            .fields_accum
                            .iter()
                            .filter(|def| seen_keys.insert(def.key))
                            .cloned()
                            .collect();
                        // Ancestor labels (outer to inner) as provenance;
                        // the canonical label above is unchanged.
                        let hierarchy: Vec<String> = stack
                            .iter()
                            .filter_map(|c| match c {
                                Container::Obj(ancestor) => ancestor
                                    .title
                                    .clone()
                                    .filter(|t| !t.is_empty())
                                    .or_else(|| ancestor.name.clone())
                                    .filter(|t| !t.is_empty()),
                                Container::Arr => None,
                            })
                            .collect();
                        let parsed = JgParsedEntry {
                            path: label,
                            sys_to,
                            generic: frame.generic.clone(),
                            inherit: frame.inherit.clone(),
                            fields,
                            source: String::new(),
                            hierarchy,
                            nameval: frame.nameval.clone(),
                            autorefresh: frame.autorefresh,
                            refreshfilter: frame.refreshfilter,
                            typeon: frame.typeon.clone(),
                            conditions: frame.conditions_accum.clone(),
                            nameval_expr: frame.nameval_expr.clone(),
                            typevalue: frame.typevalue,
                            title: entry_title,
                        };
                        if !entries.iter().any(|existing| existing == &parsed) {
                            entries.push(parsed);
                        }
                    }
                    // Propagate accumulated field definitions (plus this
                    // frame's own declaration) to the enclosing object.
                    let outgoing_conds = std::mem::take(&mut frame.conditions_accum);
                    let mut outgoing = frame.fields_accum;
                    if let Some(def) = own_def {
                        outgoing.push(def);
                    }
                    if let Some(Container::Obj(parent)) = stack
                        .iter_mut()
                        .rev()
                        .find(|c| matches!(c, Container::Obj(_)))
                    {
                        parent.fields_accum.extend(outgoing);
                        for (cond_name, cond) in outgoing_conds {
                            parent.conditions_accum.entry(cond_name).or_insert(cond);
                        }
                        parent.pending_key = None;
                    }
                }
                // The closed object was a value of the enclosing object.
                if let Some(Container::Obj(parent)) = stack.last_mut() {
                    parent.pending_key = None;
                }
                i += 1;
            }
            '[' => {
                // Predicate candidate list: `pred:{type:'number',value:[...]}`.
                let is_value_list = matches!(stack.last_mut(), Some(Container::Obj(frame)) if frame.pending_key.as_deref() == Some("value"));
                if is_value_list {
                    i += 1; // consume '['
                    let mut nums = Vec::new();
                    let mut cur = String::new();
                    while i < len && chars[i] != ']' {
                        match chars[i] {
                            '0'..='9' | '-' => cur.push(chars[i]),
                            ',' | ' ' | '\t' | '\n' | '\r' if !cur.is_empty() => {
                                if let Ok(n) = cur.parse::<i64>() {
                                    nums.push(n);
                                }
                                cur.clear();
                            }
                            _ => {}
                        }
                        i += 1;
                    }
                    if !cur.is_empty() {
                        if let Ok(n) = cur.parse::<i64>() {
                            nums.push(n);
                        }
                    }
                    i += 1; // consume ']'
                    if let Some(Container::Obj(frame)) = stack.last_mut() {
                        frame.pred_numbers = nums;
                        frame.pending_key = None;
                    }
                    continue;
                }
                // Static enum labels: `values:{type:'static',map:[...]}`.
                let is_enum_map = matches!(stack.last_mut(), Some(Container::Obj(frame)) if frame.pending_key.as_deref() == Some("map"));
                if is_enum_map {
                    i += 1; // consume '['
                    let mut depth = 1usize;
                    let mut labels = Vec::new();
                    while i < len && depth > 0 {
                        match chars[i] {
                            '"' | '\'' => {
                                let quote = chars[i];
                                i += 1;
                                let mut value = String::new();
                                while i < len {
                                    let ch = chars[i];
                                    if ch == '\\' && i + 1 < len {
                                        value.push(chars[i + 1]);
                                        i += 2;
                                        continue;
                                    }
                                    if ch == quote {
                                        break;
                                    }
                                    value.push(ch);
                                    i += 1;
                                }
                                i += 1;
                                labels.push(value);
                            }
                            '[' => {
                                depth += 1;
                                i += 1;
                            }
                            ']' => {
                                depth -= 1;
                                i += 1;
                            }
                            _ => {
                                i += 1;
                            }
                        }
                    }
                    if let Some(Container::Obj(frame)) = stack.last_mut() {
                        frame.enum_variants = labels
                            .into_iter()
                            .enumerate()
                            .map(|(index, label)| JgEnumVariant {
                                value: JgEnumValue::Number(index as i64),
                                label,
                            })
                            .collect();
                        frame.pending_key = None;
                    }
                    continue;
                }
                // `path:[a,b]` value? Capture numbers, do not push a frame.
                let is_path_value = matches!(stack.last_mut(), Some(Container::Obj(frame)) if frame.pending_key.as_deref() == Some("path"));
                if is_path_value {
                    i += 1;
                    let mut nums = Vec::new();
                    let mut cur = String::new();
                    while i < len && chars[i] != ']' {
                        match chars[i] {
                            '0'..='9' => cur.push(chars[i]),
                            ',' | ' ' | '\t' | '\n' | '\r' => {
                                if !cur.is_empty() {
                                    nums.push(
                                        cur.parse::<u32>()
                                            .map_err(|_| "bad path number".to_string())?,
                                    );
                                    cur.clear();
                                }
                            }
                            _ => return Err("malformed path array".to_string()),
                        }
                        i += 1;
                    }
                    if !cur.is_empty() {
                        nums.push(
                            cur.parse::<u32>()
                                .map_err(|_| "bad path number".to_string())?,
                        );
                    }
                    i += 1; // consume ']'
                    if let Some(Container::Obj(frame)) = stack.last_mut() {
                        frame.path = Some(nums);
                        frame.pending_key = None;
                    }
                } else {
                    stack.push(Container::Arr);
                    i += 1;
                }
            }
            ']' => {
                if matches!(stack.last(), Some(Container::Arr)) {
                    stack.pop();
                }
                if let Some(Container::Obj(parent)) = stack.last_mut() {
                    parent.pending_key = None;
                }
                i += 1;
            }
            '"' | '\'' => {
                let quote = chars[i];
                i += 1;
                let mut value = String::new();
                while i < len {
                    let ch = chars[i];
                    if ch == '\\' && i + 1 < len {
                        value.push(chars[i + 1]);
                        i += 2;
                        continue;
                    }
                    if ch == quote {
                        break;
                    }
                    value.push(ch);
                    i += 1;
                }
                i += 1; // closing quote (or EOF)
                if let Some(Container::Obj(frame)) = stack.last_mut() {
                    match frame.pending_key.as_deref() {
                        Some("name") => frame.name = Some(value),
                        Some("title") => frame.title = Some(value),
                        Some("type") => frame.typ = Some(value),
                        Some("generic") => frame.generic = Some(value),
                        Some("inherit") => frame.inherit = Some(value),
                        Some("id") => frame.id = Some(value),
                        Some("postfix") => frame.postfix = Some(value),
                        Some("defname") => frame.defenum_name = Some(value),
                        Some("maskid") => frame.mask_id = Some(value),
                        Some("highid") => frame.high_id = Some(value),
                        Some("nameval") => {
                            let normalized = jg_api_name(&value);
                            if !normalized.is_empty() {
                                frame.nameval = Some(normalized);
                            }
                        }
                        Some("typeon") => frame.typeon = Some(value),
                        Some("on") => frame.on_label = Some(value),
                        Some("oron") => frame.oron = Some(value),
                        Some("slot") => frame.slot = Some(value),
                        Some("group") => frame.group = Some(value),
                        Some("sep") => frame.sep = Some(value),
                        Some("value") => frame.str_value = Some(value),
                        Some("def") => frame.def_value_str = Some(value),
                        Some("first") => {
                            frame.concat_first = Some(JgNamevalExpr::Field(jg_api_name(&value)))
                        }
                        Some("second") => {
                            frame.concat_second = Some(JgNamevalExpr::Field(jg_api_name(&value)))
                        }
                        _ => {}
                    }
                    frame.pending_key = None;
                }
            }
            ch if ch.is_ascii_alphabetic() || ch == '_' => {
                let start = i;
                while i < len && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                skip_ws!();
                if i < len && chars[i] == ':' {
                    i += 1;
                    if let Some(Container::Obj(frame)) = stack.last_mut() {
                        frame.pending_key = Some(word);
                    }
                }
                // Bare words are values (true/false); a following ':' key
                // token overwrites any stale pending key.
            }
            ch if ch.is_ascii_digit() || ch == '-' => {
                // Full-token capture for the numeric keys we model;
                // other numbers keep the legacy per-digit skip.
                let pending = match stack.last_mut() {
                    Some(Container::Obj(frame)) => frame.pending_key.clone(),
                    _ => None,
                };
                let numeric_key = matches!(
                    pending.as_deref(),
                    Some(
                        "scale"
                            | "autorefresh"
                            | "refreshfilter"
                            | "defid"
                            | "ro"
                            | "relative"
                            | "typevalue"
                            | "value"
                            | "mask"
                            | "def"
                            | "range"
                            | "id"
                    )
                );
                if ch == '-' && !(numeric_key && pending.as_deref() == Some("defid")) {
                    i += 1;
                    continue;
                }
                if numeric_key {
                    let start = i;
                    if chars[i] == '-' {
                        i += 1;
                    }
                    while i < len && chars[i].is_ascii_digit() {
                        i += 1;
                    }
                    let text: String = chars[start..i].iter().collect();
                    if let Some(Container::Obj(frame)) = stack.last_mut() {
                        match pending.as_deref() {
                            Some("scale") => {
                                frame.scale = text.parse::<u32>().ok().filter(|v| *v > 0)
                            }
                            Some("autorefresh") => frame.autorefresh = text.parse::<u32>().ok(),
                            Some("refreshfilter") => frame.refreshfilter = text.parse::<u32>().ok(),
                            Some("defid") => frame.defenum_id = text.parse::<i64>().ok(),
                            Some("value") | Some("def") | Some("id") => {
                                if let Ok(n) = text.parse::<i64>() {
                                    match pending.as_deref() {
                                        Some("value") => frame.num_value = Some(n),
                                        Some("id") => frame.filter_id = Some(n),
                                        _ => frame.def_value_num = Some(n),
                                    }
                                }
                            }
                            Some("mask") => frame.pred_mask = text.parse::<i64>().ok(),
                            Some("range") if text == "1" => frame.range_flag = true,
                            Some("typevalue") => frame.typevalue = text.parse::<i64>().ok(),
                            Some("ro") if text == "1" => frame.ro = true,
                            Some("relative") if text == "1" => frame.relative = true,
                            _ => {}
                        }
                    }
                    continue;
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    if entries.is_empty() && root_items.is_empty() {
        return Err(String::from("no JG entries decoded"));
    }
    Ok((entries, root_items))
}

/// Decode a JG field `id` (`u10064`, `sfe0008`, `Q480`) into its full
/// M2 key id and wire ftype (webfig `id2int` table).
fn decode_jg_id(id: &str) -> Option<(u32, u8)> {
    let mut chars = id.chars();
    let prefix = chars.next()?;
    let rest: String = chars.collect();
    if rest.is_empty() {
        return None;
    }
    let ftype = match prefix {
        'b' => 0,
        'u' => 1,
        'q' => 2,
        'a' => 3,
        's' => 4,
        'm' => 5,
        'r' => 6,
        'B' => 16,
        'U' => 17,
        'Q' => 18,
        'A' => 19,
        'S' => 20,
        'M' => 21,
        'R' => 22,
        _ => 0xFF,
    };
    let key = u32::from_str_radix(&rest, 16).ok()?;
    Some((key, ftype))
}

/// Normalize a JG field label to an API name (`MAC Address` →
/// `mac-address`, `Actual MTU` → `actual-mtu`).
fn jg_api_name(label: &str) -> String {
    let mut out = String::new();
    let mut pending_sep = false;
    for ch in label.chars() {
        if ch.is_alphanumeric() {
            if pending_sep && !out.is_empty() {
                out.push('-');
            }
            pending_sep = false;
            out.extend(ch.to_lowercase());
        } else {
            pending_sep = true;
        }
    }
    out
}

/// Normalize a JG menu label to an API-like catalog path.
fn jg_label(name: &str) -> String {
    let mut out = String::from("/");
    let mut pending_sep = false;
    for ch in name.chars() {
        if ch.is_alphanumeric() {
            if pending_sep && !out.ends_with('/') {
                out.push('/');
            }
            pending_sep = false;
            out.extend(ch.to_lowercase());
        } else {
            pending_sep = true;
        }
    }
    while out.ends_with('/') && out.len() > 1 {
        out.pop();
    }
    out
}

/// Two-pass catalog construction over parsed bundles.
///
/// Pass 1 registers direct `type:'map'` handlers. When two bundles
/// register different handlers under one label, a generic-anchor
/// definition (`generic:'iface'`) wins over a plain registration in
/// either bundle order; other disagreements keep the first
/// registration (plugin-list order). Losing handler candidates are
/// preserved in the winner's `alternates`, and every disagreement is
/// reported with a category prefix: `[anchor-conflict]`,
/// `[label-conflict-generic-wins|generic-retained|plain-first]`,
/// `[schema-field-conflict]`, `[schema-enum-conflict]`,
/// `[inherit-conflict]` — with source/hierarchy provenance. Identical
/// re-registrations deduplicate silently. Pass 2 resolves
/// `inherit:'<anchor>'` references against the generic definitions
/// collected in pass 1; references with no defining bundle are
/// reported unresolved — never guessed.
#[cfg(test)]
fn merge_parsed_bundles(
    existing: &JgCatalog,
    bundles: &[Vec<JgParsedEntry>],
) -> (JgCatalog, Vec<String>, Vec<String>) {
    merge_parsed_bundles_full(existing, bundles, &[])
}

fn merge_parsed_bundles_full(
    existing: &JgCatalog,
    bundles: &[Vec<JgParsedEntry>],
    items: &[Vec<JgQuickSetItem>],
) -> (JgCatalog, Vec<String>, Vec<String>) {
    let mut catalog = existing.clone();
    let mut conflicts: Vec<String> = Vec::new();
    // Label -> whether the currently chosen registration is a generic definition.
    let mut chosen_generic: HashMap<String, bool> = HashMap::new();
    // Anchor -> (defining handler, defining label); first wins.
    let mut definitions: HashMap<String, (Vec<u32>, String)> = HashMap::new();
    // Anchor -> inherited anchor, for definitions that carry no own
    // path (e.g. ppp's `{generic:'ppp', inherit:'iface'}` node).
    let mut anchor_links: HashMap<String, String> = HashMap::new();

    // Label-truncated registrations from different menu hierarchies
    // can collide (IP `Firewall Rule` [20,3] vs IPv6 [20,42], both
    // labelled `/firewall/rule`). The canonical winner stays at the
    // truncated label; the loser schema is additionally preserved
    // under a hierarchy-qualified label (`/firewall/firewall/rule`)
    // so domain aliases can resolve it without guessing. The RBJG
    // format is unchanged (qualified paths are ordinary entries).
    fn hierarchy_slug(hierarchy: &[String]) -> Option<String> {
        let first = hierarchy.first()?;
        let slug: String = first
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let slug = slug.trim_matches('-');
        if slug.is_empty() {
            return None;
        }
        Some(slug.to_string())
    }

    fn insert_qualified_loser(catalog: &mut JgCatalog, label: &str, entry: JgEntry) {
        let Some(slug) = hierarchy_slug(&entry.hierarchy) else {
            return;
        };
        let qualified = format!("/{slug}{label}");
        if qualified != label && !catalog.entries.contains_key(&qualified) {
            catalog.insert_entry(qualified, entry);
        }
    }

    for entry in bundles.iter().flat_map(|bundle| bundle.iter()) {
        if entry.sys_to.is_empty() {
            if let (Some(anchor), Some(target)) = (&entry.generic, &entry.inherit) {
                anchor_links
                    .entry(anchor.clone())
                    .or_insert_with(|| target.clone());
            }
            continue;
        }
        if let Some(anchor) = &entry.generic {
            match definitions.get(anchor) {
                None => {
                    definitions.insert(anchor.clone(), (entry.sys_to.clone(), entry.path.clone()));
                }
                Some((known, _)) if *known != entry.sys_to => {
                    conflicts.push(format!(
                        "[anchor-conflict] anchor {anchor}: {known:?} vs {:?} ({})",
                        entry.sys_to, entry.path
                    ));
                }
                _ => {}
            }
        }
        let entry_fields: HashMap<u32, JgFieldDef> = entry
            .fields
            .iter()
            .map(|def| (def.key, def.clone()))
            .collect();
        let provenance = format!(
            "source={} hierarchy=/{}",
            entry.source,
            entry.hierarchy.join("/")
        );
        match catalog.entries.get(&entry.path).cloned() {
            None => {
                catalog.insert_entry(
                    &entry.path,
                    JgEntry {
                        sys_to: entry.sys_to.clone(),
                        fields: entry_fields,
                        reverse_fields: HashMap::new(),
                        nameval: entry.nameval.clone(),
                        autorefresh: entry.autorefresh,
                        alternates: Vec::new(),
                        conditions: entry.conditions.clone(),
                        hierarchy: entry.hierarchy.clone(),
                        source: entry.source.clone(),
                        nameval_expr: entry.nameval_expr.clone(),
                        type_value: entry.typevalue,
                        type_labels: Vec::new(),
                    },
                );
                chosen_generic.insert(entry.path.clone(), entry.generic.is_some());
            }
            Some(current) if current.sys_to == entry.sys_to => {
                // Same handler under one label: union the schemas.
                // Differing declarations for one key are reported, never
                // silently dropped (generic incoming wins, mirroring
                // handler precedence; otherwise first wins).
                let mut merged = current.clone();
                let mut changed = false;
                for (key, def) in &entry_fields {
                    match merged.fields.get(key) {
                        None => {
                            merged.fields.insert(*key, def.clone());
                            changed = true;
                        }
                        Some(existing) if existing != def => {
                            let category = if existing.options != def.options {
                                "schema-enum-conflict"
                            } else {
                                "schema-field-conflict"
                            };
                            conflicts.push(format!(
                                "[{category}] {} key={key:#x}: retained {} incoming {} ({provenance})",
                                entry.path, existing.name, def.name
                            ));
                            if entry.generic.is_some() {
                                merged.fields.insert(*key, def.clone());
                                changed = true;
                            }
                        }
                        _ => {}
                    }
                }
                if merged.nameval.is_none() && entry.nameval.is_some() {
                    merged.nameval.clone_from(&entry.nameval);
                    changed = true;
                }
                if merged.autorefresh.is_none() && entry.autorefresh.is_some() {
                    merged.autorefresh = entry.autorefresh;
                    changed = true;
                }
                if merged.type_value.is_none() && entry.typevalue.is_some() {
                    merged.type_value = entry.typevalue;
                    changed = true;
                }
                if merged.nameval_expr.is_none() && entry.nameval_expr.is_some() {
                    merged.nameval_expr.clone_from(&entry.nameval_expr);
                    changed = true;
                }
                for (cond_name, cond) in &entry.conditions {
                    if !merged.conditions.contains_key(cond_name) {
                        merged.conditions.insert(cond_name.clone(), cond.clone());
                        changed = true;
                    }
                }
                if changed {
                    catalog.insert_entry(&entry.path, merged);
                }
                if entry.generic.is_some() {
                    chosen_generic.insert(entry.path.clone(), true);
                }
            }
            Some(current) => {
                let current_generic = chosen_generic.get(&entry.path).copied().unwrap_or(false);
                let incoming_generic = entry.generic.is_some();
                let category = if incoming_generic && !current_generic {
                    "label-conflict-generic-wins"
                } else if current_generic {
                    "label-conflict-generic-retained"
                } else {
                    "label-conflict-plain-first"
                };
                conflicts.push(format!(
                    "[{category}] {}: {:?} vs {:?} ({provenance})",
                    entry.path, current.sys_to, entry.sys_to
                ));
                if incoming_generic && !current_generic {
                    let mut alternates = current.alternates.clone();
                    if !alternates.contains(&current.sys_to) {
                        alternates.push(current.sys_to.clone());
                    }
                    catalog.insert_entry(
                        &entry.path,
                        JgEntry {
                            sys_to: entry.sys_to.clone(),
                            fields: entry_fields,
                            reverse_fields: HashMap::new(),
                            nameval: entry.nameval.clone(),
                            autorefresh: entry.autorefresh,
                            alternates,
                            conditions: entry.conditions.clone(),
                            hierarchy: entry.hierarchy.clone(),
                            source: entry.source.clone(),
                            nameval_expr: entry.nameval_expr.clone(),
                            type_value: entry.typevalue,
                            type_labels: Vec::new(),
                        },
                    );
                    chosen_generic.insert(entry.path.clone(), true);
                    insert_qualified_loser(&mut catalog, &entry.path, current);
                } else {
                    // Retain every candidate: loser stays in alternates.
                    let qualified_entry = JgEntry {
                        sys_to: entry.sys_to.clone(),
                        fields: entry_fields.clone(),
                        reverse_fields: HashMap::new(),
                        nameval: entry.nameval.clone(),
                        autorefresh: entry.autorefresh,
                        alternates: Vec::new(),
                        conditions: entry.conditions.clone(),
                        hierarchy: entry.hierarchy.clone(),
                        source: entry.source.clone(),
                        nameval_expr: entry.nameval_expr.clone(),
                        type_value: entry.typevalue,
                        type_labels: Vec::new(),
                    };
                    let mut retained = current;
                    if !retained.alternates.contains(&entry.sys_to) {
                        retained.alternates.push(entry.sys_to.clone());
                    }
                    catalog.insert_entry(&entry.path, retained);
                    insert_qualified_loser(&mut catalog, &entry.path, qualified_entry);
                }
            }
        }
    }

    // Resolve an anchor through direct definitions and transitive
    // inherit links (ppp -> iface -> [20,0]), guarding against cycles.
    fn resolve_anchor(
        anchor: &str,
        definitions: &HashMap<String, (Vec<u32>, String)>,
        links: &HashMap<String, String>,
    ) -> Option<(Vec<u32>, String)> {
        let mut seen: Vec<&str> = Vec::new();
        let mut current = anchor;
        loop {
            if seen.contains(&current) {
                return None;
            }
            seen.push(current);
            if let Some(found) = definitions.get(current) {
                return Some(found.clone());
            }
            current = links.get(current)?.as_str();
        }
    }

    let mut unresolved: Vec<String> = Vec::new();
    for entry in bundles.iter().flat_map(|bundle| bundle.iter()) {
        if !entry.sys_to.is_empty() {
            continue;
        }
        let Some(anchor) = &entry.inherit else {
            continue;
        };
        match resolve_anchor(anchor, &definitions, &anchor_links) {
            Some((sys_to, anchor_label)) => {
                // Record the subtype label on the anchor entry first:
                // several subtype windows share the anchor label
                // (Bridge/EoIP/GRE all label `/interface`), so their
                // `typevalue` codes would otherwise be lost in the union.
                if let (Some(code), Some(title)) = (entry.typevalue, &entry.title) {
                    let label = jg_api_name(title);
                    if !label.is_empty() {
                        if let Some(anchor_entry) = catalog.entries.get_mut(&anchor_label) {
                            if !anchor_entry
                                .type_labels
                                .iter()
                                .any(|(existing, _)| *existing == code)
                            {
                                anchor_entry.type_labels.push((code, label));
                            }
                        }
                    }
                }
                // Union this window's fields into the defining handler
                // entry as well: records read from the handler carry
                // generic + subtype fields together (e.g. /interface
                // rows include Ethernet MAC fields).
                if entry.path != anchor_label {
                    if let Some(anchor_entry) = catalog.entries.get(&anchor_label).cloned() {
                        let mut merged = anchor_entry.fields.clone();
                        for def in &entry.fields {
                            merged.entry(def.key).or_insert_with(|| def.clone());
                        }
                        if merged.len() != anchor_entry.fields.len() {
                            let mut updated = anchor_entry;
                            updated.fields = merged;
                            catalog.insert_entry(&anchor_label, updated);
                        }
                    }
                }
                match catalog.entries.get(&entry.path) {
                    None => {
                        // Base schema from the defining window, overlaid with
                        // this window's own (subtype) field declarations.
                        let mut fields: HashMap<u32, JgFieldDef> = catalog
                            .entries
                            .get(&anchor_label)
                            .map(|anchor_entry| anchor_entry.fields.clone())
                            .unwrap_or_default();
                        for def in &entry.fields {
                            fields.insert(def.key, def.clone());
                        }
                        catalog.insert_entry(
                            &entry.path,
                            JgEntry {
                                sys_to: sys_to.clone(),
                                fields,
                                reverse_fields: HashMap::new(),
                                nameval: entry.nameval.clone(),
                                autorefresh: entry.autorefresh,
                                alternates: Vec::new(),
                                conditions: entry.conditions.clone(),
                                hierarchy: entry.hierarchy.clone(),
                                source: entry.source.clone(),
                                nameval_expr: entry.nameval_expr.clone(),
                                type_value: entry.typevalue,
                                type_labels: match (entry.typevalue, &entry.title) {
                                    (Some(code), Some(title)) if !jg_api_name(title).is_empty() => {
                                        vec![(code, jg_api_name(title))]
                                    }
                                    _ => Vec::new(),
                                },
                            },
                        );
                    }
                    Some(current) if current.sys_to != sys_to => {
                        conflicts.push(format!(
                            "[inherit-conflict] {} (inherit {anchor}): {:?} retained over {sys_to:?}",
                            entry.path, current.sys_to
                        ));
                        let mut retained = current.clone();
                        if !retained.alternates.contains(&sys_to) {
                            retained.alternates.push(sys_to.clone());
                        }
                        catalog.insert_entry(&entry.path, retained);
                    }
                    _ => {}
                }
            }
            None => {
                unresolved.push(format!("{} inherits {anchor}", entry.path));
            }
        }
    }

    // QuickSet items merge additively (deduplicated by handler +
    // label), independent of handler-label conflicts.
    for item in items.iter().flat_map(|bundle| bundle.iter()) {
        let exists = catalog.quickset.iter().any(|existing| {
            existing.sys_to == item.sys_to
                && existing.title == item.title
                && existing.name == item.name
        });
        if !exists {
            catalog.quickset.push(item.clone());
        }
    }

    (catalog, unresolved, conflicts)
}

fn stem_path(path: &str) -> String {
    let mut segments: Vec<&str> = path
        .trim_end_matches('/')
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    if segments
        .last()
        .and_then(|segment| M2Verb::parse(segment))
        .is_some()
    {
        segments.pop();
    }
    format!("/{}", segments.join("/")).to_ascii_lowercase()
}

fn write_string(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn write_handler(out: &mut Vec<u8>, handler: &[u32]) {
    out.extend_from_slice(&(handler.len() as u32).to_le_bytes());
    for id in handler {
        out.extend_from_slice(&id.to_le_bytes());
    }
}

fn write_opt_string(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(value) => {
            out.push(1);
            write_string(out, value);
        }
        None => out.push(0),
    }
}

fn write_opt_u32(out: &mut Vec<u8>, value: Option<u32>) {
    match value {
        Some(value) => {
            out.push(1);
            out.extend_from_slice(&value.to_le_bytes());
        }
        None => out.push(0),
    }
}

fn write_enum_variants(out: &mut Vec<u8>, variants: &[JgEnumVariant]) {
    out.extend_from_slice(&(variants.len() as u32).to_le_bytes());
    for variant in variants {
        match &variant.value {
            JgEnumValue::Number(number) => {
                out.push(0);
                out.extend_from_slice(&number.to_le_bytes());
            }
            JgEnumValue::Text(text) => {
                out.push(1);
                write_string(out, text);
            }
        }
        write_string(out, &variant.label);
    }
}

fn read_handler(reader: &mut Reader<'_>) -> Result<Vec<u32>, JgError> {
    let count = reader.u32()?;
    if count > JG_MAX_VEC {
        return Err(JgError::TooLarge);
    }
    let mut handler = Vec::with_capacity(count as usize);
    for _ in 0..count {
        handler.push(reader.u32()?);
    }
    Ok(handler)
}

fn read_opt_string(reader: &mut Reader<'_>) -> Result<Option<String>, JgError> {
    match reader.take(1)?[0] {
        0 => Ok(None),
        1 => Ok(Some(reader.string()?)),
        _ => Err(JgError::TooLarge),
    }
}

fn read_opt_u32(reader: &mut Reader<'_>) -> Result<Option<u32>, JgError> {
    match reader.take(1)?[0] {
        0 => Ok(None),
        1 => Ok(Some(reader.u32()?)),
        _ => Err(JgError::TooLarge),
    }
}

fn read_enum_variants(reader: &mut Reader<'_>) -> Result<Vec<JgEnumVariant>, JgError> {
    let count = reader.u32()?;
    if count > JG_MAX_VEC {
        return Err(JgError::TooLarge);
    }
    let mut variants = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let value = match reader.take(1)?[0] {
            0 => {
                let bytes = reader.take(8)?;
                JgEnumValue::Number(i64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]))
            }
            1 => JgEnumValue::Text(reader.string()?),
            _ => return Err(JgError::TooLarge),
        };
        variants.push(JgEnumVariant {
            value,
            label: reader.string()?,
        });
    }
    Ok(variants)
}

fn read_options(reader: &mut Reader<'_>) -> Result<JgOptionSource, JgError> {
    match reader.take(1)?[0] {
        0 => Ok(JgOptionSource::None),
        1 => Ok(JgOptionSource::Static(JgEnumDefinition {
            variants: read_enum_variants(reader)?,
            filters: Vec::new(),
        })),
        2 => {
            let count = reader.u32()?;
            if count > JG_MAX_VEC {
                return Err(JgError::TooLarge);
            }
            let mut handlers = Vec::with_capacity(count as usize);
            for _ in 0..count {
                handlers.push(read_handler(reader)?);
            }
            let _legacy_has_predicates = reader.take(1)?[0] != 0;
            let fallback_variants = read_enum_variants(reader)?;
            let handler_predicates = handlers.iter().map(|_| None).collect();
            Ok(JgOptionSource::Dynamic(JgDynamicOptionSource {
                handlers,
                handler_predicates,
                fallback_variants,
            }))
        }
        3 => Ok(JgOptionSource::Unresolved(reader.string()?)),
        _ => Err(JgError::TooLarge),
    }
}

fn write_field(out: &mut Vec<u8>, def: &JgFieldDef, depth: usize) {
    out.extend_from_slice(&def.key.to_le_bytes());
    write_string(out, &def.name);
    out.push(def.ftype);
    write_string(out, &def.ui_type);
    let mut flags = 0u8;
    if def.read_only {
        flags |= 1;
    }
    if def.relative {
        flags |= 2;
    }
    out.push(flags);
    out.extend_from_slice(&def.scale.to_le_bytes());
    write_string(out, &def.postfix);
    write_opt_u32(out, def.mask_key);
    write_opt_u32(out, def.high_key);
    write_options_v4(out, &def.options);
    write_opt_string(out, def.on.as_deref());
    write_default_value(out, def.default_value.as_ref());
    if depth < 4 {
        match &def.element {
            Some(element) => {
                out.push(1);
                write_field(out, element, depth + 1);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&(def.parts.len() as u32).to_le_bytes());
        for part in &def.parts {
            write_field(out, part, depth + 1);
        }
    } else {
        out.push(0);
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    write_opt_string(out, def.sep.as_deref());
    out.push(u8::from(def.range));
}

fn read_field_def(
    reader: &mut Reader<'_>,
    version: u32,
    depth: usize,
) -> Result<JgFieldDef, JgError> {
    let key = reader.u32()?;
    let name = reader.string()?;
    if version == 1 {
        return Ok(JgFieldDef::named(key, name));
    }
    let ftype = reader.take(1)?[0];
    let ui_type = reader.string()?;
    if version == 2 {
        let enum_count = reader.u32()?;
        if enum_count > JG_MAX_VEC {
            return Err(JgError::TooLarge);
        }
        let mut variants = Vec::with_capacity(enum_count as usize);
        for index in 0..enum_count {
            variants.push(JgEnumVariant {
                value: JgEnumValue::Number(i64::from(index)),
                label: reader.string()?,
            });
        }
        let options = if variants.is_empty() {
            JgOptionSource::None
        } else {
            JgOptionSource::Static(JgEnumDefinition {
                variants,
                filters: Vec::new(),
            })
        };
        let mut def = JgFieldDef::named(key, name);
        def.ftype = ftype;
        def.ui_type = ui_type;
        def.options = options;
        return Ok(def);
    }
    let flags = reader.take(1)?[0];
    let scale = reader.u32()?;
    let postfix = reader.string()?;
    let mask_key = read_opt_u32(reader)?;
    let high_key = read_opt_u32(reader)?;
    let options = if version >= 4 {
        read_options_v4(reader)?
    } else {
        read_options(reader)?
    };
    let mut def = JgFieldDef {
        key,
        name,
        ftype,
        ui_type,
        read_only: flags & 1 != 0,
        options,
        scale,
        postfix,
        relative: flags & 2 != 0,
        mask_key,
        high_key,
        on: None,
        default_value: None,
        element: None,
        parts: Vec::new(),
        sep: None,
        range: false,
    };
    if version >= 4 {
        def.on = read_opt_string(reader)?;
        def.default_value = read_default_value(reader)?;
        if depth < 4 {
            if reader.take(1)?[0] != 0 {
                def.element = Some(Box::new(read_field_def(reader, version, depth + 1)?));
            }
            let part_count = reader.u32()?;
            if part_count > JG_MAX_VEC {
                return Err(JgError::TooLarge);
            }
            for _ in 0..part_count {
                def.parts.push(read_field_def(reader, version, depth + 1)?);
            }
        } else {
            let _ = reader.take(1)?;
            let _ = reader.u32()?;
        }
        def.sep = read_opt_string(reader)?;
        def.range = reader.take(1)?[0] != 0;
    }
    Ok(def)
}

fn write_default_value(out: &mut Vec<u8>, value: Option<&JgValue>) {
    match value {
        None => out.push(0),
        Some(JgValue::Bool(b)) => {
            out.push(1);
            out.push(u8::from(*b));
        }
        Some(JgValue::U32(v)) => {
            out.push(2);
            out.extend_from_slice(&v.to_le_bytes());
        }
        Some(JgValue::U64(v)) => {
            out.push(3);
            out.extend_from_slice(&v.to_le_bytes());
        }
        Some(JgValue::Str(text)) => {
            out.push(4);
            write_string(out, text);
        }
        Some(_) => out.push(0),
    }
}

fn read_default_value(reader: &mut Reader<'_>) -> Result<Option<JgValue>, JgError> {
    Ok(match reader.take(1)?[0] {
        0 => None,
        1 => Some(JgValue::Bool(reader.take(1)?[0] != 0)),
        2 => Some(JgValue::U32(reader.u32()?)),
        3 => {
            let bytes = reader.take(8)?;
            Some(JgValue::U64(u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ])))
        }
        4 => Some(JgValue::Str(reader.string()?)),
        _ => return Err(JgError::TooLarge),
    })
}

fn write_predicate(out: &mut Vec<u8>, pred: &JgPredicate) {
    match pred {
        JgPredicate::Bool { value } => {
            out.push(0);
            match value {
                None => out.push(0),
                Some(b) => {
                    out.push(1);
                    out.push(u8::from(*b));
                }
            }
        }
        JgPredicate::Number { values } => {
            out.push(1);
            out.extend_from_slice(&(values.len() as u32).to_le_bytes());
            for v in values {
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
        JgPredicate::Bitmap { mask, value } => {
            out.push(2);
            out.extend_from_slice(&mask.to_le_bytes());
            out.extend_from_slice(&value.to_le_bytes());
        }
        JgPredicate::Str { value } => {
            out.push(3);
            write_string(out, value);
        }
        JgPredicate::Not(inner) => {
            out.push(4);
            write_predicate(out, inner);
        }
        JgPredicate::Or(alts) => {
            out.push(5);
            out.extend_from_slice(&(alts.len() as u32).to_le_bytes());
            for alt in alts {
                write_predicate(out, alt);
            }
        }
        JgPredicate::Slot { slot, pred } => {
            out.push(6);
            write_string(out, slot);
            write_predicate(out, pred);
        }
        JgPredicate::Unknown { kind, raw } => {
            out.push(7);
            write_string(out, kind);
            write_string(out, raw);
        }
    }
}

fn read_i64(reader: &mut Reader<'_>) -> Result<i64, JgError> {
    let bytes = reader.take(8)?;
    Ok(i64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn read_predicate(reader: &mut Reader<'_>, depth: usize) -> Result<JgPredicate, JgError> {
    if depth > 16 {
        return Err(JgError::TooLarge);
    }
    Ok(match reader.take(1)?[0] {
        0 => {
            let present = reader.take(1)?[0] != 0;
            JgPredicate::Bool {
                value: if present {
                    Some(reader.take(1)?[0] != 0)
                } else {
                    None
                },
            }
        }
        1 => {
            let count = reader.u32()?;
            if count > JG_MAX_VEC {
                return Err(JgError::TooLarge);
            }
            let mut values = Vec::with_capacity(count as usize);
            for _ in 0..count {
                values.push(read_i64(reader)?);
            }
            JgPredicate::Number { values }
        }
        2 => JgPredicate::Bitmap {
            mask: read_i64(reader)?,
            value: read_i64(reader)?,
        },
        3 => JgPredicate::Str {
            value: reader.string()?,
        },
        4 => JgPredicate::Not(Box::new(read_predicate(reader, depth + 1)?)),
        5 => {
            let count = reader.u32()?;
            if count > JG_MAX_VEC {
                return Err(JgError::TooLarge);
            }
            let mut alts = Vec::with_capacity(count as usize);
            for _ in 0..count {
                alts.push(read_predicate(reader, depth + 1)?);
            }
            JgPredicate::Or(alts)
        }
        6 => {
            let slot = reader.string()?;
            JgPredicate::Slot {
                slot,
                pred: Box::new(read_predicate(reader, depth + 1)?),
            }
        }
        7 => JgPredicate::Unknown {
            kind: reader.string()?,
            raw: reader.string()?,
        },
        _ => return Err(JgError::TooLarge),
    })
}

fn write_opt_predicate(out: &mut Vec<u8>, pred: Option<&JgPredicate>) {
    match pred {
        None => out.push(0),
        Some(pred) => {
            out.push(1);
            write_predicate(out, pred);
        }
    }
}

fn read_opt_predicate(reader: &mut Reader<'_>) -> Result<Option<JgPredicate>, JgError> {
    match reader.take(1)?[0] {
        0 => Ok(None),
        1 => Ok(Some(read_predicate(reader, 0)?)),
        _ => Err(JgError::TooLarge),
    }
}

fn write_options_v4(out: &mut Vec<u8>, options: &JgOptionSource) {
    match options {
        JgOptionSource::None => out.push(0),
        JgOptionSource::Static(def) => {
            out.push(1);
            write_enum_variants(out, &def.variants);
            out.extend_from_slice(&(def.filters.len() as u32).to_le_bytes());
            for filter in &def.filters {
                out.extend_from_slice(&filter.id.to_le_bytes());
                write_opt_predicate(out, filter.pred.as_ref());
            }
        }
        JgOptionSource::Dynamic(source) => {
            out.push(2);
            out.extend_from_slice(&(source.handlers.len() as u32).to_le_bytes());
            for handler in &source.handlers {
                write_handler(out, handler);
            }
            for idx in 0..source.handlers.len() {
                let pred = source.handler_predicates.get(idx).and_then(|p| p.as_ref());
                write_opt_predicate(out, pred);
            }
            write_enum_variants(out, &source.fallback_variants);
        }
        JgOptionSource::Unresolved(reason) => {
            out.push(3);
            write_string(out, reason);
        }
    }
}

fn read_options_v4(reader: &mut Reader<'_>) -> Result<JgOptionSource, JgError> {
    match reader.take(1)?[0] {
        0 => Ok(JgOptionSource::None),
        1 => {
            let variants = read_enum_variants(reader)?;
            let count = reader.u32()?;
            if count > JG_MAX_VEC {
                return Err(JgError::TooLarge);
            }
            let mut filters = Vec::with_capacity(count as usize);
            for _ in 0..count {
                filters.push(JgEnumFilter {
                    id: read_i64(reader)?,
                    pred: read_opt_predicate(reader)?,
                });
            }
            Ok(JgOptionSource::Static(JgEnumDefinition {
                variants,
                filters,
            }))
        }
        2 => {
            let count = reader.u32()?;
            if count > JG_MAX_VEC {
                return Err(JgError::TooLarge);
            }
            let mut handlers = Vec::with_capacity(count as usize);
            for _ in 0..count {
                handlers.push(read_handler(reader)?);
            }
            let mut handler_predicates = Vec::with_capacity(count as usize);
            for _ in 0..count {
                handler_predicates.push(read_opt_predicate(reader)?);
            }
            let fallback_variants = read_enum_variants(reader)?;
            Ok(JgOptionSource::Dynamic(JgDynamicOptionSource {
                handlers,
                handler_predicates,
                fallback_variants,
            }))
        }
        3 => Ok(JgOptionSource::Unresolved(reader.string()?)),
        _ => Err(JgError::TooLarge),
    }
}

fn write_condition_map(out: &mut Vec<u8>, conditions: &HashMap<String, JgCondition>) {
    let mut names: Vec<&String> = conditions.keys().collect();
    names.sort();
    out.extend_from_slice(&(names.len() as u32).to_le_bytes());
    for name in names {
        let condition = &conditions[name];
        write_string(out, name);
        write_opt_string(out, condition.oron.as_deref());
        out.extend_from_slice(&(condition.clauses.len() as u32).to_le_bytes());
        for clause in &condition.clauses {
            write_opt_string(out, clause.on.as_deref());
            write_opt_predicate(out, clause.pred.as_ref());
        }
    }
}

fn read_condition_map(reader: &mut Reader<'_>) -> Result<HashMap<String, JgCondition>, JgError> {
    let count = reader.u32()?;
    if count > JG_MAX_VEC {
        return Err(JgError::TooLarge);
    }
    let mut conditions = HashMap::new();
    for _ in 0..count {
        let name = reader.string()?;
        let oron = read_opt_string(reader)?;
        let clause_count = reader.u32()?;
        if clause_count > JG_MAX_VEC {
            return Err(JgError::TooLarge);
        }
        let mut clauses = Vec::with_capacity(clause_count as usize);
        for _ in 0..clause_count {
            clauses.push(JgConditionClause {
                on: read_opt_string(reader)?,
                pred: read_opt_predicate(reader)?,
            });
        }
        conditions.insert(name, JgCondition { oron, clauses });
    }
    Ok(conditions)
}

fn write_string_vec(out: &mut Vec<u8>, values: &[String]) {
    out.extend_from_slice(&(values.len() as u32).to_le_bytes());
    for value in values {
        write_string(out, value);
    }
}

fn read_string_vec(reader: &mut Reader<'_>) -> Result<Vec<String>, JgError> {
    let count = reader.u32()?;
    if count > JG_MAX_VEC {
        return Err(JgError::TooLarge);
    }
    let mut values = Vec::with_capacity(count as usize);
    for _ in 0..count {
        values.push(reader.string()?);
    }
    Ok(values)
}

fn write_nameval_expr(out: &mut Vec<u8>, expr: Option<&JgNamevalExpr>) {
    match expr {
        None => out.push(0),
        Some(JgNamevalExpr::Field(name)) => {
            out.push(1);
            write_string(out, name);
        }
        Some(JgNamevalExpr::Concat { first, second, sep }) => {
            out.push(2);
            write_nameval_expr(out, Some(first));
            write_nameval_expr(out, Some(second));
            write_string(out, sep);
        }
        Some(JgNamevalExpr::Raw(raw)) => {
            out.push(3);
            write_string(out, raw);
        }
    }
}

fn read_nameval_expr(reader: &mut Reader<'_>) -> Result<Option<JgNamevalExpr>, JgError> {
    fn inner(reader: &mut Reader<'_>, depth: usize) -> Result<JgNamevalExpr, JgError> {
        if depth > 16 {
            return Err(JgError::TooLarge);
        }
        Ok(match reader.take(1)?[0] {
            1 => JgNamevalExpr::Field(reader.string()?),
            2 => {
                let first = inner(reader, depth + 1)?;
                let second = inner(reader, depth + 1)?;
                let sep = reader.string()?;
                JgNamevalExpr::Concat {
                    first: Box::new(first),
                    second: Box::new(second),
                    sep,
                }
            }
            3 => JgNamevalExpr::Raw(reader.string()?),
            _ => return Err(JgError::TooLarge),
        })
    }
    match reader.take(1)?[0] {
        0 => Ok(None),
        1 => Ok(Some(JgNamevalExpr::Field(reader.string()?))),
        2 => {
            let first = inner(reader, 1)?;
            let second = inner(reader, 1)?;
            let sep = reader.string()?;
            Ok(Some(JgNamevalExpr::Concat {
                first: Box::new(first),
                second: Box::new(second),
                sep,
            }))
        }
        3 => Ok(Some(JgNamevalExpr::Raw(reader.string()?))),
        _ => Err(JgError::TooLarge),
    }
}

fn write_item(out: &mut Vec<u8>, item: &JgQuickSetItem, depth: usize) {
    write_handler(out, &item.sys_to);
    write_opt_string(out, item.name.as_deref());
    write_opt_string(out, item.title.as_deref());
    write_opt_string(out, item.group.as_deref());
    write_opt_u32(out, item.autorefresh);
    write_string(out, &item.source);
    out.extend_from_slice(&(item.fields.len() as u32).to_le_bytes());
    for field in &item.fields {
        write_field(out, field, 0);
    }
    write_condition_map(out, &item.conditions);
    if depth < 8 {
        out.extend_from_slice(&(item.children.len() as u32).to_le_bytes());
        for child in &item.children {
            write_item(out, child, depth + 1);
        }
    } else {
        out.extend_from_slice(&0u32.to_le_bytes());
    }
}

fn read_item(reader: &mut Reader<'_>, depth: usize) -> Result<JgQuickSetItem, JgError> {
    if depth > 8 {
        return Err(JgError::TooLarge);
    }
    let sys_to = read_handler(reader)?;
    let name = read_opt_string(reader)?;
    let title = read_opt_string(reader)?;
    let group = read_opt_string(reader)?;
    let autorefresh = read_opt_u32(reader)?;
    let source = reader.string()?;
    let field_count = reader.u32()?;
    if field_count > JG_MAX_VEC {
        return Err(JgError::TooLarge);
    }
    let mut fields = Vec::with_capacity(field_count as usize);
    for _ in 0..field_count {
        fields.push(read_field_def(reader, 4, 0)?);
    }
    let conditions = read_condition_map(reader)?;
    let child_count = reader.u32()?;
    if child_count > JG_MAX_VEC {
        return Err(JgError::TooLarge);
    }
    let mut children = Vec::with_capacity(child_count as usize);
    for _ in 0..child_count {
        children.push(read_item(reader, depth + 1)?);
    }
    Ok(JgQuickSetItem {
        sys_to,
        name,
        title,
        group,
        autorefresh,
        fields,
        conditions,
        children,
        source,
    })
}

struct Reader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], JgError> {
        let end = self.offset.checked_add(len).ok_or(JgError::TooLarge)?;
        let slice = self.data.get(self.offset..end).ok_or(JgError::Truncated)?;
        self.offset = end;
        Ok(slice)
    }

    fn u32(&mut self) -> Result<u32, JgError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn string(&mut self) -> Result<String, JgError> {
        let len = self.u32()?;
        if len > JG_MAX_STRING {
            return Err(JgError::TooLarge);
        }
        let bytes = self.take(len as usize)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| JgError::Utf8)
    }
}

/// Parse RouterOS `as-value` output (`;key=value` rows).
///
/// One row per line; `\;` escapes a semicolon inside a value and `.id`
/// keys are preserved.
pub fn parse_routeros_as_value(output: &str) -> Vec<RosAttributes> {
    let mut rows = Vec::new();

    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut row = HashMap::new();
        for part in split_escaped(line.trim_start_matches(';')) {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((key, value)) = part.split_once('=') {
                // RouterOS concatenates array elements: `.id=*1;...;.id=*2;...`.
                if key == ".id" && row.contains_key(".id") {
                    rows.push(std::mem::take(&mut row));
                }
                row.insert(key.to_string(), value.to_string());
            }
        }
        if !row.is_empty() {
            rows.push(row);
        }
    }

    rows
}

fn split_escaped(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut chars = input.chars();

    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some(next @ (';' | '\\')) => current.push(next),
                Some(next) => {
                    current.push('\\');
                    current.push(next);
                }
                None => current.push('\\'),
            },
            ';' => {
                parts.push(std::mem::take(&mut current));
            }
            other => current.push(other),
        }
    }
    parts.push(current);
    parts
}

/// Build the `:put [... as-value]` script for API words.
///
/// Returns `None` for a non-command path or an attribute value containing
/// characters that cannot be safely quoted for the RouterOS CLI.
pub fn as_value_command(words: &[Vec<u8>]) -> Option<String> {
    let command = words.first()?;
    let command = String::from_utf8_lossy(command);
    if !command.starts_with('/')
        || !command
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '-' | '_' | '.'))
    {
        return None;
    }

    let mut where_clause = Vec::new();
    for word in &words[1..] {
        let Some(rest) = word.strip_prefix(b"=") else {
            continue;
        };
        let Some(eq) = rest.iter().position(|byte| *byte == b'=') else {
            continue;
        };
        let key = String::from_utf8_lossy(&rest[..eq]).into_owned();
        if !key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
        {
            return None;
        }
        let value = String::from_utf8_lossy(&rest[eq + 1..]);
        where_clause.push(format!("{key}={}", ros_cli_literal(&value)?));
    }

    let mut script = format!(":put [{command} as-value]");
    if !where_clause.is_empty() {
        script = format!(":put [{command} as-value where {}]", where_clause.join(" "));
    }
    Some(script)
}

/// Quote a value for a RouterOS CLI expression.
///
/// Rejects newlines, NULs, brackets and semicolons, which cannot be made
/// inert reliably across RouterOS versions. Quotes, backslashes and dollar
/// signs are escaped.
fn ros_cli_literal(value: &str) -> Option<String> {
    if value
        .chars()
        .any(|ch| matches!(ch, '\n' | '\r' | '\0' | '[' | ']' | ';'))
    {
        return None;
    }

    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("\\$"),
            other => out.push(other),
        }
    }
    out.push('"');
    Some(out)
}

/// Shared toggle and buffer for M2 wire tracing.
#[derive(Clone)]
pub struct M2TraceHandle {
    enabled: Arc<AtomicBool>,
    lines: Arc<Mutex<Vec<String>>>,
}

impl M2TraceHandle {
    fn new() -> Self {
        Self {
            enabled: Arc::new(AtomicBool::new(false)),
            lines: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Turn tracing on or off.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Whether tracing is on.
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Copy of the captured lines.
    pub fn lines(&self) -> Vec<String> {
        self.lines.lock().expect("trace mutex poisoned").clone()
    }

    fn push(&self, line: String) {
        if !self.enabled() {
            return;
        }
        let mut lines = self.lines.lock().expect("trace mutex poisoned");
        lines.push(line);
        let len = lines.len();
        if len > 500 {
            lines.drain(..len - 500);
        }
    }
}

fn hex_dump(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Hex trace with password/terminal-data TLVs redacted.
fn trace_message(prefix: &str, message: &M2Message) -> String {
    let mut out = format!("{prefix} M2");
    for entry in message.entries() {
        let mut single = M2Message::new();
        single.push(entry.key, entry.value.clone());
        let encoded = single.encode();
        out.push(' ');
        out.push_str(&hex_dump(&encoded[2..6]));
        if entry.key == M2Key::new(NS_USER, 1) || entry.key == M2Key::new(NS_USER, 2) {
            let len = match &entry.value {
                M2Value::Str(value) => value.len(),
                M2Value::Raw(value) => value.len(),
                _ => 0,
            };
            out.push_str(&format!(" 21 <redacted {len} bytes>"));
        } else {
            out.push_str(&hex_dump(&encoded[6..]));
        }
    }
    out
}

enum M2Reply {
    Record(RosAttributes),
    /// Raw embedded record message (domain-engine typed collects).
    RawRecord(M2Message),
    /// End of one getall page on a raw registration. `continuation`
    /// carries the session continuation entries (`FE0003`/`FE0015`)
    /// verbatim when the handler paginates; empty means last page.
    PageEnd {
        continuation: Vec<M2Entry>,
    },
    Done,
    Trap(String),
}

/// How one raw getall collection stopped. This is the protocol-level
/// evidence the domain layer maps to `CollectionStatus`; no end
/// reason is ever upgraded to "complete" without a signal below.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RawGetallEnd {
    /// Terminal `SYS_STATUS` reply received (`M2Reply::Done`).
    Done,
    /// A getall page arrived without either continuation key —
    /// the handler's verified "last page" signal.
    LastPage,
    /// Silence after at least one record on a non-paginated reply
    /// (the historical M2Stream idle-completion behaviour).
    IdleAfterRecords,
    /// Overall budget expired (first page, or a follow-up page).
    TimedOut,
    /// Reply channel closed before any terminal signal.
    ChannelClosed,
    /// A formatted row arrived on a raw registration.
    FormattedRow,
    /// `max_records` bound reached.
    RecordLimit,
    /// Page cap reached while the handler still offered continuation.
    PageLimit,
    /// Protocol trap; collected records are preserved alongside.
    Trap(String),
    /// Local send failure while paginating.
    Failed(String),
}

impl RawGetallEnd {
    /// Whether this end positively confirms collection completion.
    pub(crate) fn is_confirmed(&self) -> bool {
        matches!(
            self,
            RawGetallEnd::Done | RawGetallEnd::LastPage | RawGetallEnd::IdleAfterRecords
        )
    }
}

/// Result of one raw getall collection: every record received plus
/// the lifecycle end reason.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct RawGetallOutcome {
    /// Embedded record messages in arrival order.
    pub messages: Vec<M2Message>,
    /// How collection stopped.
    pub end: RawGetallEnd,
    /// Getall pages observed (0 when the handler never paginates).
    pub pages: usize,
    /// Whether any page carried a continuation cursor.
    pub continuation_observed: bool,
}

/// Router clock context derived from the board singleton `[24,2]`
/// (`uptime` u1 interval seconds, `jiffies` u2e hundredths — the same
/// counter at 100× resolution) and the clock singleton `[24,0]`
/// (key 7 = whole clock as epoch seconds in the router's own frame).
/// Boot epoch (hundredths) = routerNow*100 + 50 − sinceBoot −
/// betweenReads, mirroring webfig/tik4net. Any half unreadable leaves
/// the context `None`-valued and values stay raw — never guessed.
#[derive(Debug, Clone, PartialEq)]
pub struct RouterClockContext {
    /// Estimated boot instant, unix epoch hundredths (router frame).
    pub boot_epoch_hundredths: Option<i64>,
    /// Uptime at fetch, hundredths.
    pub uptime_hundredths_at_fetch: Option<i64>,
    /// Router clock at fetch, epoch seconds (router frame).
    pub router_now_epoch: Option<i64>,
    /// Declared GMT offset, seconds.
    pub gmt_offset_secs: Option<i64>,
    /// Local instant the board reply was sampled (mid round-trip).
    pub fetched_at: std::time::Instant,
}

impl RouterClockContext {
    /// Uptime hundredths now (fetch value advanced by local elapsed).
    pub fn uptime_hundredths_now(&self) -> Option<i64> {
        let base = self.uptime_hundredths_at_fetch?;
        Some(base + i64::try_from(self.fetched_at.elapsed().as_millis()).ok()? / 10)
    }

    /// Estimated age at fetch (for staleness checks by callers).
    pub fn age(&self) -> std::time::Duration {
        self.fetched_at.elapsed()
    }

    /// Relative `dateandtime` ticks (1/`scale` s since boot) →
    /// estimated wall-clock epoch seconds.
    pub fn relative_to_epoch(&self, ticks: i64, scale: u32) -> Option<i64> {
        let boot = self.boot_epoch_hundredths?;
        let scale = i64::from(scale.max(1));
        let wall_hundredths = boot + ticks * 100 / scale;
        Some(wall_hundredths.div_euclid(100))
    }

    /// `age` stamp (uptime-clock ticks) → compact duration text
    /// (webfig `types.age`: distance from now on the uptime clock;
    /// stamps above `i32::MAX` count forward from `0xFFFFFFFF`).
    pub fn age_display(&self, ticks: i64, scale: u32) -> Option<String> {
        let scale = i64::from(scale.max(1));
        let stamp = ticks / scale;
        let uptime = self.uptime_hundredths_now()? / 100;
        let distance = if stamp > i64::from(i32::MAX) {
            uptime + (stamp - 0xFFFF_FFFF_i64).abs()
        } else {
            (stamp - uptime).abs()
        };
        Some(format_duration_ticks(distance, 1, "s"))
    }
}

/// Parse compact RouterOS duration text (`1w2d3h4m5s6ms7us`) into
/// hundredths of a second. `None` on malformed input.
fn parse_duration_hundredths(text: &str) -> Option<i64> {
    let mut total: i128 = 0;
    let mut num: i128 = 0;
    let mut saw_digit = false;
    let chars: Vec<char> = text.chars().collect();
    let mut idx = 0;
    while idx < chars.len() {
        let ch = chars[idx];
        if ch.is_ascii_digit() {
            num = num * 10 + i128::from(ch as u8 - b'0');
            saw_digit = true;
            idx += 1;
            continue;
        }
        if !saw_digit {
            return None;
        }
        let unit_hundredths: i128 = match ch {
            'w' => 604_800 * 100,
            'd' => 86_400 * 100,
            'h' => 3_600 * 100,
            'm' if idx + 1 < chars.len() && chars[idx + 1] == 's' => {
                idx += 1;
                1 // ms = 0.01 s
            }
            'm' => 60 * 100,
            's' => 100,
            'u' if idx + 1 < chars.len() && chars[idx + 1] == 's' => {
                idx += 1;
                0 // sub-hundredth, truncated like the source counter
            }
            _ => return None,
        };
        total += num * unit_hundredths;
        num = 0;
        saw_digit = false;
        idx += 1;
    }
    if saw_digit {
        return None;
    }
    i64::try_from(total).ok()
}

/// Parse a formatted timezone offset (`+02:00`, `-05:30`) to seconds.
fn parse_gmt_offset(text: &str) -> Option<i64> {
    let (sign, rest) = text
        .strip_prefix('-')
        .map(|r| (-1i64, r))
        .or_else(|| text.strip_prefix('+').map(|r| (1i64, r)))?;
    let (hours, minutes) = rest.split_once(':')?;
    Some(sign * (hours.parse::<i64>().ok()? * 3600 + minutes.parse::<i64>().ok()? * 60))
}

struct Pending {
    sender: UnboundedSender<M2Reply>,
    fields: HashMap<u32, JgFieldDef>,
    clock: Option<RouterClockContext>,
    raw: bool,
}

enum Outbound {
    Message(M2Message),
    Close,
}

/// Which execution path served the most recent `execute()` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionSource {
    /// Static `M2Catalog` handler (`SYS_CMD` from the handler spec).
    M2Catalog,
    /// Native JG catalog getall (`0xFE0004` + RecordKey.Flags).
    JgCatalog,
    /// mepty terminal `as-value` fallback.
    MeptyFallback,
}

/// Multiplexes M2 requests over one transport using `SYS_REQID`.
pub struct M2Multiplexer {
    outbound: UnboundedSender<Outbound>,
    pending: Arc<Mutex<HashMap<u32, Pending>>>,
    next_request: Arc<AtomicU32>,
    catalog: Arc<Mutex<M2Catalog>>,
    jg_catalog: Arc<Mutex<JgCatalog>>,
    trace: M2TraceHandle,
    router_version: Arc<Mutex<RouterVersion>>,
    terminal: tokio::sync::Mutex<TerminalChannel>,
    terminal_exec: tokio::sync::Mutex<()>,
    auth_password: std::sync::Mutex<Option<SecretString>>,
    fallback_count: Arc<AtomicUsize>,
    execution_source: std::sync::Mutex<ExecutionSource>,
    dynamic_cache: Arc<std::sync::Mutex<HashMap<Vec<u32>, Vec<JgDynamicOptionRow>>>>,
    dynamic_inflight: Arc<std::sync::Mutex<HashMap<Vec<u32>, std::time::Instant>>>,
    clock_cache: Arc<std::sync::Mutex<Option<RouterClockContext>>>,
}

struct TerminalChannel {
    session_id: Option<u8>,
    send_counter: u32,
    recv_counter: u32,
    receiver: Option<UnboundedReceiver<Vec<u8>>>,
}

impl M2Multiplexer {
    /// Start reader and writer tasks over a byte stream.
    pub fn start<S>(
        stream: S,
        initial_buffer: Vec<u8>,
        crypto: Option<EncryptedStream>,
        catalog: Arc<Mutex<M2Catalog>>,
        jg_catalog: Arc<Mutex<JgCatalog>>,
    ) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (reader, writer) = tokio::io::split(stream);
        let crypto = Arc::new(Mutex::new(crypto));
        let pending: Arc<Mutex<HashMap<u32, Pending>>> = Arc::new(Mutex::new(HashMap::new()));
        let (outbound, outbound_rx) = mpsc::unbounded_channel();
        let trace = M2TraceHandle::new();
        let (terminal_tx, terminal_rx) = mpsc::unbounded_channel();

        tokio::spawn(reader_loop(
            reader,
            initial_buffer,
            crypto.clone(),
            pending.clone(),
            trace.clone(),
            terminal_tx,
        ));
        tokio::spawn(writer_loop(writer, crypto, outbound_rx, trace.clone()));

        Self {
            outbound,
            pending,
            next_request: Arc::new(AtomicU32::new(1)),
            catalog,
            jg_catalog,
            trace,
            router_version: Arc::new(Mutex::new(RouterVersion::Unknown)),
            terminal: tokio::sync::Mutex::new(TerminalChannel {
                session_id: None,
                send_counter: 0,
                recv_counter: 0,
                receiver: Some(terminal_rx),
            }),
            terminal_exec: tokio::sync::Mutex::new(()),
            auth_password: std::sync::Mutex::new(None),
            fallback_count: Arc::new(AtomicUsize::new(0)),
            execution_source: std::sync::Mutex::new(ExecutionSource::M2Catalog),
            dynamic_cache: Arc::new(std::sync::Mutex::new(HashMap::new())),
            dynamic_inflight: Arc::new(std::sync::Mutex::new(HashMap::new())),
            clock_cache: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    fn set_execution_source(&self, source: ExecutionSource) {
        *self
            .execution_source
            .lock()
            .expect("execution source mutex poisoned") = source;
    }

    /// Execution path of the most recent `execute()` dispatch.
    pub fn last_execution_source(&self) -> ExecutionSource {
        *self
            .execution_source
            .lock()
            .expect("execution source mutex poisoned")
    }

    /// Live JG catalog handle.
    pub fn jg_catalog(&self) -> JgCatalog {
        self.jg_catalog
            .lock()
            .expect("jg catalog mutex poisoned")
            .clone()
    }

    /// Resolve one dynamic-enum referenced handler to its live options
    /// with a native read-only getall. Values are referenced rows' `.id`;
    /// labels are the row's `name` field, else its table's declared
    /// `nameval` field. Results are cached (bounded: at most 32 tables,
    /// cleared wholesale when full) and concurrent fetches of one table
    /// deduplicate to a single request. Unknown handlers and unreadable
    /// tables yield an empty vec plus a trace line — never invented
    /// options, and never an error that would break record decoding.
    async fn dynamic_option_rows(
        &self,
        handler: &[u32],
        max_options: usize,
    ) -> Result<Vec<JgDynamicOptionRow>, BackendError> {
        const MAX_TABLES: usize = 32;
        const FETCH_TIMEOUT_SECS: u64 = 5;
        if handler.is_empty() || handler.len() > 8 || max_options == 0 {
            return Err(BackendError::UnsupportedCommand);
        }
        let limit = max_options.min(4096);
        let key = handler.to_vec();
        let cached = self
            .dynamic_cache
            .lock()
            .expect("dynamic cache mutex poisoned")
            .get(&key)
            .cloned();
        if let Some(options) = cached {
            return Ok(options);
        }
        // Deduplicate concurrent fetches; a stale entry (fetcher died)
        // is taken over after the fetch timeout.
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(FETCH_TIMEOUT_SECS);
        loop {
            if let Some(options) = self
                .dynamic_cache
                .lock()
                .expect("dynamic cache mutex poisoned")
                .get(&key)
                .cloned()
            {
                return Ok(options);
            }
            let should_fetch = {
                let mut inflight = self
                    .dynamic_inflight
                    .lock()
                    .expect("dynamic inflight mutex poisoned");
                let stale = inflight.get(&key).is_some_and(|started| {
                    *started + std::time::Duration::from_secs(FETCH_TIMEOUT_SECS)
                        <= std::time::Instant::now()
                });
                if !inflight.contains_key(&key) || stale {
                    inflight.insert(key.clone(), std::time::Instant::now());
                    true
                } else {
                    false
                }
            };
            if should_fetch {
                break;
            }
            if std::time::Instant::now() >= deadline {
                self.trace.push(format!(
                    "dynamic options {handler:?}: fetch in progress elsewhere, unresolved"
                ));
                return Ok(Vec::new());
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let result = self.fetch_dynamic_option_rows(handler, limit).await;
        self.dynamic_inflight
            .lock()
            .expect("dynamic inflight mutex poisoned")
            .remove(&key);
        let (options, fetch_ok) = match result {
            Ok(options) => (options, true),
            Err(err) => {
                self.trace
                    .push(format!("dynamic options {handler:?} unreadable: {err}"));
                (Vec::new(), false)
            }
        };
        if fetch_ok {
            let mut cache = self
                .dynamic_cache
                .lock()
                .expect("dynamic cache mutex poisoned");
            if cache.len() >= MAX_TABLES {
                cache.clear();
            }
            cache.insert(key, options.clone());
            Ok(options)
        } else {
            // Not memoized: a transient failure is retried next time.
            Ok(Vec::new())
        }
    }

    /// Live options of one referenced handler (unfiltered; see
    /// `resolve_dynamic_options` for context-aware filtering).
    pub async fn dynamic_options(
        &self,
        handler: &[u32],
        max_options: usize,
    ) -> Result<Vec<JgDynamicOption>, BackendError> {
        let rows = self.dynamic_option_rows(handler, max_options).await?;
        Ok(rows
            .into_iter()
            .take(max_options.min(4096))
            .map(|row| JgDynamicOption {
                value: row.value,
                label: row.label,
            })
            .collect())
    }

    /// Context-aware option resolution for one field definition:
    /// static sources apply `enumfilter` predicates against `ctx`;
    /// dynamic sources fetch (cached) candidate rows and gate each
    /// handler's rows by its declared `pred` (candidate row context
    /// overlaid on `ctx`; only `True` survives — `Unknown` excludes).
    /// Declared sentinel/fallback members come first; results are
    /// deduplicated by value in declaration order.
    pub async fn resolve_dynamic_options(
        &self,
        def: &JgFieldDef,
        ctx: &JgEvalContext,
        max_options: usize,
    ) -> Result<Vec<JgDynamicOption>, BackendError> {
        let mut out: Vec<JgDynamicOption> = Vec::new();
        let mut seen: Vec<JgEnumValue> = Vec::new();
        let mut push_opt = |value: JgEnumValue, label: String, out: &mut Vec<JgDynamicOption>| {
            if !seen.contains(&value) {
                seen.push(value.clone());
                out.push(JgDynamicOption { value, label });
            }
        };
        match &def.options {
            JgOptionSource::Static(_) => {
                for variant in def.filtered_variants(ctx) {
                    push_opt(variant.value, variant.label, &mut out);
                }
            }
            JgOptionSource::Dynamic(source) => {
                for variant in &source.fallback_variants {
                    push_opt(variant.value.clone(), variant.label.clone(), &mut out);
                }
                for (idx, handler) in source.handlers.iter().enumerate() {
                    let rows = self
                        .dynamic_option_rows(handler, max_options)
                        .await
                        .unwrap_or_default();
                    let pred = source.handler_predicates.get(idx).and_then(|p| p.as_ref());
                    for row in rows {
                        if let Some(pred) = pred {
                            let row_ctx = JgEvalContext::from_attributes(&row.row).overlay(ctx);
                            let operand = match &row.value {
                                JgEnumValue::Number(n) => JgValue::U32(*n as u32),
                                JgEnumValue::Text(t) => JgValue::Str(t.clone()),
                            };
                            if eval_predicate(pred, Some(&operand), &row_ctx) != JgPredResult::True
                            {
                                continue;
                            }
                        }
                        push_opt(row.value, row.label, &mut out);
                    }
                }
            }
            JgOptionSource::Unresolved(_) | JgOptionSource::None => {}
        }
        Ok(out.into_iter().take(max_options.min(4096)).collect())
    }

    /// One bounded native getall against a referenced handler.
    async fn fetch_dynamic_option_rows(
        &self,
        handler: &[u32],
        limit: usize,
    ) -> Result<Vec<JgDynamicOptionRow>, BackendError> {
        let entry = {
            let catalog = self.jg_catalog.lock().expect("jg catalog mutex poisoned");
            catalog.by_handler(handler).cloned()
        };
        let Some(entry) = entry else {
            self.trace.push(format!(
                "dynamic options {handler:?}: handler not in JG catalog"
            ));
            return Ok(Vec::new());
        };
        let request_id = self.next_request.fetch_add(1, Ordering::Relaxed);
        let receiver = self.register(request_id, entry.fields.clone());
        let mut stream = M2Stream {
            request_id,
            sys_to: handler.to_vec(),
            receiver,
            pending: self.pending.clone(),
            outbound: self.outbound.clone(),
            finished: false,
            cancel_on_drop: true,
            idle_complete: true,
            saw_record: false,
        };
        self.outbound
            .send(Outbound::Message(jg_getall_message(handler, request_id)))
            .map_err(|_| BackendError::Closed)?;
        let mut label_keys: Vec<String> = Vec::new();
        if let Some(nameval) = &entry.nameval {
            label_keys.push(nameval.clone());
        }
        if !label_keys.iter().any(|k| k == "name") {
            label_keys.push(String::from("name"));
        }
        let mut options: Vec<JgDynamicOptionRow> = Vec::new();
        let collect = async {
            loop {
                match stream.next().await {
                    Some(ApiReply::Record(row)) => {
                        let label = entry
                            .nameval_expr
                            .as_ref()
                            .and_then(|expr| expr.eval(&row))
                            .or_else(|| {
                                label_keys
                                    .iter()
                                    .find_map(|k| row.get(k))
                                    .filter(|v| !v.is_empty())
                                    .cloned()
                            });
                        let Some(label) = label else { continue };
                        let value = match row.get(".id").and_then(|v| v.parse::<i64>().ok()) {
                            Some(id) => JgEnumValue::Number(id),
                            None => JgEnumValue::Text(label.clone()),
                        };
                        if !options.iter().any(|o| o.value == value) {
                            options.push(JgDynamicOptionRow {
                                value,
                                label,
                                row: row.clone(),
                            });
                            if options.len() >= limit {
                                break;
                            }
                        }
                    }
                    Some(ApiReply::Done { .. }) | None => break,
                    Some(ApiReply::Error(err)) => {
                        return Err(BackendError::Session(SessionError::Protocol(err)))
                    }
                }
            }
            Ok::<(), BackendError>(())
        };
        match tokio::time::timeout(std::time::Duration::from_secs(5), collect).await {
            Ok(Ok(())) => Ok(options),
            Ok(Err(err)) => Err(err),
            Err(_) => Err(BackendError::TerminalTimeout),
        }
    }

    /// Read one singleton (`item`) window row via get-singleton,
    /// bounded by a 5-second timeout. `None` on any failure.
    async fn fetch_singleton_row(
        &self,
        handler: &[u32],
        fields: HashMap<u32, JgFieldDef>,
    ) -> Option<crate::session::RosAttributes> {
        let request_id = self.next_request.fetch_add(1, Ordering::Relaxed);
        let receiver = self.register(request_id, fields);
        let mut stream = M2Stream {
            request_id,
            sys_to: handler.to_vec(),
            receiver,
            pending: self.pending.clone(),
            outbound: self.outbound.clone(),
            finished: false,
            cancel_on_drop: true,
            idle_complete: true,
            saw_record: false,
        };
        if self
            .outbound
            .send(Outbound::Message(jg_singleton_message(handler, request_id)))
            .is_err()
        {
            return None;
        }
        let collect = async {
            match stream.next().await {
                Some(ApiReply::Record(row)) => Some(row),
                _ => None,
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), collect)
            .await
            .ok()
            .flatten()
    }

    /// Collect raw embedded record messages from one native getall,
    /// following continuation pagination. Bounded by `max_records`,
    /// an overall budget, and a page cap; the returned end reason
    /// states exactly how collection stopped so callers never have
    /// to guess whether zero records means "empty" or "unknown".
    pub(crate) async fn collect_raw_getall(
        &self,
        sys_to: &[u32],
        fields: HashMap<u32, JgFieldDef>,
        max_records: usize,
    ) -> Result<RawGetallOutcome, BackendError> {
        self.collect_raw_getall_inner(
            sys_to,
            fields,
            max_records,
            Duration::from_secs(10),
            Duration::from_secs(2),
            256,
        )
        .await
    }

    async fn collect_raw_getall_inner(
        &self,
        sys_to: &[u32],
        fields: HashMap<u32, JgFieldDef>,
        max_records: usize,
        budget: Duration,
        idle: Duration,
        max_pages: usize,
    ) -> Result<RawGetallOutcome, BackendError> {
        let request_id = self.next_request.fetch_add(1, Ordering::Relaxed);
        let receiver = self.register_raw(request_id, fields);
        let mut stream = M2Stream {
            request_id,
            sys_to: sys_to.to_vec(),
            receiver,
            pending: self.pending.clone(),
            outbound: self.outbound.clone(),
            finished: false,
            cancel_on_drop: true,
            idle_complete: true,
            saw_record: false,
        };
        self.set_execution_source(ExecutionSource::JgCatalog);
        self.outbound
            .send(Outbound::Message(jg_getall_message(sys_to, request_id)))
            .map_err(|_| BackendError::Closed)?;
        let max_records = max_records.clamp(1, 4096);
        let mut records: Vec<M2Message> = Vec::new();
        let mut pages: usize = 0;
        let mut continuation_observed = false;
        let mut awaiting_followup = false;
        let deadline = std::time::Instant::now() + budget;
        let end = loop {
            if records.len() >= max_records {
                break RawGetallEnd::RecordLimit;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                break RawGetallEnd::TimedOut;
            }
            // Silence policy (centralised here, not per-handler):
            // first page may be slow, so it waits out the budget;
            // after records arrive, M2Stream-style idle completion
            // applies — except while a continuation follow-up is
            // outstanding, where silence means the next page is
            // late and the wait is the remaining budget.
            let wait = if awaiting_followup || records.is_empty() {
                remaining
            } else {
                remaining.min(idle)
            };
            match tokio::time::timeout(wait, stream.receiver.recv()).await {
                Ok(Some(M2Reply::RawRecord(message))) => {
                    records.push(message);
                    stream.saw_record = true;
                }
                Ok(Some(M2Reply::PageEnd { continuation })) => {
                    pages += 1;
                    if continuation.is_empty() {
                        break RawGetallEnd::LastPage;
                    }
                    continuation_observed = true;
                    if pages >= max_pages {
                        break RawGetallEnd::PageLimit;
                    }
                    let followup =
                        jg_getall_message_with_continuation(sys_to, request_id, &continuation);
                    if self.outbound.send(Outbound::Message(followup)).is_err() {
                        break RawGetallEnd::Failed(String::from(
                            "multiplexer outbound closed during pagination",
                        ));
                    }
                    awaiting_followup = true;
                }
                Ok(Some(M2Reply::Record(_))) => {
                    // Formatted rows cannot occur on a raw registration;
                    // preserve what arrived and report incompleteness
                    // rather than inventing data.
                    break RawGetallEnd::FormattedRow;
                }
                Ok(Some(M2Reply::Done)) => break RawGetallEnd::Done,
                Ok(Some(M2Reply::Trap(err))) => break RawGetallEnd::Trap(err),
                Ok(None) => break RawGetallEnd::ChannelClosed,
                Err(_) => {
                    break if awaiting_followup || records.is_empty() {
                        RawGetallEnd::TimedOut
                    } else {
                        RawGetallEnd::IdleAfterRecords
                    };
                }
            }
        };
        Ok(RawGetallOutcome {
            messages: records,
            end,
            pages,
            continuation_observed,
        })
    }

    /// Collect the single raw record of an `item` singleton window.
    pub(crate) async fn collect_raw_singleton(
        &self,
        sys_to: &[u32],
        fields: HashMap<u32, JgFieldDef>,
    ) -> Result<(Option<M2Message>, bool), BackendError> {
        let request_id = self.next_request.fetch_add(1, Ordering::Relaxed);
        let receiver = self.register_raw(request_id, fields);
        let mut stream = M2Stream {
            request_id,
            sys_to: sys_to.to_vec(),
            receiver,
            pending: self.pending.clone(),
            outbound: self.outbound.clone(),
            finished: false,
            cancel_on_drop: true,
            idle_complete: true,
            saw_record: false,
        };
        self.set_execution_source(ExecutionSource::JgCatalog);
        self.outbound
            .send(Outbound::Message(jg_singleton_message(sys_to, request_id)))
            .map_err(|_| BackendError::Closed)?;
        match tokio::time::timeout(std::time::Duration::from_secs(5), stream.receiver.recv()).await
        {
            Ok(Some(M2Reply::RawRecord(message))) => Ok((Some(message), true)),
            Ok(Some(M2Reply::Done)) | Ok(None) => Ok((None, true)),
            Ok(Some(M2Reply::Trap(err))) => Err(BackendError::Session(SessionError::Protocol(
                ProtocolError::Trap {
                    message: err,
                    category: String::from("m2"),
                },
            ))),
            Ok(Some(M2Reply::Record(_))) => Ok((None, false)),
            Ok(Some(M2Reply::PageEnd { .. })) => Ok((None, false)),
            Err(_) => Ok((None, false)),
        }
    }

    /// Router clock context, fetched once from the board `[24,2]` and
    /// clock `[24,0]` singletons and cached for the connection (boot
    /// does not move; uptime advances by local elapsed). `None` parts
    /// stay `None` — callers keep raw representations.
    pub async fn clock_context(&self) -> Option<RouterClockContext> {
        if let Some(ctx) = self
            .clock_cache
            .lock()
            .expect("clock cache mutex poisoned")
            .clone()
        {
            return Some(ctx);
        }
        let item_fields = |handler: &[u32]| {
            let catalog = self.jg_catalog.lock().expect("jg catalog mutex poisoned");
            catalog
                .item_by_handler(handler)
                .map(|item| item.fields.iter().map(|d| (d.key, d.clone())).collect())
                .unwrap_or_default()
        };
        let board_before = std::time::Instant::now();
        let board = self
            .fetch_singleton_row(&[24, 2], item_fields(&[24, 2]))
            .await;
        let board_at = board_before + (std::time::Instant::now() - board_before) / 2;
        let clock_before = std::time::Instant::now();
        let clock = self
            .fetch_singleton_row(&[24, 0], item_fields(&[24, 0]))
            .await;
        let clock_at = clock_before + (std::time::Instant::now() - clock_before) / 2;
        let uptime_hundredths = board.as_ref().and_then(|row| {
            row.get("jiffies")
                .and_then(|v| v.parse::<i64>().ok())
                .or_else(|| row.get("uptime").and_then(|v| parse_duration_hundredths(v)))
        });
        let router_now = clock
            .as_ref()
            .and_then(|row| row.get("key_7").and_then(|v| v.parse::<i64>().ok()))
            .filter(|v| *v > 0);
        let gmt_offset = clock
            .as_ref()
            .and_then(|row| row.get("gmt-offset"))
            .and_then(|v| parse_gmt_offset(v));
        let boot = match (router_now, uptime_hundredths) {
            (Some(now), Some(since_boot)) => {
                let between =
                    i64::try_from(clock_at.saturating_duration_since(board_at).as_millis())
                        .unwrap_or(0)
                        / 10;
                Some(now * 100 + 50 - since_boot - between)
            }
            _ => None,
        };
        let ctx = RouterClockContext {
            boot_epoch_hundredths: boot,
            uptime_hundredths_at_fetch: uptime_hundredths,
            router_now_epoch: router_now,
            gmt_offset_secs: gmt_offset,
            fetched_at: board_at,
        };
        if ctx.boot_epoch_hundredths.is_none() && ctx.uptime_hundredths_at_fetch.is_none() {
            self.trace.push(String::from(
                "clock context unreadable, relative values stay raw",
            ));
            return None;
        }
        *self.clock_cache.lock().expect("clock cache mutex poisoned") = Some(ctx.clone());
        Some(ctx)
    }

    /// Cached clock context without fetching (for synchronous paths).
    pub fn cached_clock_context(&self) -> Option<RouterClockContext> {
        self.clock_cache
            .lock()
            .expect("clock cache mutex poisoned")
            .clone()
    }

    /// Resolve dynamic-enum fields in already-decoded JG rows against
    /// live referenced tables (bounded, cached). Unknown values keep
    /// their raw text; failures never make records unreadable.
    pub(crate) async fn resolve_dynamic_row_values(
        &self,
        fields: &HashMap<u32, JgFieldDef>,
        rows: &mut [RosAttributes],
    ) {
        let dynamic_defs: Vec<&JgFieldDef> = fields
            .values()
            .filter(|def| def.options.is_dynamic())
            .collect();
        if dynamic_defs.is_empty() {
            return;
        }
        for row in rows.iter_mut() {
            let ctx = JgEvalContext::from_attributes(row);
            for def in &dynamic_defs {
                let Some(raw) = row.get(&def.name).cloned() else {
                    continue;
                };
                let options = self
                    .resolve_dynamic_options(def, &ctx, 1024)
                    .await
                    .unwrap_or_default();
                if options.is_empty() {
                    continue;
                }
                let resolved: Vec<String> = raw
                    .split(',')
                    .map(|token| {
                        let token = token.trim();
                        let Ok(id) = token.parse::<i64>() else {
                            return token.to_string();
                        };
                        match options.iter().find(|o| o.value == JgEnumValue::Number(id)) {
                            Some(option) => option.label.clone(),
                            None => token.to_string(),
                        }
                    })
                    .collect();
                let joined = resolved.join(",");
                if joined != raw {
                    row.insert(def.name.clone(), joined);
                }
            }
        }
    }

    /// Open the mproxy plugin list and return the raw text.
    pub async fn jg_plugin_list_raw(&self) -> Result<Vec<u8>, BackendError> {
        let handle = self.mproxy_open("list").await?;
        let raw = self.mproxy_read_all(handle).await;
        let _ = self.mproxy_close(handle).await;
        raw
    }

    /// Parse the mproxy plugin list into plugin entries.
    pub async fn jg_plugin_list(&self) -> Result<Vec<JgPlugin>, BackendError> {
        let raw = self.jg_plugin_list_raw().await?;
        // The list payload itself may be hex-encoded `raw:` data.
        let text = match String::from_utf8_lossy(&raw) {
            Cow::Borrowed(s) if s.starts_with("raw:") => hex_decode(&s[4..])
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                .unwrap_or_default(),
            other => other.into_owned(),
        };
        let plugins = parse_jg_plugin_list(text.as_bytes());
        Ok(plugins)
    }

    /// Download one raw bundle by unique file name.
    pub async fn jg_bundle_raw(&self, unique: &str) -> Result<Vec<u8>, BackendError> {
        if unique.is_empty()
            || unique.len() > 255
            || unique.contains('/')
            || unique.contains('\\')
            || unique.contains("..")
        {
            return Err(BackendError::UnsupportedCommand);
        }
        // Bundles are served as gzip files under the version-stamped name;
        // plain `.jg` opens fail with "cannot open source file".
        let gz = format!("{unique}.gz");
        match self.mproxy_open(&gz).await {
            Ok(handle) => {
                let raw = self.mproxy_read_all(handle).await;
                let _ = self.mproxy_close(handle).await;
                raw
            }
            Err(open_err) => {
                // Fall back to the plain unique name for servers without .gz.
                let handle = self.mproxy_open(unique).await.map_err(|_| open_err)?;
                let raw = self.mproxy_read_all(handle).await;
                let _ = self.mproxy_close(handle).await;
                raw
            }
        }
    }

    /// Refresh the JG catalog from live mproxy bundles.
    pub async fn refresh_jg_catalog(&self) -> Result<JgRefreshReport, BackendError> {
        let plugins = self.jg_plugin_list().await?;
        let expected_jg = plugins
            .iter()
            .filter(|plugin| plugin.unique.to_ascii_lowercase().ends_with(".jg"))
            .count();
        let mut report = JgRefreshReport {
            plugins: plugins.len(),
            ..Default::default()
        };
        let mut total_bytes = 0usize;
        let mut bundles: Vec<Vec<JgParsedEntry>> = Vec::new();
        let mut item_bundles: Vec<Vec<JgQuickSetItem>> = Vec::new();
        // Download bundles concurrently in bounded batches: mproxy
        // handles are independent and the multiplexer correlates
        // replies by request id. Sequential download measured
        // ~47-53 s cold (both generations), exceeding the backend
        // catalog timeout on every cold connect. Decode/merge
        // below stays sequential in plugin order, so the merged
        // catalog is identical.
        let jg_plugins: Vec<&JgPlugin> = plugins
            .iter()
            .filter(|plugin| plugin.unique.to_ascii_lowercase().ends_with(".jg"))
            .collect();
        let mut downloaded: Vec<Option<Vec<u8>>> = Vec::with_capacity(jg_plugins.len());
        for chunk in jg_plugins.chunks(4) {
            let results = futures::future::join_all(
                chunk
                    .iter()
                    .map(|plugin| self.jg_bundle_raw(&plugin.unique)),
            )
            .await;
            downloaded.extend(results.into_iter().map(|r| r.ok()));
        }
        for (plugin, raw_opt) in jg_plugins.iter().zip(downloaded.iter()) {
            let Some(raw) = raw_opt else {
                continue;
            };
            report.opened += 1;
            let raw = raw.clone();
            total_bytes += raw.len();
            if total_bytes > MPROXY_MAX_REFRESH {
                break;
            }
            match decode_jg_bundle_full(&raw) {
                Ok((mut entries, mut items)) => {
                    report.decoded += 1;
                    for entry in &mut entries {
                        entry.source.clone_from(&plugin.unique);
                    }
                    fn stamp(items: &mut [JgQuickSetItem], source: &str) {
                        for item in items {
                            item.source = source.to_string();
                            stamp(&mut item.children, source);
                        }
                    }
                    stamp(&mut items, &plugin.unique);
                    report.per_plugin.push(JgPluginCoverage {
                        name: plugin.name.clone(),
                        unique: plugin.unique.clone(),
                        decoded: true,
                        handlers: entries.iter().filter(|e| !e.sys_to.is_empty()).count(),
                        schemas: entries.iter().filter(|e| !e.fields.is_empty()).count(),
                        fields: entries.iter().map(|e| e.fields.len()).sum(),
                        static_enums: entries
                            .iter()
                            .flat_map(|e| e.fields.iter())
                            .filter(|d| matches!(d.options, JgOptionSource::Static(_)))
                            .count(),
                        dynamic_enums: entries
                            .iter()
                            .flat_map(|e| e.fields.iter())
                            .filter(|d| d.options.is_dynamic())
                            .count(),
                        unresolved: entries
                            .iter()
                            .flat_map(|e| e.fields.iter())
                            .filter(|d| matches!(d.options, JgOptionSource::Unresolved(_)))
                            .count(),
                        quickset_items: items.len(),
                    });
                    bundles.push(entries);
                    item_bundles.push(items);
                }
                Err(_) => {
                    report.per_plugin.push(JgPluginCoverage {
                        name: plugin.name.clone(),
                        unique: plugin.unique.clone(),
                        decoded: false,
                        ..Default::default()
                    });
                    continue;
                }
            }
        }
        // Two-pass build over the last known-good catalog: direct
        // registrations first (generic definitions win label conflicts),
        // then inheritance resolution. Order-independent for generic
        // anchors; unresolved references are reported, never guessed.
        let existing = self
            .jg_catalog
            .lock()
            .expect("jg catalog mutex poisoned")
            .clone();
        let (catalog, unresolved, conflicts) =
            merge_parsed_bundles_full(&existing, &bundles, &item_bundles);
        report.entries = catalog.len();
        report.bytes = total_bytes;
        report.unresolved.clone_from(&unresolved);
        report.conflicts.clone_from(&conflicts);
        report.coverage = catalog.coverage();
        report.static_enums = report.coverage.static_enums;
        report.dynamic_enums = report.coverage.dynamic_enums;
        report.unresolved_dynamic = catalog.unresolved_dynamic_sources();
        // Handler completeness only: schema/dynamic coverage stays
        // visible separately above instead of collapsing into `complete`.
        report.complete = report.decoded == expected_jg && unresolved.is_empty();
        for line in &unresolved {
            self.trace.push(format!("jg unresolved: {line}"));
        }
        for line in &conflicts {
            self.trace.push(format!("jg conflict: {line}"));
        }
        // Refreshed schemas invalidate cached dynamic options/clock.
        self.dynamic_cache
            .lock()
            .expect("dynamic cache mutex poisoned")
            .clear();
        *self.clock_cache.lock().expect("clock cache mutex poisoned") = None;
        *self.jg_catalog.lock().expect("jg catalog mutex poisoned") = catalog;
        Ok(report)
    }

    /// Send one mproxy command and collect the raw user-namespace payloads
    /// plus the session handle from the reply.
    async fn mproxy_command(
        &self,
        cmd: u32,
        handle: Option<u8>,
        file: Option<&str>,
    ) -> Result<(Option<u8>, Vec<Vec<u8>>), BackendError> {
        // execute_raw assigns the SYS_REQID; do not set one here or the
        // message would carry two correlation ids.
        let mut message = M2Message::new();
        message
            .push(M2Key::SYS_TO, M2Value::U32Array(MPROXY_TO.to_vec()))
            .push(M2Key::SYS_FROM, M2Value::U32Array(CLIENT_FROM.to_vec()))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(M2Key::SYS_CMD, M2Value::U32(cmd));
        if let Some(handle) = handle {
            message.push(M2Key::SESSION_ID, M2Value::U8(handle));
        }
        if let Some(file) = file {
            message.push(
                M2Key::new(NS_USER, MPROXY_KEY_FILE),
                M2Value::Str(file.to_string()),
            );
        }
        if cmd == MPROXY_READ {
            message.push(
                M2Key::new(NS_USER, MPROXY_KEY_CHUNK),
                M2Value::U32(MPROXY_CHUNK),
            );
        }
        let mut stream = self.execute_raw(message).await?;
        let mut session_handle = None;
        let mut chunks = Vec::new();
        loop {
            match stream.next().await {
                Some(ApiReply::Record(row)) => {
                    if let Some(value) = row.get("session_id") {
                        if let Ok(parsed) = value.parse::<u8>() {
                            session_handle = Some(parsed);
                        }
                    }
                    // File data arrives only under user key_3. Other
                    // user keys in the reply (e.g. key_4 bool `true`)
                    // are status echoes, not payload; collecting them
                    // in HashMap order corrupts multi-read transfers.
                    if let Some(value) = row.get("key_3") {
                        chunks.push(value.clone().into_bytes());
                    }
                }
                Some(ApiReply::Done { .. }) | None => break,
                Some(ApiReply::Error(err)) => {
                    return Err(BackendError::Session(SessionError::Protocol(err)));
                }
            }
        }
        Ok((session_handle, chunks))
    }

    async fn mproxy_open(&self, name: &str) -> Result<u8, BackendError> {
        let (handle, _) = self
            .mproxy_command(MPROXY_OPEN_STATIC, None, Some(name))
            .await?;
        handle.ok_or(BackendError::UnsupportedCommand)
    }

    /// Read a whole file handle until the server stops returning data.
    ///
    /// The raw payload arrives as one or more `raw:`-prefixed hex strings
    /// in user keys; concatenate and hex-decode them.
    async fn mproxy_read_all(&self, handle: u8) -> Result<Vec<u8>, BackendError> {
        let mut out = Vec::new();
        loop {
            let (_, chunks) = self.mproxy_command(MPROXY_READ, Some(handle), None).await?;
            if chunks.is_empty() {
                break;
            }
            let mut got = 0usize;
            for chunk in chunks {
                let bytes = chunk;
                if let Some(text) = String::from_utf8_lossy(&bytes).strip_prefix("raw:") {
                    if let Some(decoded) = hex_decode(text) {
                        got += decoded.len();
                        out.extend_from_slice(&decoded);
                    }
                } else {
                    got += bytes.len();
                    out.extend_from_slice(&bytes);
                }
                if out.len() > MPROXY_MAX_BUNDLE {
                    return Err(BackendError::TerminalOutputTooLarge);
                }
            }
            // A short chunk signals end-of-file.
            if got < MPROXY_CHUNK as usize {
                break;
            }
        }
        Ok(out)
    }

    async fn mproxy_close(&self, handle: u8) -> Result<(), BackendError> {
        let _ = self
            .mproxy_command(MPROXY_CLOSE, Some(handle), None)
            .await?;
        Ok(())
    }

    /// Number of commands served by the mepty fallback.
    pub fn fallback_count(&self) -> usize {
        self.fallback_count.load(Ordering::Relaxed)
    }

    /// Shared wire-trace toggle and buffer.
    pub fn trace_handle(&self) -> M2TraceHandle {
        self.trace.clone()
    }

    /// Send a raw M2 message (a request id is appended) and return its stream.
    pub async fn execute_raw(
        &self,
        mut message: M2Message,
    ) -> Result<Box<dyn BackendStream>, BackendError> {
        let request_id = self.next_request.fetch_add(1, Ordering::Relaxed);
        let sys_to = match message.get(M2Key::SYS_TO) {
            Some(M2Value::U32Array(values)) => values.clone(),
            _ => Vec::new(),
        };
        message.push(M2Key::SYS_REQID, M2Value::U8(request_id as u8));
        let receiver = self.register(request_id, HashMap::new());
        self.outbound
            .send(Outbound::Message(message))
            .map_err(|_| BackendError::Closed)?;
        Ok(Box::new(M2Stream {
            request_id,
            sys_to,
            receiver,
            pending: self.pending.clone(),
            outbound: self.outbound.clone(),
            finished: false,
            cancel_on_drop: true,
            idle_complete: true,
            saw_record: false,
        }))
    }

    /// Shared RouterOS version slot.
    pub fn version_handle(&self) -> Arc<Mutex<RouterVersion>> {
        self.router_version.clone()
    }

    /// Native JG getall for a print command word, when the JG catalog
    /// resolves the path. Returns `None` when no JG handler applies
    /// (non-print verb or unresolved path), leaving mepty fallback.
    async fn jg_getall_stream(
        &self,
        command_word: &[u8],
        request_id: u32,
    ) -> Result<Option<M2Stream>, BackendError> {
        let command = String::from_utf8_lossy(command_word).into_owned();
        let mut segments: Vec<&str> = command
            .trim_end_matches('/')
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        let verb = segments
            .last()
            .and_then(|segment| M2Verb::parse(segment))
            .unwrap_or(M2Verb::Print);
        if verb != M2Verb::Print {
            return Ok(None);
        }
        if segments
            .last()
            .and_then(|segment| M2Verb::parse(segment))
            .is_some()
        {
            segments.pop();
        }
        let path = format!("/{}", segments.join("/"));
        // Strict resolution: a tied flexible match must never pick
        // an arbitrary handler for a native listing; `None` falls
        // through to the mepty fallback in the caller.
        let entry = self
            .jg_catalog
            .lock()
            .expect("jg catalog mutex poisoned")
            .resolve_strict(&path)
            .cloned();
        let Some(entry) = entry else {
            return Ok(None);
        };
        // Prime the router clock context once per connection so
        // relative-date/age fields render from the real boot epoch.
        let _ = self.clock_context().await;
        let message = jg_getall_message(&entry.sys_to, request_id);
        let receiver = self.register(request_id, entry.fields.clone());
        self.outbound
            .send(Outbound::Message(message))
            .map_err(|_| BackendError::Closed)?;
        self.set_execution_source(ExecutionSource::JgCatalog);
        self.trace.push(format!(
            "jg dispatch path={path} sys_to={:?} reqid={request_id}",
            entry.sys_to
        ));
        Ok(Some(M2Stream {
            request_id,
            sys_to: entry.sys_to.clone(),
            receiver,
            pending: self.pending.clone(),
            outbound: self.outbound.clone(),
            finished: false,
            cancel_on_drop: true,
            idle_complete: true,
            saw_record: false,
        }))
    }

    /// Next request id that will be assigned.
    pub fn next_request_id(&self) -> u32 {
        self.next_request.load(Ordering::Relaxed)
    }

    fn register(
        &self,
        request_id: u32,
        fields: HashMap<u32, JgFieldDef>,
    ) -> UnboundedReceiver<M2Reply> {
        self.register_impl(request_id, fields, false)
    }

    fn register_raw(
        &self,
        request_id: u32,
        fields: HashMap<u32, JgFieldDef>,
    ) -> UnboundedReceiver<M2Reply> {
        self.register_impl(request_id, fields, true)
    }

    fn register_impl(
        &self,
        request_id: u32,
        fields: HashMap<u32, JgFieldDef>,
        raw: bool,
    ) -> UnboundedReceiver<M2Reply> {
        let (sender, receiver) = mpsc::unbounded_channel();
        let clock = self
            .clock_cache
            .lock()
            .expect("clock cache mutex poisoned")
            .clone();
        self.pending.lock().expect("pending mutex poisoned").insert(
            request_id,
            Pending {
                sender,
                fields,
                clock,
                raw,
            },
        );
        receiver
    }

    /// Retain the password for the mepty terminal login.
    pub fn set_auth_password(&self, password: SecretString) {
        *self.auth_password.lock().expect("password mutex poisoned") = Some(password);
    }

    async fn request_message(
        &self,
        message: M2Message,
        fields: HashMap<u32, JgFieldDef>,
    ) -> Result<M2Stream, BackendError> {
        let request_id = message
            .get_u32(M2Key::SYS_REQID)
            .ok_or(BackendError::Closed)?;
        let receiver = self.register(request_id, fields);
        self.outbound
            .send(Outbound::Message(message))
            .map_err(|_| BackendError::Closed)?;
        Ok(M2Stream {
            request_id,
            sys_to: Vec::new(),
            receiver,
            pending: self.pending.clone(),
            outbound: self.outbound.clone(),
            finished: false,
            cancel_on_drop: true,
            idle_complete: true,
            saw_record: false,
        })
    }

    async fn ensure_terminal(&self) -> Result<(), BackendError> {
        if self.terminal.lock().await.session_id.is_some() {
            return Ok(());
        }

        let password = self
            .auth_password
            .lock()
            .expect("password mutex poisoned")
            .clone()
            .ok_or(BackendError::Closed)?;
        let request_id = self.next_request.fetch_add(1, Ordering::Relaxed);

        let mut inner = M2Message::new();
        inner.push(M2Key::new(NS_USER, 1), M2Value::U8(0));

        let mut message = M2Message::new();
        message
            .push(M2Key::SYS_TO, M2Value::U32Array(MEPTY_TO.to_vec()))
            .push(M2Key::SYS_FROM, M2Value::U32Array(CLIENT_FROM.to_vec()))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(M2Key::new(NS_USER, 5), M2Value::U32(512))
            .push(M2Key::new(NS_USER, 6), M2Value::U32(64))
            .push(M2Key::new(NS_USER, 8), M2Value::U8(0))
            .push(M2Key::SYS_REQID, M2Value::U8(request_id as u8))
            .push(M2Key::SYS_CMD, M2Value::U32(MEPTY_LOGIN))
            .push(M2Key::new(NS_USER, 11), M2Value::Message(inner))
            .push(M2Key::new(NS_USER, 7), M2Value::Str(String::from("vt102")))
            .push(
                M2Key::new(NS_USER, 1),
                M2Value::Str(password.expose_secret().to_string()),
            );

        let mut stream = self.request_message(message, HashMap::new()).await?;
        let mut session_id = None;
        while let Some(reply) = stream.next().await {
            match reply {
                ApiReply::Record(row) => {
                    if let Some(id) = row.get("session_id").and_then(|id| id.parse::<u8>().ok()) {
                        session_id = Some(id);
                    }
                }
                ApiReply::Done { .. } => break,
                ApiReply::Error(err) => {
                    return Err(BackendError::Session(SessionError::Protocol(err)));
                }
            }
        }

        let session_id = session_id.ok_or(BackendError::Closed)?;
        self.terminal.lock().await.session_id = Some(session_id);
        Ok(())
    }

    /// Run one CLI command through mepty and return its raw terminal output.
    pub async fn terminal_exec(&self, command: &str) -> Result<String, BackendError> {
        let _exec = self.terminal_exec.lock().await;
        self.ensure_terminal().await?;

        let mut terminal = self.terminal.lock().await;
        let session_id = terminal.session_id.ok_or(BackendError::Closed)?;
        let counter = terminal.send_counter;
        let bytes = format!("{command}\n").into_bytes();
        terminal.send_counter = terminal.send_counter.wrapping_add(bytes.len() as u32);

        let data = mepty_data_message(session_id, counter, Some(bytes));
        let _ = self.outbound.send(Outbound::Message(data));

        let mut raw = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(BackendError::TerminalTimeout);
            }
            let receiver = terminal.receiver.as_mut().ok_or(BackendError::Closed)?;
            let chunk = tokio::time::timeout(remaining, receiver.recv())
                .await
                .map_err(|_| BackendError::TerminalTimeout)?
                .ok_or(BackendError::Closed)?;
            terminal.recv_counter = terminal.recv_counter.wrapping_add(chunk.len() as u32);

            let ack = mepty_data_message(session_id, terminal.recv_counter, None);
            let _ = self.outbound.send(Outbound::Message(ack));

            raw.push_str(&String::from_utf8_lossy(&chunk));
            if raw.len() > 4 * 1024 * 1024 {
                return Err(BackendError::TerminalOutputTooLarge);
            }
            if raw.contains("<<<RB_END>>>") {
                break;
            }
        }

        self.trace.push(format!(
            "terminal raw: {}",
            raw.replace('\n', "\\n").replace('\r', "\\r")
        ));
        Ok(extract_sentinel(&strip_ansi(&raw)))
    }
    /// Execute an as-value expression over mepty and parse its rows.
    pub async fn terminal_as_value(
        &self,
        script: &str,
    ) -> Result<Vec<RosAttributes>, BackendError> {
        let output = self.terminal_exec(script).await?;
        let rows = parse_routeros_as_value(&output);
        self.trace.push(format!(
            "terminal rows: {} from {} bytes",
            rows.len(),
            output.len()
        ));
        Ok(rows)
    }
}

impl<S> crate::transport::M2Transport<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// Turn an authenticated transport into a multiplexed backend.
    pub fn into_multiplexer(
        self,
        catalog: Arc<Mutex<M2Catalog>>,
        jg_catalog: Arc<Mutex<JgCatalog>>,
    ) -> M2Multiplexer {
        let (stream, buffer, crypto, auth_password) = self.into_parts();
        let multiplexer = M2Multiplexer::start(stream, buffer, crypto, catalog, jg_catalog);
        if let Some(password) = auth_password {
            multiplexer.set_auth_password(password);
        }
        multiplexer
    }
}

async fn reader_loop<R: AsyncRead + Unpin>(
    mut reader: R,
    mut buffer: Vec<u8>,
    crypto: Arc<Mutex<Option<EncryptedStream>>>,
    pending: Arc<Mutex<HashMap<u32, Pending>>>,
    trace: M2TraceHandle,
    terminal_tx: UnboundedSender<Vec<u8>>,
) {
    loop {
        match read_m2_frame(&mut reader, &mut buffer, &crypto).await {
            Ok(Some(message)) => {
                trace.push(trace_message("RX", &message));
                route_message(&pending, &terminal_tx, message);
            }
            Ok(None) => break,
            Err(err) => {
                trace.push(format!("read error: {err}"));
                break;
            }
        }
    }

    let drained: Vec<Pending> = pending
        .lock()
        .expect("pending mutex poisoned")
        .drain()
        .map(|(_, entry)| entry)
        .collect();
    for entry in drained {
        let _ = entry
            .sender
            .send(M2Reply::Trap(String::from("M2 connection closed")));
    }
}

/// Full M2 key id `(namespace << 16) | key` for a TLV entry.
pub(crate) fn full_key_id(key: M2Key) -> u32 {
    ((key.namespace as u32) << 16) | key.key as u32
}

/// Schema name for a wire field: JG definition first, then the
/// protocol well-known session keys (`.id`, `comment`), then the
/// numeric fallback `key_<full id>` (unchanged for namespace-0 fields).
fn schema_field_name(defs: &HashMap<u32, JgFieldDef>, key: M2Key) -> String {
    let full = full_key_id(key);
    if let Some(def) = defs.get(&full) {
        return def.name.clone();
    }
    match full {
        0x00FE_0001 => String::from(".id"),
        0x00FE_0009 => String::from("comment"),
        _ => format!("key_{full}"),
    }
}

/// Exact unsigned interpretation of a numeric wire value.
fn wire_as_u64(value: &M2Value) -> Option<u64> {
    match value {
        M2Value::Bool(v) => Some(u64::from(*v)),
        M2Value::U8(v) => Some(u64::from(*v)),
        M2Value::U32(v) => Some(u64::from(*v)),
        M2Value::U64(v) => Some(*v),
        _ => None,
    }
}

/// Exact signed interpretation when it fits in `i64`.
fn wire_as_i64(value: &M2Value) -> Option<i64> {
    wire_as_u64(value).and_then(|v| i64::try_from(v).ok())
}

/// Signed interpretation with wrap (`U32` as `i32`, `U64` as `i64`),
/// matching the fixedpoint/bigdecimal wire convention (a wire
/// `4294925573` reads as `-41723` thousandths at scale 1000).
fn wire_signed(value: &M2Value) -> Option<i64> {
    match value {
        M2Value::Bool(v) => Some(i64::from(*v)),
        M2Value::U8(v) => Some(i64::from(*v)),
        M2Value::U32(v) => Some(i64::from(*v as i32)),
        M2Value::U64(v) => Some(*v as i64),
        _ => None,
    }
}

/// Compact RouterOS duration (`1w2d3h4m5s6ms7us`): non-zero units only,
/// largest first; zero is written in the field's own unit. `ticks` counts
/// in 1/`ticks_per_sec` seconds.
fn format_duration_ticks(ticks: i64, ticks_per_sec: u32, zero_unit: &str) -> String {
    let tps = i128::from(ticks_per_sec.max(1));
    let raw = i128::from(ticks);
    let negative = raw < 0;
    let abs = raw.abs();
    let seconds = abs / tps;
    let frac100ns = (abs % tps) * 10_000_000 / tps;
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    let mut push = |n: i128, unit: &str| {
        if n != 0 {
            out.push_str(&n.to_string());
            out.push_str(unit);
        }
    };
    push(seconds / 604_800, "w");
    push(seconds % 604_800 / 86_400, "d");
    push(seconds % 86_400 / 3_600, "h");
    push(seconds % 3_600 / 60, "m");
    push(seconds % 60, "s");
    push(frac100ns / 10_000, "ms");
    push(frac100ns % 10_000 / 10, "us");
    if out.is_empty() || (negative && out == "-") {
        out.push('0');
        out.push_str(zero_unit);
    }
    out
}

/// Exact scaled decimal (`raw / scale`, trailing zeros trimmed).
fn format_scaled_decimal(raw: i64, scale: u32) -> String {
    let scale = i128::from(scale.max(1));
    if scale == 1 {
        return raw.to_string();
    }
    let digits = scale.to_string().len() - 1;
    let abs = i128::from(raw).abs();
    let mut frac = (abs % scale).to_string();
    while frac.len() < digits {
        frac.insert(0, '0');
    }
    while frac.ends_with('0') {
        frac.pop();
    }
    let sign = if raw < 0 { "-" } else { "" };
    if frac.is_empty() {
        format!("{sign}{}", abs / scale)
    } else {
        format!("{sign}{}.{}", abs / scale, frac)
    }
}

/// Epoch seconds → `yyyy-MM-dd[ HH:mm:ss]` in UTC (civil-from-days;
/// the RouterOS epoch rendering is UTC with no zone shift).
fn format_epoch_utc(secs: i64, date_only: bool) -> String {
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year0 = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year0 + 1 } else { year0 };
    if date_only {
        format!("{year:04}-{month:02}-{day:02}")
    } else {
        format!(
            "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
            tod / 3_600,
            tod % 3_600 / 60,
            tod % 60
        )
    }
}

/// Schema-aware string rendering of one wire value. Conversions are
/// driven by the JG declaration; sibling-aware types (`network`,
/// `numberrange`) read companion keys from `siblings` (full key id →
/// wire value of the same record). Anything without a verified
/// semantic rule keeps the legacy `value_to_string` rendering —
/// notably `age` and relative `dateandtime`, whose display needs the
/// router's uptime/boot context, and unresolved dynamic references.
pub(crate) fn schema_value_string(
    defs: &HashMap<u32, JgFieldDef>,
    key: M2Key,
    value: &M2Value,
    siblings: &HashMap<u32, M2Value>,
    clock: Option<&RouterClockContext>,
) -> String {
    let full = full_key_id(key);
    if let Some(def) = defs.get(&full) {
        if let Some(text) = format_semantic_value(def, value, siblings, clock) {
            return text;
        }
    }
    value_to_string(value)
}

/// Flatten a wire array value into element wire values (bounded by
/// the M2 codec's array cap). `None` for non-array values.
fn element_m2_values(value: &M2Value) -> Option<Vec<M2Value>> {
    Some(match value {
        M2Value::U32Array(values) => values.iter().map(|v| M2Value::U32(*v)).collect(),
        M2Value::U64Array(values) => values.iter().map(|v| M2Value::U64(*v)).collect(),
        M2Value::BoolArray(values) => values.iter().map(|v| M2Value::Bool(*v)).collect(),
        M2Value::StrArray(values) => values.iter().map(|v| M2Value::Str(v.clone())).collect(),
        M2Value::Addr6Array(values) | M2Value::RawArray(values) => {
            values.iter().map(|v| M2Value::Raw(v.clone())).collect()
        }
        M2Value::MessageArray(values) => {
            values.iter().map(|v| M2Value::Message(v.clone())).collect()
        }
        _ => return None,
    })
}

/// Format one list element through its declared element definition.
fn format_element_value(
    element: &JgFieldDef,
    elem: &M2Value,
    clock: Option<&RouterClockContext>,
) -> String {
    if element.ui_type == "enm" {
        if let Some(label) = element.enum_label_for(elem) {
            return label;
        }
    }
    format_semantic_value(element, elem, &HashMap::new(), clock)
        .unwrap_or_else(|| value_to_string(elem))
}

/// List display: each element through the declared element def
/// (fixedpoint scales, enum labels, ip/mac forms), comma-joined.
fn format_list_value(
    def: &JgFieldDef,
    value: &M2Value,
    clock: Option<&RouterClockContext>,
) -> Option<String> {
    let elements = element_m2_values(value)?;
    let element = def.element.as_deref();
    Some(
        elements
            .iter()
            .map(|elem| match element {
                Some(element) => format_element_value(element, elem, clock),
                None => value_to_string(elem),
            })
            .collect::<Vec<_>>()
            .join(","),
    )
}

fn ipv4_of(value: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        value & 0xFF,
        (value >> 8) & 0xFF,
        (value >> 16) & 0xFF,
        (value >> 24) & 0xFF
    )
}

/// RouterOS range rendering: aligned block → `addr/prefix`, else
/// `start-end` (comparison in big-endian order, formats LSB-first).
fn format_v4_range(start_lsb: u32, end_lsb: u32) -> String {
    let start = start_lsb.swap_bytes();
    let end = end_lsb.swap_bytes();
    if start == end {
        return ipv4_of(start_lsb);
    }
    if end > start {
        let span = u64::from(end) - u64::from(start) + 1;
        if span.is_power_of_two() && u64::from(start) % span == 0 {
            let host_bits = span.trailing_zeros();
            return format!("{}/{}", ipv4_of(start_lsb), 32 - host_bits);
        }
    }
    format!("{}-{}", ipv4_of(start_lsb), ipv4_of(end_lsb))
}

/// Multinetwork display: parallel address/mask arrays via `maskid`,
/// or flattened `[addr, mask, ...]` pairs without one.
fn format_multi_network(
    def: &JgFieldDef,
    value: &M2Value,
    siblings: &HashMap<u32, M2Value>,
) -> Option<String> {
    let addrs = match value {
        M2Value::U32Array(values) => values.clone(),
        _ => return None,
    };
    let is_range = def.element.as_deref().is_some_and(|e| e.range);
    let sepairs: Vec<(u32, u32)> = match def.mask_key {
        Some(mask_key) => {
            let masks = match siblings.get(&mask_key) {
                Some(M2Value::U32Array(values)) => values.clone(),
                _ => return Some(String::new()),
            };
            addrs
                .iter()
                .zip(masks.iter())
                .map(|(a, m)| (*a, *m))
                .collect()
        }
        None => addrs
            .chunks_exact(2)
            .map(|pair| (pair[0], pair[1]))
            .collect(),
    };
    Some(
        sepairs
            .iter()
            .map(|(addr, sibling)| {
                if is_range {
                    format_v4_range(*addr, *sibling)
                } else {
                    format!("{}/{}", ipv4_of(*addr), sibling.count_ones())
                }
            })
            .collect::<Vec<_>>()
            .join(","),
    )
}

/// Multinetwork6 display: message elements carrying an addr6 value
/// plus a prefix-length sibling; flat addr6 arrays render addresses.
fn format_multi_network6(
    def: &JgFieldDef,
    value: &M2Value,
    _siblings: &HashMap<u32, M2Value>,
) -> Option<String> {
    match value {
        M2Value::MessageArray(messages) => {
            let mut rendered = Vec::new();
            for message in messages {
                let mut addr: Option<String> = None;
                let mut plen: Option<i64> = None;
                for entry in message.entries() {
                    match &entry.value {
                        M2Value::Raw(bytes) if bytes.len() == 16 && addr.is_none() => {
                            let mut octets = [0u8; 16];
                            octets.copy_from_slice(bytes);
                            addr = Some(std::net::Ipv6Addr::from(octets).to_string());
                        }
                        other => {
                            if plen.is_none() {
                                if let Some(key) = def.mask_key {
                                    if full_key_id(entry.key) == key {
                                        plen = wire_as_i64(other);
                                    }
                                } else {
                                    plen = wire_as_i64(other);
                                }
                            }
                        }
                    }
                }
                if let Some(addr) = addr {
                    rendered.push(match plen {
                        Some(plen) => format!("{addr}/{plen}"),
                        None => addr,
                    });
                }
            }
            Some(rendered.join(","))
        }
        M2Value::Addr6Array(values) => Some(
            values
                .iter()
                .filter(|bytes| bytes.len() == 16)
                .map(|bytes| {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(bytes);
                    std::net::Ipv6Addr::from(octets).to_string()
                })
                .collect::<Vec<_>>()
                .join(","),
        ),
        _ => None,
    }
}

/// Def-driven display formatting of one wire value. Returns `None`
/// when no verified rule applies (caller falls back to raw text).
fn format_semantic_value(
    def: &JgFieldDef,
    value: &M2Value,
    siblings: &HashMap<u32, M2Value>,
    clock: Option<&RouterClockContext>,
) -> Option<String> {
    match def.ui_type.as_str() {
        "macaddr" => {
            if let M2Value::Raw(bytes) = value {
                if bytes.len() == 6 {
                    return Some(
                        bytes
                            .iter()
                            .map(|b| format!("{b:02X}"))
                            .collect::<Vec<_>>()
                            .join(":"),
                    );
                }
            }
            None
        }
        "flag" => wire_as_u64(value).map(|v| (v != 0).to_string()),
        "enm" => def.enum_label_for(value),
        "set" => {
            let bits = wire_as_u64(value)?;
            let mut members: Vec<(i64, &str)> = def
                .options
                .static_variants()
                .iter()
                .filter_map(|v| match v.value {
                    JgEnumValue::Number(bit) if (0..64).contains(&bit) => {
                        (bits & (1u64 << bit) != 0).then_some((bit, v.label.as_str()))
                    }
                    _ => None,
                })
                .collect();
            if members.is_empty() && def.options.static_variants().is_empty() {
                return None;
            }
            members.sort();
            Some(
                members
                    .iter()
                    .map(|(_, label)| *label)
                    .collect::<Vec<_>>()
                    .join(","),
            )
        }
        "interval" => {
            if let Some(label) = def.enum_label_for(value) {
                return Some(label);
            }
            wire_as_i64(value).map(|t| format_duration_ticks(t, def.scale, "s"))
        }
        "fixedpoint" => {
            let raw = wire_signed(value)?;
            if def.postfix == "s" {
                Some(format_duration_ticks(raw, def.scale, "s"))
            } else if def.postfix == "ms" {
                Some(format_duration_ticks(
                    raw,
                    def.scale.saturating_mul(1000).max(1),
                    "ms",
                ))
            } else {
                Some(format_scaled_decimal(raw, def.scale))
            }
        }
        "dateandtime" | "clockdate" | "date" => {
            let ticks = wire_as_i64(value)?;
            if def.relative {
                // Uptime-clock ticks: convert only with a boot epoch
                // derived from the real singletons; otherwise raw.
                let epoch = clock.and_then(|c| c.relative_to_epoch(ticks, def.scale))?;
                Some(format_epoch_utc(epoch, def.ui_type == "clockdate"))
            } else {
                Some(format_epoch_utc(ticks, def.ui_type == "clockdate"))
            }
        }
        "age" => {
            let ticks = wire_as_i64(value)?;
            clock.and_then(|c| c.age_display(ticks, def.scale))
        }
        "timezone" => {
            let raw = wire_signed(value)?;
            let sign = if raw < 0 { '-' } else { '+' };
            let minutes = raw.abs() / 60;
            Some(format!("{sign}{:02}:{:02}", minutes / 60, minutes % 60))
        }
        "clocktime" => {
            let tod = wire_as_i64(value)?.rem_euclid(86_400);
            Some(format!(
                "{:02}:{:02}:{:02}",
                tod / 3_600,
                tod % 3_600 / 60,
                tod % 60
            ))
        }
        "ipaddr" => {
            let v = u32::try_from(wire_as_u64(value)?).ok()?;
            Some(format!(
                "{}.{}.{}.{}",
                v & 0xFF,
                (v >> 8) & 0xFF,
                (v >> 16) & 0xFF,
                (v >> 24) & 0xFF
            ))
        }
        "ip6addr" => {
            if let M2Value::Raw(bytes) = value {
                if bytes.len() == 16 {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(bytes);
                    return Some(std::net::Ipv6Addr::from(octets).to_string());
                }
            }
            None
        }
        "netmask" => {
            let v = u32::try_from(wire_as_u64(value)?).ok()?;
            Some(v.count_ones().to_string())
        }
        "network" => {
            let v = u32::try_from(wire_as_u64(value)?).ok()?;
            let ip = format!(
                "{}.{}.{}.{}",
                v & 0xFF,
                (v >> 8) & 0xFF,
                (v >> 16) & 0xFF,
                (v >> 24) & 0xFF
            );
            let mask_key = def.mask_key?;
            let mask = u32::try_from(wire_as_u64(siblings.get(&mask_key)?)?).ok()?;
            Some(format!("{ip}/{}", mask.count_ones()))
        }
        "numberrange" => {
            let low = wire_as_i64(value)?;
            let high_key = def.high_key?;
            let high = siblings.get(&high_key).and_then(wire_as_i64).unwrap_or(low);
            Some(if high == low {
                low.to_string()
            } else {
                format!("{low}-{high}")
            })
        }
        "kbytes" => wire_as_u64(value)
            .and_then(|kib| kib.checked_mul(1024))
            .map(|bytes| bytes.to_string()),
        "bigdecimal" if def.postfix == "us" => {
            wire_signed(value).map(|micros| format_duration_ticks(micros, 1_000_000, "us"))
        }
        "bignumber" | "bigbytes" | "bigbitrate" | "bigdecimal" => {
            wire_as_u64(value).map(|v| v.to_string())
        }
        "network6" => {
            if let M2Value::Raw(bytes) = value {
                if bytes.len() == 16 {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(bytes);
                    let addr = std::net::Ipv6Addr::from(octets).to_string();
                    let mask_key = def.mask_key?;
                    let plen = wire_as_i64(siblings.get(&mask_key)?)?;
                    return Some(format!("{addr}/{plen}"));
                }
            }
            None
        }
        "multinumber" | "multibignumber" | "multi" | "multistring" | "multiipaddr"
        | "multiip6addr" | "multituple" | "multitristate" | "multitristatearray" => {
            format_list_value(def, value, clock)
        }
        "multinetwork" | "multimacnetwork" => format_multi_network(def, value, siblings),
        "multinetwork6" => format_multi_network6(def, value, siblings),
        "tuple" => {
            if let M2Value::Message(message) = value {
                if def.parts.is_empty() {
                    return None;
                }
                let inner: HashMap<u32, M2Value> = message
                    .entries()
                    .iter()
                    .map(|e| (full_key_id(e.key), e.value.clone()))
                    .collect();
                let rendered: Vec<String> = def
                    .parts
                    .iter()
                    .filter_map(|part| {
                        let part_value = inner.get(&part.key)?;
                        let text = format_semantic_value(part, part_value, &inner, clock)
                            .unwrap_or_else(|| value_to_string(part_value));
                        (!text.is_empty()).then_some(text)
                    })
                    .collect();
                if rendered.is_empty() {
                    None
                } else {
                    Some(rendered.join(def.sep.as_deref().unwrap_or("")))
                }
            } else {
                None
            }
        }
        _ => {
            if def.postfix == "hex" {
                wire_as_u64(value).map(|v| format!("0x{v:x}"))
            } else {
                None
            }
        }
    }
}

fn route_message(
    pending: &Arc<Mutex<HashMap<u32, Pending>>>,
    terminal_tx: &UnboundedSender<Vec<u8>>,
    message: M2Message,
) {
    if message.get_u32(M2Key::SYS_CMD) == Some(MEPTY_DATA) {
        if let Some(M2Value::Raw(data)) = message.get(M2Key::new(NS_USER, 2)) {
            let _ = terminal_tx.send(data.clone());
        }
    }

    let Some(request_id) = message.get_u32(M2Key::SYS_REQID) else {
        return;
    };

    // A reply without `SYS_REQUEST` is a response; only treat it as a trap
    // when the status field is actually present and non-zero.
    let is_request = matches!(message.get(M2Key::SYS_REQUEST), Some(M2Value::Bool(true)));
    let trap = if is_request {
        None
    } else {
        M2Plan::trap(&message)
    };
    let mut map = pending.lock().expect("pending mutex poisoned");
    let Some(entry) = map.get(&request_id) else {
        return;
    };

    if let Some(error) = trap {
        let _ = entry.sender.send(M2Reply::Trap(error));
        map.remove(&request_id);
        return;
    }

    // Getall records arrive embedded in the session message-array
    // `0xFE0002`; expand each embedded message into its own row.
    // All namespaces except system (0xFF) carry record data: JG
    // fields live in namespace 0 (subtype windows) and 1 (generic
    // windows), plus session keys (0xFE: .id, comment, …).
    if let Some(M2Value::MessageArray(records)) = message.get(SESSION_RECORD_ARRAY) {
        for record in records {
            let siblings: HashMap<u32, M2Value> = record
                .entries()
                .iter()
                .map(|item| (full_key_id(item.key), item.value.clone()))
                .collect();
            if entry.raw {
                let _ = entry.sender.send(M2Reply::RawRecord(record.clone()));
                continue;
            }
            let mut row = HashMap::new();
            for item in record.entries() {
                if item.key.namespace == NS_SYSTEM {
                    continue;
                }
                let key = schema_field_name(&entry.fields, item.key);
                let value = schema_value_string(
                    &entry.fields,
                    item.key,
                    &item.value,
                    &siblings,
                    entry.clock.as_ref(),
                );
                row.insert(key, value);
            }
            let _ = entry.sender.send(M2Reply::Record(row));
        }
    }

    // Raw getall pages end with a page-boundary signal carrying any
    // continuation cursor (FE0003/FE0015) verbatim. Absence of both
    // keys on a page is the handler's "last page" signal (webfig /
    // tik4net `WinboxM2Continuation`); the envelope row itself is
    // still suppressed as a record below.
    let page_continuation: Vec<M2Entry> =
        if entry.raw && message.get(SESSION_RECORD_ARRAY).is_some() {
            message
                .entries()
                .iter()
                .filter(|item| item.key == SESSION_CONT_U32 || item.key == SESSION_CONT_ARRAY)
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
    let is_raw_getall_page = entry.raw && message.get(SESSION_RECORD_ARRAY).is_some();
    if is_raw_getall_page {
        let _ = entry.sender.send(M2Reply::PageEnd {
            continuation: page_continuation.clone(),
        });
    }

    let siblings: HashMap<u32, M2Value> = message
        .entries()
        .iter()
        .map(|item| (full_key_id(item.key), item.value.clone()))
        .collect();
    let mut row = HashMap::new();
    for item in message.entries() {
        if item.key == M2Key::SESSION_ID {
            row.insert(String::from("session_id"), value_to_string(&item.value));
            continue;
        }
        if item.key.namespace == NS_SYSTEM {
            continue;
        }
        let key = schema_field_name(&entry.fields, item.key);
        let value = schema_value_string(
            &entry.fields,
            item.key,
            &item.value,
            &siblings,
            entry.clock.as_ref(),
        );
        row.insert(key, value);
    }

    // A paginated raw page carrying a continuation cursor is not
    // terminal even when SYS_STATUS is present: the registration
    // must stay alive for the follow-up request. Non-raw streams
    // keep the historical terminal behaviour.
    let terminal = message.get(M2Key::SYS_STATUS).is_some()
        && !(is_raw_getall_page && !page_continuation.is_empty());
    // When records arrived in the session array, the top-level message
    // is only the envelope (routing, count, continuation) — emitting it
    // as an extra record would fabricate a spurious row.
    if message.get(SESSION_RECORD_ARRAY).is_none() && !row.is_empty() {
        if entry.raw {
            let _ = entry.sender.send(M2Reply::RawRecord(message.clone()));
        } else {
            let _ = entry.sender.send(M2Reply::Record(row));
        }
    }
    if terminal {
        let _ = entry.sender.send(M2Reply::Done);
        map.remove(&request_id);
    }
}

/// A schema-decoded JG record value (lossless over the wire `M2Value`).
#[derive(Debug, Clone, PartialEq)]
pub enum JgValue {
    /// Boolean flag.
    Bool(bool),
    /// 32-bit integer (u8 wire values widen here).
    U32(u32),
    /// 64-bit integer.
    U64(u64),
    /// UTF-8 string.
    Str(String),
    /// Raw bytes (e.g. MAC addresses before formatting).
    Raw(Vec<u8>),
    /// Array of u32.
    U32Array(Vec<u32>),
    /// Array of strings.
    StrArray(Vec<String>),
    /// Nested message, recursively decoded.
    Message(Vec<JgRecordField>),
    /// Array of nested messages.
    MessageArray(Vec<Vec<JgRecordField>>),
    /// Enumerated value: canonical declared/wire value plus its static
    /// label when the value is a declared member (`label: None` =
    /// unknown future value, preserved raw — never defaulted).
    Enum {
        /// Canonical enum value (wire-exact numeric or string).
        value: JgEnumValue,
        /// Declared label, when known.
        label: Option<String>,
    },
    /// Fixed-point count: exact decimal value is `raw / scale`
    /// (signed wrap interpretation; see `wire_signed`).
    FixedPoint {
        /// Signed wire count.
        raw: i64,
        /// Declared `scale:` (units per whole part).
        scale: u32,
    },
    /// Duration count in 1/`scale`-second units (`interval`, or
    /// microsecond `bigdecimal` with `scale: 1_000_000`).
    Duration {
        /// Wire tick count.
        ticks: i64,
        /// Ticks per second.
        scale: u32,
    },
    /// Age stamp in 1/`scale`-second units on the router's uptime
    /// clock (NOT a duration; display needs the router uptime).
    Age {
        /// Wire tick count on the uptime clock.
        raw_ticks: i64,
        /// Ticks per second.
        scale: u32,
    },
    /// `dateandtime` timestamp. Absolute: epoch seconds (`scale`
    /// ignored for rendering, preserved as declared). Relative: ticks
    /// since router boot in 1/`scale` seconds (raw preserved; display
    /// needs the boot epoch, which this layer does not invent).
    DateTime {
        /// Wire count (epoch seconds, or uptime ticks when relative).
        raw_ticks: i64,
        /// Declared `scale:`.
        scale: u32,
        /// Declared `relative:1`.
        relative: bool,
    },
    /// Arbitrary-precision decimal count (`bignumber` family,
    /// lossless decimal text; wire is u64 today).
    BigNumber(String),
    /// Array of u64 (multibignumber wire form).
    U64Array(Vec<u64>),
    /// Array of bools.
    BoolArray(Vec<bool>),
    /// Array of raw blobs (each element lossless bytes).
    RawArray(Vec<Vec<u8>>),
    /// Array of IPv6 addresses (each 16 lossless bytes).
    Addr6Array(Vec<Vec<u8>>),
    /// Compound list elements canonically decoded through the
    /// declared element definition (multinumber/multinetwork/...).
    List(Vec<JgValue>),
}

impl JgValue {
    /// String rendering used by the row path (schema-free).
    pub fn as_string(&self) -> Option<String> {
        Some(match self {
            JgValue::Bool(v) => v.to_string(),
            JgValue::U32(v) => v.to_string(),
            JgValue::U64(v) => v.to_string(),
            JgValue::Str(s) => s.clone(),
            JgValue::Raw(bytes) => format!(
                "raw:{}",
                bytes.iter().map(|b| format!("{b:02X}")).collect::<String>()
            ),
            JgValue::U32Array(values) => values
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(","),
            JgValue::StrArray(values) => values.join(","),
            JgValue::Message(_) | JgValue::MessageArray(_) => return None,
            JgValue::Enum { value, label } => match label {
                Some(label) => label.clone(),
                None => match value {
                    JgEnumValue::Number(n) => n.to_string(),
                    JgEnumValue::Text(s) => s.clone(),
                },
            },
            JgValue::FixedPoint { raw, scale } => format_scaled_decimal(*raw, *scale),
            JgValue::Duration { ticks, scale } => format_duration_ticks(*ticks, *scale, "s"),
            JgValue::Age { raw_ticks, .. } => raw_ticks.to_string(),
            JgValue::DateTime {
                raw_ticks,
                relative,
                ..
            } => {
                if *relative {
                    raw_ticks.to_string()
                } else {
                    format_epoch_utc(*raw_ticks, false)
                }
            }
            JgValue::BigNumber(text) => text.clone(),
            JgValue::U64Array(values) => values
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(","),
            JgValue::BoolArray(values) => values
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(","),
            JgValue::RawArray(values) => values
                .iter()
                .map(|bytes| {
                    format!(
                        "raw:{}",
                        bytes.iter().map(|b| format!("{b:02X}")).collect::<String>()
                    )
                })
                .collect::<Vec<_>>()
                .join(","),
            JgValue::Addr6Array(values) => values
                .iter()
                .map(|bytes| {
                    if bytes.len() == 16 {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(bytes);
                        std::net::Ipv6Addr::from(octets).to_string()
                    } else {
                        format!(
                            "raw:{}",
                            bytes.iter().map(|b| format!("{b:02X}")).collect::<String>()
                        )
                    }
                })
                .collect::<Vec<_>>()
                .join(","),
            JgValue::List(values) => values
                .iter()
                .map(|v| v.as_string().unwrap_or_default())
                .collect::<Vec<_>>()
                .join(","),
        })
    }
}

/// One decoded record field: numeric identity always preserved,
/// schema name attached only when a verified definition exists.
#[derive(Debug, Clone, PartialEq)]
pub struct JgRecordField {
    /// Full M2 key id `(namespace << 16) | key`.
    pub key_id: u32,
    /// Verified API name from the JG schema, if known.
    pub name: Option<String>,
    /// The JG declaration, when known.
    pub def: Option<JgFieldDef>,
    /// Decoded value.
    pub value: JgValue,
}

/// A native JG record decoded through its handler schema.
#[derive(Debug, Clone, PartialEq)]
pub struct JgRecord {
    /// Handler `SYS_TO` the record was read from.
    pub handler: Vec<u32>,
    /// All wire fields (system-namespace framing excluded), in order.
    pub fields: Vec<JgRecordField>,
}

impl JgRecord {
    /// First field with this API name.
    pub fn get(&self, name: &str) -> Option<&JgRecordField> {
        self.fields.iter().find(|f| f.name.as_deref() == Some(name))
    }

    /// First field with this full key id.
    pub fn get_key(&self, key_id: u32) -> Option<&JgRecordField> {
        self.fields.iter().find(|f| f.key_id == key_id)
    }
}

impl JgRecordField {
    /// Clock-aware display for relative-date/age canonical values.
    /// `None` when the value needs no clock or no trustworthy clock
    /// context is available (caller keeps the raw representation).
    pub fn formatted(&self, clock: Option<&RouterClockContext>) -> Option<String> {
        match (&self.value, clock) {
            (
                JgValue::DateTime {
                    raw_ticks,
                    scale,
                    relative: true,
                },
                Some(clock),
            ) => clock.relative_to_epoch(*raw_ticks, *scale).map(|epoch| {
                let date_only = self.def.as_ref().is_some_and(|d| d.ui_type == "clockdate");
                format_epoch_utc(epoch, date_only)
            }),
            (JgValue::Age { raw_ticks, scale }, Some(clock)) => {
                clock.age_display(*raw_ticks, *scale)
            }
            _ => None,
        }
    }
}

/// One referenced-table row behind a dynamic option (value + label +
/// the full formatted row, kept so predicates can gate on candidate
/// fields such as `type`/`caps` via slot references).
#[derive(Debug, Clone, PartialEq)]
pub struct JgDynamicOptionRow {
    /// Stored value (referenced row id).
    pub value: JgEnumValue,
    /// Display label.
    pub label: String,
    /// Full formatted candidate row.
    pub row: crate::session::RosAttributes,
}

/// One live option resolved from a referenced handler table: the
/// row's `.id` value (or its label for string-valued references) and
/// the row's display label (`name`, else the table's `nameval` field).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JgDynamicOption {
    /// Stored value (referenced row id).
    pub value: JgEnumValue,
    /// Display label.
    pub label: String,
}

/// Decode one record through a handler schema, additionally resolving
/// dynamic-enum values against pre-fetched option tables keyed by
/// handler. Handlers are tried in declaration order; values with no
/// matching option keep their raw canonical value.
pub fn decode_jg_record_with_dynamic(
    message: &M2Message,
    handler: Vec<u32>,
    defs: &HashMap<u32, JgFieldDef>,
    dynamic: &HashMap<Vec<u32>, Vec<JgDynamicOption>>,
) -> JgRecord {
    let mut record = decode_jg_record(message, handler, defs);
    for field in &mut record.fields {
        let Some(def) = &field.def else { continue };
        let JgOptionSource::Dynamic(source) = &def.options else {
            continue;
        };
        let raw = match &field.value {
            JgValue::U32(v) => Some(JgEnumValue::Number(i64::from(*v))),
            JgValue::U64(v) => i64::try_from(*v).ok().map(JgEnumValue::Number),
            JgValue::Str(s) => Some(JgEnumValue::Text(s.clone())),
            _ => None,
        };
        let Some(raw) = raw else { continue };
        for handler in &source.handlers {
            let Some(options) = dynamic.get(handler) else {
                continue;
            };
            if let Some(option) = options.iter().find(|o| o.value == raw) {
                field.value = JgValue::Enum {
                    value: raw.clone(),
                    label: Some(option.label.clone()),
                };
                break;
            }
        }
    }
    record
}

/// Canonical typed conversion driven by the JG semantic type. Wire
/// type alone never decides semantics; without a verified rule the
/// plain lossless conversion below applies.
fn semantic_jg_value(def: &JgFieldDef, value: &M2Value) -> Option<JgValue> {
    // Compound lists canonically decode element-by-element through the
    // declared element definition (raw counts preserved per element).
    if let Some(element) = &def.element {
        if let Some(elements) = element_m2_values(value) {
            let empty: HashMap<u32, JgFieldDef> = HashMap::new();
            return Some(JgValue::List(
                elements
                    .iter()
                    .map(|elem| jg_value_from_m2(elem, &empty, Some(element)))
                    .collect(),
            ));
        }
    }
    match def.ui_type.as_str() {
        "enm" => {
            let label = def.enum_label_for(value);
            // Static members (and dynamic fallback sentinels that hit)
            // become canonical Enum values; unknown values stay Enum
            // with `label: None` so the raw value is never replaced by
            // a default. Dynamic misses stay plain numeric: their
            // label requires the referenced-table lookup.
            let is_static = matches!(def.options, JgOptionSource::Static(_));
            if !is_static && label.is_none() {
                return None;
            }
            let enum_value = match value {
                M2Value::Str(s) => JgEnumValue::Text(s.clone()),
                _ => JgEnumValue::Number(wire_as_i64(value)?),
            };
            Some(JgValue::Enum {
                value: enum_value,
                label,
            })
        }
        "fixedpoint" => Some(JgValue::FixedPoint {
            raw: wire_signed(value)?,
            scale: def.scale.max(1),
        }),
        "interval" => Some(JgValue::Duration {
            ticks: wire_as_i64(value)?,
            scale: def.scale.max(1),
        }),
        "age" => Some(JgValue::Age {
            raw_ticks: wire_as_i64(value)?,
            scale: def.scale.max(1),
        }),
        "dateandtime" | "clockdate" | "date" => Some(JgValue::DateTime {
            raw_ticks: wire_as_i64(value)?,
            scale: def.scale.max(1),
            relative: def.relative,
        }),
        "bigdecimal" if def.postfix == "us" => Some(JgValue::Duration {
            ticks: wire_signed(value)?,
            scale: 1_000_000,
        }),
        "bignumber" | "bigbytes" | "bigbitrate" | "bigdecimal" => match value {
            M2Value::Str(s) => Some(JgValue::BigNumber(s.clone())),
            _ => wire_as_u64(value).map(|v| JgValue::BigNumber(v.to_string())),
        },
        _ => None,
    }
}

fn jg_value_from_m2(
    value: &M2Value,
    defs: &HashMap<u32, JgFieldDef>,
    def: Option<&JgFieldDef>,
) -> JgValue {
    if let Some(def) = def {
        if let Some(canonical) = semantic_jg_value(def, value) {
            return canonical;
        }
    }
    match value {
        M2Value::Bool(v) => JgValue::Bool(*v),
        M2Value::U32(v) => JgValue::U32(*v),
        M2Value::U8(v) => JgValue::U32(*v as u32),
        M2Value::U64(v) => JgValue::U64(*v),
        M2Value::Str(s) => JgValue::Str(s.clone()),
        M2Value::Raw(b) => JgValue::Raw(b.clone()),
        M2Value::U32Array(values) => JgValue::U32Array(values.clone()),
        M2Value::StrArray(values) => JgValue::StrArray(values.clone()),
        M2Value::Message(message) => JgValue::Message(decode_jg_fields(message, defs)),
        M2Value::MessageArray(items) => JgValue::MessageArray(
            items
                .iter()
                .map(|item| decode_jg_fields(item, defs))
                .collect(),
        ),
        M2Value::BoolArray(values) => JgValue::BoolArray(values.clone()),
        M2Value::U64Array(values) => JgValue::U64Array(values.clone()),
        M2Value::Addr6Array(values) => JgValue::Addr6Array(values.clone()),
        M2Value::RawArray(values) => JgValue::RawArray(values.clone()),
    }
}

fn decode_jg_fields(message: &M2Message, defs: &HashMap<u32, JgFieldDef>) -> Vec<JgRecordField> {
    message
        .entries()
        .iter()
        .filter(|item| item.key.namespace != NS_SYSTEM)
        .map(|item| {
            let key_id = full_key_id(item.key);
            let def = defs.get(&key_id);
            JgRecordField {
                key_id,
                name: def.map(|def| def.name.clone()).or_else(|| match key_id {
                    0x00FE_0001 => Some(String::from(".id")),
                    0x00FE_0009 => Some(String::from("comment")),
                    _ => None,
                }),
                value: jg_value_from_m2(&item.value, defs, def),
                def: def.cloned(),
            }
        })
        .collect()
}

/// Decode one embedded record message through a handler schema.
/// Unknown fields are preserved with `name: None`.
pub fn decode_jg_record(
    message: &M2Message,
    handler: Vec<u32>,
    defs: &HashMap<u32, JgFieldDef>,
) -> JgRecord {
    JgRecord {
        handler,
        fields: decode_jg_fields(message, defs),
    }
}

async fn writer_loop<W: AsyncWrite + Unpin>(
    mut writer: W,
    crypto: Arc<Mutex<Option<EncryptedStream>>>,
    mut outbound: UnboundedReceiver<Outbound>,
    trace: M2TraceHandle,
) {
    while let Some(command) = outbound.recv().await {
        match command {
            Outbound::Message(message) => {
                trace.push(trace_message("TX", &message));
                if let Err(err) = write_m2_frame(&mut writer, &message, &crypto).await {
                    trace.push(format!("write error: {err}"));
                    break;
                }
            }
            Outbound::Close => {
                trace.push(String::from("writer: close requested"));
                break;
            }
        }
    }
    trace.push(String::from("writer: loop ended"));
}

#[async_trait::async_trait]
impl RouterBackend for M2Multiplexer {
    async fn execute(&self, words: Vec<Vec<u8>>) -> Result<Box<dyn BackendStream>, BackendError> {
        let request_id = self.next_request.fetch_add(1, Ordering::Relaxed);

        let translated = {
            let catalog = self.catalog.lock().expect("catalog mutex poisoned");
            catalog.translate(&words)
        };

        let (message, fields, sys_to, streaming) = match translated {
            Ok(plan) => {
                let sys_to = plan.handler.to.clone();
                // Static-catalog fields are keyed by bare u16 ids
                // (namespace 0); wrap them as full-key definitions.
                let mut fields: HashMap<u32, JgFieldDef> = plan
                    .handler
                    .fields
                    .iter()
                    .map(|(id, name)| (*id, JgFieldDef::named(*id, name.clone())))
                    .collect();
                let jg_entry = self
                    .jg_catalog
                    .lock()
                    .expect("jg catalog mutex poisoned")
                    .resolve_strict(&plan.path)
                    .cloned();
                if let Some(entry) = jg_entry {
                    for (id, def) in &entry.fields {
                        fields.entry(*id).or_insert_with(|| def.clone());
                    }
                }
                let streaming = matches!(
                    plan.verb,
                    M2Verb::MonitorTraffic
                        | M2Verb::Ping
                        | M2Verb::Traceroute
                        | M2Verb::Torch
                        | M2Verb::Cancel
                        | M2Verb::SafeMode
                );
                (
                    plan.build_message(request_id, &CLIENT_FROM),
                    fields,
                    sys_to,
                    streaming,
                )
            }
            Err(_) => {
                // JG-native dispatch: when the static M2 catalog has no
                // handler for this path, resolve the JG catalog and run
                // a native getall. The reply is collected eagerly: a
                // handler that completes with zero records (e.g. a
                // NotPermitted status on CHR 7.20.8) falls through to
                // the mepty fallback below and is counted as such.
                if words.len() == 1 {
                    if let Some(mut jg_stream) =
                        self.jg_getall_stream(&words[0], request_id).await?
                    {
                        let mut jg_rows: Vec<RosAttributes> = Vec::new();
                        let mut jg_failed = false;
                        loop {
                            match jg_stream.next().await {
                                Some(ApiReply::Record(row)) => jg_rows.push(row),
                                Some(ApiReply::Done { .. }) | None => break,
                                Some(ApiReply::Error(_)) => {
                                    jg_failed = true;
                                    break;
                                }
                            }
                        }
                        if !jg_failed && !jg_rows.is_empty() {
                            // Resolve dynamic-enum values against live
                            // referenced tables in this backend task
                            // (bounded + cached; unknown values stay raw).
                            let path = String::from_utf8_lossy(&words[0]).into_owned();
                            let entry_fields = {
                                let catalog =
                                    self.jg_catalog.lock().expect("jg catalog mutex poisoned");
                                catalog.resolve_strict(&path).map(|e| e.fields.clone())
                            };
                            if let Some(fields) = entry_fields {
                                self.resolve_dynamic_row_values(&fields, &mut jg_rows).await;
                            }
                            self.trace.push(format!("jg getall rows={}", jg_rows.len()));
                            let (sender, receiver) = mpsc::unbounded_channel();
                            for row in jg_rows {
                                let _ = sender.send(M2Reply::Record(row));
                            }
                            let _ = sender.send(M2Reply::Done);
                            return Ok(Box::new(M2Stream {
                                request_id: 0,
                                sys_to: Vec::new(),
                                receiver,
                                pending: self.pending.clone(),
                                outbound: self.outbound.clone(),
                                finished: false,
                                cancel_on_drop: false,
                                idle_complete: false,
                                saw_record: false,
                            }));
                        }
                        self.trace
                            .push(String::from("jg getall empty, falling back to mepty"));
                    }
                }
                self.fallback_count.fetch_add(1, Ordering::Relaxed);
                self.set_execution_source(ExecutionSource::MeptyFallback);
                let script =
                    sentinel_as_value_command(&words).ok_or(BackendError::UnsupportedCommand)?;
                let rows = self.terminal_as_value(&script).await?;
                let (sender, receiver) = mpsc::unbounded_channel();
                for row in rows {
                    let _ = sender.send(M2Reply::Record(row));
                }
                let _ = sender.send(M2Reply::Done);
                return Ok(Box::new(M2Stream {
                    request_id: 0,
                    sys_to: Vec::new(),
                    receiver,
                    pending: self.pending.clone(),
                    outbound: self.outbound.clone(),
                    finished: false,
                    cancel_on_drop: false,
                    idle_complete: false,
                    saw_record: false,
                }));
            }
        };

        let receiver = self.register(request_id, fields);
        self.set_execution_source(ExecutionSource::M2Catalog);
        self.outbound
            .send(Outbound::Message(message))
            .map_err(|_| BackendError::Closed)?;

        Ok(Box::new(M2Stream {
            request_id,
            sys_to,
            receiver,
            pending: self.pending.clone(),
            outbound: self.outbound.clone(),
            finished: false,
            cancel_on_drop: true,
            idle_complete: !streaming,
            saw_record: false,
        }))
    }

    async fn close(&self) {
        self.trace.push(String::from("backend close() called"));
        let _ = self.outbound.send(Outbound::Close);
    }

    fn router_version(&self) -> RouterVersion {
        *self.router_version.lock().expect("version mutex poisoned")
    }

    async fn list_domain_records(
        &self,
        path: &str,
        max_records: usize,
    ) -> Result<crate::domain::DomainResult<crate::domain::DomainRecord>, BackendError> {
        crate::domain::list_domain_records(
            self,
            &crate::domain::ReadQuery::with_limit(path, max_records),
        )
        .await
    }

    fn supports_domain_engine(&self) -> bool {
        true
    }

    async fn list_interfaces_domain(
        &self,
    ) -> Result<crate::domain::DomainResult<crate::domain::InterfaceRecord>, BackendError> {
        Ok(crate::domain::list_interfaces(self).await)
    }
}

/// Build a native get-singleton request for an `item` holder window:
/// `SYS_CMD=0xFE000D` with the getall flags word, mirroring webfig's
/// `ObjectHolder.fetch` (`getcmd || 0xfe000d`).
pub fn jg_singleton_message(sys_to: &[u32], request_id: u32) -> M2Message {
    let mut message = M2Message::new();
    message
        .push(M2Key::SYS_TO, M2Value::U32Array(sys_to.to_vec()))
        .push(M2Key::SYS_FROM, M2Value::U32Array(CLIENT_FROM.to_vec()))
        .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
        .push(M2Key::SYS_REQID, M2Value::U8(request_id as u8))
        .push(M2Key::SYS_CMD, M2Value::U32(M2_CMD_GET_SINGLETON))
        .push(
            M2Key::new(NS_SESSION, M2_RECORD_FLAGS_KEY),
            M2Value::U32(M2_GETALL_FLAGS),
        );
    message
}

/// Build a native JG getall request: `SYS_CMD=0xFE0004` with
/// session-namespace `RecordKey.Flags` (`0xFE000C = 0x10000005`).
/// Shared by the multiplexer JG dispatch and direct diagnostics so
/// both paths serialize identical requests (modulo SYS_REQID).
pub fn jg_getall_message(sys_to: &[u32], request_id: u32) -> M2Message {
    let mut message = M2Message::new();
    message
        .push(M2Key::SYS_TO, M2Value::U32Array(sys_to.to_vec()))
        .push(M2Key::SYS_FROM, M2Value::U32Array(CLIENT_FROM.to_vec()))
        .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
        .push(M2Key::SYS_REQID, M2Value::U8(request_id as u8))
        .push(M2Key::SYS_CMD, M2Value::U32(M2_CMD_GETALL))
        .push(
            M2Key::new(NS_SESSION, M2_RECORD_FLAGS_KEY),
            M2Value::U32(M2_GETALL_FLAGS),
        );
    message
}

/// Getall request carrying a pagination cursor verbatim (the
/// `FE0003`/`FE0015` entries copied from the previous page reply,
/// mirroring webfig/tik4net continuation handling).
pub fn jg_getall_message_with_continuation(
    sys_to: &[u32],
    request_id: u32,
    continuation: &[M2Entry],
) -> M2Message {
    let mut message = jg_getall_message(sys_to, request_id);
    for entry in continuation {
        message.push(entry.key, entry.value.clone());
    }
    message
}

fn mepty_data_message(session_id: u8, counter: u32, data: Option<Vec<u8>>) -> M2Message {
    let mut message = M2Message::new();
    message
        .push(M2Key::SYS_TO, M2Value::U32Array(MEPTY_TO.to_vec()))
        .push(M2Key::SYS_FROM, M2Value::U32Array(CLIENT_FROM.to_vec()))
        .push(M2Key::new(NS_USER, 3), M2Value::U32(counter))
        .push(M2Key::SESSION_ID, M2Value::U8(session_id))
        .push(M2Key::SYS_CMD, M2Value::U32(MEPTY_DATA));
    if let Some(data) = data {
        message.push(M2Key::new(NS_USER, 2), M2Value::Raw(data));
    }
    message
}

fn sentinel_as_value_command(words: &[Vec<u8>]) -> Option<String> {
    let command = as_value_command(words)?;
    let expression = command.strip_prefix(":put ")?;
    Some(format!(
        ":put (\"<<<RB_BE\" . \"GIN>>>\" . [:tostr {expression}] . \"<<<RB_E\" . \"ND>>>\")"
    ))
}

fn extract_sentinel(output: &str) -> String {
    const BEGIN: &str = "<<<RB_BEGIN>>>";
    const END: &str = "<<<RB_END>>>";
    match (output.find(BEGIN), output.find(END)) {
        (Some(begin), Some(end)) if end > begin => output[begin + BEGIN.len()..end].to_string(),
        _ => output.to_string(),
    }
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::new();
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\u{1b}' => match chars.peek() {
                Some('[') => {
                    chars.next();
                    while let Some(&next) = chars.peek() {
                        chars.next();
                        if ('\u{40}'..='\u{7e}').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\u{7}' {
                            break;
                        }
                        if next == '\u{1b}' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            },
            '\r' => {
                if chars.peek() != Some(&'\n') {
                    out.push('\n');
                }
            }
            '\u{8}' => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

struct M2Stream {
    request_id: u32,
    sys_to: Vec<u32>,
    receiver: UnboundedReceiver<M2Reply>,
    pending: Arc<Mutex<HashMap<u32, Pending>>>,
    outbound: UnboundedSender<Outbound>,
    finished: bool,
    cancel_on_drop: bool,
    idle_complete: bool,
    saw_record: bool,
}

impl M2Stream {
    fn cancel_in_place(&mut self) {
        if self.finished {
            return;
        }
        if !self.cancel_on_drop {
            self.finished = true;
            return;
        }
        // A terminal reply may already be queued; do not cancel a finished
        // request just because the caller dropped the stream early.
        while let Ok(reply) = self.receiver.try_recv() {
            if matches!(reply, M2Reply::Done | M2Reply::Trap(_)) {
                self.finished = true;
                return;
            }
        }
        self.finished = true;
        self.pending
            .lock()
            .expect("pending mutex poisoned")
            .remove(&self.request_id);

        let mut message = M2Message::new();
        message
            .push(M2Key::SYS_TO, M2Value::U32Array(self.sys_to.clone()))
            .push(M2Key::SYS_FROM, M2Value::U32Array(CLIENT_FROM.to_vec()))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(M2Key::SYS_REQID, M2Value::U8(self.request_id as u8))
            .push(M2Key::SYS_CMD, M2Value::U32(SYS_CMD_CANCEL));
        let _ = self.outbound.send(Outbound::Message(message));
    }
}

impl Drop for M2Stream {
    fn drop(&mut self) {
        self.cancel_in_place();
    }
}

#[async_trait::async_trait]
impl BackendStream for M2Stream {
    async fn next(&mut self) -> Option<ApiReply> {
        if self.finished {
            return None;
        }
        let reply = if self.idle_complete && self.saw_record {
            match tokio::time::timeout(Duration::from_secs(2), self.receiver.recv()).await {
                Ok(reply) => reply,
                Err(_) => {
                    self.finished = true;
                    return Some(ApiReply::Done {
                        ret: None,
                        attributes: HashMap::new(),
                    });
                }
            }
        } else {
            self.receiver.recv().await
        };
        match reply {
            Some(M2Reply::Record(row)) => {
                self.saw_record = true;
                Some(ApiReply::Record(row))
            }
            Some(M2Reply::Done) => {
                self.finished = true;
                Some(ApiReply::Done {
                    ret: None,
                    attributes: HashMap::new(),
                })
            }
            Some(M2Reply::RawRecord(_)) => {
                self.finished = true;
                Some(ApiReply::Error(ProtocolError::Trap {
                    message: String::from("raw record on formatted stream"),
                    category: String::from("m2"),
                }))
            }
            Some(M2Reply::PageEnd { .. }) => {
                // Page boundaries are a raw-collect signal only; a
                // formatted stream simply advances to the next reply.
                return Box::pin(self.next()).await;
            }
            Some(M2Reply::Trap(message)) => {
                self.finished = true;
                Some(ApiReply::Error(ProtocolError::Trap {
                    message,
                    category: String::from("m2"),
                }))
            }
            None => {
                self.finished = true;
                None
            }
        }
    }

    async fn cancel(&mut self) -> Result<(), BackendError> {
        self.cancel_in_place();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        m2::{M2HandlerSpec, M2Verb, SYS_ERROR_STR},
        transport::M2Transport,
    };

    #[test]
    fn jg_bundle_parses_map_paths_and_skips_dynamic_refs() {
        // UPS-style bundle: map node owns its path.
        let ups = "[{name:'UPS',title:'UPS',c:[{name:'UPS',title:'UPS',type:'map',path:[ 54,1 ],prefix:'ups',c:[{name:'Name',type:'string',id:'s2'}]}]}]";
        let entries = decode_jg_bundle(ups.as_bytes()).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "/ups");
        assert_eq!(entries[0].sys_to, vec![54, 1]);

        // Wave2-style: dynamic enum refs to [20,0] must not register as
        // direct handlers; the inherited WiFi Interface map registers an
        // inheritance reference (no own path), resolved in pass 2.
        let wave = "[{name:'WiFi',c:[{name:'Interface',title:'WiFi',type:'map',inherit:'iface',prefix:'wifi',c:[{name:'Master',type:'enm',values:{type:'dynamic',path:[ 20,0 ]}}]},{name:'WiFi Configuration',title:'Configuration',type:'map',path:[ 138,13 ],c:[{name:'Name',type:'string'}]}]}]";
        let entries = decode_jg_bundle(wave.as_bytes()).unwrap();
        assert_eq!(entries.len(), 2);
        let inherited = entries
            .iter()
            .find(|e| e.inherit.as_deref() == Some("iface"))
            .unwrap();
        assert_eq!(inherited.path, "/interface");
        assert!(inherited.sys_to.is_empty());
        let direct = entries.iter().find(|e| !e.sys_to.is_empty()).unwrap();
        assert_eq!(direct.path, "/wifi/configuration");
        assert_eq!(direct.sys_to, vec![138, 13]);
    }

    #[test]
    fn jg_getall_message_matches_manual_probe_shape() {
        // The multiplexer JG dispatch and the direct probe must serialize
        // the same request (modulo the request id value): TO, FROM,
        // REQUEST, REQID, CMD=0xFE0004, Flags(0xFE,0x000C)=0x10000005.
        let built = jg_getall_message(&[20, 0], 7);
        let mut manual = M2Message::new();
        manual
            .push(M2Key::SYS_TO, M2Value::U32Array(vec![20, 0]))
            .push(M2Key::SYS_FROM, M2Value::U32Array(CLIENT_FROM.to_vec()))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(M2Key::SYS_REQID, M2Value::U8(7))
            .push(M2Key::SYS_CMD, M2Value::U32(M2_CMD_GETALL))
            .push(
                M2Key::new(NS_SESSION, M2_RECORD_FLAGS_KEY),
                M2Value::U32(M2_GETALL_FLAGS),
            );
        assert_eq!(built.encode(), manual.encode());
        // Command values carry the session namespace in bits 16..24:
        // 0x00FE0004 on the wire is bytes 04 00 FE 00 (LE). The grouped
        // literal 0xFE00_0004 would be 0xFE000004 — a different command
        // the router refuses with NotPermitted (0xFE0009).
        assert_eq!(M2_CMD_GETALL, 0x00FE_0004);
        assert_eq!(M2_CMD_GET_ONE, 0x00FE_0002);
        assert_eq!(M2_CMD_SET, 0x00FE_0003);
        assert_eq!(M2_CMD_ADD, 0x00FE_0005);
        assert_eq!(M2_CMD_REMOVE, 0x00FE_0006);
        assert_eq!(built.get_u32(M2Key::SYS_CMD), Some(M2_CMD_GETALL));
        assert_eq!(
            built.get(M2Key::new(NS_SESSION, M2_RECORD_FLAGS_KEY)),
            Some(&M2Value::U32(M2_GETALL_FLAGS))
        );
    }

    #[test]
    fn jg_inheritance_resolves_regardless_of_bundle_order() {
        let roteros = "[{name:'Interface',title:'Interface',type:'map',path:[ 20,0 ],generic:'iface',c:[]},{name:'PIM Interface',title:'Interface',type:'map',path:[ 44,119 ],c:[]}]";
        // Second bundle also carries a plain '/interface' label collision.
        let pim = "[{name:'Interface',title:'Interface',type:'map',path:[ 44,119 ],c:[]}]";
        let wave =
            "[{name:'WiFi',c:[{name:'Interface',title:'WiFi',type:'map',inherit:'iface',c:[]}]}]";
        let b_roteros = decode_jg_bundle(roteros.as_bytes()).unwrap();
        let b_pim = decode_jg_bundle(pim.as_bytes()).unwrap();
        let b_wave = decode_jg_bundle(wave.as_bytes()).unwrap();

        for bundles in [
            vec![b_roteros.clone(), b_pim.clone(), b_wave.clone()],
            vec![b_wave.clone(), b_pim.clone(), b_roteros.clone()],
            vec![b_pim.clone(), b_wave.clone(), b_roteros.clone()],
        ] {
            let (catalog, unresolved, _conflicts) =
                merge_parsed_bundles(&JgCatalog::new(), &bundles);
            assert!(unresolved.is_empty(), "unresolved: {unresolved:?}");
            assert_eq!(
                catalog
                    .resolve("/interface/print")
                    .map(|e| e.sys_to.as_slice()),
                Some([20, 0].as_slice())
            );
        }

        // Missing defining bundle: reference reported, never guessed.
        let (catalog, unresolved, _) =
            merge_parsed_bundles(&JgCatalog::new(), std::slice::from_ref(&b_wave));
        assert_eq!(unresolved.len(), 1);
        assert!(catalog.get("/interface").is_none());

        // Transitive anchor: ppp defines generic:'ppp' by inheriting
        // 'iface' (no own path); PPP-client windows inherit 'ppp' and
        // must resolve through the chain to [20,0].
        let ppp = "[{name:'PPP',c:[{title:'Interface',type:'map',generic:'ppp',inherit:'iface',c:[]},{name:'Interface',title:'PPP Client',type:'map',inherit:'ppp',c:[]}]}]";
        let b_ppp = decode_jg_bundle(ppp.as_bytes()).unwrap();
        let (catalog, unresolved, _) =
            merge_parsed_bundles(&JgCatalog::new(), &[b_ppp, b_roteros.clone()]);
        assert!(unresolved.is_empty(), "unresolved: {unresolved:?}");
        assert_eq!(
            catalog.get("/interface").map(|e| e.sys_to.as_slice()),
            Some([20, 0].as_slice())
        );

        // RBJG1 reload preserves the resolved mapping.
        let (catalog, _, _) = merge_parsed_bundles(&JgCatalog::new(), &[b_wave, b_roteros]);
        let restored = JgCatalog::decode(&catalog.encode()).unwrap();
        assert_eq!(
            restored
                .resolve("/interfaces/print")
                .map(|e| e.sys_to.as_slice()),
            Some([20, 0].as_slice())
        );
    }

    #[test]
    fn resolve_strict_rejects_tied_distinct_handlers() {
        let mut catalog = JgCatalog::new();
        catalog.insert("/ip/address", vec![20, 1], HashMap::new());
        catalog.insert("/ipv6/address", vec![20, 37], HashMap::new());
        // Both candidates tie on the full ranking key for the bare
        // `/address` stem with different handlers: flexible resolve
        // picks lexicographically, strict resolve must refuse.
        assert!(catalog.resolve("/address").is_some());
        assert!(
            catalog.resolve_strict("/address").is_none(),
            "tied distinct handlers are explicit ambiguity"
        );
        // Same handler at tied keys is an alias, not ambiguity.
        let mut aliased = JgCatalog::new();
        aliased.insert("/ip/address", vec![20, 1], HashMap::new());
        aliased.insert("/ipv6/address", vec![20, 1], HashMap::new());
        assert_eq!(
            aliased
                .resolve_strict("/address")
                .map(|e| e.sys_to.as_slice()),
            Some([20, 1].as_slice())
        );
        // An exact stem always wins outright (no tie at the top).
        assert_eq!(
            catalog
                .resolve_strict("/ip/address/print")
                .map(|e| e.sys_to.as_slice()),
            Some([20, 1].as_slice())
        );
        // Suffix candidate (left-truncated label) beats a prefix
        // candidate; this is the live `/interface/bridge/port`
        // shape ([16,2] suffix `/bridge/port` over [16,1] prefix).
        // A longer suffix also beats a shorter suffix (`/port`
        // [20,55], the other live tied candidate).
        let mut bridge = JgCatalog::new();
        bridge.insert("/interface/bridge", vec![16, 1], HashMap::new());
        bridge.insert("/bridge/port", vec![16, 2], HashMap::new());
        bridge.insert("/port", vec![20, 55], HashMap::new());
        assert_eq!(
            bridge
                .resolve_strict("/interface/bridge/port")
                .map(|e| e.sys_to.as_slice()),
            Some([16, 2].as_slice())
        );
        assert_eq!(
            bridge
                .resolve("/interface/bridge/port")
                .map(|e| e.sys_to.as_slice()),
            Some([16, 2].as_slice())
        );
    }

    #[test]
    fn resolve_independent_of_insertion_order_and_plural_wins() {
        for reverse in [false, true] {
            let mut catalog = JgCatalog::new();
            let entries: Vec<(&str, Vec<u32>)> = vec![
                ("/interface", vec![20, 0]),
                ("/interfaces", vec![20, 0]),
                ("/pim/interface", vec![44, 119]),
            ];
            let ordered: Vec<_> = if reverse {
                entries.iter().rev().collect()
            } else {
                entries.iter().collect()
            };
            for (path, sys_to) in ordered {
                catalog.insert(*path, sys_to.clone(), HashMap::new());
            }
            assert_eq!(
                catalog
                    .resolve("/interface/print")
                    .map(|e| e.sys_to.as_slice()),
                Some([20, 0].as_slice()),
                "reverse={reverse}"
            );
            assert_eq!(
                catalog
                    .resolve_strict("/interface/print")
                    .map(|e| e.sys_to.as_slice()),
                Some([20, 0].as_slice()),
                "reverse={reverse}"
            );
        }
    }

    #[test]
    fn by_handler_lexicographic_and_file_generations_separate() {
        let mut catalog = JgCatalog::new();
        catalog.insert(
            "/file",
            vec![72],
            HashMap::from([(1, String::from("legacy"))]),
        );
        catalog.insert(
            "/file-list/file",
            vec![72, 5],
            HashMap::from([(1, String::from("file2"))]),
        );
        catalog.insert("/b/file", vec![72], HashMap::from([(1, String::from("b"))]));
        catalog.insert("/a/file", vec![72], HashMap::from([(1, String::from("a"))]));
        // File generations stay distinct handlers.
        assert_eq!(
            catalog
                .resolve_strict("/file/print")
                .map(|e| e.sys_to.as_slice()),
            Some([72].as_slice()),
            "canonical /file must be legacy [72], never File2"
        );
        // Duplicate handler: lexicographically first path wins,
        // independent of insertion order.
        let found = catalog.by_handler(&[72]).expect("legacy handler present");
        assert!(
            found.fields.values().any(|d| d.name == "a"),
            "by_handler must return the /a/file entry deterministically"
        );
        assert!(catalog.by_handler(&[72, 5]).is_some());
        assert!(catalog.by_handler(&[72, 99]).is_none());
    }

    #[test]
    fn jg_schema_extraction_from_map_fields() {
        // Generic map fields (ns=1 full keys) + opt-wrapped MTU +
        // subtype MAC field (ns=0) + static enum + FE inactive flag.
        let bundle = "[{name:'Interface',title:'Interface',type:'map',path:[ 20,0 ],generic:'iface',c:[{name:'type',type:'number',id:'u10001',nonpublic:1,ro:1},{name:'Name',type:'string',id:'s10006'},{name:'MTU',type:'opt',c:[{type:'number',id:'u10064'}]},{name:'running',type:'flag',id:'b1000e'},{name:'inactive',type:'flag',id:'bfe0008'}]},{title:'Ethernet',type:'map',inherit:'iface',typevalue:1,c:[{name:'MAC Address',type:'macaddr',id:'r3e9'},{name:'ARP',type:'enm',id:'u3ea',values:{type:'static',map:['disabled','enabled','proxy-arp']}}]}]";
        let entries = decode_jg_bundle(bundle.as_bytes()).unwrap();
        let iface = entries.iter().find(|e| e.path == "/interface").unwrap();
        let by_key: HashMap<u32, &JgFieldDef> = iface.fields.iter().map(|d| (d.key, d)).collect();
        assert_eq!(by_key[&0x0001_0001].name, "type");
        assert_eq!(by_key[&0x0001_0001].ftype, 1);
        assert!(by_key[&0x0001_0001].read_only);
        assert_eq!(by_key[&0x0001_0006].name, "name");
        assert_eq!(by_key[&0x0001_0006].ftype, 4);
        assert_eq!(by_key[&0x0001_0064].name, "mtu");
        assert_eq!(by_key[&0x0001_000E].name, "running");
        assert_eq!(by_key[&0x00FE_0008].name, "inactive");

        let (catalog, unresolved, _) = merge_parsed_bundles(&JgCatalog::new(), &[entries]);
        assert!(unresolved.is_empty(), "{unresolved:?}");
        let entry = catalog.resolve("/interface/print").unwrap();
        assert_eq!(entry.sys_to, vec![20, 0]);
        // Subtype fields merged into the resolved entry.
        let mac = &entry.fields[&0x0000_03E9];
        assert_eq!(mac.name, "mac-address");
        assert_eq!(mac.ui_type, "macaddr");
        assert_eq!(mac.ftype, 6);
        let arp = &entry.fields[&0x0000_03EA];
        assert_eq!(
            arp.options,
            JgOptionSource::Static(JgEnumDefinition {
                variants: vec![
                    JgEnumVariant {
                        value: JgEnumValue::Number(0),
                        label: String::from("disabled"),
                    },
                    JgEnumVariant {
                        value: JgEnumValue::Number(1),
                        label: String::from("enabled"),
                    },
                    JgEnumVariant {
                        value: JgEnumValue::Number(2),
                        label: String::from("proxy-arp"),
                    },
                ],
                filters: Vec::new(),
            })
        );
    }

    #[test]
    fn jg_rbjg1_legacy_cache_still_decodes() {
        // Hand-built RBJG1 payload: one entry, one name-only field.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"RBJG1");
        bytes.extend_from_slice(&1u32.to_le_bytes());
        fn w(bytes: &mut Vec<u8>, s: &str) {
            bytes.extend_from_slice(&(s.len() as u32).to_le_bytes());
            bytes.extend_from_slice(s.as_bytes());
        }
        w(&mut bytes, "/ip/address");
        bytes.extend_from_slice(&2u32.to_le_bytes());
        bytes.extend_from_slice(&24u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        w(&mut bytes, "address");
        let catalog = JgCatalog::decode(&bytes).unwrap();
        let entry = catalog.get("/ip/address").unwrap();
        assert_eq!(entry.sys_to, vec![24, 1]);
        assert_eq!(entry.fields[&1].name, "address");
        assert_eq!(entry.fields[&1].ftype, 0xFF);
    }

    #[test]
    fn jg_catalog_round_trip() {
        let mut catalog = JgCatalog::new();
        catalog.insert(
            "/ip/address",
            vec![24, 1],
            HashMap::from([(1, String::from("address")), (2, String::from("interface"))]),
        );
        let encoded = catalog.encode();
        assert_eq!(&encoded[..5], b"RBJG6");
        let decoded = JgCatalog::decode(&encoded).unwrap();
        assert_eq!(decoded, catalog);
        assert_eq!(
            decoded
                .get("/ip/address")
                .unwrap()
                .reverse_fields
                .get("address"),
            Some(&1)
        );
    }

    #[test]
    fn jg_catalog_rejects_every_truncation() {
        let mut catalog = JgCatalog::new();
        catalog.insert("/x", vec![1, 2], HashMap::from([(9, String::from("nine"))]));
        let encoded = catalog.encode();
        for cut in 0..encoded.len() {
            assert!(JgCatalog::decode(&encoded[..cut]).is_err(), "cut at {cut}");
        }
        assert!(JgCatalog::decode(&encoded).is_ok());
        assert_eq!(JgCatalog::decode(b"NOPE!").unwrap_err(), JgError::BadMagic);
    }

    #[test]
    fn as_value_parser_handles_multi_row_and_escapes() {
        let output = "\
;address=192.168.88.1/24;interface=ether1;.id=*1
;address=10.0.0.1/24;interface=ether2;comment=foo\\;bar;.id=*2
";
        let rows = parse_routeros_as_value(output);
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0].get("address").map(String::as_str),
            Some("192.168.88.1/24")
        );
        assert_eq!(rows[0].get(".id").map(String::as_str), Some("*1"));
        assert_eq!(rows[1].get("comment").map(String::as_str), Some("foo;bar"));
    }

    #[test]
    fn trace_redacts_password_and_terminal_data() {
        let mut message = M2Message::new();
        message
            .push(
                M2Key::new(NS_USER, 1),
                M2Value::Str(String::from("hunter2")),
            )
            .push(
                M2Key::new(NS_USER, 2),
                M2Value::Raw(b"secret terminal".to_vec()),
            )
            .push(M2Key::SYS_CMD, M2Value::U32(MEPTY_LOGIN));
        let line = trace_message("TX", &message);
        assert!(!line.contains("hunter2"));
        assert!(!line.contains("secret terminal"));
        assert!(line.contains("redacted"));
    }

    #[test]
    fn as_value_parser_splits_concatenated_objects() {
        let rows = parse_routeros_as_value(
            ".id=*1;name=ether1;disabled=false;.id=*2;name=ether2;disabled=true",
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get(".id").map(String::as_str), Some("*1"));
        assert_eq!(rows[0].get("name").map(String::as_str), Some("ether1"));
        assert_eq!(rows[1].get(".id").map(String::as_str), Some("*2"));
        assert_eq!(rows[1].get("disabled").map(String::as_str), Some("true"));
    }

    #[test]
    fn as_value_command_builds_script() {
        let words = vec![b"/ip/address/print".to_vec()];
        assert_eq!(
            as_value_command(&words).as_deref(),
            Some(":put [/ip/address/print as-value]")
        );
        let words = vec![b"/ip/address/print".to_vec(), b"=interface=ether1".to_vec()];
        assert_eq!(
            as_value_command(&words).as_deref(),
            Some(":put [/ip/address/print as-value where interface=\"ether1\"]")
        );
        assert_eq!(as_value_command(&[b"nope".to_vec()]), None);
    }

    #[test]
    fn as_value_command_rejects_or_escapes_injection() {
        assert_eq!(
            as_value_command(&[
                b"/ip/address/print".to_vec(),
                b"=comment=\"; /system reboot".to_vec()
            ]),
            None
        );
        assert_eq!(
            as_value_command(&[b"/ip/address/print".to_vec(), b"=comment=]".to_vec()]),
            None
        );
        assert_eq!(
            as_value_command(&[b"/ip/address/print".to_vec(), b"=comment=a\nb".to_vec()]),
            None
        );
        let escaped =
            as_value_command(&[b"/ip/address/print".to_vec(), b"=comment=$()".to_vec()]).unwrap();
        assert!(escaped.contains("\\$"), "{escaped}");
        assert!(!escaped.contains("\"$"), "{escaped}");

        let bad_path = as_value_command(&[b"/ip/address/print\n/system reboot".to_vec()]);
        assert_eq!(bad_path, None);
    }

    #[tokio::test]
    async fn multiplexer_routes_out_of_order_replies() {
        let (client, mut server) = tokio::io::duplex(16384);
        let mut catalog = JgCatalog::new();
        let _ = &mut catalog;
        let m2_catalog = Arc::new(Mutex::new(M2Catalog::new()));
        let jg_catalog = Arc::new(Mutex::new(JgCatalog::new()));
        let multiplexer = M2Multiplexer::start(client, Vec::new(), None, m2_catalog, jg_catalog);

        // Talk to the multiplexer directly with a manually-built request.
        let request_id = 77;
        let (sender, mut receiver) = mpsc::unbounded_channel();
        multiplexer.pending.lock().unwrap().insert(
            request_id,
            Pending {
                sender,
                fields: HashMap::from([(1, JgFieldDef::named(1, "name"))]),
                clock: None,
                raw: false,
            },
        );

        let mut reply = M2Message::new();
        reply
            .push(M2Key::SYS_REQID, M2Value::U32(request_id))
            .push(M2Key::new(NS_USER, 1), M2Value::Str("ether1".into()))
            .push(M2Key::SYS_STATUS, M2Value::U8(0));
        M2Transport::new(&mut server)
            .send_message(&reply)
            .await
            .unwrap();

        match receiver.recv().await.unwrap() {
            M2Reply::Record(row) => assert_eq!(row.get("name").map(String::as_str), Some("ether1")),
            _ => panic!("expected record"),
        }
        assert!(matches!(receiver.recv().await.unwrap(), M2Reply::Done));
    }

    #[tokio::test]
    async fn multiplexer_maps_trap() {
        let (client, mut server) = tokio::io::duplex(16384);
        let m2_catalog = Arc::new(Mutex::new(M2Catalog::new()));
        let jg_catalog = Arc::new(Mutex::new(JgCatalog::new()));
        let multiplexer = M2Multiplexer::start(client, Vec::new(), None, m2_catalog, jg_catalog);

        let request_id = 9;
        let (sender, mut receiver) = mpsc::unbounded_channel();
        multiplexer.pending.lock().unwrap().insert(
            request_id,
            Pending {
                sender,
                fields: HashMap::new(),
                clock: None,
                raw: false,
            },
        );

        let mut reply = M2Message::new();
        reply
            .push(M2Key::SYS_REQID, M2Value::U32(request_id))
            .push(M2Key::SYS_STATUS, M2Value::U8(1))
            .push(SYS_ERROR_STR, M2Value::Str("invalid value".into()));
        M2Transport::new(&mut server)
            .send_message(&reply)
            .await
            .unwrap();

        match receiver.recv().await.unwrap() {
            M2Reply::Trap(message) => assert_eq!(message, "invalid value"),
            _ => panic!("expected trap"),
        }
    }

    fn lifecycle_record(name: &str) -> M2Message {
        let mut message = M2Message::new();
        message.push(M2Key::new(NS_USER, 1), M2Value::Str(name.to_string()));
        message
    }

    fn lifecycle_page(
        request_id: u32,
        records: Vec<M2Message>,
        continuation: Option<u32>,
        terminal: bool,
    ) -> M2Message {
        let mut message = M2Message::new();
        message
            .push(M2Key::SYS_REQID, M2Value::U32(request_id))
            .push(SESSION_RECORD_ARRAY, M2Value::MessageArray(records));
        if let Some(cursor) = continuation {
            message.push(SESSION_CONT_U32, M2Value::U32(cursor));
        }
        if terminal {
            message.push(M2Key::SYS_STATUS, M2Value::U8(0));
        }
        message
    }

    fn lifecycle_mux() -> (tokio::io::DuplexStream, M2Multiplexer) {
        let (client, server) = tokio::io::duplex(16384);
        let multiplexer = M2Multiplexer::start(
            client,
            Vec::new(),
            None,
            Arc::new(Mutex::new(M2Catalog::new())),
            Arc::new(Mutex::new(JgCatalog::new())),
        );
        (server, multiplexer)
    }

    async fn read_request(
        stream: &mut tokio::io::DuplexStream,
        buffer: &mut Vec<u8>,
        crypto: &Mutex<Option<EncryptedStream>>,
    ) -> M2Message {
        read_m2_frame(stream, buffer, crypto)
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn getall_last_page_confirms_zero_records() {
        let (mut server, mux) = lifecycle_mux();
        let task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let crypto = Mutex::new(None);
            let request = read_request(&mut server, &mut buffer, &crypto).await;
            let id = request.get_u32(M2Key::SYS_REQID).unwrap();
            M2Transport::new(&mut server)
                .send_message(&lifecycle_page(id, Vec::new(), None, false))
                .await
                .unwrap();
        });
        let outcome = mux
            .collect_raw_getall_inner(
                &[20, 0],
                HashMap::new(),
                16,
                Duration::from_secs(2),
                Duration::from_millis(50),
                8,
            )
            .await
            .unwrap();
        task.await.unwrap();
        assert_eq!(outcome.end, RawGetallEnd::LastPage);
        assert!(outcome.end.is_confirmed());
        assert!(outcome.messages.is_empty());
        assert!(mux.pending.lock().unwrap().is_empty(), "request cleaned up");
    }

    #[tokio::test]
    async fn getall_terminal_reply_confirms_multiple_records() {
        let (mut server, mux) = lifecycle_mux();
        let task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let crypto = Mutex::new(None);
            let request = read_request(&mut server, &mut buffer, &crypto).await;
            let id = request.get_u32(M2Key::SYS_REQID).unwrap();
            M2Transport::new(&mut server)
                .send_message(&lifecycle_page(
                    id,
                    vec![lifecycle_record("a"), lifecycle_record("b")],
                    None,
                    true,
                ))
                .await
                .unwrap();
        });
        let outcome = mux
            .collect_raw_getall_inner(
                &[20, 0],
                HashMap::new(),
                16,
                Duration::from_secs(2),
                Duration::from_millis(50),
                8,
            )
            .await
            .unwrap();
        task.await.unwrap();
        assert!(outcome.end.is_confirmed(), "{:?}", outcome.end);
        assert_eq!(outcome.messages.len(), 2);
    }

    #[tokio::test]
    async fn getall_continuation_followup_carries_cursor_verbatim() {
        let (mut server, mux) = lifecycle_mux();
        let task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let crypto = Mutex::new(None);
            let first = read_request(&mut server, &mut buffer, &crypto).await;
            let id = first.get_u32(M2Key::SYS_REQID).unwrap();
            M2Transport::new(&mut server)
                .send_message(&lifecycle_page(
                    id,
                    vec![lifecycle_record("p1")],
                    Some(4242),
                    false,
                ))
                .await
                .unwrap();
            let followup = read_request(&mut server, &mut buffer, &crypto).await;
            assert_eq!(followup.get_u32(M2Key::SYS_REQID), Some(id));
            assert_eq!(followup.get_u32(SESSION_CONT_U32), Some(4242));
            M2Transport::new(&mut server)
                .send_message(&lifecycle_page(
                    id,
                    vec![lifecycle_record("p2")],
                    None,
                    true,
                ))
                .await
                .unwrap();
        });
        let outcome = mux
            .collect_raw_getall_inner(
                &[20, 0],
                HashMap::new(),
                16,
                Duration::from_secs(2),
                Duration::from_millis(50),
                8,
            )
            .await
            .unwrap();
        task.await.unwrap();
        assert!(outcome.end.is_confirmed(), "{:?}", outcome.end);
        assert_eq!(outcome.messages.len(), 2);
    }

    #[tokio::test]
    async fn getall_timeout_zero_records_is_not_complete() {
        let (mut server, mux) = lifecycle_mux();
        let task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let crypto = Mutex::new(None);
            let _request = read_request(&mut server, &mut buffer, &crypto).await;
            tokio::time::sleep(Duration::from_millis(600)).await;
        });
        let outcome = mux
            .collect_raw_getall_inner(
                &[20, 0],
                HashMap::new(),
                16,
                Duration::from_millis(250),
                Duration::from_millis(50),
                8,
            )
            .await
            .unwrap();
        assert_eq!(outcome.end, RawGetallEnd::TimedOut);
        assert!(!outcome.end.is_confirmed());
        assert!(outcome.messages.is_empty());
        assert!(
            mux.pending.lock().unwrap().is_empty(),
            "timed-out request state cleaned up"
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn getall_timeout_after_followup_preserves_records() {
        let (mut server, mux) = lifecycle_mux();
        let task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let crypto = Mutex::new(None);
            let first = read_request(&mut server, &mut buffer, &crypto).await;
            let id = first.get_u32(M2Key::SYS_REQID).unwrap();
            M2Transport::new(&mut server)
                .send_message(&lifecycle_page(
                    id,
                    vec![lifecycle_record("p1")],
                    Some(77),
                    false,
                ))
                .await
                .unwrap();
            let _followup = read_request(&mut server, &mut buffer, &crypto).await;
            tokio::time::sleep(Duration::from_millis(700)).await;
        });
        let outcome = mux
            .collect_raw_getall_inner(
                &[20, 0],
                HashMap::new(),
                16,
                Duration::from_millis(400),
                Duration::from_millis(50),
                8,
            )
            .await
            .unwrap();
        task.await.unwrap();
        assert_eq!(outcome.end, RawGetallEnd::TimedOut);
        assert_eq!(outcome.messages.len(), 1, "collected record preserved");
    }

    #[tokio::test]
    async fn getall_idle_after_records_completes() {
        let (mut server, mux) = lifecycle_mux();
        let task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let crypto = Mutex::new(None);
            let request = read_request(&mut server, &mut buffer, &crypto).await;
            let id = request.get_u32(M2Key::SYS_REQID).unwrap();
            let mut reply = lifecycle_record("solo");
            reply.push(M2Key::SYS_REQID, M2Value::U32(id));
            M2Transport::new(&mut server)
                .send_message(&reply)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
        });
        let outcome = mux
            .collect_raw_getall_inner(
                &[20, 0],
                HashMap::new(),
                16,
                Duration::from_secs(2),
                Duration::from_millis(60),
                8,
            )
            .await
            .unwrap();
        task.await.unwrap();
        assert_eq!(outcome.end, RawGetallEnd::IdleAfterRecords);
        assert_eq!(outcome.messages.len(), 1);
    }

    #[tokio::test]
    async fn getall_trap_preserves_collected_records() {
        let (mut server, mux) = lifecycle_mux();
        let task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let crypto = Mutex::new(None);
            let request = read_request(&mut server, &mut buffer, &crypto).await;
            let id = request.get_u32(M2Key::SYS_REQID).unwrap();
            let mut reply = lifecycle_record("kept");
            reply.push(M2Key::SYS_REQID, M2Value::U32(id));
            M2Transport::new(&mut server)
                .send_message(&reply)
                .await
                .unwrap();
            let mut trap = M2Message::new();
            trap.push(M2Key::SYS_REQID, M2Value::U32(id))
                .push(M2Key::SYS_STATUS, M2Value::U8(1))
                .push(SYS_ERROR_STR, M2Value::Str("boom".into()));
            M2Transport::new(&mut server)
                .send_message(&trap)
                .await
                .unwrap();
        });
        let outcome = mux
            .collect_raw_getall_inner(
                &[20, 0],
                HashMap::new(),
                16,
                Duration::from_secs(2),
                Duration::from_millis(500),
                8,
            )
            .await
            .unwrap();
        task.await.unwrap();
        assert_eq!(outcome.end, RawGetallEnd::Trap(String::from("boom")));
        assert_eq!(outcome.messages.len(), 1);
    }

    #[tokio::test]
    async fn getall_record_and_page_limits_are_partial() {
        // Record limit: page offers 3, bound is 2.
        let (mut server, mux) = lifecycle_mux();
        let task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let crypto = Mutex::new(None);
            let request = read_request(&mut server, &mut buffer, &crypto).await;
            let id = request.get_u32(M2Key::SYS_REQID).unwrap();
            M2Transport::new(&mut server)
                .send_message(&lifecycle_page(
                    id,
                    vec![
                        lifecycle_record("a"),
                        lifecycle_record("b"),
                        lifecycle_record("c"),
                    ],
                    None,
                    false,
                ))
                .await
                .unwrap();
        });
        let outcome = mux
            .collect_raw_getall_inner(
                &[20, 0],
                HashMap::new(),
                2,
                Duration::from_secs(2),
                Duration::from_millis(50),
                8,
            )
            .await
            .unwrap();
        task.await.unwrap();
        assert_eq!(outcome.end, RawGetallEnd::RecordLimit);
        assert_eq!(outcome.messages.len(), 2);

        // Page limit: handler always offers continuation.
        let (mut server, mux) = lifecycle_mux();
        let task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let crypto = Mutex::new(None);
            for _ in 0..2 {
                let request = read_request(&mut server, &mut buffer, &crypto).await;
                let id = request.get_u32(M2Key::SYS_REQID).unwrap();
                M2Transport::new(&mut server)
                    .send_message(&lifecycle_page(
                        id,
                        vec![lifecycle_record("p")],
                        Some(9),
                        false,
                    ))
                    .await
                    .unwrap();
            }
        });
        let outcome = mux
            .collect_raw_getall_inner(
                &[20, 0],
                HashMap::new(),
                16,
                Duration::from_secs(2),
                Duration::from_millis(50),
                2,
            )
            .await
            .unwrap();
        task.await.unwrap();
        assert_eq!(outcome.end, RawGetallEnd::PageLimit);
        assert_eq!(outcome.messages.len(), 2);
    }

    #[tokio::test]
    async fn getall_concurrent_collections_correlate_by_request_id() {
        let (mut server, mux) = lifecycle_mux();
        let mux = Arc::new(mux);
        let task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let crypto = Mutex::new(None);
            let mut requests = Vec::new();
            for _ in 0..2 {
                let request = read_request(&mut server, &mut buffer, &crypto).await;
                let id = request.get_u32(M2Key::SYS_REQID).unwrap();
                let handler = match request.get(M2Key::SYS_TO) {
                    Some(M2Value::U32Array(values)) => values.clone(),
                    _ => Vec::new(),
                };
                requests.push((id, handler));
            }
            // Reply in reverse arrival order.
            for (id, handler) in requests.iter().rev() {
                let name = format!(
                    "h{}-{}",
                    handler.first().copied().unwrap_or(0),
                    handler.get(1).copied().unwrap_or(0)
                );
                M2Transport::new(&mut server)
                    .send_message(&lifecycle_page(
                        *id,
                        vec![lifecycle_record(&name)],
                        None,
                        true,
                    ))
                    .await
                    .unwrap();
            }
        });
        let name_of = |outcome: &RawGetallOutcome| -> String {
            match outcome.messages[0].get(M2Key::new(NS_USER, 1)) {
                Some(M2Value::Str(text)) => text.clone(),
                _ => String::new(),
            }
        };
        let (a, b) = tokio::join!(
            mux.collect_raw_getall_inner(
                &[1, 1],
                HashMap::new(),
                16,
                Duration::from_secs(2),
                Duration::from_millis(50),
                8,
            ),
            mux.collect_raw_getall_inner(
                &[2, 2],
                HashMap::new(),
                16,
                Duration::from_secs(2),
                Duration::from_millis(50),
                8,
            ),
        );
        let (a, b) = (a.unwrap(), b.unwrap());
        task.await.unwrap();
        assert_eq!(name_of(&a), "h1-1");
        assert_eq!(name_of(&b), "h2-2");
    }

    fn lifecycle_cont_page(
        request_id: u32,
        records: Vec<M2Message>,
        continuation: Vec<M2Entry>,
    ) -> M2Message {
        let mut message = M2Message::new();
        message
            .push(M2Key::SYS_REQID, M2Value::U32(request_id))
            .push(SESSION_RECORD_ARRAY, M2Value::MessageArray(records));
        for entry in continuation {
            message.push(entry.key, entry.value);
        }
        message
    }

    async fn collect_test(mux: &M2Multiplexer, max_pages: usize) -> RawGetallOutcome {
        mux.collect_raw_getall_inner(
            &[20, 0],
            HashMap::new(),
            16,
            Duration::from_secs(3),
            Duration::from_millis(50),
            max_pages,
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn getall_fe0015_only_cursor_is_forwarded_verbatim() {
        let (mut server, mux) = lifecycle_mux();
        let task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let crypto = Mutex::new(None);
            let first = read_request(&mut server, &mut buffer, &crypto).await;
            let id = first.get_u32(M2Key::SYS_REQID).unwrap();
            let cursor = M2Entry {
                key: SESSION_CONT_ARRAY,
                value: M2Value::MessageArray(vec![lifecycle_record("cursor")]),
            };
            M2Transport::new(&mut server)
                .send_message(&lifecycle_cont_page(
                    id,
                    vec![lifecycle_record("p1")],
                    vec![cursor.clone()],
                ))
                .await
                .unwrap();
            let followup = read_request(&mut server, &mut buffer, &crypto).await;
            assert_eq!(followup.get(SESSION_CONT_ARRAY), Some(&cursor.value));
            assert!(followup.get(SESSION_CONT_U32).is_none());
            M2Transport::new(&mut server)
                .send_message(&lifecycle_page(
                    id,
                    vec![lifecycle_record("p2")],
                    None,
                    true,
                ))
                .await
                .unwrap();
        });
        let outcome = collect_test(&mux, 8).await;
        task.await.unwrap();
        assert!(outcome.end.is_confirmed(), "{:?}", outcome.end);
        assert_eq!(outcome.messages.len(), 2);
        assert_eq!(outcome.pages, 2);
        assert!(outcome.continuation_observed);
    }

    #[tokio::test]
    async fn getall_both_cursor_fields_preserved_in_order() {
        let (mut server, mux) = lifecycle_mux();
        let task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let crypto = Mutex::new(None);
            let first = read_request(&mut server, &mut buffer, &crypto).await;
            let id = first.get_u32(M2Key::SYS_REQID).unwrap();
            // Both fields, array-first order in the reply.
            let continuation = vec![
                M2Entry {
                    key: SESSION_CONT_ARRAY,
                    value: M2Value::MessageArray(vec![lifecycle_record("raw")]),
                },
                M2Entry {
                    key: SESSION_CONT_U32,
                    value: M2Value::U32(99),
                },
            ];
            M2Transport::new(&mut server)
                .send_message(&lifecycle_cont_page(
                    id,
                    vec![lifecycle_record("p1")],
                    continuation,
                ))
                .await
                .unwrap();
            let followup = read_request(&mut server, &mut buffer, &crypto).await;
            let forwarded: Vec<M2Key> = followup
                .entries()
                .iter()
                .map(|entry| entry.key)
                .filter(|key| *key == SESSION_CONT_U32 || *key == SESSION_CONT_ARRAY)
                .collect();
            assert_eq!(forwarded, vec![SESSION_CONT_ARRAY, SESSION_CONT_U32]);
            assert_eq!(followup.get_u32(SESSION_CONT_U32), Some(99));
            M2Transport::new(&mut server)
                .send_message(&lifecycle_page(
                    id,
                    vec![lifecycle_record("p2")],
                    None,
                    true,
                ))
                .await
                .unwrap();
        });
        let outcome = collect_test(&mux, 8).await;
        task.await.unwrap();
        assert!(outcome.end.is_confirmed(), "{:?}", outcome.end);
        assert_eq!(outcome.messages.len(), 2);
    }

    #[tokio::test]
    async fn getall_three_pages_and_empty_intermediate_page() {
        let (mut server, mux) = lifecycle_mux();
        let task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let crypto = Mutex::new(None);
            let first = read_request(&mut server, &mut buffer, &crypto).await;
            let id = first.get_u32(M2Key::SYS_REQID).unwrap();
            M2Transport::new(&mut server)
                .send_message(&lifecycle_page(
                    id,
                    vec![lifecycle_record("a")],
                    Some(1),
                    false,
                ))
                .await
                .unwrap();
            let _f1 = read_request(&mut server, &mut buffer, &crypto).await;
            // Empty intermediate page that still carries a cursor.
            M2Transport::new(&mut server)
                .send_message(&lifecycle_page(id, Vec::new(), Some(2), false))
                .await
                .unwrap();
            let _f2 = read_request(&mut server, &mut buffer, &crypto).await;
            M2Transport::new(&mut server)
                .send_message(&lifecycle_page(id, vec![lifecycle_record("b")], None, true))
                .await
                .unwrap();
        });
        let outcome = collect_test(&mux, 8).await;
        task.await.unwrap();
        assert!(outcome.end.is_confirmed(), "{:?}", outcome.end);
        assert_eq!(outcome.messages.len(), 2);
        assert_eq!(outcome.pages, 3);
    }

    #[tokio::test]
    async fn getall_duplicate_records_across_pages_are_preserved() {
        let (mut server, mux) = lifecycle_mux();
        let task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let crypto = Mutex::new(None);
            let first = read_request(&mut server, &mut buffer, &crypto).await;
            let id = first.get_u32(M2Key::SYS_REQID).unwrap();
            M2Transport::new(&mut server)
                .send_message(&lifecycle_page(
                    id,
                    vec![lifecycle_record("dup")],
                    Some(5),
                    false,
                ))
                .await
                .unwrap();
            let _followup = read_request(&mut server, &mut buffer, &crypto).await;
            M2Transport::new(&mut server)
                .send_message(&lifecycle_page(
                    id,
                    vec![lifecycle_record("dup")],
                    None,
                    true,
                ))
                .await
                .unwrap();
        });
        let outcome = collect_test(&mux, 8).await;
        task.await.unwrap();
        assert_eq!(outcome.messages.len(), 2, "no silent deduplication");
    }

    #[tokio::test]
    async fn getall_malformed_cursor_value_is_forwarded_verbatim() {
        // A cursor value of an unexpected wire type is never
        // reinterpreted: it is copied into the follow-up as-is.
        let (mut server, mux) = lifecycle_mux();
        let task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let crypto = Mutex::new(None);
            let first = read_request(&mut server, &mut buffer, &crypto).await;
            let id = first.get_u32(M2Key::SYS_REQID).unwrap();
            let continuation = vec![M2Entry {
                key: SESSION_CONT_U32,
                value: M2Value::Str(String::from("opaque-cursor")),
            }];
            M2Transport::new(&mut server)
                .send_message(&lifecycle_cont_page(
                    id,
                    vec![lifecycle_record("p1")],
                    continuation,
                ))
                .await
                .unwrap();
            let followup = read_request(&mut server, &mut buffer, &crypto).await;
            assert_eq!(
                followup.get(SESSION_CONT_U32),
                Some(&M2Value::Str(String::from("opaque-cursor")))
            );
            M2Transport::new(&mut server)
                .send_message(&lifecycle_page(
                    id,
                    vec![lifecycle_record("p2")],
                    None,
                    true,
                ))
                .await
                .unwrap();
        });
        let outcome = collect_test(&mux, 8).await;
        task.await.unwrap();
        assert!(outcome.end.is_confirmed(), "{:?}", outcome.end);
        assert_eq!(outcome.messages.len(), 2);
    }

    #[tokio::test]
    async fn getall_channel_close_after_page_one_preserves_records() {
        let (mut server, mux) = lifecycle_mux();
        let task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let crypto = Mutex::new(None);
            let first = read_request(&mut server, &mut buffer, &crypto).await;
            let id = first.get_u32(M2Key::SYS_REQID).unwrap();
            M2Transport::new(&mut server)
                .send_message(&lifecycle_page(
                    id,
                    vec![lifecycle_record("p1")],
                    Some(3),
                    false,
                ))
                .await
                .unwrap();
            let _followup = read_request(&mut server, &mut buffer, &crypto).await;
            // Server side drops here: the channel closes mid-pagination.
        });
        let outcome = mux
            .collect_raw_getall_inner(
                &[20, 0],
                HashMap::new(),
                16,
                Duration::from_secs(3),
                Duration::from_millis(50),
                8,
            )
            .await
            .unwrap();
        task.await.unwrap();
        assert_eq!(outcome.messages.len(), 1, "page-one record preserved");
        assert!(
            matches!(
                outcome.end,
                RawGetallEnd::ChannelClosed | RawGetallEnd::Trap(_)
            ),
            "{:?}",
            outcome.end
        );
        assert!(!outcome.end.is_confirmed());
    }

    #[tokio::test]
    async fn getall_cancellation_cleans_pending_registration() {
        let (mut server, mux) = lifecycle_mux();
        let mux = Arc::new(mux);
        let server_task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            let crypto = Mutex::new(None);
            let first = read_request(&mut server, &mut buffer, &crypto).await;
            let id = first.get_u32(M2Key::SYS_REQID).unwrap();
            M2Transport::new(&mut server)
                .send_message(&lifecycle_page(
                    id,
                    vec![lifecycle_record("p1")],
                    Some(4),
                    false,
                ))
                .await
                .unwrap();
            let _followup = read_request(&mut server, &mut buffer, &crypto).await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let collect_mux = mux.clone();
        let handle = tokio::spawn(async move {
            collect_mux
                .collect_raw_getall_inner(
                    &[20, 0],
                    HashMap::new(),
                    16,
                    Duration::from_secs(10),
                    Duration::from_millis(50),
                    8,
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(250)).await;
        handle.abort();
        let _ = handle.await;
        // Stream drop on abort must unregister the pending request.
        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        while !mux.pending.lock().unwrap().is_empty() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            mux.pending.lock().unwrap().is_empty(),
            "cancelled collection leaves no pending registration"
        );
        server_task.abort();
    }

    #[tokio::test]
    async fn stream_cancel_sends_cancel_command() {
        let (client, mut server) = tokio::io::duplex(16384);
        let mut m2_catalog = M2Catalog::new();
        m2_catalog.insert(
            "/test/things",
            M2Verb::Print,
            M2HandlerSpec::new(vec![42], 7),
        );
        let catalog = Arc::new(Mutex::new(m2_catalog));
        let jg = Arc::new(Mutex::new(JgCatalog::new()));
        let multiplexer = M2Multiplexer::start(client, Vec::new(), None, catalog, jg);

        // Catalog path so the stream stays pending until cancelled.
        let mut stream = multiplexer
            .execute(vec![b"/test/things/print".to_vec()])
            .await
            .unwrap();

        // Read the request on the server side.
        let mut buffer = Vec::new();
        let crypto = Mutex::new(None);
        let request = read_m2_frame(&mut server, &mut buffer, &crypto)
            .await
            .unwrap()
            .unwrap();
        let request_id = request.get_u32(M2Key::SYS_REQID).unwrap();

        stream.cancel().await.unwrap();

        let cancel = read_m2_frame(&mut server, &mut buffer, &crypto)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cancel.get_u32(M2Key::SYS_REQID), Some(request_id));
        assert_eq!(cancel.get_u32(M2Key::SYS_CMD), Some(SYS_CMD_CANCEL));
    }

    #[tokio::test]
    async fn transport_and_server_can_exchange_m2() {
        let (client, mut server) = tokio::io::duplex(4096);
        let mut transport = M2Transport::new(client);
        let message = {
            let mut message = M2Message::new();
            message
                .push(M2Key::SYS_REQID, M2Value::U32(3))
                .push(M2Key::SYS_CMD, M2Value::U32(7));
            message
        };
        transport.send_message(&message).await.unwrap();
        let mut buffer = Vec::new();
        let crypto = Mutex::new(None);
        let received = read_m2_frame(&mut server, &mut buffer, &crypto)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.get_u32(M2Key::SYS_REQID), Some(3));
    }

    #[test]
    fn jg_object_form_static_maps_sparse_and_large_keys() {
        // Real 7.20.8 shapes (roteros): channel-width object map with a
        // gap (3..100 absent), a netmask map whose labels contain
        // parens/slashes, and the u32::MAX sentinel key.
        let bundle = "[{name:'Wireless',type:'map',path:[ 88,1 ],c:[{name:'Channel Width',type:'enm',id:'u10',values:{type:'static',map:{0:'20MHz',1:'40MHz Turbo',2:'10MHz',101:'20/40MHz Ce',4294967295:'timeout'}}}]}]";
        let entries = decode_jg_bundle(bundle.as_bytes()).unwrap();
        let def = &entries[0].fields[0];
        assert_eq!(def.name, "channel-width");
        let JgOptionSource::Static(map) = &def.options else {
            panic!("expected static map, got {:?}", def.options);
        };
        assert_eq!(map.variants.len(), 5);
        assert_eq!(map.label_for_number(101), Some("20/40MHz Ce"));
        assert_eq!(map.label_for_number(4294967295), Some("timeout"));
        assert_eq!(map.label_for_number(50), None);
        assert_eq!(
            map.label_for_wire(&M2Value::U32(4294967295)),
            Some("timeout")
        );

        let netmask = "[{name:'IP',type:'map',path:[ 10,1 ],c:[{name:'Netmask',type:'enm',id:'u2',values:{type:'static',map:{255:'255.0.0.0 (/8)',33023:'255.128.0.0 (/9)'}}}]}]";
        let entries = decode_jg_bundle(netmask.as_bytes()).unwrap();
        let JgOptionSource::Static(map) = &entries[0].fields[0].options else {
            panic!("expected static map");
        };
        assert_eq!(map.label_for_number(255), Some("255.0.0.0 (/8)"));
        assert_eq!(map.label_for_number(33023), Some("255.128.0.0 (/9)"));
    }

    #[test]
    fn jg_dynamic_defenum_pair_and_queryenum_sources() {
        // Real shapes: plain dynamic reference to the interface table,
        // defenum sentinel over a dynamic table, pair of dynamic +
        // static sentinel, and offsetenum(queryenum(...)) runtime source.
        let bundle = "[{name:'WiFi',type:'map',path:[ 88,1 ],c:[\
            {name:'Master',type:'enm',id:'u1',values:{type:'dynamic',path:[ 20,0 ]}},\
            {name:'Frequency',type:'enm',id:'u2',values:{type:'defenum',defid:0,defname:'auto',values:{type:'dynamic',path:[ 88,22 ]}}},\
            {name:'In Interface',type:'enm',id:'u3',values:{type:'pair',c:[{type:'dynamic',path:[ 20,0 ],pred:{type:'slot',pred:{type:'number',value:[ 3 ]},slot:'type'}},{type:'static',map:{0:'none',4294967295:'self'}}]}},\
            {name:'Channel',type:'enm',id:'u4',values:{type:'offsetenum',slot:'freqoffset',values:{type:'queryenum',path:[ 88,3 ],bvaluesid:'U5',cmd:6,params:[{name:'wlan',id:'u1'}],valuesid:'U4'}}}\
        ]}]";
        let entries = decode_jg_bundle(bundle.as_bytes()).unwrap();
        let by_name: HashMap<&str, &JgFieldDef> = entries[0]
            .fields
            .iter()
            .map(|d| (d.name.as_str(), d))
            .collect();

        assert_eq!(
            by_name["master"].options,
            JgOptionSource::Dynamic(JgDynamicOptionSource {
                handlers: vec![vec![20, 0]],
                handler_predicates: vec![None],
                fallback_variants: Vec::new(),
            })
        );
        assert_eq!(
            by_name["frequency"].options,
            JgOptionSource::Dynamic(JgDynamicOptionSource {
                handlers: vec![vec![88, 22]],
                handler_predicates: vec![None],
                fallback_variants: vec![JgEnumVariant {
                    value: JgEnumValue::Number(0),
                    label: String::from("auto"),
                }],
            })
        );
        let pair = &by_name["in-interface"].options;
        let JgOptionSource::Dynamic(source) = pair else {
            panic!("expected dynamic pair, got {pair:?}");
        };
        assert_eq!(source.handlers, vec![vec![20, 0]]);
        assert!(source.has_predicates());
        assert!(source.handler_predicates[0].is_some(), "pair pred captured");
        assert_eq!(source.fallback_variants.len(), 2);
        assert_eq!(
            source.fallback_variants[1].label, "self",
            "fallback sentinel at 4294967295"
        );
        assert!(
            matches!(by_name["channel"].options, JgOptionSource::Unresolved(_)),
            "queryenum stays unresolved: {:?}",
            by_name["channel"].options
        );
        // The dynamic reference must not register a handler of its own.
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].sys_to, vec![88, 1]);
    }

    #[test]
    fn jg_semantic_metadata_and_canonical_values() {
        // Fixtures mirror real declarations: relative dateandtime with
        // scale:100 (interface last-link times), interval uptime,
        // fixedpoint scale:10 with postfix (PoE voltage), age, and an
        // absolute dateandtime (certificate epoch seconds).
        let bundle = "[{name:'Interface',type:'map',path:[ 20,0 ],c:[\
            {name:'Last Link Down Time',type:'dateandtime',id:'u10037',opt:1,relative:1,ro:1,scale:100},\
            {name:'Uptime',type:'interval',id:'ua',opt:1,ro:1},\
            {name:'PoE Out Voltage',type:'fixedpoint',id:'u467',postfix:'V',ro:1,scale:10},\
            {name:'Answer Time',type:'age',id:'u100ca',ro:1},\
            {name:'Expires',type:'dateandtime',id:'u999',ro:1},\
            {name:'Packets',type:'bignumber',id:'q64',ro:1},\
            {name:'ARP',type:'enm',id:'u3ea',values:{type:'static',map:['disabled','enabled']}}\
        ]}]";
        let entries = decode_jg_bundle(bundle.as_bytes()).unwrap();
        let defs: HashMap<u32, JgFieldDef> = entries[0]
            .fields
            .iter()
            .map(|d| (d.key, d.clone()))
            .collect();
        let down = &defs[&0x0001_0037];
        assert_eq!(down.ui_type, "dateandtime");
        assert!(down.relative && down.read_only);
        assert_eq!(down.scale, 100);
        assert_eq!(defs[&0x0000_0467].postfix, "V");
        assert_eq!(defs[&0x0000_0467].scale, 10);

        let mut message = M2Message::new();
        message
            .push(M2Key::new(1, 0x0037), M2Value::U32(12345))
            .push(M2Key::new(0, 0x000A), M2Value::U32(604800))
            .push(M2Key::new(0, 0x0467), M2Value::U32(241))
            .push(M2Key::new(1, 0x00CA), M2Value::U32(89828))
            .push(M2Key::new(0, 0x0999), M2Value::U32(1784975092))
            .push(M2Key::new(0, 0x0064), M2Value::U64(u64::MAX))
            .push(M2Key::new(0, 0x03EA), M2Value::U32(99));
        let record = decode_jg_record(&message, vec![20, 0], &defs);
        assert_eq!(
            record.get("last-link-down-time").unwrap().value,
            JgValue::DateTime {
                raw_ticks: 12345,
                scale: 100,
                relative: true,
            }
        );
        assert_eq!(
            record.get("uptime").unwrap().value,
            JgValue::Duration {
                ticks: 604800,
                scale: 1
            }
        );
        assert_eq!(
            record.get("poe-out-voltage").unwrap().value,
            JgValue::FixedPoint {
                raw: 241,
                scale: 10
            }
        );
        assert_eq!(
            record.get("answer-time").unwrap().value,
            JgValue::Age {
                raw_ticks: 89828,
                scale: 1
            }
        );
        // Certificate-style epoch: 1784975092 is 2026-07-25 10:24:52 UTC.
        let expires = record.get("expires").unwrap();
        assert_eq!(
            expires.value.as_string().as_deref(),
            Some("2026-07-25 10:24:52")
        );
        assert_eq!(
            record.get("packets").unwrap().value,
            JgValue::BigNumber(String::from("18446744073709551615"))
        );
        // Unknown enum value preserved raw with no label.
        assert_eq!(
            record.get("arp").unwrap().value,
            JgValue::Enum {
                value: JgEnumValue::Number(99),
                label: None,
            }
        );
    }

    #[test]
    fn jg_semantic_display_formatting() {
        fn def(ui: &str, scale: u32, postfix: &str) -> JgFieldDef {
            let mut d = JgFieldDef::named(1, "f");
            d.ui_type = String::from(ui);
            d.scale = scale;
            d.postfix = String::from(postfix);
            d
        }
        let none: HashMap<u32, M2Value> = HashMap::new();
        // Duration: compact RouterOS text, zero in the field unit.
        let interval = def("interval", 1, "");
        assert_eq!(
            format_semantic_value(&interval, &M2Value::U32(604800), &none, None).as_deref(),
            Some("1w")
        );
        assert_eq!(
            format_semantic_value(&interval, &M2Value::U32(0), &none, None).as_deref(),
            Some("0s")
        );
        assert_eq!(
            format_semantic_value(&def("interval", 100, ""), &M2Value::U32(500), &none, None)
                .as_deref(),
            Some("5s")
        );
        // Fixedpoint: signed wrap + trimmed decimal (ntp freq-drift shape).
        assert_eq!(
            format_semantic_value(
                &def("fixedpoint", 1000, ""),
                &M2Value::U32(4294925573),
                &none,
                None
            )
            .as_deref(),
            Some("-41.723")
        );
        assert_eq!(
            format_semantic_value(&def("fixedpoint", 10, "V"), &M2Value::U32(241), &none, None)
                .as_deref(),
            Some("24.1")
        );
        // Time-postfix fixedpoint renders as a duration (vrrp interval).
        assert_eq!(
            format_semantic_value(
                &def("fixedpoint", 100, "s"),
                &M2Value::U32(150),
                &none,
                None
            )
            .as_deref(),
            Some("1s500ms")
        );
        // Absolute dateandtime is epoch seconds UTC; relative stays raw.
        assert_eq!(
            format_semantic_value(
                &def("dateandtime", 1, ""),
                &M2Value::U32(1784975092),
                &none,
                None
            )
            .as_deref(),
            Some("2026-07-25 10:24:52")
        );
        let mut rel = def("dateandtime", 100, "");
        rel.relative = true;
        assert_eq!(
            format_semantic_value(&rel, &M2Value::U32(12345), &none, None),
            None
        );
        // Age needs router uptime: no honest display without it.
        assert_eq!(
            format_semantic_value(&def("age", 1, ""), &M2Value::U32(5), &none, None),
            None
        );
        // ipaddr unpacks octet-LSB; netmask renders the prefix length.
        assert_eq!(
            format_semantic_value(
                &def("ipaddr", 1, ""),
                &M2Value::U32(0x0101A8C0),
                &none,
                None
            )
            .as_deref(),
            Some("192.168.1.1")
        );
        assert_eq!(
            format_semantic_value(
                &def("netmask", 1, ""),
                &M2Value::U32(4294967040),
                &none,
                None
            )
            .as_deref(),
            Some("24")
        );
        // network/numberrange read their sibling keys from the record.
        let mut network = def("network", 1, "");
        network.mask_key = Some(2);
        let mut siblings = HashMap::new();
        siblings.insert(2, M2Value::U32(4294967040));
        assert_eq!(
            format_semantic_value(&network, &M2Value::U32(0x0101A8C0), &siblings, None).as_deref(),
            Some("192.168.1.1/24")
        );
        let mut range = def("numberrange", 1, "");
        range.high_key = Some(3);
        siblings.insert(3, M2Value::U32(200));
        assert_eq!(
            format_semantic_value(&range, &M2Value::U32(100), &siblings, None).as_deref(),
            Some("100-200")
        );
        siblings.insert(3, M2Value::U32(100));
        assert_eq!(
            format_semantic_value(&range, &M2Value::U32(100), &siblings, None).as_deref(),
            Some("100")
        );
        // kbytes wire counts KiB; the API prints bytes.
        assert_eq!(
            format_semantic_value(&def("kbytes", 1, ""), &M2Value::U32(4194304), &none, None)
                .as_deref(),
            Some("4294967296")
        );
        // timezone signed second offset; clocktime wraps the day.
        assert_eq!(
            format_semantic_value(&def("timezone", 1, ""), &M2Value::U32(7200), &none, None)
                .as_deref(),
            Some("+02:00")
        );
        assert_eq!(
            format_semantic_value(&def("clocktime", 1, ""), &M2Value::U32(84043), &none, None)
                .as_deref(),
            Some("23:20:43")
        );
    }

    #[test]
    fn jg_rbjg3_round_trip_and_rbjg2_legacy_decode() {
        let bundle = "[{name:'WiFi',type:'map',path:[ 88,1 ],nameval:'Name',autorefresh:1000,c:[\
            {name:'Master',type:'enm',id:'u1',values:{type:'dynamic',path:[ 20,0 ]}},\
            {name:'Mode',type:'enm',id:'u2',values:{type:'static',map:{5:'only',4294967295:'timeout'}}},\
            {name:'Down Time',type:'dateandtime',id:'u3',relative:1,scale:100,ro:1}\
        ]}]";
        let entries = decode_jg_bundle(bundle.as_bytes()).unwrap();
        let (catalog, unresolved, _) = merge_parsed_bundles(&JgCatalog::new(), &[entries]);
        assert!(unresolved.is_empty());
        let encoded = catalog.encode();
        assert_eq!(&encoded[..5], b"RBJG6");
        let restored = JgCatalog::decode(&encoded).unwrap();
        assert_eq!(restored, catalog);
        let entry = restored.get("/wifi").unwrap();
        assert_eq!(entry.nameval.as_deref(), Some("name"));
        assert_eq!(entry.autorefresh, Some(1000));
        assert!(entry.fields[&1].options.is_dynamic());
        assert!(entry.fields[&3].relative && entry.fields[&3].read_only);
        assert_eq!(entry.fields[&3].scale, 100);

        // Hand-built RBJG2 payload: index labels become Number(index).
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"RBJG2");
        bytes.extend_from_slice(&1u32.to_le_bytes());
        fn w(out: &mut Vec<u8>, s: &str) {
            out.extend_from_slice(&(s.len() as u32).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        w(&mut bytes, "/ip/address");
        bytes.extend_from_slice(&2u32.to_le_bytes());
        bytes.extend_from_slice(&24u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        w(&mut bytes, "disabled");
        bytes.push(0);
        w(&mut bytes, "flag");
        bytes.extend_from_slice(&2u32.to_le_bytes());
        w(&mut bytes, "no");
        w(&mut bytes, "yes");
        let legacy = JgCatalog::decode(&bytes).unwrap();
        assert_eq!(
            legacy.get("/ip/address").unwrap().fields[&1].options,
            JgOptionSource::Static(JgEnumDefinition {
                variants: vec![
                    JgEnumVariant {
                        value: JgEnumValue::Number(0),
                        label: String::from("no"),
                    },
                    JgEnumVariant {
                        value: JgEnumValue::Number(1),
                        label: String::from("yes"),
                    },
                ],
                filters: Vec::new(),
            })
        );
    }

    #[test]
    fn jg_conflicts_categorized_with_alternates_preserved() {
        let plain = "[{name:'Interface',type:'map',path:[ 44,119 ],c:[]}]";
        let generic = "[{name:'Interface',type:'map',path:[ 20,0 ],generic:'iface',c:[]}]";
        for bundles in [
            vec![
                decode_jg_bundle(plain.as_bytes()).unwrap(),
                decode_jg_bundle(generic.as_bytes()).unwrap(),
            ],
            vec![
                decode_jg_bundle(generic.as_bytes()).unwrap(),
                decode_jg_bundle(plain.as_bytes()).unwrap(),
            ],
        ] {
            let (catalog, _, conflicts) = merge_parsed_bundles(&JgCatalog::new(), &bundles);
            let entry = catalog.resolve("/interface/print").unwrap();
            assert_eq!(entry.sys_to, vec![20, 0]);
            assert_eq!(entry.alternates, vec![vec![44, 119]]);
            assert!(
                conflicts.iter().any(|c| c.starts_with("[label-conflict-")),
                "{conflicts:?}"
            );
        }
        // Same handler, differing field enum: first wins, reported.
        let a = "[{name:'Ethernet',type:'map',path:[ 20,3 ],c:[{name:'ARP',type:'enm',id:'u3ea',values:{type:'static',map:['disabled','enabled']}}]}]";
        let b = "[{name:'Ethernet',type:'map',path:[ 20,3 ],c:[{name:'ARP',type:'enm',id:'u3ea',values:{type:'static',map:['off','on']}}]}]";
        let (catalog, _, conflicts) = merge_parsed_bundles(
            &JgCatalog::new(),
            &[
                decode_jg_bundle(a.as_bytes()).unwrap(),
                decode_jg_bundle(b.as_bytes()).unwrap(),
            ],
        );
        let entry = catalog.get("/ethernet").unwrap();
        assert_eq!(
            entry.fields[&0x3EA]
                .enum_label_for(&M2Value::U32(1))
                .as_deref(),
            Some("enabled")
        );
        assert!(
            conflicts
                .iter()
                .any(|c| c.starts_with("[schema-enum-conflict]")),
            "{conflicts:?}"
        );
        // Empty-name map keeps its handler-based label.
        let empty = "[{name:'',type:'map',path:[ 101,7 ],c:[]}]";
        let entries = decode_jg_bundle(empty.as_bytes()).unwrap();
        assert_eq!(entries[0].path, "/101/7");
    }

    #[test]
    fn jg_label_conflict_preserves_loser_under_qualified_label() {
        // Same truncated label from different hierarchies (the IP vs
        // IPv6 `Firewall Rule` collision): first bundle wins the
        // canonical label, the loser schema is preserved under the
        // hierarchy-qualified label instead of being lost.
        let v6 = "[{name:'IPv6 Firewall',c:[{name:'Firewall Rule',type:'map',path:[ 20,42 ],c:[{name:'Src. Address',type:'string',id:'s1'}]}]}]";
        let ip = "[{name:'Firewall',c:[{name:'Firewall Rule',type:'map',path:[ 20,3 ],c:[{name:'Src. Address',type:'string',id:'s1'}]}]}]";
        let (catalog, _, conflicts) = merge_parsed_bundles(
            &JgCatalog::new(),
            &[
                decode_jg_bundle(v6.as_bytes()).unwrap(),
                decode_jg_bundle(ip.as_bytes()).unwrap(),
            ],
        );
        assert!(
            conflicts.iter().any(|c| c.starts_with("[label-conflict-")),
            "{conflicts:?}"
        );
        let winner = catalog.get("/firewall/rule").unwrap();
        assert_eq!(winner.sys_to, vec![20, 42]);
        assert_eq!(winner.alternates, vec![vec![20, 3]]);
        let qualified = catalog.get("/firewall/firewall/rule").unwrap();
        assert_eq!(qualified.sys_to, vec![20, 3]);
        assert_eq!(qualified.hierarchy, vec![String::from("Firewall")]);
    }

    #[test]
    fn jg_decode_with_dynamic_options_resolves_and_preserves() {
        let mut def = JgFieldDef::named(0x10006, "in-interface");
        def.options = JgOptionSource::Dynamic(JgDynamicOptionSource {
            handlers: vec![vec![20, 0]],
            handler_predicates: vec![None],
            fallback_variants: Vec::new(),
        });
        let defs: HashMap<u32, JgFieldDef> = HashMap::from([(0x10006, def)]);
        let mut message = M2Message::new();
        message.push(M2Key::new(1, 6), M2Value::U32(3));
        let dynamic: HashMap<Vec<u32>, Vec<JgDynamicOption>> = HashMap::from([(
            vec![20, 0],
            vec![JgDynamicOption {
                value: JgEnumValue::Number(3),
                label: String::from("ether1"),
            }],
        )]);
        let record = decode_jg_record_with_dynamic(&message, vec![88, 1], &defs, &dynamic);
        assert_eq!(
            record.get("in-interface").unwrap().value,
            JgValue::Enum {
                value: JgEnumValue::Number(3),
                label: Some(String::from("ether1")),
            }
        );
        let mut message = M2Message::new();
        message.push(M2Key::new(1, 6), M2Value::U32(99));
        let record = decode_jg_record_with_dynamic(&message, vec![88, 1], &defs, &dynamic);
        assert_eq!(
            record.get("in-interface").unwrap().value,
            JgValue::U32(99),
            "unknown dynamic value stays raw"
        );
    }
    #[test]
    fn jg_predicate_evaluation_three_state() {
        let mut ctx = JgEvalContext::default();
        ctx.values.insert(String::from("type"), JgValue::U32(3));
        ctx.values.insert(String::from("wbands"), JgValue::U32(3));
        ctx.values
            .insert(String::from("name"), JgValue::Str(String::from("ether1")));
        let num = |v: i64| JgValue::U32(v as u32);
        // number membership (missing operand reads 0, webfig semantics)
        let p = JgPredicate::Number {
            values: vec![3, 12],
        };
        assert_eq!(eval_predicate(&p, Some(&num(3)), &ctx), JgPredResult::True);
        assert_eq!(eval_predicate(&p, Some(&num(1)), &ctx), JgPredResult::False);
        assert_eq!(eval_predicate(&p, None, &ctx), JgPredResult::False);
        // bitmap
        let b = JgPredicate::Bitmap { mask: 2, value: 2 };
        assert_eq!(eval_predicate(&b, Some(&num(3)), &ctx), JgPredResult::True);
        assert_eq!(eval_predicate(&b, Some(&num(1)), &ctx), JgPredResult::False);
        // bool with and without declared value
        let bt = JgPredicate::Bool { value: Some(true) };
        assert_eq!(
            eval_predicate(&bt, Some(&JgValue::Bool(true)), &ctx),
            JgPredResult::True
        );
        assert_eq!(
            eval_predicate(&bt, Some(&JgValue::Bool(false)), &ctx),
            JgPredResult::False
        );
        let bn = JgPredicate::Bool { value: None };
        assert_eq!(
            eval_predicate(&bn, Some(&JgValue::Bool(false)), &ctx),
            JgPredResult::True
        );
        // string equality / non-string operand unknown
        let st = JgPredicate::Str {
            value: String::from("ether1"),
        };
        assert_eq!(
            eval_predicate(&st, ctx.values.get("name"), &ctx),
            JgPredResult::True
        );
        assert_eq!(
            eval_predicate(&st, Some(&num(1)), &ctx),
            JgPredResult::Unknown
        );
        // not / or nesting
        let not = JgPredicate::Not(Box::new(JgPredicate::Number { values: vec![3] }));
        assert_eq!(
            eval_predicate(&not, Some(&num(3)), &ctx),
            JgPredResult::False
        );
        let or = JgPredicate::Or(vec![
            JgPredicate::Number { values: vec![1] },
            JgPredicate::Unknown {
                kind: String::from("syscap"),
                raw: String::new(),
            },
        ]);
        assert_eq!(eval_predicate(&or, Some(&num(1)), &ctx), JgPredResult::True);
        assert_eq!(
            eval_predicate(&or, Some(&num(2)), &ctx),
            JgPredResult::Unknown
        );
        // slot indirection + missing slot unknown
        let slot = JgPredicate::Slot {
            slot: String::from("wbands"),
            pred: Box::new(JgPredicate::Bitmap { mask: 1, value: 1 }),
        };
        assert_eq!(eval_predicate(&slot, None, &ctx), JgPredResult::True);
        let missing = JgPredicate::Slot {
            slot: String::from("no-such-field"),
            pred: Box::new(JgPredicate::Bitmap { mask: 1, value: 1 }),
        };
        assert_eq!(eval_predicate(&missing, None, &ctx), JgPredResult::Unknown);
        // unknown kind preserved, never true
        let unk = JgPredicate::Unknown {
            kind: String::from("board"),
            raw: String::from("{type:'board'}"),
        };
        assert_eq!(
            eval_predicate(&unk, Some(&num(1)), &ctx),
            JgPredResult::Unknown
        );
        // depth bound: 20 nested nots exceed the evaluator depth
        let mut deep = JgPredicate::Bool { value: Some(true) };
        for _ in 0..20 {
            deep = JgPredicate::Not(Box::new(deep));
        }
        assert_eq!(
            eval_predicate(&deep, Some(&JgValue::Bool(true)), &ctx),
            JgPredResult::Unknown
        );
    }

    #[test]
    fn jg_parser_predicates_enumfilter_conditions() {
        // Real shapes: pair dynamic with slot pred on candidate `type`,
        // enumfilter over wbands, and a cond node gating a field.
        let bundle = "[{name:'Bridge',type:'map',path:[ 20,0 ],generic:'iface',c:[            {name:'In Interface',type:'enm',id:'u3',values:{type:'pair',c:[{type:'dynamic',path:[ 20,0 ],pred:{type:'slot',pred:{type:'number',value:[ 3 ]},slot:'type'}},{type:'static',map:{0:'none'}}]}},            {name:'Band',type:'enm',id:'u1f8',values:{type:'enumfilter',filters:[{id:0,pred:{type:'slot',pred:{type:'bitmap',mask:1,value:1},slot:'wbands'}},{id:1,pred:{type:'slot',pred:{type:'bitmap',mask:2,value:2},slot:'wbands'}},{id:2}],map:{0:'2GHz-B',1:'2GHz-only-G',2:'2GHz-B/G'}}},            {name:'radius',type:'cond',c:[{on:'Use RADIUS',pred:{type:'bool',value:1}}]},            {name:'Radius Password',type:'string',id:'u9',on:'radius'}        ]}]";
        let entries = decode_jg_bundle(bundle.as_bytes()).unwrap();
        let by_name: HashMap<&str, &JgFieldDef> = entries[0]
            .fields
            .iter()
            .map(|d| (d.name.as_str(), d))
            .collect();
        let JgOptionSource::Dynamic(source) = &by_name["in-interface"].options else {
            panic!("expected dynamic pair");
        };
        assert_eq!(
            source.handler_predicates[0],
            Some(JgPredicate::Slot {
                slot: String::from("type"),
                pred: Box::new(JgPredicate::Number { values: vec![3] }),
            })
        );
        assert!(source.has_predicates());
        // enumfilter: wbands=1 admits id 0 (mask1) and unfiltered id 2.
        let mut ctx = JgEvalContext::default();
        ctx.values.insert(String::from("wbands"), JgValue::U32(1));
        let offered: Vec<String> = by_name["band"]
            .filtered_variants(&ctx)
            .iter()
            .map(|v| v.label.clone())
            .collect();
        assert_eq!(offered, vec!["2GHz-B", "2GHz-B/G"]);
        ctx.values.insert(String::from("wbands"), JgValue::U32(2));
        let offered: Vec<String> = by_name["band"]
            .filtered_variants(&ctx)
            .iter()
            .map(|v| v.label.clone())
            .collect();
        assert_eq!(offered, vec!["2GHz-only-G", "2GHz-B/G"]);
        // Missing slot context: undecidable members are excluded.
        let offered = by_name["band"].filtered_variants(&JgEvalContext::default());
        assert_eq!(offered.len(), 1);
        assert_eq!(offered[0].label, "2GHz-B/G");
        // Condition captured and evaluated with declared-default fallback.
        let cond = &entries[0].conditions["radius"];
        assert_eq!(cond.clauses[0].on.as_deref(), Some("Use RADIUS"));
        assert_eq!(
            cond.clauses[0].pred,
            Some(JgPredicate::Bool { value: Some(true) })
        );
        assert_eq!(by_name["radius-password"].on.as_deref(), Some("radius"));
        let mut run_ctx = JgEvalContext::default();
        run_ctx
            .values
            .insert(String::from("use-radius"), JgValue::Bool(true));
        assert_eq!(
            eval_condition(cond, &entries[0].conditions, &run_ctx, &HashMap::new()),
            JgPredResult::True
        );
        run_ctx
            .values
            .insert(String::from("use-radius"), JgValue::Bool(false));
        assert_eq!(
            eval_condition(cond, &entries[0].conditions, &run_ctx, &HashMap::new()),
            JgPredResult::False
        );
    }

    #[test]
    fn jg_quickset_items_and_nameval_concat_parse() {
        let bundle = "[{name:'System',c:[{name:'Clock',title:'Clock',group:'System',c:[{title:'Clock',type:'item',path:[ 24,0 ],autorefresh:1000,c:[{name:'Time',type:'clocktime',id:'u1e'},{name:'Date',type:'clockdate',id:'u1f'},{name:'GMT Offset',type:'timezone',id:'u1b',ro:1}]}]}]}]";
        let (entries, items) = decode_jg_bundle_full(bundle.as_bytes()).unwrap();
        assert!(entries.is_empty());
        assert_eq!(items.len(), 1);
        let item = &items[0];
        assert_eq!(item.sys_to, vec![24, 0]);
        assert_eq!(item.group.as_deref(), Some("System"));
        assert_eq!(item.autorefresh, Some(1000));
        let names: Vec<&str> = item.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["time", "date", "gmt-offset"]);

        let concat_bundle = "[{name:'Neighbors',type:'map',path:[ 84,1 ],nameval:{type:'concat',first:'Address',second:'Active Address',sep:','},c:[{name:'Address',type:'string',id:'s65'}]}]";
        let entries = decode_jg_bundle(concat_bundle.as_bytes()).unwrap();
        let expr = entries[0].nameval_expr.as_ref().unwrap();
        assert_eq!(
            *expr,
            JgNamevalExpr::Concat {
                first: Box::new(JgNamevalExpr::Field(String::from("address"))),
                second: Box::new(JgNamevalExpr::Field(String::from("active-address"))),
                sep: String::from(","),
            }
        );
        let mut row = crate::session::RosAttributes::new();
        row.insert(String::from("address"), String::from("192.168.1.2"));
        row.insert(String::from("active-address"), String::from("192.168.1.9"));
        assert_eq!(expr.eval(&row).as_deref(), Some("192.168.1.2,192.168.1.9"));
        row.remove("active-address");
        assert_eq!(expr.eval(&row), None, "missing field stays unresolved");
    }

    #[test]
    fn jg_compound_types_and_time_context() {
        // multinumber of fixedpoint elements (caps-man channel shape).
        let bundle = "[{name:'Channel',type:'map',path:[ 138,1 ],c:[            {name:'Frequency',type:'multinumber',id:'U5',max:3,c:[{type:'fixedpoint',scale:1000}]},            {name:'Addresses',type:'multinetwork',id:'U33',max:2,c:[{type:'network',range:1}]},            {name:'Prefix Hint',type:'network6',id:'a83',maskid:'u84'}        ]}]";
        let entries = decode_jg_bundle(bundle.as_bytes()).unwrap();
        let defs: HashMap<u32, JgFieldDef> = entries[0]
            .fields
            .iter()
            .map(|d| (d.key, d.clone()))
            .collect();
        let freq = &defs[&0x0000_0005];
        assert_eq!(freq.element.as_deref().map(|e| e.scale), Some(1000));
        let mut siblings: HashMap<u32, M2Value> = HashMap::new();
        assert_eq!(
            format_semantic_value(
                freq,
                &M2Value::U32Array(vec![2412000, 5180000]),
                &siblings,
                None,
            )
            .as_deref(),
            Some("2412,5180")
        );
        // Canonical list preserves exact scaled counts per element.
        let mut message = M2Message::new();
        message.push(M2Key::new(0, 5), M2Value::U32Array(vec![2412000, 5180000]));
        let record = decode_jg_record(&message, vec![138, 1], &defs);
        assert_eq!(
            record.fields[0].value,
            JgValue::List(vec![
                JgValue::FixedPoint {
                    raw: 2412000,
                    scale: 1000
                },
                JgValue::FixedPoint {
                    raw: 5180000,
                    scale: 1000
                },
            ])
        );
        // multinetwork flattened range pairs.
        let addrs = &defs[&0x0000_0033];
        let ip = |o: [u8; 4]| {
            u32::from(o[0]) | u32::from(o[1]) << 8 | u32::from(o[2]) << 16 | u32::from(o[3]) << 24
        };
        let rendered = format_semantic_value(
            addrs,
            &M2Value::U32Array(vec![
                ip([10, 0, 0, 0]),
                ip([10, 0, 0, 255]),
                ip([192, 168, 1, 5]),
                ip([192, 168, 1, 5]),
            ]),
            &siblings,
            None,
        );
        assert_eq!(rendered.as_deref(), Some("10.0.0.0/24,192.168.1.5"));
        // network6: addr bytes + prefix-length sibling.
        let hint = &defs[&0x0000_0083];
        siblings.insert(0x84, M2Value::U32(64));
        let mut addr6 = [0u8; 16];
        addr6[0] = 0x20;
        addr6[1] = 0x01;
        addr6[15] = 1;
        assert_eq!(
            format_semantic_value(hint, &M2Value::Raw(addr6.to_vec()), &siblings, None).as_deref(),
            Some("2001::1/64")
        );
        // Time context: boot-anchored relative conversion + age.
        assert_eq!(
            parse_duration_hundredths("1w2d3h"),
            Some(((604800 + 172800 + 10800) * 100) as i64)
        );
        assert_eq!(parse_duration_hundredths("5m"), Some(30000));
        assert_eq!(parse_duration_hundredths("bogus"), None);
        let clock = RouterClockContext {
            boot_epoch_hundredths: Some(170_000_000_000),
            uptime_hundredths_at_fetch: Some(360_000),
            router_now_epoch: Some(1_700_003_600),
            gmt_offset_secs: Some(7200),
            fetched_at: std::time::Instant::now(),
        };
        assert_eq!(clock.relative_to_epoch(10000, 100), Some(1_700_000_100));
        assert_eq!(clock.age_display(3600 - 90, 1).as_deref(), Some("1m30s"));
        let mut rel = JgFieldDef::named(0x10037, "last-link-down-time");
        rel.ui_type = String::from("dateandtime");
        rel.relative = true;
        rel.scale = 100;
        assert_eq!(
            format_semantic_value(&rel, &M2Value::U32(10000), &HashMap::new(), Some(&clock))
                .as_deref(),
            Some("2023-11-14 22:15:00")
        );
        assert_eq!(
            format_semantic_value(&rel, &M2Value::U32(10000), &HashMap::new(), None),
            None,
            "no clock context: relative value stays raw"
        );
    }

    #[test]
    fn jg_rbjg4_round_trip_predicates_items_compound() {
        let bundle = "[{name:'Bridge',type:'map',path:[ 20,0 ],c:[            {name:'In Interface',type:'enm',id:'u3',values:{type:'dynamic',path:[ 20,0 ],pred:{type:'slot',pred:{type:'number',value:[ 3 ]},slot:'type'}}},            {name:'Frequency',type:'multinumber',id:'U5',c:[{type:'fixedpoint',scale:1000}]}        ]},{name:'Clock',title:'Clock',group:'System',c:[{title:'Clock',type:'item',path:[ 24,0 ],c:[{name:'Time',type:'clocktime',id:'u1e'}]}]}]";
        let (entries, items) = decode_jg_bundle_full(bundle.as_bytes()).unwrap();
        let (catalog, unresolved, _) =
            merge_parsed_bundles_full(&JgCatalog::new(), &[entries], &[items]);
        assert!(unresolved.is_empty());
        let encoded = catalog.encode();
        assert_eq!(&encoded[..5], b"RBJG6");
        let restored = JgCatalog::decode(&encoded).unwrap();
        assert_eq!(restored, catalog);
        assert_eq!(restored.quickset_items().len(), 1);
        let entry = restored.get("/bridge").unwrap();
        let JgOptionSource::Dynamic(source) = &entry.fields[&0x3].options else {
            panic!("dynamic expected");
        };
        assert!(source.has_predicates());
        for cut in [0, 3, encoded.len() / 2, encoded.len() - 1] {
            assert!(JgCatalog::decode(&encoded[..cut]).is_err(), "cut {cut}");
        }
    }
    #[test]
    fn jg_subtype_labels_from_typevalue() {
        // Ethernet subtype has its own label; Bridge shares the
        // `/interface` anchor label, so its typevalue label must be
        // recorded on the anchor entry during the union pass.
        let bundle = "[{name:'Interface',title:'Interface',type:'map',path:[ 20,0 ],generic:'iface',c:[{name:'type',type:'number',id:'u10001'}]},{title:'Ethernet',type:'map',inherit:'iface',typevalue:1,c:[]},{name:'Interface',title:'Bridge',type:'map',inherit:'iface',typevalue:12,c:[]},{name:'Interface',title:'WiFi',type:'map',inherit:'iface',prefix:'wifi',typevalue:68,c:[]}]";
        let entries = decode_jg_bundle(bundle.as_bytes()).unwrap();
        let (catalog, unresolved, _) = merge_parsed_bundles(&JgCatalog::new(), &[entries]);
        assert!(unresolved.is_empty(), "{unresolved:?}");
        assert_eq!(catalog.subtype_label(1).as_deref(), Some("ethernet"));
        assert_eq!(catalog.subtype_label(12).as_deref(), Some("bridge"));
        // Wave2 WiFi subtype: typevalue 68 -> "wifi" (used by the
        // wireless interface filter; live non-empty coverage still
        // requires a router with configured wireless interfaces).
        assert_eq!(catalog.subtype_label(68).as_deref(), Some("wifi"));
        assert_eq!(catalog.subtype_label(999), None);
        // RBJG6 round-trip preserves subtype labels.
        let restored = JgCatalog::decode(&catalog.encode()).unwrap();
        assert_eq!(restored.subtype_label(12).as_deref(), Some("bridge"));
        assert_eq!(restored.subtype_label(68).as_deref(), Some("wifi"));
    }

    #[test]
    fn jg_file_subtype_labels_from_typevalue() {
        // File generics from the roteros bundle: `[72]` (and `[72,5]`)
        // with `typeon:'type'`; subtype windows inherit `file` with
        // typevalues (Backup=2, Directory=5). Only the verified
        // structure is exercised here; no file listing is implied.
        let bundle = "[{name:'File',title:'File',type:'map',path:[ 72 ],generic:'file',typeon:'type',treeon:'container',c:[{name:'type',type:'number',id:'u3'}]},{title:'Backup',type:'map',inherit:'file',typevalue:2,c:[]},{title:'Directory',type:'map',inherit:'file',typevalue:5,c:[]}]";
        let entries = decode_jg_bundle(bundle.as_bytes()).unwrap();
        let (catalog, unresolved, _) = merge_parsed_bundles(&JgCatalog::new(), &[entries]);
        assert!(unresolved.is_empty(), "{unresolved:?}");
        assert_eq!(catalog.subtype_label(2).as_deref(), Some("backup"));
        assert_eq!(catalog.subtype_label(5).as_deref(), Some("directory"));
        assert_eq!(catalog.subtype_label(999), None);
        let restored = JgCatalog::decode(&catalog.encode()).unwrap();
        assert_eq!(restored.subtype_label(2).as_deref(), Some("backup"));
    }
}
