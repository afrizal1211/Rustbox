//! Parsed RouterOS records used by the MDI windows.

use std::collections::{HashMap, HashSet, VecDeque};

use rustbox_protocol::session::RosAttributes;

/// Router-wide telemetry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Telemetry {
    /// Router identity.
    pub identity: String,
    /// RouterOS version.
    pub version: String,
    /// CPU load percentage as reported (`cpu-load`).
    pub cpu_load: String,
    /// Free memory in bytes.
    pub free_memory: u64,
    /// Total memory in bytes.
    pub total_memory: u64,
    /// Uptime string as reported.
    pub uptime: String,
    /// Board name.
    pub board: String,
}

impl Telemetry {
    /// Build telemetry from `/system/identity/print` and `/system/resource/print`.
    pub fn from_records(identity: &str, attributes: &RosAttributes) -> Self {
        Self {
            identity: identity.to_string(),
            version: attributes.get("version").cloned().unwrap_or_default(),
            cpu_load: attributes.get("cpu-load").cloned().unwrap_or_default(),
            free_memory: parse_u64(attributes.get("free-memory")),
            total_memory: parse_u64(attributes.get("total-memory")),
            uptime: attributes.get("uptime").cloned().unwrap_or_default(),
            board: attributes.get("board-name").cloned().unwrap_or_default(),
        }
    }

    /// `used / total` memory label.
    pub fn memory_label(&self) -> String {
        if self.total_memory == 0 {
            return String::from("-");
        }
        let used = self.total_memory.saturating_sub(self.free_memory);
        format!(
            "{} / {}",
            format_bytes(used),
            format_bytes(self.total_memory)
        )
    }
}

/// One row of `/interface/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterfaceRow {
    /// RouterOS `.id`.
    pub id: String,
    /// Interface name.
    pub name: String,
    /// Interface type.
    pub kind: String,
    /// MTU.
    pub mtu: String,
    /// L2 MTU.
    pub l2mtu: String,
    /// MAC address.
    pub mac: String,
    /// Running flag.
    pub running: bool,
    /// Disabled flag.
    pub disabled: bool,
}

/// Sort keys for the interfaces table (local ordering only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceSortKey {
    /// By name.
    Name,
    /// By type, then name.
    Type,
    /// By MAC (missing last), then name.
    Mac,
}

/// Reconcile a `.id` selection against freshly loaded records:
/// keep it only when the record still exists.
pub fn reconcile_selection(selected: &mut Option<String>, present_ids: &[String]) {
    if selected
        .as_ref()
        .is_some_and(|id| !present_ids.contains(id))
    {
        *selected = None;
    }
}

/// Reference target kinds the inspector can navigate to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReferenceKind {
    /// A RouterOS interface record.
    Interface,
    /// A bridge interface record.
    Bridge,
}

impl ReferenceKind {
    /// Short label for status messages.
    pub fn label(self) -> &'static str {
        match self {
            ReferenceKind::Interface => "interface",
            ReferenceKind::Bridge => "bridge",
        }
    }
}

/// How a reference value must be matched. `.id` matching is primary;
/// name matching is exact and only used for name-based references.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReferenceMatch {
    /// Exact record `.id` (decimal text).
    Id(String),
    /// Exact record `name` (never substring).
    Name(String),
}

impl ReferenceMatch {
    /// Reference text regardless of match mode.
    pub fn value(&self) -> &str {
        match self {
            ReferenceMatch::Id(value) | ReferenceMatch::Name(value) => value,
        }
    }

    /// Inspector values that are all decimal digits are treated as
    /// possible `.id` references first.
    pub fn auto(value: impl Into<String>) -> Self {
        let value = value.into();
        if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
            ReferenceMatch::Id(value)
        } else {
            ReferenceMatch::Name(value)
        }
    }
}

/// Cache/in-flight identity for one reference lookup on one router.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReferenceKey {
    /// Per-router isolation key supplied by the UI session layer.
    pub router_key: String,
    /// Target record kind.
    pub kind: ReferenceKind,
    /// Exact match specification.
    pub reference: ReferenceMatch,
}

/// One resolvable candidate: stable `.id`, exact `name`, and the
/// typed/legacy payload needed to seed navigation state.
#[derive(Debug, Clone, PartialEq)]
pub struct ReferenceCandidate {
    /// Record `.id` when present.
    pub id: Option<String>,
    /// Record `name` when present.
    pub name: Option<String>,
    /// Native typed record, when the candidate came from JG.
    pub record: Option<rustbox_protocol::domain::DomainRecord>,
    /// Legacy/API attributes, when the candidate came from word rows.
    pub attributes: Option<RosAttributes>,
}

impl ReferenceCandidate {
    /// Candidate from explicit identity fields only.
    pub fn new(id: Option<String>, name: Option<String>) -> Self {
        Self {
            id,
            name,
            record: None,
            attributes: None,
        }
    }

    /// Candidate from a native typed domain record.
    pub fn from_domain_record(record: &rustbox_protocol::domain::DomainRecord) -> Self {
        Self {
            id: record.id(),
            name: record.value("name"),
            record: Some(record.clone()),
            attributes: Some(record.attributes.clone()),
        }
    }

    /// Candidate from legacy/API attributes (`id`/`name` projected).
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: attributes.get(".id").cloned(),
            name: attributes.get("name").cloned(),
            record: None,
            attributes: Some(attributes.clone()),
        }
    }
}

/// Outcome of one reference lookup. The variant is the contract the
/// UI displays; unresolved states are never silently dropped.
#[derive(Debug, Clone, PartialEq)]
pub enum ReferenceResolution {
    /// Exactly one candidate matched.
    Resolved {
        /// Router isolation key.
        router_key: String,
        /// Target kind.
        kind: ReferenceKind,
        /// Match specification used.
        reference: ReferenceMatch,
        /// Resolved candidate.
        candidate: Box<ReferenceCandidate>,
    },
    /// No candidate matched.
    NotFound {
        /// Router isolation key.
        router_key: String,
        /// Target kind.
        kind: ReferenceKind,
        /// Match specification used.
        reference: ReferenceMatch,
    },
    /// Multiple candidates matched a name; never auto-select first.
    Ambiguous {
        /// Router isolation key.
        router_key: String,
        /// Target kind.
        kind: ReferenceKind,
        /// Match specification used.
        reference: ReferenceMatch,
        /// All exact matches.
        candidates: Vec<ReferenceCandidate>,
    },
    /// Target cannot be resolved through available metadata/transport.
    Unsupported {
        /// Router isolation key.
        router_key: String,
        /// Target kind.
        kind: ReferenceKind,
        /// Match specification used.
        reference: ReferenceMatch,
        /// Explanation.
        message: String,
    },
    /// Lookup request failed.
    Failed {
        /// Router isolation key.
        router_key: String,
        /// Target kind.
        kind: ReferenceKind,
        /// Match specification used.
        reference: ReferenceMatch,
        /// Explanation.
        message: String,
    },
}

impl ReferenceResolution {
    /// Target kind carried by every outcome.
    pub fn kind(&self) -> ReferenceKind {
        match self {
            Self::Resolved { kind, .. }
            | Self::NotFound { kind, .. }
            | Self::Ambiguous { kind, .. }
            | Self::Unsupported { kind, .. }
            | Self::Failed { kind, .. } => *kind,
        }
    }

    /// Match specification carried by every outcome.
    pub fn reference(&self) -> &ReferenceMatch {
        match self {
            Self::Resolved { reference, .. }
            | Self::NotFound { reference, .. }
            | Self::Ambiguous { reference, .. }
            | Self::Unsupported { reference, .. }
            | Self::Failed { reference, .. } => reference,
        }
    }

    /// Human-readable result for inspector status labels.
    pub fn message(&self) -> String {
        match self {
            Self::Resolved {
                kind, candidate, ..
            } => format!(
                "Resolved {} reference to {}",
                kind.label(),
                candidate
                    .name
                    .clone()
                    .or_else(|| candidate.id.clone())
                    .unwrap_or_else(|| String::from("(unnamed)"))
            ),
            Self::NotFound {
                kind, reference, ..
            } => format!("No {} record matches '{}'", kind.label(), reference.value()),
            Self::Ambiguous {
                kind,
                reference,
                candidates,
                ..
            } => format!(
                "{} {} records match '{}'; refusing to guess",
                candidates.len(),
                kind.label(),
                reference.value()
            ),
            Self::Unsupported { message, .. } => message.clone(),
            Self::Failed { message, .. } => message.clone(),
        }
    }
}

/// Bounded, per-router reference cache with stale-request protection.
///
/// The resolver is pure view-model state: it performs no network I/O.
/// The backend layer fetches candidates asynchronously and stores the
/// outcome only while the dispatch generation is still current.
#[derive(Debug, Clone, PartialEq)]
pub struct ReferenceResolver {
    router_key: String,
    generation: u64,
    capacity: usize,
    cache: HashMap<ReferenceKey, ReferenceResolution>,
    order: VecDeque<ReferenceKey>,
    in_flight: HashMap<ReferenceKey, u64>,
}

impl Default for ReferenceResolver {
    fn default() -> Self {
        Self::with_capacity(128)
    }
}

impl ReferenceResolver {
    /// Resolver with a bounded positive/negative cache.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            router_key: String::new(),
            generation: 0,
            capacity: capacity.max(1),
            cache: HashMap::new(),
            order: VecDeque::new(),
            in_flight: HashMap::new(),
        }
    }

    /// Current router context for async dispatch.
    pub fn router_key(&self) -> &str {
        &self.router_key
    }

    /// Switch router context, clearing cache and in-flight lookups.
    pub fn set_router(&mut self, router_key: impl Into<String>) {
        let router_key = router_key.into();
        if self.router_key != router_key {
            self.router_key = router_key;
            self.cache.clear();
            self.order.clear();
            self.in_flight.clear();
            self.generation = self.generation.wrapping_add(1);
        }
    }

    /// Invalidate every cached/in-flight lookup and retire older
    /// async generations (disconnect, tab switch, workspace reset).
    pub fn invalidate_all(&mut self) {
        self.cache.clear();
        self.order.clear();
        self.in_flight.clear();
        self.generation = self.generation.wrapping_add(1);
    }

    /// Invalidate one target kind for one router after a refresh of
    /// that listing; older async generations for it become stale.
    pub fn invalidate_kind(&mut self, router_key: &str, kind: ReferenceKind) {
        self.cache
            .retain(|key, _| !(key.router_key == router_key && key.kind == kind));
        self.order
            .retain(|key| !(key.router_key == router_key && key.kind == kind));
        self.in_flight
            .retain(|key, _| !(key.router_key == router_key && key.kind == kind));
        self.generation = self.generation.wrapping_add(1);
    }

    /// Match candidates exactly. `.id` matches never fall back to a
    /// name that happens to look numeric, and name matches never use
    /// substring semantics.
    pub fn match_candidates(
        router_key: String,
        kind: ReferenceKind,
        reference: ReferenceMatch,
        candidates: &[ReferenceCandidate],
    ) -> ReferenceResolution {
        let matches: Vec<ReferenceCandidate> = match &reference {
            ReferenceMatch::Id(id) => candidates
                .iter()
                .filter(|candidate| candidate.id.as_deref() == Some(id.as_str()))
                .cloned()
                .collect(),
            ReferenceMatch::Name(name) => candidates
                .iter()
                .filter(|candidate| candidate.name.as_deref() == Some(name.as_str()))
                .cloned()
                .collect(),
        };
        match matches.len() {
            0 => ReferenceResolution::NotFound {
                router_key,
                kind,
                reference,
            },
            1 => ReferenceResolution::Resolved {
                router_key,
                kind,
                reference,
                candidate: Box::new(matches.into_iter().next().expect("one match")),
            },
            _ => ReferenceResolution::Ambiguous {
                router_key,
                kind,
                reference,
                candidates: matches,
            },
        }
    }

    /// Resolve from already-loaded candidates. Positive results are
    /// cached; NotFound/Ambiguous from a possibly incomplete loaded
    /// list are not cached, so the caller can still fetch freshly.
    pub fn resolve_loaded(
        &mut self,
        router_key: impl Into<String>,
        kind: ReferenceKind,
        reference: ReferenceMatch,
        candidates: &[ReferenceCandidate],
    ) -> ReferenceResolution {
        let router_key = router_key.into();
        let key = ReferenceKey {
            router_key: router_key.clone(),
            kind,
            reference: reference.clone(),
        };
        if let Some(cached) = self.cache.get(&key) {
            return cached.clone();
        }
        let outcome = Self::match_candidates(router_key, kind, reference, candidates);
        if matches!(outcome, ReferenceResolution::Resolved { .. }) {
            self.cache_insert(key, outcome.clone());
        }
        outcome
    }

    /// Begin one asynchronous lookup, deduplicating an identical
    /// in-flight request. Returns the dispatch generation.
    pub fn begin_lookup(
        &mut self,
        router_key: impl Into<String>,
        kind: ReferenceKind,
        reference: ReferenceMatch,
    ) -> Option<u64> {
        let router_key = router_key.into();
        self.set_router(router_key.clone());
        let key = ReferenceKey {
            router_key,
            kind,
            reference,
        };
        if self.in_flight.contains_key(&key) {
            return None;
        }
        self.generation = self.generation.wrapping_add(1);
        self.in_flight.insert(key, self.generation);
        Some(self.generation)
    }

    /// Remove an in-flight marker only when the generation matches.
    pub fn finish_lookup(&mut self, key: &ReferenceKey, generation: u64) -> bool {
        if self.in_flight.get(key) == Some(&generation) {
            self.in_flight.remove(key);
            true
        } else {
            false
        }
    }

    /// Store an async outcome only while its generation is current.
    /// Returns false for stale results, which the UI must ignore.
    pub fn store_outcome(
        &mut self,
        key: ReferenceKey,
        generation: u64,
        outcome: ReferenceResolution,
    ) -> bool {
        if generation != self.generation || self.in_flight.get(&key) != Some(&generation) {
            return false;
        }
        self.in_flight.remove(&key);
        if matches!(
            outcome,
            ReferenceResolution::Resolved { .. }
                | ReferenceResolution::NotFound { .. }
                | ReferenceResolution::Ambiguous { .. }
        ) {
            self.cache_insert(key, outcome);
        }
        true
    }

    fn cache_insert(&mut self, key: ReferenceKey, outcome: ReferenceResolution) {
        if let Some(position) = self.order.iter().position(|existing| existing == &key) {
            self.order.remove(position);
        }
        self.order.push_back(key.clone());
        self.cache.insert(key, outcome);
        while self.cache.len() > self.capacity {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.cache.remove(&oldest);
        }
    }
}

/// Verified file subtype labels (JG `typeon:'type'` typevalues).
pub fn file_subtype_label(value: u64) -> Option<&'static str> {
    match value {
        0 => Some("Text"),
        1 => Some("Package"),
        2 => Some("Backup"),
        3 => Some("Script"),
        4 => Some("Support Info"),
        5 => Some("Directory"),
        6 => Some("SSH Key"),
        9 => Some("Store"),
        _ => None,
    }
}

/// File handler generation, detected from the record's handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileGeneration {
    /// Legacy fileman `[72]` (`container` numeric parents).
    Legacy,
    /// File2 `[72,5]` (`containerMsgId` message parents).
    File2,
    /// Any other handler; parent semantics unknown.
    Unknown,
}

/// One extracted file-tree input from a typed record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTreeInput {
    /// Stable record identity (generation-specific).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Raw `type` subtype value, when present.
    pub subtype: Option<u64>,
    /// Parent identity within the same generation, when present.
    pub parent: Option<String>,
    /// Source generation.
    pub generation: FileGeneration,
}

/// First text value inside a message-typed field (`JgValue::Message`
/// inner fields), when the schema carries identity that way.
fn message_inner_text(
    field: Option<&rustbox_protocol::m2_session::JgRecordField>,
) -> Option<String> {
    use rustbox_protocol::m2_session::JgValue;
    match &field?.value {
        JgValue::Message(inner) => inner
            .first()
            .and_then(|inner| inner.value.as_string())
            .filter(|text| !text.is_empty()),
        _ => None,
    }
}

/// Stable tree identity of one file record: File2 records carry
/// their identity in the `id` message field (FE `.id` may be
/// absent); every other generation uses FE `.id`. Falls back to
/// the collection index so identity is never empty.
pub fn file_tree_record_id(
    record: &rustbox_protocol::domain::DomainRecord,
    index: usize,
) -> String {
    match record.handler.as_slice() {
        [72, 5] => message_inner_text(record.field("id"))
            .or_else(|| record.value("file-name"))
            .unwrap_or_else(|| index.to_string()),
        _ => record.id().unwrap_or_else(|| index.to_string()),
    }
}

/// Extract generation-aware tree inputs from typed file records.
/// Legacy parents are numeric `container` ids (0, `u32::MAX`
/// sentinel, or missing = root; live CHR root uses the sentinel).
/// File2 parents are `containerMsgId` message identities whose
/// inner text matches the parent record's `id` message identity
/// (absent at root, live-verified on RouterOS 7.20.8). Cross-
/// generation parent matching is never attempted by the builder.
pub fn file_tree_inputs(records: &[rustbox_protocol::domain::DomainRecord]) -> Vec<FileTreeInput> {
    records
        .iter()
        .enumerate()
        .map(|(index, record)| {
            let generation = match record.handler.as_slice() {
                [72] => FileGeneration::Legacy,
                [72, 5] => FileGeneration::File2,
                _ => FileGeneration::Unknown,
            };
            let id = file_tree_record_id(record, index);
            let parent = match generation {
                FileGeneration::Legacy => record
                    .u64_value("container")
                    .filter(|value| *value != 0 && *value != u64::from(u32::MAX))
                    .map(|value| value.to_string()),
                FileGeneration::File2 => {
                    message_inner_text(record.field("containermsgid")).or_else(|| {
                        // Numeric carrier (raw key 5) mirrors the
                        // legacy container; only usable when File2
                        // identities are numeric in this collection.
                        record
                            .record
                            .get_key(5)
                            .and_then(|field| field.value.as_string())
                            .filter(|value| value != "4294967295")
                    })
                }
                FileGeneration::Unknown => None,
            };
            FileTreeInput {
                id,
                name: record
                    .value("file-name")
                    .or_else(|| record.value("name"))
                    .unwrap_or_default(),
                subtype: record.u64_value("type"),
                parent,
                generation,
            }
        })
        .collect()
}

/// One node of the built file tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileNode {
    /// Stable identity.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Raw subtype value.
    pub subtype: Option<u64>,
    /// Verified subtype label, or the raw number when unknown.
    pub subtype_label: String,
    /// Resolved parent identity (same generation only).
    pub parent: Option<String>,
    /// Child identities in input order.
    pub children: Vec<String>,
    /// Source generation.
    pub generation: FileGeneration,
    /// Depth below a root (0 for roots and orphans).
    pub depth: usize,
}

/// Deterministic file tree. Orphans (missing/cross-generation
/// parents) and cycle members are listed separately and are never
/// silently discarded; cycles are excluded from roots.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileTree {
    /// Node identities in input order (first occurrence wins).
    pub order: Vec<String>,
    /// Nodes by identity.
    pub nodes: HashMap<String, FileNode>,
    /// Root identities in input order.
    pub roots: Vec<String>,
    /// Identities whose parent could not be resolved.
    pub orphans: Vec<String>,
    /// Identities participating in a parent cycle (incl. self-loop).
    pub cycles: Vec<String>,
    /// Duplicate identities seen after the first occurrence.
    pub duplicates: Vec<String>,
}

/// Build a generation-aware directory tree from extracted inputs.
pub fn build_file_tree(inputs: &[FileTreeInput]) -> FileTree {
    let mut tree = FileTree::default();
    for input in inputs {
        if tree.nodes.contains_key(&input.id) {
            tree.duplicates.push(input.id.clone());
            continue;
        }
        let label = input
            .subtype
            .and_then(file_subtype_label)
            .map(str::to_string)
            .unwrap_or_else(|| {
                input
                    .subtype
                    .map(|value| value.to_string())
                    .unwrap_or_default()
            });
        tree.order.push(input.id.clone());
        tree.nodes.insert(
            input.id.clone(),
            FileNode {
                id: input.id.clone(),
                name: input.name.clone(),
                subtype: input.subtype,
                subtype_label: label,
                parent: None,
                children: Vec::new(),
                generation: input.generation,
                depth: 0,
            },
        );
    }
    // Resolve parents only within the same generation.
    for input in inputs {
        let Some(parent_id) = &input.parent else {
            continue;
        };
        if parent_id == &input.id {
            continue;
        }
        let resolvable = tree
            .nodes
            .get(parent_id)
            .is_some_and(|parent| parent.generation == input.generation);
        if resolvable {
            if let Some(node) = tree.nodes.get_mut(&input.id) {
                node.parent = Some(parent_id.clone());
            }
        }
    }
    for id in &tree.order {
        if let Some(parent_id) = tree.nodes[id].parent.clone() {
            if let Some(parent) = tree.nodes.get_mut(&parent_id) {
                parent.children.push(id.clone());
            }
        }
    }
    // Cycle detection over parent pointers (iterative colouring).
    let mut state: HashMap<String, u8> = HashMap::new(); // 1=visiting, 2=done
    let mut cycle_members: Vec<String> = Vec::new();
    for start in &tree.order {
        if state.get(start).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut path: Vec<String> = Vec::new();
        let mut current = Some(start.clone());
        while let Some(id) = current {
            match state.get(&id).copied().unwrap_or(0) {
                2 => break,
                1 => {
                    if let Some(pos) = path.iter().position(|item| item == &id) {
                        for member in &path[pos..] {
                            if !cycle_members.contains(member) {
                                cycle_members.push(member.clone());
                            }
                        }
                    }
                    break;
                }
                _ => {
                    state.insert(id.clone(), 1);
                    path.push(id.clone());
                    current = tree.nodes.get(&id).and_then(|node| node.parent.clone());
                }
            }
        }
        for id in path {
            state.insert(id, 2);
        }
    }
    for input in inputs {
        if input.parent.as_ref() == Some(&input.id) && !cycle_members.contains(&input.id) {
            cycle_members.push(input.id.clone());
        }
    }
    tree.cycles = tree
        .order
        .iter()
        .filter(|id| cycle_members.contains(id))
        .cloned()
        .collect();
    // Roots are parentless non-cycle nodes; assigned-parent nodes
    // whose parent is missing/cross-generation/self are orphans.
    for input in inputs {
        let Some(node) = tree.nodes.get(&input.id) else {
            continue;
        };
        if tree.cycles.contains(&input.id)
            || tree.roots.contains(&input.id)
            || tree.orphans.contains(&input.id)
        {
            continue;
        }
        match &input.parent {
            None => tree.roots.push(input.id.clone()),
            Some(parent_id) => {
                let resolved = node.parent.as_ref() == Some(parent_id);
                if !resolved {
                    tree.orphans.push(input.id.clone());
                }
            }
        }
    }
    // Depths via DFS from roots and orphans (deterministic order).
    fn assign_depths(tree: &mut FileTree, starts: &[String]) {
        let mut stack: Vec<(String, usize)> =
            starts.iter().rev().map(|id| (id.clone(), 0usize)).collect();
        let mut visited: Vec<String> = Vec::new();
        while let Some((id, depth)) = stack.pop() {
            if visited.contains(&id) {
                continue;
            }
            visited.push(id.clone());
            let children = match tree.nodes.get_mut(&id) {
                Some(node) => {
                    node.depth = depth;
                    node.children.clone()
                }
                None => continue,
            };
            for child in children.iter().rev() {
                stack.push((child.clone(), depth + 1));
            }
        }
    }
    let roots = tree.roots.clone();
    assign_depths(&mut tree, &roots);
    let orphans = tree.orphans.clone();
    assign_depths(&mut tree, &orphans);
    // Descendants of cycle members are unreachable from roots and
    // orphans; surface them as orphans instead of dropping them.
    let mut reached: Vec<String> = Vec::new();
    let mut stack: Vec<String> = tree
        .roots
        .iter()
        .chain(tree.orphans.iter())
        .cloned()
        .collect();
    while let Some(id) = stack.pop() {
        if reached.contains(&id) {
            continue;
        }
        reached.push(id.clone());
        if let Some(node) = tree.nodes.get(&id) {
            stack.extend(node.children.iter().cloned());
        }
    }
    let stranded: Vec<String> = tree
        .order
        .iter()
        .filter(|id| {
            !reached.contains(id) && !tree.cycles.contains(id) && !tree.orphans.contains(id)
        })
        .cloned()
        .collect();
    if !stranded.is_empty() {
        tree.orphans.extend(stranded.iter().cloned());
        assign_depths(&mut tree, &stranded);
    }
    tree
}

/// Whether one tree node matches a search needle (already
/// lower-cased): name, subtype label, identity, or its parent's
/// name (directory context). Empty needle matches everything.
pub fn file_node_matches(tree: &FileTree, node: &FileNode, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let hit = |text: &str| text.to_ascii_lowercase().contains(needle);
    hit(&node.name)
        || hit(&node.subtype_label)
        || hit(&node.id)
        || node.parent.as_ref().is_some_and(|parent_id| {
            tree.nodes
                .get(parent_id)
                .is_some_and(|parent| hit(&parent.name))
        })
}

/// Node identities to render, in DFS order from roots then orphans.
///
/// - `collapsed` hides a node's subtree (the node stays visible).
/// - An active search overrides collapse: matches and all their
///   ancestors stay visible so hierarchy context is never destroyed.
/// - Cycle members are excluded (listed separately by callers).
pub fn visible_file_tree_ids(
    tree: &FileTree,
    collapsed: &HashSet<String>,
    search: &str,
) -> Vec<String> {
    let needle = search.trim().to_ascii_lowercase();
    // With a needle: a node is visible when it or any descendant
    // matches; compute the match-or-ancestor set bottom-up in
    // reverse `order` (parents could follow children in input, so
    // iterate to a fixpoint over parent pointers instead).
    let search_visible: HashSet<String> = if needle.is_empty() {
        HashSet::new()
    } else {
        let mut visible: HashSet<String> = tree
            .nodes
            .values()
            .filter(|node| file_node_matches(tree, node, &needle))
            .map(|node| node.id.clone())
            .collect();
        let mut frontier: Vec<String> = visible.iter().cloned().collect();
        while let Some(id) = frontier.pop() {
            if let Some(parent) = tree.nodes.get(&id).and_then(|node| node.parent.clone()) {
                if visible.insert(parent.clone()) {
                    frontier.push(parent);
                }
            }
        }
        visible
    };
    let mut out: Vec<String> = Vec::new();
    let mut stack: Vec<String> = tree
        .roots
        .iter()
        .chain(tree.orphans.iter())
        .rev()
        .cloned()
        .collect();
    while let Some(id) = stack.pop() {
        if out.contains(&id) {
            continue;
        }
        let Some(node) = tree.nodes.get(&id) else {
            continue;
        };
        if !needle.is_empty() && !search_visible.contains(&id) {
            continue;
        }
        out.push(id.clone());
        let is_collapsed = needle.is_empty() && collapsed.contains(&id);
        if !is_collapsed {
            for child in node.children.iter().rev() {
                stack.push(child.clone());
            }
        }
    }
    out
}

/// Drop collapsed-state identities that no longer exist after a
/// refresh, so stale state cannot resurrect hidden subtrees.
pub fn prune_collapsed(tree: &FileTree, collapsed: &mut HashSet<String>) {
    collapsed.retain(|id| tree.nodes.contains_key(id));
}

/// Local search over interface rows (name/type/MAC/id, case-insensitive).
/// Pure view-model logic: no network, no rendering.
pub fn filter_interface_rows<'a>(rows: &'a [InterfaceRow], text: &str) -> Vec<&'a InterfaceRow> {
    let needle = text.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return rows.iter().collect();
    }
    rows.iter()
        .filter(|row| {
            row.name.to_ascii_lowercase().contains(&needle)
                || row.kind.to_ascii_lowercase().contains(&needle)
                || row.mac.to_ascii_lowercase().contains(&needle)
                || row.id.contains(&needle)
        })
        .collect()
}

/// Sort interface rows locally (missing MAC sorts last, never as zero).
pub fn sort_interface_rows(rows: &mut [InterfaceRow], key: InterfaceSortKey) {
    match key {
        InterfaceSortKey::Name => rows.sort_by(|a, b| a.name.cmp(&b.name)),
        InterfaceSortKey::Type => {
            rows.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)))
        }
        InterfaceSortKey::Mac => rows.sort_by(|a, b| match (a.mac.is_empty(), b.mac.is_empty()) {
            (false, false) => a.mac.cmp(&b.mac).then_with(|| a.name.cmp(&b.name)),
            (false, true) => std::cmp::Ordering::Less,
            (true, false) => std::cmp::Ordering::Greater,
            (true, true) => a.name.cmp(&b.name),
        }),
    }
}

/// One display row of the shared typed record table: stable identity
/// plus (field, formatted value) cells in schema order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TableRow {
    /// Stable record identity (`.id` decimal, else row index).
    pub id: String,
    /// (canonical field name, formatted value) cells.
    pub values: Vec<(String, String)>,
}

impl TableRow {
    /// Formatted cell for a canonical field name, if present.
    pub fn cell(&self, field: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(name, _)| name == field)
            .map(|(_, value)| value.as_str())
    }
}

/// Build table rows from typed domain records (canonical values
/// preserved on the records; formatting is display-only here).
pub fn table_rows(records: &[rustbox_protocol::domain::DomainRecord]) -> Vec<TableRow> {
    records
        .iter()
        .enumerate()
        .map(|(index, record)| {
            let id = record.id().unwrap_or_else(|| index.to_string());
            let values = record
                .record
                .fields
                .iter()
                .map(|field| {
                    let name = field
                        .name
                        .clone()
                        .unwrap_or_else(|| format!("key_{}", field.key_id));
                    let value = record
                        .attributes
                        .get(&name)
                        .cloned()
                        .or_else(|| field.formatted(record.clock.as_ref()))
                        .or_else(|| field.value.as_string())
                        .unwrap_or_default();
                    (name, value)
                })
                .collect();
            TableRow { id, values }
        })
        .collect()
}

/// Local search across the named fields (plus row id). Empty needle
/// matches everything. Canonical values searchable via their cells.
pub fn filter_table_rows<'a>(
    rows: &'a [TableRow],
    text: &str,
    fields: &[&str],
) -> Vec<&'a TableRow> {
    let needle = text.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return rows.iter().collect();
    }
    rows.iter()
        .filter(|row| {
            row.id.to_ascii_lowercase().contains(&needle)
                || fields.iter().any(|field| {
                    row.cell(field)
                        .is_some_and(|value| value.to_ascii_lowercase().contains(&needle))
                })
        })
        .collect()
}

fn compare_cell_values(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    if let (Ok(x), Ok(y)) = (a.parse::<i64>(), b.parse::<i64>()) {
        return x.cmp(&y);
    }
    if let (Ok(x), Ok(y)) = (
        a.parse::<std::net::Ipv4Addr>(),
        b.parse::<std::net::Ipv4Addr>(),
    ) {
        return x.cmp(&y);
    }
    if let (Ok(x), Ok(y)) = (
        a.parse::<std::net::Ipv6Addr>(),
        b.parse::<std::net::Ipv6Addr>(),
    ) {
        return x.cmp(&y);
    }
    match (a, b) {
        ("true", "false") => Ordering::Greater,
        ("false", "true") => Ordering::Less,
        _ => a.cmp(b),
    }
}

/// Type-aware local sort on one canonical field. Missing/empty
/// values sort last in both directions.
pub fn sort_table_rows(rows: &mut [TableRow], field: &str, descending: bool) {
    rows.sort_by(|a, b| {
        let av = a.cell(field).unwrap_or("");
        let bv = b.cell(field).unwrap_or("");
        match (av.is_empty(), bv.is_empty()) {
            (true, true) => std::cmp::Ordering::Equal,
            (true, false) => std::cmp::Ordering::Greater,
            (false, true) => std::cmp::Ordering::Less,
            (false, false) => {
                let ordering = compare_cell_values(av, bv);
                if descending {
                    ordering.reverse()
                } else {
                    ordering
                }
            }
        }
    });
}

/// Explicit per-domain view status (kept separate from record count:
/// a valid empty result is `Empty`, never `Failed`).
// Loading/Failed are exercised by tests and reserved for in-flight
// refresh wiring; dead-code analysis cannot see test-only uses.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewStatus {
    /// Nothing queried yet this session.
    Idle,
    /// A refresh is in flight.
    Loading,
    /// Complete records present.
    Loaded,
    /// Records present but collection was partial.
    Partial,
    /// Query succeeded; zero records.
    Empty,
    /// No handler resolves this path in the live catalog.
    Unsupported,
    /// Query failed (error retained by the caller as toast/status).
    Failed,
    /// Collection budget expired before completion was confirmed.
    TimedOut,
    /// Collection ended without a confirmed terminator; a zero-row
    /// result here is not a verified empty listing.
    CompletionUnknown,
}

impl ViewStatus {
    /// Short human label for window banners.
    pub fn label(&self) -> &'static str {
        match self {
            ViewStatus::Idle => "Not refreshed yet",
            ViewStatus::Loading => "Loading…",
            ViewStatus::Loaded => "Loaded",
            ViewStatus::Partial => "Partial results",
            ViewStatus::Empty => "No records",
            ViewStatus::Unsupported => "Unsupported in catalog",
            ViewStatus::Failed => "Query failed",
            ViewStatus::TimedOut => "Timed out",
            ViewStatus::CompletionUnknown => "Completion unknown",
        }
    }
}

/// Shared per-domain table state: search, sort, selection,
/// completeness and freshness. One instance per router tab/window
/// (stored on the app state, never shared across routers).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DomainViewState {
    /// Local search text.
    pub search: String,
    /// Active sort field, if any.
    pub sort_field: Option<String>,
    /// Sort direction for `sort_field`.
    pub descending: bool,
    /// Selected record by stable `.id`.
    pub selected_id: Option<String>,
    /// Native collection completeness of the last load.
    pub complete: bool,
    /// Whether any load has happened this session.
    pub loaded: bool,
    /// Last successful load instant.
    pub updated_at: Option<std::time::Instant>,
    /// Unsupported-handler state from the last native attempt.
    pub unsupported: bool,
    /// Failed-request state from the last attempt.
    pub failed: bool,
    /// Timed-out state from the last attempt.
    pub timed_out: bool,
}

impl DomainViewState {
    /// Derive the banner status from state + current row count.
    pub fn status(&self, row_count: usize) -> ViewStatus {
        if self.unsupported {
            ViewStatus::Unsupported
        } else if self.failed {
            ViewStatus::Failed
        } else if self.timed_out {
            ViewStatus::TimedOut
        } else if !self.loaded {
            ViewStatus::Idle
        } else if !self.complete {
            // Zero rows without confirmed completion is unknown,
            // never a verified Empty.
            if row_count == 0 {
                ViewStatus::CompletionUnknown
            } else {
                ViewStatus::Partial
            }
        } else if row_count == 0 {
            ViewStatus::Empty
        } else {
            ViewStatus::Loaded
        }
    }

    /// Human freshness label ("updated 12s ago"), if ever loaded.
    pub fn freshness(&self) -> Option<String> {
        self.updated_at
            .map(|at| format!("updated {}s ago", at.elapsed().as_secs()))
    }

    /// Record a successful native load.
    pub fn mark_loaded(&mut self, complete: bool) {
        self.loaded = true;
        self.unsupported = false;
        self.failed = false;
        self.timed_out = false;
        self.complete = complete;
        self.updated_at = Some(std::time::Instant::now());
    }

    /// Record an unsupported native attempt.
    pub fn mark_unsupported(&mut self) {
        self.loaded = true;
        self.unsupported = true;
        self.failed = false;
        self.timed_out = false;
        self.complete = false;
    }

    /// Record a failed native/API attempt.
    pub fn mark_failed(&mut self) {
        self.loaded = true;
        self.unsupported = false;
        self.failed = true;
        self.timed_out = false;
        self.complete = false;
    }

    /// Record a collection that expired its budget before
    /// completion was confirmed (collected records, if any, stay).
    pub fn mark_timed_out(&mut self) {
        self.loaded = true;
        self.unsupported = false;
        self.failed = false;
        self.timed_out = true;
        self.complete = false;
    }

    /// Apply a protocol collection status to this view.
    pub fn mark_status(&mut self, status: rustbox_protocol::domain::CollectionStatus) {
        use rustbox_protocol::domain::CollectionStatus;
        match status {
            CollectionStatus::Complete => self.mark_loaded(true),
            CollectionStatus::Partial | CollectionStatus::CompletionUnknown => {
                self.mark_loaded(false)
            }
            CollectionStatus::TimedOut => self.mark_timed_out(),
            CollectionStatus::Unsupported => self.mark_unsupported(),
            CollectionStatus::Failed => self.mark_failed(),
        }
    }
}

/// Apply a view state's search + sort to table rows (local only).
pub fn visible_table_rows(
    rows: &[TableRow],
    view: &DomainViewState,
    fields: &[&str],
) -> Vec<TableRow> {
    let mut visible: Vec<TableRow> = filter_table_rows(rows, &view.search, fields)
        .into_iter()
        .cloned()
        .collect();
    if let Some(field) = &view.sort_field {
        sort_table_rows(&mut visible, field, view.descending);
    }
    visible
}

impl InterfaceRow {
    /// Parse an interface record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get(attributes, ".id"),
            name: get(attributes, "name"),
            kind: get(attributes, "type"),
            mtu: get(attributes, "mtu"),
            l2mtu: get(attributes, "l2mtu"),
            mac: get(attributes, "mac-address"),
            running: parse_bool(attributes.get("running")),
            disabled: parse_bool(attributes.get("disabled")),
        }
    }

    /// Winbox-style `R` / `X` flags.
    pub fn flags(&self) -> String {
        let mut flags = String::new();
        if self.running {
            flags.push('R');
        }
        if self.disabled {
            flags.push('X');
        }
        flags
    }
}

/// One row of `/ip/address/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddressRow {
    /// RouterOS `.id`.
    pub id: String,
    /// Address with prefix.
    pub address: String,
    /// Network.
    pub network: String,
    /// Interface name.
    pub interface: String,
    /// Disabled flag.
    pub disabled: bool,
    /// Comment.
    pub comment: String,
}

impl AddressRow {
    /// Parse an address record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get(attributes, ".id"),
            address: get(attributes, "address"),
            network: get(attributes, "network"),
            interface: get(attributes, "interface"),
            disabled: parse_bool(attributes.get("disabled")),
            comment: get(attributes, "comment"),
        }
    }
}

/// One row of `/ip/route/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteRow {
    /// RouterOS `.id`.
    pub id: String,
    /// Destination prefix.
    pub dst_address: String,
    /// Gateway.
    pub gateway: String,
    /// Distance.
    pub distance: String,
    /// Routing table.
    pub routing_table: String,
    /// Active flag.
    pub active: bool,
    /// Static flag.
    pub is_static: bool,
    /// Dynamic flag.
    pub dynamic: bool,
    /// Disabled flag.
    pub disabled: bool,
}

impl RouteRow {
    /// Parse a route record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get(attributes, ".id"),
            dst_address: get(attributes, "dst-address"),
            gateway: get(attributes, "gateway"),
            distance: get(attributes, "distance"),
            routing_table: get(attributes, "routing-table"),
            active: parse_bool(attributes.get("active")),
            is_static: parse_bool(attributes.get("static")),
            dynamic: parse_bool(attributes.get("dynamic")),
            disabled: parse_bool(attributes.get("disabled")),
        }
    }

    /// Compact flag column: `A` active, `S` static, `D` dynamic, `X` disabled.
    pub fn flags(&self) -> String {
        let mut flags = String::new();
        if self.active {
            flags.push('A');
        }
        if self.is_static {
            flags.push('S');
        }
        if self.dynamic {
            flags.push('D');
        }
        if self.disabled {
            flags.push('X');
        }
        flags
    }
}

/// One row of `/log/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogRow {
    /// Timestamp.
    pub time: String,
    /// Comma-separated topics.
    pub topics: String,
    /// Log message.
    pub message: String,
}

impl LogRow {
    /// Parse a log record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            time: get(attributes, "time"),
            topics: get(attributes, "topics"),
            message: get(attributes, "message"),
        }
    }

    /// Case-insensitive topic/message match used by the filter box.
    pub fn matches(&self, filter: &str) -> bool {
        if filter.is_empty() {
            return true;
        }
        let needle = filter.to_ascii_lowercase();
        self.topics.to_ascii_lowercase().contains(&needle)
            || self.message.to_ascii_lowercase().contains(&needle)
    }
}

/// Repair the simple-queue `target` attribute: the `[20,9]`
/// schema declares two fields named `target` (an enum selector
/// and a multi-network list); formatted attributes keep the
/// last writer, which live-verified as the selector (`"0"`).
/// Prefer the multi-typed field's value (the actual networks).
/// Decode one multi-network target element: a message carrying
/// `(address, mask)` u32 pairs in LSB-first wire order (live
/// `[20,9]` shape: `131264`/`16777215` = `192.0.2.0/24`).
fn decode_network_message(
    fields: &[rustbox_protocol::m2_session::JgRecordField],
) -> Option<String> {
    use rustbox_protocol::m2_session::JgValue;
    let nums: Vec<u32> = fields
        .iter()
        .filter_map(|f| match f.value {
            JgValue::U32(v) => Some(v),
            JgValue::U64(v) => u32::try_from(v).ok(),
            _ => None,
        })
        .collect();
    let (addr, mask) = (nums.first()?, nums.get(1)?);
    Some(format!(
        "{}.{}.{}.{}/{}",
        addr & 0xFF,
        (addr >> 8) & 0xFF,
        (addr >> 16) & 0xFF,
        (addr >> 24) & 0xFF,
        mask.count_ones()
    ))
}

pub fn repair_queue_target(record: &mut rustbox_protocol::domain::DomainRecord) {
    use rustbox_protocol::m2_session::JgValue;
    let multi_field = record
        .record
        .fields
        .iter()
        .filter(|field| field.name.as_deref() == Some("target"))
        .find(|field| field.def.as_ref().is_some_and(|def| def.ui_type == "multi"));
    let Some(field) = multi_field else {
        return;
    };
    let decoded = match &field.value {
        JgValue::List(elements) => {
            let rendered: Vec<String> = elements
                .iter()
                .filter_map(|elem| match elem {
                    JgValue::Message(inner) => decode_network_message(inner),
                    other => other.as_string().filter(|s| !s.is_empty()),
                })
                .collect();
            (!rendered.is_empty()).then(|| rendered.join(","))
        }
        JgValue::MessageArray(messages) => {
            let rendered: Vec<String> = messages
                .iter()
                .filter_map(|inner| decode_network_message(inner))
                .collect();
            (!rendered.is_empty()).then(|| rendered.join(","))
        }
        _ => field
            .formatted(record.clock.as_ref())
            .filter(|s| !s.is_empty() && s != "<message>")
            .or_else(|| field.value.as_string().filter(|s| !s.is_empty())),
    };
    if let Some(value) = decoded {
        record.attributes.insert(String::from("target"), value);
    }
}

/// Disabled state of a simple-queue record from the FE0008
/// `inactive` flag. Evidence: controlled enabled-to-disabled
/// capture on lab CHR flipped exactly FE0008 (and FE000A)
/// with word `disabled=false->true`, everything else equal;
/// FE0008 is the bundle-named `inactive` flag in generic
/// record schemas. `None` when the flag is absent — callers
/// must treat the state as unknown, never as `false`.
pub fn queue_disabled_state(record: &rustbox_protocol::domain::DomainRecord) -> Option<bool> {
    use rustbox_protocol::m2_session::JgValue;
    match &record.record.get_key(0x00FE_0008)?.value {
        JgValue::Bool(b) => Some(*b),
        _ => None,
    }
}

/// Insert the FE0008-derived `disabled` attribute when the flag
/// is present (projection only; raw fields untouched).
pub fn repair_queue_disabled(record: &mut rustbox_protocol::domain::DomainRecord) {
    if let Some(disabled) = queue_disabled_state(record) {
        record
            .attributes
            .insert(String::from("disabled"), disabled.to_string());
    }
}

/// WireGuard peer fields that must never be displayed: key material
/// and generated client config (which embeds the client private
/// key). Public keys are not sensitive.
pub fn is_wireguard_sensitive_field(name: &str) -> bool {
    let key = name.to_ascii_lowercase();
    key.contains("private-key") || key.contains("preshared-key") || key == "client-config"
}

/// Redact sensitive WireGuard values in place (formatted attributes
/// and canonical record fields) before records reach the UI.
pub fn scrub_wireguard_secrets(records: &mut [rustbox_protocol::domain::DomainRecord]) {
    use rustbox_protocol::m2_session::JgValue;
    for record in records.iter_mut() {
        for (key, value) in record.attributes.iter_mut() {
            if is_wireguard_sensitive_field(key) {
                *value = String::from("<redacted>");
            }
        }
        for field in record.record.fields.iter_mut() {
            let sensitive = field
                .name
                .as_deref()
                .is_some_and(is_wireguard_sensitive_field);
            if sensitive {
                field.value = JgValue::Str(String::from("<redacted>"));
            }
        }
    }
}

/// True when attributes carry an IPv6-literal `address` value.
/// Used to drop IPv4 rows that ROS6 JG catalogs expose through
/// the Info-wrapped IPv4-identical `/ipv6/address` handler
/// ([103,79,20,1]) before they can render as IPv6 addresses.
pub fn address_is_ipv6(attributes: &RosAttributes) -> bool {
    attributes
        .get("address")
        .is_some_and(|value| value.contains(':'))
}

/// Extract `(name, rx-bps, tx-bps)` from a monitor-traffic record.
pub fn traffic_from_record(attributes: &RosAttributes) -> Option<(String, u64, u64)> {
    let name = attributes.get("name")?.clone();
    let rx = parse_rate(
        attributes
            .get("rx-bits-per-second")
            .map(String::as_str)
            .unwrap_or("0"),
    );
    let tx = parse_rate(
        attributes
            .get("tx-bits-per-second")
            .map(String::as_str)
            .unwrap_or("0"),
    );
    Some((name, rx, tx))
}

/// Parse a RouterOS rate, accepting raw bps or `kbps`/`Mbps`/`Gbps` suffixes.
pub fn parse_rate(raw: &str) -> u64 {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return 0;
    }

    let lower = trimmed.to_ascii_lowercase();
    for (suffix, multiplier) in [
        ("gbps", 1_000_000_000.0),
        ("mbps", 1_000_000.0),
        ("kbps", 1_000.0),
        ("bps", 1.0),
    ] {
        if let Some(number) = lower.strip_suffix(suffix) {
            return number
                .trim()
                .parse::<f64>()
                .map(|value| (value * multiplier).max(0.0) as u64)
                .unwrap_or(0);
        }
    }

    lower.parse::<u64>().unwrap_or(0)
}

/// Format a bit rate for the UI.
pub fn format_rate(bits_per_second: u64) -> String {
    if bits_per_second >= 1_000_000_000 {
        format!("{:.1} Gbps", bits_per_second as f64 / 1_000_000_000.0)
    } else if bits_per_second >= 1_000_000 {
        format!("{:.1} Mbps", bits_per_second as f64 / 1_000_000.0)
    } else if bits_per_second >= 1_000 {
        format!("{:.1} kbps", bits_per_second as f64 / 1_000.0)
    } else {
        format!("{bits_per_second} bps")
    }
}

/// Format bytes with binary units.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * 1024;
    const GIB: u64 = MIB * 1024;

    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

fn get(attributes: &RosAttributes, key: &str) -> String {
    attributes.get(key).cloned().unwrap_or_default()
}

fn parse_bool(value: Option<&String>) -> bool {
    matches!(
        value.map(String::as_str),
        Some("") | Some("true") | Some("yes")
    )
}

fn parse_u64(value: Option<&String>) -> u64 {
    value
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// Convenience alias for a name-to-rate map.
pub type TrafficMap = HashMap<String, (u64, u64)>;

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs(pairs: &[(&str, &str)]) -> RosAttributes {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn telemetry_parses_resource_record() {
        let record = attrs(&[
            ("version", "7.20.8 (stable)"),
            ("cpu-load", "17"),
            ("free-memory", "104857600"),
            ("total-memory", "268435456"),
            ("uptime", "3d4h"),
            ("board-name", "RB4011"),
        ]);
        let telemetry = Telemetry::from_records("core-router", &record);
        assert_eq!(telemetry.identity, "core-router");
        assert_eq!(telemetry.cpu_load, "17");
        assert_eq!(telemetry.memory_label(), "156.0 MiB / 256.0 MiB");
        assert_eq!(telemetry.board, "RB4011");
    }

    #[test]
    fn interface_flags() {
        let row = InterfaceRow::from_attributes(&attrs(&[
            (".id", "*1"),
            ("name", "ether1"),
            ("running", "true"),
            ("disabled", "true"),
        ]));
        assert_eq!(row.flags(), "RX");
    }

    #[test]
    fn route_flags() {
        let row = RouteRow::from_attributes(&attrs(&[
            ("active", "true"),
            ("static", "true"),
            ("dynamic", "false"),
            ("disabled", "false"),
        ]));
        assert_eq!(row.flags(), "AS");
    }

    #[test]
    fn rate_parsing() {
        assert_eq!(parse_rate("1500"), 1500);
        assert_eq!(parse_rate("1.5Mbps"), 1_500_000);
        assert_eq!(parse_rate("2kbps"), 2_000);
        assert_eq!(parse_rate("1Gbps"), 1_000_000_000);
        assert_eq!(parse_rate(""), 0);
        assert_eq!(format_rate(1_500_000), "1.5 Mbps");
    }

    #[test]
    fn traffic_record() {
        let record = attrs(&[
            ("name", "ether1"),
            ("rx-bits-per-second", "1000"),
            ("tx-bits-per-second", "2kbps"),
        ]);
        assert_eq!(
            traffic_from_record(&record),
            Some(("ether1".into(), 1000, 2000))
        );
    }

    #[test]
    fn byte_formatting() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(2 * 1024 * 1024), "2.0 MiB");
    }
    #[test]
    fn interface_row_filter_and_sort() {
        let mk = |id: &str, name: &str, kind: &str, mac: &str| InterfaceRow {
            id: id.to_string(),
            name: name.to_string(),
            kind: kind.to_string(),
            mtu: String::new(),
            l2mtu: String::new(),
            mac: mac.to_string(),
            running: true,
            disabled: false,
        };
        let mut rows = vec![
            mk("2", "ether1", "ethernet", "52:54:00:BB:00:01"),
            mk("4", "bridge1", "bridge", ""),
            mk("7", "wlan1", "wifi", "02:00:00:00:00:01"),
        ];
        assert_eq!(filter_interface_rows(&rows, "ETHER").len(), 1);
        assert_eq!(filter_interface_rows(&rows, "52:54").len(), 1);
        assert_eq!(filter_interface_rows(&rows, "7").len(), 1);
        assert_eq!(filter_interface_rows(&rows, "").len(), 3);
        sort_interface_rows(&mut rows, InterfaceSortKey::Mac);
        assert_eq!(rows[2].name, "bridge1", "missing MAC sorts last");
        sort_interface_rows(&mut rows, InterfaceSortKey::Name);
        assert_eq!(rows[0].name, "bridge1");
    }
    #[test]
    fn table_rows_filter_sort_status() {
        let mk = |address: &str, metric: &str| TableRow {
            id: address.to_string(),
            values: vec![
                (String::from("address"), address.to_string()),
                (String::from("metric"), metric.to_string()),
            ],
        };
        let mut rows = vec![
            mk("10.0.0.10", "10"),
            mk("10.0.0.2", "2"),
            mk("10.0.0.1", ""),
        ];
        assert_eq!(filter_table_rows(&rows, "0.0.2", &["address"]).len(), 1);
        assert_eq!(filter_table_rows(&rows, "", &["address"]).len(), 3);
        // Numeric sort: 2 < 10 (not lexicographic), missing last.
        sort_table_rows(&mut rows, "metric", false);
        assert_eq!(rows[0].id, "10.0.0.2");
        assert_eq!(rows[2].id, "10.0.0.1");
        // Descending keeps missing last too.
        sort_table_rows(&mut rows, "metric", true);
        assert_eq!(rows[0].id, "10.0.0.10");
        assert_eq!(rows[2].id, "10.0.0.1");
        // IP-aware sort.
        sort_table_rows(&mut rows, "address", false);
        assert_eq!(rows[0].id, "10.0.0.1");
        assert_eq!(rows[2].id, "10.0.0.10");
        // View status derivation.
        let mut state = DomainViewState::default();
        assert_eq!(state.status(0), ViewStatus::Idle);
        state.mark_loaded(true);
        assert_eq!(state.status(0), ViewStatus::Empty);
        assert_eq!(state.status(3), ViewStatus::Loaded);
        assert!(state.freshness().is_some());
        state.mark_loaded(false);
        assert_eq!(state.status(3), ViewStatus::Partial);
        // Zero rows without confirmed completion is unknown, not Empty.
        assert_eq!(state.status(0), ViewStatus::CompletionUnknown);
        state.mark_unsupported();
        assert_eq!(state.status(3), ViewStatus::Unsupported);
        assert_eq!(ViewStatus::Unsupported.label(), "Unsupported in catalog");
        state.mark_timed_out();
        assert_eq!(state.status(0), ViewStatus::TimedOut);
        assert_eq!(state.status(3), ViewStatus::TimedOut);
        state.mark_status(rustbox_protocol::domain::CollectionStatus::Complete);
        assert_eq!(state.status(0), ViewStatus::Empty);
    }
    fn file_input(
        id: &str,
        parent: Option<&str>,
        generation: FileGeneration,
        subtype: Option<u64>,
    ) -> FileTreeInput {
        FileTreeInput {
            id: id.to_string(),
            name: format!("name-{id}"),
            subtype,
            parent: parent.map(str::to_string),
            generation,
        }
    }

    #[test]
    fn file_tree_nested_roots_and_orphans() {
        let inputs = vec![
            file_input("1", None, FileGeneration::Legacy, Some(5)),
            file_input("2", Some("1"), FileGeneration::Legacy, Some(5)),
            file_input("3", Some("2"), FileGeneration::Legacy, Some(3)),
            file_input("4", Some("99"), FileGeneration::Legacy, Some(0)),
            file_input("5", None, FileGeneration::Legacy, Some(42)),
        ];
        let tree = build_file_tree(&inputs);
        assert_eq!(tree.roots, vec!["1".to_string(), "5".to_string()]);
        assert_eq!(tree.orphans, vec!["4".to_string()]);
        assert!(tree.cycles.is_empty() && tree.duplicates.is_empty());
        assert_eq!(tree.nodes["3"].depth, 2);
        assert_eq!(tree.nodes["3"].parent.as_deref(), Some("2"));
        assert_eq!(tree.nodes["2"].children, vec!["3".to_string()]);
        assert_eq!(tree.nodes["1"].subtype_label, "Directory");
        // Unknown subtype stays visible as its raw number.
        assert_eq!(tree.nodes["5"].subtype_label, "42");
    }

    #[test]
    fn file_tree_generation_isolation_cycles_and_duplicates() {
        let inputs = vec![
            file_input("1", None, FileGeneration::Legacy, Some(5)),
            // File2 child pointing at a Legacy parent: never resolved.
            file_input("2", Some("1"), FileGeneration::File2, Some(3)),
            file_input("3", Some("4"), FileGeneration::Legacy, Some(0)),
            file_input("4", Some("3"), FileGeneration::Legacy, Some(0)),
            file_input("5", Some("5"), FileGeneration::Legacy, Some(0)),
            file_input("1", None, FileGeneration::Legacy, Some(5)),
            file_input("6", Some("3"), FileGeneration::Legacy, Some(0)),
        ];
        let tree = build_file_tree(&inputs);
        assert_eq!(tree.roots, vec!["1".to_string()]);
        assert_eq!(tree.duplicates, vec!["1".to_string()]);
        assert!(
            tree.orphans.contains(&"2".to_string()),
            "cross-generation orphan"
        );
        assert!(tree.cycles.contains(&"3".to_string()));
        assert!(tree.cycles.contains(&"4".to_string()));
        assert!(
            tree.cycles.contains(&"5".to_string()),
            "self-parent is a cycle"
        );
        assert!(
            tree.orphans.contains(&"6".to_string()),
            "cycle descendant surfaces as orphan"
        );
        assert_eq!(tree.nodes.len(), 6, "duplicate identity stored once");
    }

    #[test]
    fn file_tree_empty_and_duplicate_names() {
        let empty = build_file_tree(&[]);
        assert!(empty.roots.is_empty() && empty.nodes.is_empty());
        let inputs = vec![
            FileTreeInput {
                id: String::from("10"),
                name: String::from("same.txt"),
                subtype: Some(0),
                parent: None,
                generation: FileGeneration::Legacy,
            },
            FileTreeInput {
                id: String::from("11"),
                name: String::from("same.txt"),
                subtype: Some(0),
                parent: None,
                generation: FileGeneration::Legacy,
            },
        ];
        let tree = build_file_tree(&inputs);
        assert_eq!(tree.roots.len(), 2, "duplicate names are distinct nodes");
        assert!(tree.duplicates.is_empty());
    }

    #[test]
    fn file_tree_inputs_extract_generation_parents() {
        use rustbox_protocol::{
            domain::DomainRecord,
            m2::{M2Key, M2Message, M2Value},
            m2_session::{decode_jg_record, JgFieldDef},
        };
        fn record(
            handler: Vec<u32>,
            entries: Vec<(u8, u16, M2Value)>,
            defs: &[(u32, &str)],
        ) -> DomainRecord {
            let def_map: HashMap<u32, JgFieldDef> = defs
                .iter()
                .map(|(key, name)| (*key, JgFieldDef::named(*key, *name)))
                .collect();
            let mut message = M2Message::new();
            for (ns, id, value) in entries {
                message.push(M2Key::new(ns, id), value);
            }
            DomainRecord {
                handler: handler.clone(),
                record: decode_jg_record(&message, handler, &def_map),
                attributes: HashMap::new(),
                clock: None,
            }
        }
        let legacy = record(
            vec![72],
            vec![
                (0xFE, 1, M2Value::U32(10)),
                (1, 5, M2Value::U32(0)),
                (1, 3, M2Value::U32(5)),
                (1, 1, M2Value::Str(String::from("docs"))),
            ],
            &[
                (0x0001_0005, "container"),
                (0x0001_0003, "type"),
                (0x0001_0001, "file-name"),
            ],
        );
        let legacy_child = record(
            vec![72],
            vec![
                (0xFE, 1, M2Value::U32(11)),
                (1, 5, M2Value::U32(10)),
                (1, 3, M2Value::U32(3)),
                (1, 1, M2Value::Str(String::from("a.txt"))),
            ],
            &[
                (0x0001_0005, "container"),
                (0x0001_0003, "type"),
                (0x0001_0001, "file-name"),
            ],
        );
        let inputs = file_tree_inputs(&[legacy, legacy_child]);
        assert_eq!(inputs[0].generation, FileGeneration::Legacy);
        assert_eq!(inputs[0].id, "10");
        assert_eq!(inputs[0].parent, None, "container 0 is root");
        assert_eq!(inputs[1].parent.as_deref(), Some("10"));
        assert_eq!(inputs[1].name, "a.txt");
        let tree = build_file_tree(&inputs);
        assert_eq!(tree.roots, vec!["10".to_string()]);
        assert_eq!(tree.nodes["11"].depth, 1);
    }

    #[test]
    fn file_tree_visibility_collapse_search_and_prune() {
        let inputs = vec![
            file_input("1", None, FileGeneration::Legacy, Some(5)), // docs dir
            file_input("2", Some("1"), FileGeneration::Legacy, Some(5)), // docs/inner
            file_input("3", Some("2"), FileGeneration::Legacy, Some(3)), // deep.txt
            file_input("4", Some("1"), FileGeneration::Legacy, Some(0)), // top.txt
            file_input("5", Some("99"), FileGeneration::Legacy, Some(0)), // orphan
        ];
        let mut named = inputs.clone();
        named[0].name = String::from("docs");
        named[1].name = String::from("inner");
        named[2].name = String::from("deep.txt");
        named[3].name = String::from("top.txt");
        named[4].name = String::from("lost.txt");
        let tree = build_file_tree(&named);

        // Fully expanded: DFS roots then orphans.
        let all = visible_file_tree_ids(&tree, &HashSet::new(), "");
        assert_eq!(all, vec!["1", "2", "3", "4", "5"]);
        // Collapsed root hides its whole subtree.
        let collapsed: HashSet<String> = ["1".to_string()].into_iter().collect();
        assert_eq!(visible_file_tree_ids(&tree, &collapsed, ""), vec!["1", "5"]);
        // Search by filename keeps ancestors, drops non-matches.
        assert_eq!(
            visible_file_tree_ids(&tree, &HashSet::new(), "deep"),
            vec!["1", "2", "3"]
        );
        // Search by subtype label.
        assert_eq!(
            visible_file_tree_ids(&tree, &HashSet::new(), "script"),
            vec!["1", "2", "3"]
        );
        // Search overrides collapse (ancestors of matches visible).
        assert_eq!(
            visible_file_tree_ids(&tree, &collapsed, "deep"),
            vec!["1", "2", "3"]
        );
        // Parent-name context: children of `docs` match `docs`.
        let by_parent = visible_file_tree_ids(&tree, &HashSet::new(), "docs");
        assert!(by_parent.contains(&"4".to_string()));
        // No match: nothing rendered, hierarchy itself preserved.
        assert!(visible_file_tree_ids(&tree, &HashSet::new(), "zzz").is_empty());
        assert_eq!(tree.nodes.len(), 5);
        // Prune drops collapsed ids that vanished on refresh.
        let mut stale: HashSet<String> =
            ["1".to_string(), "gone".to_string()].into_iter().collect();
        prune_collapsed(&tree, &mut stale);
        assert_eq!(stale.len(), 1);
        assert!(stale.contains("1"));
    }

    #[test]
    fn file2_inputs_use_message_id_and_container_msg_id() {
        // Wire-shaped fixture matching live RouterOS 7.20.8 File2
        // evidence (unit fixture, not live): own identity is the
        // `id` message inner text, parent is the `containermsgid`
        // message inner text, absent at root.
        use rustbox_protocol::{
            domain::DomainRecord,
            m2::{M2Key, M2Message, M2Value},
            m2_session::{decode_jg_record, JgFieldDef},
        };
        fn file2(path: &str, parent: Option<&str>) -> DomainRecord {
            let defs: HashMap<u32, JgFieldDef> = HashMap::from([
                (0x00FE_0026, JgFieldDef::named(0x00FE_0026, "id")),
                (
                    0x0001_0033,
                    JgFieldDef::named(0x0001_0033, "containermsgid"),
                ),
                (0x0001_0001, JgFieldDef::named(0x0001_0001, "file-name")),
            ]);
            let mut inner_id = M2Message::new();
            inner_id.push(M2Key::new(0xFE, 16), M2Value::Str(path.to_string()));
            let mut message = M2Message::new();
            message.push(M2Key::new(0xFE, 38), M2Value::Message(inner_id));
            message.push(M2Key::new(1, 1), M2Value::Str(path.to_string()));
            if let Some(parent) = parent {
                let mut inner_parent = M2Message::new();
                inner_parent.push(M2Key::new(0xFE, 16), M2Value::Str(parent.to_string()));
                message.push(M2Key::new(1, 51), M2Value::Message(inner_parent));
            }
            DomainRecord {
                handler: vec![72, 5],
                record: decode_jg_record(&message, vec![72, 5], &defs),
                attributes: HashMap::new(),
                clock: None,
            }
        }
        let records = vec![
            file2("docs", None),
            file2("docs/a.txt", Some("docs")),
            file2("docs/inner", Some("docs")),
            file2("docs/inner/deep.txt", Some("docs/inner")),
        ];
        let inputs = file_tree_inputs(&records);
        assert_eq!(inputs[0].generation, FileGeneration::File2);
        assert_eq!(
            inputs[0].id, "docs",
            "identity is the id-message inner text"
        );
        assert_eq!(inputs[0].parent, None, "absent containerMsgId is root");
        assert_eq!(inputs[1].parent.as_deref(), Some("docs"));
        assert_eq!(inputs[3].parent.as_deref(), Some("docs/inner"));
        assert_eq!(file_tree_record_id(&records[1], 99), "docs/a.txt");
        let tree = build_file_tree(&inputs);
        assert_eq!(tree.roots, vec!["docs".to_string()]);
        assert!(tree.orphans.is_empty() && tree.cycles.is_empty());
        assert_eq!(tree.nodes["docs/inner/deep.txt"].depth, 2);
    }

    #[test]
    fn legacy_container_max_value_is_root() {
        // Live CHR: the root directory's legacy `container` is the
        // u32::MAX sentinel (4294967295), not 0.
        use rustbox_protocol::{
            domain::DomainRecord,
            m2::{M2Key, M2Message, M2Value},
            m2_session::{decode_jg_record, JgFieldDef},
        };
        let defs: HashMap<u32, JgFieldDef> = HashMap::from([
            (0x0001_0005, JgFieldDef::named(0x0001_0005, "container")),
            (0x0001_0001, JgFieldDef::named(0x0001_0001, "file-name")),
        ]);
        let mut message = M2Message::new();
        message.push(M2Key::new(0xFE, 1), M2Value::U32(77));
        message.push(M2Key::new(1, 5), M2Value::U32(u32::MAX));
        message.push(M2Key::new(1, 1), M2Value::Str(String::from("rootdir")));
        let record = DomainRecord {
            handler: vec![72],
            record: decode_jg_record(&message, vec![72], &defs),
            attributes: HashMap::new(),
            clock: None,
        };
        let inputs = file_tree_inputs(&[record]);
        assert_eq!(
            inputs[0].parent, None,
            "u32::MAX container is the root sentinel"
        );
        let tree = build_file_tree(&inputs);
        assert_eq!(tree.roots, vec!["77".to_string()]);
        assert!(tree.orphans.is_empty());
    }

    #[test]
    fn wireguard_secret_scrubbing_redacts_only_sensitive_fields() {
        use rustbox_protocol::{
            domain::DomainRecord,
            m2::{M2Key, M2Message, M2Value},
            m2_session::{decode_jg_record, JgFieldDef},
        };
        let defs: HashMap<u32, JgFieldDef> = HashMap::from([
            (0x0001_0001, JgFieldDef::named(0x0001_0001, "private-key")),
            (0x0001_0002, JgFieldDef::named(0x0001_0002, "preshared-key")),
            (0x0001_0003, JgFieldDef::named(0x0001_0003, "client-config")),
            (0x0001_0004, JgFieldDef::named(0x0001_0004, "public-key")),
        ]);
        let mut message = M2Message::new();
        message.push(M2Key::new(0xFE, 1), M2Value::U32(9));
        message.push(M2Key::new(1, 1), M2Value::Str(String::from("SECRET-PRIV")));
        message.push(M2Key::new(1, 2), M2Value::Str(String::from("SECRET-PSK")));
        message.push(
            M2Key::new(1, 3),
            M2Value::Str(String::from("PrivateKey = SECRET")),
        );
        message.push(M2Key::new(1, 4), M2Value::Str(String::from("PUBKEY")));
        let mut record = DomainRecord {
            handler: vec![20, 110],
            record: decode_jg_record(&message, vec![20, 110], &defs),
            attributes: HashMap::from([
                (String::from("private-key"), String::from("SECRET-PRIV")),
                (String::from("public-key"), String::from("PUBKEY")),
            ]),
            clock: None,
        };
        let mut records = vec![record.clone()];
        scrub_wireguard_secrets(&mut records);
        record = records.into_iter().next().unwrap();
        assert_eq!(record.value("private-key").as_deref(), Some("<redacted>"));
        assert_eq!(record.value("preshared-key").as_deref(), Some("<redacted>"));
        assert_eq!(record.value("client-config").as_deref(), Some("<redacted>"));
        assert_eq!(record.value("public-key").as_deref(), Some("PUBKEY"));
        assert!(is_wireguard_sensitive_field("Private-Key"));
        assert!(!is_wireguard_sensitive_field("public-key"));
    }

    #[test]
    fn address_is_ipv6_requires_colon_literal() {
        let mut attrs = RosAttributes::new();
        assert!(!address_is_ipv6(&attrs));
        attrs.insert(String::from("address"), String::from("192.0.2.1/24"));
        assert!(!address_is_ipv6(&attrs));
        attrs.insert(String::from("address"), String::from("2001:db8::1/64"));
        assert!(address_is_ipv6(&attrs));
        attrs.insert(String::from("address"), String::from("::1/128"));
        assert!(address_is_ipv6(&attrs));
    }

    #[test]
    fn queue_target_repair_prefers_multi_field() {
        use rustbox_protocol::{
            domain::DomainRecord,
            m2::{M2Key, M2Message, M2Value},
            m2_session::{decode_jg_record, JgFieldDef},
        };
        // Synthetic fixture shaped by live evidence: duplicate
        // `target` fields (enm selector + multi networks) and a
        // formatted attribute row where the selector won ("0").
        let mut multi = JgFieldDef::named(0x0001_0002, "target");
        multi.ui_type = String::from("multi");
        let defs: HashMap<u32, JgFieldDef> = HashMap::from([
            (0x0001_0001, JgFieldDef::named(0x0001_0001, "target")),
            (0x0001_0002, multi),
        ]);
        let mut message = M2Message::new();
        message.push(M2Key::new(1, 1), M2Value::U32(0));
        message.push(M2Key::new(1, 2), M2Value::Str(String::from("192.0.2.0/24")));
        let mut record = DomainRecord {
            handler: vec![20, 9],
            record: decode_jg_record(&message, vec![20, 9], &defs),
            attributes: HashMap::from([(String::from("target"), String::from("0"))]),
            clock: None,
        };
        repair_queue_target(&mut record);
        assert_eq!(record.value("target").as_deref(), Some("192.0.2.0/24"));
    }

    #[test]
    fn queue_target_repair_decodes_message_list() {
        use rustbox_protocol::{
            domain::DomainRecord,
            m2::{M2Key, M2Message, M2Value},
            m2_session::{decode_jg_record, JgFieldDef},
        };
        // Synthetic fixture shaped by the live [20,9] capture:
        // multi target = List[Message(ip=131264, mask=16777215)]
        // (LSB-first) and an enum-selector target field after it.
        let mut multi = JgFieldDef::named(0x0001_0072, "target");
        multi.ui_type = String::from("multi");
        let defs: HashMap<u32, JgFieldDef> = HashMap::from([
            (0x0001_0072, multi),
            (0x0001_0001, JgFieldDef::named(0x0001_0001, "target")),
        ]);
        let mut inner = M2Message::new();
        inner.push(M2Key::new(0, 1), M2Value::U32(131264));
        inner.push(M2Key::new(0, 2), M2Value::U32(16777215));
        let mut message = M2Message::new();
        message.push(M2Key::new(1, 0x72), M2Value::MessageArray(vec![inner]));
        message.push(M2Key::new(1, 1), M2Value::U32(0));
        let mut record = DomainRecord {
            handler: vec![20, 9],
            record: decode_jg_record(&message, vec![20, 9], &defs),
            attributes: HashMap::from([(String::from("target"), String::from("0"))]),
            clock: None,
        };
        repair_queue_target(&mut record);
        assert_eq!(record.value("target").as_deref(), Some("192.0.2.0/24"));
    }

    #[test]
    fn queue_disabled_state_from_fe0008_flag() {
        use rustbox_protocol::{
            domain::DomainRecord,
            m2::{M2Key, M2Message, M2Value},
            m2_session::decode_jg_record,
        };
        fn record_with_flag(flag: Option<bool>) -> DomainRecord {
            let mut message = M2Message::new();
            message.push(M2Key::new(0xFE, 1), M2Value::U32(1));
            if let Some(value) = flag {
                message.push(M2Key::new(0xFE, 8), M2Value::Bool(value));
            }
            // FE000A also flips on disable in live evidence but is
            // unnamed everywhere; decode must not depend on it.
            message.push(M2Key::new(0xFE, 10), M2Value::Bool(flag.unwrap_or(false)));
            DomainRecord {
                handler: vec![20, 9],
                record: decode_jg_record(&message, vec![20, 9], &HashMap::new()),
                attributes: HashMap::new(),
                clock: None,
            }
        }
        let mut enabled = record_with_flag(Some(false));
        assert_eq!(queue_disabled_state(&enabled), Some(false));
        repair_queue_disabled(&mut enabled);
        assert_eq!(enabled.value("disabled").as_deref(), Some("false"));

        let mut disabled = record_with_flag(Some(true));
        assert_eq!(queue_disabled_state(&disabled), Some(true));
        repair_queue_disabled(&mut disabled);
        assert_eq!(disabled.value("disabled").as_deref(), Some("true"));

        let mut unknown = record_with_flag(None);
        assert_eq!(queue_disabled_state(&unknown), None);
        repair_queue_disabled(&mut unknown);
        assert!(
            unknown.value("disabled").is_none(),
            "absent flag must stay unknown, never synthetic false"
        );
    }

    fn ref_candidate(id: &str, name: &str) -> ReferenceCandidate {
        ReferenceCandidate::new(Some(id.to_string()), Some(name.to_string()))
    }

    #[test]
    fn reference_exact_id_and_name_matches() {
        let candidates = vec![ref_candidate("7", "ether1"), ref_candidate("8", "ether2")];
        assert!(matches!(
            ReferenceResolver::match_candidates(
                String::from("r1"),
                ReferenceKind::Interface,
                ReferenceMatch::Id(String::from("7")),
                &candidates,
            ),
            ReferenceResolution::Resolved { .. }
        ));
        assert!(matches!(
            ReferenceResolver::match_candidates(
                String::from("r1"),
                ReferenceKind::Interface,
                ReferenceMatch::Name(String::from("ether2")),
                &candidates,
            ),
            ReferenceResolution::Resolved { .. }
        ));
        // Name matching is exact, never substring.
        assert!(matches!(
            ReferenceResolver::match_candidates(
                String::from("r1"),
                ReferenceKind::Interface,
                ReferenceMatch::Name(String::from("ether")),
                &candidates,
            ),
            ReferenceResolution::NotFound { .. }
        ));
    }

    #[test]
    fn reference_duplicate_names_are_ambiguous() {
        let candidates = vec![ref_candidate("7", "dup"), ref_candidate("8", "dup")];
        let outcome = ReferenceResolver::match_candidates(
            String::from("r1"),
            ReferenceKind::Bridge,
            ReferenceMatch::Name(String::from("dup")),
            &candidates,
        );
        assert!(matches!(outcome, ReferenceResolution::Ambiguous { .. }));
        assert!(outcome.message().contains("refusing to guess"));
    }

    #[test]
    fn reference_cache_and_invalidation() {
        let mut resolver = ReferenceResolver::with_capacity(4);
        let candidates = vec![ref_candidate("7", "ether1")];
        let first = resolver.resolve_loaded(
            "r1",
            ReferenceKind::Interface,
            ReferenceMatch::Name(String::from("ether1")),
            &candidates,
        );
        assert!(matches!(first, ReferenceResolution::Resolved { .. }));
        // Cached positive hit is reused even with no loaded candidates.
        let cached = resolver.resolve_loaded(
            "r1",
            ReferenceKind::Interface,
            ReferenceMatch::Name(String::from("ether1")),
            &[],
        );
        assert!(matches!(cached, ReferenceResolution::Resolved { .. }));
        resolver.invalidate_kind("r1", ReferenceKind::Interface);
        let after = resolver.resolve_loaded(
            "r1",
            ReferenceKind::Interface,
            ReferenceMatch::Name(String::from("ether1")),
            &[],
        );
        assert!(matches!(after, ReferenceResolution::NotFound { .. }));
    }

    #[test]
    fn reference_router_isolation_and_stale_rejection() {
        let mut resolver = ReferenceResolver::with_capacity(8);
        let a = vec![ref_candidate("7", "ether1")];
        let b = vec![ref_candidate("9", "ether1")];
        let ra = resolver.resolve_loaded(
            "router-a",
            ReferenceKind::Interface,
            ReferenceMatch::Name(String::from("ether1")),
            &a,
        );
        let rb = resolver.resolve_loaded(
            "router-b",
            ReferenceKind::Interface,
            ReferenceMatch::Name(String::from("ether1")),
            &b,
        );
        let id_of = |outcome: &ReferenceResolution| match outcome {
            ReferenceResolution::Resolved { candidate, .. } => candidate.id.clone(),
            _ => None,
        };
        assert_eq!(id_of(&ra).as_deref(), Some("7"));
        assert_eq!(id_of(&rb).as_deref(), Some("9"));

        let key_a = ReferenceKey {
            router_key: String::from("router-a"),
            kind: ReferenceKind::Interface,
            reference: ReferenceMatch::Name(String::from("ether9")),
        };
        let gen_a = resolver
            .begin_lookup("router-a", key_a.kind, key_a.reference.clone())
            .unwrap();
        assert!(
            resolver
                .begin_lookup("router-a", key_a.kind, key_a.reference.clone())
                .is_none(),
            "identical in-flight lookup is deduplicated"
        );
        resolver.set_router("router-b");
        let stale = ReferenceResolution::NotFound {
            router_key: key_a.router_key.clone(),
            kind: key_a.kind,
            reference: key_a.reference.clone(),
        };
        assert!(!resolver.store_outcome(key_a.clone(), gen_a, stale));
        assert!(resolver
            .begin_lookup(
                "router-b",
                ReferenceKind::Bridge,
                ReferenceMatch::Name(String::from("br1"))
            )
            .is_some());
    }

    #[test]
    fn reference_unsupported_and_failed_outcomes_are_explicit() {
        let unsupported = ReferenceResolution::Unsupported {
            router_key: String::from("r1"),
            kind: ReferenceKind::Interface,
            reference: ReferenceMatch::Name(String::from("ether1")),
            message: String::from("cannot resolve through JG catalog"),
        };
        assert!(unsupported.message().contains("cannot resolve"));
        let failed = ReferenceResolution::Failed {
            router_key: String::from("r1"),
            kind: ReferenceKind::Bridge,
            reference: ReferenceMatch::Id(String::from("7")),
            message: String::from("lookup failed: timeout"),
        };
        assert!(failed.message().contains("timeout"));
    }

    #[test]
    fn selection_reconciles_by_id() {
        let mut selected = Some(String::from("7"));
        reconcile_selection(&mut selected, &["1".to_string(), "7".to_string()]);
        assert_eq!(selected.as_deref(), Some("7"));
        reconcile_selection(&mut selected, &["1".to_string()]);
        assert_eq!(selected, None);
    }
}
