//! Monotonic `(state, epoch)` visitor content consent reducer, concurrency-safe state machine,
//! and non-intrusive LiveKit participant attribute observer.

use std::collections::{BTreeMap, HashMap};
use std::hash::BuildHasher;
use std::sync::{Arc, RwLock};

use crate::control::errors::OneSayError;
use crate::control::generated::generated_models::{
    JsonValue, VisitorContentConsentResource, VisitorContentConsentState,
};
use crate::crypto::base64_decode_url;
use crate::rtc::token_source::OneSayTokenSource;

/// Canonical LiveKit participant attribute key for visitor content consent state.
pub const CONSENT_ATTR_CONTENT_DELIVERY: &str = "onesay.consent.content_delivery";

/// Canonical LiveKit participant attribute key for monotonic visitor consent epoch.
pub const CONSENT_ATTR_EPOCH: &str = "onesay.consent.epoch";

/// Immutable `(state, epoch)` snapshot for visitor conversation content delivery consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConsentSnapshot {
    pub state: VisitorContentConsentState,
    pub epoch: i64,
}

/// Validates an optional `(state, epoch)` pair (rejecting `epoch < 1`).
pub fn parse_consent_snapshot(
    state: Option<VisitorContentConsentState>,
    epoch: Option<i64>,
) -> Option<ConsentSnapshot> {
    let s = state?;
    let e = epoch?;
    if e < 1 {
        return None;
    }
    Some(ConsentSnapshot { state: s, epoch: e })
}

/// Read-only attribute map abstraction implemented for both `HashMap<String, String>`
/// (used directly by unmodified upstream `livekit` crate events and participants)
/// and `BTreeMap<String, String>`.
pub trait AttributeMap {
    fn get_attribute(&self, key: &str) -> Option<&str>;
}

impl<S: BuildHasher> AttributeMap for HashMap<String, String, S> {
    fn get_attribute(&self, key: &str) -> Option<&str> {
        self.get(key).map(String::as_str)
    }
}

impl AttributeMap for BTreeMap<String, String> {
    fn get_attribute(&self, key: &str) -> Option<&str> {
        self.get(key).map(String::as_str)
    }
}

impl<T: AttributeMap + ?Sized> AttributeMap for &T {
    fn get_attribute(&self, key: &str) -> Option<&str> {
        (**self).get_attribute(key)
    }
}

fn parse_consent_strings(raw_state: Option<&str>, raw_epoch: Option<&str>) -> Option<ConsentSnapshot> {
    let state = VisitorContentConsentState::from_wire_value(raw_state?).ok()?;
    let epoch = parse_positive_consent_epoch(raw_epoch?)?;
    Some(ConsentSnapshot { state, epoch })
}

/// Parses a valid `(state, epoch)` pair from LiveKit participant attributes
/// (`&HashMap<String, String>` or `&BTreeMap<String, String>`).
pub fn parse_consent_from_attributes<M: AttributeMap + ?Sized>(attrs: &M) -> Option<ConsentSnapshot> {
    parse_consent_strings(
        attrs.get_attribute(CONSENT_ATTR_CONTENT_DELIVERY),
        attrs.get_attribute(CONSENT_ATTR_EPOCH),
    )
}

/// Extracts initial consent attributes from a participant JWT's `"attributes"` claim
/// WITHOUT inspecting or validating any wall-clock expiry claim.
pub fn parse_consent_from_jwt_claims(token: &str) -> Option<ConsentSnapshot> {
    let mut parts = token.split('.');
    let header_seg = parts.next()?;
    let payload_seg = parts.next()?;
    let sig_seg = parts.next()?;
    if parts.next().is_some()
        || header_seg.is_empty()
        || payload_seg.is_empty()
        || sig_seg.is_empty()
    {
        return None;
    }
    let payload_bytes = base64_decode_url(payload_seg).ok()?;
    let payload_str = std::str::from_utf8(&payload_bytes).ok()?;
    let parsed = JsonValue::parse(payload_str).ok()?;
    let obj = match parsed {
        JsonValue::Object(map) => map,
        _ => return None,
    };
    let attrs_obj = match obj.get("attributes") {
        Some(JsonValue::Object(map)) => map,
        _ => return None,
    };
    let mut attrs = BTreeMap::new();
    for (k, v) in attrs_obj {
        if let JsonValue::String(s) = v {
            attrs.insert(k.clone(), s.clone());
        }
    }
    parse_consent_from_attributes(&attrs)
}

fn parse_positive_consent_epoch(raw: &str) -> Option<i64> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 18 {
        return None;
    }
    if !(b'1'..=b'9').contains(&bytes[0]) {
        return None;
    }
    if !bytes[1..].iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = raw.parse::<i64>().ok()?;
    if val < 1 {
        return None;
    }
    Some(val)
}

/// Pure deterministic monotonic `(state, epoch)` consent reducer.
/// Never regresses to a lower epoch and allows same-epoch transitions strictly toward `Withdrawn`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConsentReducer {
    current: Option<ConsentSnapshot>,
}

impl ConsentReducer {
    pub fn new(initial: Option<ConsentSnapshot>) -> Self {
        let valid = initial.filter(|snap| snap.epoch >= 1);
        Self { current: valid }
    }

    pub fn current(&self) -> Option<ConsentSnapshot> {
        self.current
    }

    /// Returns the effective consent state (`Denied` before any authoritative server snapshot).
    pub fn effective_state(&self) -> VisitorContentConsentState {
        self.current
            .map(|s| s.state)
            .unwrap_or(VisitorContentConsentState::Denied)
    }

    /// Returns the effective epoch (`0` before any authoritative server snapshot).
    pub fn effective_epoch(&self) -> i64 {
        self.current.map(|s| s.epoch).unwrap_or(0)
    }

    /// Attempts to advance the reducer with `incoming`. Returns `true` if state or epoch advanced.
    pub fn apply(&mut self, incoming: ConsentSnapshot) -> bool {
        if incoming.epoch < 1 {
            return false;
        }
        match self.current {
            None => {
                self.current = Some(incoming);
                true
            }
            Some(cur) => {
                if incoming.epoch > cur.epoch {
                    self.current = Some(incoming);
                    true
                } else if incoming.epoch < cur.epoch {
                    false
                } else if incoming.state == VisitorContentConsentState::Withdrawn
                    && cur.state != VisitorContentConsentState::Withdrawn
                {
                    self.current = Some(incoming);
                    true
                } else {
                    false
                }
            }
        }
    }

    pub fn reset(&mut self) {
        self.current = None;
    }
}

type ConsentSubscriber = Arc<dyn Fn(ConsentSnapshot) + Send + Sync>;

struct StateMachineInner {
    reducer: ConsentReducer,
    next_sub_id: u64,
    subscribers: BTreeMap<u64, ConsentSubscriber>,
}

/// Concurrency-safe (`Send + Sync`) monotonic `(state, epoch)` visitor consent state machine
/// synchronized across HTTP admission, participant JWT attributes, and LiveKit participant updates.
pub struct OneSayConsentStateMachine {
    inner: RwLock<StateMachineInner>,
}

impl Default for OneSayConsentStateMachine {
    fn default() -> Self {
        Self::new(None)
    }
}

impl OneSayConsentStateMachine {
    pub fn new(initial: Option<ConsentSnapshot>) -> Self {
        Self {
            inner: RwLock::new(StateMachineInner {
                reducer: ConsentReducer::new(initial),
                next_sub_id: 0,
                subscribers: BTreeMap::new(),
            }),
        }
    }

    pub fn current(&self) -> Option<ConsentSnapshot> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.reducer.current()
    }

    pub fn effective_state(&self) -> VisitorContentConsentState {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.reducer.effective_state()
    }

    pub fn effective_epoch(&self) -> i64 {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.reducer.effective_epoch()
    }

    /// Advances the state machine with `incoming` and notifies subscribers if state or epoch changed.
    pub fn apply(&self, incoming: ConsentSnapshot) -> bool {
        let (latest, callbacks) = {
            let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
            if !guard.reducer.apply(incoming) {
                return false;
            }
            let latest = guard.reducer.current().expect("applied snapshot exists");
            let callbacks: Vec<ConsentSubscriber> = guard.subscribers.values().cloned().collect();
            (latest, callbacks)
        };
        for cb in callbacks {
            cb(latest);
        }
        true
    }

    pub fn apply_attributes<M: AttributeMap + ?Sized>(&self, attrs: &M) -> bool {
        match parse_consent_from_attributes(attrs) {
            Some(snap) => self.apply(snap),
            None => false,
        }
    }

    pub fn apply_resource(&self, resource: &VisitorContentConsentResource) -> bool {
        match parse_consent_snapshot(Some(resource.state), Some(resource.consent_epoch)) {
            Some(snap) => self.apply(snap),
            None => false,
        }
    }

    pub fn apply_jwt(&self, token: &str) -> bool {
        match parse_consent_from_jwt_claims(token) {
            Some(snap) => self.apply(snap),
            None => false,
        }
    }

    /// Registers `callback` to receive monotonic consent updates. If `emit_current` is `true`
    /// and an authoritative snapshot exists, `callback` is invoked immediately.
    /// Returns a subscription identifier that can be passed to `unsubscribe`.
    pub fn subscribe<F>(&self, emit_current: bool, callback: F) -> u64
    where
        F: Fn(ConsentSnapshot) + Send + Sync + 'static,
    {
        let cb: ConsentSubscriber = Arc::new(callback);
        let (id, initial) = {
            let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
            guard.next_sub_id += 1;
            let id = guard.next_sub_id;
            guard.subscribers.insert(id, Arc::clone(&cb));
            let initial = if emit_current {
                guard.reducer.current()
            } else {
                None
            };
            (id, initial)
        };
        if let Some(snap) = initial {
            cb(snap);
        }
        id
    }

    /// Idempotently removes a subscriber registered via `subscribe`.
    pub fn unsubscribe(&self, subscription_id: u64) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.subscribers.remove(&subscription_id);
    }

    /// Clears the stored consent snapshot.
    pub fn reset(&self) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.reducer.reset();
    }
}

/// Non-intrusive LiveKit room event observer keeping `OneSayConsentStateMachine` synchronized
/// with local participant attributes without wrapping or owning `livekit::Room`.
#[derive(Clone)]
pub struct OneSayConsentObserver {
    state_machine: Arc<OneSayConsentStateMachine>,
    token_source: Option<Arc<OneSayTokenSource>>,
}

impl OneSayConsentObserver {
    pub fn new(
        state_machine: Arc<OneSayConsentStateMachine>,
        token_source: Option<Arc<OneSayTokenSource>>,
    ) -> Self {
        Self {
            state_machine,
            token_source,
        }
    }

    pub fn state_machine(&self) -> &Arc<OneSayConsentStateMachine> {
        &self.state_machine
    }

    /// Synchronizes initial consent attributes when LiveKit reports `Connected`.
    /// Accepts either `&HashMap<String, String>` (upstream `livekit` crate) or `&BTreeMap<String, String>`.
    pub fn on_connected<M: AttributeMap + ?Sized>(&self, local_attributes: &M) -> bool {
        self.state_machine.apply_attributes(local_attributes)
    }

    /// Re-synchronizes consent attributes when LiveKit reports `Reconnected`.
    /// Accepts either `&HashMap<String, String>` (upstream `livekit` crate) or `&BTreeMap<String, String>`.
    pub fn on_reconnected<M: AttributeMap + ?Sized>(&self, local_attributes: &M) -> bool {
        self.state_machine.apply_attributes(local_attributes)
    }

    /// Explicit zero-side-effect handler for LiveKit `Reconnecting` / `SignalReconnecting`.
    /// Never clears subscriptions, listeners, or consent state while reconnecting.
    pub fn on_reconnecting(&self) {}

    /// Handles LiveKit `ParticipantAttributesChanged` for the local participant.
    /// Accepts `&HashMap<String, String>` (directly from upstream `livekit::RoomEvent::ParticipantAttributesChanged`
    /// and `Participant::attributes()`) or `&BTreeMap<String, String>`.
    /// Rejects empty `participant_identity` or `local_identity` to prevent accidental `"" == ""` matches,
    /// and merges full `participant_attributes` with `changed_attributes` before applying.
    pub fn on_participant_attributes_changed<FullMap, DiffMap>(
        &self,
        participant_identity: &str,
        local_identity: &str,
        participant_attributes: &FullMap,
        changed_attributes: &DiffMap,
    ) -> bool
    where
        FullMap: AttributeMap + ?Sized,
        DiffMap: AttributeMap + ?Sized,
    {
        if participant_identity.is_empty()
            || local_identity.is_empty()
            || participant_identity != local_identity
        {
            return false;
        }
        let raw_state = changed_attributes
            .get_attribute(CONSENT_ATTR_CONTENT_DELIVERY)
            .or_else(|| participant_attributes.get_attribute(CONSENT_ATTR_CONTENT_DELIVERY));
        let raw_epoch = changed_attributes
            .get_attribute(CONSENT_ATTR_EPOCH)
            .or_else(|| participant_attributes.get_attribute(CONSENT_ATTR_EPOCH));
        match parse_consent_strings(raw_state, raw_epoch) {
            Some(snap) => self.state_machine.apply(snap),
            None => false,
        }
    }

    /// Grants visitor content delivery consent via the attached guest `OneSayTokenSource`
    /// and advances the local `OneSayConsentStateMachine` monotonically.
    pub fn grant_visitor_consent(
        &self,
        notice_version: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> Result<VisitorContentConsentResource, OneSayError> {
        let ts = self.token_source.as_ref().ok_or_else(|| {
            OneSayError::invalid_input("consent observer has no attached guest OneSayTokenSource")
        })?;
        let resource = ts.grant_visitor_consent(notice_version, idempotency_key)?;
        self.state_machine.apply_resource(&resource);
        Ok(resource)
    }

    /// Withdraws visitor content delivery consent via the attached guest `OneSayTokenSource`
    /// and advances the local `OneSayConsentStateMachine` monotonically.
    pub fn withdraw_visitor_consent(
        &self,
        idempotency_key: Option<&str>,
    ) -> Result<VisitorContentConsentResource, OneSayError> {
        let ts = self.token_source.as_ref().ok_or_else(|| {
            OneSayError::invalid_input("consent observer has no attached guest OneSayTokenSource")
        })?;
        let resource = ts.withdraw_visitor_consent(idempotency_key)?;
        self.state_machine.apply_resource(&resource);
        Ok(resource)
    }
}
