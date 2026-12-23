// Code generated from OneSay canonical specs (SHA-256: 0067b8b1292d79efc28e3f91bf124d4b9f561ab0e0e425d8f4fc95c992e8532b). DO NOT EDIT.

use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    message: String,
}

impl JsonError {
    pub fn new(message: String) -> Self {
        Self { message }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for JsonError {}

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn parse(input: &str) -> Result<Self, JsonError> {
        let mut parser = JsonParser::new(input);
        let value = parser.parse_value(0)?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(JsonError::new("unexpected trailing characters in JSON".to_string()));
        }
        Ok(value)
    }

    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        write_json_value(self, &mut out);
        out
    }
}

fn write_json_string(value: &str, out: &mut String) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_json_value(value: &JsonValue, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Int(n) => out.push_str(&n.to_string()),
        JsonValue::Float(f) => {
            if f.is_finite() {
                out.push_str(&f.to_string());
            } else {
                out.push_str("null");
            }
        }
        JsonValue::String(s) => write_json_string(s, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_value(item, out);
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            out.push('{');
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_string(k, out);
                out.push(':');
                write_json_value(v, out);
            }
            out.push('}');
        }
    }
}

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const MAX_DEPTH: usize = 64;

    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > Self::MAX_DEPTH {
            return Err(JsonError::new("JSON nesting depth exceeded".to_string()));
        }
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err(JsonError::new("unexpected end of JSON input".to_string()));
        }
        match self.bytes[self.pos] {
            b'n' => {
                self.consume_literal(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.consume_literal(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.consume_literal(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(JsonError::new(format!("unexpected JSON token at byte {}", self.pos))),
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> Result<(), JsonError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(JsonError::new(format!("invalid JSON literal at byte {}", self.pos)))
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(JsonError::new("truncated \\u escape in JSON string".to_string()));
        }
        let mut value: u16 = 0;
        for &b in &self.bytes[self.pos..self.pos + 4] {
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => {
                    return Err(JsonError::new("invalid \\u hex escape in JSON string".to_string()));
                }
            };
            value = (value << 4) | digit;
        }
        self.pos += 4;
        Ok(value)
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
            return Err(JsonError::new("expected JSON string".to_string()));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(JsonError::new("unescaped control character in JSON string".to_string()));
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err(JsonError::new("unterminated escape in JSON string".to_string()));
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let first = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&first) {
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err(JsonError::new("unpaired high surrogate in JSON string".to_string()));
                            }
                            self.pos += 2;
                            let second = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&second) {
                                return Err(JsonError::new("invalid low surrogate in JSON string".to_string()));
                            }
                            let code = 0x10000 + (((u32::from(first) - 0xD800) << 10) | (u32::from(second) - 0xDC00));
                            let ch = char::from_u32(code)
                                .ok_or_else(|| JsonError::new("invalid Unicode scalar".to_string()))?;
                            out.push(ch);
                        } else {
                            let ch = char::from_u32(u32::from(first))
                                .ok_or_else(|| JsonError::new("invalid Unicode escape".to_string()))?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(JsonError::new("invalid escape in JSON string".to_string())),
                }
                continue;
            }
            let start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos] != b'"' && self.bytes[self.pos] != b'\\' && self.bytes[self.pos] >= 0x20 {
                self.pos += 1;
            }
            out.push_str(&self.src[start..self.pos]);
        }
        Err(JsonError::new("unterminated JSON string".to_string()))
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
            if self.pos >= self.bytes.len() {
                return Err(JsonError::new("invalid JSON number".to_string()));
            }
        }
        if self.bytes[self.pos] == b'0' {
            self.pos += 1;
        } else if self.bytes[self.pos].is_ascii_digit() {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        } else {
            return Err(JsonError::new("invalid JSON number".to_string()));
        }
        let mut is_float = false;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(JsonError::new("invalid fractional JSON number".to_string()));
            }
        }
        if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'e' | b'E') {
            is_float = true;
            self.pos += 1;
            if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(JsonError::new("invalid exponent in JSON number".to_string()));
            }
        }
        let slice = &self.src[start..self.pos];
        if !is_float {
            if let Ok(n) = slice.parse::<i64>() {
                return Ok(JsonValue::Int(n));
            }
        }
        let f = slice
            .parse::<f64>()
            .map_err(|_| JsonError::new("invalid JSON float".to_string()))?;
        if !f.is_finite() {
            return Err(JsonError::new("non-finite JSON number".to_string()));
        }
        Ok(JsonValue::Float(f))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth >= Self::MAX_DEPTH {
            return Err(JsonError::new("JSON nesting depth exceeded".to_string()));
        }
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err(JsonError::new("unterminated JSON array".to_string()));
            }
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(JsonError::new("expected ',' or ']' in JSON array".to_string())),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth >= Self::MAX_DEPTH {
            return Err(JsonError::new("JSON nesting depth exceeded".to_string()));
        }
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                return Err(JsonError::new("expected ':' in JSON object".to_string()));
            }
            self.pos += 1;
            let val = self.parse_value(depth + 1)?;
            map.insert(key, val);
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err(JsonError::new("unterminated JSON object".to_string()));
            }
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(JsonError::new("expected ',' or '}' in JSON object".to_string())),
            }
        }
    }
}

fn expect_object<'a>(value: &'a JsonValue, type_name: &str) -> Result<&'a BTreeMap<String, JsonValue>, JsonError> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(JsonError::new(format!("{type_name} expects a JSON object"))),
    }
}

fn decode_string_value(value: &JsonValue, field: &str) -> Result<String, JsonError> {
    match value {
        JsonValue::String(s) => Ok(s.clone()),
        _ => Err(JsonError::new(format!("field '{field}' expects string"))),
    }
}

fn decode_bool_value(value: &JsonValue, field: &str) -> Result<bool, JsonError> {
    match value {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(JsonError::new(format!("field '{field}' expects boolean"))),
    }
}

fn decode_i32_value(value: &JsonValue, field: &str) -> Result<i32, JsonError> {
    match value {
        JsonValue::Int(n) => i32::try_from(*n)
            .map_err(|_| JsonError::new(format!("field '{field}' overflows i32"))),
        _ => Err(JsonError::new(format!("field '{field}' expects integer"))),
    }
}

fn decode_i64_value(value: &JsonValue, field: &str) -> Result<i64, JsonError> {
    match value {
        JsonValue::Int(n) => Ok(*n),
        _ => Err(JsonError::new(format!("field '{field}' expects int64"))),
    }
}

fn decode_string_map_value(value: &JsonValue, field: &str) -> Result<BTreeMap<String, String>, JsonError> {
    match value {
        JsonValue::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), decode_string_value(v, &format!("{field}.{k}"))?);
            }
            Ok(out)
        }
        _ => Err(JsonError::new(format!("field '{field}' expects object<string, string>"))),
    }
}

fn decode_json_object_value(value: &JsonValue, field: &str) -> Result<BTreeMap<String, JsonValue>, JsonError> {
    match value {
        JsonValue::Object(map) => Ok(map.clone()),
        _ => Err(JsonError::new(format!("field '{field}' expects JSON object"))),
    }
}

fn decode_array_value<T, F>(value: &JsonValue, field: &str, mut decode_item: F) -> Result<Vec<T>, JsonError>
where
    F: FnMut(&JsonValue) -> Result<T, JsonError>,
{
    match value {
        JsonValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(decode_item(item)?);
            }
            Ok(out)
        }
        _ => Err(JsonError::new(format!("field '{field}' expects array"))),
    }
}

fn require_field<'a>(obj: &'a BTreeMap<String, JsonValue>, key: &str, type_name: &str) -> Result<&'a JsonValue, JsonError> {
    match obj.get(key) {
        Some(val) if !matches!(val, JsonValue::Null) => Ok(val),
        _ => Err(JsonError::new(format!("{type_name} missing required field '{key}'"))),
    }
}

fn optional_field<'a>(obj: &'a BTreeMap<String, JsonValue>, key: &str) -> Option<&'a JsonValue> {
    match obj.get(key) {
        Some(JsonValue::Null) | None => None,
        Some(val) => Some(val),
    }
}

fn encode_string_map(map: &BTreeMap<String, String>) -> JsonValue {
    let mut out = BTreeMap::new();
    for (k, v) in map {
        out.insert(k.clone(), JsonValue::String(v.clone()));
    }
    JsonValue::Object(out)
}

/// Source schema: VisitorContentConsentResource.properties.state
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VisitorContentConsentState {
    Granted,
    Denied,
    Withdrawn,
}

impl VisitorContentConsentState {
    pub const fn wire_value(self) -> &'static str {
        match self {
            Self::Granted => "granted",
            Self::Denied => "denied",
            Self::Withdrawn => "withdrawn",
        }
    }

    pub fn from_wire_value(value: &str) -> Result<Self, JsonError> {
        match value {
            "granted" => Ok(Self::Granted),
            "denied" => Ok(Self::Denied),
            "withdrawn" => Ok(Self::Withdrawn),
            other => Err(JsonError::new(format!("unknown VisitorContentConsentState wire value '{other}'"))),
        }
    }

    pub fn to_json_value(self) -> JsonValue {
        JsonValue::String(self.wire_value().to_string())
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        match value {
            JsonValue::String(s) => Self::from_wire_value(s),
            _ => Err(JsonError::new("VisitorContentConsentState expects string".to_string())),
        }
    }

    pub fn to_json_string(self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: ErrorEnvelope.properties.error
#[derive(Debug, Clone, PartialEq)]
pub struct OneSayErrorDetail {
    pub code: String,
    pub message: String,
    pub type_: String,
    pub request_id: String,
    pub retryable: bool,
    pub details: Option<BTreeMap<String, JsonValue>>,
}

impl OneSayErrorDetail {
    pub const WIRE_FIELDS: &'static [&'static str] = &["code", "message", "type", "request_id", "retryable", "details"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("code".to_string(), JsonValue::String(self.code.clone()));
        map.insert("message".to_string(), JsonValue::String(self.message.clone()));
        map.insert("type".to_string(), JsonValue::String(self.type_.clone()));
        map.insert("request_id".to_string(), JsonValue::String(self.request_id.clone()));
        map.insert("retryable".to_string(), JsonValue::Bool(self.retryable));
        if let Some(val) = &self.details {
            map.insert("details".to_string(), JsonValue::Object(val.clone()));
        }
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "OneSayErrorDetail")?;
        Ok(Self {
            code: decode_string_value(require_field(obj, "code", "OneSayErrorDetail")?, "code")?,
            message: decode_string_value(require_field(obj, "message", "OneSayErrorDetail")?, "message")?,
            type_: decode_string_value(require_field(obj, "type", "OneSayErrorDetail")?, "type")?,
            request_id: decode_string_value(require_field(obj, "request_id", "OneSayErrorDetail")?, "request_id")?,
            retryable: decode_bool_value(require_field(obj, "retryable", "OneSayErrorDetail")?, "retryable")?,
            details: match optional_field(obj, "details") {
                Some(raw) => Some(decode_json_object_value(raw, "details")?),
                None => None,
            },
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: ErrorEnvelope
#[derive(Debug, Clone, PartialEq)]
pub struct OneSayErrorEnvelope {
    pub error: OneSayErrorDetail,
}

impl OneSayErrorEnvelope {
    pub const WIRE_FIELDS: &'static [&'static str] = &["error"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("error".to_string(), self.error.to_json_value());
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "OneSayErrorEnvelope")?;
        Ok(Self {
            error: OneSayErrorDetail::from_json_value(require_field(obj, "error", "OneSayErrorEnvelope")?)?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: VisitorContentConsentDecisionInput
#[derive(Debug, Clone, PartialEq)]
pub struct VisitorContentConsentDecisionInput {
    pub decision: String,
    pub notice_version: Option<String>,
}

impl VisitorContentConsentDecisionInput {
    pub const WIRE_FIELDS: &'static [&'static str] = &["decision", "notice_version"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("decision".to_string(), JsonValue::String(self.decision.clone()));
        if let Some(val) = &self.notice_version {
            map.insert("notice_version".to_string(), JsonValue::String(val.clone()));
        }
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "VisitorContentConsentDecisionInput")?;
        Ok(Self {
            decision: decode_string_value(require_field(obj, "decision", "VisitorContentConsentDecisionInput")?, "decision")?,
            notice_version: match optional_field(obj, "notice_version") {
                Some(raw) => Some(decode_string_value(raw, "notice_version")?),
                None => None,
            },
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: JoinAgentCallRequest
#[derive(Debug, Clone, PartialEq)]
pub struct AgentCallJoinRequest {
    pub join_secret: String,
    pub display_name: String,
    pub rejoin_secret: Option<String>,
    pub visitor_content_consent: Option<VisitorContentConsentDecisionInput>,
}

impl AgentCallJoinRequest {
    pub const WIRE_FIELDS: &'static [&'static str] = &["join_secret", "display_name", "rejoin_secret", "visitor_content_consent"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("join_secret".to_string(), JsonValue::String(self.join_secret.clone()));
        map.insert("display_name".to_string(), JsonValue::String(self.display_name.clone()));
        if let Some(val) = &self.rejoin_secret {
            map.insert("rejoin_secret".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.visitor_content_consent {
            map.insert("visitor_content_consent".to_string(), val.to_json_value());
        }
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "AgentCallJoinRequest")?;
        Ok(Self {
            join_secret: decode_string_value(require_field(obj, "join_secret", "AgentCallJoinRequest")?, "join_secret")?,
            display_name: decode_string_value(require_field(obj, "display_name", "AgentCallJoinRequest")?, "display_name")?,
            rejoin_secret: match optional_field(obj, "rejoin_secret") {
                Some(raw) => Some(decode_string_value(raw, "rejoin_secret")?),
                None => None,
            },
            visitor_content_consent: match optional_field(obj, "visitor_content_consent") {
                Some(raw) => Some(VisitorContentConsentDecisionInput::from_json_value(raw)?),
                None => None,
            },
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RTCConnectionMaterial
#[derive(Debug, Clone, PartialEq)]
pub struct RTCConnectionMaterial {
    pub type_: String,
    pub server_url: String,
    pub access_token: String,
    pub expires_at: String,
}

impl RTCConnectionMaterial {
    pub const WIRE_FIELDS: &'static [&'static str] = &["type", "server_url", "access_token", "expires_at"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("type".to_string(), JsonValue::String(self.type_.clone()));
        map.insert("server_url".to_string(), JsonValue::String(self.server_url.clone()));
        map.insert("access_token".to_string(), JsonValue::String(self.access_token.clone()));
        map.insert("expires_at".to_string(), JsonValue::String(self.expires_at.clone()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCConnectionMaterial")?;
        Ok(Self {
            type_: decode_string_value(require_field(obj, "type", "RTCConnectionMaterial")?, "type")?,
            server_url: decode_string_value(require_field(obj, "server_url", "RTCConnectionMaterial")?, "server_url")?,
            access_token: decode_string_value(require_field(obj, "access_token", "RTCConnectionMaterial")?, "access_token")?,
            expires_at: decode_string_value(require_field(obj, "expires_at", "RTCConnectionMaterial")?, "expires_at")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RTCConnectionCapabilities
#[derive(Debug, Clone, PartialEq)]
pub struct RTCConnectionCapabilities {
    pub audio: bool,
    pub data_packets: bool,
    pub data_tracks: bool,
    pub e2ee: bool,
}

impl RTCConnectionCapabilities {
    pub const WIRE_FIELDS: &'static [&'static str] = &["audio", "data_packets", "data_tracks", "e2ee"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("audio".to_string(), JsonValue::Bool(self.audio));
        map.insert("data_packets".to_string(), JsonValue::Bool(self.data_packets));
        map.insert("data_tracks".to_string(), JsonValue::Bool(self.data_tracks));
        map.insert("e2ee".to_string(), JsonValue::Bool(self.e2ee));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCConnectionCapabilities")?;
        Ok(Self {
            audio: decode_bool_value(require_field(obj, "audio", "RTCConnectionCapabilities")?, "audio")?,
            data_packets: decode_bool_value(require_field(obj, "data_packets", "RTCConnectionCapabilities")?, "data_packets")?,
            data_tracks: decode_bool_value(require_field(obj, "data_tracks", "RTCConnectionCapabilities")?, "data_tracks")?,
            e2ee: decode_bool_value(require_field(obj, "e2ee", "RTCConnectionCapabilities")?, "e2ee")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RTCPublicationBindingMaterial
#[derive(Debug, Clone, PartialEq)]
pub struct RTCPublicationBindingMaterial {
    pub type_: String,
    pub bind_handle: String,
    pub expires_at: String,
}

impl RTCPublicationBindingMaterial {
    pub const WIRE_FIELDS: &'static [&'static str] = &["type", "bind_handle", "expires_at"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("type".to_string(), JsonValue::String(self.type_.clone()));
        map.insert("bind_handle".to_string(), JsonValue::String(self.bind_handle.clone()));
        map.insert("expires_at".to_string(), JsonValue::String(self.expires_at.clone()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCPublicationBindingMaterial")?;
        Ok(Self {
            type_: decode_string_value(require_field(obj, "type", "RTCPublicationBindingMaterial")?, "type")?,
            bind_handle: decode_string_value(require_field(obj, "bind_handle", "RTCPublicationBindingMaterial")?, "bind_handle")?,
            expires_at: decode_string_value(require_field(obj, "expires_at", "RTCPublicationBindingMaterial")?, "expires_at")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: AgentCallJoinResource.properties.microphone_publication
#[derive(Debug, Clone, PartialEq)]
pub struct RTCMicrophonePublication {
    pub publication_id: String,
    pub binding_material: RTCPublicationBindingMaterial,
}

impl RTCMicrophonePublication {
    pub const WIRE_FIELDS: &'static [&'static str] = &["publication_id", "binding_material"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("publication_id".to_string(), JsonValue::String(self.publication_id.clone()));
        map.insert("binding_material".to_string(), self.binding_material.to_json_value());
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCMicrophonePublication")?;
        Ok(Self {
            publication_id: decode_string_value(require_field(obj, "publication_id", "RTCMicrophonePublication")?, "publication_id")?,
            binding_material: RTCPublicationBindingMaterial::from_json_value(require_field(obj, "binding_material", "RTCMicrophonePublication")?)?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: AgentCallJoinResource
#[derive(Debug, Clone, PartialEq)]
pub struct AgentCallJoinResource {
    pub agent_call_link_id: String,
    pub connection_id: String,
    pub room_id: String,
    pub participant_id: String,
    pub service_kind: String,
    pub connection_generation: i64,
    pub state: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
    pub connection_material: RTCConnectionMaterial,
    pub capabilities: RTCConnectionCapabilities,
    pub microphone_publication: RTCMicrophonePublication,
    pub rejoin_secret: Option<String>,
    pub content_consent_state: Option<VisitorContentConsentState>,
    pub content_consent_epoch: Option<i64>,
}

impl AgentCallJoinResource {
    pub const WIRE_FIELDS: &'static [&'static str] = &["agent_call_link_id", "connection_id", "room_id", "participant_id", "service_kind", "connection_generation", "state", "expires_at", "revoked_at", "connection_material", "capabilities", "microphone_publication", "rejoin_secret", "content_consent_state", "content_consent_epoch"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("agent_call_link_id".to_string(), JsonValue::String(self.agent_call_link_id.clone()));
        map.insert("connection_id".to_string(), JsonValue::String(self.connection_id.clone()));
        map.insert("room_id".to_string(), JsonValue::String(self.room_id.clone()));
        map.insert("participant_id".to_string(), JsonValue::String(self.participant_id.clone()));
        map.insert("service_kind".to_string(), JsonValue::String(self.service_kind.clone()));
        map.insert("connection_generation".to_string(), JsonValue::Int(self.connection_generation));
        map.insert("state".to_string(), JsonValue::String(self.state.clone()));
        map.insert("expires_at".to_string(), JsonValue::String(self.expires_at.clone()));
        if let Some(val) = &self.revoked_at {
            map.insert("revoked_at".to_string(), JsonValue::String(val.clone()));
        }
        map.insert("connection_material".to_string(), self.connection_material.to_json_value());
        map.insert("capabilities".to_string(), self.capabilities.to_json_value());
        map.insert("microphone_publication".to_string(), self.microphone_publication.to_json_value());
        if let Some(val) = &self.rejoin_secret {
            map.insert("rejoin_secret".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.content_consent_state {
            map.insert("content_consent_state".to_string(), val.to_json_value());
        }
        if let Some(val) = &self.content_consent_epoch {
            map.insert("content_consent_epoch".to_string(), JsonValue::Int(*val));
        }
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "AgentCallJoinResource")?;
        Ok(Self {
            agent_call_link_id: decode_string_value(require_field(obj, "agent_call_link_id", "AgentCallJoinResource")?, "agent_call_link_id")?,
            connection_id: decode_string_value(require_field(obj, "connection_id", "AgentCallJoinResource")?, "connection_id")?,
            room_id: decode_string_value(require_field(obj, "room_id", "AgentCallJoinResource")?, "room_id")?,
            participant_id: decode_string_value(require_field(obj, "participant_id", "AgentCallJoinResource")?, "participant_id")?,
            service_kind: decode_string_value(require_field(obj, "service_kind", "AgentCallJoinResource")?, "service_kind")?,
            connection_generation: decode_i64_value(require_field(obj, "connection_generation", "AgentCallJoinResource")?, "connection_generation")?,
            state: decode_string_value(require_field(obj, "state", "AgentCallJoinResource")?, "state")?,
            expires_at: decode_string_value(require_field(obj, "expires_at", "AgentCallJoinResource")?, "expires_at")?,
            revoked_at: match optional_field(obj, "revoked_at") {
                Some(raw) => Some(decode_string_value(raw, "revoked_at")?),
                None => None,
            },
            connection_material: RTCConnectionMaterial::from_json_value(require_field(obj, "connection_material", "AgentCallJoinResource")?)?,
            capabilities: RTCConnectionCapabilities::from_json_value(require_field(obj, "capabilities", "AgentCallJoinResource")?)?,
            microphone_publication: RTCMicrophonePublication::from_json_value(require_field(obj, "microphone_publication", "AgentCallJoinResource")?)?,
            rejoin_secret: match optional_field(obj, "rejoin_secret") {
                Some(raw) => Some(decode_string_value(raw, "rejoin_secret")?),
                None => None,
            },
            content_consent_state: match optional_field(obj, "content_consent_state") {
                Some(raw) => Some(VisitorContentConsentState::from_json_value(raw)?),
                None => None,
            },
            content_consent_epoch: match optional_field(obj, "content_consent_epoch") {
                Some(raw) => Some(decode_i64_value(raw, "content_consent_epoch")?),
                None => None,
            },
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: AgentCallJoinResponse
#[derive(Debug, Clone, PartialEq)]
pub struct AgentCallJoinResponse {
    pub data: AgentCallJoinResource,
}

impl AgentCallJoinResponse {
    pub const WIRE_FIELDS: &'static [&'static str] = &["data"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("data".to_string(), self.data.to_json_value());
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "AgentCallJoinResponse")?;
        Ok(Self {
            data: AgentCallJoinResource::from_json_value(require_field(obj, "data", "AgentCallJoinResponse")?)?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: SeatSecretGrantVisitorContentConsentRequest
#[derive(Debug, Clone, PartialEq)]
pub struct VisitorConsentRequest {
    pub join_secret: String,
    pub rejoin_secret: String,
    pub notice_version: Option<String>,
}

impl VisitorConsentRequest {
    pub const WIRE_FIELDS: &'static [&'static str] = &["join_secret", "rejoin_secret", "notice_version"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("join_secret".to_string(), JsonValue::String(self.join_secret.clone()));
        map.insert("rejoin_secret".to_string(), JsonValue::String(self.rejoin_secret.clone()));
        if let Some(val) = &self.notice_version {
            map.insert("notice_version".to_string(), JsonValue::String(val.clone()));
        }
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "VisitorConsentRequest")?;
        Ok(Self {
            join_secret: decode_string_value(require_field(obj, "join_secret", "VisitorConsentRequest")?, "join_secret")?,
            rejoin_secret: decode_string_value(require_field(obj, "rejoin_secret", "VisitorConsentRequest")?, "rejoin_secret")?,
            notice_version: match optional_field(obj, "notice_version") {
                Some(raw) => Some(decode_string_value(raw, "notice_version")?),
                None => None,
            },
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: SeatSecretWithdrawVisitorContentConsentRequest
#[derive(Debug, Clone, PartialEq)]
pub struct VisitorConsentWithdrawRequest {
    pub join_secret: String,
    pub rejoin_secret: String,
}

impl VisitorConsentWithdrawRequest {
    pub const WIRE_FIELDS: &'static [&'static str] = &["join_secret", "rejoin_secret"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("join_secret".to_string(), JsonValue::String(self.join_secret.clone()));
        map.insert("rejoin_secret".to_string(), JsonValue::String(self.rejoin_secret.clone()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "VisitorConsentWithdrawRequest")?;
        Ok(Self {
            join_secret: decode_string_value(require_field(obj, "join_secret", "VisitorConsentWithdrawRequest")?, "join_secret")?,
            rejoin_secret: decode_string_value(require_field(obj, "rejoin_secret", "VisitorConsentWithdrawRequest")?, "rejoin_secret")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: VisitorContentConsentResource
#[derive(Debug, Clone, PartialEq)]
pub struct VisitorContentConsentResource {
    pub visitor_content_consent_id: String,
    pub room_id: String,
    pub agent_call_link_id: Option<String>,
    pub purpose: String,
    pub state: VisitorContentConsentState,
    pub consent_epoch: i64,
    pub notice_version: Option<String>,
    pub granted_at: Option<String>,
    pub withdrawn_at: Option<String>,
    pub updated_at: String,
}

impl VisitorContentConsentResource {
    pub const WIRE_FIELDS: &'static [&'static str] = &["visitor_content_consent_id", "room_id", "agent_call_link_id", "purpose", "state", "consent_epoch", "notice_version", "granted_at", "withdrawn_at", "updated_at"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("visitor_content_consent_id".to_string(), JsonValue::String(self.visitor_content_consent_id.clone()));
        map.insert("room_id".to_string(), JsonValue::String(self.room_id.clone()));
        if let Some(val) = &self.agent_call_link_id {
            map.insert("agent_call_link_id".to_string(), JsonValue::String(val.clone()));
        }
        map.insert("purpose".to_string(), JsonValue::String(self.purpose.clone()));
        map.insert("state".to_string(), self.state.to_json_value());
        map.insert("consent_epoch".to_string(), JsonValue::Int(self.consent_epoch));
        if let Some(val) = &self.notice_version {
            map.insert("notice_version".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.granted_at {
            map.insert("granted_at".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.withdrawn_at {
            map.insert("withdrawn_at".to_string(), JsonValue::String(val.clone()));
        }
        map.insert("updated_at".to_string(), JsonValue::String(self.updated_at.clone()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "VisitorContentConsentResource")?;
        Ok(Self {
            visitor_content_consent_id: decode_string_value(require_field(obj, "visitor_content_consent_id", "VisitorContentConsentResource")?, "visitor_content_consent_id")?,
            room_id: decode_string_value(require_field(obj, "room_id", "VisitorContentConsentResource")?, "room_id")?,
            agent_call_link_id: match optional_field(obj, "agent_call_link_id") {
                Some(raw) => Some(decode_string_value(raw, "agent_call_link_id")?),
                None => None,
            },
            purpose: decode_string_value(require_field(obj, "purpose", "VisitorContentConsentResource")?, "purpose")?,
            state: VisitorContentConsentState::from_json_value(require_field(obj, "state", "VisitorContentConsentResource")?)?,
            consent_epoch: decode_i64_value(require_field(obj, "consent_epoch", "VisitorContentConsentResource")?, "consent_epoch")?,
            notice_version: match optional_field(obj, "notice_version") {
                Some(raw) => Some(decode_string_value(raw, "notice_version")?),
                None => None,
            },
            granted_at: match optional_field(obj, "granted_at") {
                Some(raw) => Some(decode_string_value(raw, "granted_at")?),
                None => None,
            },
            withdrawn_at: match optional_field(obj, "withdrawn_at") {
                Some(raw) => Some(decode_string_value(raw, "withdrawn_at")?),
                None => None,
            },
            updated_at: decode_string_value(require_field(obj, "updated_at", "VisitorContentConsentResource")?, "updated_at")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: VisitorContentConsentResponse
#[derive(Debug, Clone, PartialEq)]
pub struct VisitorConsentResponse {
    pub data: VisitorContentConsentResource,
}

impl VisitorConsentResponse {
    pub const WIRE_FIELDS: &'static [&'static str] = &["data"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("data".to_string(), self.data.to_json_value());
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "VisitorConsentResponse")?;
        Ok(Self {
            data: VisitorContentConsentResource::from_json_value(require_field(obj, "data", "VisitorConsentResponse")?)?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RtcConnectionCreateInput.properties.agent
#[derive(Debug, Clone, PartialEq)]
pub struct RTCConnectionAgentOptions {
    pub mode: String,
}

impl RTCConnectionAgentOptions {
    pub const WIRE_FIELDS: &'static [&'static str] = &["mode"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("mode".to_string(), JsonValue::String(self.mode.clone()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCConnectionAgentOptions")?;
        Ok(Self {
            mode: decode_string_value(require_field(obj, "mode", "RTCConnectionAgentOptions")?, "mode")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RtcConnectionCreateInput
#[derive(Debug, Clone, PartialEq)]
pub struct RTCConnectionCreateRequest {
    pub room_id: String,
    pub app_session_id: String,
    pub media_encryption: Option<String>,
    pub microphone_source_id: Option<String>,
    pub agent: Option<RTCConnectionAgentOptions>,
}

impl RTCConnectionCreateRequest {
    pub const WIRE_FIELDS: &'static [&'static str] = &["room_id", "app_session_id", "media_encryption", "microphone_source_id", "agent"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("room_id".to_string(), JsonValue::String(self.room_id.clone()));
        map.insert("app_session_id".to_string(), JsonValue::String(self.app_session_id.clone()));
        if let Some(val) = &self.media_encryption {
            map.insert("media_encryption".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.microphone_source_id {
            map.insert("microphone_source_id".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.agent {
            map.insert("agent".to_string(), val.to_json_value());
        }
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCConnectionCreateRequest")?;
        Ok(Self {
            room_id: decode_string_value(require_field(obj, "room_id", "RTCConnectionCreateRequest")?, "room_id")?,
            app_session_id: decode_string_value(require_field(obj, "app_session_id", "RTCConnectionCreateRequest")?, "app_session_id")?,
            media_encryption: match optional_field(obj, "media_encryption") {
                Some(raw) => Some(decode_string_value(raw, "media_encryption")?),
                None => None,
            },
            microphone_source_id: match optional_field(obj, "microphone_source_id") {
                Some(raw) => Some(decode_string_value(raw, "microphone_source_id")?),
                None => None,
            },
            agent: match optional_field(obj, "agent") {
                Some(raw) => Some(RTCConnectionAgentOptions::from_json_value(raw)?),
                None => None,
            },
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RTCConnectionResource
#[derive(Debug, Clone, PartialEq)]
pub struct RTCConnectionResource {
    pub connection_id: String,
    pub room_id: String,
    pub participant_id: String,
    pub app_session_id: String,
    pub service_kind: String,
    pub connection_generation: i64,
    pub state: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
}

impl RTCConnectionResource {
    pub const WIRE_FIELDS: &'static [&'static str] = &["connection_id", "room_id", "participant_id", "app_session_id", "service_kind", "connection_generation", "state", "expires_at", "revoked_at"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("connection_id".to_string(), JsonValue::String(self.connection_id.clone()));
        map.insert("room_id".to_string(), JsonValue::String(self.room_id.clone()));
        map.insert("participant_id".to_string(), JsonValue::String(self.participant_id.clone()));
        map.insert("app_session_id".to_string(), JsonValue::String(self.app_session_id.clone()));
        map.insert("service_kind".to_string(), JsonValue::String(self.service_kind.clone()));
        map.insert("connection_generation".to_string(), JsonValue::Int(self.connection_generation));
        map.insert("state".to_string(), JsonValue::String(self.state.clone()));
        map.insert("expires_at".to_string(), JsonValue::String(self.expires_at.clone()));
        if let Some(val) = &self.revoked_at {
            map.insert("revoked_at".to_string(), JsonValue::String(val.clone()));
        }
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCConnectionResource")?;
        Ok(Self {
            connection_id: decode_string_value(require_field(obj, "connection_id", "RTCConnectionResource")?, "connection_id")?,
            room_id: decode_string_value(require_field(obj, "room_id", "RTCConnectionResource")?, "room_id")?,
            participant_id: decode_string_value(require_field(obj, "participant_id", "RTCConnectionResource")?, "participant_id")?,
            app_session_id: decode_string_value(require_field(obj, "app_session_id", "RTCConnectionResource")?, "app_session_id")?,
            service_kind: decode_string_value(require_field(obj, "service_kind", "RTCConnectionResource")?, "service_kind")?,
            connection_generation: decode_i64_value(require_field(obj, "connection_generation", "RTCConnectionResource")?, "connection_generation")?,
            state: decode_string_value(require_field(obj, "state", "RTCConnectionResource")?, "state")?,
            expires_at: decode_string_value(require_field(obj, "expires_at", "RTCConnectionResource")?, "expires_at")?,
            revoked_at: match optional_field(obj, "revoked_at") {
                Some(raw) => Some(decode_string_value(raw, "revoked_at")?),
                None => None,
            },
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RTCConnectionResponse
#[derive(Debug, Clone, PartialEq)]
pub struct RTCConnectionResponse {
    pub data: RTCConnectionResource,
}

impl RTCConnectionResponse {
    pub const WIRE_FIELDS: &'static [&'static str] = &["data"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("data".to_string(), self.data.to_json_value());
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCConnectionResponse")?;
        Ok(Self {
            data: RTCConnectionResource::from_json_value(require_field(obj, "data", "RTCConnectionResponse")?)?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RTCConnectionAdmissionResource
#[derive(Debug, Clone, PartialEq)]
pub struct RTCConnectionAdmissionResource {
    pub connection_id: String,
    pub room_id: String,
    pub participant_id: String,
    pub app_session_id: String,
    pub service_kind: String,
    pub connection_generation: i64,
    pub state: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
    pub connection_material: RTCConnectionMaterial,
    pub capabilities: RTCConnectionCapabilities,
    pub microphone_publication: Option<RTCMicrophonePublication>,
    pub agent_execution_id: Option<String>,
}

impl RTCConnectionAdmissionResource {
    pub const WIRE_FIELDS: &'static [&'static str] = &["connection_id", "room_id", "participant_id", "app_session_id", "service_kind", "connection_generation", "state", "expires_at", "revoked_at", "connection_material", "capabilities", "microphone_publication", "agent_execution_id"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("connection_id".to_string(), JsonValue::String(self.connection_id.clone()));
        map.insert("room_id".to_string(), JsonValue::String(self.room_id.clone()));
        map.insert("participant_id".to_string(), JsonValue::String(self.participant_id.clone()));
        map.insert("app_session_id".to_string(), JsonValue::String(self.app_session_id.clone()));
        map.insert("service_kind".to_string(), JsonValue::String(self.service_kind.clone()));
        map.insert("connection_generation".to_string(), JsonValue::Int(self.connection_generation));
        map.insert("state".to_string(), JsonValue::String(self.state.clone()));
        map.insert("expires_at".to_string(), JsonValue::String(self.expires_at.clone()));
        if let Some(val) = &self.revoked_at {
            map.insert("revoked_at".to_string(), JsonValue::String(val.clone()));
        }
        map.insert("connection_material".to_string(), self.connection_material.to_json_value());
        map.insert("capabilities".to_string(), self.capabilities.to_json_value());
        if let Some(val) = &self.microphone_publication {
            map.insert("microphone_publication".to_string(), val.to_json_value());
        }
        if let Some(val) = &self.agent_execution_id {
            map.insert("agent_execution_id".to_string(), JsonValue::String(val.clone()));
        }
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCConnectionAdmissionResource")?;
        Ok(Self {
            connection_id: decode_string_value(require_field(obj, "connection_id", "RTCConnectionAdmissionResource")?, "connection_id")?,
            room_id: decode_string_value(require_field(obj, "room_id", "RTCConnectionAdmissionResource")?, "room_id")?,
            participant_id: decode_string_value(require_field(obj, "participant_id", "RTCConnectionAdmissionResource")?, "participant_id")?,
            app_session_id: decode_string_value(require_field(obj, "app_session_id", "RTCConnectionAdmissionResource")?, "app_session_id")?,
            service_kind: decode_string_value(require_field(obj, "service_kind", "RTCConnectionAdmissionResource")?, "service_kind")?,
            connection_generation: decode_i64_value(require_field(obj, "connection_generation", "RTCConnectionAdmissionResource")?, "connection_generation")?,
            state: decode_string_value(require_field(obj, "state", "RTCConnectionAdmissionResource")?, "state")?,
            expires_at: decode_string_value(require_field(obj, "expires_at", "RTCConnectionAdmissionResource")?, "expires_at")?,
            revoked_at: match optional_field(obj, "revoked_at") {
                Some(raw) => Some(decode_string_value(raw, "revoked_at")?),
                None => None,
            },
            connection_material: RTCConnectionMaterial::from_json_value(require_field(obj, "connection_material", "RTCConnectionAdmissionResource")?)?,
            capabilities: RTCConnectionCapabilities::from_json_value(require_field(obj, "capabilities", "RTCConnectionAdmissionResource")?)?,
            microphone_publication: match optional_field(obj, "microphone_publication") {
                Some(raw) => Some(RTCMicrophonePublication::from_json_value(raw)?),
                None => None,
            },
            agent_execution_id: match optional_field(obj, "agent_execution_id") {
                Some(raw) => Some(decode_string_value(raw, "agent_execution_id")?),
                None => None,
            },
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RTCConnectionAdmissionResponse
#[derive(Debug, Clone, PartialEq)]
pub struct RTCConnectionCreateResponse {
    pub data: RTCConnectionAdmissionResource,
}

impl RTCConnectionCreateResponse {
    pub const WIRE_FIELDS: &'static [&'static str] = &["data"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("data".to_string(), self.data.to_json_value());
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCConnectionCreateResponse")?;
        Ok(Self {
            data: RTCConnectionAdmissionResource::from_json_value(require_field(obj, "data", "RTCConnectionCreateResponse")?)?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RTCRoomPreparationAcceptedResource
#[derive(Debug, Clone, PartialEq)]
pub struct RTCRoomPreparationAcceptedResource {
    pub room_id: String,
    pub state: String,
    pub retry_after_ms: i32,
}

impl RTCRoomPreparationAcceptedResource {
    pub const WIRE_FIELDS: &'static [&'static str] = &["room_id", "state", "retry_after_ms"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("room_id".to_string(), JsonValue::String(self.room_id.clone()));
        map.insert("state".to_string(), JsonValue::String(self.state.clone()));
        map.insert("retry_after_ms".to_string(), JsonValue::Int(i64::from(self.retry_after_ms)));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCRoomPreparationAcceptedResource")?;
        Ok(Self {
            room_id: decode_string_value(require_field(obj, "room_id", "RTCRoomPreparationAcceptedResource")?, "room_id")?,
            state: decode_string_value(require_field(obj, "state", "RTCRoomPreparationAcceptedResource")?, "state")?,
            retry_after_ms: decode_i32_value(require_field(obj, "retry_after_ms", "RTCRoomPreparationAcceptedResource")?, "retry_after_ms")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RTCRoomPreparationAcceptedResponse
#[derive(Debug, Clone, PartialEq)]
pub struct RTCRoomPreparationAcceptedResponse {
    pub data: RTCRoomPreparationAcceptedResource,
}

impl RTCRoomPreparationAcceptedResponse {
    pub const WIRE_FIELDS: &'static [&'static str] = &["data"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("data".to_string(), self.data.to_json_value());
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCRoomPreparationAcceptedResponse")?;
        Ok(Self {
            data: RTCRoomPreparationAcceptedResource::from_json_value(require_field(obj, "data", "RTCRoomPreparationAcceptedResponse")?)?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RTCPublicationAdmissionResource
#[derive(Debug, Clone, PartialEq)]
pub struct RTCPublicationAdmissionResource {
    pub publication_id: String,
    pub signal_id: String,
    pub room_id: String,
    pub participant_id: String,
    pub source_id: String,
    pub connection_id: String,
    pub connection_generation: i64,
    pub publication_generation: i64,
    pub profile: String,
    pub media_direction: String,
    pub desired_state: String,
    pub state: String,
    pub authority_expires_at: String,
    pub requested_end_at: Option<String>,
    pub started_at: Option<String>,
    pub ended_at: Option<String>,
    pub binding_material: RTCPublicationBindingMaterial,
}

impl RTCPublicationAdmissionResource {
    pub const WIRE_FIELDS: &'static [&'static str] = &["publication_id", "signal_id", "room_id", "participant_id", "source_id", "connection_id", "connection_generation", "publication_generation", "profile", "media_direction", "desired_state", "state", "authority_expires_at", "requested_end_at", "started_at", "ended_at", "binding_material"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("publication_id".to_string(), JsonValue::String(self.publication_id.clone()));
        map.insert("signal_id".to_string(), JsonValue::String(self.signal_id.clone()));
        map.insert("room_id".to_string(), JsonValue::String(self.room_id.clone()));
        map.insert("participant_id".to_string(), JsonValue::String(self.participant_id.clone()));
        map.insert("source_id".to_string(), JsonValue::String(self.source_id.clone()));
        map.insert("connection_id".to_string(), JsonValue::String(self.connection_id.clone()));
        map.insert("connection_generation".to_string(), JsonValue::Int(self.connection_generation));
        map.insert("publication_generation".to_string(), JsonValue::Int(self.publication_generation));
        map.insert("profile".to_string(), JsonValue::String(self.profile.clone()));
        map.insert("media_direction".to_string(), JsonValue::String(self.media_direction.clone()));
        map.insert("desired_state".to_string(), JsonValue::String(self.desired_state.clone()));
        map.insert("state".to_string(), JsonValue::String(self.state.clone()));
        map.insert("authority_expires_at".to_string(), JsonValue::String(self.authority_expires_at.clone()));
        if let Some(val) = &self.requested_end_at {
            map.insert("requested_end_at".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.started_at {
            map.insert("started_at".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.ended_at {
            map.insert("ended_at".to_string(), JsonValue::String(val.clone()));
        }
        map.insert("binding_material".to_string(), self.binding_material.to_json_value());
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCPublicationAdmissionResource")?;
        Ok(Self {
            publication_id: decode_string_value(require_field(obj, "publication_id", "RTCPublicationAdmissionResource")?, "publication_id")?,
            signal_id: decode_string_value(require_field(obj, "signal_id", "RTCPublicationAdmissionResource")?, "signal_id")?,
            room_id: decode_string_value(require_field(obj, "room_id", "RTCPublicationAdmissionResource")?, "room_id")?,
            participant_id: decode_string_value(require_field(obj, "participant_id", "RTCPublicationAdmissionResource")?, "participant_id")?,
            source_id: decode_string_value(require_field(obj, "source_id", "RTCPublicationAdmissionResource")?, "source_id")?,
            connection_id: decode_string_value(require_field(obj, "connection_id", "RTCPublicationAdmissionResource")?, "connection_id")?,
            connection_generation: decode_i64_value(require_field(obj, "connection_generation", "RTCPublicationAdmissionResource")?, "connection_generation")?,
            publication_generation: decode_i64_value(require_field(obj, "publication_generation", "RTCPublicationAdmissionResource")?, "publication_generation")?,
            profile: decode_string_value(require_field(obj, "profile", "RTCPublicationAdmissionResource")?, "profile")?,
            media_direction: decode_string_value(require_field(obj, "media_direction", "RTCPublicationAdmissionResource")?, "media_direction")?,
            desired_state: decode_string_value(require_field(obj, "desired_state", "RTCPublicationAdmissionResource")?, "desired_state")?,
            state: decode_string_value(require_field(obj, "state", "RTCPublicationAdmissionResource")?, "state")?,
            authority_expires_at: decode_string_value(require_field(obj, "authority_expires_at", "RTCPublicationAdmissionResource")?, "authority_expires_at")?,
            requested_end_at: match optional_field(obj, "requested_end_at") {
                Some(raw) => Some(decode_string_value(raw, "requested_end_at")?),
                None => None,
            },
            started_at: match optional_field(obj, "started_at") {
                Some(raw) => Some(decode_string_value(raw, "started_at")?),
                None => None,
            },
            ended_at: match optional_field(obj, "ended_at") {
                Some(raw) => Some(decode_string_value(raw, "ended_at")?),
                None => None,
            },
            binding_material: RTCPublicationBindingMaterial::from_json_value(require_field(obj, "binding_material", "RTCPublicationAdmissionResource")?)?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RTCMediaKeyEpoch
#[derive(Debug, Clone, PartialEq)]
pub struct RTCMediaKeyEntry {
    pub epoch: i64,
    pub key_index: i32,
    pub starts_at: String,
    pub ends_at: String,
    pub key: String,
}

impl RTCMediaKeyEntry {
    pub const WIRE_FIELDS: &'static [&'static str] = &["epoch", "key_index", "starts_at", "ends_at", "key"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("epoch".to_string(), JsonValue::Int(self.epoch));
        map.insert("key_index".to_string(), JsonValue::Int(i64::from(self.key_index)));
        map.insert("starts_at".to_string(), JsonValue::String(self.starts_at.clone()));
        map.insert("ends_at".to_string(), JsonValue::String(self.ends_at.clone()));
        map.insert("key".to_string(), JsonValue::String(self.key.clone()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCMediaKeyEntry")?;
        Ok(Self {
            epoch: decode_i64_value(require_field(obj, "epoch", "RTCMediaKeyEntry")?, "epoch")?,
            key_index: decode_i32_value(require_field(obj, "key_index", "RTCMediaKeyEntry")?, "key_index")?,
            starts_at: decode_string_value(require_field(obj, "starts_at", "RTCMediaKeyEntry")?, "starts_at")?,
            ends_at: decode_string_value(require_field(obj, "ends_at", "RTCMediaKeyEntry")?, "ends_at")?,
            key: decode_string_value(require_field(obj, "key", "RTCMediaKeyEntry")?, "key")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RTCMediaKeyGeneration
#[derive(Debug, Clone, PartialEq)]
pub struct RTCMediaKeyGeneration {
    pub key_generation: i64,
    pub key_index: i32,
    pub key: String,
}

impl RTCMediaKeyGeneration {
    pub const WIRE_FIELDS: &'static [&'static str] = &["key_generation", "key_index", "key"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("key_generation".to_string(), JsonValue::Int(self.key_generation));
        map.insert("key_index".to_string(), JsonValue::Int(i64::from(self.key_index)));
        map.insert("key".to_string(), JsonValue::String(self.key.clone()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCMediaKeyGeneration")?;
        Ok(Self {
            key_generation: decode_i64_value(require_field(obj, "key_generation", "RTCMediaKeyGeneration")?, "key_generation")?,
            key_index: decode_i32_value(require_field(obj, "key_index", "RTCMediaKeyGeneration")?, "key_index")?,
            key: decode_string_value(require_field(obj, "key", "RTCMediaKeyGeneration")?, "key")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RTCMediaKeySender
#[derive(Debug, Clone, PartialEq)]
pub struct RTCMediaKeySender {
    pub publisher_identity: String,
    pub keys: Option<Vec<RTCMediaKeyEntry>>,
    pub current_key: Option<RTCMediaKeyGeneration>,
}

impl RTCMediaKeySender {
    pub const WIRE_FIELDS: &'static [&'static str] = &["publisher_identity", "keys", "current_key"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("publisher_identity".to_string(), JsonValue::String(self.publisher_identity.clone()));
        if let Some(val) = &self.keys {
            map.insert("keys".to_string(), JsonValue::Array(val.iter().map(|item| item.to_json_value()).collect()));
        }
        if let Some(val) = &self.current_key {
            map.insert("current_key".to_string(), val.to_json_value());
        }
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCMediaKeySender")?;
        Ok(Self {
            publisher_identity: decode_string_value(require_field(obj, "publisher_identity", "RTCMediaKeySender")?, "publisher_identity")?,
            keys: match optional_field(obj, "keys") {
                Some(raw) => Some(decode_array_value(raw, "keys", |item| Ok(RTCMediaKeyEntry::from_json_value(item)?))?),
                None => None,
            },
            current_key: match optional_field(obj, "current_key") {
                Some(raw) => Some(RTCMediaKeyGeneration::from_json_value(raw)?),
                None => None,
            },
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RTCMediaKeyReceiver
#[derive(Debug, Clone, PartialEq)]
pub struct RTCMediaKeyReceiver {
    pub publication_id: Option<String>,
    pub publisher_identity: String,
    pub keys: Option<Vec<RTCMediaKeyEntry>>,
    pub current_key: Option<RTCMediaKeyGeneration>,
}

impl RTCMediaKeyReceiver {
    pub const WIRE_FIELDS: &'static [&'static str] = &["publication_id", "publisher_identity", "keys", "current_key"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        if let Some(val) = &self.publication_id {
            map.insert("publication_id".to_string(), JsonValue::String(val.clone()));
        }
        map.insert("publisher_identity".to_string(), JsonValue::String(self.publisher_identity.clone()));
        if let Some(val) = &self.keys {
            map.insert("keys".to_string(), JsonValue::Array(val.iter().map(|item| item.to_json_value()).collect()));
        }
        if let Some(val) = &self.current_key {
            map.insert("current_key".to_string(), val.to_json_value());
        }
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCMediaKeyReceiver")?;
        Ok(Self {
            publication_id: match optional_field(obj, "publication_id") {
                Some(raw) => Some(decode_string_value(raw, "publication_id")?),
                None => None,
            },
            publisher_identity: decode_string_value(require_field(obj, "publisher_identity", "RTCMediaKeyReceiver")?, "publisher_identity")?,
            keys: match optional_field(obj, "keys") {
                Some(raw) => Some(decode_array_value(raw, "keys", |item| Ok(RTCMediaKeyEntry::from_json_value(item)?))?),
                None => None,
            },
            current_key: match optional_field(obj, "current_key") {
                Some(raw) => Some(RTCMediaKeyGeneration::from_json_value(raw)?),
                None => None,
            },
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RTCMediaKeysResource
#[derive(Debug, Clone, PartialEq)]
pub struct RTCMediaKeysResource {
    pub connection_id: String,
    pub connection_generation: i64,
    pub media_encryption: String,
    pub key_model: Option<String>,
    pub root_version: String,
    pub issued_at: String,
    pub expires_at: Option<String>,
    pub sender: Option<RTCMediaKeySender>,
    pub receivers: Vec<RTCMediaKeyReceiver>,
}

impl RTCMediaKeysResource {
    pub const WIRE_FIELDS: &'static [&'static str] = &["connection_id", "connection_generation", "media_encryption", "key_model", "root_version", "issued_at", "expires_at", "sender", "receivers"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("connection_id".to_string(), JsonValue::String(self.connection_id.clone()));
        map.insert("connection_generation".to_string(), JsonValue::Int(self.connection_generation));
        map.insert("media_encryption".to_string(), JsonValue::String(self.media_encryption.clone()));
        if let Some(val) = &self.key_model {
            map.insert("key_model".to_string(), JsonValue::String(val.clone()));
        }
        map.insert("root_version".to_string(), JsonValue::String(self.root_version.clone()));
        map.insert("issued_at".to_string(), JsonValue::String(self.issued_at.clone()));
        if let Some(val) = &self.expires_at {
            map.insert("expires_at".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.sender {
            map.insert("sender".to_string(), val.to_json_value());
        }
        map.insert("receivers".to_string(), JsonValue::Array(self.receivers.iter().map(|item| item.to_json_value()).collect()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCMediaKeysResource")?;
        Ok(Self {
            connection_id: decode_string_value(require_field(obj, "connection_id", "RTCMediaKeysResource")?, "connection_id")?,
            connection_generation: decode_i64_value(require_field(obj, "connection_generation", "RTCMediaKeysResource")?, "connection_generation")?,
            media_encryption: decode_string_value(require_field(obj, "media_encryption", "RTCMediaKeysResource")?, "media_encryption")?,
            key_model: match optional_field(obj, "key_model") {
                Some(raw) => Some(decode_string_value(raw, "key_model")?),
                None => None,
            },
            root_version: decode_string_value(require_field(obj, "root_version", "RTCMediaKeysResource")?, "root_version")?,
            issued_at: decode_string_value(require_field(obj, "issued_at", "RTCMediaKeysResource")?, "issued_at")?,
            expires_at: match optional_field(obj, "expires_at") {
                Some(raw) => Some(decode_string_value(raw, "expires_at")?),
                None => None,
            },
            sender: match optional_field(obj, "sender") {
                Some(raw) => Some(RTCMediaKeySender::from_json_value(raw)?),
                None => None,
            },
            receivers: decode_array_value(require_field(obj, "receivers", "RTCMediaKeysResource")?, "receivers", |item| Ok(RTCMediaKeyReceiver::from_json_value(item)?))?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: RTCMediaKeysResponse
#[derive(Debug, Clone, PartialEq)]
pub struct RTCMediaKeysResponse {
    pub data: RTCMediaKeysResource,
}

impl RTCMediaKeysResponse {
    pub const WIRE_FIELDS: &'static [&'static str] = &["data"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("data".to_string(), self.data.to_json_value());
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "RTCMediaKeysResponse")?;
        Ok(Self {
            data: RTCMediaKeysResource::from_json_value(require_field(obj, "data", "RTCMediaKeysResponse")?)?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: StartDeviceAgentCallRequest
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceAgentCallStartRequest {
    pub agent_profile: String,
    pub source_id: Option<String>,
}

impl DeviceAgentCallStartRequest {
    pub const WIRE_FIELDS: &'static [&'static str] = &["agent_profile", "source_id"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("agent_profile".to_string(), JsonValue::String(self.agent_profile.clone()));
        if let Some(val) = &self.source_id {
            map.insert("source_id".to_string(), JsonValue::String(val.clone()));
        }
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DeviceAgentCallStartRequest")?;
        Ok(Self {
            agent_profile: decode_string_value(require_field(obj, "agent_profile", "DeviceAgentCallStartRequest")?, "agent_profile")?,
            source_id: match optional_field(obj, "source_id") {
                Some(raw) => Some(decode_string_value(raw, "source_id")?),
                None => None,
            },
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DeviceAgentCallResponse.properties.data
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceAgentCallResource {
    pub room_id: String,
    pub app_session_id: String,
    pub connection: RTCConnectionAdmissionResource,
    pub publication: RTCPublicationAdmissionResource,
}

impl DeviceAgentCallResource {
    pub const WIRE_FIELDS: &'static [&'static str] = &["room_id", "app_session_id", "connection", "publication"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("room_id".to_string(), JsonValue::String(self.room_id.clone()));
        map.insert("app_session_id".to_string(), JsonValue::String(self.app_session_id.clone()));
        map.insert("connection".to_string(), self.connection.to_json_value());
        map.insert("publication".to_string(), self.publication.to_json_value());
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DeviceAgentCallResource")?;
        Ok(Self {
            room_id: decode_string_value(require_field(obj, "room_id", "DeviceAgentCallResource")?, "room_id")?,
            app_session_id: decode_string_value(require_field(obj, "app_session_id", "DeviceAgentCallResource")?, "app_session_id")?,
            connection: RTCConnectionAdmissionResource::from_json_value(require_field(obj, "connection", "DeviceAgentCallResource")?)?,
            publication: RTCPublicationAdmissionResource::from_json_value(require_field(obj, "publication", "DeviceAgentCallResource")?)?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DeviceAgentCallResponse
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceAgentCallResponse {
    pub data: DeviceAgentCallResource,
}

impl DeviceAgentCallResponse {
    pub const WIRE_FIELDS: &'static [&'static str] = &["data"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("data".to_string(), self.data.to_json_value());
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DeviceAgentCallResponse")?;
        Ok(Self {
            data: DeviceAgentCallResource::from_json_value(require_field(obj, "data", "DeviceAgentCallResponse")?)?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DeviceAgentCallState
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceAgentCallState {
    pub id: String,
    pub state: String,
    pub room_id: String,
    pub end_reason: Option<String>,
}

impl DeviceAgentCallState {
    pub const WIRE_FIELDS: &'static [&'static str] = &["id", "state", "room_id", "end_reason"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("id".to_string(), JsonValue::String(self.id.clone()));
        map.insert("state".to_string(), JsonValue::String(self.state.clone()));
        map.insert("room_id".to_string(), JsonValue::String(self.room_id.clone()));
        if let Some(val) = &self.end_reason {
            map.insert("end_reason".to_string(), JsonValue::String(val.clone()));
        }
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DeviceAgentCallState")?;
        Ok(Self {
            id: decode_string_value(require_field(obj, "id", "DeviceAgentCallState")?, "id")?,
            state: decode_string_value(require_field(obj, "state", "DeviceAgentCallState")?, "state")?,
            room_id: decode_string_value(require_field(obj, "room_id", "DeviceAgentCallState")?, "room_id")?,
            end_reason: match optional_field(obj, "end_reason") {
                Some(raw) => Some(decode_string_value(raw, "end_reason")?),
                None => None,
            },
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DeviceAgentCallListResponse
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceAgentCallListResponse {
    pub data: Vec<DeviceAgentCallState>,
}

impl DeviceAgentCallListResponse {
    pub const WIRE_FIELDS: &'static [&'static str] = &["data"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("data".to_string(), JsonValue::Array(self.data.iter().map(|item| item.to_json_value()).collect()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DeviceAgentCallListResponse")?;
        Ok(Self {
            data: decode_array_value(require_field(obj, "data", "DeviceAgentCallListResponse")?, "data", |item| Ok(DeviceAgentCallState::from_json_value(item)?))?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DeviceResource
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceSummary {
    pub id: String,
    pub project_id: String,
    pub environment_id: String,
    pub application_id: String,
    pub name: String,
    pub model: String,
    pub status: String,
    pub firmware_version: String,
    pub sdk_version: String,
    pub metadata: BTreeMap<String, String>,
    pub created_at: String,
    pub updated_at: String,
    pub last_seen_at: Option<String>,
    pub revoked_at: Option<String>,
}

impl DeviceSummary {
    pub const WIRE_FIELDS: &'static [&'static str] = &["id", "project_id", "environment_id", "application_id", "name", "model", "status", "firmware_version", "sdk_version", "metadata", "created_at", "updated_at", "last_seen_at", "revoked_at"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("id".to_string(), JsonValue::String(self.id.clone()));
        map.insert("project_id".to_string(), JsonValue::String(self.project_id.clone()));
        map.insert("environment_id".to_string(), JsonValue::String(self.environment_id.clone()));
        map.insert("application_id".to_string(), JsonValue::String(self.application_id.clone()));
        map.insert("name".to_string(), JsonValue::String(self.name.clone()));
        map.insert("model".to_string(), JsonValue::String(self.model.clone()));
        map.insert("status".to_string(), JsonValue::String(self.status.clone()));
        map.insert("firmware_version".to_string(), JsonValue::String(self.firmware_version.clone()));
        map.insert("sdk_version".to_string(), JsonValue::String(self.sdk_version.clone()));
        map.insert("metadata".to_string(), encode_string_map(&self.metadata));
        map.insert("created_at".to_string(), JsonValue::String(self.created_at.clone()));
        map.insert("updated_at".to_string(), JsonValue::String(self.updated_at.clone()));
        if let Some(val) = &self.last_seen_at {
            map.insert("last_seen_at".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.revoked_at {
            map.insert("revoked_at".to_string(), JsonValue::String(val.clone()));
        }
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DeviceSummary")?;
        Ok(Self {
            id: decode_string_value(require_field(obj, "id", "DeviceSummary")?, "id")?,
            project_id: decode_string_value(require_field(obj, "project_id", "DeviceSummary")?, "project_id")?,
            environment_id: decode_string_value(require_field(obj, "environment_id", "DeviceSummary")?, "environment_id")?,
            application_id: decode_string_value(require_field(obj, "application_id", "DeviceSummary")?, "application_id")?,
            name: decode_string_value(require_field(obj, "name", "DeviceSummary")?, "name")?,
            model: decode_string_value(require_field(obj, "model", "DeviceSummary")?, "model")?,
            status: decode_string_value(require_field(obj, "status", "DeviceSummary")?, "status")?,
            firmware_version: decode_string_value(require_field(obj, "firmware_version", "DeviceSummary")?, "firmware_version")?,
            sdk_version: decode_string_value(require_field(obj, "sdk_version", "DeviceSummary")?, "sdk_version")?,
            metadata: decode_string_map_value(require_field(obj, "metadata", "DeviceSummary")?, "metadata")?,
            created_at: decode_string_value(require_field(obj, "created_at", "DeviceSummary")?, "created_at")?,
            updated_at: decode_string_value(require_field(obj, "updated_at", "DeviceSummary")?, "updated_at")?,
            last_seen_at: match optional_field(obj, "last_seen_at") {
                Some(raw) => Some(decode_string_value(raw, "last_seen_at")?),
                None => None,
            },
            revoked_at: match optional_field(obj, "revoked_at") {
                Some(raw) => Some(decode_string_value(raw, "revoked_at")?),
                None => None,
            },
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DevicePageEnvelope
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceListResponse {
    pub data: Vec<DeviceSummary>,
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

impl DeviceListResponse {
    pub const WIRE_FIELDS: &'static [&'static str] = &["data", "next_cursor", "has_more"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("data".to_string(), JsonValue::Array(self.data.iter().map(|item| item.to_json_value()).collect()));
        if let Some(val) = &self.next_cursor {
            map.insert("next_cursor".to_string(), JsonValue::String(val.clone()));
        }
        map.insert("has_more".to_string(), JsonValue::Bool(self.has_more));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DeviceListResponse")?;
        Ok(Self {
            data: decode_array_value(require_field(obj, "data", "DeviceListResponse")?, "data", |item| Ok(DeviceSummary::from_json_value(item)?))?,
            next_cursor: match optional_field(obj, "next_cursor") {
                Some(raw) => Some(decode_string_value(raw, "next_cursor")?),
                None => None,
            },
            has_more: decode_bool_value(require_field(obj, "has_more", "DeviceListResponse")?, "has_more")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: MyDeviceSummary
#[derive(Debug, Clone, PartialEq)]
pub struct MyDeviceSummary {
    pub device: DeviceSummary,
    pub organization_id: String,
    pub organization_name: String,
    pub project_name: String,
    pub environment_kind: String,
    pub is_personal_workspace: bool,
    pub hardware_board_family: Option<String>,
    pub hardware_short_id: Option<String>,
    pub paired_by_user_id: Option<String>,
    pub standing_delegation_active: Option<bool>,
}

impl MyDeviceSummary {
    pub const WIRE_FIELDS: &'static [&'static str] = &["device", "organization_id", "organization_name", "project_name", "environment_kind", "is_personal_workspace", "hardware_board_family", "hardware_short_id", "paired_by_user_id", "standing_delegation_active"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("device".to_string(), self.device.to_json_value());
        map.insert("organization_id".to_string(), JsonValue::String(self.organization_id.clone()));
        map.insert("organization_name".to_string(), JsonValue::String(self.organization_name.clone()));
        map.insert("project_name".to_string(), JsonValue::String(self.project_name.clone()));
        map.insert("environment_kind".to_string(), JsonValue::String(self.environment_kind.clone()));
        map.insert("is_personal_workspace".to_string(), JsonValue::Bool(self.is_personal_workspace));
        if let Some(val) = &self.hardware_board_family {
            map.insert("hardware_board_family".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.hardware_short_id {
            map.insert("hardware_short_id".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.paired_by_user_id {
            map.insert("paired_by_user_id".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.standing_delegation_active {
            map.insert("standing_delegation_active".to_string(), JsonValue::Bool(*val));
        }
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "MyDeviceSummary")?;
        Ok(Self {
            device: DeviceSummary::from_json_value(require_field(obj, "device", "MyDeviceSummary")?)?,
            organization_id: decode_string_value(require_field(obj, "organization_id", "MyDeviceSummary")?, "organization_id")?,
            organization_name: decode_string_value(require_field(obj, "organization_name", "MyDeviceSummary")?, "organization_name")?,
            project_name: decode_string_value(require_field(obj, "project_name", "MyDeviceSummary")?, "project_name")?,
            environment_kind: decode_string_value(require_field(obj, "environment_kind", "MyDeviceSummary")?, "environment_kind")?,
            is_personal_workspace: decode_bool_value(require_field(obj, "is_personal_workspace", "MyDeviceSummary")?, "is_personal_workspace")?,
            hardware_board_family: match optional_field(obj, "hardware_board_family") {
                Some(raw) => Some(decode_string_value(raw, "hardware_board_family")?),
                None => None,
            },
            hardware_short_id: match optional_field(obj, "hardware_short_id") {
                Some(raw) => Some(decode_string_value(raw, "hardware_short_id")?),
                None => None,
            },
            paired_by_user_id: match optional_field(obj, "paired_by_user_id") {
                Some(raw) => Some(decode_string_value(raw, "paired_by_user_id")?),
                None => None,
            },
            standing_delegation_active: match optional_field(obj, "standing_delegation_active") {
                Some(raw) => Some(decode_bool_value(raw, "standing_delegation_active")?),
                None => None,
            },
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: MyDeviceListEnvelope
#[derive(Debug, Clone, PartialEq)]
pub struct MyDeviceListResponse {
    pub data: Vec<MyDeviceSummary>,
}

impl MyDeviceListResponse {
    pub const WIRE_FIELDS: &'static [&'static str] = &["data"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("data".to_string(), JsonValue::Array(self.data.iter().map(|item| item.to_json_value()).collect()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "MyDeviceListResponse")?;
        Ok(Self {
            data: decode_array_value(require_field(obj, "data", "MyDeviceListResponse")?, "data", |item| Ok(MyDeviceSummary::from_json_value(item)?))?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: ExchangeDeviceProvisioningRequest
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceProvisioningExchangeRequest {
    pub provisioning_code: String,
}

impl DeviceProvisioningExchangeRequest {
    pub const WIRE_FIELDS: &'static [&'static str] = &["provisioning_code"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("provisioning_code".to_string(), JsonValue::String(self.provisioning_code.clone()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DeviceProvisioningExchangeRequest")?;
        Ok(Self {
            provisioning_code: decode_string_value(require_field(obj, "provisioning_code", "DeviceProvisioningExchangeRequest")?, "provisioning_code")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DeviceCredentialMetadata
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceCredentialMetadata {
    pub id: String,
    pub prefix: String,
    pub status: String,
    pub scopes: Vec<String>,
    pub created_at: String,
}

impl DeviceCredentialMetadata {
    pub const WIRE_FIELDS: &'static [&'static str] = &["id", "prefix", "status", "scopes", "created_at"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("id".to_string(), JsonValue::String(self.id.clone()));
        map.insert("prefix".to_string(), JsonValue::String(self.prefix.clone()));
        map.insert("status".to_string(), JsonValue::String(self.status.clone()));
        map.insert("scopes".to_string(), JsonValue::Array(self.scopes.iter().map(|item| JsonValue::String(item.clone())).collect()));
        map.insert("created_at".to_string(), JsonValue::String(self.created_at.clone()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DeviceCredentialMetadata")?;
        Ok(Self {
            id: decode_string_value(require_field(obj, "id", "DeviceCredentialMetadata")?, "id")?,
            prefix: decode_string_value(require_field(obj, "prefix", "DeviceCredentialMetadata")?, "prefix")?,
            status: decode_string_value(require_field(obj, "status", "DeviceCredentialMetadata")?, "status")?,
            scopes: decode_array_value(require_field(obj, "scopes", "DeviceCredentialMetadata")?, "scopes", |item| Ok(decode_string_value(item, "scopes[]")?))?,
            created_at: decode_string_value(require_field(obj, "created_at", "DeviceCredentialMetadata")?, "created_at")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DeviceCredentialResource
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceCredentialResource {
    pub device: DeviceSummary,
    pub credential: DeviceCredentialMetadata,
    pub device_secret: String,
}

impl DeviceCredentialResource {
    pub const WIRE_FIELDS: &'static [&'static str] = &["device", "credential", "device_secret"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("device".to_string(), self.device.to_json_value());
        map.insert("credential".to_string(), self.credential.to_json_value());
        map.insert("device_secret".to_string(), JsonValue::String(self.device_secret.clone()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DeviceCredentialResource")?;
        Ok(Self {
            device: DeviceSummary::from_json_value(require_field(obj, "device", "DeviceCredentialResource")?)?,
            credential: DeviceCredentialMetadata::from_json_value(require_field(obj, "credential", "DeviceCredentialResource")?)?,
            device_secret: decode_string_value(require_field(obj, "device_secret", "DeviceCredentialResource")?, "device_secret")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DeviceCredentialEnvelope
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceProvisioningExchangeResponse {
    pub data: DeviceCredentialResource,
}

impl DeviceProvisioningExchangeResponse {
    pub const WIRE_FIELDS: &'static [&'static str] = &["data"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("data".to_string(), self.data.to_json_value());
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DeviceProvisioningExchangeResponse")?;
        Ok(Self {
            data: DeviceCredentialResource::from_json_value(require_field(obj, "data", "DeviceProvisioningExchangeResponse")?)?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DeviceAccessTokenEnvelope.properties.data
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceAccessTokenResource {
    pub access_token: String,
    pub token_type: String,
    pub expires_at: String,
}

impl DeviceAccessTokenResource {
    pub const WIRE_FIELDS: &'static [&'static str] = &["access_token", "token_type", "expires_at"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("access_token".to_string(), JsonValue::String(self.access_token.clone()));
        map.insert("token_type".to_string(), JsonValue::String(self.token_type.clone()));
        map.insert("expires_at".to_string(), JsonValue::String(self.expires_at.clone()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DeviceAccessTokenResource")?;
        Ok(Self {
            access_token: decode_string_value(require_field(obj, "access_token", "DeviceAccessTokenResource")?, "access_token")?,
            token_type: decode_string_value(require_field(obj, "token_type", "DeviceAccessTokenResource")?, "token_type")?,
            expires_at: decode_string_value(require_field(obj, "expires_at", "DeviceAccessTokenResource")?, "expires_at")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DeviceAccessTokenEnvelope
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceAccessTokenResponse {
    pub data: DeviceAccessTokenResource,
}

impl DeviceAccessTokenResponse {
    pub const WIRE_FIELDS: &'static [&'static str] = &["data"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("data".to_string(), self.data.to_json_value());
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DeviceAccessTokenResponse")?;
        Ok(Self {
            data: DeviceAccessTokenResource::from_json_value(require_field(obj, "data", "DeviceAccessTokenResponse")?)?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: CreateDevicePairingSessionRequest
#[derive(Debug, Clone, PartialEq)]
pub struct DevicePairingStartRequest {
    pub hardware_id: String,
    pub board_family: String,
    pub model: String,
    pub gateway_host: Option<String>,
    pub firmware_version: Option<String>,
    pub hardware_variant: Option<String>,
    pub application_type: Option<String>,
}

impl DevicePairingStartRequest {
    pub const WIRE_FIELDS: &'static [&'static str] = &["hardware_id", "board_family", "model", "gateway_host", "firmware_version", "hardware_variant", "application_type"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("hardware_id".to_string(), JsonValue::String(self.hardware_id.clone()));
        map.insert("board_family".to_string(), JsonValue::String(self.board_family.clone()));
        map.insert("model".to_string(), JsonValue::String(self.model.clone()));
        if let Some(val) = &self.gateway_host {
            map.insert("gateway_host".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.firmware_version {
            map.insert("firmware_version".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.hardware_variant {
            map.insert("hardware_variant".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.application_type {
            map.insert("application_type".to_string(), JsonValue::String(val.clone()));
        }
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DevicePairingStartRequest")?;
        Ok(Self {
            hardware_id: decode_string_value(require_field(obj, "hardware_id", "DevicePairingStartRequest")?, "hardware_id")?,
            board_family: decode_string_value(require_field(obj, "board_family", "DevicePairingStartRequest")?, "board_family")?,
            model: decode_string_value(require_field(obj, "model", "DevicePairingStartRequest")?, "model")?,
            gateway_host: match optional_field(obj, "gateway_host") {
                Some(raw) => Some(decode_string_value(raw, "gateway_host")?),
                None => None,
            },
            firmware_version: match optional_field(obj, "firmware_version") {
                Some(raw) => Some(decode_string_value(raw, "firmware_version")?),
                None => None,
            },
            hardware_variant: match optional_field(obj, "hardware_variant") {
                Some(raw) => Some(decode_string_value(raw, "hardware_variant")?),
                None => None,
            },
            application_type: match optional_field(obj, "application_type") {
                Some(raw) => Some(decode_string_value(raw, "application_type")?),
                None => None,
            },
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DevicePairingSessionResource
#[derive(Debug, Clone, PartialEq)]
pub struct DevicePairingSessionResource {
    pub id: String,
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub hardware_short_id: String,
    pub expires_in: i32,
    pub interval: i32,
    pub expires_at: String,
}

impl DevicePairingSessionResource {
    pub const WIRE_FIELDS: &'static [&'static str] = &["id", "device_code", "user_code", "verification_uri", "verification_uri_complete", "hardware_short_id", "expires_in", "interval", "expires_at"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("id".to_string(), JsonValue::String(self.id.clone()));
        map.insert("device_code".to_string(), JsonValue::String(self.device_code.clone()));
        map.insert("user_code".to_string(), JsonValue::String(self.user_code.clone()));
        map.insert("verification_uri".to_string(), JsonValue::String(self.verification_uri.clone()));
        map.insert("verification_uri_complete".to_string(), JsonValue::String(self.verification_uri_complete.clone()));
        map.insert("hardware_short_id".to_string(), JsonValue::String(self.hardware_short_id.clone()));
        map.insert("expires_in".to_string(), JsonValue::Int(i64::from(self.expires_in)));
        map.insert("interval".to_string(), JsonValue::Int(i64::from(self.interval)));
        map.insert("expires_at".to_string(), JsonValue::String(self.expires_at.clone()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DevicePairingSessionResource")?;
        Ok(Self {
            id: decode_string_value(require_field(obj, "id", "DevicePairingSessionResource")?, "id")?,
            device_code: decode_string_value(require_field(obj, "device_code", "DevicePairingSessionResource")?, "device_code")?,
            user_code: decode_string_value(require_field(obj, "user_code", "DevicePairingSessionResource")?, "user_code")?,
            verification_uri: decode_string_value(require_field(obj, "verification_uri", "DevicePairingSessionResource")?, "verification_uri")?,
            verification_uri_complete: decode_string_value(require_field(obj, "verification_uri_complete", "DevicePairingSessionResource")?, "verification_uri_complete")?,
            hardware_short_id: decode_string_value(require_field(obj, "hardware_short_id", "DevicePairingSessionResource")?, "hardware_short_id")?,
            expires_in: decode_i32_value(require_field(obj, "expires_in", "DevicePairingSessionResource")?, "expires_in")?,
            interval: decode_i32_value(require_field(obj, "interval", "DevicePairingSessionResource")?, "interval")?,
            expires_at: decode_string_value(require_field(obj, "expires_at", "DevicePairingSessionResource")?, "expires_at")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DevicePairingSessionEnvelope
#[derive(Debug, Clone, PartialEq)]
pub struct DevicePairingStartResponse {
    pub data: DevicePairingSessionResource,
}

impl DevicePairingStartResponse {
    pub const WIRE_FIELDS: &'static [&'static str] = &["data"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("data".to_string(), self.data.to_json_value());
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DevicePairingStartResponse")?;
        Ok(Self {
            data: DevicePairingSessionResource::from_json_value(require_field(obj, "data", "DevicePairingStartResponse")?)?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: PollDevicePairingSessionRequest
#[derive(Debug, Clone, PartialEq)]
pub struct DevicePairingPollRequest {
    pub device_code: String,
}

impl DevicePairingPollRequest {
    pub const WIRE_FIELDS: &'static [&'static str] = &["device_code"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("device_code".to_string(), JsonValue::String(self.device_code.clone()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DevicePairingPollRequest")?;
        Ok(Self {
            device_code: decode_string_value(require_field(obj, "device_code", "DevicePairingPollRequest")?, "device_code")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DevicePairingPollResource
#[derive(Debug, Clone, PartialEq)]
pub struct DevicePairingPollResource {
    pub status: String,
    pub interval: i32,
    pub expires_at: String,
    pub device_id: Option<String>,
    pub device_secret: Option<String>,
    pub control_api_url: Option<String>,
    pub gateway_host: Option<String>,
    pub environment_id: Option<String>,
    pub project_id: Option<String>,
}

impl DevicePairingPollResource {
    pub const WIRE_FIELDS: &'static [&'static str] = &["status", "interval", "expires_at", "device_id", "device_secret", "control_api_url", "gateway_host", "environment_id", "project_id"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("status".to_string(), JsonValue::String(self.status.clone()));
        map.insert("interval".to_string(), JsonValue::Int(i64::from(self.interval)));
        map.insert("expires_at".to_string(), JsonValue::String(self.expires_at.clone()));
        if let Some(val) = &self.device_id {
            map.insert("device_id".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.device_secret {
            map.insert("device_secret".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.control_api_url {
            map.insert("control_api_url".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.gateway_host {
            map.insert("gateway_host".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.environment_id {
            map.insert("environment_id".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.project_id {
            map.insert("project_id".to_string(), JsonValue::String(val.clone()));
        }
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DevicePairingPollResource")?;
        Ok(Self {
            status: decode_string_value(require_field(obj, "status", "DevicePairingPollResource")?, "status")?,
            interval: decode_i32_value(require_field(obj, "interval", "DevicePairingPollResource")?, "interval")?,
            expires_at: decode_string_value(require_field(obj, "expires_at", "DevicePairingPollResource")?, "expires_at")?,
            device_id: match optional_field(obj, "device_id") {
                Some(raw) => Some(decode_string_value(raw, "device_id")?),
                None => None,
            },
            device_secret: match optional_field(obj, "device_secret") {
                Some(raw) => Some(decode_string_value(raw, "device_secret")?),
                None => None,
            },
            control_api_url: match optional_field(obj, "control_api_url") {
                Some(raw) => Some(decode_string_value(raw, "control_api_url")?),
                None => None,
            },
            gateway_host: match optional_field(obj, "gateway_host") {
                Some(raw) => Some(decode_string_value(raw, "gateway_host")?),
                None => None,
            },
            environment_id: match optional_field(obj, "environment_id") {
                Some(raw) => Some(decode_string_value(raw, "environment_id")?),
                None => None,
            },
            project_id: match optional_field(obj, "project_id") {
                Some(raw) => Some(decode_string_value(raw, "project_id")?),
                None => None,
            },
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DevicePairingPollEnvelope
#[derive(Debug, Clone, PartialEq)]
pub struct DevicePairingPollResponse {
    pub data: DevicePairingPollResource,
}

impl DevicePairingPollResponse {
    pub const WIRE_FIELDS: &'static [&'static str] = &["data"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("data".to_string(), self.data.to_json_value());
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DevicePairingPollResponse")?;
        Ok(Self {
            data: DevicePairingPollResource::from_json_value(require_field(obj, "data", "DevicePairingPollResponse")?)?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DevicePairingWorkspaceSummary
#[derive(Debug, Clone, PartialEq)]
pub struct DevicePairingWorkspaceSummary {
    pub organization_id: String,
    pub organization_name: String,
    pub is_personal: bool,
    pub project_id: String,
    pub project_name: String,
    pub environment_id: String,
    pub environment_kind: String,
}

impl DevicePairingWorkspaceSummary {
    pub const WIRE_FIELDS: &'static [&'static str] = &["organization_id", "organization_name", "is_personal", "project_id", "project_name", "environment_id", "environment_kind"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("organization_id".to_string(), JsonValue::String(self.organization_id.clone()));
        map.insert("organization_name".to_string(), JsonValue::String(self.organization_name.clone()));
        map.insert("is_personal".to_string(), JsonValue::Bool(self.is_personal));
        map.insert("project_id".to_string(), JsonValue::String(self.project_id.clone()));
        map.insert("project_name".to_string(), JsonValue::String(self.project_name.clone()));
        map.insert("environment_id".to_string(), JsonValue::String(self.environment_id.clone()));
        map.insert("environment_kind".to_string(), JsonValue::String(self.environment_kind.clone()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DevicePairingWorkspaceSummary")?;
        Ok(Self {
            organization_id: decode_string_value(require_field(obj, "organization_id", "DevicePairingWorkspaceSummary")?, "organization_id")?,
            organization_name: decode_string_value(require_field(obj, "organization_name", "DevicePairingWorkspaceSummary")?, "organization_name")?,
            is_personal: decode_bool_value(require_field(obj, "is_personal", "DevicePairingWorkspaceSummary")?, "is_personal")?,
            project_id: decode_string_value(require_field(obj, "project_id", "DevicePairingWorkspaceSummary")?, "project_id")?,
            project_name: decode_string_value(require_field(obj, "project_name", "DevicePairingWorkspaceSummary")?, "project_name")?,
            environment_id: decode_string_value(require_field(obj, "environment_id", "DevicePairingWorkspaceSummary")?, "environment_id")?,
            environment_kind: decode_string_value(require_field(obj, "environment_kind", "DevicePairingWorkspaceSummary")?, "environment_kind")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DevicePairingLookupResource
#[derive(Debug, Clone, PartialEq)]
pub struct DevicePairingLookupResource {
    pub session_id: String,
    pub status: String,
    pub application_type: Option<String>,
    pub board_family: String,
    pub hardware_short_id: String,
    pub model: String,
    pub firmware_version: Option<String>,
    pub hardware_variant: Option<String>,
    pub ownership_state: String,
    pub existing_device_id: Option<String>,
    pub existing_project_id: Option<String>,
    pub existing_environment_id: Option<String>,
    pub expires_at: String,
    pub workspaces: Vec<DevicePairingWorkspaceSummary>,
}

impl DevicePairingLookupResource {
    pub const WIRE_FIELDS: &'static [&'static str] = &["session_id", "status", "application_type", "board_family", "hardware_short_id", "model", "firmware_version", "hardware_variant", "ownership_state", "existing_device_id", "existing_project_id", "existing_environment_id", "expires_at", "workspaces"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("session_id".to_string(), JsonValue::String(self.session_id.clone()));
        map.insert("status".to_string(), JsonValue::String(self.status.clone()));
        if let Some(val) = &self.application_type {
            map.insert("application_type".to_string(), JsonValue::String(val.clone()));
        }
        map.insert("board_family".to_string(), JsonValue::String(self.board_family.clone()));
        map.insert("hardware_short_id".to_string(), JsonValue::String(self.hardware_short_id.clone()));
        map.insert("model".to_string(), JsonValue::String(self.model.clone()));
        if let Some(val) = &self.firmware_version {
            map.insert("firmware_version".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.hardware_variant {
            map.insert("hardware_variant".to_string(), JsonValue::String(val.clone()));
        }
        map.insert("ownership_state".to_string(), JsonValue::String(self.ownership_state.clone()));
        if let Some(val) = &self.existing_device_id {
            map.insert("existing_device_id".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.existing_project_id {
            map.insert("existing_project_id".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.existing_environment_id {
            map.insert("existing_environment_id".to_string(), JsonValue::String(val.clone()));
        }
        map.insert("expires_at".to_string(), JsonValue::String(self.expires_at.clone()));
        map.insert("workspaces".to_string(), JsonValue::Array(self.workspaces.iter().map(|item| item.to_json_value()).collect()));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DevicePairingLookupResource")?;
        Ok(Self {
            session_id: decode_string_value(require_field(obj, "session_id", "DevicePairingLookupResource")?, "session_id")?,
            status: decode_string_value(require_field(obj, "status", "DevicePairingLookupResource")?, "status")?,
            application_type: match optional_field(obj, "application_type") {
                Some(raw) => Some(decode_string_value(raw, "application_type")?),
                None => None,
            },
            board_family: decode_string_value(require_field(obj, "board_family", "DevicePairingLookupResource")?, "board_family")?,
            hardware_short_id: decode_string_value(require_field(obj, "hardware_short_id", "DevicePairingLookupResource")?, "hardware_short_id")?,
            model: decode_string_value(require_field(obj, "model", "DevicePairingLookupResource")?, "model")?,
            firmware_version: match optional_field(obj, "firmware_version") {
                Some(raw) => Some(decode_string_value(raw, "firmware_version")?),
                None => None,
            },
            hardware_variant: match optional_field(obj, "hardware_variant") {
                Some(raw) => Some(decode_string_value(raw, "hardware_variant")?),
                None => None,
            },
            ownership_state: decode_string_value(require_field(obj, "ownership_state", "DevicePairingLookupResource")?, "ownership_state")?,
            existing_device_id: match optional_field(obj, "existing_device_id") {
                Some(raw) => Some(decode_string_value(raw, "existing_device_id")?),
                None => None,
            },
            existing_project_id: match optional_field(obj, "existing_project_id") {
                Some(raw) => Some(decode_string_value(raw, "existing_project_id")?),
                None => None,
            },
            existing_environment_id: match optional_field(obj, "existing_environment_id") {
                Some(raw) => Some(decode_string_value(raw, "existing_environment_id")?),
                None => None,
            },
            expires_at: decode_string_value(require_field(obj, "expires_at", "DevicePairingLookupResource")?, "expires_at")?,
            workspaces: decode_array_value(require_field(obj, "workspaces", "DevicePairingLookupResource")?, "workspaces", |item| Ok(DevicePairingWorkspaceSummary::from_json_value(item)?))?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DevicePairingLookupEnvelope
#[derive(Debug, Clone, PartialEq)]
pub struct DevicePairingLookupResponse {
    pub data: DevicePairingLookupResource,
}

impl DevicePairingLookupResponse {
    pub const WIRE_FIELDS: &'static [&'static str] = &["data"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("data".to_string(), self.data.to_json_value());
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DevicePairingLookupResponse")?;
        Ok(Self {
            data: DevicePairingLookupResource::from_json_value(require_field(obj, "data", "DevicePairingLookupResponse")?)?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: ClaimDevicePairingSessionRequest
#[derive(Debug, Clone, PartialEq)]
pub struct DevicePairingConfirmRequest {
    pub user_code: String,
    pub workspace_mode: String,
    pub project_id: Option<String>,
    pub environment_id: Option<String>,
    pub device_name: Option<String>,
    pub transfer_confirmed: Option<bool>,
    pub copy_configuration: Option<bool>,
}

impl DevicePairingConfirmRequest {
    pub const WIRE_FIELDS: &'static [&'static str] = &["user_code", "workspace_mode", "project_id", "environment_id", "device_name", "transfer_confirmed", "copy_configuration"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("user_code".to_string(), JsonValue::String(self.user_code.clone()));
        map.insert("workspace_mode".to_string(), JsonValue::String(self.workspace_mode.clone()));
        if let Some(val) = &self.project_id {
            map.insert("project_id".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.environment_id {
            map.insert("environment_id".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.device_name {
            map.insert("device_name".to_string(), JsonValue::String(val.clone()));
        }
        if let Some(val) = &self.transfer_confirmed {
            map.insert("transfer_confirmed".to_string(), JsonValue::Bool(*val));
        }
        if let Some(val) = &self.copy_configuration {
            map.insert("copy_configuration".to_string(), JsonValue::Bool(*val));
        }
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DevicePairingConfirmRequest")?;
        Ok(Self {
            user_code: decode_string_value(require_field(obj, "user_code", "DevicePairingConfirmRequest")?, "user_code")?,
            workspace_mode: decode_string_value(require_field(obj, "workspace_mode", "DevicePairingConfirmRequest")?, "workspace_mode")?,
            project_id: match optional_field(obj, "project_id") {
                Some(raw) => Some(decode_string_value(raw, "project_id")?),
                None => None,
            },
            environment_id: match optional_field(obj, "environment_id") {
                Some(raw) => Some(decode_string_value(raw, "environment_id")?),
                None => None,
            },
            device_name: match optional_field(obj, "device_name") {
                Some(raw) => Some(decode_string_value(raw, "device_name")?),
                None => None,
            },
            transfer_confirmed: match optional_field(obj, "transfer_confirmed") {
                Some(raw) => Some(decode_bool_value(raw, "transfer_confirmed")?),
                None => None,
            },
            copy_configuration: match optional_field(obj, "copy_configuration") {
                Some(raw) => Some(decode_bool_value(raw, "copy_configuration")?),
                None => None,
            },
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DevicePairingClaimResource
#[derive(Debug, Clone, PartialEq)]
pub struct DevicePairingClaimResource {
    pub session_id: String,
    pub status: String,
    pub device: DeviceSummary,
    pub organization_id: String,
    pub project_id: String,
    pub environment_id: String,
    pub application_id: String,
    pub source_id: Option<String>,
    pub reused_existing_device: bool,
    pub standing_consent_required: bool,
}

impl DevicePairingClaimResource {
    pub const WIRE_FIELDS: &'static [&'static str] = &["session_id", "status", "device", "organization_id", "project_id", "environment_id", "application_id", "source_id", "reused_existing_device", "standing_consent_required"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("session_id".to_string(), JsonValue::String(self.session_id.clone()));
        map.insert("status".to_string(), JsonValue::String(self.status.clone()));
        map.insert("device".to_string(), self.device.to_json_value());
        map.insert("organization_id".to_string(), JsonValue::String(self.organization_id.clone()));
        map.insert("project_id".to_string(), JsonValue::String(self.project_id.clone()));
        map.insert("environment_id".to_string(), JsonValue::String(self.environment_id.clone()));
        map.insert("application_id".to_string(), JsonValue::String(self.application_id.clone()));
        if let Some(val) = &self.source_id {
            map.insert("source_id".to_string(), JsonValue::String(val.clone()));
        }
        map.insert("reused_existing_device".to_string(), JsonValue::Bool(self.reused_existing_device));
        map.insert("standing_consent_required".to_string(), JsonValue::Bool(self.standing_consent_required));
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DevicePairingClaimResource")?;
        Ok(Self {
            session_id: decode_string_value(require_field(obj, "session_id", "DevicePairingClaimResource")?, "session_id")?,
            status: decode_string_value(require_field(obj, "status", "DevicePairingClaimResource")?, "status")?,
            device: DeviceSummary::from_json_value(require_field(obj, "device", "DevicePairingClaimResource")?)?,
            organization_id: decode_string_value(require_field(obj, "organization_id", "DevicePairingClaimResource")?, "organization_id")?,
            project_id: decode_string_value(require_field(obj, "project_id", "DevicePairingClaimResource")?, "project_id")?,
            environment_id: decode_string_value(require_field(obj, "environment_id", "DevicePairingClaimResource")?, "environment_id")?,
            application_id: decode_string_value(require_field(obj, "application_id", "DevicePairingClaimResource")?, "application_id")?,
            source_id: match optional_field(obj, "source_id") {
                Some(raw) => Some(decode_string_value(raw, "source_id")?),
                None => None,
            },
            reused_existing_device: decode_bool_value(require_field(obj, "reused_existing_device", "DevicePairingClaimResource")?, "reused_existing_device")?,
            standing_consent_required: decode_bool_value(require_field(obj, "standing_consent_required", "DevicePairingClaimResource")?, "standing_consent_required")?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}

/// Source schema: DevicePairingClaimEnvelope
#[derive(Debug, Clone, PartialEq)]
pub struct DevicePairingConfirmResponse {
    pub data: DevicePairingClaimResource,
}

impl DevicePairingConfirmResponse {
    pub const WIRE_FIELDS: &'static [&'static str] = &["data"];

    pub fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("data".to_string(), self.data.to_json_value());
        JsonValue::Object(map)
    }

    pub fn from_json_value(value: &JsonValue) -> Result<Self, JsonError> {
        let obj = expect_object(value, "DevicePairingConfirmResponse")?;
        Ok(Self {
            data: DevicePairingClaimResource::from_json_value(require_field(obj, "data", "DevicePairingConfirmResponse")?)?,
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let parsed = JsonValue::parse(input)?;
        Self::from_json_value(&parsed)
    }
}
