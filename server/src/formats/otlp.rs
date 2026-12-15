//! The `Otlp` format: each event becomes one OTLP log record, encoded as
//! OTLP/JSON (the JSON mapping of the OTLP protobuf messages). The `Otlp`
//! output driver wraps the records of a batch into an export request.
//!
//! The record keeps the raw event XML as its body, so nothing is lost, and
//! lifts a few `System` fields into the record's own fields and attributes so
//! that receivers can filter and route without parsing the XML.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use log::warn;
use serde::{Deserialize, Serialize};

use crate::{
    event::{EventData, EventMetadata},
    output::OutputFormat,
};

const ATTRIBUTE_CHANNEL: &str = "winlog.channel";
const ATTRIBUTE_PROVIDER_NAME: &str = "winlog.provider_name";
const ATTRIBUTE_EVENT_ID: &str = "winlog.event_id";
const ATTRIBUTE_RECORD_ID: &str = "winlog.record_id";
const ATTRIBUTE_COMPUTER_NAME: &str = "winlog.computer_name";
const ATTRIBUTE_LEVEL: &str = "winlog.level";

/// An OTLP `AnyValue`. OTLP/JSON encodes 64-bit integers as strings.
#[derive(Debug, Serialize)]
pub enum AnyValue<'a> {
    #[serde(rename = "stringValue")]
    String(&'a str),
    #[serde(rename = "intValue")]
    Int(String),
}

#[derive(Debug, Serialize)]
pub struct KeyValue<'a> {
    pub key: &'a str,
    pub value: AnyValue<'a>,
}

impl<'a> KeyValue<'a> {
    pub fn string(key: &'a str, value: &'a str) -> Self {
        Self {
            key,
            value: AnyValue::String(value),
        }
    }

    pub fn int(key: &'a str, value: impl Into<i128>) -> Self {
        Self {
            key,
            value: AnyValue::Int(value.into().to_string()),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct LogRecord<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    time_unix_nano: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observed_time_unix_nano: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    severity_number: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    severity_text: Option<&'static str>,
    body: AnyValue<'a>,
    attributes: Vec<KeyValue<'a>>,
}

/// Maps a Windows event level to an OTLP severity number and text.
///
/// Level 0 ("LogAlways"), which audit events such as those of the Security
/// channel carry, says nothing about severity, so it maps to none; the level
/// itself is kept in `winlog.level`.
fn severity(level: u8) -> Option<(u8, &'static str)> {
    match level {
        4 => Some((9, "Information")),
        1 => Some((21, "Critical")),
        2 => Some((17, "Error")),
        3 => Some((13, "Warning")),
        5 => Some((5, "Verbose")),
        _ => None,
    }
}

fn unix_nanos(time: DateTime<Utc>) -> Option<String> {
    time.timestamp_nanos_opt().map(|nanos| nanos.to_string())
}

/// Parses `System/TimeCreated/@SystemTime`, e.g. "2022-12-14T16:06:51.0643605Z".
fn time_created_unix_nanos(system_time: &str) -> Option<String> {
    DateTime::parse_from_rfc3339(system_time)
        .ok()
        .and_then(|time| unix_nanos(time.with_timezone(&Utc)))
}

#[derive(Deserialize)]
struct RecordAttributes {
    #[serde(default)]
    attributes: Vec<RecordAttribute>,
}

#[derive(Deserialize)]
struct RecordAttribute {
    key: String,
    value: RecordValue,
}

#[derive(Deserialize)]
struct RecordValue {
    #[serde(rename = "stringValue")]
    string_value: Option<String>,
}

/// The `Computer` a record of this format names, read back for the driver,
/// which receives records already formatted.
pub fn record_computer(record: &str) -> Option<String> {
    let record: RecordAttributes = serde_json::from_str(record).ok()?;
    record
        .attributes
        .into_iter()
        .find(|attribute| attribute.key == ATTRIBUTE_COMPUTER_NAME)
        .and_then(|attribute| attribute.value.string_value)
}

pub struct OtlpFormat;

impl OutputFormat for OtlpFormat {
    fn format(&self, metadata: &EventMetadata, data: &EventData) -> Option<Arc<String>> {
        let raw = data.raw();
        let mut record = LogRecord {
            time_unix_nano: None,
            observed_time_unix_nano: unix_nanos(metadata.time_received()),
            severity_number: None,
            severity_text: None,
            body: AnyValue::String(raw.as_str()),
            attributes: Vec::new(),
        };

        // A record is still sent when the event could not be parsed: its body
        // carries the raw event.
        if let Some(system) = data.event().and_then(|event| event.system.as_ref()) {
            record.time_unix_nano = system
                .time_created
                .as_deref()
                .and_then(time_created_unix_nanos);
            if let Some(level) = system.level {
                if let Some((number, text)) = severity(level) {
                    record.severity_number = Some(number);
                    record.severity_text = Some(text);
                }
            }
            if let Some(channel) = &system.channel {
                record
                    .attributes
                    .push(KeyValue::string(ATTRIBUTE_CHANNEL, channel));
            }
            if let Some(provider_name) = &system.provider.name {
                record
                    .attributes
                    .push(KeyValue::string(ATTRIBUTE_PROVIDER_NAME, provider_name));
            }
            record
                .attributes
                .push(KeyValue::int(ATTRIBUTE_EVENT_ID, system.event_id));
            if let Some(record_id) = system.event_record_id {
                record
                    .attributes
                    .push(KeyValue::int(ATTRIBUTE_RECORD_ID, record_id));
            }
            record
                .attributes
                .push(KeyValue::string(ATTRIBUTE_COMPUTER_NAME, &system.computer));
            if let Some(level) = system.level {
                record
                    .attributes
                    .push(KeyValue::int(ATTRIBUTE_LEVEL, level));
            }
        }

        match serde_json::to_string(&record) {
            Ok(json) => Some(Arc::new(json)),
            Err(e) => {
                warn!("Failed to serialize event as an OTLP log record: {:?}", e);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, str::FromStr, sync::Arc};

    use chrono::Utc;
    use common::{
        settings,
        subscription::{SubscriptionData, SubscriptionUuid},
    };
    use serde_json::{json, Value};
    use uuid::Uuid;

    use super::{record_computer, OtlpFormat};
    use crate::{
        event::{EventData, EventMetadata},
        output::{OutputDriversContext, OutputFormat},
        subscription::Subscription,
    };

    const EVENT_4688: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>4688</EventID><Version>2</Version><Level>0</Level><Task>13312</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime='2022-12-14T16:06:51.0643605Z'/><EventRecordID>114689</EventRecordID><Correlation/><Execution ProcessID='4' ThreadID='196'/><Channel>Security</Channel><Computer>win10.windomain.local</Computer><Security/></System><EventData><Data Name='SubjectUserSid'>S-1-5-18</Data><Data Name='NewProcessName'>C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe</Data></EventData></Event>"#;

    const EVENT_WARNING: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Time-Service'/><EventID>129</EventID><Level>3</Level><TimeCreated SystemTime='2023-01-02T03:04:05Z'/><Channel>System</Channel><Computer>dc.windomain.local</Computer></System></Event>"#;

    const NOT_AN_EVENT: &str = "<Event";

    fn metadata() -> EventMetadata {
        let mut output_context = OutputDriversContext::new(&settings::Outputs::default());
        let mut subscription_data = SubscriptionData::new("Test", "");
        subscription_data.set_uuid(SubscriptionUuid(
            Uuid::from_str("8B18D83D-2964-4F35-AC3B-6F4E6FFA727B").unwrap(),
        ));
        let subscription = Subscription::from_data(subscription_data, &mut output_context).unwrap();
        let mut metadata = EventMetadata::new(
            &SocketAddr::from_str("192.168.58.100:5985").unwrap(),
            "WIN10$@WINDOMAIN.LOCAL",
            None,
            &subscription,
            "188BB736-9441-5C66-188B-B73694415C66".to_string(),
            None,
        );
        metadata.set_time_received(
            chrono::DateTime::parse_from_rfc3339("2022-12-14T17:07:03.331+01:00")
                .unwrap()
                .with_timezone(&Utc),
        );
        metadata
    }

    fn format(raw: &str) -> Value {
        let event_data = EventData::new(Arc::new(raw.to_string()), true);
        let formatted = OtlpFormat.format(&metadata(), &event_data).unwrap();
        serde_json::from_str(&formatted).unwrap()
    }

    #[test]
    fn test_otlp_format() {
        let cases = [
            (
                EVENT_4688,
                json!({
                    "timeUnixNano": "1671034011064360500",
                    "observedTimeUnixNano": "1671034023331000000",
                    "body": { "stringValue": EVENT_4688 },
                    "attributes": [
                        { "key": "winlog.channel", "value": { "stringValue": "Security" } },
                        { "key": "winlog.provider_name", "value": { "stringValue": "Microsoft-Windows-Security-Auditing" } },
                        { "key": "winlog.event_id", "value": { "intValue": "4688" } },
                        { "key": "winlog.record_id", "value": { "intValue": "114689" } },
                        { "key": "winlog.computer_name", "value": { "stringValue": "win10.windomain.local" } },
                        { "key": "winlog.level", "value": { "intValue": "0" } },
                    ],
                }),
            ),
            (
                EVENT_WARNING,
                json!({
                    "timeUnixNano": "1672628645000000000",
                    "observedTimeUnixNano": "1671034023331000000",
                    "severityNumber": 13,
                    "severityText": "Warning",
                    "body": { "stringValue": EVENT_WARNING },
                    "attributes": [
                        { "key": "winlog.channel", "value": { "stringValue": "System" } },
                        { "key": "winlog.provider_name", "value": { "stringValue": "Microsoft-Windows-Time-Service" } },
                        { "key": "winlog.event_id", "value": { "intValue": "129" } },
                        { "key": "winlog.computer_name", "value": { "stringValue": "dc.windomain.local" } },
                        { "key": "winlog.level", "value": { "intValue": "3" } },
                    ],
                }),
            ),
            (
                NOT_AN_EVENT,
                json!({
                    "observedTimeUnixNano": "1671034023331000000",
                    "body": { "stringValue": NOT_AN_EVENT },
                    "attributes": [],
                }),
            ),
        ];
        for (raw, expected) in cases {
            assert_eq!(format(raw), expected, "event: {}", raw);
        }
    }

    #[test]
    fn test_record_computer() {
        let event_data = EventData::new(Arc::new(EVENT_4688.to_string()), true);
        let record = OtlpFormat.format(&metadata(), &event_data).unwrap();
        assert_eq!(
            record_computer(&record).as_deref(),
            Some("win10.windomain.local")
        );
        let event_data = EventData::new(Arc::new(NOT_AN_EVENT.to_string()), true);
        let record = OtlpFormat.format(&metadata(), &event_data).unwrap();
        assert_eq!(record_computer(&record), None);
    }
}
