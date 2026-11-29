//! Minimal JSON Schema validation for tool arguments.
//!
//! Covers exactly the subset the tool specs use: `type`, `properties`,
//! `required`, `additionalProperties`, `items`, `enum`. Unknown keywords are
//! ignored. This is deliberately small — the point is that a tool never sees
//! arguments its published schema forbids, not that we implement draft-2020.

#![forbid(unsafe_code)]

use serde_json::Value;

pub fn validate(value: &Value, schema: &Value) -> Result<(), String> {
    if let Some(allowed) = schema.get("enum").and_then(|v| v.as_array())
        && !allowed.contains(value)
    {
        return Err(format!("expected one of {allowed:?}"));
    }

    let kind = schema.get("type").and_then(|v| v.as_str());
    match kind {
        None => Ok(()),
        Some("object") => {
            let object = value
                .as_object()
                .ok_or_else(|| format!("expected object, got {}", type_name(value)))?;

            if let Some(required) = schema.get("required").and_then(|v| v.as_array()) {
                for key in required.iter().filter_map(|v| v.as_str()) {
                    if !object.contains_key(key) {
                        return Err(format!("missing required field '{key}'"));
                    }
                }
            }

            let required_keys: Vec<&str> = schema
                .get("required")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();

            let properties = schema.get("properties").and_then(|v| v.as_object());
            for (key, item) in object {
                let declared = properties.map(|p| p.contains_key(key)).unwrap_or(false);
                // OpenAI strict mode and many local models send explicit null
                // for a *declared* optional argument. Treat it as absent, but
                // do not let null smuggle an undeclared key past
                // `additionalProperties: false`.
                if item.is_null() && declared && !required_keys.contains(&key.as_str()) {
                    continue;
                }
                match properties.and_then(|p| p.get(key)) {
                    Some(sub) => {
                        validate(item, sub).map_err(|e| format!("{key}: {e}"))?;
                    }
                    None => match schema.get("additionalProperties") {
                        Some(Value::Bool(false)) => {
                            return Err(format!("unexpected field '{key}'"));
                        }
                        Some(sub) => validate(item, sub).map_err(|e| format!("{key}: {e}"))?,
                        None => {}
                    },
                }
            }
            Ok(())
        }
        Some("array") => {
            let array = value
                .as_array()
                .ok_or_else(|| format!("expected array, got {}", type_name(value)))?;
            if let Some(items) = schema.get("items") {
                for (index, item) in array.iter().enumerate() {
                    validate(item, items).map_err(|e| format!("[{index}]: {e}"))?;
                }
            }
            Ok(())
        }
        Some("string") => require(value.is_string(), "string", value),
        Some("boolean") => require(value.is_boolean(), "boolean", value),
        Some("integer") => require(
            value.is_i64()
                || value.is_u64()
                || value.as_f64().map(|f| f.fract() == 0.0).unwrap_or(false),
            "integer",
            value,
        ),
        Some("number") => require(value.is_number(), "number", value),
        Some("null") => require(value.is_null(), "null", value),
        Some(other) => Err(format!("unsupported schema type '{other}'")),
    }
}

fn require(ok: bool, expected: &str, value: &Value) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(format!("expected {expected}, got {}", type_name(value)))
    }
}

fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn schema() -> Value {
        json!({
            "type":"object",
            "properties":{
                "path":{"type":"string"},
                "limit":{"type":"integer"},
                "mode":{"type":"string","enum":["a","b"]}
            },
            "required":["path"],
            "additionalProperties":false
        })
    }

    #[test]
    fn accepts_a_conforming_object() {
        validate(&json!({"path":"x"}), &schema()).unwrap();
        validate(&json!({"path":"x","limit":3}), &schema()).unwrap();
        validate(&json!({"path":"x","mode":"b"}), &schema()).unwrap();
    }

    #[test]
    fn rejects_unexpected_fields() {
        let err = validate(&json!({"path":"x","command":"true"}), &schema()).unwrap_err();
        assert!(err.contains("unexpected field 'command'"), "{err}");
    }

    #[test]
    fn rejects_missing_required_and_wrong_types() {
        assert!(
            validate(&json!({}), &schema())
                .unwrap_err()
                .contains("missing required")
        );
        assert!(
            validate(&json!({"path":1}), &schema())
                .unwrap_err()
                .contains("path: expected string")
        );
        assert!(
            validate(&json!({"path":"x","limit":"many"}), &schema())
                .unwrap_err()
                .contains("integer")
        );
    }

    #[test]
    fn rejects_values_outside_enum() {
        assert!(validate(&json!({"path":"x","mode":"z"}), &schema()).is_err());
    }

    #[test]
    fn arrays_validate_items() {
        let schema = json!({"type":"array","items":{"type":"string"}});
        validate(&json!(["a", "b"]), &schema).unwrap();
        assert!(validate(&json!(["a", 1]), &schema).is_err());
    }
}
