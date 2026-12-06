//! JSON Merge Patch (RFC 7396). Kept free of HTTP so the RESTCONF facade
//! (#1176) can reuse it.

use serde_json::{Map, Value};

/// `target` with `patch` applied: an object patch merges key by key (`null`
/// deletes the key), anything else (arrays included) replaces `target`.
pub fn apply(target: Value, patch: Value) -> Value {
    let Value::Object(patch) = patch else {
        return patch;
    };
    let mut target = match target {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    for (k, v) in patch {
        if v.is_null() {
            target.remove(&k);
        } else {
            let old = target.remove(&k).unwrap_or(Value::Null);
            target.insert(k, apply(old, v));
        }
    }
    Value::Object(target)
}

/// RESTCONF PATCH of `application/yang-data+json` (RFC 8040 §4.6.1, #1832):
/// objects merge member by member; an array of objects merges by element key
/// (same key merges, a new key appends, absent keys stay); a scalar array
/// (leaf-list) gains the values it lacks and loses none. `null` is no YANG
/// value (RFC 7951): it is an error.
pub fn yang_merge(target: Value, patch: Value) -> Result<Value, String> {
    match (target, patch) {
        (_, Value::Null) => Err("null is not a YANG value (RFC 7951); use DELETE".to_string()),
        (Value::Null, p @ Value::Object(_)) => yang_merge(Value::Object(Map::new()), p),
        (Value::Object(mut t), Value::Object(p)) => {
            for (k, v) in p {
                let old = t.remove(&k).unwrap_or(Value::Null);
                t.insert(k, yang_merge(old, v)?);
            }
            Ok(Value::Object(t))
        }
        (Value::Array(mut t), Value::Array(p)) => {
            for item in p {
                let key = item.as_object().and_then(|o| {
                    let k = nos_proto::config_path::key_field(o.keys().map(String::as_str))?;
                    Some((k.to_string(), o[k].clone()))
                });
                let at = key
                    .as_ref()
                    .and_then(|(k, kv)| t.iter().position(|e| e.get(k).is_some_and(|v| v == kv)));
                if let Some(i) = at {
                    let old = std::mem::take(&mut t[i]);
                    t[i] = yang_merge(old, item)?;
                } else if key.is_some() || !t.contains(&item) {
                    // A new key appends; a leaf-list value is added only if absent.
                    t.push(yang_merge(Value::Null, item)?);
                }
            }
            Ok(Value::Array(t))
        }
        (_, p) => no_null(p),
    }
}

/// `p` unless it is, or holds in an array, a `null`.
fn no_null(p: Value) -> Result<Value, String> {
    let bad = p.is_null() || p.as_array().is_some_and(|a| a.iter().any(Value::is_null));
    if bad {
        Err("null is not a YANG value (RFC 7951); use DELETE".to_string())
    } else {
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// RFC 7396 Appendix A.
    #[test]
    fn rfc7396_appendix_a() {
        let cases = [
            (json!({"a":"b"}), json!({"a":"c"}), json!({"a":"c"})),
            (json!({"a":"b"}), json!({"b":"c"}), json!({"a":"b","b":"c"})),
            (json!({"a":"b"}), json!({"a":null}), json!({})),
            (
                json!({"a":"b","b":"c"}),
                json!({"a":null}),
                json!({"b":"c"}),
            ),
            (json!({"a":["b"]}), json!({"a":"c"}), json!({"a":"c"})),
            (json!({"a":"c"}), json!({"a":["b"]}), json!({"a":["b"]})),
            (
                json!({"a":{"b":"c"}}),
                json!({"a":{"b":"d","c":null}}),
                json!({"a":{"b":"d"}}),
            ),
            (json!({"a":[{"b":"c"}]}), json!({"a":[1]}), json!({"a":[1]})),
            (json!(["a", "b"]), json!(["c", "d"]), json!(["c", "d"])),
            (json!({"a":"b"}), json!(["c"]), json!(["c"])),
            (json!({"a":"foo"}), json!(null), json!(null)),
            (json!({"a":"foo"}), json!("bar"), json!("bar")),
            (json!({"e":null}), json!({"a":1}), json!({"e":null,"a":1})),
            (json!([1, 2]), json!({"a":"b","c":null}), json!({"a":"b"})),
            (
                json!({}),
                json!({"a":{"bb":{"ccc":null}}}),
                json!({"a":{"bb":{}}}),
            ),
        ];
        for (target, patch, want) in cases {
            assert_eq!(
                apply(target.clone(), patch.clone()),
                want,
                "{target} <- {patch}"
            );
        }
    }

    #[test]
    fn yang_merge_by_key_and_leaf_list_union() {
        let t = json!({"peers": [{"name": "a", "asn": 1}, {"name": "b", "asn": 2}], "tags": ["x"]});
        let p = json!({"peers": [{"name": "a", "asn": 9}, {"name": "c", "asn": 3}], "tags": ["y", "x"]});
        let r = yang_merge(t, p).unwrap();
        assert_eq!(
            r,
            json!({"peers": [{"name": "a", "asn": 9}, {"name": "b", "asn": 2}, {"name": "c", "asn": 3}], "tags": ["x", "y"]})
        );
        assert!(yang_merge(json!({"a": 1}), json!({"a": null})).is_err());
    }
}
