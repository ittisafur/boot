//! The `/sync/status` contract, mirroring `packages/api-types/src/index.ts` (`SyncReport`, `SyncSetStatus`,
//! `RemoteStatus`): nullable fields serialize as null, optional fields are omitted when absent. Maps keep their order.
use serde::de::{MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncReport {
    pub host: String,
    /// ISO-8601 time the client built the report.
    pub at: String,
    pub last_push_ts: Option<u64>,
    pub sets: OrderedMap<SyncSetStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unpushed_repos: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<RemoteStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncSetStatus {
    pub last_run_ts: Option<u64>,
    pub last_rc: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshots: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemoteStatus {
    pub stored_bytes: u64,
    pub budget_bytes: u64,
    pub measured_ts: u64,
}

/// A JSON object whose keys keep their insertion order (serde_json's own map sorts them).
#[derive(Debug, Clone, PartialEq)]
pub struct OrderedMap<V>(pub Vec<(String, V)>);

impl<V> Default for OrderedMap<V> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<V> OrderedMap<V> {
    pub fn get(&self, k: &str) -> Option<&V> {
        self.0.iter().find(|(ek, _)| ek == k).map(|(_, v)| v)
    }
    pub fn get_mut(&mut self, k: &str) -> Option<&mut V> {
        self.0.iter_mut().find(|(ek, _)| ek == k).map(|(_, v)| v)
    }
    /// Replaces in place (keeping the position) or appends.
    pub fn insert(&mut self, k: &str, v: V) {
        match self.get_mut(k) {
            Some(slot) => *slot = v,
            None => self.0.push((k.to_string(), v)),
        }
    }
    pub fn remove(&mut self, k: &str) -> Option<V> {
        let i = self.0.iter().position(|(ek, _)| ek == k)?;
        Some(self.0.remove(i).1)
    }
}

impl<V: Serialize> Serialize for OrderedMap<V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(self.0.len()))?;
        for (k, v) in &self.0 {
            m.serialize_entry(k, v)?;
        }
        m.end()
    }
}

impl<'de, V: Deserialize<'de>> Deserialize<'de> for OrderedMap<V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V_<V>(std::marker::PhantomData<V>);
        impl<'de, V: Deserialize<'de>> Visitor<'de> for V_<V> {
            type Value = OrderedMap<V>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
                let mut out: OrderedMap<V> = OrderedMap::default();
                while let Some((k, v)) = a.next_entry::<String, V>()? {
                    out.insert(&k, v); // a repeated key keeps its first position, last value (like JSON.parse)
                }
                Ok(out)
            }
        }
        d.deserialize_map(V_(std::marker::PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nullable_vs_optional() {
        let r = SyncReport {
            host: "h".into(),
            at: "2026-01-01T00:00:00Z".into(),
            last_push_ts: None,
            sets: OrderedMap(vec![(
                "works".into(),
                SyncSetStatus { last_run_ts: None, last_rc: Some(0), snapshots: None, size_bytes: Some(5) },
            )]),
            unpushed_repos: None,
            remote: None,
            client: Some("bak/3".into()),
        };
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"host":"h","at":"2026-01-01T00:00:00Z","lastPushTs":null,"sets":{"works":{"lastRunTs":null,"lastRc":0,"sizeBytes":5}},"client":"bak/3"}"#
        );
    }

    #[test]
    fn ordered_map_keeps_order() {
        let m: OrderedMap<u32> = serde_json::from_str(r#"{"b":1,"a":2,"c":3}"#).unwrap();
        assert_eq!(serde_json::to_string(&m).unwrap(), r#"{"b":1,"a":2,"c":3}"#);
    }

    #[test]
    fn contract_fixture_round_trips() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../../packages/api-types/fixtures/sync-report.json");
        let raw = std::fs::read_to_string(path).expect("packages/api-types/fixtures/sync-report.json");
        let want: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let r: SyncReport = serde_json::from_str(&raw).expect("fixture parses as SyncReport");
        assert_eq!(serde_json::to_value(&r).unwrap(), want);
        assert_eq!(r.sets.0.len(), crate::config::ALL_TAGS.len());
        for (i, t) in crate::config::ALL_TAGS.iter().enumerate() {
            assert_eq!(&r.sets.0[i].0, t, "fixture sets in push order");
        }
        assert!(r.remote.is_some() && r.unpushed_repos.as_ref().is_some_and(|u| !u.is_empty()));
    }
}
