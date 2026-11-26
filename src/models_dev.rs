//! Optional reference metadata for the authorized catalog. Never used for routing or authorization.
use crate::client::{Model, http_client, receive_json};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

const MODELS_DEV: &str = "https://models.dev/catalog.json?type=all";
const MAX_CATALOG_BYTES: usize = 16 * 1024 * 1024;

#[derive(Deserialize)]
pub(crate) struct ReferenceCatalog {
    models: BTreeMap<String, ReferenceModel>,
    providers: BTreeMap<String, Provider>,
}

#[derive(Deserialize)]
struct Provider {
    models: BTreeMap<String, ProviderModel>,
}

#[derive(Deserialize)]
struct ProviderModel {
    canonical_model_id: Option<String>,
}

#[derive(Deserialize)]
struct ReferenceModel {
    name: String,
    limit: Option<Limits>,
    modalities: Option<Modalities>,
    reasoning: Option<bool>,
    tool_call: Option<bool>,
}

#[derive(Deserialize)]
struct Limits {
    context: Option<u32>,
    input: Option<u32>,
    output: Option<u32>,
}

#[derive(Deserialize)]
struct Modalities {
    input: Vec<String>,
    output: Vec<String>,
}

#[derive(Default)]
struct Aliases<'a> {
    exact: BTreeMap<String, BTreeSet<&'a str>>,
    normalized: BTreeMap<String, BTreeSet<&'a str>>,
}

fn normalize(name: &str) -> String {
    let mut normalized = String::with_capacity(name.len());
    let mut previous_digit = None;
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() {
            let digit = byte.is_ascii_digit();
            if !normalized.is_empty() && previous_digit != Some(digit) {
                normalized.push('-');
            }
            normalized.push(byte.to_ascii_lowercase().into());
            previous_digit = Some(digit);
        } else {
            previous_digit = None;
        }
    }
    normalized
}

impl<'a> Aliases<'a> {
    fn add(&mut self, alias: &str, canonical: &'a str) {
        self.exact
            .entry(alias.into())
            .or_default()
            .insert(canonical);
        self.normalized
            .entry(normalize(alias))
            .or_default()
            .insert(canonical);
    }

    fn resolve(&self, name: &str) -> Option<(&'a str, &'static str)> {
        let unique = |ids: &BTreeSet<&'a str>| {
            if ids.len() == 1 {
                ids.first().copied()
            } else {
                None
            }
        };
        if let Some(ids) = self.exact.get(name) {
            return unique(ids).map(|id| (id, "exact"));
        }
        let normalized = normalize(name);
        if normalized.is_empty() {
            return None;
        }
        if let Some(ids) = self.normalized.get(&normalized) {
            return unique(ids).map(|id| (id, "normalized"));
        }
        // An upstream snapshot may append a date. Strip only this documented shape
        // and only when the remaining full identifier has a unique identity.
        let base = dated_snapshot_base(name)?;
        unique(self.normalized.get(&normalize(base))?).map(|id| (id, "fuzzy"))
    }
}

fn dated_snapshot_base(name: &str) -> Option<&str> {
    let (base, suffix) = name.rsplit_once('-')?;
    let (base, year, month, day) = if suffix.len() == 8 {
        (base, suffix.get(..4)?, suffix.get(4..6)?, suffix.get(6..)?)
    } else {
        let (base, month) = base.rsplit_once('-')?;
        let (base, year) = base.rsplit_once('-')?;
        (base, year, month, suffix)
    };
    (year.len() == 4
        && year.starts_with("20")
        && month.len() == 2
        && day.len() == 2
        && [year, month, day]
            .iter()
            .all(|part| part.bytes().all(|b| b.is_ascii_digit()))
        && (1..=12).contains(&month.parse::<u8>().ok()?)
        && (1..=31).contains(&day.parse::<u8>().ok()?))
    .then_some(base)
}

impl ReferenceCatalog {
    pub(crate) fn fetch() -> Option<Self> {
        let client = http_client(Duration::from_secs(6), Duration::from_secs(3)).ok()?;
        let response = receive_json(client.get(MODELS_DEV).send(), MAX_CATALOG_BYTES).ok()?;
        serde_json::from_value(response).ok()
    }

    fn aliases(&self) -> Aliases<'_> {
        let mut aliases = Aliases::default();
        for (id, model) in &self.models {
            aliases.add(id, id);
            if let Some((_, bare)) = id.split_once('/') {
                aliases.add(bare, id);
            }
            aliases.add(&model.name, id);
        }
        for (provider_id, provider) in &self.providers {
            for (alias, model) in &provider.models {
                let Some((canonical, _)) = model
                    .canonical_model_id
                    .as_ref()
                    .and_then(|id| self.models.get_key_value(id))
                else {
                    continue;
                };
                aliases.add(alias, canonical);
                aliases.add(&format!("{provider_id}/{alias}"), canonical);
            }
        }
        aliases
    }
}

pub(crate) fn enrich(models: &mut [Model], references: Option<&ReferenceCatalog>) {
    let aliases = references.map(ReferenceCatalog::aliases);
    for model in models {
        let reference = references
            .zip(aliases.as_ref())
            .and_then(|(catalog, aliases)| {
                // A full canonical ID takes precedence over aliases for another model.
                let resolved = catalog
                    .models
                    .get_key_value(&model.upstream_model)
                    .map(|(id, _)| (id.as_str(), "exact"))
                    .or_else(|| aliases.resolve(&model.upstream_model));
                let (id, class) = resolved?;
                Some((id, class, &catalog.models[id]))
            });
        if model.metadata.is_none() && reference.is_none() {
            continue;
        }
        let metadata = model.metadata.get_or_insert_with(Map::new);
        if let Some((id, class, reference)) = reference {
            metadata.insert("models_dev_id".into(), id.into());
            metadata.insert("models_dev_match".into(), class.into());
            if let Some(limits) = &reference.limit {
                fallback(metadata, "context_window", positive(limits.context));
                fallback(metadata, "max_input_tokens", positive(limits.input));
                fallback(metadata, "max_output_tokens", positive(limits.output));
            }
            if let Some(modalities) = &reference.modalities {
                fallback(metadata, "input_modalities", Some(modalities.input.clone()));
                fallback(
                    metadata,
                    "output_modalities",
                    Some(modalities.output.clone()),
                );
            }
            fallback(metadata, "reasoning", reference.reasoning);
            fallback(metadata, "tool_call", reference.tool_call);
        }
        if let Some(maximum) =
            number(metadata, "context_window").or_else(|| number(metadata, "max_input_tokens"))
        {
            let mut default = (maximum / 2).max(1);
            if let Some(input) = number(metadata, "max_input_tokens") {
                default = default.min(input);
            }
            metadata.insert("max_context_window".into(), maximum.into());
            metadata.insert("context_window".into(), default.into());
        }
    }
}

fn positive(value: Option<u32>) -> Option<u32> {
    value.filter(|value| *value > 0)
}

fn number(metadata: &Map<String, Value>, key: &str) -> Option<u32> {
    positive(
        metadata
            .get(key)?
            .as_u64()
            .and_then(|number| number.try_into().ok()),
    )
}

fn fallback(metadata: &mut Map<String, Value>, key: &str, value: Option<impl Into<Value>>) {
    if let Some(value) = value
        && metadata.get(key).is_none_or(Value::is_null)
    {
        metadata.insert(key.into(), value.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn reference() -> ReferenceCatalog {
        serde_json::from_value(json!({
            "models": {
                "lab/engine-v3": {
                    "name": "Engine V3",
                    "limit": {"context": 105001, "input": 97000, "output": 10000},
                    "reasoning": true,
                    "tool_call": true,
                    "modalities": {"input": ["text", "image"], "output": ["text"]},
                },
                "lab/engine-v3-20260701": {
                    "name": "Engine V3 Snapshot",
                    "limit": {"context": 2048},
                },
                "peer/other": {"name": "Other"},
            },
            "providers": {
                "provider": {"models": {
                    "runner": {"canonical_model_id": "lab/engine-v3"},
                    "engine-v3": {"canonical_model_id": "peer/other"},
                    "unlinked": {},
                }},
            },
        }))
        .unwrap()
    }

    fn model(id: &str, metadata: Value) -> Model {
        serde_json::from_value(json!({
            "id": "authorized-id",
            "group_id": "authorized-group",
            "upstream_model": id,
            "apis": ["openai-completions"],
            "metadata": metadata,
        }))
        .unwrap()
    }

    #[test]
    fn exact_matches_before_fuzzy_and_ambiguous_aliases_are_unresolved() {
        let mut models = [
            model("lab/engine-v3-20260701", Value::Null),
            model("provider/runner", Value::Null),
            model("lab/Engine_v3-2026-07-02", Value::Null),
            model("engine-v3", Value::Null),
            model("engine-v3-20260702", Value::Null),
            model("engine-v4", Value::Null),
        ];
        enrich(&mut models, Some(&reference()));
        let get = |index: usize, field: &str| &models[index].metadata.as_ref().unwrap()[field];
        assert_eq!(get(0, "max_context_window"), 2048);
        assert_eq!(get(0, "models_dev_match"), "exact");
        assert_eq!(get(1, "models_dev_id"), "lab/engine-v3");
        assert_eq!(get(1, "context_window"), 52500);
        assert_eq!(get(2, "models_dev_match"), "fuzzy");
        assert_eq!(get(2, "input_modalities"), &json!(["text", "image"]));
        assert!(models[3..].iter().all(|model| model.metadata.is_none()));
        assert_eq!(models[2].upstream_model, "lab/Engine_v3-2026-07-02");
        let result = serde_json::to_value(&models[2]).unwrap();
        assert_eq!(result["id"], "authorized-id");
        assert_eq!(result["group_id"], "authorized-group");
    }

    #[test]
    fn authoritative_gateway_metadata_is_preserved_along_with_full_context() {
        let mut models = [model(
            "lab/engine-v3",
            json!({
                "context_window": 320001,
                "max_input_tokens": 140000,
                "gateway_max_output_tokens": 4096,
                "reasoning": false,
                "unrecognized_server_metadata": "preserved",
            }),
        )];
        enrich(&mut models, Some(&reference()));
        let metadata = models[0].metadata.as_ref().unwrap();
        assert_eq!(metadata["context_window"], 140000);
        assert_eq!(metadata["max_context_window"], 320001);
        assert_eq!(metadata["max_output_tokens"], 10000);
        assert_eq!(metadata["gateway_max_output_tokens"], 4096);
        assert_eq!(metadata["reasoning"], false);
        assert_eq!(metadata["unrecognized_server_metadata"], "preserved");
    }
}
