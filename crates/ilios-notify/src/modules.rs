//! Module manifests for the server's module registry.

use ilios_core::{ModuleKind, ModuleManifest};
use serde_json::json;

use crate::config::channel_kinds;

/// One manifest per channel kind: `notify.telegram`, `notify.discord`, …
///
/// `config_schema` is the channel configuration schema (channels are
/// configured per instance under `/notifications/channels`; module
/// `settings` are empty).
pub fn notify_modules() -> Vec<ModuleManifest> {
    channel_kinds()
        .into_iter()
        .map(|k| {
            let mut m = ModuleManifest::new(
                format!("notify.{}", k.kind),
                format!("{} notifications", k.label),
                env!("CARGO_PKG_VERSION"),
                ModuleKind::Integration,
                k.description.clone(),
            );
            m.config_schema = json!({ "type": "object", "properties": {}, "additionalProperties": false });
            m.enabled_by_default = true;
            m.capabilities = vec!["notify.send".into(), "notify.test".into()];
            m.permissions = vec!["net:outbound".into()];
            m.docs = format!(
                "{}\n\nChannels of kind `{}` are created under Settings → Notifications. \
                 Channel configuration schema: `GET /notifications/channel-kinds`. Secrets are stored encrypted \
                 and are never returned by the API.",
                k.description, k.kind
            );
            m
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifests_are_valid() {
        let ms = notify_modules();
        assert_eq!(ms.len(), 8);
        for m in &ms {
            m.validate().unwrap();
            assert!(m.id.starts_with("notify."));
        }
        assert!(ms.iter().any(|m| m.id == "notify.smtp"));
    }
}
