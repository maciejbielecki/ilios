//! # ilios-notify
//!
//! Notification delivery for ILIOS (pipeline step 7 in
//! `docs/architecture/ARCHITECTURE.md`): policy matching, flood protection
//! (deduplication + throttling with digests) and delivery through eight
//! providers — Telegram, Discord, Slack, Matrix, SMTP e-mail, Gotify, ntfy
//! and generic webhooks.
//!
//! ## Pieces
//!
//! * [`Notification`] — provider-agnostic message; [`Channel`] — a configured
//!   destination; [`build_channel`] — construct one from its stored JSON config.
//! * [`channel_kinds`], [`validate_config`], [`mask_secrets`],
//!   [`merge_secrets`] — the configuration contract for the server and UI.
//! * [`Throttle`], [`Deduper`] — pure flood-protection state machines.
//! * [`Policy`], [`Dispatcher`] — routing; returns [`DeliveryRecord`]s that
//!   the server persists in `notification_deliveries`.
//! * [`notify_modules`] — module manifests (`notify.telegram`, …).
//!
//! ## Security
//!
//! * TLS is rustls with the **ring** provider only ([`ensure_crypto_provider`]).
//! * Secrets (tokens, passwords, secret webhook URLs, header values) are
//!   redacted from every error, receipt and log line.
//! * All notification text is treated as untrusted and escaped per medium;
//!   Discord mentions are disabled; e-mail headers are encoded, never raw.
//! * HTTP redirects are never followed. Destinations in private address
//!   space are allowed by default (see [`AddressPolicy`]).

pub mod config;
pub mod download;
pub mod error;
pub mod format;
pub mod http;
pub mod model;
pub mod modules;
pub mod policy;
pub mod providers;
pub mod throttle;

pub use config::{ChannelKind, KINDS, MASK, channel_kinds, config_schema, mask_secrets, merge_secrets, secret_fields, validate_config};
pub use download::{Download, DownloadError, DownloadRequest, download};
pub use error::{DeliveryFailure, NotifyError, REDACTED, Redactor};
pub use http::{AddressPolicy, ChannelOptions, RetryPolicy, ensure_crypto_provider, is_non_public_ip, ping};
pub use model::{DeliveryReceipt, Field, Notification, Refusal, Refusals, Trigger};
pub use modules::notify_modules;
pub use policy::{
    ChannelHandle, DedupKey, DeliveryRecord, DeliveryStatus, Dispatcher, NotificationContext, PlanDecision, PlannedDelivery, Policy,
};
pub use providers::{Channel, build_channel, build_channel_with};
pub use throttle::{
    Admission, Clock, DedupDecision, DedupEntry, Deduper, Digest, ManualClock, SeverityCounts, SystemClock, Throttle, ThrottleState,
};
pub use url::Url;
