//! Channel trait and the eight built-in providers.

use async_trait::async_trait;
use serde_json::Value;

use crate::error::{DeliveryFailure, NotifyError};
use crate::http::ChannelOptions;
use crate::model::{DeliveryReceipt, Notification};

pub mod discord;
pub mod gotify;
pub mod matrix;
pub mod ntfy;
pub mod slack;
pub mod smtp;
pub mod telegram;
pub mod webhook;

/// A configured notification destination.
///
/// Implementations never put secrets into errors, receipts or log lines.
#[async_trait]
pub trait Channel: Send + Sync {
    /// Channel kind (`telegram`, `smtp`, ...).
    fn kind(&self) -> &'static str;

    /// Deliver one notification with the channel's bounded retries,
    /// reporting the number of attempts also on failure.
    async fn deliver(&self, notification: &Notification) -> Result<DeliveryReceipt, DeliveryFailure>;

    /// [`Channel::deliver`] once more, for `recipients` only: those that were
    /// refused for now while others got the message
    /// ([`crate::Refusals::open`]). When they are refused again the receipt
    /// says so; those that the channel no longer has are left out.
    /// Channels without recipients of their own never get here.
    async fn deliver_to(&self, notification: &Notification, _recipients: &[String]) -> Result<DeliveryReceipt, DeliveryFailure> {
        self.deliver(notification).await
    }

    /// Deliver one notification (with the channel's bounded retries).
    async fn send(&self, notification: &Notification) -> Result<DeliveryReceipt, NotifyError> {
        self.deliver(notification).await.map_err(|f| f.error)
    }

    /// Send [`Notification::test_message`].
    async fn test(&self) -> Result<DeliveryReceipt, NotifyError> {
        self.send(&Notification::test_message()).await
    }
}

/// Build a channel from its stored (full, unmasked) configuration with
/// default [`ChannelOptions`]. Validates the configuration; performs no I/O.
pub fn build_channel(kind: &str, config: &Value) -> Result<Box<dyn Channel>, NotifyError> {
    build_channel_with(kind, config, &ChannelOptions::default())
}

/// [`build_channel`] with explicit timeouts, retry policy and address policy.
pub fn build_channel_with(kind: &str, config: &Value, opts: &ChannelOptions) -> Result<Box<dyn Channel>, NotifyError> {
    Ok(match kind {
        "telegram" => Box::new(telegram::TelegramChannel::from_config(config, opts)?),
        "discord" => Box::new(discord::DiscordChannel::from_config(config, opts)?),
        "slack" => Box::new(slack::SlackChannel::from_config(config, opts)?),
        "matrix" => Box::new(matrix::MatrixChannel::from_config(config, opts)?),
        "smtp" => Box::new(smtp::SmtpChannel::from_config(config, opts)?),
        "gotify" => Box::new(gotify::GotifyChannel::from_config(config, opts)?),
        "ntfy" => Box::new(ntfy::NtfyChannel::from_config(config, opts)?),
        "webhook" => Box::new(webhook::WebhookChannel::from_config(config, opts)?),
        other => return Err(NotifyError::InvalidConfig(format!("unknown channel kind {other:?}"))),
    })
}
