//! Generated gRPC types for the ILIOS agent protocol.
//!
//! See `proto/ilios/agent/v1/agent.proto` for the authoritative, documented
//! definition. Rich payloads are JSON documents typed by `ilios-core`.

/// `ilios.agent.v1`
pub mod v1 {
    tonic::include_proto!("ilios.agent.v1");
}

pub use v1::agent_link_client::AgentLinkClient;
pub use v1::agent_link_server::{AgentLink, AgentLinkServer};
pub use v1::enrollment_client::EnrollmentClient;
pub use v1::enrollment_server::{Enrollment, EnrollmentServer};

/// Maximum size of a single gRPC message accepted on either side (16 MiB).
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// Chunk size used for update downloads (256 KiB).
pub const UPDATE_CHUNK_BYTES: usize = 256 * 1024;
