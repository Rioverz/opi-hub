//! opi-hub client (one negotiated WebSocket, typed calls, one reader)

mod budgets;
mod client;
mod endpoint;
mod error;
mod events;
mod fault_status;
mod pinned;
mod pins;
mod reader;
mod session;
#[cfg(test)]
mod tests;
mod upload;

pub use budgets::{BoundsSource, FallbackWhy};
pub use client::{
    Client, Direction, Options, TokenUnread, TrustSource, connect_discovered_pinned,
    connect_key_file, connect_key_file_with_pins, connect_pinned, read_operator_token,
    trust_key_file,
};
pub use endpoint::{HUB_URL_VARIABLE, KEY_FILE_VARIABLE, hub_url_from};
pub use error::{AccessError, ClientError, accept_failed_checks, error_reading};
pub use events::{Event, Events};
pub use fault_status::{FaultCause, FaultStatus};
pub use session::{ProgramOptions, Session, VerifyOptions};
pub use upload::Upload;
