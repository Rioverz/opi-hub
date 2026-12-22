//! One file sent to opi-hub in pieces (`upload.*` methods)

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::MAX_REQUEST_MESSAGE_BYTES;

/// File bytes in one `upload.append` piece opi-client sends
///
/// 1 MiB keeps the hub's memory flat at little cost in upload speed
///
/// A link of about 67 kB/s still sends a piece within its budget
pub const UPLOAD_PIECE_BYTES: usize = 1024 * 1024;

/// Uploads one connection may hold open at once
pub const MAX_OPEN_UPLOADS: usize = 4;

// Room for the JSON around one piece's base64 text
const PIECE_ENVELOPE_BYTES: usize = 4096;

// One piece, as base64 text with its envelope, fits one request
const _: () =
    assert!(UPLOAD_PIECE_BYTES.div_ceil(3) * 4 + PIECE_ENVELOPE_BYTES <= MAX_REQUEST_MESSAGE_BYTES);

/// Upload number opi-hub gives (known only on its connection)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UploadId(pub u64);

impl fmt::Display for UploadId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// `upload.create` params
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadCreateParams {
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

/// `upload.create` result
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadCreated {
    pub upload_id: UploadId,
}

/// `upload.append` params (piece base64 on the wire)
///
/// `offset` is the upload's length before this piece
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadAppendParams {
    pub upload_id: UploadId,
    pub offset: u64,
    #[serde(with = "crate::ipc::base64_bytes")]
    pub data: Vec<u8>,
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

/// `upload.append` result (the upload's length after the piece)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadAppended {
    pub length: u64,
}

/// `upload.discard` params
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadDiscardParams {
    pub upload_id: UploadId,
    /// Display label (absent or null reads as None, None not written)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

/// `upload.discard` result
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadDiscarded {
    pub upload_id: UploadId,
}
