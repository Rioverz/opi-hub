//! One file sent to opi-hub in pieces, held by an `Upload` guard

use std::fmt;

use opi_protocol::{
    UPLOAD_PIECE_BYTES, UploadAppend, UploadAppendParams, UploadCreate, UploadCreateParams,
    UploadDiscard, UploadDiscardParams, UploadId,
};
use tokio::io::{AsyncRead, AsyncReadExt as _};

use crate::client::Client;
use crate::error::{ClientError, Fault};

/// An upload this client holds open on its connection
///
/// Dropped without `discard` or a use that ends it, its discard is
/// sent before the next call of the client (the slot comes back)
pub struct Upload<'a> {
    client: &'a Client,
    id: UploadId,
    length: u64,
    // Discarded or used up (nothing owed at drop)
    settled: bool,
}

impl fmt::Debug for Upload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upload")
            .field("id", &self.id)
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Send everything `reader` gives to opi-hub, one piece at a time
    ///
    /// Holds one piece of `UPLOAD_PIECE_BYTES` at a time
    /// A failed piece or read discards the upload, then fails
    pub async fn upload<R: AsyncRead + Unpin>(
        &self,
        mut reader: R,
    ) -> Result<Upload<'_>, ClientError> {
        let created = self
            .call::<UploadCreate>(UploadCreateParams {
                client_id: Some(self.name().to_owned()),
            })
            .await?;
        let mut upload = Upload {
            client: self,
            id: created.upload_id,
            length: 0,
            settled: false,
        };
        let mut piece = vec![0; UPLOAD_PIECE_BYTES];
        loop {
            let filled = match fill(&mut reader, &mut piece).await {
                Ok(filled) => filled,
                Err(error) => {
                    upload.discard().await.ok();
                    return Err(ClientError::transport(Fault::UploadRead(error)));
                }
            };
            if filled == 0 {
                break;
            }
            let params = UploadAppendParams {
                upload_id: upload.id,
                offset: upload.length,
                data: piece[..filled].to_vec(),
                client_id: Some(self.name().to_owned()),
            };
            match self.call::<UploadAppend>(params).await {
                Ok(appended) => upload.length = appended.length,
                Err(error) => {
                    upload.discard().await.ok();
                    return Err(error);
                }
            }
            // A short piece is the end of the reader
            if filled < piece.len() {
                break;
            }
        }
        Ok(upload)
    }
}

// Read until the piece is full or the reader ends
//   return: bytes read (0 at the end)
async fn fill<R: AsyncRead + Unpin>(reader: &mut R, piece: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < piece.len() {
        let read = reader.read(&mut piece[filled..]).await?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    Ok(filled)
}

impl Upload<'_> {
    /// Number opi-hub gave this upload
    pub fn id(&self) -> UploadId {
        self.id
    }

    /// Bytes opi-hub holds (the whole file once `upload` returned)
    pub fn length(&self) -> u64 {
        self.length
    }

    /// Give the upload back (its file goes, the slot frees)
    pub async fn discard(mut self) -> Result<(), ClientError> {
        let params = UploadDiscardParams {
            upload_id: self.id,
            client_id: Some(self.client.name().to_owned()),
        };
        // Cut short, drop owes the discard again (a repeat is refused)
        let discarded = self.client.call::<UploadDiscard>(params).await;
        self.settled = true;
        discarded.map(drop)
    }

    /// A command used it up (opi-hub dropped it, nothing owed)
    pub(crate) fn used_up(mut self) {
        self.settled = true;
    }
}

impl Drop for Upload<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.client.owe_discard(self.id);
        }
    }
}
