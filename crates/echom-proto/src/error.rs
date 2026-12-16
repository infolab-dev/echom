use std::io;

#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    #[error("connection closed")]
    Closed,
    #[error("control message is larger than {0} bytes")]
    MessageTooLarge(usize),
    #[error("invalid control message")]
    BadMessage,
    #[error("invalid data preamble")]
    BadPreamble,
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

impl From<serde_json::Error> for ProtoError {
    fn from(_: serde_json::Error) -> Self {
        Self::BadMessage
    }
}
