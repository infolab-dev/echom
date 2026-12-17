use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::ProtoError;

pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TunnelKind {
    #[default]
    Http,
    Tcp,
}

const MAX_CONTROL_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    Hello {
        version: u32,
        token: String,
        agent_id: String,
    },
    Bind {
        request_id: String,
        tunnel_id: String,
        hostname: Option<String>,
        local_host: String,
        local_port: u16,
        /// `http` when an older agent omits it.
        #[serde(default)]
        kind: TunnelKind,
        /// Requested public port for a TCP tunnel.
        #[serde(default)]
        remote_port: Option<u16>,
        /// Visitor addresses allowed to open this endpoint. Empty allows all.
        #[serde(default)]
        allow_ips: Vec<String>,
    },
    Unbind {
        tunnel_id: String,
    },
    Ping,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    HelloOk {
        session_id: String,
        base_domain: String,
    },
    HelloErr {
        message: String,
    },
    BindOk {
        request_id: String,
        tunnel_id: String,
        hostname: String,
        public_url: String,
    },
    BindErr {
        request_id: String,
        message: String,
    },
    UnbindOk {
        tunnel_id: String,
    },
    Pong,
}

pub async fn write_msg<W, T>(writer: &mut W, msg: &T) -> Result<(), ProtoError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = serde_json::to_vec(msg)?;
    if bytes.len() > MAX_CONTROL_BYTES {
        return Err(ProtoError::MessageTooLarge(MAX_CONTROL_BYTES));
    }
    let len =
        u32::try_from(bytes.len()).map_err(|_| ProtoError::MessageTooLarge(MAX_CONTROL_BYTES))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_msg<R, T>(reader: &mut R) -> Result<T, ProtoError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    read_exact(reader, &mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_CONTROL_BYTES {
        return Err(ProtoError::MessageTooLarge(MAX_CONTROL_BYTES));
    }
    let mut buf = vec![0u8; len];
    read_exact(reader, &mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

async fn read_exact<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<(), ProtoError> {
    match reader.read_exact(buf).await {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => Err(ProtoError::Closed),
        Err(err) => Err(err.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn control_roundtrip() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let msg = ClientMsg::Hello {
            version: PROTOCOL_VERSION,
            token: "secret".to_string(),
            agent_id: "agent".to_string(),
        };
        write_msg(&mut client, &msg).await.unwrap();
        let decoded: ClientMsg = read_msg(&mut server).await.unwrap();
        assert_eq!(decoded, msg);
    }

    #[tokio::test]
    async fn rejects_huge_length() {
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        let err = read_msg::<_, ClientMsg>(&mut server).await.unwrap_err();
        assert!(matches!(err, ProtoError::MessageTooLarge(_)));
    }
}
