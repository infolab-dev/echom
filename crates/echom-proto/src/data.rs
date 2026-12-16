use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::ProtoError;

const PREAMBLE_VERSION: u8 = 1;
const PREAMBLE_KIND_DATA: u8 = 1;
const MAX_TUNNEL_ID: usize = 64;

pub async fn write_preamble<W: AsyncWrite + Unpin>(
    writer: &mut W,
    tunnel_id: &str,
) -> Result<(), ProtoError> {
    let bytes = tunnel_id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_TUNNEL_ID {
        return Err(ProtoError::BadPreamble);
    }
    let len = u16::try_from(bytes.len()).map_err(|_| ProtoError::BadPreamble)?;
    writer
        .write_all(&[PREAMBLE_VERSION, PREAMBLE_KIND_DATA])
        .await?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_preamble<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String, ProtoError> {
    let mut head = [0u8; 4];
    read_exact(reader, &mut head).await?;
    if head[0] != PREAMBLE_VERSION || head[1] != PREAMBLE_KIND_DATA {
        return Err(ProtoError::BadPreamble);
    }
    let len = u16::from_be_bytes([head[2], head[3]]) as usize;
    if len == 0 || len > MAX_TUNNEL_ID {
        return Err(ProtoError::BadPreamble);
    }
    let mut buf = vec![0u8; len];
    read_exact(reader, &mut buf).await?;
    let id = std::str::from_utf8(&buf).map_err(|_| ProtoError::BadPreamble)?;
    if !id.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(ProtoError::BadPreamble);
    }
    Ok(id.to_string())
}

pub async fn write_ack<W: AsyncWrite + Unpin>(writer: &mut W, ok: bool) -> Result<(), ProtoError> {
    writer.write_all(&[PREAMBLE_VERSION, u8::from(!ok)]).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_ack<R: AsyncRead + Unpin>(reader: &mut R) -> Result<bool, ProtoError> {
    let mut buf = [0u8; 2];
    read_exact(reader, &mut buf).await?;
    if buf[0] != PREAMBLE_VERSION {
        return Err(ProtoError::BadPreamble);
    }
    match buf[1] {
        0 => Ok(true),
        1 => Ok(false),
        _ => Err(ProtoError::BadPreamble),
    }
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
    async fn preamble_and_ack_roundtrip() {
        let (mut client, mut server) = tokio::io::duplex(256);
        write_preamble(&mut client, "tunnel-1").await.unwrap();
        write_ack(&mut server, true).await.unwrap();
        assert_eq!(read_preamble(&mut server).await.unwrap(), "tunnel-1");
        assert!(read_ack(&mut client).await.unwrap());
    }
}
