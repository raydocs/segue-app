use segue_kernel::{
    dial::{Dialer, EngineDialer},
    session::{Exit, KernelDialer},
};
use segue_routing::TargetAddr;
use segue_session::codec::{ty, CtrlHello, CtrlHelloReply, Frame, FrameDecoder, VERSION};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, PartialEq)]
pub enum Proof {
    Accepted(String),
    Retry,
    Refused,
}

// KernelDialer::probe establishes a carrier, which can succeed even if the relay
// refuses our ticket. Require a fresh control reply on the selected exit too.
pub async fn probe(
    dialer: &KernelDialer,
    engine: &EngineDialer,
    exits: &[Exit],
    ticket: &[u8],
) -> Proof {
    if dialer.probe().await.is_err() {
        return Proof::Retry;
    }
    let status = dialer.status();
    let Some((exit, quality)) = exits
        .iter()
        .zip(status.quality)
        .find(|(exit, _)| Some(&exit.name) == status.current_exit.as_ref())
    else {
        return Proof::Retry;
    };
    let rungs = exit.rungs();
    let Some(tag) = rungs.get(quality.rung) else {
        return Proof::Retry;
    };
    let Ok(stream) = engine
        .dial(
            Some(tag),
            &TargetAddr::Ip(exit.relay.ip()),
            exit.relay.port(),
        )
        .await
    else {
        return Proof::Retry;
    };
    handshake(stream, ticket, exit.node_id, &exit.name)
        .await
        .unwrap_or(Proof::Retry)
}

async fn handshake(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    ticket: &[u8],
    node: u64,
    name: &str,
) -> std::io::Result<Proof> {
    let mut request = Vec::new();
    CtrlHello {
        version: VERSION,
        ticket: ticket.to_vec(),
        held_anchors: vec![],
    }
    .to_frame()
    .encode(&mut request);
    stream.write_all(&request).await?;
    stream.flush().await?;
    let mut decoder = FrameDecoder::new();
    let mut buf = [0; 512];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(Proof::Retry);
        }
        decoder.push(&buf[..n]);
        match decoder.next_frame() {
            Ok(None) => continue,
            Ok(Some(Frame::Control {
                ty: ty::CTRL_HELLO,
                payload,
            })) => {
                // Current relays use zero for an unspecified node id.
                return Ok(match CtrlHelloReply::parse(&payload) {
                    Ok(r) if !r.ticket_expired && (r.node_id == 0 || r.node_id == node) => {
                        Proof::Accepted(name.into())
                    }
                    _ => Proof::Refused,
                });
            }
            _ => return Ok(Proof::Refused),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn carrier_alone_or_refused_ticket_cannot_confirm_an_exit() {
        let reply = |node_id, ticket_expired| {
            CtrlHelloReply {
                node_id,
                instance_id: 1,
                ticket_expired,
            }
            .to_frame()
        };
        for (frame, expected) in [
            (None, Proof::Retry),
            (Some(Frame::Ping { nonce: 7 }), Proof::Refused),
            (Some(reply(8, true)), Proof::Refused),
            (Some(reply(7, false)), Proof::Refused),
            (Some(reply(8, false)), Proof::Accepted("east".into())),
        ] {
            let (client, mut relay) = tokio::io::duplex(256);
            let mut bytes = Vec::new();
            if let Some(frame) = frame {
                frame.encode(&mut bytes);
            }
            relay.write_all(&bytes).await.unwrap();
            relay.shutdown().await.unwrap();
            assert_eq!(
                handshake(client, b"sample", 8, "east").await.unwrap(),
                expected
            );
        }
    }
}
