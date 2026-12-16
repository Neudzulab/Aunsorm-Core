//! Local reference only. This is not an Aunsorm packet format.
use std::io::{Read, Write};

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm,
};
use zeroize::Zeroizing;

use super::{BoundSession, Result};

const MAX_PLAINTEXT: usize = 16 * 1024;
const TAG_BYTES: usize = 16;
const HEADER_BYTES: usize = 2;
const AAD_DOMAIN: &[u8; 26] = b"aunsorm/pq-probe/record/v1";

pub(crate) struct ProtectedSession<I> {
    channel: BoundSession<I>,
    failed: bool,
}

impl<I> From<BoundSession<I>> for ProtectedSession<I> {
    fn from(channel: BoundSession<I>) -> Self {
        Self {
            channel,
            failed: false,
        }
    }
}

fn associated_data(id: [u8; 16], sequence: u64, header: [u8; HEADER_BYTES]) -> [u8; 52] {
    let mut aad = [0; 52];
    aad[..26].copy_from_slice(AAD_DOMAIN);
    aad[26..42].copy_from_slice(&id);
    aad[42..50].copy_from_slice(&sequence.to_be_bytes());
    aad[50..].copy_from_slice(&header);
    aad
}

impl<I: Read + Write> ProtectedSession<I> {
    pub(crate) fn send(&mut self, msg: &[u8]) -> Result<()> {
        if self.failed {
            return Err("record channel closed".into());
        }
        if msg.len() > MAX_PLAINTEXT {
            return Err("record exceeds fixture limit".into());
        }
        // A partial transport write may have reached the peer. Never retry
        // with this session after any error once record emission begins.
        self.failed = true;
        let header = u16::try_from(msg.len() + TAG_BYTES)?.to_be_bytes();
        let id = self.channel.outbound.session_id();
        let prepared = self.channel.outbound.prepare_step()?;
        let step = prepared.step();
        let aad = associated_data(id, step.message_no(), header);
        let cipher = Aes256Gcm::new(step.message_secret().into());
        let ciphertext = cipher
            .encrypt(step.nonce().into(), Payload { msg, aad: &aad })
            .map_err(|_| "record encryption failed")?;
        drop(prepared.commit());
        self.channel.write_all(&header)?;
        self.channel.write_all(&ciphertext)?;
        self.channel.flush()?;
        self.failed = false;
        Ok(())
    }

    pub(crate) fn receive(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        if self.failed {
            return Err("record channel closed".into());
        }
        // An incomplete frame or invalid tag is terminal for this stream.
        self.failed = true;
        let mut header = [0; HEADER_BYTES];
        self.channel.read_exact(&mut header)?;
        let ciphertext_len = usize::from(u16::from_be_bytes(header));
        if !(TAG_BYTES..=MAX_PLAINTEXT + TAG_BYTES).contains(&ciphertext_len) {
            return Err("invalid fixture record length".into());
        }
        let mut ciphertext = vec![0; ciphertext_len];
        self.channel.read_exact(&mut ciphertext)?;
        let id = self.channel.inbound.session_id();
        let prepared = self.channel.inbound.prepare_step()?;
        let step = prepared.step();
        let aad = associated_data(id, step.message_no(), header);
        let cipher = Aes256Gcm::new(step.message_secret().into());
        let msg = Zeroizing::new(
            cipher
                .decrypt(
                    step.nonce().into(),
                    Payload {
                        msg: &ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| "record authentication failed")?,
        );
        drop(prepared.commit());
        self.failed = false;
        Ok(msg)
    }
}
