//! The protected link between a hub and its peers (nodes and clients).
//!
//! Both kinds of peer hold a secret the hub knows. The link is set up with an ephemeral
//! Diffie-Hellman exchange keyed with that secret, and every message after it is sealed:
//!
//! ```text
//! peer -> hub   Hello    version 0x03 | role | Qp          (Qp: ephemeral P-256 key, 65 bytes)
//! hub -> peer   Welcome  Qh | proof                        (proof: HMAC-SHA256, 32 bytes)
//!
//! okm   = HKDF-SHA256(salt = SHA-256("telrio link v3" | role | secret),
//!                     ikm  = ECDH(Qp, Qh).x,
//!                     info = SHA-256(Hello | Qh), 88 bytes)
//!       = proof key (32) | peer->hub key (16), iv (12) | hub->peer key (16), iv (12)
//! proof = HMAC-SHA256(proof key, "hub")
//!
//! message n of a direction = AES-128-GCM(key, nonce = iv xor n, plaintext) | tag
//! ```
//!
//! The proof shows the peer that the hub holds the secret; the peer shows it by sealing its
//! first message, which opens only under the right keys. Nobody without the secret gets as
//! far as a key, what is recorded today stays closed if the secret leaks tomorrow, and a
//! message cannot be changed, dropped, reordered or replayed unnoticed.
//!
//! The link runs on a WebSocket (`ws`), each of its messages one binary message there. Nodes
//! and clients come to the hub at the same address: `open` is a peer's way to its link,
//! `accept` the hub's, and the role in the hello tells the hub which secret the peer is to hold.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};

use crate::ecdh::{EphemeralKey, POINT_LEN};
use crate::endpoint::HubEndpoint;
use crate::gcm::{Gcm, KEY_LEN, NONCE_LEN, TAG_LEN};
use crate::ws::{self, Incoming};

const VERSION: u8 = 0x03;
const PROOF_LEN: usize = 32;
const HELLO_LEN: usize = 2 + POINT_LEN;
const WELCOME_LEN: usize = POINT_LEN + PROOF_LEN;
/// AEAD authentication tag overhead per sealed frame.
const SEAL_OVERHEAD: usize = TAG_LEN;
/// The largest message a link carries: a wire frame, sealed.
pub const MAX_SEALED: usize = crate::MAX_WIRE_FRAME_BYTES + SEAL_OVERHEAD;

/// Authenticated peer role in the hub link handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Node = 1,
    Client = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkError {
    /// Not a handshake message of this protocol.
    Malformed,
    /// The other side does not hold the same secret.
    WrongSecret,
    /// A message that was not sealed by the other side of this link, or is not the next one.
    Forged,
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed link handshake",
            Self::WrongSecret => "the other side holds a different secret",
            Self::Forged => "message failed authentication",
        })
    }
}

impl std::error::Error for LinkError {}

pub(crate) fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key size");
    parts.iter().for_each(|p| mac.update(p));
    mac.finalize().into_bytes().into()
}

/// RFC 5869 HKDF-SHA256: extract, then expand into `out`.
pub(crate) fn hkdf(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) {
    let prk = hmac_sha256(salt, &[ikm]);
    let mut block = [0u8; 32];
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        // T(n) = HMAC(prk, T(n-1) | info | n), with T(0) empty.
        let previous = if i == 0 { &[][..] } else { &block[..] };
        block = hmac_sha256(&prk, &[previous, info, &[i as u8 + 1]]);
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
}

struct Direction {
    gcm: Gcm,
    iv: [u8; NONCE_LEN],
    count: u64,
}

impl Direction {
    fn new(keying: &[u8]) -> Self {
        let (key, iv) = keying.split_at(KEY_LEN);
        Self {
            gcm: Gcm::new(key.try_into().expect("16-byte key")),
            iv: iv.try_into().expect("12-byte iv"),
            count: 0,
        }
    }

    fn next_nonce(&mut self) -> [u8; NONCE_LEN] {
        let mut nonce = self.iv;
        nonce[4..].iter_mut().zip(self.count.to_be_bytes()).for_each(|(n, c)| *n ^= c);
        self.count += 1;
        nonce
    }
}

/// Seals the messages of one direction.
pub struct Sealer(Direction);

impl Sealer {
    /// Seal `message` in place.
    pub fn seal(&mut self, message: &mut Vec<u8>) {
        let nonce = self.0.next_nonce();
        self.0.gcm.seal(&nonce, &[], message);
    }
}

/// Opens the messages of one direction, in the order they were sealed.
pub struct Opener(Direction);

impl Opener {
    /// Open the next message in place.
    pub fn open(&mut self, message: &mut Vec<u8>) -> Result<(), LinkError> {
        let nonce = self.0.next_nonce();
        if self.0.gcm.open(&nonce, &[], message) {
            Ok(())
        } else {
            Err(LinkError::Forged)
        }
    }
}

struct Keys {
    proof: [u8; PROOF_LEN],
    to_hub: Direction,
    to_peer: Direction,
}

/// The keys both sides arrive at. `None` when `theirs` is not a point on the curve.
fn derive(role: u8, secret: &[u8], ours: &EphemeralKey, theirs: &[u8], hello: &[u8], hub_point: &[u8]) -> Option<Keys> {
    let shared = ours.shared_secret(theirs)?;
    let salt = Sha256::new()
        .chain_update(b"telrio link v3")
        .chain_update([role])
        .chain_update(secret)
        .finalize();
    let transcript = Sha256::new().chain_update(hello).chain_update(hub_point).finalize();
    let mut okm = [0u8; PROOF_LEN + 2 * (KEY_LEN + NONCE_LEN)];
    hkdf(&salt, &shared, &transcript, &mut okm);
    let (proof_key, directions) = okm.split_at(PROOF_LEN);
    let (to_hub, to_peer) = directions.split_at(KEY_LEN + NONCE_LEN);
    Some(Keys {
        proof: hmac_sha256(proof_key, &[b"hub"]),
        to_hub: Direction::new(to_hub),
        to_peer: Direction::new(to_peer),
    })
}

/// The peer's half of the handshake.
pub struct Offer {
    key: EphemeralKey,
    role: Role,
    hello: [u8; HELLO_LEN],
}

impl Offer {
    pub fn new(role: Role) -> Self {
        Self::with_key(role, EphemeralKey::generate())
    }

    fn with_key(role: Role, key: EphemeralKey) -> Self {
        let mut hello = [0u8; HELLO_LEN];
        hello[0] = VERSION;
        hello[1] = role as u8;
        hello[2..].copy_from_slice(&key.public());
        Self { key, role, hello }
    }

    /// The message to send to the hub.
    pub fn hello(&self) -> &[u8] {
        &self.hello
    }

    /// Take the hub's answer: the link, if the hub holds `secret` too.
    pub fn accept(self, secret: &[u8], welcome: &[u8]) -> Result<(Sealer, Opener), LinkError> {
        if welcome.len() != WELCOME_LEN {
            return Err(LinkError::Malformed);
        }
        let (hub_point, proof) = welcome.split_at(POINT_LEN);
        let keys = derive(self.role as u8, secret, &self.key, hub_point, &self.hello, hub_point)
            .ok_or(LinkError::Malformed)?;
        if keys.proof.iter().zip(proof).fold(0, |d, (a, b)| d | (a ^ b)) != 0 {
            return Err(LinkError::WrongSecret);
        }
        Ok((Sealer(keys.to_hub), Opener(keys.to_peer)))
    }
}

/// The hub's half: answer a peer's `hello` with the secret its role has (`None`: the hub takes
/// no peers of that role). Returns the role, the message to send back, and the link. Whether
/// the peer holds the secret shows when its first message is opened.
pub fn answer(
    hello: &[u8],
    secret_of: impl FnOnce(Role) -> Option<Vec<u8>>,
) -> Result<(Role, [u8; WELCOME_LEN], Sealer, Opener), LinkError> {
    answer_with_key(EphemeralKey::generate(), hello, secret_of)
}

fn answer_with_key(
    key: EphemeralKey,
    hello: &[u8],
    secret_of: impl FnOnce(Role) -> Option<Vec<u8>>,
) -> Result<(Role, [u8; WELCOME_LEN], Sealer, Opener), LinkError> {
    let (role, peer_point) = match hello {
        [VERSION, 1, point @ ..] if point.len() == POINT_LEN => (Role::Node, point),
        [VERSION, 2, point @ ..] if point.len() == POINT_LEN => (Role::Client, point),
        _ => return Err(LinkError::Malformed),
    };
    let secret = secret_of(role).ok_or(LinkError::WrongSecret)?;
    let hub_point = key.public();
    let keys = derive(role as u8, &secret, &key, peer_point, hello, &hub_point).ok_or(LinkError::Malformed)?;
    let mut welcome = [0u8; WELCOME_LEN];
    welcome[..POINT_LEN].copy_from_slice(&hub_point);
    welcome[POINT_LEN..].copy_from_slice(&keys.proof);
    Ok((role, welcome, Sealer(keys.to_peer), Opener(keys.to_hub)))
}

/* ------------------------------------------------------------------ the link on a WebSocket */

/// Why a link did not come up.
#[derive(Debug)]
pub enum OpenError {
    /// The connection failed, the other end is no WebSocket, or it left in the middle.
    Io(std::io::Error),
    /// The handshake did not hold (see `LinkError`).
    Link(LinkError),
}

impl From<std::io::Error> for OpenError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<LinkError> for OpenError {
    fn from(e: LinkError) -> Self {
        Self::Link(e)
    }
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => e.fmt(f),
            Self::Link(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for OpenError {}

/// A link that is up: the two halves of its WebSocket and the keys of its two directions.
pub struct Link<S> {
    pub rd: ws::Reader<ReadHalf<S>>,
    pub wr: ws::Writer<WriteHalf<S>>,
    pub sealer: Sealer,
    pub opener: Opener,
}

/// The next message of a handshake. Nothing else is due while one runs: whatever comes in
/// its place ends it.
async fn message<R: AsyncRead + Unpin>(rd: &mut ws::Reader<R>) -> std::io::Result<Vec<u8>> {
    match rd.next().await? {
        Incoming::Message(message) => Ok(message),
        Incoming::Ping(_) | Incoming::Close => Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "closed")),
    }
}

/// A peer's way to its link, on a stream that leads to the hub at `hub` (TCP there, with TLS
/// on it where the address says so): the WebSocket asked for, the hello on it, and the hub's
/// welcome checked against `secret`.
pub async fn open<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    hub: &HubEndpoint,
    role: Role,
    secret: &[u8],
) -> Result<Link<S>, OpenError> {
    let pending = ws::connect(&mut io, &hub.host_header(), "/").await?;
    let (rd, wr) = tokio::io::split(io);
    let (mut rd, mut wr) = (ws::Reader::new(rd, pending, MAX_SEALED), ws::Writer::new(wr, true));
    let offer = Offer::new(role);
    wr.send(offer.hello()).await?;
    let welcome = message(&mut rd).await?;
    let (sealer, opener) = offer.accept(secret, &welcome)?;
    Ok(Link { rd, wr, sealer, opener })
}

/// The hub's way: give the peer on a stream the WebSocket it asks for, and answer its hello
/// with the secret its role has (see `answer`). Returns what the peer says it is.
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    secret_of: impl FnOnce(Role) -> Option<Vec<u8>>,
) -> Result<(Role, Link<S>), OpenError> {
    let (_path, pending) = ws::accept(&mut io).await?;
    let (rd, wr) = tokio::io::split(io);
    let (mut rd, mut wr) = (ws::Reader::new(rd, pending, MAX_SEALED), ws::Writer::new(wr, false));
    let hello = message(&mut rd).await?;
    let (role, welcome, sealer, opener) = answer(&hello, secret_of)?;
    wr.send(&welcome).await?;
    Ok((role, Link { rd, wr, sealer, opener }))
}

impl<S: AsyncRead + AsyncWrite + Unpin> Link<S> {
    /// Seal and send one frame by itself: for what is exchanged before the lanes of
    /// `crate::lanes` take the link over.
    pub async fn send(&mut self, mut frame: Vec<u8>) -> std::io::Result<()> {
        self.sealer.seal(&mut frame);
        self.wr.send(&frame).await
    }

    /// The next frame, opened: likewise.
    pub async fn recv(&mut self) -> std::io::Result<Vec<u8>> {
        let mut frame = message(&mut self.rd).await?;
        self.opener
            .open(&mut frame)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn hkdf_matches_rfc5869() {
        // Test case 1 (basic) and test case 3 (zero-length salt and info).
        let mut okm = [0u8; 42];
        hkdf(
            &unhex("000102030405060708090a0b0c"),
            &[0x0b; 22],
            &unhex("f0f1f2f3f4f5f6f7f8f9"),
            &mut okm,
        );
        assert_eq!(
            okm.to_vec(),
            unhex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        );
        hkdf(&[], &[0x0b; 22], &[], &mut okm);
        assert_eq!(
            okm.to_vec(),
            unhex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")
        );
    }

    #[test]
    fn both_sides_arrive_at_the_same_link_and_only_with_the_same_secret() {
        let offer = Offer::new(Role::Node);
        let (role, welcome, mut hub_tx, mut hub_rx) =
            answer(offer.hello(), |role| (role == Role::Node).then(|| b"s3cret".to_vec())).unwrap();
        assert_eq!(role, Role::Node);
        let (mut peer_tx, mut peer_rx) = offer.accept(b"s3cret", &welcome).unwrap();

        // Messages cross in both directions, each sealed differently.
        let mut first = b"hello hub".to_vec();
        peer_tx.seal(&mut first);
        assert_eq!(first.len(), 9 + SEAL_OVERHEAD);
        let mut second = b"hello hub".to_vec();
        peer_tx.seal(&mut second);
        assert_ne!(first, second);
        let replay = first.clone();
        hub_rx.open(&mut first).unwrap();
        assert_eq!(first, b"hello hub");
        // The same message again is not the next one, and after that the link is out of step.
        assert_eq!(hub_rx.open(&mut replay.clone()), Err(LinkError::Forged));
        let mut down = b"hello peer".to_vec();
        hub_tx.seal(&mut down);
        down[3] ^= 1;
        assert_eq!(peer_rx.open(&mut down), Err(LinkError::Forged));
        assert_eq!(peer_rx.open(&mut b"short".to_vec()), Err(LinkError::Forged));

        // A hub with another secret is told apart by its proof ...
        let offer = Offer::new(Role::Client);
        let (_, welcome, ..) = answer(offer.hello(), |_| Some(b"other".to_vec())).unwrap();
        assert_eq!(offer.accept(b"s3cret", &welcome).err(), Some(LinkError::WrongSecret));

        // ... and a peer with another secret by its first message: it cannot check the proof,
        // and what it seals with the keys of its guess does not open.
        let offer = Offer::new(Role::Client);
        let (role, welcome, _, mut hub_rx) = answer(offer.hello(), |_| Some(b"s3cret".to_vec())).unwrap();
        assert_eq!(role, Role::Client);
        let hub_point = &welcome[..POINT_LEN];
        let guessed = derive(Role::Client as u8, b"guess", &offer.key, hub_point, &offer.hello, hub_point).unwrap();
        let mut forged = b"let me in".to_vec();
        Sealer(guessed.to_hub).seal(&mut forged);
        assert_eq!(hub_rx.open(&mut forged), Err(LinkError::Forged));

        // The role is part of the keys: a node's secret does not make a client.
        let as_node = derive(Role::Node as u8, b"s3cret", &offer.key, hub_point, &offer.hello, hub_point).unwrap();
        let as_client = derive(Role::Client as u8, b"s3cret", &offer.key, hub_point, &offer.hello, hub_point).unwrap();
        assert_ne!(as_node.proof, as_client.proof);
        assert_eq!(as_client.proof, welcome[POINT_LEN..]);

        // Malformed or non-handshake payloads are rejected immediately.
        assert_eq!(answer(b"GET / HTTP/1.1", |_| Some(vec![])).err(), Some(LinkError::Malformed));
        assert_eq!(answer(&[VERSION, 3], |_| Some(vec![])).err(), Some(LinkError::Malformed));
        let mut previous = Offer::new(Role::Client).hello().to_vec();
        previous[0] = VERSION - 1;
        assert_eq!(answer(&previous, |_| Some(vec![])).err(), Some(LinkError::Malformed));
        let mut off_curve = Offer::new(Role::Node).hello().to_vec();
        off_curve[40] ^= 0xFF;
        assert_eq!(answer(&off_curve, |_| Some(vec![])).err(), Some(LinkError::Malformed));
        assert_eq!(answer(Offer::new(Role::Node).hello(), |_| None).err(), Some(LinkError::WrongSecret));
    }

    /// The handshake with both ephemeral keys fixed, against values worked out with an
    /// independent implementation (P-256, HKDF and AES-GCM in Node.js).
    #[test]
    fn handshake_and_messages_match_the_reference_vectors() {
        let key = |from: u8| {
            let scalar: Vec<u8> = (from..from + 32).collect();
            EphemeralKey::from_bytes(scalar[..].try_into().unwrap()).unwrap()
        };
        let offer = Offer::with_key(Role::Node, key(1));
        assert_eq!(
            offer.hello().to_vec(),
            unhex(
                "030104515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f4536be3a50f318fbf9a5475902
                 a221502bef0d57e08c53b2cc0a56f17d9f9354"
            )
        );
        let (_, welcome, mut hub_tx, mut hub_rx) =
            answer_with_key(key(33), offer.hello(), |_| Some(b"telrio".to_vec())).unwrap();
        assert_eq!(
            welcome.to_vec(),
            unhex(
                "041f140146bfb1b251f84f4ddbe0d4cdcfd77afd984a9520e35794021f8312bb9eec995a08b1fa7704df3dcc0b50a966
                 5263fb7711f95f9f8a449c5096e47c892bbf52a98183884130fa1f9648251f24999b9bc2cf2185602401bdc849dbe8d8
                 b3"
            )
        );
        let (mut peer_tx, mut peer_rx) = offer.accept(b"telrio", &welcome).unwrap();

        let mut up = b"first".to_vec();
        peer_tx.seal(&mut up);
        assert_eq!(up, unhex("c8abe07b62f10c44894481c9b1a54bec1fafa8216e"));
        let mut up = b"second message, longer than one block".to_vec();
        peer_tx.seal(&mut up);
        assert_eq!(
            up,
            unhex(
                "3ed6cfa0b6e1c619f15e8132723d4dee92a4eb5d2e8e7296db08bb1e3dcfaff85bf2dce6b123e843059506a268cb4c82
                 8e7f71f3a6"
            )
        );
        let mut down = b"reply".to_vec();
        hub_tx.seal(&mut down);
        assert_eq!(down, unhex("44048623d4970c148cadc43693341ec7fba732f01f"));
        peer_rx.open(&mut down).unwrap();
        assert_eq!(down, b"reply");
        let mut first = unhex("c8abe07b62f10c44894481c9b1a54bec1fafa8216e");
        hub_rx.open(&mut first).unwrap();
        assert_eq!(first, b"first");
    }

    #[tokio::test]
    async fn a_peer_and_the_hub_bring_a_link_up_on_a_websocket() {
        let secrets = |role| match role {
            Role::Node => Some(b"of the nodes".to_vec()),
            Role::Client => None,
        };
        let at = HubEndpoint::parse("hub.example:9472").unwrap();

        // A node with the nodes' secret: both ends hold the link, and frames cross it.
        let (peer_io, hub_io) = tokio::io::duplex(4096);
        let (peer, hub) = tokio::join!(
            open(peer_io, &at, Role::Node, b"of the nodes"),
            accept(hub_io, secrets),
        );
        let (mut peer, (role, mut hub)) = (peer.unwrap(), hub.unwrap());
        assert_eq!(role, Role::Node);
        peer.send(b"who I am".to_vec()).await.unwrap();
        assert_eq!(hub.recv().await.unwrap(), b"who I am");
        hub.send(vec![7u8; 3000]).await.unwrap();
        assert_eq!(peer.recv().await.unwrap(), vec![7u8; 3000]);
        // A peer that leaves is not a frame.
        peer.wr.queue_close();
        peer.wr.flush().await.unwrap();
        assert!(hub.recv().await.is_err());

        // A node with another secret is told so by the hub's proof, and goes: the hub hears
        // no more of it.
        let (peer_io, hub_io) = tokio::io::duplex(4096);
        let (peer, hub) = tokio::join!(
            open(peer_io, &at, Role::Node, b"a guess"),
            accept(hub_io, secrets),
        );
        assert!(matches!(peer, Err(OpenError::Link(LinkError::WrongSecret))));
        assert!(hub.unwrap().1.recv().await.is_err());

        // The hub takes no clients here: the hello gets no answer.
        let (peer_io, hub_io) = tokio::io::duplex(4096);
        let (peer, hub) = tokio::join!(
            open(peer_io, &at, Role::Client, b"of the nodes"),
            accept(hub_io, secrets),
        );
        assert!(matches!(hub, Err(OpenError::Link(LinkError::WrongSecret))));
        assert!(matches!(peer, Err(OpenError::Io(_))));
    }
}
