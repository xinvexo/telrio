//! WebSocket (RFC 6455), as much as a link needs: the opening handshake of either side, data
//! messages (fragmented or not), ping, pong and close. No extensions.

use base64ct::{Base64, Encoding};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HEAD: usize = 8192;

const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

fn bad(why: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, why)
}

/// `Sec-WebSocket-Accept` for a `Sec-WebSocket-Key`.
fn accept_for(key: &str) -> String {
    Base64::encode_string(&Sha1::new().chain_update(key.trim()).chain_update(GUID).finalize())
}

/// Read an HTTP head (up to and including the empty line). Returns it as text, and whatever
/// arrived behind it.
async fn read_head<S: AsyncRead + Unpin>(io: &mut S) -> std::io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(end + 4);
            return Ok((String::from_utf8_lossy(&buf).into_owned(), rest));
        }
        if buf.len() > MAX_HEAD {
            return Err(bad("HTTP head too long"));
        }
        match io.read(&mut chunk).await? {
            0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            n => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// Write `bytes` and see them off. A stream may keep what it is given (TLS does, while the
/// socket under it takes no more), and passes it on when told to or with the next write: on
/// a link that has nothing more to say for a while, that is too late.
async fn write_out<W: AsyncWrite + Unpin>(io: &mut W, bytes: &[u8]) -> std::io::Result<()> {
    io.write_all(bytes).await?;
    io.flush().await
}

/// The value of header `name` (compared without regard to case) in an HTTP head.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// Who is asking, for whatever stands between a client and its server: a proxy or a content
/// delivery network may turn away a request that does not say (RFC 9110 §10.1.5).
const USER_AGENT: &str = concat!("telrio/", env!("CARGO_PKG_VERSION"));

/// The client's opening handshake: ask `host` for `path` as a WebSocket and check the answer.
/// Returns what the server sent behind its answer, to be handed to the `Reader`.
pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(io: &mut S, host: &str, path: &str) -> std::io::Result<Vec<u8>> {
    let key = Base64::encode_string(&crate::random::random::<[u8; 16]>());
    let path = if path.is_empty() { "/" } else { path };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    write_out(io, request.as_bytes()).await?;
    let (head, rest) = read_head(io).await?;
    let status = head.split_whitespace().nth(1).unwrap_or("");
    if status != "101" {
        return Err(std::io::Error::other(format!(
            "no WebSocket at this address ({})",
            head.lines().next().unwrap_or("").trim()
        )));
    }
    if header(&head, "Sec-WebSocket-Accept") != Some(accept_for(&key).as_str()) {
        return Err(bad("WebSocket handshake answered with a wrong accept key"));
    }
    Ok(rest)
}

/// The server's opening handshake: read the client's request and switch protocols. Returns the
/// path asked for, and what the client sent behind its request.
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(io: &mut S) -> std::io::Result<(String, Vec<u8>)> {
    let (head, rest) = read_head(io).await?;
    let mut request = head.lines().next().unwrap_or("").split_whitespace();
    let (method, path) = (request.next(), request.next().unwrap_or("/"));
    let upgrade = header(&head, "Upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let key = header(&head, "Sec-WebSocket-Key").filter(|_| method == Some("GET") && upgrade);
    let Some(key) = key else {
        let _ = write_out(io, b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await;
        return Err(bad("not a WebSocket request"));
    };
    let answer = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n\r\n",
        accept_for(key)
    );
    write_out(io, answer.as_bytes()).await?;
    Ok((path.to_string(), rest))
}

/// Decoded inbound WebSocket event.
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming {
    /// A complete data message.
    Message(Vec<u8>),
    /// A ping, to be answered with a pong of the same payload.
    Ping(Vec<u8>),
    /// The other side is closing.
    Close,
}

/// The receiving half of a WebSocket.
pub struct Reader<R> {
    io: R,
    /// Bytes received and not yet consumed as frames.
    buf: Vec<u8>,
    /// The fragments so far of a message still being sent.
    message: Option<Vec<u8>>,
    max_message: usize,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    /// `pending`: what the handshake read past its own end.
    pub fn new(io: R, pending: Vec<u8>, max_message: usize) -> Self {
        Self {
            io,
            buf: pending,
            message: None,
            max_message,
        }
    }

    /// Take one complete frame off the buffer: `(fin, opcode, payload)`.
    fn take_frame(&mut self) -> std::io::Result<Option<(bool, u8, Vec<u8>)>> {
        let [b0, b1, ..] = self.buf[..] else {
            return Ok(None);
        };
        if b0 & 0x70 != 0 {
            return Err(bad("WebSocket extension bits without an extension"));
        }
        let (fin, opcode, masked) = (b0 & 0x80 != 0, b0 & 0x0F, b1 & 0x80 != 0);
        let (len, mut at) = match b1 & 0x7F {
            126 => match self.buf.get(2..4) {
                Some(l) => (usize::from(u16::from_be_bytes([l[0], l[1]])), 4),
                None => return Ok(None),
            },
            127 => match self.buf.get(2..10) {
                Some(l) => {
                    let len = u64::from_be_bytes(l.try_into().expect("8 bytes"));
                    (usize::try_from(len).map_err(|_| bad("WebSocket frame too long"))?, 10)
                }
                None => return Ok(None),
            },
            short => (usize::from(short), 2),
        };
        if len > self.max_message || (opcode >= OP_CLOSE && (len > 125 || !fin)) {
            return Err(bad("WebSocket frame too long"));
        }
        let mask: Option<[u8; 4]> = match masked {
            true => match self.buf.get(at..at + 4) {
                Some(m) => {
                    at += 4;
                    Some(m.try_into().expect("4 bytes"))
                }
                None => return Ok(None),
            },
            false => None,
        };
        if self.buf.len() < at + len {
            return Ok(None);
        }
        let mut payload = self.buf[at..at + len].to_vec();
        self.buf.drain(..at + len);
        if let Some(mask) = mask {
            payload.iter_mut().zip(mask.iter().cycle()).for_each(|(b, m)| *b ^= m);
        }
        Ok(Some((fin, opcode, payload)))
    }

    /// The next thing to arrive. Cancel-safe: what was read so far is kept for the next call.
    pub async fn next(&mut self) -> std::io::Result<Incoming> {
        let mut chunk = [0u8; 4096];
        loop {
            while let Some((fin, opcode, payload)) = self.take_frame()? {
                match opcode {
                    OP_PING => return Ok(Incoming::Ping(payload)),
                    OP_PONG => {}
                    OP_CLOSE => return Ok(Incoming::Close),
                    OP_TEXT | OP_BINARY | OP_CONTINUATION => {
                        let mut message = match (opcode, self.message.take()) {
                            (OP_CONTINUATION, Some(begun)) => begun,
                            (OP_TEXT | OP_BINARY, None) => Vec::new(),
                            _ => return Err(bad("WebSocket fragments out of order")),
                        };
                        if message.len() + payload.len() > self.max_message {
                            return Err(bad("WebSocket message too long"));
                        }
                        // The usual case, one frame per message, takes the payload as it is.
                        if message.is_empty() {
                            message = payload;
                        } else {
                            message.extend_from_slice(&payload);
                        }
                        if fin {
                            return Ok(Incoming::Message(message));
                        }
                        self.message = Some(message);
                    }
                    _ => return Err(bad("unknown WebSocket opcode")),
                }
            }
            match self.io.read(&mut chunk).await? {
                0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
                n => self.buf.extend_from_slice(&chunk[..n]),
            }
        }
    }
}

/// The sending half of a WebSocket. Frames are queued and leave together in one write, so that
/// several messages waiting at once cost one trip to the socket.
pub struct Writer<W> {
    io: W,
    /// A client masks what it sends (RFC 6455 §5.3); a server does not.
    client: bool,
    /// The frames queued and not yet written.
    out: Vec<u8>,
}

impl<W: AsyncWrite + Unpin> Writer<W> {
    pub fn new(io: W, client: bool) -> Self {
        Self {
            io,
            client,
            out: Vec::with_capacity(256),
        }
    }

    fn put(&mut self, opcode: u8, payload: &[u8]) {
        let mask = if self.client { 0x80 } else { 0 };
        self.out.push(0x80 | opcode);
        match payload.len() {
            n @ 0..=125 => self.out.push(mask | n as u8),
            n @ 126..=0xFFFF => {
                self.out.push(mask | 126);
                self.out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                self.out.push(mask | 127);
                self.out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        if self.client {
            let key: [u8; 4] = crate::random::random();
            self.out.extend_from_slice(&key);
            self.out.extend(payload.iter().zip(key.iter().cycle()).map(|(b, k)| b ^ k));
        } else {
            self.out.extend_from_slice(payload);
        }
    }

    /// Queue one binary message.
    pub fn queue(&mut self, payload: &[u8]) {
        self.put(OP_BINARY, payload);
    }

    /// Queue the answer to a ping.
    pub fn queue_pong(&mut self, payload: &[u8]) {
        self.put(OP_PONG, payload);
    }

    /// Queue the goodbye (normal closure).
    pub fn queue_close(&mut self) {
        self.put(OP_CLOSE, &1000u16.to_be_bytes());
    }

    /// Number of bytes buffered for transmission.
    pub fn queued(&self) -> usize {
        self.out.len()
    }

    /// Write what is queued, all the way out.
    pub async fn flush(&mut self) -> std::io::Result<()> {
        let written = write_out(&mut self.io, &self.out).await;
        self.out.clear();
        written
    }

    /// Send one binary message by itself.
    pub async fn send(&mut self, payload: &[u8]) -> std::io::Result<()> {
        self.queue(payload);
        self.flush().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_key_is_the_one_of_rfc6455() {
        assert_eq!(accept_for("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        let head = "GET /chat HTTP/1.1\r\nHost: server.example.com\r\nupgrade: WebSocket\r\n\r\n";
        assert_eq!(header(head, "Upgrade"), Some("WebSocket"));
        assert_eq!(header(head, "Sec-WebSocket-Key"), None);
    }

    #[tokio::test]
    async fn frames_of_rfc6455_section_5_7_are_read() {
        let wire: Vec<u8> = [
            // a single-frame unmasked message, and the same masked
            &[0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f][..],
            &[0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58],
            // a message in two fragments, with a ping between them
            &[0x01, 0x03, 0x48, 0x65, 0x6c],
            &[0x89, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f],
            &[0x80, 0x02, 0x6c, 0x6f],
            // a pong nobody asked for, and a close
            &[0x8a, 0x00],
            &[0x88, 0x02, 0x03, 0xe8],
        ]
        .concat();
        // Delivered a few bytes at a time, as a slow connection would.
        let (mut tx, rx) = tokio::io::duplex(8);
        tokio::spawn(async move {
            for piece in wire.chunks(3) {
                tx.write_all(piece).await.unwrap();
            }
        });
        let mut reader = Reader::new(rx, Vec::new(), 1024);
        assert_eq!(reader.next().await.unwrap(), Incoming::Message(b"Hello".to_vec()));
        assert_eq!(reader.next().await.unwrap(), Incoming::Message(b"Hello".to_vec()));
        assert_eq!(reader.next().await.unwrap(), Incoming::Ping(b"Hello".to_vec()));
        assert_eq!(reader.next().await.unwrap(), Incoming::Message(b"Hello".to_vec()));
        assert_eq!(reader.next().await.unwrap(), Incoming::Close);
        assert!(reader.next().await.is_err(), "end of stream");

        // Longer than allowed, or with extension bits set: refused.
        let mut reader = Reader::new(&[0x82, 0x7E, 0x04, 0x01][..], Vec::new(), 1024);
        assert!(reader.next().await.is_err());
        let mut reader = Reader::new(&[0xC2, 0x00][..], Vec::new(), 1024);
        assert!(reader.next().await.is_err());
    }

    #[tokio::test]
    async fn a_client_and_a_server_shake_hands_and_talk() {
        let (mut client_io, mut server_io) = tokio::io::duplex(1024);
        let server = tokio::spawn(async move {
            let (path, pending) = accept(&mut server_io).await.unwrap();
            let (rd, wr) = tokio::io::split(server_io);
            let (mut rd, mut wr) = (Reader::new(rd, pending, 1 << 20), Writer::new(wr, false));
            let mut seen = Vec::new();
            loop {
                match rd.next().await.unwrap() {
                    Incoming::Message(m) => {
                        seen.push(m.len());
                        wr.send(&m).await.unwrap();
                    }
                    Incoming::Ping(p) => {
                        wr.queue_pong(&p);
                        wr.flush().await.unwrap();
                    }
                    Incoming::Close => break,
                }
            }
            (path, seen)
        });

        let pending = connect(&mut client_io, "hub.example:9470", "/link").await.unwrap();
        let (rd, wr) = tokio::io::split(client_io);
        let (mut rd, mut wr) = (Reader::new(rd, pending, 1 << 20), Writer::new(wr, true));
        // The three length encodings: 7 bits, 16 bits, 64 bits.
        for len in [5usize, 300, 70_000] {
            let message: Vec<u8> = (0..len).map(|i| i as u8).collect();
            wr.send(&message).await.unwrap();
            assert_eq!(rd.next().await.unwrap(), Incoming::Message(message));
        }
        wr.put(OP_PING, b"are you there");
        wr.send(b"after the ping").await.unwrap();
        // The pong is consumed on the way to the next message.
        assert_eq!(rd.next().await.unwrap(), Incoming::Message(b"after the ping".to_vec()));
        // Batched outbound frames flush in a single write and decode back intact.
        let before = wr.queued();
        wr.queue(b"one");
        wr.queue(&[7u8; 200]);
        wr.queue_close();
        assert_eq!((before, wr.queued()), (0, (2 + 4 + 3) + (4 + 4 + 200) + (2 + 4 + 2)));
        wr.flush().await.unwrap();
        assert_eq!(wr.queued(), 0);
        assert_eq!(rd.next().await.unwrap(), Incoming::Message(b"one".to_vec()));
        assert_eq!(rd.next().await.unwrap(), Incoming::Message(vec![7u8; 200]));
        assert_eq!(server.await.unwrap(), ("/link".to_string(), vec![5, 300, 70_000, 14, 3, 200]));
    }

    /// A stream that keeps what it is written until it is told to pass it on, as TLS does
    /// while the socket under it is full.
    #[derive(Default)]
    struct Keeping {
        kept: Vec<u8>,
        passed_on: Vec<u8>,
    }

    impl AsyncWrite for Keeping {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.kept.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            let kept = std::mem::take(&mut self.kept);
            self.passed_on.extend(kept);
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    #[tokio::test]
    async fn what_is_sent_leaves_a_stream_that_would_keep_it() {
        let mut wr = Writer::new(Keeping::default(), false);
        wr.send(b"the last word before a silence").await.unwrap();
        assert!(wr.io.kept.is_empty());
        assert_eq!(wr.io.passed_on.len(), 2 + 30);
        wr.queue(b"one");
        wr.queue_close();
        wr.flush().await.unwrap();
        assert!(wr.io.kept.is_empty());
        assert_eq!(wr.io.passed_on.len(), (2 + 30) + (2 + 3) + (2 + 2));
    }

    #[tokio::test]
    async fn what_is_not_a_websocket_is_turned_away() {
        let (mut client_io, mut server_io) = tokio::io::duplex(1024);
        let server = tokio::spawn(async move { accept(&mut server_io).await.map(|_| ()) });
        client_io.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
        assert!(server.await.unwrap().is_err());
        let mut answer = vec![0u8; 64];
        let n = client_io.read(&mut answer).await.unwrap();
        assert!(answer[..n].starts_with(b"HTTP/1.1 400"));

        // And a client that is answered by something else says what it got.
        let (mut client_io, mut server_io) = tokio::io::duplex(1024);
        let server = tokio::spawn(async move {
            let (head, _) = read_head(&mut server_io).await.unwrap();
            let _ = server_io.write_all(b"HTTP/1.1 404 Not Found\r\n\r\n").await;
            head
        });
        let err = connect(&mut client_io, "hub.example", "/").await.unwrap_err();
        assert!(err.to_string().contains("404"), "{err}");
        // Verify HTTP upgrade request line and Host header.
        let head = server.await.unwrap();
        assert!(head.starts_with("GET / HTTP/1.1\r\n"), "{head}");
        assert_eq!(header(&head, "Host"), Some("hub.example"));
        assert_eq!(header(&head, "User-Agent"), Some(USER_AGENT));
        assert!(USER_AGENT.starts_with("telrio/") && USER_AGENT.len() > "telrio/".len());
    }
}
