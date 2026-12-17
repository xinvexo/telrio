//! The AT command channel: the ports a modem is reached through, the turns taken on them with
//! other programs, and the text that crosses them.
//!
//! Nothing here knows what a command means; `baseband` does.

use std::ffi::CString;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::hex;

/// A way to hand the modem one command and get its whole answer back.
pub trait AtPort: Send {
    fn name(&self) -> &str;

    /// Send a command line and return the answer, complete to its result code or to the `> `
    /// prompt of a command that wants a body.
    fn command(&mut self, line: &str, timeout: Duration) -> Result<String, String>;

    /// Send the body a prompt asked for and return the answer.
    fn body(&mut self, _data: &[u8], _timeout: Duration) -> Result<String, String> {
        Err("this modem port cannot carry a message body".into())
    }

    /// Pass an APDU to the card by a way of the port's own. `None`: it has no such way, and the
    /// APDU goes as an AT command.
    fn apdu(&mut self, _apdu: &[u8], _timeout: Duration) -> Option<Result<Vec<u8>, String>> {
        None
    }

    /// Whether other programs use the port as well, taking turns by the lock file.
    fn shared(&self) -> bool {
        true
    }
}

/* ------------------------------------------------------------------ the text */

/// How an answer ended: the modem's verdict on the command, once it has given one.
fn result_code(text: &str) -> Option<Result<(), &str>> {
    text.lines().rev().map(str::trim).find_map(|l| match l {
        "OK" => Some(Ok(())),
        "ERROR" | "NO CARRIER" => Some(Err(l)),
        _ if l.starts_with("+CME ERROR:") || l.starts_with("+CMS ERROR:") => Some(Err(l)),
        _ => None,
    })
}

/// Whether the answer ends in the prompt for a body.
fn wants_body(text: &str) -> bool {
    text.lines().next_back().is_some_and(|l| l.trim() == ">")
}

fn is_complete(text: &str) -> bool {
    result_code(text).is_some() || wants_body(text)
}

/// The answer to a command the modem accepted.
#[derive(Debug)]
pub struct Reply(String);

impl Reply {
    pub fn text(&self) -> &str {
        &self.0
    }

    /// The information lines that start with `prefix` (`+CEREG:`), without it.
    pub fn info<'a>(&'a self, prefix: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.0.lines().filter_map(move |l| l.trim().strip_prefix(prefix)).map(str::trim)
    }

    pub fn first<'a>(&'a self, prefix: &'a str) -> Option<&'a str> {
        self.info(prefix).next()
    }

    #[cfg(test)]
    pub(super) fn for_test(text: &str) -> Self {
        Self(text.to_string())
    }
}

fn accepted(text: String) -> Result<Reply, String> {
    match result_code(&text) {
        Some(Ok(())) => Ok(Reply(text)),
        Some(Err(code)) => Err(code.to_string()),
        None => Err(format!("no result code in the modem's answer ({})", text.trim())),
    }
}

/// The comma-separated fields of an information line, without their quotes.
pub fn fields(line: &str) -> Vec<&str> {
    let mut out = Vec::with_capacity(8);
    let (mut start, mut quoted) = (0, false);
    for (i, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => {
                out.push(line[start..i].trim().trim_matches('"'));
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(line[start..].trim().trim_matches('"'));
    out
}

/// The first run of decimal digits that is `min..=max` long: the shape of an IMSI or IMEI.
pub fn digit_run(text: &str, min: usize, max: usize) -> Option<&str> {
    text.split(|c: char| !c.is_ascii_digit()).find(|run| (min..=max).contains(&run.len()))
}

/* ------------------------------------------------------------------ turns */

/// Takes turns on the modem with other programs (and other instances of this one) that `flock`
/// the same file. A turn covers one exchange, or a run of exchanges that belong together.
struct Turns {
    path: Option<CString>,
    held: Option<OwnedFd>,
    depth: u32,
}

impl Turns {
    fn take(&mut self, wait: Duration) -> Result<(), String> {
        let Some(path) = self.path.as_ref().filter(|_| self.depth == 0) else {
            self.depth += 1;
            return Ok(());
        };
        let flags = libc::O_CREAT | libc::O_RDWR | libc::O_CLOEXEC;
        // SAFETY: `path` is a valid C string; the descriptor is owned from here on.
        let fd = unsafe { libc::open(path.as_ptr(), flags, 0o666) };
        if fd < 0 {
            return Err(format!(
                "modem lock {}: {}",
                path.to_string_lossy(),
                std::io::Error::last_os_error()
            ));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let give_up = Instant::now() + wait;
        // SAFETY: `fd` is open.
        while unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            if Instant::now() >= give_up {
                return Err("modem is in use by another program".into());
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        self.held = Some(fd);
        self.depth = 1;
        Ok(())
    }

    fn give(&mut self) {
        self.depth = self.depth.saturating_sub(1);
        if self.depth == 0 {
            // Closing the descriptor gives the lock back.
            self.held = None;
        }
    }
}

/* ------------------------------------------------------------------ the channel */

/// How much longer than its own timeout a command waits for its turn: the other program may be
/// in the middle of a profile switch.
const TURN_WAIT: Duration = Duration::from_secs(20);
const PROMPT_WAIT: Duration = Duration::from_secs(5);

/// A port, the turns taken on it, and the log of what goes over it.
pub struct At {
    port: Box<dyn AtPort>,
    turns: Turns,
}

impl At {
    /// `lock_path`: the file programs sharing the modem lock, or empty for none.
    pub fn new(port: Box<dyn AtPort>, lock_path: &str) -> Self {
        let path = (port.shared() && !lock_path.trim().is_empty())
            .then(|| CString::new(lock_path.trim()).ok())
            .flatten();
        Self {
            port,
            turns: Turns {
                path,
                held: None,
                depth: 0,
            },
        }
    }

    pub fn name(&self) -> &str {
        self.port.name()
    }

    /// Keep the modem to ourselves until `release`, over as many exchanges as it takes.
    pub fn hold(&mut self) -> Result<(), String> {
        self.turns.take(TURN_WAIT + TURN_WAIT)
    }

    pub fn release(&mut self) {
        self.turns.give();
    }

    /// Send a command and return whatever the modem says to it.
    pub fn raw(&mut self, line: &str, timeout: Duration) -> Result<String, String> {
        self.turns.take(timeout + TURN_WAIT)?;
        let started = Instant::now();
        let answer = self.port.command(line, timeout);
        self.turns.give();
        log_exchange("AT", line, started, &answer);
        answer
    }

    /// Send a command and return the answer, if the modem accepted it.
    pub fn cmd(&mut self, line: &str, timeout: Duration) -> Result<Reply, String> {
        accepted(self.raw(line, timeout)?)
    }

    /// A command that takes a body at a prompt (`+CMGS`): `body` goes out closed with Ctrl-Z.
    pub fn cmd_with_body(&mut self, line: &str, body: &str, timeout: Duration) -> Result<Reply, String> {
        // One turn for both halves: anything else sent at the prompt would become the body.
        self.turns.take(timeout + TURN_WAIT)?;
        let out = self.prompt_and_body(line, body, timeout);
        self.turns.give();
        out
    }

    fn prompt_and_body(&mut self, line: &str, body: &str, timeout: Duration) -> Result<Reply, String> {
        let prompt = self.raw(line, PROMPT_WAIT)?;
        if !wants_body(&prompt) {
            return Err(match accepted(prompt) {
                Ok(_) => format!("{line} did not ask for a body"),
                Err(e) => e,
            });
        }
        let started = Instant::now();
        let mut data = body.as_bytes().to_vec();
        data.push(0x1A);
        let answer = self.port.body(&data, timeout);
        log_exchange("AT", "(body)", started, &answer);
        if answer.is_err() {
            // Do not leave the modem waiting at its prompt.
            let _ = self.port.body(&[0x1B], Duration::from_secs(2));
        }
        accepted(answer?)
    }

    /// The port's own way to the card, if it has one.
    pub fn apdu(&mut self, apdu: &[u8], timeout: Duration) -> Option<Result<Vec<u8>, String>> {
        let started = Instant::now();
        let answer = self.port.apdu(apdu, timeout)?;
        if answer.is_err() || log::log_enabled!(log::Level::Trace) {
            let shown = answer.as_ref().map(|rx| hex::encode_upper(rx)).map_err(String::clone);
            log_exchange("APDU", &hex::encode_upper(apdu), started, &shown);
        }
        Some(answer)
    }
}

/// Shorten long hexadecimal runs for the log, keeping `head` leading and `tail` trailing digits:
/// APDU payloads carry authentication challenges and the keys derived from them.
fn abbreviate_hex(text: &str, head: usize, tail: usize) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let run = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
        if run > head + tail + 8 {
            out.push_str(&rest[..head]);
            out.push('…');
            out.push_str(&rest[run - tail..run]);
            rest = &rest[run..];
        } else {
            // A short run goes through as it is, with the character that ends it.
            let step = run + rest[run..].chars().next().map_or(0, char::len_utf8);
            out.push_str(&rest[..step]);
            rest = &rest[step..];
        }
    }
    out
}

/// Every exchange with the modem or card at trace level; failures and slow answers at debug.
pub(super) fn log_exchange(what: &str, sent: &str, started: Instant, result: &Result<String, String>) {
    let ms = started.elapsed().as_millis();
    match result {
        Ok(answer) if log::log_enabled!(log::Level::Trace) => {
            let lines: Vec<&str> = answer.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
            log::trace!(
                "{what} {} -> {} ({ms} ms)",
                abbreviate_hex(sent, 10, 0),
                abbreviate_hex(&lines.join(" | "), 0, 4)
            );
        }
        Ok(_) if ms >= 3000 => log::debug!("{what} {} took {ms} ms", abbreviate_hex(sent, 10, 0)),
        Ok(_) => {}
        Err(e) => log::debug!("{what} {} failed after {ms} ms: {e}", abbreviate_hex(sent, 10, 0)),
    }
}

/* ------------------------------------------------------------------ port: serial device */

/// A serial device in raw 8N1 mode, or a character device that is no terminal and carries
/// the same text (the WWAN subsystem's `/dev/wwan0at0`). Reads wait at most `READ_SLICE`
/// for data.
struct SerialPort {
    fd: OwnedFd,
    is_tty: bool,
}

impl SerialPort {
    const READ_SLICE: Duration = Duration::from_millis(50);

    /// The `termios` speed for a baud rate. BSDs take the number itself; Linux has named
    /// constants for the standard rates.
    fn speed(baud: u32) -> Option<libc::speed_t> {
        #[cfg(target_os = "linux")]
        let speed = match baud {
            9600 => libc::B9600,
            19200 => libc::B19200,
            38400 => libc::B38400,
            57600 => libc::B57600,
            115200 => libc::B115200,
            230400 => libc::B230400,
            460800 => libc::B460800,
            921600 => libc::B921600,
            _ => return None,
        };
        #[cfg(not(target_os = "linux"))]
        let speed = libc::speed_t::from(baud);
        Some(speed)
    }

    fn open(path: &str, baud: u32) -> std::io::Result<Self> {
        let os_err = std::io::Error::last_os_error;
        let c_path = CString::new(path).map_err(|_| std::io::Error::other("bad path"))?;
        let speed = Self::speed(baud).ok_or_else(|| std::io::Error::other(format!("unsupported baud rate {baud}")))?;
        // Non-blocking, so opening does not wait for a carrier and reads can be timed.
        let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC;
        // SAFETY: `c_path` is a valid C string; the descriptor is owned from here on.
        let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
        if fd < 0 {
            return Err(os_err());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // A terminal is put into raw 8N1 at the given speed. A port that is none (the kernel's
        // WWAN AT ports are plain character devices) has no line settings to make.
        // SAFETY: `fd` is open; `tio` is filled by `tcgetattr` before it is used.
        let is_tty = unsafe { libc::isatty(fd.as_raw_fd()) } == 1;
        if is_tty {
            unsafe {
                let mut tio: libc::termios = std::mem::zeroed();
                if libc::tcgetattr(fd.as_raw_fd(), &mut tio) != 0 {
                    return Err(os_err());
                }
                libc::cfmakeraw(&mut tio);
                tio.c_cflag |= libc::CLOCAL | libc::CREAD;
                tio.c_cflag &= !libc::CRTSCTS;
                libc::cfsetspeed(&mut tio, speed);
                if libc::tcsetattr(fd.as_raw_fd(), libc::TCSANOW, &tio) != 0 {
                    return Err(os_err());
                }
            }
        }
        Ok(Self { fd, is_tty })
    }

    /// Wait until the descriptor is ready for `events`; `false` on timeout.
    fn wait(&self, events: libc::c_short, timeout: Duration) -> std::io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events,
            revents: 0,
        };
        // SAFETY: one valid `pollfd`.
        match unsafe { libc::poll(&mut pfd, 1, timeout.as_millis() as libc::c_int) } {
            n if n > 0 => Ok(true),
            0 => Ok(false),
            _ => match std::io::Error::last_os_error() {
                e if e.kind() == std::io::ErrorKind::Interrupted => Ok(false),
                e => Err(e),
            },
        }
    }

    /// Read what has arrived, waiting up to `READ_SLICE` for the first byte. `Ok(0)`: nothing.
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if !self.wait(libc::POLLIN, Self::READ_SLICE)? {
            return Ok(0);
        }
        // SAFETY: `buf` is valid for `buf.len()` bytes.
        let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        match n {
            n if n > 0 => Ok(n as usize),
            // End of file: the device went away.
            0 => Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
            _ => match std::io::Error::last_os_error() {
                e if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) => Ok(0),
                e => Err(e),
            },
        }
    }

    fn write_all(&mut self, mut data: &[u8]) -> std::io::Result<()> {
        while !data.is_empty() {
            if !self.wait(libc::POLLOUT, Duration::from_secs(2))? {
                return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
            }
            // SAFETY: `data` is valid for `data.len()` bytes.
            let n = unsafe { libc::write(self.fd.as_raw_fd(), data.as_ptr().cast(), data.len()) };
            if n > 0 {
                data = &data[n as usize..];
            } else if !matches!(
                std::io::Error::last_os_error().kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ) {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// Throw away input that arrived before the next command (unsolicited lines, stale echo).
    fn discard_input(&mut self) {
        if self.is_tty {
            // SAFETY: `fd` is an open terminal descriptor.
            unsafe {
                libc::tcflush(self.fd.as_raw_fd(), libc::TCIFLUSH);
            }
            return;
        }
        // No queue to flush: what has arrived is read and dropped (a bounded amount, so a
        // port that never stops talking cannot hold the next command up).
        let mut scratch = [0u8; 512];
        for _ in 0..32 {
            if !matches!(self.wait(libc::POLLIN, Duration::ZERO), Ok(true)) {
                break;
            }
            // SAFETY: `scratch` is valid for `scratch.len()` bytes.
            let n = unsafe { libc::read(self.fd.as_raw_fd(), scratch.as_mut_ptr().cast(), scratch.len()) };
            if n <= 0 {
                break;
            }
        }
    }
}

/// `serial:<path>[@baud]`: a standard AT port (`/dev/ttyUSB2`, `/dev/ttyACM0`, `/dev/smd7`, ...).
pub struct SerialAt {
    path: String,
    baud: u32,
    /// Stays open between commands; dropped after a failure so the next command reopens it.
    port: Option<SerialPort>,
}

impl SerialAt {
    pub fn new(path: impl Into<String>, baud: u32) -> Self {
        Self {
            path: path.into(),
            baud,
            port: None,
        }
    }

    fn exchange(&mut self, bytes: &[u8], fresh: bool, timeout: Duration) -> Result<String, String> {
        let answer = self.transact(bytes, fresh, timeout);
        if answer.is_err() {
            self.port = None;
        }
        answer
    }

    fn transact(&mut self, bytes: &[u8], fresh: bool, timeout: Duration) -> Result<String, String> {
        let port = match &mut self.port {
            Some(p) => p,
            slot => slot.insert(SerialPort::open(&self.path, self.baud).map_err(|e| format!("open {}: {e}", self.path))?),
        };
        if fresh {
            port.discard_input();
        }
        port.write_all(bytes).map_err(|e| format!("serial write {}: {e}", self.path))?;

        let deadline = Instant::now() + timeout;
        let mut answer = Vec::with_capacity(512);
        let mut chunk = [0u8; 256];
        while Instant::now() < deadline && answer.len() < 16_384 {
            let n = port
                .read(&mut chunk)
                .map_err(|e| format!("serial read {}: {e}", self.path))?;
            if n > 0 {
                answer.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&answer);
                if is_complete(&text) {
                    return Ok(text.into_owned());
                }
            }
        }
        Err(format!("AT timeout on {}: {}", self.path, String::from_utf8_lossy(&answer).trim()))
    }
}

impl AtPort for SerialAt {
    fn name(&self) -> &str {
        &self.path
    }

    fn command(&mut self, line: &str, timeout: Duration) -> Result<String, String> {
        self.exchange(format!("{line}\r\n").as_bytes(), true, timeout)
    }

    fn body(&mut self, data: &[u8], timeout: Duration) -> Result<String, String> {
        self.exchange(data, false, timeout)
    }
}

/* ------------------------------------------------------------------ port: Unix socket */

/// `at-unix:<path>`: AT text over a Unix stream socket. `at-unix-framed:<path>`: the same in
/// length-prefixed frames, as the AT servers of embedded Linux CPE and MiFi firmware take it.
/// Either way every exchange is a connection of its own.
pub struct UnixAt {
    path: String,
    framed: bool,
}

impl UnixAt {
    pub fn new(path: impl Into<String>, framed: bool) -> Self {
        Self {
            path: path.into(),
            framed,
        }
    }

    fn exchange(&self, bytes: &[u8], timeout: Duration) -> Result<String, String> {
        let mut stream = UnixStream::connect(&self.path).map_err(|e| format!("connect {}: {e}", self.path))?;
        let timeout = timeout.max(Duration::from_secs(4));
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        if self.framed {
            Self::framed_exchange(&mut stream, bytes)
        } else {
            stream.write_all(bytes).map_err(|e| format!("unix AT write: {e}"))?;
            let mut answer = Vec::with_capacity(512);
            let mut chunk = [0u8; 256];
            let deadline = Instant::now() + timeout;
            while Instant::now() < deadline {
                match stream.read(&mut chunk) {
                    Ok(n) if n > 0 => {
                        answer.extend_from_slice(&chunk[..n]);
                        if is_complete(&String::from_utf8_lossy(&answer)) {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            Ok(String::from_utf8_lossy(&answer).into_owned())
        }
    }

    /// Request: `u16 length` (little endian), six bytes of padding, then the text in a fixed
    /// 512-byte field. Answer: the same eight-byte header, then `length` bytes of text.
    fn framed_exchange(stream: &mut UnixStream, bytes: &[u8]) -> Result<String, String> {
        const TEXT: usize = 512;
        if bytes.len() >= TEXT {
            return Err("AT command is longer than a 511-byte frame".into());
        }
        let mut frame = [0u8; 8 + TEXT];
        frame[..2].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
        frame[8..8 + bytes.len()].copy_from_slice(bytes);
        stream.write_all(&frame).map_err(|e| format!("framed AT write: {e}"))?;

        let mut head = [0u8; 8];
        stream.read_exact(&mut head).map_err(|e| format!("framed AT read: {e}"))?;
        let len = usize::from(u16::from_le_bytes([head[0], head[1]]));
        let mut text = Vec::with_capacity(len.min(16_384));
        let mut chunk = [0u8; 1024];
        while text.len() < len {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => text.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        if let Some(nul) = text.iter().position(|&b| b == 0) {
            text.truncate(nul);
        }
        Ok(String::from_utf8_lossy(&text).into_owned())
    }
}

impl AtPort for UnixAt {
    fn name(&self) -> &str {
        &self.path
    }

    fn command(&mut self, line: &str, timeout: Duration) -> Result<String, String> {
        self.exchange(format!("{line}\r\n").as_bytes(), timeout)
    }

    fn body(&mut self, data: &[u8], timeout: Duration) -> Result<String, String> {
        self.exchange(data, timeout)
    }
}

/* ------------------------------------------------------------------ port: a program */

/// `cmd:<program>`: a program of the user's that reaches the modem its own way.
/// `<program> at "<CMD>"` answers an AT command; `<program> apdu <HEX>`, if it has it, passes
/// an APDU to the card (a PC/SC or QMI tool) and prints the response in hex.
pub struct CmdAt {
    program: String,
    /// Whether the program answers `apdu`; learned on the first one.
    direct_apdu: Option<bool>,
}

impl CmdAt {
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            direct_apdu: None,
        }
    }

    /// Run `<program> <args>` and collect its output, killing it when it outlives `timeout`.
    fn run(&self, args: &[&str], timeout: Duration) -> Result<std::process::Output, String> {
        let mut child = Command::new(&self.program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("exec {} {}: {e}", self.program, args[0]))?;
        let deadline = Instant::now() + timeout.max(Duration::from_secs(1));
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{} {} timed out", self.program, args[0]));
                }
            }
        }
        child.wait_with_output().map_err(|e| e.to_string())
    }
}

impl AtPort for CmdAt {
    fn name(&self) -> &str {
        &self.program
    }

    fn command(&mut self, line: &str, timeout: Duration) -> Result<String, String> {
        let out = self.run(&["at", line], timeout)?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    fn apdu(&mut self, apdu: &[u8], timeout: Duration) -> Option<Result<Vec<u8>, String>> {
        if self.direct_apdu == Some(false) {
            return None;
        }
        let answer = self
            .run(&["apdu", &hex::encode_upper(apdu)], timeout)
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| {
                let digits: String = String::from_utf8_lossy(&out.stdout)
                    .chars()
                    .filter(char::is_ascii_hexdigit)
                    .collect();
                hex::decode(&digits)
            })
            .filter(|rx| rx.len() >= 2);
        match answer {
            Some(rx) => {
                self.direct_apdu = Some(true);
                Some(Ok(rx))
            }
            // A program that has never answered `apdu` does not do it: APDUs go as AT commands.
            None if self.direct_apdu.is_none() => {
                self.direct_apdu = Some(false);
                None
            }
            None => Some(Err(format!("{} apdu failed", self.program))),
        }
    }

    fn shared(&self) -> bool {
        false
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// A port that answers from a table: what a real modem said to each command.
    ///
    /// A command gets the entry with the longest prefix of it, so one entry can stand for a
    /// family of commands. Several entries for the same prefix are given in turn, the last
    /// one from then on: a modem whose answer changes.
    pub struct Scripted {
        answers: Vec<(&'static str, &'static str)>,
        sent: Arc<Mutex<Vec<String>>>,
    }

    impl Scripted {
        /// The port, and the list of what gets sent to it.
        pub fn port(answers: &[(&'static str, &'static str)]) -> (Box<dyn AtPort>, Arc<Mutex<Vec<String>>>) {
            let sent = Arc::new(Mutex::new(Vec::new()));
            let port = Self {
                answers: answers.to_vec(),
                sent: Arc::clone(&sent),
            };
            (Box::new(port), sent)
        }

        pub fn at(answers: &[(&'static str, &'static str)]) -> At {
            At::new(Self::port(answers).0, "")
        }
    }

    impl AtPort for Scripted {
        fn name(&self) -> &str {
            "scripted"
        }

        fn command(&mut self, line: &str, _timeout: Duration) -> Result<String, String> {
            self.sent.lock().unwrap().push(line.to_string());
            let longest = self.answers.iter().filter(|(cmd, _)| line.starts_with(cmd)).map(|(cmd, _)| cmd.len()).max();
            let fits = |(cmd, _): &(&str, &str)| Some(cmd.len()) == longest && line.starts_with(cmd);
            let at = self.answers.iter().position(fits).ok_or_else(|| format!("unscripted command {line}"))?;
            let answer = self.answers[at].1.to_string();
            if self.answers.iter().filter(|entry| fits(entry)).count() > 1 {
                self.answers.remove(at);
            }
            Ok(answer)
        }

        fn body(&mut self, data: &[u8], timeout: Duration) -> Result<String, String> {
            let text = String::from_utf8_lossy(data).into_owned();
            self.command(&format!("body:{text}"), timeout)
        }
    }

    #[test]
    fn answers_are_judged_by_their_result_code() {
        let mut at = Scripted::at(&[
            ("AT+CEREG?", "\r\n+CEREG: 2,5,\"F605\",\"0A2DC03D\",7,1\r\n\r\nOK\r\n"),
            ("AT+CGEREP?", "\r\n+CME ERROR: invalid command\r\n"),
            ("AT+CGACT?", "\r\n+CGACT: 1,1\r\n+CGACT: 2,0\r\n\r\nOK\r\n"),
            ("AT+CUT", "\r\n+CEREG: 2,"),
            ("AT+CMGS=12", "\r\n> "),
            ("body:0011\u{1a}", "\r\n+CMGS: 7\r\n\r\nOK\r\n"),
            ("AT+CMGS=9", "\r\n+CMS ERROR: 302\r\n"),
        ]);
        let second = Duration::from_secs(1);
        let reg = at.cmd("AT+CEREG?", second).unwrap();
        assert_eq!(fields(reg.first("+CEREG:").unwrap()), ["2", "5", "F605", "0A2DC03D", "7", "1"]);
        assert_eq!(at.cmd("AT+CGEREP?", second).unwrap_err(), "+CME ERROR: invalid command");
        let contexts = at.cmd("AT+CGACT?", second).unwrap();
        let ctx: Vec<_> = contexts.info("+CGACT:").map(fields).collect();
        assert_eq!(ctx, [["1", "1"], ["2", "0"]]);
        assert!(at.cmd("AT+CUT", second).unwrap_err().starts_with("no result code"));
        // The raw answer is there for whoever wants to read it themselves.
        assert!(at.raw("AT+CGEREP?", second).unwrap().contains("invalid command"));

        let sent = at.cmd_with_body("AT+CMGS=12", "0011", second).unwrap();
        assert_eq!(sent.first("+CMGS:"), Some("7"));
        assert_eq!(at.cmd_with_body("AT+CMGS=9", "00", second).unwrap_err(), "+CMS ERROR: 302");
        assert!(at.cmd_with_body("AT+CGACT?", "00", second).unwrap_err().contains("did not ask for a body"));

        assert_eq!(fields("2,6,\"ims, the one\",\"10.0.0.1\",,\"\""), ["2", "6", "ims, the one", "10.0.0.1", "", ""]);
        assert_eq!(digit_run("\r\n+CIMI: 219101120413718\r\n\r\nOK", 5, 16), Some("219101120413718"));
        assert_eq!(digit_run("+CGSN: 356938035643809", 5, 14), None);
    }

    #[test]
    fn a_held_turn_keeps_other_takers_out() {
        let path = std::env::temp_dir().join(format!("telrio-turns-{}.lock", std::process::id()));
        let path = path.to_str().unwrap();
        let mut ours = At::new(Box::new(UnixAt::new("/nonexistent", false)), path);
        let mut theirs = Turns {
            path: Some(CString::new(path).unwrap()),
            held: None,
            depth: 0,
        };
        ours.hold().unwrap();
        // Our own exchanges go on under the held turn (this one fails at the socket, not the lock).
        assert!(ours.raw("AT", Duration::from_millis(10)).unwrap_err().starts_with("connect"));
        assert!(theirs.take(Duration::from_millis(60)).is_err());
        ours.release();
        theirs.take(Duration::from_millis(60)).unwrap();
        theirs.give();
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn serial_port_talks_to_a_modem_on_a_pseudo_terminal() {
        let (mut master, mut slave) = (0, 0);
        let mut name = [0 as libc::c_char; 128];
        // SAFETY: plain out-parameters; `name` is large enough for a pty path.
        let rc = unsafe {
            libc::openpty(&mut master, &mut slave, name.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut())
        };
        assert_eq!(rc, 0, "openpty");
        let path = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }.to_str().unwrap().to_string();

        // The modem end: what it expects each exchange to end with, and what it says to it.
        let modem = std::thread::spawn(move || {
            let mut port = unsafe { std::fs::File::from_raw_fd(master) };
            let mut seen = Vec::new();
            let mut byte = [0u8; 64];
            let script: [(&[u8], &str); 6] = [
                (b"\r\n", "\r\nOK\r\n"),
                (b"\r\n", "\r\n+CSQ: 20,99\r\n\r\nOK\r\n"),
                (b"\r\n", "\r\n+CME ERROR: 10\r\n"),
                (b"\r\n", "\r\n> "),
                (b"\x1a", "\r\n+CMGS: 5\r\n\r\nOK\r\n"),
                (b"\r\n", ""),
            ];
            for (end, reply) in script {
                let mut line = Vec::new();
                while !line.ends_with(end) {
                    let n = port.read(&mut byte).unwrap();
                    line.extend_from_slice(&byte[..n]);
                }
                seen.push(String::from_utf8(line).unwrap());
                port.write_all(reply.as_bytes()).unwrap();
            }
            std::thread::sleep(Duration::from_millis(400));
            seen
        });

        let mut at = At::new(Box::new(SerialAt::new(path, 115200)), "");
        let two = Duration::from_secs(2);
        at.cmd("AT", two).unwrap();
        assert_eq!(at.cmd("AT+CSQ", two).unwrap().first("+CSQ:"), Some("20,99"));
        assert_eq!(at.cmd("AT+CPIN?", two).unwrap_err(), "+CME ERROR: 10");
        assert_eq!(at.cmd_with_body("AT+CMGS=2", "0011", two).unwrap().first("+CMGS:"), Some("5"));
        // No answer at all is a timeout, reported as such.
        let silent = at.cmd("AT+COPS=?", Duration::from_millis(300)).unwrap_err();
        assert!(silent.contains("AT timeout"), "{silent}");
        assert_eq!(
            modem.join().unwrap(),
            ["AT\r\n", "AT+CSQ\r\n", "AT+CPIN?\r\n", "AT+CMGS=2\r\n", "0011\u{1a}", "AT+COPS=?\r\n"]
        );
        // SAFETY: the slave descriptor from `openpty` is ours to close.
        unsafe { libc::close(slave) };

        assert!(SerialAt::new("/dev/does-not-exist", 115200).command("AT", Duration::from_secs(1)).is_err());
    }

    /// A WWAN AT port is a character device that is no terminal: no line settings to make, and
    /// input to throw away by reading it. A FIFO stands in for one: what is written to it
    /// comes back, as a modem's echo would.
    #[test]
    fn a_port_that_is_no_terminal_is_read_and_written_as_it_is() {
        let path = std::env::temp_dir().join(format!("telrio-at-fifo-{}", std::process::id()));
        let c_path = CString::new(path.to_str().unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);
        // SAFETY: a valid C string.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0, "mkfifo");

        let mut port = SerialPort::open(path.to_str().unwrap(), 115200).unwrap();
        assert!(!port.is_tty);
        port.write_all(b"stale\r\n").unwrap();
        port.discard_input();
        let mut buf = [0u8; 16];
        assert_eq!(port.read(&mut buf).unwrap(), 0, "what was there before a command is gone");
        port.write_all(b"OK\r\n").unwrap();
        let n = port.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"OK\r\n");
        let _ = std::fs::remove_file(&path);
    }
}
