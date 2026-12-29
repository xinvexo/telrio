//! The device the SIM sits in: a cellular modem, or a bare card reader.
//!
//! - `at`: the AT command channel and the ports it runs over.
//! - `baseband`: what a modem does, as typed operations (the only place AT commands are written).
//! - `qmi`: a Qualcomm modem's QMI channel (`UIM`, `DMS`, `WDA`, `WDS`).
//! - `card`: the UICC behind either device: channels, files, AKA.
//! - `euicc`: SGP.22 profile management on the card.
//! - `pcsc`: a card in a PC/SC reader.
//! - `discover`: finding the modem when it is not named, and naming the hardware.
//!
//! All of it blocks; the IMS engine runs it on a thread of its own (`ims::sim`).

pub mod at;
pub mod baseband;
pub mod card;
pub mod es9p;
pub mod euicc;
pub mod lpa;
pub mod pcsc;
pub mod qmi;
pub mod tlv;

mod discover;
mod remoteproc;

use std::os::fd::RawFd;

use telrio_proto::{CardFault, EsimProfileInfo};

pub use self::baseband::{Baseband, Cell, ContextAddrs, Radio, Service, StoredSms};
pub use self::card::{AkaResult, AkaStatus, CardLink, SimIdentity};
pub use self::discover::{
    derive_node_id_from_seed, host_model, host_or_random_node_id, is_valid_node_id, random_node_id,
};
use self::at::{AtPort, CmdAt, SerialAt, UnixAt};
use self::pcsc::Reader;
use self::qmi::Qmi;

/// Hardware-agnostic slot sample produced uniformly by QMI UIM, AT `+CPIN?`, and PC/SC readers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RawSlotState {
    /// Device port / USB reader hung up or became unreachable.
    PortLost,
    /// Physical tray / reader slot is empty.
    Absent,
    /// Card is physically inserted and cannot be used.
    Fault(CardFault),
    /// Card is initializing right after cold boot or hot-plug insertion (`SIM busy`).
    Busy,
    /// Card answered ATR and is ready for ISO 7816-4 / 3GPP file & AID access.
    Present,
}

/// Network interfaces modem drivers give the second packet data context, used only when the
/// modem was not discovered through sysfs WWAN/USB topology (e.g. an embedded Unix AT socket).
/// Host USB gadget interfaces (`gadget.*` in sysfs) are always excluded.
const IMS_NETDEVS: &[&str] = &["rmnet_data1", "wwan1", "ccmni1", "wan2", "rmnet1", "wwan0_1", "usb1"];

enum Device {
    Baseband(Box<Baseband>),
    Reader(Reader),
}

pub struct Modem {
    device: Device,
}

impl Modem {
    /// Open the device a `--modem` specification names:
    ///
    /// - `auto`: whichever modem answers (see `discover`), else a card reader
    /// - `wwan[:<wwanN>]`: a modem of the kernel's WWAN subsystem
    /// - `serial:<path>[@baud]` (or a bare `/dev/...` path): an AT port, a serial line or a
    ///   WWAN one, with the QMI port of the same WWAN device for the card
    /// - `qmi:<at_path>[@baud],<qmi_path>`: an AT port and the QMI port that goes with it
    /// - `at-unix:<path>`, `at-unix-framed:<path>`: an AT server on a Unix socket
    /// - `cmd:<program>`: a program that passes AT commands and APDUs on
    /// - `pcsc[:<reader>]`: a card reader
    ///
    /// `lock_path` names the file that programs sharing an AT port take turns by (empty: none).
    pub fn open(spec: &str, lock_path: &str) -> Option<Self> {
        let modem = |bb: Baseband| Self {
            device: Device::Baseband(Box::new(bb)),
        };
        let reader = |filter: &str| {
            let filter = (!filter.is_empty()).then_some(filter);
            Reader::open(filter).ok().map(|r| Self {
                device: Device::Reader(r),
            })
        };
        let port = |port: Box<dyn AtPort>| Some(modem(Baseband::new(port, lock_path)));
        let serial = |at: &str, qmi: Option<&str>| {
            let (path, baud) = match at.split_once('@') {
                Some((path, baud)) => (path, baud.parse().unwrap_or(115_200)),
                None => (at, 115_200),
            };
            let (discovered_qmi, netdevs) = discover::topology_beside(path);
            let bb = Baseband::new(Box::new(SerialAt::new(path, baud)), lock_path)
                .with_netdevs(netdevs);
            let qmi = qmi.map(str::to_string).or(discovered_qmi);
            Some(modem(match qmi.and_then(|qmi| Qmi::open(qmi).ok()) {
                Some(qmi) => bb.with_qmi(qmi),
                None => bb,
            }))
        };
        let spec = spec.trim();
        let (kind, rest) = spec.split_once(':').unwrap_or((spec, ""));
        let rest = rest.trim();
        match kind.to_ascii_lowercase().as_str() {
            "" | "none" => None,
            "auto" => discover::auto(lock_path).map(modem).or_else(|| reader("")),
            "wwan" => discover::wwan(Some(rest), lock_path).map(modem),
            "pcsc" => reader(rest),
            "qmi" => {
                let (at, qmi) = rest.split_once(',')?;
                serial(at.trim(), Some(qmi.trim()))
            }
            "serial" => serial(rest, None),
            "at-unix-framed" => port(Box::new(UnixAt::new(rest, true))),
            "at-unix" => port(Box::new(UnixAt::new(rest, false))),
            "cmd" => port(Box::new(CmdAt::new(rest))),
            _ if spec.starts_with("/dev/") => serial(spec, None),
            _ => None,
        }
    }

    /// A modem behind a port made for the occasion.
    #[cfg(test)]
    pub(crate) fn with_port(port: Box<dyn AtPort>) -> Self {
        Self {
            device: Device::Baseband(Box::new(Baseband::new(port, ""))),
        }
    }

    pub fn name(&self) -> &str {
        match &self.device {
            Device::Baseband(bb) => bb.name(),
            Device::Reader(r) => r.name(),
        }
    }

    /// The cellular side of the device; a card reader has none.
    pub fn baseband(&mut self) -> Option<&mut Baseband> {
        match &mut self.device {
            Device::Baseband(bb) => Some(bb),
            Device::Reader(_) => None,
        }
    }

    pub fn has_baseband(&self) -> bool {
        matches!(self.device, Device::Baseband(_))
    }

    /// Event-driven hot-plug file descriptor when the underlying driver provides unsolicited
    /// slot indications (e.g. Qualcomm QMI UIM `0x0032`).
    pub fn hotplug_fd(&self) -> Option<RawFd> {
        match &self.device {
            Device::Baseband(bb) => bb.hotplug_fd(),
            Device::Reader(_) => None,
        }
    }

    /// Non-blocking drain of unsolicited hot-plug events on `hotplug_fd()`.
    pub fn drain_hotplug_events(&mut self) -> bool {
        match &mut self.device {
            Device::Baseband(bb) => bb.drain_hotplug_events(),
            Device::Reader(_) => false,
        }
    }

    /// Concise model name of the communication hardware (3GPP baseband or PC/SC reader), falling
    /// back to the concise host board code only when the baseband reports vendor without model.
    pub fn hardware_model(&mut self) -> String {
        let host = host_model();
        match &mut self.device {
            Device::Baseband(bb) => {
                let (vendor, model) = bb.model_parts();
                discover::device_model_from_parts(&host, &vendor, &model, false)
            }
            Device::Reader(r) => discover::device_model_from_parts(&host, "", r.name(), true),
        }
    }

    /// Deterministic 16-hex `device_id` derived from this communication device's own burned-in
    /// IMEI or USB serial, if present.
    pub fn hardware_id(&mut self) -> Option<String> {
        match &mut self.device {
            Device::Baseband(bb) => bb
                .imei()
                .filter(|s| discover::is_valid_hardware_serial(s))
                .map(|imei| discover::derive_node_id_from_seed(&format!("imei:{imei}")))
                .or_else(|| {
                    let s = bb.usb_serial();
                    (!s.is_empty()).then(|| discover::derive_node_id_from_seed(&format!("usb-serial:{s}")))
                }),
            Device::Reader(_) => None,
        }
    }

    /// The card, to exchange APDUs with.
    pub fn card(&mut self) -> &mut dyn CardLink {
        match &mut self.device {
            Device::Baseband(bb) => &mut **bb,
            Device::Reader(r) => r,
        }
    }

    /// The ICCID of the card (of the enabled profile, on an eUICC).
    pub fn iccid(&mut self) -> Option<String> {
        if let Some(iccid) = self.baseband().and_then(Baseband::iccid) {
            return Some(iccid);
        }
        card::session(self.card(), card::read_iccid).ok().flatten()
    }

    /// The IMSI alone: what shows that the card is up and readable.
    pub fn imsi(&mut self) -> Option<String> {
        if let Some(imsi) = self.baseband().and_then(Baseband::imsi) {
            return Some(imsi);
        }
        card::session(self.card(), |link| {
            let (usim, _) = card::read_applications(link);
            card::read_imsi(link, &usim)
        })
        .ok()
        .flatten()
    }

    pub fn raw_slot_state(&mut self) -> RawSlotState {
        match &mut self.device {
            Device::Baseband(bb) => bb.raw_slot_state(),
            Device::Reader(r) => r.raw_slot_state(),
        }
    }

    /// Everything the IMS engine needs to know about the subscriber. A modem is asked what it
    /// has already read from the card; what it does not answer, and all of it in a reader, is
    /// read from the card's files.
    pub fn identity(&mut self) -> Result<SimIdentity, String> {
        match self.raw_slot_state() {
            RawSlotState::PortLost => return Err("modem or card reader disconnected".into()),
            RawSlotState::Absent => return Err("no SIM card inserted".into()),
            RawSlotState::Fault(fault) => return Err(fault.to_string()),
            RawSlotState::Busy | RawSlotState::Present => {}
        }
        let iccid = self.iccid().unwrap_or_default();
        let known = self.baseband().and_then(Baseband::applications);
        let (usim_aid, isim_aid) = match known {
            Some(aids) => aids,
            None => card::session(self.card(), card::read_applications)?,
        };
        let imsi = match self.baseband().and_then(Baseband::imsi) {
            Some(imsi) => imsi,
            None => card::session(self.card(), |link| card::read_imsi(link, &usim_aid))?
                .ok_or("failed to read the IMSI from the card")?,
        };
        let imei = match self.baseband().and_then(Baseband::imei) {
            Some(imei) => imei,
            None => card::reader_imei(&iccid, &imsi),
        };

        let via_modem = self
            .baseband()
            .and_then(|bb| bb.read_binary(card::EF_AD, 4))
            .and_then(|raw| card::decode_mnc_len(&raw));
        let mnc_len = match via_modem {
            Some(len) => len,
            None => card::session(self.card(), |link| card::read_mnc_len(link, &usim_aid))?
                .unwrap_or_else(|| card::fallback_mnc_len(&imsi)),
        };
        if imsi.len() < 3 + mnc_len {
            return Err("IMSI too short for MCC/MNC".into());
        }
        let (mcc, mnc) = (imsi[..3].to_string(), imsi[3..3 + mnc_len].to_string());

        let modem_smsc = self.baseband().and_then(|bb| {
            bb.smsc().or_else(|| {
                (1..=8u8).find_map(|rec_no| {
                    bb.read_record(card::EF_SMSP, rec_no)
                        .ok()
                        .and_then(|rec| card::decode_smsp(&rec))
                })
            })
        });
        let (isim, usim) = card::session(self.card(), |link| {
            let isim = card::read_isim_params(link, &isim_aid).unwrap_or_default();
            let usim = card::read_usim_params(link, &usim_aid);
            (isim, usim)
        })
        .unwrap_or_default();

        // 3GPP TS 24.341 §5.3.1.2 precedence: ISIM EF_PSISMSC -> USIM/TELECOM EF_PSISMSC -> EF_SMSP.
        let psi_smsc = if !isim.psi_smsc.is_empty() {
            isim.psi_smsc
        } else {
            usim.psi_smsc
        };
        let smsc = if !usim.smsc.is_empty() {
            usim.smsc
        } else {
            modem_smsc.unwrap_or_default()
        };

        Ok(SimIdentity {
            imsi,
            iccid,
            imei,
            mcc,
            mnc,
            impi: isim.impi,
            domain: isim.domain,
            impu: isim.impu,
            psi_smsc,
            smsc,
            epdg: usim.epdg,
            usim_aid,
            isim_aid,
        })
    }

    /// Run AKA for the subscriber: in the ISIM if the card has one, else (or if that fails) in
    /// the USIM, per TS 33.203 / TS 33.402.
    pub fn authenticate(&mut self, id: &SimIdentity, rand: &[u8; 16], autn: &[u8; 16]) -> AkaResult {
        if !id.isim_aid.is_empty() {
            let res = card::authenticate(self.card(), &id.isim_aid, rand, autn);
            if res.status != AkaStatus::Error {
                return res;
            }
        }
        card::authenticate(self.card(), &id.usim_aid, rand, autn)
    }

    /// The EID and the profiles of an eUICC.
    pub fn profiles(&mut self) -> Result<(String, Vec<EsimProfileInfo>), String> {
        euicc::read_profiles(self.card())
    }

    /// Probe whether the card in the slot is an eUICC (`Ok(Some(..))`), a regular non-eUICC
    /// SIM/USIM (`Ok(None)`), or temporarily busy (`Err(..)`).
    pub fn probe_euicc(&mut self) -> Result<Option<(String, Vec<EsimProfileInfo>)>, String> {
        euicc::probe_profiles(self.card())
    }

    /// Tell the eUICC to enable the profile `iccid`. The device reads it once the card has been
    /// restarted (`restart_card`).
    ///
    /// An error says little about the outcome: a modem that restarts the card under the
    /// command loses the answer. Look at the card afterwards. One error is definite, though:
    /// a card that says it is busy (`euicc::is_busy`) has changed nothing.
    pub fn enable_profile(&mut self, iccid: &str) -> Result<(), String> {
        euicc::enable_profile(self.card(), iccid)
    }

    pub fn disable_profile(&mut self, iccid: &str) -> Result<(), String> {
        euicc::disable_profile(self.card(), iccid)
    }

    /// Restart the card, so that the device reads the profile now enabled on it. A modem's
    /// radio comes back on, or stays off (flight mode) with `radio_on` false.
    pub fn restart_card(&mut self, radio_on: bool) -> Result<(), String> {
        match &mut self.device {
            Device::Baseband(bb) => bb.restart_card(radio_on),
            Device::Reader(r) => r.restart_card(),
        }
    }
}

/// The network interface that carries the IMS context: `preferred` when it exists, else the
/// modem's own sysfs-paired data netdevs (`owned`), else the first non-gadget fallback name.
pub fn ims_netdev(preferred: &str) -> String {
    resolve_ims_netdev(preferred, &[])
}

pub(crate) fn resolve_ims_netdev(preferred: &str, owned: &[String]) -> String {
    let sys_root = std::path::Path::new("/sys");
    let usable = |name: &str| {
        !discover::is_gadget_netdev(sys_root, name)
            && std::ffi::CString::new(name)
                .ok()
                // SAFETY: a valid C string.
                .is_some_and(|c| unsafe { libc::if_nametoindex(c.as_ptr()) } != 0)
    };
    if !preferred.is_empty() && usable(preferred) {
        return preferred.to_string();
    }
    if let Some(chosen) = discover::choose_owned_ims_netdev(owned).filter(|n| usable(n)) {
        return chosen;
    }
    match IMS_NETDEVS.iter().copied().find(|name| usable(name)) {
        Some(name) => name.to_string(),
        None if !preferred.is_empty() => preferred.to_string(),
        None => "wwan1".to_string(),
    }
}

pub(crate) use netdev::{netdev_down, netdev_is_ether, netdev_up};

#[cfg(target_os = "linux")]
mod netdev {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::Duration;

    /// Brief gap between `IFF_DOWN` and `IFF_UP` when cycling an AT bearer interface, and the
    /// settle window after `IFF_UP` so drivers whose `ndo_open` binds the bearer channel
    /// asynchronously over IPC/USB finish entering data mode before initial packet TX.
    const NETDEV_REOPEN_GAP: Duration = Duration::from_millis(50);
    const NETDEV_OPEN_SETTLE: Duration = Duration::from_millis(250);

    fn ifreq_for(ifname: &str) -> Result<libc::ifreq, String> {
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        if ifname.is_empty() || ifname.len() >= req.ifr_name.len() {
            return Err(format!("bad interface name '{ifname}'"));
        }
        for (dst, src) in req.ifr_name.iter_mut().zip(ifname.bytes()) {
            *dst = src as libc::c_char;
        }
        Ok(req)
    }

    fn ctl_socket() -> Result<OwnedFd, String> {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(format!("control socket: {}", std::io::Error::last_os_error()));
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// `true` when `ifname` uses Ethernet framing (`ARPHRD_ETHER`), `false` on raw-IP WWAN.
    pub(crate) fn netdev_is_ether(ifname: &str) -> bool {
        let (Ok(mut req), Ok(ctl)) = (ifreq_for(ifname), ctl_socket()) else {
            return false;
        };
        unsafe {
            libc::ioctl(ctl.as_raw_fd(), libc::SIOCGIFHWADDR as _, &mut req) == 0
                && req.ifr_ifru.ifru_hwaddr.sa_family == libc::ARPHRD_ETHER
        }
    }

    /// Prepare the bearer network interface so the host kernel stack stays out of the way
    /// (clear IPv4 address, disable forwarding and kernel IPv6) and ensure `IFF_UP`.
    /// `reset_if_up` cycles `DOWN -> UP` for stateless AT drivers; QMI drivers keep `IFF_UP`
    /// undisturbed because `DOWN` closes the active hardware mux channel.
    pub(crate) fn netdev_up(ifname: &str, reset_if_up: bool) -> Result<(), String> {
        let ctl = ctl_socket()?;
        let mut addr = ifreq_for(ifname)?;
        unsafe {
            let sin = (&mut addr.ifr_ifru.ifru_addr as *mut libc::sockaddr).cast::<libc::sockaddr_in>();
            (*sin).sin_family = libc::AF_INET as libc::sa_family_t;
            let _ = libc::ioctl(ctl.as_raw_fd(), libc::SIOCSIFADDR as _, &addr);
        }
        let _ = std::fs::write(format!("/proc/sys/net/ipv4/conf/{ifname}/forwarding"), "0");
        let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{ifname}/disable_ipv6"), "1");

        let mut flags = ifreq_for(ifname)?;
        unsafe {
            if libc::ioctl(ctl.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut flags) < 0 {
                return Err(format!("{ifname}: {}", std::io::Error::last_os_error()));
            }
            let was_up = (flags.ifr_ifru.ifru_flags & (libc::IFF_UP as libc::c_short)) != 0;
            if reset_if_up && was_up {
                flags.ifr_ifru.ifru_flags &= !(libc::IFF_UP as libc::c_short);
                let _ = libc::ioctl(ctl.as_raw_fd(), libc::SIOCSIFFLAGS as _, &flags);
                std::thread::sleep(NETDEV_REOPEN_GAP);
            }
            if reset_if_up || !was_up {
                flags.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
                if libc::ioctl(ctl.as_raw_fd(), libc::SIOCSIFFLAGS as _, &flags) < 0 {
                    return Err(format!("{ifname} up: {}", std::io::Error::last_os_error()));
                }
                if reset_if_up {
                    std::thread::sleep(NETDEV_OPEN_SETTLE);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn netdev_down(ifname: &str) {
        let (Ok(mut flags), Ok(ctl)) = (ifreq_for(ifname), ctl_socket()) else {
            return;
        };
        unsafe {
            if libc::ioctl(ctl.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut flags) == 0
                && (flags.ifr_ifru.ifru_flags & (libc::IFF_UP as libc::c_short)) != 0
            {
                flags.ifr_ifru.ifru_flags &= !(libc::IFF_UP as libc::c_short);
                let _ = libc::ioctl(ctl.as_raw_fd(), libc::SIOCSIFFLAGS as _, &flags);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod netdev {
    pub(crate) fn netdev_is_ether(_ifname: &str) -> bool {
        false
    }

    pub(crate) fn netdev_up(_ifname: &str, _reset_if_up: bool) -> Result<(), String> {
        Ok(())
    }

    pub(crate) fn netdev_down(_ifname: &str) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specifications_name_their_device() {
        let lock = "";
        assert!(Modem::open("none", lock).is_none());
        assert!(Modem::open("carrier-pigeon:3", lock).is_none());
        for (spec, name) in [
            ("serial:/dev/ttyUSB7@921600", "/dev/ttyUSB7"),
            ("/dev/ttyACM3", "/dev/ttyACM3"),
            ("at-unix-framed:/tmp/zte_socket/AT_SERVER_MSG", "/tmp/zte_socket/AT_SERVER_MSG"),
            ("at-unix:/run/at.sock", "/run/at.sock"),
            ("cmd:/etc/telrio/hal.sh", "/etc/telrio/hal.sh"),
        ] {
            let modem = Modem::open(spec, lock).unwrap();
            assert_eq!(modem.name(), name);
            assert!(modem.has_baseband());
        }
        assert_eq!(ims_netdev("no-such-if0"), "no-such-if0");
        assert_eq!(card::fallback_mnc_len("310260123456789"), 3);
        assert_eq!(card::fallback_mnc_len("460110123456789"), 2);
        // The kind of device is read whatever its case; what follows it is taken as it is.
        assert_eq!(Modem::open("Serial:/dev/ttyUSB7", lock).unwrap().name(), "/dev/ttyUSB7");
        assert_eq!(Modem::open("qmi:/dev/ttyUSB2@9600,/dev/no-such-qmi", lock).unwrap().name(), "/dev/ttyUSB2");
        assert!(Modem::open("qmi:/dev/ttyUSB2", lock).is_none(), "the QMI port is not named");
    }
}
