//! A cellular modem by its 3GPP TS 27.007 / 27.005 commands: radio, registration, the IMS
//! bearer, short messages over NAS, and the card it holds.
//!
//! Every AT command the node knows is in this file, behind an operation that says what it is
//! for. The answers shown in the tests are what real modems gave.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;
use std::time::Duration;

use crate::hex;
use crate::modem::at::{digit_run, fields, At, AtPort, Reply};
use crate::modem::card::{self, CardLink};
use crate::modem::qmi::Qmi;
use crate::modem::{netdev_down, netdev_up, resolve_ims_netdev, RawSlotState};
use telrio_proto::CardFault;

const QUICK: Duration = Duration::from_secs(4);

/// The modem's functionality level (`+CFUN`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Radio {
    On,
    /// Transmitter and receiver off, card still powered (`4`).
    Flight,
    /// Minimum functionality, or a level between (`0`, vendor levels).
    Off,
}

/// Where the modem stands with the LTE network (`+CEREG`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Service {
    Registered(Cell),
    Searching,
    Denied,
}

/// The serving cell, as far as the modem tells.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cell {
    /// MCC and MNC of the serving network, when the modem names it by number.
    pub plmn: Option<String>,
    /// Tracking area code and E-UTRAN cell identity, in hex; empty when not reported.
    pub tac: String,
    pub ci: String,
    /// `true` when `+CEREG` reports `<stat> == 5` (registered, roaming); `false` for `<stat> == 1` (home).
    pub roaming: bool,
}

/// What a packet data context has to offer (`+CGCONTRDP`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContextAddrs {
    pub local4: Option<Ipv4Addr>,
    /// Global IPv6 address, or the link-local one when the prefix still has to be solicited.
    pub local6: Option<Ipv6Addr>,
    /// P-CSCF addresses of one family: the one the network lists first.
    pub pcscf: Vec<IpAddr>,
}

/// A short message found in the modem's store.
#[derive(Debug, PartialEq, Eq)]
pub struct StoredSms {
    pub index: u32,
    /// The transfer-layer PDU, without the service centre address AT puts in front.
    pub tpdu: Vec<u8>,
}

pub struct Baseband {
    at: At,
    /// Qualcomm QMI channel (`UIM`, `DMS`, `WDA`, `WDS`), where the modem exposes one.
    qmi: Option<Qmi>,
    /// Data network interfaces belonging to this modem's own sysfs device tree.
    owned_netdevs: Vec<String>,
    /// Network interface bound to the active IMS bearer (`wwan1`, `rmnet_data1`, `ccmni1`, ...).
    bearer_ifname: String,
    /// What the modem is called on the USB bus, for when it does not say itself.
    usb_name: String,
    /// Hardware USB serial number from sysfs, if non-placeholder.
    usb_serial: String,
    /// Per-command `(quoted, learned)` dialect state for `[0] = +CSIM` and `[1] = +CGLA`.
    /// Starts quoted (TS 27.007) and locks once accepted so stateful APDUs are never replayed
    /// with flipped quoting on later card/runtime errors.
    apdu_dialect: [(bool, bool); 2],
    /// `+CMGF=0` has been sent since the modem last restarted.
    pdu_mode: bool,
}

impl Baseband {
    pub fn new(port: Box<dyn AtPort>, lock_path: &str) -> Self {
        Self {
            at: At::new(port, lock_path),
            qmi: None,
            owned_netdevs: Vec::new(),
            bearer_ifname: String::new(),
            usb_name: String::new(),
            usb_serial: String::new(),
            apdu_dialect: [(true, false); 2],
            pdu_mode: false,
        }
    }

    pub fn with_qmi(mut self, qmi: Qmi) -> Self {
        self.qmi = Some(qmi);
        self
    }

    pub fn with_netdevs(mut self, netdevs: Vec<String>) -> Self {
        self.owned_netdevs = netdevs;
        self
    }

    pub fn with_usb_name(mut self, name: String) -> Self {
        self.usb_name = name;
        self
    }

    pub fn with_usb_serial(mut self, serial: String) -> Self {
        self.usb_serial = serial;
        self
    }

    pub fn usb_serial(&self) -> &str {
        &self.usb_serial
    }

    pub fn has_qmi(&self) -> bool {
        self.qmi.is_some()
    }

    pub fn hotplug_fd(&self) -> Option<RawFd> {
        self.qmi.as_ref().and_then(Qmi::raw_fd)
    }

    pub fn drain_hotplug_events(&mut self) -> bool {
        self.qmi.as_mut().is_some_and(Qmi::drain_hotplug_events)
    }

    pub fn name(&self) -> &str {
        self.at.name()
    }

    /// Whether something that speaks AT answers on the port. Asked twice: the first command
    /// after a port is opened may be lost to what was left in it.
    pub fn alive(&mut self) -> bool {
        (0..2).any(|_| self.at.cmd("AT", Duration::from_secs(2)).is_ok())
    }

    /// `(clean_vendor, chosen_model)` reported by the modem itself via `ATI`, `+CGMI`/`+CGMM`/
    /// `+CGMR`, QMI DMS, or USB bus descriptors (`chosen_model` is empty when the modem only
    /// reports a vendor name without a concrete model token).
    pub(crate) fn model_parts(&mut self) -> (String, String) {
        let quick = Duration::from_secs(2);
        let (mut vendor, mut model, mut revision) = (String::new(), String::new(), String::new());
        if let Ok(ati) = self.at.cmd("ATI", quick) {
            for line in ati.text().lines().map(str::trim) {
                if let Some(v) = line.strip_prefix("Manufacturer:") {
                    vendor = v.trim().to_string();
                } else if let Some(m) = line.strip_prefix("Model:") {
                    model = m.trim().to_string();
                } else if let Some(r) = line.strip_prefix("Revision:") {
                    revision = r.trim().to_string();
                }
            }
        }
        for (what, cmd, prefix) in [
            (&mut vendor, "AT+CGMI", "+CGMI:"),
            (&mut model, "AT+CGMM", "+CGMM:"),
            (&mut revision, "AT+CGMR", "+CGMR:"),
        ] {
            if what.is_empty() {
                *what = self.at.cmd(cmd, quick).map(|r| first_info_value(&r, prefix)).unwrap_or_default();
            }
        }
        if vendor.is_empty() || revision.is_empty() {
            if let Some(told) = self.qmi.as_mut().and_then(Qmi::device_identity) {
                for (what, by_qmi) in [(&mut vendor, told.manufacturer), (&mut model, told.model), (&mut revision, told.revision)] {
                    if what.is_empty() {
                        *what = by_qmi;
                    }
                }
            }
        }
        split_modem_label_parts(&vendor, &model, &revision, &self.usb_name)
    }

    /// What the modem calls itself, maker and model: by `ATI`, by the 3GPP commands for
    /// each (`+CGMI`, `+CGMM`, `+CGMR`), by QMI, and failing those by its name on the USB bus.
    pub fn model(&mut self) -> String {
        let (vendor, model) = self.model_parts();
        super::discover::joined(&vendor, &model)
    }

    /// Send any command and return the modem's answer as it came (for people, not for the node).
    pub fn raw(&mut self, line: &str, timeout: Duration) -> Result<String, String> {
        self.at.raw(line, timeout)
    }

    /* ---------------------------------------------------------------- radio and network */

    pub fn radio(&mut self) -> Result<Radio, String> {
        if let Some(r) = self.qmi.as_mut().and_then(Qmi::operating_mode) {
            return Ok(r);
        }
        let reply = self.at.cmd("AT+CFUN?", QUICK)?;
        let level = reply.first("+CFUN:").and_then(|l| fields(l)[0].parse::<u8>().ok());
        Ok(match level.ok_or("unreadable +CFUN answer")? {
            1 => Radio::On,
            4 => Radio::Flight,
            _ => Radio::Off,
        })
    }

    /// Switch the radio on, or off the way flight mode does (the card stays readable).
    pub fn set_radio(&mut self, on: bool) -> Result<(), String> {
        if let Some(qmi) = &mut self.qmi {
            if qmi.set_operating_mode(on).is_ok() {
                return Ok(());
            }
        }
        let level = if on { 1 } else { 4 };
        self.at.cmd(&format!("AT+CFUN={level}"), Duration::from_secs(10)).map(drop)
    }

    pub fn service(&mut self) -> Result<Service, String> {
        let reply = self.at.cmd("AT+CEREG?", QUICK)?;
        // +CEREG: <n>,<stat>[,<tac>,<ci>[,<AcT>]]
        let f = fields(reply.first("+CEREG:").ok_or("unreadable +CEREG answer")?);
        Ok(match f.get(1).and_then(|stat| stat.parse::<u8>().ok()) {
            Some(stat @ (1 | 5)) => Service::Registered(Cell {
                tac: f.get(2).unwrap_or(&"").to_string(),
                ci: f.get(3).unwrap_or(&"").to_string(),
                plmn: self.serving_plmn(),
                roaming: stat == 5,
            }),
            Some(3) => Service::Denied,
            Some(_) => Service::Searching,
            None => return Err("unreadable +CEREG answer".into()),
        })
    }

    fn serving_plmn(&mut self) -> Option<String> {
        // +COPS: <mode>,<format>,"<oper>"[,<AcT>]: only the numeric format names the PLMN.
        let reply = self.at.cmd("AT+COPS?", Duration::from_secs(3)).ok()?;
        let f = fields(reply.first("+COPS:")?);
        let oper = *f.get(2)?;
        (matches!(oper.len(), 5 | 6) && oper.bytes().all(|b| b.is_ascii_digit())).then(|| oper.to_string())
    }

    /* ---------------------------------------------------------------- packet data contexts */

    /// Whether context `cid` is active; `None` when the modem did not say.
    pub fn context_active(&mut self, cid: u8) -> Option<bool> {
        if let Some(qmi) = &mut self.qmi {
            if qmi.has_wds_bearer() {
                return qmi.wds_context_active();
            }
        }
        let reply = self.at.cmd("AT+CGACT?", QUICK).ok()?;
        let cid = cid.to_string();
        let active = reply.info("+CGACT:").map(fields).any(|f| f[0] == cid && f.get(1) == Some(&"1"));
        Some(active)
    }

    /// Bring up context `cid` as the IMS bearer on `apn` and report `(ifname, addresses)`.
    pub fn context_up(
        &mut self,
        cid: u8,
        apn: &str,
        preferred_iface: &str,
    ) -> Result<(String, ContextAddrs), String> {
        let ifname = resolve_ims_netdev(preferred_iface, &self.owned_netdevs);
        let addrs = if let Some(qmi) = &mut self.qmi {
            qmi.wds_context_up(apn, &ifname)?
        } else {
            if self.context_active(cid) != Some(true) {
                let define_ext = format!("AT+CGDCONT={cid},\"IPV4V6\",\"{apn}\",\"\",0,0,0,0,1,1");
                let define_basic = format!("AT+CGDCONT={cid},\"IPV4V6\",\"{apn}\"");
                self.at
                    .cmd(&define_ext, Duration::from_secs(6))
                    .or_else(|_| self.at.cmd(&define_basic, Duration::from_secs(6)))
                    .map_err(|e| format!("IMS bearer configuration rejected ({e})"))?;
                self.at
                    .cmd(&format!("AT+CGACT=1,{cid}"), Duration::from_secs(12))
                    .map_err(|e| format!("Carrier rejected IMS PDN ({e})"))?;
            }
            let reply = self
                .at
                .cmd(&format!("AT+CGCONTRDP={cid}"), Duration::from_secs(6))
                .map_err(|e| format!("CGCONTRDP failed: {e}"))?;
            let addrs = parse_cgcontrdp(&reply, cid);
            if !addrs.pcscf.is_empty() {
                // Arm the data netdev only after the PDP context is active so `ndo_open` binds
                // its data channel to a live bearer rather than an inactive CID.
                let _ = netdev_up(&ifname, true);
            }
            addrs
        };
        self.bearer_ifname.clone_from(&ifname);
        if addrs.pcscf.is_empty() {
            self.context_down(cid);
            return Err("No P-CSCF provided by carrier".into());
        }
        Ok((ifname, addrs))
    }

    pub fn context_down(&mut self, cid: u8) {
        if let Some(qmi) = &mut self.qmi {
            qmi.wds_context_down();
        } else if self.context_active(cid) == Some(true) {
            let _ = self.at.cmd(&format!("AT+CGACT=0,{cid}"), Duration::from_secs(6));
        }
        let ifname = std::mem::take(&mut self.bearer_ifname);
        if !ifname.is_empty() {
            netdev_down(&ifname);
        }
    }

    /* ---------------------------------------------------------------- identity */

    /// The equipment identity.
    pub fn imei(&mut self) -> Option<String> {
        if let Some(imei) = self.qmi.as_mut().and_then(Qmi::imei) {
            return Some(imei);
        }
        if let Ok(reply) = self.at.cmd("AT+CGSN", Duration::from_secs(2)) {
            if let Some(d) = digit_run(reply.text(), 14, 16) {
                return Some(d.to_string());
            }
        }
        let ati = self.at.cmd("ATI", Duration::from_secs(2)).ok()?;
        ati.text()
            .lines()
            .find_map(|l| l.trim().strip_prefix("IMEI:"))
            .and_then(|v| digit_run(v, 14, 16))
            .map(str::to_string)
    }

    pub fn imsi(&mut self) -> Option<String> {
        let reply = self.at.cmd("AT+CIMI", QUICK).ok()?;
        digit_run(reply.text(), 5, 16).map(str::to_string)
    }

    /// The ICCID of the card as the modem sees it now.
    pub fn iccid(&mut self) -> Option<String> {
        if let Some(iccid) = self.read_binary(card::EF_ICCID, 10).and_then(|raw| card::decode_iccid(&raw)) {
            return Some(iccid);
        }
        // Modems without restricted SIM access have a command of their vendor's for it.
        ["AT+CCID", "AT+ICCID", "AT+QCCID", "AT^ICCID?", "AT+ZICCID?"].iter().find_map(|cmd| {
            let reply = self.at.cmd(cmd, Duration::from_secs(3)).ok()?;
            reply.text()
                .split(|ch: char| !ch.is_ascii_hexdigit())
                .filter(|field| (18..=22).contains(&field.len()))
                .map(|field| field.trim_end_matches(['F', 'f']))
                .find(|field| field.len() >= 18 && field.as_bytes()[0].is_ascii_digit())
                .map(str::to_ascii_uppercase)
        })
    }

    /// The service centre the modem sends short messages through.
    pub fn smsc(&mut self) -> Option<String> {
        let reply = self.at.cmd("AT+CSCA?", Duration::from_secs(5)).ok()?;
        let number = *fields(reply.first("+CSCA:")?).first()?;
        // Modems set to the UCS2 character set give the number as UTF-16 in hex.
        let number = ucs2_digits(number).unwrap_or_else(|| number.to_string());
        let plain = number.strip_prefix('+').unwrap_or(&number);
        (number.len() >= 4 && plain.bytes().all(|b| b.is_ascii_digit())).then_some(number)
    }

    /// `READ BINARY` of an elementary file through the modem's own card access (`+CRSM`).
    pub fn read_binary(&mut self, file: u16, len: u8) -> Option<Vec<u8>> {
        self.restricted(&format!("AT+CRSM=176,{file},0,0,{len}")).ok()
    }

    /// `READ RECORD` of a linear file. `Err` carries the status word of a card that refused.
    pub fn read_record(&mut self, file: u16, record: u8) -> Result<Vec<u8>, Option<(u8, u8)>> {
        match self.restricted(&format!("AT+CRSM=178,{file},{record},4,0")) {
            // Wrong length: the card names the record size.
            Err(Some((0x6C, size))) => self.restricted(&format!("AT+CRSM=178,{file},{record},4,{size}")),
            other => other,
        }
    }

    fn restricted(&mut self, cmd: &str) -> Result<Vec<u8>, Option<(u8, u8)>> {
        // +CRSM: <sw1>,<sw2>[,<response>]
        let reply = self.at.cmd(cmd, QUICK).map_err(|_| None)?;
        let f = fields(reply.first("+CRSM:").ok_or(None)?);
        let sw = |i: usize| f.get(i).and_then(|v| v.parse::<u8>().ok());
        let (sw1, sw2) = sw(0).zip(sw(1)).ok_or(None)?;
        if !card::sw_ok(sw1, sw2) {
            return Err(Some((sw1, sw2)));
        }
        f.get(2).and_then(|data| hex::decode(data)).ok_or(None)
    }

    /// Physical SIM slot presence / electrical health, via QMI UIM when available or `AT+CPIN?`.
    pub fn raw_slot_state(&mut self) -> RawSlotState {
        if let Some(state) = self.qmi.as_mut().and_then(Qmi::slot_state) {
            return state;
        }
        let Ok(raw) = self.at.raw("AT+CPIN?", QUICK) else {
            return RawSlotState::PortLost;
        };
        let upper = raw.to_ascii_uppercase();
        if upper.contains("+CPIN:") {
            RawSlotState::Present
        } else if upper.contains("NOT INSERTED") || upper.contains("+CME ERROR: 10") {
            RawSlotState::Absent
        } else if upper.contains("SIM BUSY") || upper.contains("+CME ERROR: 14") {
            RawSlotState::Busy
        } else if upper.contains("SIM FAILURE")
            || upper.contains("SIM WRONG")
            || upper.contains("+CME ERROR: 13")
            || upper.contains("+CME ERROR: 15")
        {
            RawSlotState::Fault(CardFault::NoAtr)
        } else {
            RawSlotState::Busy
        }
    }

    /// The USIM and ISIM application identifiers, from QMI UIM card status when available, else
    /// from EF_DIR through the modem's card access (`+CRSM`).
    pub fn applications(&mut self) -> Option<(Vec<u8>, Vec<u8>)> {
        if let Some(aids) = self.qmi.as_mut().and_then(Qmi::card_applications) {
            return Some(aids);
        }
        let first = self.read_record(card::EF_DIR, 1).ok()?;
        let mut first = Some(first);
        Some(card::applications(|n| match first.take() {
            Some(rec) => Some(rec),
            None => self.read_record(card::EF_DIR, n).ok(),
        }))
    }

    /* ---------------------------------------------------------------- short messages over NAS */

    fn pdu_mode(&mut self) -> Result<(), String> {
        if !self.pdu_mode {
            self.at.cmd("AT+CMGF=0", QUICK)?;
            // Select combined `"MT"` (`ME` + `SM`) storage when supported so messages routed by
            // QMI WMS into `"SM"` are never missed when the modem defaults `<mem1>` to `"ME"`.
            let _ = self.at.cmd("AT+CPMS=\"MT\",\"MT\",\"MT\"", QUICK);
            self.pdu_mode = true;
        }
        Ok(())
    }

    /// Submit an SMS-SUBMIT `tpdu` through the service centre the modem has from the card.
    /// Returns the message reference the network was given.
    pub fn sms_send(&mut self, tpdu: &[u8]) -> Result<u8, String> {
        self.pdu_mode()?;
        // `00`: no service centre address in front, use the modem's.
        let body = format!("00{}", hex::encode_upper(tpdu));
        let sent = self
            .at
            .cmd_with_body(&format!("AT+CMGS={}", tpdu.len()), &body, Duration::from_secs(60));
        if sent.is_err() {
            self.pdu_mode = false;
        }
        Ok(sent?.first("+CMGS:").and_then(|l| fields(l)[0].parse().ok()).unwrap_or(0))
    }

    /// The messages received and not yet read that sit in the modem's store.
    pub fn sms_unread(&mut self) -> Result<Vec<StoredSms>, String> {
        self.pdu_mode()?;
        let reply = self.at.cmd("AT+CMGL=0", Duration::from_secs(10))?;
        let list = parse_cmgl(&reply);
        if list.is_none() {
            // Not the PDU-mode listing: something set the modem back to text mode.
            self.pdu_mode = false;
        }
        list.ok_or_else(|| "unreadable +CMGL answer".to_string())
    }

    pub fn sms_delete(&mut self, index: u32) {
        let _ = self.at.cmd(&format!("AT+CMGD={index}"), Duration::from_secs(6));
    }

    /* ---------------------------------------------------------------- the card */

    /// Power the card down and up again, by taking the modem to minimum functionality and
    /// back, so that it reads the card afresh (after a profile switch). The radio comes back
    /// on, or stays off (flight mode) with `radio_on` false. Returns once the card can be read.
    ///
    /// What the radio returns to is the caller's to say, not read here: a modem's own stack
    /// passes through other levels while it re-reads a card, and one of those must not stick.
    pub fn restart_card(&mut self, radio_on: bool) -> Result<(), String> {
        self.at.hold()?;
        let cycled = (|| -> Result<(), String> {
            self.at.raw("AT+CFUN=0", Duration::from_secs(20))?;
            std::thread::sleep(Duration::from_millis(600));
            let level = if radio_on { 1 } else { 4 };
            self.at.raw(&format!("AT+CFUN={level}"), Duration::from_secs(25))?;
            for _ in 0..15 {
                std::thread::sleep(Duration::from_millis(400));
                if self.read_binary(card::EF_ICCID, 10).is_some() {
                    // The modem reads the rest of the card right after.
                    std::thread::sleep(Duration::from_secs(1));
                    break;
                }
            }
            Ok(())
        })();
        self.pdu_mode = false;
        self.at.release();
        cycled
    }

    /// One APDU through `+CSIM` (`session` 0) or `+CGLA`, learning each command's quoting form
    /// independently and refusing to replay stateful APDUs on timeouts or card-level errors.
    fn apdu(&mut self, session: u8, apdu: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
        let hex = hex::encode_upper(apdu);
        let (idx, head, prefix) = match session {
            0 => (0usize, format!("AT+CSIM={}", hex.len()), "+CSIM:"),
            n => (1usize, format!("AT+CGLA={n},{}", hex.len()), "+CGLA:"),
        };
        let (initial_quoted, learned) = self.apdu_dialect[idx];
        let parse_reply = |raw: &str| -> Result<Vec<u8>, String> {
            let line = raw
                .lines()
                .find_map(|l| l.trim().strip_prefix(prefix))
                .map(str::trim)
                .ok_or_else(|| format!("malformed APDU response: {}", raw.trim()))?;
            hex::decode(fields(line).get(1).copied().unwrap_or(""))
                .filter(|rx| rx.len() >= 2)
                .ok_or_else(|| format!("malformed APDU response: {}", raw.trim()))
        };

        let first_cmd = if initial_quoted {
            format!("{head},\"{hex}\"")
        } else {
            format!("{head},{hex}")
        };
        let first_raw = self.at.raw(&first_cmd, timeout)?;
        if first_raw.lines().rev().map(str::trim).any(|l| l == "OK") {
            let rx = parse_reply(&first_raw)?;
            self.apdu_dialect[idx] = (initial_quoted, true);
            return Ok(rx);
        }
        let first_err = first_raw
            .lines()
            .rev()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("APDU command rejected")
            .to_string();
        if learned || !can_retry_apdu_quoting(&first_raw, prefix) {
            return Err(first_err);
        }

        let alt_quoted = !initial_quoted;
        let second_cmd = if alt_quoted {
            format!("{head},\"{hex}\"")
        } else {
            format!("{head},{hex}")
        };
        let second_raw = self.at.raw(&second_cmd, timeout)?;
        if second_raw.lines().rev().map(str::trim).any(|l| l == "OK") {
            let rx = parse_reply(&second_raw)?;
            self.apdu_dialect[idx] = (alt_quoted, true);
            return Ok(rx);
        }
        Err(first_err)
    }
}

impl CardLink for Baseband {
    fn transmit(&mut self, apdu: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
        if let Some(answer) = self.at.apdu(apdu, timeout) {
            return answer;
        }
        if let Some(qmi) = &mut self.qmi {
            return qmi.send_apdu(None, apdu, timeout);
        }
        self.apdu(0, apdu, timeout)
    }

    fn open_session(&mut self, aid: &[u8]) -> Option<Result<u8, String>> {
        if let Some(qmi) = &mut self.qmi {
            return Some(qmi.open_logical_channel(aid));
        }
        let cmd = format!("AT+CCHO=\"{}\"", hex::encode_upper(aid));
        match self.at.cmd(&cmd, Duration::from_secs(5)) {
            Ok(reply) => Some(parse_ccho(&reply).ok_or_else(|| "malformed +CCHO reply".to_string())),
            Err(e) => Some(Err(e)),
        }
    }

    fn transmit_session(&mut self, session: u8, apdu: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
        if let Some(qmi) = &mut self.qmi {
            return qmi.send_apdu(Some(session), apdu, timeout);
        }
        self.apdu(session, apdu, timeout)
    }

    fn close_session(&mut self, session: u8) {
        if let Some(qmi) = &mut self.qmi {
            qmi.close_logical_channel(session);
            return;
        }
        let _ = self.at.cmd(&format!("AT+CCHC={session}"), Duration::from_secs(3));
    }

    fn prefers_managed_channels(&self) -> bool {
        self.qmi.is_some()
    }

    fn begin(&mut self) -> Result<(), String> {
        self.at.hold()
    }

    fn end(&mut self) {
        self.at.release();
    }
}

/* ------------------------------------------------------------------ answers */

fn first_info_value(reply: &Reply, prefix: &str) -> String {
    if let Some(v) = reply.first(prefix) {
        return v.trim().trim_matches('"').trim().to_string();
    }
    reply
        .text()
        .lines()
        .map(str::trim)
        .find(|l| {
            !l.is_empty()
                && *l != "OK"
                && !l.starts_with("AT+")
                && *l != "ATI"
                && !l.starts_with("+GCAP:")
        })
        .unwrap_or("")
        .trim_matches('"')
        .trim()
        .to_string()
}

fn clean_vendor_name(raw: &str) -> String {
    let s = raw.trim().trim_matches('"').trim();
    if s.is_empty() || s.bytes().all(|b| b.is_ascii_digit()) || s.eq_ignore_ascii_case("unknown") {
        return String::new();
    }
    let upper = s.to_ascii_uppercase();
    if upper.starts_with("QUALCOMM") {
        "Qualcomm".into()
    } else if upper.starts_with("ZTE") {
        "ZTE".into()
    } else if upper.starts_with("QUECTEL") {
        "Quectel".into()
    } else if upper.starts_with("FIBOCOM") {
        "Fibocom".into()
    } else if upper.starts_with("HUAWEI") {
        "Huawei".into()
    } else if upper.starts_with("SIMCOM") {
        "SIMCom".into()
    } else if upper.starts_with("SIERRA") {
        "Sierra Wireless".into()
    } else if upper.starts_with("TELIT") {
        "Telit".into()
    } else {
        s.to_string()
    }
}

fn is_meaningful_model_token(tok: &str) -> bool {
    let t = tok.trim().trim_matches('"').trim();
    t.len() >= 3
        && !t.bytes().all(|b| b.is_ascii_digit())
        && !t.eq_ignore_ascii_case("unknown")
        && !t.eq_ignore_ascii_case("bar gadget")
        && !t.eq_ignore_ascii_case("foo inc.")
}

/// A modem's name from what it says about itself. Makers are written the way they write
/// themselves; a model that says nothing (a bare number, a gadget driver's placeholder)
/// gives way to the first word of the firmware revision, and that to the name on the USB bus.
pub(crate) fn split_modem_label_parts(
    vendor: &str,
    model: &str,
    revision: &str,
    usb_name: &str,
) -> (String, String) {
    let vendor = clean_vendor_name(vendor);
    let raw_model = model.trim().trim_matches('"').trim();
    let rev_token = revision
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-');

    let chosen_model = if is_meaningful_model_token(raw_model) {
        raw_model.to_string()
    } else if is_meaningful_model_token(rev_token) {
        rev_token.to_string()
    } else if is_meaningful_model_token(usb_name) {
        usb_name.trim().to_string()
    } else {
        String::new()
    };
    (vendor, chosen_model)
}

#[cfg(test)]
pub(crate) fn format_modem_label(vendor: &str, model: &str, revision: &str, usb_name: &str) -> String {
    let (v, m) = split_modem_label_parts(vendor, model, revision, usb_name);
    super::discover::joined(&v, &m)
}

/// A decimal number given as UTF-16 code units in hex (`002B0034...`), as text.
fn ucs2_digits(raw: &str) -> Option<String> {
    if raw.len() < 12 || !raw.len().is_multiple_of(4) {
        return None;
    }
    let text: String = hex::decode(raw)?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|unit| (unit[0] == 0).then(|| char::from(unit[1])))
        .collect::<Option<_>>()?;
    let plain = text.strip_prefix('+').unwrap_or(&text);
    plain.bytes().all(|b| b.is_ascii_digit()).then_some(text)
}

/// The session id `+CCHO` opened: `+CCHO: <id>`, or the bare number TS 27.007 §8.45 also allows.
fn parse_ccho(reply: &Reply) -> Option<u8> {
    let bare = || {
        reply
            .text()
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()))
    };
    let id = reply.first("+CCHO:").or_else(bare)?.parse::<u8>().ok()?;
    (1..=19).contains(&id).then_some(id)
}

/// An address as TS 27.007 writes it: dotted decimal for IPv4 (optionally followed by the
/// mask) and for IPv6 (sixteen numbers, or thirty-two with the mask), or colon-hex IPv6.
fn parse_3gpp_ip(text: &str) -> Option<IpAddr> {
    if text.contains(':') {
        return text.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    let octets: Vec<u8> = text.split('.').map(|p| p.parse::<u8>().ok()).collect::<Option<_>>()?;
    match octets.len() {
        4 | 8 => Some(IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))),
        16 | 32 => <[u8; 16]>::try_from(&octets[..16]).ok().map(|b| IpAddr::V6(Ipv6Addr::from(b))),
        _ => None,
    }
}

/// `+CGCONTRDP: <cid>,<bearer>,<apn>,<address and mask>,<gw>,<dns1>,<dns2>,<pcscf1>,<pcscf2>...`,
/// one line per address family.
fn parse_cgcontrdp(reply: &Reply, cid: u8) -> ContextAddrs {
    let mut out = ContextAddrs::default();
    let cid = cid.to_string();
    for f in reply.info("+CGCONTRDP:").map(fields).filter(|f| f[0] == cid) {
        match f.get(3).and_then(|a| parse_3gpp_ip(a)) {
            Some(IpAddr::V4(v4)) if !v4.is_unspecified() => out.local4 = Some(v4),
            Some(IpAddr::V6(v6)) if !v6.is_unspecified() => out.local6 = Some(v6),
            _ => {}
        }
        for ip in [7, 8].iter().filter_map(|&i| parse_3gpp_ip(f.get(i)?)) {
            let usable = match ip {
                IpAddr::V4(v4) => !v4.is_unspecified(),
                IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_unicast_link_local(),
            };
            let same_family = out.pcscf.first().is_none_or(|first| first.is_ipv4() == ip.is_ipv4());
            if usable && same_family && !out.pcscf.contains(&ip) {
                out.pcscf.push(ip);
            }
        }
    }
    out
}

/// The PDU-mode listing `+CMGL: <index>,<stat>,[<alpha>],<length>` with the PDU on the next
/// line. `None` when a line is not of that form (the text-mode listing).
fn parse_cmgl(reply: &Reply) -> Option<Vec<StoredSms>> {
    let mut out = Vec::new();
    let mut lines = reply.text().lines().map(str::trim);
    while let Some(line) = lines.next() {
        let Some(head) = line.strip_prefix("+CMGL:") else {
            continue;
        };
        let f = fields(head);
        let index = f[0].parse().ok()?;
        f.get(1)?.parse::<u8>().ok()?;
        let pdu = hex::decode(lines.next()?)?;
        // The service centre address comes first, behind its length.
        let tpdu = pdu.get(1 + usize::from(*pdu.first()?)..)?.to_vec();
        out.push(StoredSms {
            index,
            tpdu,
        });
    }
    Some(out)
}

/// Only a pure AT parser syntax rejection (before any `+CSIM:` / `+CGLA:` payload reached or
/// returned from the card) permits trying the alternate quoting form. Card/SIM runtime errors
/// (`SIM busy`, `SIM failure`, `SIM not inserted`, timeouts) must NEVER replay a stateful APDU.
fn can_retry_apdu_quoting(raw: &str, prefix: &str) -> bool {
    if raw
        .lines()
        .any(|l| l.trim().to_ascii_uppercase().starts_with(prefix))
    {
        return false;
    }
    let Some(final_line) = raw.lines().rev().map(str::trim).find(|l| !l.is_empty()) else {
        return false;
    };
    if final_line.eq_ignore_ascii_case("ERROR") {
        return true;
    }
    let lower = final_line.to_ascii_lowercase();
    let Some(reason) = lower.strip_prefix("+cme error:").map(str::trim) else {
        return false;
    };
    reason.contains("syntax")
        || reason.contains("invalid")
        || reason.contains("incorrect parameters")
        || matches!(reason, "4" | "21" | "25" | "50")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modem::at::tests::Scripted;

    fn modem(answers: &[(&'static str, &'static str)]) -> Baseband {
        Baseband {
            at: Scripted::at(answers),
            qmi: None,
            owned_netdevs: Vec::new(),
            bearer_ifname: String::new(),
            usb_name: String::new(),
            usb_serial: String::new(),
            apdu_dialect: [(true, false); 2],
            pdu_mode: false,
        }
    }

    /// The answers of a ZTE MF932's modem, roaming with a Croatian profile (identities replaced).
    const MF932: &[(&str, &str)] = &[
        ("AT+CFUN?", "\r\n+CFUN: 1\r\n\r\nOK\r\n"),
        ("AT+CEREG?", "\r\n+CEREG: 2,5,\"F605\",\"0A2DC03D\",7,1\r\n\r\nOK\r\n"),
        ("AT+COPS?", "\r\n+COPS: 0,2,\"46001\",7,1\r\n\r\nOK\r\n"),
        ("AT+CGACT?", "\r\n+CGACT: 1,1\r\n+CGACT: 2,0\r\n\r\nOK\r\n"),
        ("AT+CGSN", "\r\n+CGSN: 356938035643809\r\n\r\nOK\r\n"),
        ("AT+CIMI", "\r\n+CIMI: 219101120413718\r\n\r\nOK\r\n"),
        ("AT+CSCA?", "\r\n+CSCA: \"+385910401\",145\r\n\r\nOK\r\n"),
        ("AT+CRSM=176,12258,0,0,10", "\r\n+CRSM: 144,0,98830103000000207891\r\n\r\nOK\r\n"),
        (
            "AT+CRSM=178,12032,1,4,0",
            "\r\n+CRSM: 144,0,61184F10A0000000871002FFFFFFFF89312E30FF50045553494DFFFFFFFFFFFFFF\r\n\r\nOK\r\n",
        ),
        ("AT+CRSM=178,12032,2,4,0", "\r\n+CRSM: 106,131\r\n\r\nOK\r\n"),
        ("AT+CSIM=14,\"", "\r\n+CME ERROR: command syntax error\r\n"),
        ("AT+CSIM=14,00A40004023F00", "\r\n+CSIM: 4,612B\r\n\r\nOK\r\n"),
        ("AT+CSIM=10,00C000002B", "\r\n+CSIM: 4,9000\r\n\r\nOK\r\n"),
        ("AT+CCHO=", "\r\n+CCHO: 2\r\n\r\nOK\r\n"),
        ("AT+CMGF=0", "\r\nOK\r\n"),
        ("AT+CPMS=\"MT\",\"MT\",\"MT\"", "\r\n+CPMS: 1,63,1,63,1,63\r\n\r\nOK\r\n"),
        (
            "AT+CMGL=0",
            "\r\n+CMGL: 1,0,\"\",24\r\n0791448720003023240B914477581006F500006221804163714005C8329BFD06\r\n\r\nOK\r\n",
        ),
    ];

    #[test]
    fn typed_operations_read_what_a_real_modem_says() {
        let mut bb = modem(MF932);
        assert_eq!(bb.radio(), Ok(Radio::On));
        let cell = Cell {
            plmn: Some("46001".into()),
            tac: "F605".into(),
            ci: "0A2DC03D".into(),
            roaming: true,
        };
        assert_eq!(bb.service(), Ok(Service::Registered(cell)));
        assert_eq!(bb.context_active(1), Some(true));
        assert_eq!(bb.context_active(2), Some(false));
        assert_eq!(bb.imei().as_deref(), Some("356938035643809"));
        assert_eq!(bb.imsi().as_deref(), Some("219101120413718"));
        assert_eq!(bb.smsc().as_deref(), Some("+385910401"));
        assert_eq!(bb.iccid().as_deref(), Some("89381030000000028719"));
        let (usim, isim) = bb.applications().unwrap();
        assert_eq!(hex::encode_upper(&usim), "A0000000871002FFFFFFFF89312E30FF");
        assert!(isim.is_empty());
        assert_eq!(bb.open_session(&usim), Some(Ok(2)));

        // This modem takes the APDU without quotes: learned on the first one, kept after.
        assert_eq!(bb.apdu_dialect[0], (true, false));
        let select_mf = [0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00];
        let rx = card::exchange(&mut bb, &card::Channel::BASIC, &select_mf, QUICK).unwrap();
        assert_eq!(rx, [0x90, 0x00]);
        assert_eq!(bb.apdu_dialect[0], (false, true));
        // `CGLA` quoting remains independent until learned on its own.
        assert_eq!(bb.apdu_dialect[1], (true, false));

        let unread = bb.sms_unread().unwrap();
        assert_eq!(unread.len(), 1);
        assert_eq!((unread[0].index, unread[0].tpdu.len()), (1, 24));
        assert_eq!(unread[0].tpdu[0], 0x24);
    }

    #[test]
    fn iccid_preserves_internal_hex_digits_across_modem_reads() {
        let mut modem = modem(&[
            ("AT+CRSM=176,12258,0,0,10", "\r\n+CRSM: 144,0,9868001F32547698C021\r\nOK\r\n"),
            ("AT+CRSM=176,12258,0,0,10", "\r\nERROR\r\n"),
            ("AT+ZICCID?", "\r\n+ZICCID: \"898600f1234567890c12\"\r\nOK\r\n"),
        ]);
        let expected = Some("898600F1234567890C12");
        assert_eq!(modem.iccid().as_deref(), expected);
        assert_eq!(modem.iccid().as_deref(), expected);
    }

    #[test]
    fn other_answers_modems_give() {
        let mut bb = modem(&[
            ("AT+CFUN?", "AT+CFUN?\r\r\n+CFUN: 4,0\r\n\r\nOK\r\n"),
            ("AT+CEREG?", "\r\n+CEREG: 0,2\r\n\r\nOK\r\n"),
            ("AT+CSCA?", "\r\n+CSCA: \"002B003300380035003900310030003400300031\",145\r\n\r\nOK\r\n"),
            ("AT+CCHO=", "\r\n3\r\n\r\nOK\r\n"),
            ("AT+CRSM=176,12258,0,0,10", "\r\n+CME ERROR: 10\r\n"),
            ("AT+CCID", "\r\nERROR\r\n"),
            ("AT+ICCID", "\r\n+ICCID: 89385100000000000019\r\n\r\nOK\r\n"),
            ("AT+CMGF=0", "\r\nOK\r\n"),
            ("AT+CPMS=\"MT\",\"MT\",\"MT\"", "\r\nERROR\r\n"),
            ("AT+CMGL=0", "\r\n+CMGL: 1,\"REC UNREAD\",\"+3859100000\",,\"22/12/08\"\r\nhello\r\n\r\nOK\r\n"),
            ("AT+CGACT?", "\r\n+CGACT: 2,1\r\n\r\nOK\r\n"),
            ("AT+CGACT=0,2", "\r\nOK\r\n"),
            ("AT+CGCONTRDP=2", "\r\n+CGCONTRDP: 2,5,\"ims\",\"10.0.0.2.255.255.255.255\"\r\n\r\nOK\r\n"),
        ]);
        assert_eq!(bb.radio(), Ok(Radio::Flight));
        assert_eq!(bb.service(), Ok(Service::Searching));
        assert_eq!(bb.smsc().as_deref(), Some("+385910401"));
        assert_eq!(bb.open_session(&[0xA0; 7]), Some(Ok(3)));
        assert_eq!(bb.iccid().as_deref(), Some("89385100000000000019"));
        assert!(bb.sms_unread().is_err() && !bb.pdu_mode);
        // A bearer without a P-CSCF is of no use to IMS, and is not left up.
        assert_eq!(bb.context_up(2, "ims", "wan9").unwrap_err(), "No P-CSCF provided by carrier");

        assert_eq!(Service::Denied, modem(&[("AT+CEREG?", "+CEREG: 2,3\r\nOK\r\n")]).service().unwrap());
        assert_eq!(
            modem(&[("AT+CEREG?", "+CEREG: 0,1\r\nOK\r\n"), ("AT+COPS?", "ERROR\r\n")])
                .service()
                .unwrap(),
            Service::Registered(Cell {
                roaming: false,
                ..Default::default()
            })
        );
        assert!(modem(&[("AT+CEREG?", "ERROR\r\n")]).service().is_err());
    }

    #[test]
    fn kat_cgcontrdp_addresses_and_pcscf() {
        let parse = |text: &str| parse_cgcontrdp(&Reply::for_test(text), 2);
        let v6 = "+CGCONTRDP: 2,6,\"ims\",\"36.14.0.1.0.0.0.0.0.0.0.0.0.0.0.2.255.255.255.255.255.255.255.255.0.0.0.0.0.0.0.0\",\"\",\"\",\"\",\"36.14.1.2.0.0.0.0.0.0.0.0.0.0.0.9\",\"36.14.1.2.0.0.0.0.0.0.0.0.0.0.0.10\",1\r\nOK\r\n";
        let info = parse(v6);
        assert!(info.local4.is_none());
        assert_eq!(info.local6, Some("240e:1::2".parse().unwrap()));
        assert_eq!(info.pcscf, ["240e:102::9".parse::<IpAddr>().unwrap(), "240e:102::a".parse().unwrap()]);

        // Dual-stack bearers report one line per family.
        let dual = "+CGCONTRDP: 2,5,\"ims\",\"10.20.30.40.255.255.255.255\",\"\",\"\",\"\",\"10.1.1.1\",\"10.1.1.2\"\r\n\
                    +CGCONTRDP: 2,5,\"ims\",\"254.128.0.0.0.0.0.0.0.0.0.0.0.0.0.7.255.255.255.255.255.255.255.255.0.0.0.0.0.0.0.0\",\"\",\"\",\"\",\"36.14.1.2.0.0.0.0.0.0.0.0.0.0.0.9\"\r\nOK\r\n";
        let info = parse(dual);
        assert_eq!(info.local4, Some(Ipv4Addr::new(10, 20, 30, 40)));
        assert!(info.local6.is_some_and(|a| a.is_unicast_link_local()));
        assert_eq!(info.pcscf, ["10.1.1.1".parse::<IpAddr>().unwrap(), "10.1.1.2".parse().unwrap()]);

        // An IPv4-only bearer as a roaming MF932 reports it: address and mask in one field.
        let roam = "+CGCONTRDP: 2,6,\"ims.MNC015.MCC234.GPRS\",\"10.137.230.168.255.0.0.0\",,\"0.0.0.0\",\"0.0.0.0\",\"10.128.120.18\",\"10.128.120.82\"\r\n\r\nOK\r\n";
        let info = parse(roam);
        assert_eq!(info.local4, Some(Ipv4Addr::new(10, 137, 230, 168)));
        assert_eq!(info.local6, None);
        assert_eq!(info.pcscf, ["10.128.120.18".parse::<IpAddr>().unwrap(), "10.128.120.82".parse().unwrap()]);

        // Another context's line is not ours.
        assert_eq!(parse("+CGCONTRDP: 1,5,\"internet\",\"10.9.9.9\",,,,\"10.1.1.1\"\r\nOK\r\n"), ContextAddrs::default());
    }

    #[test]
    fn format_modem_label_handles_qualcomm_zte_and_usb_modems() {
        assert_eq!(
            format_modem_label(
                "QUALCOMM INCORPORATED",
                "4094",
                "UFI003_CT 20211210  1  [Nov 04 2016 02:00:00]",
                ""
            ),
            "Qualcomm UFI003_CT"
        );
        assert_eq!(format_modem_label("ZTE", "", "", ""), "ZTE");
        assert_eq!(format_modem_label("Quectel_Ltd", "RM500U-CN", "", ""), "Quectel RM500U-CN");
        assert_eq!(format_modem_label("1", "0", "", "Quectel EG25-G"), "Quectel EG25-G");
    }

    #[test]
    fn stateful_apdu_is_never_replayed_on_sim_busy_or_after_dialect_is_learned() {
        // 1. SIM busy (`+CME ERROR: 14`) on unlearned port must NOT flip quoting or replay the APDU!
        // `Scripted` panics if an unexpected unquoted command is sent, proving zero replay.
        let mut busy_bb = modem(&[("AT+CGLA=1,14,\"00880081021122\"", "\r\n+CME ERROR: 14\r\n")]);
        let aka_stub = [0x00, 0x88, 0x00, 0x81, 0x02, 0x11, 0x22];
        let err = busy_bb.transmit_session(1, &aka_stub, QUICK).unwrap_err();
        assert!(err.contains("+CME ERROR: 14"), "unexpected error: {err}");
        assert_eq!(busy_bb.apdu_dialect[1], (true, false));

        // 2. Once quoted CGLA succeeds (`learned = true`), a later `ERROR` must NOT flip or replay!
        let mut learned_bb = modem(&[
            ("AT+CGLA=1,14,\"00A40004023F00\"", "\r\n+CGLA: 4,\"9000\"\r\nOK\r\n"),
            ("AT+CGLA=1,14,\"00880081021122\"", "\r\nERROR\r\n"),
        ]);
        let sel = [0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00];
        assert_eq!(learned_bb.transmit_session(1, &sel, QUICK).unwrap(), [0x90, 0x00]);
        assert_eq!(learned_bb.apdu_dialect[1], (true, true));
        let err2 = learned_bb.transmit_session(1, &aka_stub, QUICK).unwrap_err();
        assert_eq!(err2, "ERROR");
        assert_eq!(learned_bb.apdu_dialect[1], (true, true));
    }
}
