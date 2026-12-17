//! Finding the modem without being told where it is (`--modem auto`), and naming the hardware
//! the node runs on.
//!
//! A modem shows up in one of a few ways, looked for in this order: as a device of the
//! kernel's WWAN subsystem (an AT port and a QMI port side by side), as an AT server on a
//! Unix socket (embedded firmware), as a USB modem (serial ports, and a `cdc-wdm` QMI port
//! beside them), or as a serial port under one of the usual names.

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::modem::at::{AtPort, SerialAt, UnixAt};
use crate::modem::baseband::Baseband;
use crate::modem::qmi::Qmi;

const UNIX_FRAMED: &[&str] = &[
    "/var/run/telrio-at-framed.sock",
    "/tmp/at-framed.sock",
    "/tmp/zte_socket/AT_SERVER_MSG",
];
const UNIX_PLAIN: &[&str] = &["/var/run/telrio-at.sock", "/tmp/at.sock"];
/// Dedicated embedded SoC modem nodes that do not sit on USB or `/sys/class/wwan`.
/// Generic `/dev/ttyUSB*` and `/dev/ttyACM*` are intentionally excluded here so non-modem
/// USB-UART peripherals (Zigbee, UPS, GPS, printers) are never blind-probed with `AT`.
const EMBEDDED_SERIAL: &[&str] = &["/dev/smd7", "/dev/smd8", "/dev/mhi_DUN"];

const CELLULAR_USB_DRIVERS: &[&str] = &[
    "qmi_wwan",
    "option",
    "qcserial",
    "GobiSerial",
    "cdc_ncm",
    "cdc_ether",
    "rndis_host",
    "huawei_cdc_ncm",
];

const CELLULAR_USB_VENDORS: &[&str] = &[
    "2c7c", // Quectel
    "19d2", // ZTE / ZXIC
    "2ca3", // DJI 4G (Quectel-based)
    "2ecc", // China Mobile IoT ML307 (ASR)
    "2c91", // China Mobile IoT ML307 OEM
    "1e0e", // SIMCom
    "1199", // Sierra Wireless
    "1bc7", // Telit
    "2cb7", // Fibocom
    "12d1", // Huawei
];

/// The entries of a directory, in the order of their names.
fn entries(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).collect();
    out.sort();
    out
}

fn name_of(path: &Path) -> &str {
    path.file_name().and_then(|n| n.to_str()).unwrap_or("")
}

/// A one-line file of sysfs or procfs, without its padding.
fn read_line(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let line = text.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    (!line.is_empty()).then(|| line.to_string())
}

/// `/dev/<name>`, if there is such a device.
fn dev_node(name: &str) -> Option<String> {
    let dev = format!("/dev/{name}");
    Path::new(&dev).exists().then_some(dev)
}

/// Whether a canonical `/sys/devices/...` netdev path belongs to the host's own USB Gadget
/// controller (e.g. `.../ci_hdrc.0/gadget.0/net/usb1`), which carries host LAN/SSH traffic and
/// must NEVER be claimed as a cellular bearer interface.
pub(crate) fn is_gadget_sysfs_path(canon: &Path) -> bool {
    canon.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|s| s == "gadget" || s.starts_with("gadget."))
    })
}

pub(crate) fn is_gadget_netdev(sys_root: &Path, ifname: &str) -> bool {
    fs::canonicalize(sys_root.join("class/net").join(ifname))
        .is_ok_and(|canon| is_gadget_sysfs_path(&canon))
}

/// Network interfaces in `<sys_root>/class/net` owned by `hw_root` (directly under `hw_root`,
/// or virtual `rmnet*` interfaces stacked via `lower_*` on a netdev under `hw_root`).
pub(crate) fn netdevs_under(sys_root: &Path, hw_root: &Path) -> Vec<String> {
    let Ok(hw_canon) = fs::canonicalize(hw_root) else {
        return Vec::new();
    };
    let net_class = sys_root.join("class/net");
    let mut direct = Vec::new();
    let mut stacked = Vec::new();
    for entry in entries(&net_class) {
        let name = name_of(&entry);
        if name.is_empty() {
            continue;
        }
        let Ok(canon) = fs::canonicalize(&entry) else {
            continue;
        };
        if is_gadget_sysfs_path(&canon) {
            continue;
        }
        if canon.starts_with(&hw_canon) {
            direct.push(name.to_string());
            continue;
        }
        let lowers_under_hw = entries(&entry).into_iter().any(|sub| {
            name_of(&sub).starts_with("lower_")
                && fs::canonicalize(&sub)
                    .is_ok_and(|lc| !is_gadget_sysfs_path(&lc) && lc.starts_with(&hw_canon))
        });
        if lowers_under_hw {
            stacked.push(name.to_string());
        }
    }
    // Prefer stacked QMAP `rmnet_data*` children ahead of raw underlying mux masters when present.
    stacked.extend(direct);
    stacked
}

/// Pick the IMS (second-context) data interface from a modem's owned netdevs.
pub(crate) fn choose_owned_ims_netdev(owned: &[String]) -> Option<String> {
    if owned.is_empty() {
        return None;
    }
    // Look for the conventional second context channel (`*1`: `rmnet_data1`, `wwan1`, `ccmni1`) first.
    if let Some(second) = owned.iter().find(|n| {
        let digits = n
            .rfind(|c: char| !c.is_ascii_digit())
            .and_then(|i| n.get(i + 1..))
            .unwrap_or("");
        digits == "1"
    }) {
        return Some(second.clone());
    }
    owned.get(1).or_else(|| owned.first()).cloned()
}

/// Whether a composite USB device exhibits cellular-modem topology or vendor identity,
/// filtering out unrelated USB-UART adapters (Zigbee, UPS, GPS, printers) during `--modem auto`.
pub(crate) fn is_cellular_usb_candidate(
    vendor_id: &str,
    has_qmi: bool,
    iface_drivers: &[String],
) -> bool {
    if has_qmi {
        return true;
    }
    if iface_drivers
        .iter()
        .any(|d| CELLULAR_USB_DRIVERS.iter().any(|known| d.eq_ignore_ascii_case(known)))
    {
        return true;
    }
    let vid = vendor_id.trim();
    CELLULAR_USB_VENDORS
        .iter()
        .any(|known| vid.eq_ignore_ascii_case(known))
}

/// The modem behind the AT port at `at_path`, if one answers there, with the QMI port and
/// data network interfaces that belong to the same physical hardware device.
fn answering(
    at_path: &str,
    qmi_path: Option<&str>,
    netdevs: Vec<String>,
    lock_path: &str,
) -> Option<Baseband> {
    let mut bb = Baseband::new(Box::new(SerialAt::new(at_path, 115_200)), lock_path)
        .with_netdevs(netdevs);
    if !bb.alive() {
        return None;
    }
    match qmi_path.map(|qmi| (qmi, Qmi::open(qmi))) {
        Some((qmi, Ok(client))) => {
            log::info!("modem on {at_path}: QMI control on {qmi}");
            bb = bb.with_qmi(client);
        }
        Some((qmi, Err(e))) => log::warn!("modem on {at_path}: no QMI on {qmi} ({e}); card access through AT"),
        None => {}
    }
    Some(bb)
}

/// The first modem that answers, wherever modems are found.
pub(super) fn auto(lock_path: &str) -> Option<Baseband> {
    if let Some(bb) = wwan(None, lock_path) {
        return Some(bb);
    }
    let unix = |framed: bool| move |path: &&str| Box::new(UnixAt::new(*path, framed)) as Box<dyn AtPort>;
    let sockets = UNIX_FRAMED.iter().map(unix(true)).chain(UNIX_PLAIN.iter().map(unix(false)));
    for port in sockets.filter(|port| Path::new(port.name()).exists()) {
        let mut bb = Baseband::new(port, lock_path);
        if bb.alive() {
            return Some(bb);
        }
    }
    usb(lock_path).or_else(|| {
        EMBEDDED_SERIAL
            .iter()
            .filter(|path| Path::new(path).exists())
            .find_map(|path| answering(path, None, Vec::new(), lock_path))
    })
}

fn wwan_hw_root(wwan_dev: &Path) -> Option<PathBuf> {
    let canon = fs::canonicalize(wwan_dev).ok()?;
    // `/sys/devices/.../<hw_root>/wwan/wwanN` -> `<hw_root>`
    let parent = canon.parent()?;
    if name_of(parent) == "wwan" {
        parent.parent().map(Path::to_path_buf)
    } else {
        Some(parent.to_path_buf())
    }
}

/// A modem of the kernel's WWAN subsystem (`/sys/class/wwan`): the one called `name`, or
/// the first that answers.
pub(super) fn wwan(name: Option<&str>, lock_path: &str) -> Option<Baseband> {
    let sys_root = Path::new("/sys");
    let name = name.filter(|n| !n.is_empty() && !n.eq_ignore_ascii_case("auto"));
    for device in entries(&sys_root.join("class/wwan")) {
        // The class lists devices (`wwan0`) and their ports (`wwan0at0`) alike; a port has a type.
        if device.join("type").exists() || name.is_some_and(|n| !n.eq_ignore_ascii_case(name_of(&device))) {
            continue;
        }
        let ports = |kind: &str| {
            let of_kind = |port: &PathBuf| read_line(&port.join("type")).is_some_and(|t| t.eq_ignore_ascii_case(kind));
            entries(&device).into_iter().filter(of_kind).filter_map(|port| dev_node(name_of(&port))).collect::<Vec<_>>()
        };
        let qmi = ports("QMI").into_iter().next();
        let netdevs = wwan_hw_root(&device)
            .map(|hw| netdevs_under(sys_root, &hw))
            .unwrap_or_default();
        for at in ports("AT") {
            if let Some(bb) = answering(&at, qmi.as_deref(), netdevs.clone(), lock_path) {
                return Some(bb);
            }
            if let Some((pid, program)) = holder_of(&at) {
                log::warn!("{at} does not answer: {program} (pid {pid}) has it open; stop it, or have it leave this modem alone");
            }
        }
    }
    None
}

/// Resolve the sibling `(QMI port, owned netdevs)` belonging to the same WWAN or USB device
/// as `at_path` (used when an explicit `--modem serial:/dev/...` path is given).
pub(super) fn topology_beside(at_path: &str) -> (Option<String>, Vec<String>) {
    let sys_root = Path::new("/sys");
    let port_name = name_of(Path::new(at_path));
    if port_name.is_empty() {
        return (None, Vec::new());
    }
    let wwan_port = sys_root.join("class/wwan").join(port_name);
    if wwan_port.join("type").exists() {
        if let Some(device) = fs::canonicalize(&wwan_port)
            .ok()
            .and_then(|c| c.parent().map(Path::to_path_buf))
        {
            let is_qmi = |p: &PathBuf| read_line(&p.join("type")).as_deref() == Some("QMI");
            let qmi = entries(&device)
                .into_iter()
                .filter(is_qmi)
                .find_map(|p| dev_node(name_of(&p)));
            let netdevs = wwan_hw_root(&device)
                .map(|hw| netdevs_under(sys_root, &hw))
                .unwrap_or_default();
            return (qmi, netdevs);
        }
    }
    let tty_dev = sys_root.join("class/tty").join(port_name).join("device");
    if let Ok(iface_canon) = fs::canonicalize(&tty_dev) {
        if let Some(usb_dev) = iface_canon.parent() {
            let mut qmi = None;
            let dev_name = name_of(usb_dev);
            let interfaces = entries(usb_dev)
                .into_iter()
                .filter(|i| name_of(i).starts_with(dev_name) && name_of(i).contains(':'));
            for under in interfaces.flat_map(|iface| entries(&iface)) {
                if name_of(&under) == "usbmisc" && qmi.is_none() {
                    qmi = entries(&under)
                        .iter()
                        .map(|w| name_of(w))
                        .filter(|w| w.starts_with("cdc-wdm"))
                        .find_map(dev_node);
                }
            }
            return (qmi, netdevs_under(sys_root, usb_dev));
        }
    }
    (None, Vec::new())
}

/// A USB modem: the serial ports of one USB device, tried for the one that speaks AT, with
/// the `cdc-wdm` port and network interfaces of the same device.
fn usb(lock_path: &str) -> Option<Baseband> {
    let sys_root = Path::new("/sys");
    let is_tty = |name: &str| name.starts_with("ttyUSB") || name.starts_with("ttyACM");
    for device in entries(&sys_root.join("bus/usb/devices")) {
        let name = name_of(&device);
        // Devices only: not the root hubs (`usb1`), not the interfaces (`1-1:1.0`).
        if name.starts_with("usb") || name.contains(':') {
            continue;
        }
        let vendor_id = read_line(&device.join("idVendor")).unwrap_or_default();
        let (mut ttys, mut qmi, mut drivers) = (Vec::new(), None, Vec::new());
        let interfaces = entries(&device)
            .into_iter()
            .filter(|i| name_of(i).starts_with(name) && name_of(i).contains(':'));
        for interface in interfaces {
            if let Ok(drv) = fs::read_link(interface.join("driver")) {
                if let Some(dname) = drv.file_name().and_then(|n| n.to_str()) {
                    drivers.push(dname.to_string());
                }
            }
            for under in entries(&interface) {
                // A serial port sits in the interface itself or under `tty/`, by the driver.
                match name_of(&under) {
                    tty if is_tty(tty) => ttys.extend(dev_node(tty)),
                    "tty" => ttys.extend(
                        entries(&under)
                            .iter()
                            .map(|t| name_of(t))
                            .filter(|t| is_tty(t))
                            .filter_map(dev_node),
                    ),
                    "usbmisc" if qmi.is_none() => {
                        qmi = entries(&under)
                            .iter()
                            .map(|w| name_of(w))
                            .filter(|w| w.starts_with("cdc-wdm"))
                            .find_map(dev_node);
                    }
                    _ => {}
                }
            }
        }
        if ttys.is_empty() || !is_cellular_usb_candidate(&vendor_id, qmi.is_some(), &drivers) {
            continue;
        }
        // Modems with several serial ports tend to have AT on the third or fourth, behind
        // the diagnostic and GNSS ports.
        ttys.sort_by_key(|tty| !(tty.ends_with("USB2") || tty.ends_with("USB3")));
        let named = joined(
            &read_line(&device.join("manufacturer")).unwrap_or_default(),
            &read_line(&device.join("product")).unwrap_or_default(),
        );
        let serial = read_line(&device.join("serial"))
            .filter(|s| is_valid_hardware_serial(s))
            .unwrap_or_default();
        let netdevs = netdevs_under(sys_root, &device);
        if let Some(bb) = ttys
            .iter()
            .find_map(|tty| answering(tty, qmi.as_deref(), netdevs.clone(), lock_path))
        {
            return Some(bb.with_usb_name(named).with_usb_serial(serial));
        }
    }
    None
}

/// The other program that has `dev_path` open, if one does.
fn holder_of(dev_path: &str) -> Option<(u32, String)> {
    let own = std::process::id();
    entries(Path::new("/proc")).into_iter().find_map(|process| {
        let pid = name_of(&process).parse::<u32>().ok().filter(|pid| *pid != own)?;
        let holds = entries(&process.join("fd")).iter().any(|fd| fs::read_link(fd).is_ok_and(|to| to == Path::new(dev_path)));
        holds.then(|| (pid, read_line(&process.join("comm")).unwrap_or_else(|| "another program".into())))
    })
}

/* ------------------------------------------------------------------ what the hardware is called */

/// A maker's and a product's name as one, when the product's does not already begin with
/// the maker's.
pub(super) fn joined(vendor: &str, product: &str) -> String {
    match (vendor.is_empty(), product.is_empty()) {
        (_, true) => vendor.to_string(),
        (true, false) => product.to_string(),
        (false, false) if product.to_ascii_lowercase().starts_with(&vendor.to_ascii_lowercase()) => product.to_string(),
        (false, false) => format!("{vendor} {product}"),
    }
}

/// Extract a concise board identifier from the first NUL-delimited IEEE 1275 `compatible` entry
/// (`"<vendor>,<board>"`, e.g. `"thwc,ufi001c\0qcom,msm8916\0"` -> `"UFI001C"`).
pub(super) fn concise_dt_compatible(raw: &[u8]) -> Option<String> {
    let first = raw
        .split(|&b| b == 0)
        .next()
        .and_then(|s| std::str::from_utf8(s).ok())?
        .trim();
    if first.is_empty() {
        return None;
    }
    let board = first
        .split_once(',')
        .map(|(_, b)| b.trim())
        .unwrap_or(first);
    if board.len() < 2 {
        return None;
    }
    if board.len() <= 14 && !board.contains(' ') {
        Some(board.to_ascii_uppercase())
    } else {
        Some(board.to_string())
    }
}

/// Strip trailing `pcscd` slot indices (`" 00 00"`) and CCID interface boilerplate from PC/SC
/// reader names so `"ACS ACR39U ICC Reader [CCID Interface] 00 00"` becomes `"ACS ACR39U ICC Reader"`.
pub(super) fn clean_reader_model(raw: &str) -> String {
    let mut s = raw.trim();
    loop {
        let prev = s;
        if let Some(idx) = s.rfind(' ') {
            let tail = &s[idx + 1..];
            if tail.len() == 2 && tail.bytes().all(|b| b.is_ascii_hexdigit()) {
                s = s[..idx].trim_end();
                continue;
            }
        }
        if s.ends_with(']') {
            if let Some(open) = s.rfind('[') {
                s = s[..open].trim_end();
                continue;
            }
        }
        if s == prev {
            break;
        }
    }
    s.to_string()
}

/// Concise fallback board or machine model when no concrete modem/reader model token is present.
pub fn host_model() -> String {
    let dt_compat = ["/sys/firmware/devicetree/base/compatible", "/proc/device-tree/compatible"]
        .into_iter()
        .find_map(|p| fs::read(p).ok().and_then(|b| concise_dt_compatible(&b)));
    let dt_model = ["/sys/firmware/devicetree/base/model", "/proc/device-tree/model"]
        .into_iter()
        .find_map(|p| read_line(Path::new(p)));
    match (dt_model, dt_compat) {
        (Some(m), Some(c)) if m.len() > 28 || m.contains('/') => return c,
        (Some(m), _) => return m,
        (None, Some(c)) => return c,
        (None, None) => {}
    }
    // Boards without an identity of their own carry the BIOS vendor's placeholders.
    let placeholder = |s: &String| {
        let s = s.to_ascii_lowercase();
        s.contains("to be filled") || s.contains("default string") || matches!(s.as_str(), "system product name" | "system manufacturer" | "unknown")
    };
    let dmi = |field: &str| read_line(&Path::new("/sys/class/dmi/id").join(field)).filter(|s| !placeholder(s)).unwrap_or_default();
    let product = dmi("product_name");
    if !product.is_empty() {
        return joined(&dmi("sys_vendor"), &product);
    }
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let hardware = cpuinfo.lines().filter_map(|l| l.split_once(':')).find(|(key, _)| key.trim() == "Hardware");
    if let Some((_, hardware)) = hardware {
        let hardware = hardware.trim();
        let hardware = hardware.strip_prefix("TSP ").unwrap_or(hardware).trim();
        if !hardware.is_empty() {
            return hardware.to_string();
        }
    }
    #[cfg(target_os = "macos")]
    {
        let mut buf = [0u8; 64];
        let mut len = buf.len();
        // SAFETY: `buf` is valid for `len` bytes, and `len` is updated to what was written.
        let rc = unsafe { libc::sysctlbyname(c"hw.model".as_ptr(), buf.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0) };
        if rc == 0 {
            let end = buf[..len.min(buf.len())].iter().position(|&b| b == 0).unwrap_or(len.min(buf.len()));
            return String::from_utf8_lossy(&buf[..end]).trim().to_string();
        }
    }
    String::new()
}

/// Concise communication hardware model:
/// - Smart-card reader (`is_reader`): cleaned reader name (`"ACS ACR39U ICC Reader"`), else `host`.
/// - Cellular modem with a concrete `model` token (`"UFI003_CT"`, `"RM500U-CN"`): `joined(vendor, model)`
///   directly (`"Qualcomm UFI003_CT"`, `"Quectel RM500U-CN"`), never concatenating verbose host board text.
/// - Cellular modem reporting vendor only (`"ZTE"`, `model == ""`): `joined(vendor, host)` (`"ZTE ZX297520V3"`).
pub(super) fn device_model_from_parts(
    host: &str,
    vendor: &str,
    model: &str,
    is_reader: bool,
) -> String {
    let (host, vendor, model) = (host.trim(), vendor.trim(), model.trim());
    if is_reader {
        let cleaned = clean_reader_model(model);
        if !cleaned.is_empty() {
            return cleaned;
        }
        return host.to_string();
    }
    if !model.is_empty() {
        return joined(vendor, model);
    }
    if !vendor.is_empty() {
        return joined(vendor, host);
    }
    host.to_string()
}

/* ------------------------------------------------------------------ hardware unique node_id */

pub fn is_valid_node_id(raw: &str) -> bool {
    let s = raw.trim();
    (4..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Rejects empty, all-zero/constant (`0000000000000000`), and factory-dummy (`0123456789`,
/// `1234567890ABCDEF`, `To be filled by O.E.M.`) hardware serial placeholders.
pub fn is_valid_hardware_serial(raw: &str) -> bool {
    let s = raw.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    if !(6..=128).contains(&s.len()) || s.chars().any(char::is_control) {
        return false;
    }
    let alnum: Vec<u8> = s
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric())
        .map(|b| b.to_ascii_lowercase())
        .collect();
    if alnum.len() < 6 {
        return false;
    }
    if alnum.iter().all(|&b| b == alnum[0]) {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    !(lower.contains("to be filled")
        || lower.contains("default string")
        || lower.contains("not specified")
        || lower.contains("serial number")
        || matches!(
            lower.as_str(),
            "unknown"
                | "none"
                | "null"
                | "0123456789"
                | "123456789"
                | "1234567890"
                | "1234567890abcdef"
                | "abcdef0123456789"
        ))
}

/// Deterministic, privacy-preserving 16-hex-character `node_id` derived from a hardware seed.
pub fn derive_node_id_from_seed(seed: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"telrio-node-id:v1:");
    h.update(seed.as_bytes());
    let digest = h.finalize();
    crate::hex::encode_upper(&digest[..8]).to_ascii_lowercase()
}

pub fn random_node_id() -> String {
    let bytes: [u8; 16] = telrio_proto::random::random();
    let seed = format!("random:{}", crate::hex::encode_upper(&bytes).to_ascii_lowercase());
    derive_node_id_from_seed(&seed)
}

/// Non-cellular host identity fallback (e.g. PC/SC smart-card reader without baseband IMEI),
/// persisted once inside `engine-state.json` on first boot.
pub fn host_or_random_node_id() -> String {
    #[cfg(target_os = "macos")]
    {
        let mut uuid = [0u8; 16];
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `uuid` is a 16-byte buffer and `ts` is a valid `timespec` pointer.
        if unsafe { libc::gethostuuid(uuid.as_mut_ptr(), &raw const ts) } == 0 && uuid != [0u8; 16]
        {
            let hex = crate::hex::encode_upper(&uuid).to_ascii_lowercase();
            return derive_node_id_from_seed(&format!("macos-uuid:{hex}"));
        }
    }
    if let Some(mid) =
        read_line(Path::new("/etc/machine-id")).filter(|s| is_valid_hardware_serial(s))
    {
        return derive_node_id_from_seed(&format!("machine-id:{mid}"));
    }
    random_node_id()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_model_prefers_concise_communication_device_and_derives_deterministic_node_id() {
        assert_eq!(
            device_model_from_parts("UFI001C", "Qualcomm", "UFI003_CT", false),
            "Qualcomm UFI003_CT"
        );
        assert_eq!(
            device_model_from_parts("ZX297520V3", "ZTE", "", false),
            "ZTE ZX297520V3"
        );
        assert_eq!(
            device_model_from_parts("Raspberry Pi 4", "Quectel", "Quectel EG25-G", false),
            "Quectel EG25-G"
        );
        assert_eq!(
            device_model_from_parts("", "Quectel", "EG25-G", false),
            "Quectel EG25-G"
        );
        assert_eq!(device_model_from_parts("Mac16,12", "", "", false), "Mac16,12");
        assert_eq!(
            device_model_from_parts(
                "Mac16,12",
                "",
                "ACS ACR39U ICC Reader [CCID Interface] 00 00",
                true
            ),
            "ACS ACR39U ICC Reader"
        );
        assert_eq!(device_model_from_parts("Mac16,12", "", "", true), "Mac16,12");
        assert_eq!(device_model_from_parts("", "", "", false), "");

        assert_eq!(
            concise_dt_compatible(b"thwc,ufi001c\0qcom,msm8916\0").as_deref(),
            Some("UFI001C")
        );
        assert!(!is_valid_hardware_serial("0000000000000000"));
        assert!(!is_valid_hardware_serial("0123456789"));
        assert!(!is_valid_hardware_serial("1234567890ABCDEF"));
        assert!(is_valid_hardware_serial("865432051234567"));
        assert!(is_valid_hardware_serial("f39a2ad"));

        let id1 = derive_node_id_from_seed("imei:865432051234567");
        let id2 = derive_node_id_from_seed("imei:865432051234568");
        assert_eq!(id1.len(), 16);
        assert!(is_valid_node_id(&id1));
        assert_eq!(id1, derive_node_id_from_seed("imei:865432051234567"));
        assert_ne!(id1, id2);

        assert_eq!(joined("Quectel", "Quectel EG25-G"), "Quectel EG25-G");
        assert_eq!(joined("QUALCOMM", "MDM9207"), "QUALCOMM MDM9207");
        assert_eq!(
            (joined("", "EG25-G"), joined("Quectel", ""), joined("", "")),
            ("EG25-G".into(), "Quectel".into(), String::new())
        );
    }

    #[test]
    fn sysfs_netdev_pairing_excludes_usb_gadget_and_filters_non_modem_uarts() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!(
            "telrio-sysfs-discover-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mpss_net = root.join("devices/platform/soc@0/4080000.remoteproc/4080000.remoteproc:bam-dmux/net");
        let gadget_net = root.join("devices/platform/soc@0/78d9000.usb/ci_hdrc.0/gadget.0/net/usb1");
        let virtual_rmnet = root.join("devices/virtual/net/rmnet_data1");
        let class_net = root.join("class/net");
        fs::create_dir_all(mpss_net.join("wwan0")).unwrap();
        fs::create_dir_all(mpss_net.join("wwan1")).unwrap();
        fs::create_dir_all(&gadget_net).unwrap();
        fs::create_dir_all(&virtual_rmnet).unwrap();
        fs::create_dir_all(&class_net).unwrap();

        symlink(mpss_net.join("wwan0"), class_net.join("wwan0")).unwrap();
        symlink(mpss_net.join("wwan1"), class_net.join("wwan1")).unwrap();
        symlink(&gadget_net, class_net.join("usb1")).unwrap();
        symlink(&virtual_rmnet, class_net.join("rmnet_data1")).unwrap();
        symlink(mpss_net.join("wwan0"), virtual_rmnet.join("lower_wwan0")).unwrap();

        let hw_root = root.join("devices/platform/soc@0/4080000.remoteproc");
        let owned = netdevs_under(&root, &hw_root);
        assert_eq!(owned, vec!["rmnet_data1", "wwan0", "wwan1"]);
        assert_eq!(choose_owned_ims_netdev(&owned).as_deref(), Some("rmnet_data1"));
        assert_eq!(
            choose_owned_ims_netdev(&["wwan0".into(), "wwan1".into()]).as_deref(),
            Some("wwan1")
        );
        assert!(is_gadget_netdev(&root, "usb1"));
        assert!(!is_gadget_netdev(&root, "wwan1"));

        // Non-modem USB-UART peripherals (CP210x / FTDI / bare CDC-ACM Zigbee) are skipped in auto mode.
        assert!(!is_cellular_usb_candidate("10c4", false, &["cp210x".into()]));
        assert!(!is_cellular_usb_candidate("0403", false, &["ftdi_sio".into()]));
        assert!(!is_cellular_usb_candidate("1a86", false, &["cdc_acm".into()]));
        // QMI-bound, ECM/NCM-paired, and known cellular vendors are admitted.
        assert!(is_cellular_usb_candidate("05c6", true, &["cdc_acm".into()]));
        assert!(is_cellular_usb_candidate("05c6", false, &["qmi_wwan".into(), "option".into()]));
        assert!(is_cellular_usb_candidate("2ecc", false, &["cdc_acm".into()])); // ML307
        assert!(is_cellular_usb_candidate("19d2", false, &["option".into()])); // ZTE / ZXIC

        let _ = fs::remove_dir_all(&root);
    }
}
