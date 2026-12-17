//! A card in a PC/SC reader (`PCSC.framework` on macOS, `libpcsclite.so.1` on Linux): the
//! card alone, with no modem around it.

use std::time::{Duration, Instant};

use crate::hex;
use crate::modem::at::log_exchange;
use crate::modem::card::CardLink;
use crate::modem::RawSlotState;

#[cfg(target_os = "macos")]
mod pcsc_abi {
    use std::ffi::{c_char, c_void};

    // Apple PCSC.framework uses 32-bit int32_t / uint32_t handles and status words on arm64/x86_64.
    pub type ScardContext = i32;
    pub type ScardHandle = i32;
    pub type Dword = u32;
    pub type Long = i32;

    #[link(name = "PCSC", kind = "framework")]
    unsafe extern "C" {
        fn SCardEstablishContext(
            dw_scope: Dword,
            pv_reserved1: *const c_void,
            pv_reserved2: *const c_void,
            ph_context: *mut ScardContext,
        ) -> Long;
        fn SCardReleaseContext(h_context: ScardContext) -> Long;
        fn SCardListReaders(
            h_context: ScardContext,
            msz_groups: *const c_char,
            msz_readers: *mut c_char,
            pcch_readers: *mut Dword,
        ) -> Long;
        fn SCardGetStatusChange(
            h_context: ScardContext,
            dw_timeout: Dword,
            rg_reader_states: *mut super::pcsc_core::ScardReaderState,
            c_readers: Dword,
        ) -> Long;
        fn SCardConnect(
            h_context: ScardContext,
            sz_reader: *const c_char,
            dw_share_mode: Dword,
            dw_preferred_protocols: Dword,
            ph_card: *mut ScardHandle,
            pdw_active_protocol: *mut Dword,
        ) -> Long;
        fn SCardReconnect(
            h_card: ScardHandle,
            dw_share_mode: Dword,
            dw_preferred_protocols: Dword,
            dw_initialization: Dword,
            pdw_active_protocol: *mut Dword,
        ) -> Long;
        fn SCardDisconnect(h_card: ScardHandle, dw_disposition: Dword) -> Long;
        fn SCardBeginTransaction(h_card: ScardHandle) -> Long;
        fn SCardEndTransaction(h_card: ScardHandle, dw_disposition: Dword) -> Long;
        fn SCardTransmit(
            h_card: ScardHandle,
            pio_send_pci: *const super::pcsc_core::ScardIoRequest,
            pb_send_buffer: *const u8,
            cb_send_length: Dword,
            pio_recv_pci: *mut super::pcsc_core::ScardIoRequest,
            pb_recv_buffer: *mut u8,
            pcb_recv_length: *mut Dword,
        ) -> Long;
    }

    static FNS: super::pcsc_core::PcscFns = super::pcsc_core::PcscFns {
        establish: SCardEstablishContext,
        release: SCardReleaseContext,
        list_readers: SCardListReaders,
        get_status: SCardGetStatusChange,
        connect: SCardConnect,
        reconnect: SCardReconnect,
        disconnect: SCardDisconnect,
        begin_tx: SCardBeginTransaction,
        end_tx: SCardEndTransaction,
        transmit: SCardTransmit,
    };

    #[allow(clippy::missing_transmute_annotations)]
    pub fn load_pcsc_fns() -> Result<&'static super::pcsc_core::PcscFns, String> {
        Ok(&FNS)
    }
}

#[cfg(target_os = "linux")]
mod pcsc_abi {
    use std::ffi::{c_char, c_long, c_ulong};
    use std::sync::OnceLock;

    // Linux pcsclite uses native LP64/ILP32 `long` / `unsigned long`; loaded dynamically so
    // static embedded musl builds (`armv7-unknown-linux-musleabihf`) need zero C sysroot headers.
    pub type ScardContext = c_long;
    pub type ScardHandle = c_long;
    pub type Dword = c_ulong;
    pub type Long = c_long;

    #[allow(clippy::missing_transmute_annotations)]
    pub fn load_pcsc_fns() -> Result<&'static super::pcsc_core::PcscFns, String> {
        static LIB: OnceLock<Option<super::pcsc_core::PcscFns>> = OnceLock::new();
        LIB.get_or_init(|| unsafe {
            let h = libc::dlopen(c"libpcsclite.so.1".as_ptr(), libc::RTLD_LAZY);
            if h.is_null() {
                return None;
            }
            macro_rules! sym {
                ($name:literal) => {{
                    let p = libc::dlsym(h, concat!($name, "\0").as_ptr().cast::<c_char>());
                    if p.is_null() {
                        return None;
                    }
                    std::mem::transmute(p)
                }};
            }
            Some(super::pcsc_core::PcscFns {
                establish: sym!("SCardEstablishContext"),
                release: sym!("SCardReleaseContext"),
                list_readers: sym!("SCardListReaders"),
                get_status: sym!("SCardGetStatusChange"),
                connect: sym!("SCardConnect"),
                reconnect: sym!("SCardReconnect"),
                disconnect: sym!("SCardDisconnect"),
                begin_tx: sym!("SCardBeginTransaction"),
                end_tx: sym!("SCardEndTransaction"),
                transmit: sym!("SCardTransmit"),
            })
        })
        .as_ref()
        .ok_or_else(|| "libpcsclite.so.1 not available".into())
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod pcsc_abi {
    pub type ScardContext = i32;
    pub type ScardHandle = i32;
    pub type Dword = u32;
    pub type Long = i32;

    #[allow(clippy::missing_transmute_annotations)]
    pub fn load_pcsc_fns() -> Result<&'static super::pcsc_core::PcscFns, String> {
        Err("PC/SC smartcard driver unsupported on this host OS".into())
    }
}

mod pcsc_core {
    use std::ffi::{c_char, c_void, CStr, CString};
    use super::pcsc_abi::{load_pcsc_fns, Dword, Long, ScardContext, ScardHandle};
    use telrio_proto::CardFault;

    pub const SCARD_S_SUCCESS: Long = 0;
    pub const SCARD_W_RESET_CARD: Long = 0x8010_0068u32 as i32 as Long;
    pub const SCARD_SCOPE_SYSTEM: Dword = 2;
    pub const SCARD_SHARE_SHARED: Dword = 2;
    pub const SCARD_PROTOCOL_T0: Dword = 1;
    pub const SCARD_PROTOCOL_T1: Dword = 2;
    pub const SCARD_LEAVE_CARD: Dword = 0;
    pub const SCARD_RESET_CARD: Dword = 1;
    pub const SCARD_UNPOWER_CARD: Dword = 2;
    pub const SCARD_STATE_UNAWARE: Dword = 0;
    pub const SCARD_STATE_EMPTY: Dword = 0x0010;
    pub const SCARD_STATE_PRESENT: Dword = 0x0020;
    pub const SCARD_STATE_MUTE: Dword = 0x0200;

    #[repr(C)]
    pub struct ScardIoRequest {
        pub dw_protocol: Dword,
        pub cb_pci_length: Dword,
    }

    #[repr(C)]
    pub struct ScardReaderState {
        pub sz_reader: *const c_char,
        pub pv_user_data: *mut c_void,
        pub dw_current_state: Dword,
        pub dw_event_state: Dword,
        pub cb_atr: Dword,
        pub rgb_atr: [u8; 33],
    }

    pub struct PcscFns {
        pub establish: unsafe extern "C" fn(Dword, *const c_void, *const c_void, *mut ScardContext) -> Long,
        pub release: unsafe extern "C" fn(ScardContext) -> Long,
        pub list_readers: unsafe extern "C" fn(ScardContext, *const c_char, *mut c_char, *mut Dword) -> Long,
        pub get_status: unsafe extern "C" fn(ScardContext, Dword, *mut ScardReaderState, Dword) -> Long,
        pub connect: unsafe extern "C" fn(ScardContext, *const c_char, Dword, Dword, *mut ScardHandle, *mut Dword) -> Long,
        pub reconnect: unsafe extern "C" fn(ScardHandle, Dword, Dword, Dword, *mut Dword) -> Long,
        pub disconnect: unsafe extern "C" fn(ScardHandle, Dword) -> Long,
        pub begin_tx: unsafe extern "C" fn(ScardHandle) -> Long,
        pub end_tx: unsafe extern "C" fn(ScardHandle, Dword) -> Long,
        pub transmit: unsafe extern "C" fn(
            ScardHandle,
            *const ScardIoRequest,
            *const u8,
            Dword,
            *mut ScardIoRequest,
            *mut u8,
            *mut Dword,
        ) -> Long,
    }

    unsafe impl Send for PcscFns {}
    unsafe impl Sync for PcscFns {}

    pub struct PcscConn {
        fns: &'static PcscFns,
        ctx: ScardContext,
        card: Option<ScardHandle>,
        pub proto: Dword,
        pub reader_name: String,
        last_atr: Vec<u8>,
    }

    impl PcscConn {
        pub fn open(filter: Option<&str>) -> Result<Self, String> {
            let fns = load_pcsc_fns()?;
            let mut ctx: ScardContext = 0;
            let rv = unsafe {
                (fns.establish)(SCARD_SCOPE_SYSTEM, std::ptr::null(), std::ptr::null(), &mut ctx)
            };
            if rv != SCARD_S_SUCCESS {
                return Err(format!("SCardEstablishContext failed: 0x{:08X}", rv as u32));
            }

            let readers_res = (|| -> Result<Vec<String>, String> {
                let mut rlen: Dword = 0;
                let rv = unsafe {
                    (fns.list_readers)(ctx, std::ptr::null(), std::ptr::null_mut(), &mut rlen)
                };
                if rv != SCARD_S_SUCCESS || rlen == 0 {
                    return Err("no PC/SC smartcard readers found".into());
                }
                let mut buf = vec![0u8; rlen as usize];
                let rv = unsafe {
                    (fns.list_readers)(
                        ctx,
                        std::ptr::null(),
                        buf.as_mut_ptr().cast::<c_char>(),
                        &mut rlen,
                    )
                };
                if rv != SCARD_S_SUCCESS {
                    return Err(format!("SCardListReaders failed: 0x{:08X}", rv as u32));
                }

                let mut readers = Vec::new();
                let mut off = 0usize;
                while off < buf.len() && buf[off] != 0 {
                    let cstr = unsafe { CStr::from_ptr(buf[off..].as_ptr().cast::<c_char>()) };
                    let name = cstr.to_string_lossy().into_owned();
                    off += cstr.to_bytes_with_nul().len();
                    if let Some(f) = filter.filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto")) {
                        if !name.to_ascii_lowercase().contains(&f.to_ascii_lowercase()) {
                            continue;
                        }
                    }
                    readers.push(name);
                }
                if readers.is_empty() {
                    return Err("no matching PC/SC reader found".into());
                }
                Ok(readers)
            })();

            let readers = match readers_res {
                Ok(r) => r,
                Err(e) => {
                    unsafe {
                        let _ = (fns.release)(ctx);
                    }
                    return Err(e);
                }
            };

            // Prefer a reader that already has a card inserted; otherwise attach to the first
            // matching reader so empty-slot start & subsequent hot-plug insertion work seamlessly.
            let mut chosen_name = readers[0].clone();
            for name in &readers {
                if let Ok(cname) = CString::new(name.as_str()) {
                    let mut st = ScardReaderState {
                        sz_reader: cname.as_ptr(),
                        pv_user_data: std::ptr::null_mut(),
                        dw_current_state: SCARD_STATE_UNAWARE,
                        dw_event_state: 0,
                        cb_atr: 0,
                        rgb_atr: [0u8; 33],
                    };
                    let _ = unsafe { (fns.get_status)(ctx, 50, &mut st, 1) };
                    if (st.dw_event_state & SCARD_STATE_PRESENT) != 0 {
                        chosen_name = name.clone();
                        break;
                    }
                }
            }

            let mut this = Self {
                fns,
                ctx,
                card: None,
                proto: SCARD_PROTOCOL_T0,
                reader_name: chosen_name,
                last_atr: Vec::new(),
            };
            let _ = this.refresh_slot();
            Ok(this)
        }

        fn disconnect_card(&mut self) {
            if let Some(h) = self.card.take() {
                unsafe {
                    let _ = (self.fns.disconnect)(h, SCARD_LEAVE_CARD);
                }
            }
            self.last_atr.clear();
        }

        fn connect_card(&mut self, cname: &CStr, atr: &[u8]) -> Result<(), String> {
            self.disconnect_card();
            // Prefer T=0 first because many CCID + eUICC cards (TA1=0x96, TD1=0x80) fail
            // warm PPS if the host reader probes T=1 first; fall back to T0|T1 for T=1-only cards.
            let mut last_err = String::new();
            for pref in [SCARD_PROTOCOL_T0, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1] {
                let mut card: ScardHandle = 0;
                let mut proto: Dword = 0;
                let crv = unsafe {
                    (self.fns.connect)(
                        self.ctx,
                        cname.as_ptr(),
                        SCARD_SHARE_SHARED,
                        pref,
                        &mut card,
                        &mut proto,
                    )
                };
                if crv == SCARD_S_SUCCESS {
                    self.card = Some(card);
                    self.proto = proto;
                    self.last_atr = atr.to_vec();
                    return Ok(());
                }
                last_err = format!("SCardConnect({}) failed: 0x{:08X}", self.reader_name, crv as u32);
            }
            Err(last_err)
        }

        pub fn refresh_slot(&mut self) -> super::RawSlotState {
            let Ok(cname) = CString::new(self.reader_name.as_str()) else {
                return super::RawSlotState::PortLost;
            };
            let mut st = ScardReaderState {
                sz_reader: cname.as_ptr(),
                pv_user_data: std::ptr::null_mut(),
                dw_current_state: SCARD_STATE_UNAWARE,
                dw_event_state: 0,
                cb_atr: 0,
                rgb_atr: [0u8; 33],
            };
            let rv = unsafe { (self.fns.get_status)(self.ctx, 0, &mut st, 1) };
            if rv != SCARD_S_SUCCESS {
                self.disconnect_card();
                return super::RawSlotState::PortLost;
            }
            let ev = st.dw_event_state;
            if (ev & SCARD_STATE_EMPTY) != 0 || (ev & SCARD_STATE_PRESENT) == 0 {
                self.disconnect_card();
                return super::RawSlotState::Absent;
            }
            if (ev & SCARD_STATE_MUTE) != 0 {
                self.disconnect_card();
                return super::RawSlotState::Fault(CardFault::NoAtr);
            }
            let atr_len = (st.cb_atr as usize).min(st.rgb_atr.len());
            let atr = &st.rgb_atr[..atr_len];
            if self.card.is_none() || self.last_atr.as_slice() != atr {
                if let Err(e) = self.connect_card(&cname, atr) {
                    return super::RawSlotState::Fault(CardFault::Access(e));
                }
            }
            super::RawSlotState::Present
        }

        pub fn begin_tx(&self) {
            if let Some(card) = self.card {
                unsafe {
                    let _ = (self.fns.begin_tx)(card);
                }
            }
        }

        pub fn end_tx(&self) {
            if let Some(card) = self.card {
                unsafe {
                    let _ = (self.fns.end_tx)(card, SCARD_LEAVE_CARD);
                }
            }
        }

        pub fn cold_reset(&mut self) -> Result<(), String> {
            let Some(card) = self.card else {
                return Err("no card in PC/SC reader".into());
            };
            let mut new_proto: Dword = 0;
            for init_mode in [SCARD_UNPOWER_CARD, SCARD_RESET_CARD] {
                for pref in [SCARD_PROTOCOL_T0, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1] {
                    let rv = unsafe {
                        (self.fns.reconnect)(
                            card,
                            SCARD_SHARE_SHARED,
                            pref,
                            init_mode,
                            &mut new_proto,
                        )
                    };
                    if rv == SCARD_S_SUCCESS {
                        self.proto = new_proto;
                        return Ok(());
                    }
                }
            }
            Err("PC/SC SCardReconnect cold reset failed".into())
        }

        pub fn transmit(&mut self, tx: &[u8]) -> Result<Vec<u8>, String> {
            if self.card.is_none() {
                match self.refresh_slot() {
                    super::RawSlotState::Present => {}
                    super::RawSlotState::Absent => return Err("no SIM card inserted".into()),
                    super::RawSlotState::Fault(fault) => return Err(fault.to_string()),
                    super::RawSlotState::Busy => return Err("SIM card busy".into()),
                    super::RawSlotState::PortLost => return Err("PC/SC reader disconnected".into()),
                }
            }
            let Some(card) = self.card else {
                return Err("no SIM card inserted".into());
            };
            let pci = ScardIoRequest {
                dw_protocol: self.proto,
                cb_pci_length: std::mem::size_of::<ScardIoRequest>() as Dword,
            };
            let mut rx = vec![0u8; 512];
            let mut rlen = rx.len() as Dword;
            let mut rv = unsafe {
                (self.fns.transmit)(
                    card,
                    &pci,
                    tx.as_ptr(),
                    tx.len() as Dword,
                    std::ptr::null_mut(),
                    rx.as_mut_ptr(),
                    &mut rlen,
                )
            };
            if rv == SCARD_W_RESET_CARD {
                let _ = self.cold_reset();
                rlen = rx.len() as Dword;
                let pci2 = ScardIoRequest {
                    dw_protocol: self.proto,
                    cb_pci_length: std::mem::size_of::<ScardIoRequest>() as Dword,
                };
                rv = unsafe {
                    (self.fns.transmit)(
                        card,
                        &pci2,
                        tx.as_ptr(),
                        tx.len() as Dword,
                        std::ptr::null_mut(),
                        rx.as_mut_ptr(),
                        &mut rlen,
                    )
                };
            }
            if rv != SCARD_S_SUCCESS {
                self.disconnect_card();
                return Err(format!("SCardTransmit failed: 0x{:08X}", rv as u32));
            }
            rx.truncate(rlen as usize);
            Ok(rx)
        }
    }

    impl Drop for PcscConn {
        fn drop(&mut self) {
            self.disconnect_card();
            unsafe {
                let _ = (self.fns.release)(self.ctx);
            }
        }
    }
}

/// `pcsc[:<reader name part>]`: the first reader (matching the name part) that holds a card.
pub struct Reader {
    conn: pcsc_core::PcscConn,
    name: String,
}

impl Reader {
    pub fn open(filter: Option<&str>) -> Result<Self, String> {
        let conn = pcsc_core::PcscConn::open(filter)?;
        let name = format!("pcsc:{}", conn.reader_name);
        Ok(Self { conn, name })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn raw_slot_state(&mut self) -> RawSlotState {
        self.conn.refresh_slot()
    }

    /// Power the card down and up again, so that it comes back with its newly enabled profile.
    pub fn restart_card(&mut self) -> Result<(), String> {
        std::thread::sleep(Duration::from_millis(300));
        self.conn.cold_reset()?;
        std::thread::sleep(Duration::from_millis(400));
        Ok(())
    }
}

impl CardLink for Reader {
    fn transmit(&mut self, apdu: &[u8], _timeout: Duration) -> Result<Vec<u8>, String> {
        // A T=0 command cannot carry both a body and a trailing `Le`: send it without, and the
        // card announces its answer with `61 xx` for GET RESPONSE.
        let wire = match apdu {
            [_, _, _, _, lc, ..]
                if self.conn.proto == pcsc_core::SCARD_PROTOCOL_T0
                    && *lc != 0
                    && apdu.len() == 5 + usize::from(*lc) + 1 =>
            {
                &apdu[..apdu.len() - 1]
            }
            _ => apdu,
        };
        let started = Instant::now();
        let answer = self.conn.transmit(wire);
        if answer.is_err() || log::log_enabled!(log::Level::Trace) {
            let shown = answer.as_ref().map(|rx| hex::encode_upper(rx)).map_err(String::clone);
            log_exchange("APDU", &hex::encode_upper(wire), started, &shown);
        }
        answer
    }

    /// A card transaction keeps other PC/SC clients from slipping commands in between.
    fn begin(&mut self) -> Result<(), String> {
        self.conn.begin_tx();
        Ok(())
    }

    fn end(&mut self) {
        self.conn.end_tx();
    }
}
