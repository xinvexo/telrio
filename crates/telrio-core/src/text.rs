//! Every sentence the clients show, once, in each language they speak.
//!
//! The desktop reads the table directly. The mobile apps take the whole table of the language
//! in use across the FFI (`Text::entries`) and draw their own pages from it, so a sentence is
//! worded here and nowhere else. What the engine says by itself (a line's stage, why a command
//! failed, the state of the connection) is put together from the same table.
//!
//! A sentence with something to fill in names it in braces (`{n}`), the same in both
//! languages; the entry lists those names, and gets a method that fills them.

use std::fmt::Display;
use std::sync::atomic::{AtomicU8, Ordering};

use serde::{Deserialize, Serialize};

/// A language of the interface.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lang {
    /// English: also what a system in any other language gets.
    #[default]
    En,
    /// Simplified Chinese.
    Zh,
}

impl Lang {
    /// Maps a platform locale tag (`zh-Hans`, `zh_CN`, `en-GB`) to a supported `Lang`.
    pub fn from_tag(tag: &str) -> Self {
        let tag = tag.trim();
        if tag.len() >= 2 && tag.as_bytes()[..2].eq_ignore_ascii_case(b"zh") {
            Self::Zh
        } else {
            Self::En
        }
    }

    /// The language's name in the language itself, for a list of languages to choose from.
    pub const fn name(self) -> &'static str {
        match self {
            Self::En => "English",
            Self::Zh => "简体中文",
        }
    }

    pub fn text(self) -> &'static Text {
        match self {
            Self::En => &EN,
            Self::Zh => &ZH,
        }
    }
}

static CURRENT: AtomicU8 = AtomicU8::new(Lang::En as u8);

/// Sets the language of everything said from here on. One interface runs in a process, so
/// there is one language in it.
pub fn set_lang(lang: Lang) {
    CURRENT.store(lang as u8, Ordering::Relaxed);
}

pub fn lang() -> Lang {
    if CURRENT.load(Ordering::Relaxed) == Lang::Zh as u8 {
        Lang::Zh
    } else {
        Lang::En
    }
}

/// The sentences of the language in use.
pub fn t() -> &'static Text {
    lang().text()
}

/// Puts `args` into the places `template` names in braces. A name it is not given stays as
/// it is written.
pub fn fill(template: &str, args: &[(&str, &dyn Display)]) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let found = after.find('}').and_then(|close| {
            let name = &after[..close];
            let (_, value) = args.iter().find(|(key, _)| *key == name)?;
            Some((close, value))
        });
        match found {
            Some((close, value)) => {
                out.push_str(&value.to_string());
                rest = &after[close + 1..];
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

macro_rules! catalog {
    ($(
        $(#[$meta:meta])*
        $key:ident $( ( $($arg:ident),+ ) )? : $zh:literal, $en:literal;
    )*) => {
        /// The sentences of one language, by name.
        pub struct Text {
            $( $(#[$meta])* pub $key: &'static str, )*
        }

        static ZH: Text = Text { $( $key: $zh, )* };
        static EN: Text = Text { $( $key: $en, )* };

        impl Text {
            $($(
                pub fn $key(&self $(, $arg: impl Display)+) -> String {
                    fill(self.$key, &[$( (stringify!($arg), &$arg as &dyn Display) ),+])
                }
            )?)*

            /// Every sentence with its name, as the platforms that draw their own pages take
            /// them.
            pub fn entries(&self) -> Vec<(&'static str, &'static str)> {
                vec![$( (stringify!($key), self.$key), )*]
            }
        }

        /// Expected placeholder names per localization key.
        #[cfg(test)]
        const PLACES: &[(&str, &[&str])] = &[$( (stringify!($key), &[$($( stringify!($arg) ),+)?]), )*];
    };
}

catalog! {
    // ---------------------------------------------------------------- The four pages
    tab_messages: "信息", "Messages";
    tab_phone: "电话", "Phone";
    tab_devices: "设备", "Devices";
    tab_settings: "设置", "Settings";

    // ---------------------------------------------------------------- Words of every page
    select: "选择", "Select";
    done: "完成", "Done";
    select_all: "全选", "Select all";
    deselect_all: "取消全选", "Deselect all";
    cancel: "取消", "Cancel";
    save: "保存", "Save";
    delete: "删除", "Delete";
    close: "关闭", "Close";
    back: "返回", "Back";
    more: "更多", "More";
    search: "搜索", "Search";
    clear_search: "清空搜索", "Clear search";
    send: "发送", "Send";
    copy: "复制", "Copy";
    copied: "已复制", "Copied";
    copied_to_clipboard: "已复制到剪贴板", "Copied to the clipboard";
    copy_value(value): "复制 {value}", "Copy {value}";
    selected_count(n): "已选 {n} 项", "{n} selected";
    delete_selected(n): "删除所选 ({n})", "Delete selected ({n})";
    /// Accessibility label for a checkmark next to the selected item.
    chosen: "已选择", "Selected";
    online: "在线", "Online";
    offline: "离线", "Offline";

    // ---------------------------------------------------------------- The connection to the hub
    conn_unconfigured: "未配置", "Not set up";
    conn_disconnected: "未连接", "Disconnected";
    conn_kicked: "已在其他设备登录", "Signed in elsewhere";
    conn_connecting: "连接中…", "Connecting…";
    conn_demo: "演示沙箱", "Demo sandbox";
    conn_connected: "已连接", "Connected";
    conn_auth_failed: "令牌无效", "Invalid token";
    conn_reconnecting: "重连中…", "Reconnecting…";
    conn_unconfigured_notice:
        "请先配置并连接自托管 Telrio Hub 服务器，网关设备与多端通话/短信会自动汇聚于此。",
        "Set up and connect to your self-hosted Telrio hub first. Your gateways, calls and messages all come together there.";
    conn_kicked_notice(name):
        "当前账号已在「{name}」登录，本机已下线。",
        "This account signed in on “{name}”, and this device was signed out.";
    conn_auth_failed_notice:
        "访问令牌被服务器拒绝，请修改后重新连接。",
        "The server rejected the access token. Correct it and connect again.";
    conn_reconnecting_notice(why, attempt):
        "连接中断（{why}），正在自动重连（第 {attempt} 次）…",
        "Connection lost ({why}). Reconnecting, attempt {attempt}…";
    link_connect_timeout: "连接超时", "connection timed out";
    link_auth_reply_timeout: "握手响应超时", "no answer to the handshake";
    link_hub_silent: "心跳超时", "no heartbeat from the server";
    link_closed: "连接已关闭", "connection closed";
    link_write_error: "网络写入中断", "network write failed";
    link_network_changed: "网络已切换", "the network changed";
    /// Under the dial pad, by itself.
    not_connected: "未连接服务器", "Not connected to the server";

    // ---------------------------------------------------------------- Settings
    server: "服务器", "Server";
    server_about: "服务器地址与访问令牌", "Address and access token";
    general: "通用", "General";
    general_about: "通话、信息与语言", "Calls, messages and language";
    server_connection: "服务器连接", "Server connection";
    server_connection_state(state): "服务器连接（{state}）", "Server connection ({state})";
    server_address: "服务器地址", "Server address";
    server_address_hint: "IP 或域名", "IP address or domain";
    server_address_example: "IP 或域名，如 192.168.30.245", "IP address or domain, e.g. 192.168.30.245";
    port: "端口", "Port";
    server_tls: "TLS", "TLS";
    access_token: "访问令牌", "Access token";
    access_token_hint: "服务端配置的 Client Token", "The client token set on the server";
    client_name: "客户端名称", "Client name";
    client_name_example: "例如 MacBook Pro", "e.g. MacBook Pro";
    connect: "连接", "Connect";
    disconnect: "断开", "Disconnect";
    hint_host_only:
        "服务器地址只需填写 IP 或域名，无需输入 ws:// 或端口",
        "The server address is an IP address or a domain alone: no ws:// and no port";
    hint_port_range: "端口需为 1–65535 之间的数字", "The port is a number from 1 to 65535";
    p2p_title: "通话P2P直连", "Direct call audio";
    p2p_about:
        "通话时尝试与网关直接传输语音以降低延迟",
        "Try to carry a call's audio straight between this device and the gateway, for less delay";
    collapse_code_title: "折叠验证码短信原文", "Collapse messages with a code";
    collapse_code_about:
        "含验证码的短信默认只显示验证码，点击可查看原文",
        "A message with a verification code shows the code alone. Click to see the whole message";
    language: "语言", "Language";
    language_system: "跟随系统", "System";
    keep_alive_section: "后台运行", "Background";
    keep_alive: "后台常驻", "Stay connected in the background";
    keep_alive_about:
        "息屏与锁屏时保持静默在线，实时接收来电和短信",
        "Stays online quietly while the screen is off or locked, so calls and messages arrive at once";

    // ---------------------------------------------------------------- Versions and upgrades
    // A program's version is a row among what else is known of it; where it stands with the
    // releases is said in that row.
    app_version: "应用版本", "App version";
    server_version: "服务器版本", "Server version";
    gateway_version: "软件版本", "Software version";
    check_updates: "检查更新", "Check for updates";
    checking_updates: "正在检查更新…", "Checking for updates…";
    up_to_date: "已是最新版本", "Up to date";
    update_available(ver): "有新版本 {ver}", "{ver} is available";
    update_badge: "可更新", "Update";
    upgrade: "升级", "Update";
    upgrade_to(ver): "升级到 {ver}", "Update to {ver}";
    update_downloading(pct): "正在传输升级包 {pct}%…", "Downloading the update {pct}%…";
    update_verifying: "正在校验升级包…", "Verifying the update…";
    update_restarting: "正在替换并重启…", "Applying and restarting…";
    /// Confirmation dialog body text shown under `upgrade_to`.
    confirm_upgrade_app:
        "应用将下载新版本并安装。",
        "The app will download the new version and install it.";
    confirm_upgrade_hub:
        "服务器将升级并自动重启，连接会在数秒内恢复。",
        "The server will update and restart. The connection returns in a few seconds.";
    confirm_upgrade_node(name):
        "「{name}」将经由服务器接收升级包并自动重启。",
        "“{name}” will receive the update through the server and restart.";
    upgrade_now: "立即升级", "Update now";
    /// Why an update did not come about: each stands by itself, where the program's row
    /// says where it stands. `with_detail` adds what the network or the system said.
    with_detail(text, detail): "{text}（{detail}）", "{text} ({detail})";
    err_update_unreachable: "无法获取更新信息", "Could not read the releases";
    err_invalid_manifest: "更新清单的签名校验未通过", "The release's signature is not valid";
    err_update_corrupt: "升级包完整性校验未通过", "The update package is not what was published";
    err_update_unrunnable: "升级包无法在该设备上运行", "The update does not run on this device";
    err_update_not_newer: "没有可用的新版本", "There is nothing newer";
    err_update_in_call: "通话结束后再升级", "Not during a call: update once it has ended";
    err_update_busy: "另一项升级正在进行", "Another update is under way";
    err_update_node_offline: "网关设备离线", "The gateway is offline";
    err_read_only_fs: "程序所在分区是只读的，无法替换", "The program is on a read-only filesystem";
    err_permission_denied: "没有替换程序文件的权限", "No permission to replace the program";
    err_insufficient_space: "存储空间不足", "Not enough storage";
    err_update_not_applied: "重启后仍是旧版本", "It restarted as the version it was";
    err_update_failed: "升级未完成", "The update did not complete";

    // ---------------------------------------------------------------- What became of a command
    done_device_renamed: "设备名称已更新", "Gateway renamed";
    done_card_config: "号卡配置已生效", "SIM settings applied";
    done_esim_installed: "eSIM 已写入卡内", "eSIM installed";
    done_esim_renamed: "eSIM 备注已更新", "eSIM nickname updated";
    done_esim_deleted: "eSIM 已删除", "eSIM deleted";
    fail_dial: "无法呼叫", "Cannot call";
    fail_send_sms: "短信发送失败", "Message not sent";
    fail_delete: "删除失败", "Could not delete";
    fail_card_config: "号卡操作未生效", "SIM settings not applied";
    fail_esim: "eSIM 操作未生效", "eSIM action failed";
    fail_device_config: "设备改名未生效", "Gateway not renamed";
    fail_call_control: "通话操作失败", "Call action failed";
    /// Error template combining action prefix and failure reason.
    failure(what, why): "{what}：{why}", "{what}: {why}";
    err_not_connected: "未连接服务器", "not connected to the server";
    err_disconnected: "连接已断开", "the connection was lost";
    err_client_busy: "请求过多，请稍后重试", "too many requests, try again shortly";
    err_timeout: "请求超时，执行结果未知", "the request timed out, its outcome is unknown";
    err_frame_too_large: "请求内容过大", "the request is too large";
    err_auth_failed: "令牌鉴权失败", "the token was rejected";
    err_session_replaced: "账号已在其他设备登录", "the account signed in on another device";
    err_device_offline: "网关设备离线", "the gateway is offline";
    err_line_not_registered: "当前号卡未注册就绪", "the line is not registered";
    err_line_busy: "号卡正在处理其他请求，请稍后重试", "the line is busy with another request, try again shortly";
    err_call_claimed: "来电已在其他设备接听", "the call was answered on another device";
    err_call_not_active: "当前通话不可转接", "the call cannot be moved";
    err_invalid_number: "号码格式无效", "the number is not valid";
    err_sms_too_long: "短信内容超过 16 KiB", "the message is longer than 16 KiB";
    err_invalid_device_name: "设备名称不能包含控制字符", "a name cannot contain control characters";
    err_device_name_too_long: "设备名称最多 64 个字符", "a name has at most 64 characters";
    err_device_not_found: "未找到对应网关设备", "no such gateway";
    err_store: "服务器持久化失败", "the server could not store it";
    err_no_ready_line: "无已注册可用号卡", "no line is registered";
    err_call_active: "通话结束后再试", "there is a call up, try again once it has ended";
    err_radio_off: "基带射频已关闭，VoLTE 需要先打开射频", "the cellular radio is off, and VoLTE needs it";
    err_no_baseband: "该设备没有蜂窝基带，只能用 VoWiFi", "this gateway has no cellular modem, only VoWiFi";
    err_volte_needs_home: "只有当前卡可以使用 VoLTE", "only the current SIM can use VoLTE";
    err_volte_with_epdg:
        "节点配置了固定的 ePDG，线路只走 VoWiFi",
        "the gateway is set to one ePDG, so its lines use VoWiFi alone";
    err_max_lines: "线路数量已达上限", "no more lines can be enabled";
    err_not_euicc: "当前插槽不是 eUICC 卡", "the inserted SIM is not an eUICC";
    err_sim_not_ready: "号卡尚未就绪", "the SIM card is not ready yet";
    err_euicc_busy: "eUICC 正在执行其他操作，请稍候", "the eUICC is busy with another operation";
    err_invalid_iccid: "未找到对应的号卡配置", "no such SIM profile";
    err_invalid_activation_code:
        "激活码格式无效（需为 LPA:1$服务器$激活码）",
        "invalid activation code (expected LPA:1$server$code)";
    err_invalid_confirmation_code: "确认码格式无效", "invalid confirmation code";
    err_confirmation_code_required: "此 eSIM 需要输入运营商确认码", "this eSIM requires a confirmation code";
    err_wrong_confirmation_code: "确认码不正确", "the confirmation code was rejected";
    err_esim_code_refused: "激活码无效或已被使用", "the activation code is invalid or has already been used";
    err_esim_profile_in_use:
        "运营商侧该 eSIM 仍处于绑定/未释放状态（旧卡删卡回执未送达或尚未解绑）",
        "the carrier still marks this eSIM as active or unreleased (delete notification not received)";
    err_esim_profile_unavailable: "运营商配置尚未就绪或已过期", "the eSIM order is expired or not ready yet";
    err_esim_already_installed: "该 eSIM 已在此卡内安装", "this eSIM profile is already installed on the card";
    err_esim_no_memory: "eUICC 剩余存储空间不足", "not enough free memory on the eUICC";
    err_esim_iccid_mismatch: "运营商返回的 ICCID 与预览不一致，已中止写入", "the carrier returned a different ICCID than previewed";
    err_esim_nickname_too_long: "备注名称最多 64 字节", "a nickname is at most 64 UTF-8 bytes";
    err_esim_still_enabled: "启用中的配置需先停用才能删除", "an enabled profile must be disabled before deletion";
    err_esim_delete_disallowed: "此 eSIM 配置禁止删除", "this profile does not allow deletion";

    // ---------------------------------------------------------------- Gateways and their cards
    gateways: "网关设备", "Gateways";
    gateways_online(online, total): "{online} / {total} 在线", "{online} / {total} online";
    gateways_none: "尚无网关设备在线", "No gateway is online";
    gateways_none_about:
        "网关设备上的 telrio-node 连入当前 Hub 后，会自动出现在此列表中。",
        "A gateway appears here by itself once its telrio-node connects to this hub.";
    gateways_waiting: "等待网关设备上报状态", "Waiting for a gateway to report";
    gateways_after_connect: "连接服务器后将在此显示网关设备", "Gateways appear here once you are connected to the server";
    gateway: "设备详情", "Gateway";
    gateway_gone: "设备不存在或已移除", "This gateway is gone";
    lines_of_four(n): "{n}/4 线", "{n}/4 lines";
    lines_online_of_four(n): "{n} / 4 在线", "{n} / 4 online";
    line_online_one: "1 线在线", "1 line online";
    lines_online(n): "{n} 线在线", "{n} lines online";
    lines_enabled(n): "已启用线路 {n} / 4", "Lines enabled: {n} / 4";
    lines: "并发线路", "Lines";
    current_card: "当前卡", "Current SIM";
    current_card_is(name): "当前卡: {name}", "Current SIM: {name}";
    rename: "重命名", "Rename";
    rename_ask: "重命名…", "Rename…";
    rename_device: "重命名设备", "Rename gateway";
    restore_default: "恢复默认", "Restore default";
    restore_default_name: "恢复默认名称", "Restore default name";
    device_name: "设备名称", "Name";
    device_name_or_default: "设备名称（留空恢复默认）", "Name (empty for the default)";
    device_name_or_model(model): "设备名称（留空恢复 {model}）", "Name (empty for {model})";
    device_status: "设备状态", "Status";
    connection_status: "连接状态", "Connection";
    device_model: "设备型号", "Model";
    device_model_is(model): "设备型号：{model}", "Model: {model}";
    battery: "设备电量", "Battery";
    charging: "充电中", "charging";
    radio: "基带射频", "Cellular radio";
    card_reader: "智能卡读卡器", "Smart card reader";
    baseband: "基带状态", "Baseband";
    hardware_kind: "硬件形态", "Hardware";
    borrowing_card:
        "正在为其他卡注册线路，完成后自动切回当前卡。",
        "Registering a line for another SIM. The current SIM comes back by itself afterwards.";
    card_list(n): "卡列表 ({n})", "SIMs ({n})";
    cards_section(n): "SIM 与 eSIM 号卡（{n} 线就绪）", "SIMs and eSIMs ({n} ready)";
    no_card_info: "未读取到号卡信息", "No SIM information";
    mode_off: "关", "Off";
    line_off_choice: "关闭线路", "Line off";
    line_mode: "线路接入模式", "Line access";
    switch_to: "切换", "Switch";
    switch_esim: "切换 eSIM", "Switch eSIM";
    add_esim: "添加 eSIM", "Add eSIM";
    add_esim_ask: "添加 eSIM…", "Add eSIM…";
    esim_eid: "EID", "EID";
    copy_eid: "复制 EID", "Copy EID";
    eid_copied: "已复制 EID", "EID copied";
    scan_qr: "扫描二维码", "Scan QR code";
    scan_qr_prompt:
        "将运营商提供的 eSIM 二维码放入框内",
        "Position the carrier’s eSIM QR code within the frame";
    torch: "手电筒", "Torch";
    photo_album: "相册", "Photos";
    choose_qr_image: "从图片识别", "Choose QR image";
    enter_code_manually: "手动输入激活码", "Enter Details Manually";
    manual_entry_title: "手动输入", "Manual Entry";
    esim_smdp_address: "SM-DP+ 地址", "SM-DP+ Address";
    activation_code: "激活码", "Activation code";
    open_settings: "前往系统设置", "Open Settings";
    qr_not_found: "未在图片中识别到二维码", "No QR code found in the image";
    camera_permission_needed: "需要相机权限以扫描二维码", "Camera access is required to scan QR codes";
    camera_unavailable: "未检测到可用摄像头", "No camera available";
    esim_preview_check: "下一步", "Next";
    esim_checking: "正在向运营商核验…", "Verifying with carrier…";
    esim_confirm_install: "确认写入", "Install eSIM";
    esim_provider: "运营商", "Carrier";
    esim_profile_name: "配置名称", "Profile";
    esim_smdp: "SM-DP+ 服务器", "SM-DP+ server";
    confirmation_code: "确认码", "Confirmation code";
    confirmation_code_optional: "选填", "Optional";
    confirmation_code_required_hint: "运营商要求必填", "Required by carrier";
    esim_stage_auth: "正在与运营商双向鉴权…", "Authenticating with carrier…";
    esim_stage_download: "正在下载加密配置包…", "Downloading encrypted profile…";
    esim_stage_write(done, total): "正在写入 eUICC（{done}/{total}）…", "Writing to eUICC ({done}/{total})…";
    rename_esim: "修改备注", "Edit nickname";
    rename_esim_ask: "修改备注…", "Edit nickname…";
    esim_nickname_hint: "备注名称（留空恢复默认）", "Nickname (empty for default)";
    esim_nickname_or_default(name): "备注名称（留空恢复 {name}）", "Nickname (empty for {name})";
    delete_esim: "删除 eSIM", "Delete eSIM";
    delete_esim_ask: "删除 eSIM…", "Delete eSIM…";
    delete_esim_confirm(name):
        "确定从芯片中永久删除「{name}」？多数运营商二维码仅限使用一次，删除后可能无法重新写入。",
        "Permanently delete “{name}” from the eUICC? Many carrier QR codes are single-use and cannot be downloaded again.";
    op_deleting: "删除中…", "Deleting…";
    op_renaming: "保存中…", "Saving…";

    // ---------------------------------------------------------------- Where a line stands
    line_off: "已关闭", "Off";
    line_ready(access): "{access} 就绪", "{access} ready";
    /// A line that is leaving the access it is on for the one chosen for it.
    line_moving(access): "正在切换到 {access}", "Switching to {access}";
    line_moving_after_call: "通话结束后切换。", "It switches once the call has ended.";
    /// A line that is leaving its access to come up again on the same one.
    line_leaving: "正在重新连接", "Reconnecting";
    /// Under a line that is on the other access than the one chosen for it, or going for it.
    line_mode_unavailable(access, why, other):
        "{access} 暂时用不了（{why}），先用 {other}，能用时自动切回。",
        "{access} cannot be had just now ({why}). The line uses {other} meanwhile, and goes back by itself.";
    line_queued: "排队等卡", "Queued for the card";
    line_card_busy: "等待切卡", "Waiting to switch";
    line_card_busy_euicc:
        "eUICC 刚启用过一个配置，一两分钟内不接受切换；到时自动切卡注册。",
        "The eUICC has only just enabled a profile and takes no switch for a minute or two. The line switches and registers by itself after that.";
    line_card_busy_call:
        "通话期间不切换 eSIM 配置，通话结束后自动切卡注册。",
        "eSIM profiles are not switched during a call. The line switches and registers by itself once the call ends.";
    line_sim: "准备 SIM 卡", "Preparing the SIM";
    line_switching: "切换配置", "Switching profile";
    line_attach: "LTE 驻网", "LTE attach";
    line_bearer: "IMS 承载", "IMS bearer";
    line_ike: "ePDG 握手", "ePDG handshake";
    line_ike_auth: "ePDG 鉴权", "ePDG authentication";
    line_register: "IMS 注册", "IMS registration";
    line_retry: "等待重试", "Waiting to retry";
    /// While the answer to a command for a card is awaited: a change of profile, a line
    /// switched off. (A line told to change access says `line_moving`, as the line itself
    /// goes on saying once the answer is there.)
    op_switching: "切换中…", "Switching…";
    op_turning_off: "关闭中…", "Turning off…";

    // ---------------------------------------------------------------- The modem and the card slot
    bb_gateway_offline: "网关离线", "Gateway offline";
    bb_none: "无基带 · 纯 VoWiFi", "No baseband · VoWiFi only";
    bb_no_hardware: "硬件未就绪", "Hardware not ready";
    bb_no_card: "未插卡", "No SIM";
    bb_card_fault: "SIM 卡无响应", "SIM not responding";
    bb_probing: "正在读卡…", "Reading the SIM…";
    bb_radio_off: "射频已关", "Radio off";
    bb_roaming: "漫游驻网", "Registered, roaming";
    bb_registered: "已驻网", "Registered";
    bb_searching: "未驻网", "Not registered";
    card_no_hardware_notice:
        "未检测到可用调制解调器或智能卡读卡器",
        "No modem or smart card reader was found";
    card_empty_notice: "卡槽未插入 SIM 卡", "There is no SIM in the slot";
    card_fault: "读卡异常", "SIM fault";
    card_fault_notice(why): "卡槽检测到异常：{why}", "The card slot reports a fault: {why}";
    card_fault_no_atr:
        "SIM 卡无 ATR 响应（芯片损坏、接触不良或插反）",
        "the SIM does not answer its reset (a damaged chip, a poor contact, or put in the wrong way round)";
    card_reading: "读取中…", "Reading…";
    card_reading_notice: "正在读取 SIM / eUICC 号卡信息…", "Reading the SIM / eUICC…";
    card_no_profile: "无 eSIM 配置", "No eSIM profile";
    card_no_profile_notice:
        "已识别 eUICC 芯片，卡内暂未安装 eSIM 配置",
        "An eUICC was found. It has no eSIM profile installed yet";
    card_no_profile_notice_eid(tail):
        "已识别 eUICC 芯片（EID …{tail}），卡内暂未安装 eSIM 配置",
        "An eUICC was found (EID …{tail}). It has no eSIM profile installed yet";
    card_unset: "未设置", "Not set";

    // ---------------------------------------------------------------- Messages
    new_message: "新信息", "New message";
    sending: "发送中…", "Sending…";
    sending_text(text): "发送中：{text}", "Sending: {text}";
    no_results: "无匹配结果", "No results";
    no_messages: "暂无信息", "No messages";
    no_messages_about: "点击右上角“新信息”发起对话", "Click “New message” above to start a conversation";
    pick_thread: "选择左侧会话查看详情", "Select a conversation on the left";
    pick_thread_or_recipient: "请选择会话或输入收件人", "Select a conversation or enter a recipient";
    enter_recipient: "请输入收件人号码", "Enter the recipient's number";
    no_ready_line: "暂无已注册号卡", "No registered line";
    send_from: "选择发送号卡", "Send from";
    choose_line: "选择线路", "Choose line";
    to: "收件人", "To";
    from: "发件人", "From";
    to_label: "收件人：", "To:";
    from_label: "发件人：", "From:";
    from_line(line): "发件人：{line}", "From: {line}";
    recipient_hint: "输入电话号码", "Enter a phone number";
    recipient_field: "收件人：输入电话号码", "To: enter a phone number";
    recipient_example: "输入对方号码，例如 +447700900123", "Enter a number, e.g. +447700900123";
    compose_hint: "信息 · 短信", "Text message";
    compose_hint_keys:
        "输入信息内容，回车发送，Shift+回车换行",
        "Type a message. Return sends, Shift+Return starts a new line";
    code: "验证码", "Code";
    show_original: "查看原文", "Show message";
    hide_original: "收起原文", "Hide message";
    copy_code: "复制验证码", "Copy code";
    copy_code_value(code): "复制验证码 {code}", "Copy code {code}";
    copied_code(code): "已复制验证码 {code}", "Copied code {code}";
    code_tap_to_copy(code): "验证码 {code} · 点此复制", "Code {code} · tap to copy";
    copy_message: "复制短信内容", "Copy message";
    copy_number: "复制号码", "Copy number";
    select_threads_ask: "选择多个会话…", "Select conversations…";
    select_messages: "选择信息", "Select messages";
    select_messages_ask: "选择信息…", "Select messages…";
    delete_message: "删除此条信息", "Delete message";
    delete_message_ask: "删除此条信息…", "Delete message…";
    delete_thread_ask: "删除会话…", "Delete conversation…";
    load_older: "加载更早信息", "Load earlier messages";
    reply: "直接回复", "Reply";
    reply_hint: "输入短信回复内容…", "Type a reply…";
    unread(n): "{n} 条未读", "{n} unread";

    // ---------------------------------------------------------------- Asking before deleting
    delete_thread_title(peer): "删除与「{peer}」的会话？", "Delete the conversation with {peer}?";
    delete_threads_title(n): "删除所选的 {n} 个会话？", "Delete the {n} selected conversations?";
    delete_thread_confirm: "删除会话", "Delete conversation";
    delete_threads_confirm(n): "删除 {n} 个会话", "Delete {n} conversations";
    delete_threads_note:
        "会话内的全部短信将从本机、服务器及其他设备上永久移除，无法恢复。",
        "All of the messages are removed for good from this device, the server and your other devices. This cannot be undone.";
    delete_sms_title: "删除这条短信？", "Delete this message?";
    delete_sms_title_n(n): "删除所选的 {n} 条短信？", "Delete the {n} selected messages?";
    delete_sms_confirm: "删除短信", "Delete message";
    delete_sms_confirm_n(n): "删除 {n} 条短信", "Delete {n} messages";
    delete_call_title: "删除这条通话记录？", "Delete this call?";
    delete_calls_title(n): "删除所选的 {n} 条通话记录？", "Delete the {n} selected calls?";
    delete_call_confirm: "删除通话记录", "Delete call";
    delete_calls_confirm(n): "删除 {n} 条通话记录", "Delete {n} calls";
    delete_note:
        "删除后将同步从本机、服务器及其他设备上移除，无法恢复。",
        "The deletion reaches the server and your other devices as well, and cannot be undone.";

    // ---------------------------------------------------------------- The call list and the dial pad
    recents: "通话记录", "Recents";
    filter_all: "全部", "All";
    filter_missed: "未接", "Missed";
    missed_only: "仅未接", "Missed only";
    missed_call: "未接来电", "Missed call";
    no_missed_calls: "暂无未接来电", "No missed calls";
    no_calls: "暂无通话记录", "No calls";
    call: "呼叫", "Call";
    call_back: "回拨", "Call back";
    send_message: "发送信息", "Send message";
    select_calls_ask: "选择多条记录…", "Select calls…";
    delete_call_ask: "删除此条记录…", "Delete call…";
    call_from: "选择外呼号卡", "Call from";
    dial_hint: "输入或粘贴号码", "Enter or paste a number";
    paste_number: "粘贴号码", "Paste number";
    paste_replace: "粘贴并替换", "Paste and replace";
    paste_append: "追加粘贴", "Paste and append";
    clear_input: "清空输入", "Clear";
    clipboard_empty: "剪贴板为空", "The clipboard is empty";
    clipboard_no_number: "剪贴板中没有有效电话号码", "The clipboard holds no phone number";
    phone_number: "电话号码", "Phone number";
    open_keypad: "打开拨号键盘", "Open keypad";
    close_keypad: "关闭拨号键盘", "Close keypad";
    delete_digit: "删除一位", "Delete digit";
    outgoing: "呼出", "Outgoing";
    incoming: "呼入", "Incoming";
    call_details: "通话详情", "Call details";
    unanswered: "未接通", "Unanswered";

    // ---------------------------------------------------------------- A call
    answer: "接听", "Answer";
    decline: "拒接", "Decline";
    hang_up: "挂断", "Hang up";
    cancel_call: "取消呼叫", "Cancel call";
    hold_and_answer: "保持并接听", "Hold & answer";
    end_and_answer: "挂断并接听", "End & answer";
    mute: "静音", "Mute";
    muted: "已静音", "Muted";
    keypad: "拨号键盘", "Keypad";
    hide_keypad: "收起键盘", "Hide keypad";
    speaker: "免提", "Speaker";
    earpiece: "听筒", "Earpiece";
    minimize: "收起", "Minimize";
    return_to_call: "返回通话", "Return to call";
    take_over: "转接到本机", "Move here";
    call_incoming: "来电振铃中…", "Incoming call…";
    call_ringing: "对方振铃中…", "Ringing…";
    call_dialing: "正在呼叫…", "Calling…";
    call_ended: "通话已结束", "Call ended";
    call_in_progress: "正在通话", "In a call";
    call_on(owner): "正在 {owner} 通话中", "In a call on {owner}";
    call_held: "通话保持中", "Call on hold";
    /// Of a call that is kept while it has no way for its voice.
    call_reconnecting: "重新连接中…", "Reconnecting…";
    on_hold: "保持中", "On hold";
    on_hold_for(time): "保持中 {time}", "On hold {time}";
    on_hold_ringing: "保持 · 对方振铃", "On hold · ringing";
    on_hold_incoming: "保持 · 来电振铃", "On hold · incoming";
    call_waiting: "新来电等待中", "Call waiting";
    call_between_own_lines: "本机双卡互拨", "Between your own lines";
    incoming_on(line): "{line} 来电", "Incoming on {line}";
    /// Beside a number that is one of the user's own lines.
    own_line(label): "本机 {label}", "Your {label}";
    current_call: "当前通话", "Current call";
    badge_incoming: "来电", "Incoming";
    badge_ringing: "振铃", "Ringing";
    badge_calling: "呼叫", "Calling";
    badge_calls(n): "{n} 通", "{n} calls";
    tray_in_call: "通话", "In call";
    unknown_number: "未知号码", "Unknown number";
    answered_on(name): "来电已在 {name} 接听", "The call was answered on {name}";
    another_device: "其他设备", "another device";

    // ---------------------------------------------------------------- The microphone and the speaker
    mic_denied:
        "未开启麦克风权限，对方无法听到您的声音",
        "Microphone access is off, so the other side cannot hear you";
    mic_open_settings:
        "请在系统设置中开启 Telrio 麦克风权限",
        "Allow Telrio to use the microphone in Settings";
    mic_listen_only: "麦克风未授权，当前仅收听", "No microphone access: you can only listen";
    mic_enable: "启用麦克风", "Enable microphone";
    mic_unavailable: "麦克风不可用，当前仅收听", "The microphone is unavailable: you can only listen";
    audio_start_failed:
        "无法启动通话音频，请检查音频设备及权限",
        "Call audio could not start. Check the audio device and permissions";
    speaker_failed: "无法切换到扬声器", "Could not switch to the speaker";
    audio_device_lost: "音频设备已断开", "The audio device was disconnected";

    // ---------------------------------------------------------------- Notifications
    channel_incoming: "来电提醒", "Incoming calls";
    channel_ongoing: "通话中", "Ongoing calls";
    channel_messages: "新短信提醒", "New messages";
    /// APNs `loc-key` alert templates mirrored in `mobile/ios/Telrio/Resources/*.lproj/Localizable.strings`.
    push_code_title(code, peer, line): "[验证码 {code}] {peer} -> {line}", "[Code {code}] {peer} -> {line}";
    push_new_message: "收到新消息", "New message";

    // ---------------------------------------------------------------- The desktop's menus
    menu_settings: "设置…", "Settings…";
    menu_quit: "退出 Telrio", "Quit Telrio";
    menu_edit: "编辑", "Edit";
    menu_cut: "剪切", "Cut";
    menu_copy: "拷贝", "Copy";
    menu_paste: "粘贴", "Paste";
    menu_select_all: "全选", "Select All";
    menu_window: "窗口", "Window";
    menu_new_message: "新建信息", "New Message";
    menu_minimize: "最小化", "Minimize";
    menu_close_window: "关闭窗口", "Close Window";
    tray_open: "打开 Telrio 主窗口", "Open Telrio";

    // ---------------------------------------------------------------- Days
    yesterday_at(time): "昨天 {time}", "Yesterday {time}";
    month_day_at(month, day, time): "{month}{day}日 {time}", "{month} {day} {time}";
    /// The twelve months as `month_day_at` takes them, a space between each.
    months:
        "1月 2月 3月 4月 5月 6月 7月 8月 9月 10月 11月 12月",
        "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec";
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places(template: &str) -> Vec<&str> {
        let mut found = Vec::new();
        let mut rest = template;
        while let Some(open) = rest.find('{') {
            let after = &rest[open + 1..];
            let Some(close) = after.find('}') else { break };
            found.push(&after[..close]);
            rest = &after[close + 1..];
        }
        found.sort_unstable();
        found.dedup();
        found
    }

    #[test]
    fn each_sentence_names_the_same_places_in_both_languages() {
        let (zh, en) = (ZH.entries(), EN.entries());
        assert_eq!(zh.len(), PLACES.len());
        for (((key, zh), (_, en)), (name, declared)) in zh.into_iter().zip(en).zip(PLACES) {
            assert_eq!(key, *name);
            let mut declared = declared.to_vec();
            declared.sort_unstable();
            assert_eq!(places(zh), declared, "{key} in Chinese: {zh}");
            assert_eq!(places(en), declared, "{key} in English: {en}");
            assert!(!zh.trim().is_empty() && !en.trim().is_empty(), "{key} says nothing");
        }
    }

    #[test]
    fn a_sentence_is_filled_by_name_and_keeps_what_it_is_not_given() {
        assert_eq!(ZH.selected_count(3), "已选 3 项");
        assert_eq!(EN.selected_count(3), "3 selected");
        assert_eq!(
            ZH.conn_reconnecting_notice(ZH.link_hub_silent, 2),
            "连接中断（心跳超时），正在自动重连（第 2 次）…"
        );
        assert_eq!(
            EN.conn_reconnecting_notice(EN.link_hub_silent, 2),
            "Connection lost (no heartbeat from the server). Reconnecting, attempt 2…"
        );
        assert_eq!(EN.failure(EN.fail_dial, EN.err_no_ready_line), "Cannot call: no line is registered");
        // Substituted values are not rescanned for nested placeholders.
        assert_eq!(fill("{a} {b}", &[("a", &"{b}"), ("b", &"x")]), "{b} x");
        assert_eq!(fill("{missing} {", &[("n", &1)]), "{missing} {");
    }

    #[test]
    fn a_platform_language_tag_gives_the_language() {
        for tag in ["zh", "zh-Hans", "zh_CN", "zh-Hans-CN", "ZH-cn"] {
            assert_eq!(Lang::from_tag(tag), Lang::Zh, "{tag}");
        }
        for tag in ["en", "en-GB", "fr-FR", "ja", "", "z"] {
            assert_eq!(Lang::from_tag(tag), Lang::En, "{tag}");
        }
        assert_eq!(ZH.months.split(' ').count(), 12);
        assert_eq!(EN.months.split(' ').count(), 12);
    }
}
