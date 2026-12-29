//! Live macOS `AVFoundation` (`AVCaptureSession` + `AVCaptureVideoDataOutput` `420f` Y-plane)
//! QR scanner feeding `TelrioClient::scan_esim_qr_luma`.
//!
//! Zero steady-state overhead: the capture session runs strictly while `Kind::QrCamera` is mounted
//! and `active == true`, stopping immediately on match or unmount.

use std::ffi::c_void;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use block2::RcBlock;
use dispatch2::{DispatchQueue, DispatchQueueAttr};
use objc2::rc::Retained;
use objc2::runtime::{AnyClass, AnyObject, Bool, NSObjectProtocol};
use objc2::{define_class, msg_send, AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAutoresizingMaskOptions, NSBezierPath, NSBox, NSBoxType, NSColor, NSLayoutConstraint,
    NSLineCapStyle, NSTextAlignment, NSTextField, NSTitlePosition, NSView, NSWindingRule,
};
use objc2_core_foundation::CGAffineTransform;
use objc2_foundation::{NSArray, NSDictionary, NSNumber, NSObject, NSPoint, NSRect, NSSize, NSString};
use objc2_quartz_core::CALayer;
use telrio_core::{t, TelrioClient};
use telrio_ui::node::{Padding, TextStyle};

use super::style;
use super::view_host::pin_edges;

#[link(name = "AVFoundation", kind = "framework")]
extern "C" {}

#[link(name = "CoreMedia", kind = "framework")]
extern "C" {
    fn CMSampleBufferGetImageBuffer(sbuf: *mut c_void) -> *mut c_void;
}

#[link(name = "CoreVideo", kind = "framework")]
extern "C" {
    fn CVPixelBufferLockBaseAddress(pixel_buffer: *mut c_void, lock_flags: u64) -> i32;
    fn CVPixelBufferUnlockBaseAddress(pixel_buffer: *mut c_void, unlock_flags: u64) -> i32;
    fn CVPixelBufferGetPlaneCount(pixel_buffer: *mut c_void) -> usize;
    fn CVPixelBufferGetWidthOfPlane(pixel_buffer: *mut c_void, plane_index: usize) -> usize;
    fn CVPixelBufferGetHeightOfPlane(pixel_buffer: *mut c_void, plane_index: usize) -> usize;
    fn CVPixelBufferGetBytesPerRowOfPlane(pixel_buffer: *mut c_void, plane_index: usize) -> usize;
    fn CVPixelBufferGetBaseAddressOfPlane(
        pixel_buffer: *mut c_void,
        plane_index: usize,
    ) -> *const u8;
}

const K_CV_PIXEL_BUFFER_LOCK_READ_ONLY: u64 = 1;
const K_CV_PIXEL_FORMAT_420F: u32 = 0x3432_3066;
const LAYER_AUTORESIZE_FILL: u32 = 2 | 16;

unsafe fn set_session_running(sess: &AnyObject, want_running: bool) {
    let is_on: Bool = unsafe { msg_send![sess, isRunning] };
    if want_running && !is_on.as_bool() {
        let _: () = unsafe { msg_send![sess, startRunning] };
    } else if !want_running && is_on.as_bool() {
        let _: () = unsafe { msg_send![sess, stopRunning] };
    }
}

pub struct QrDelegateIvars {
    client: Arc<TelrioClient>,
    device_id: String,
    running: Arc<AtomicBool>,
    session: Retained<AnyObject>,
    last_scan: Mutex<Option<Instant>>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[name = "TelrioMacQrFrameDelegate"]
    #[ivars = QrDelegateIvars]
    pub struct QrFrameDelegate;

    unsafe impl NSObjectProtocol for QrFrameDelegate {}

    impl QrFrameDelegate {
        #[unsafe(method(captureOutput:didOutputSampleBuffer:fromConnection:))]
        fn did_output(&self, _out: &AnyObject, sbuf: *mut c_void, _conn: &AnyObject) {
            let ivars = self.ivars();
            if !ivars.running.load(Ordering::Acquire) || sbuf.is_null() {
                return;
            }
            let now = Instant::now();
            {
                let mut last = ivars.last_scan.lock().unwrap_or_else(|e| e.into_inner());
                if last.is_some_and(|p| now.saturating_duration_since(p) < Duration::from_millis(120)) {
                    return;
                }
                *last = Some(now);
            }

            let pb = unsafe { CMSampleBufferGetImageBuffer(sbuf) };
            if pb.is_null()
                || unsafe { CVPixelBufferLockBaseAddress(pb, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY) } != 0
            {
                return;
            }
            let matched = unsafe {
                let out = if CVPixelBufferGetPlaneCount(pb) >= 1 {
                    let (base, w, h, bpr) = (
                        CVPixelBufferGetBaseAddressOfPlane(pb, 0),
                        CVPixelBufferGetWidthOfPlane(pb, 0),
                        CVPixelBufferGetHeightOfPlane(pb, 0),
                        CVPixelBufferGetBytesPerRowOfPlane(pb, 0),
                    );
                    if !base.is_null() && w >= 21 && h >= 21 && bpr >= w {
                        // Restrict recognition strictly to the centered 184×184pt reticle box
                        // inside the 440×284pt `ResizeAspectFill` camera preview.
                        let scale = (440.0 / w as f64).max(284.0 / h as f64);
                        let side = ((196.0 / scale).round() as usize).clamp(21, w.min(h));
                        let x0 = (w - side) / 2;
                        let y0 = (h - side) / 2;
                        let sub_base = base.add(y0 * bpr + x0);
                        let luma = slice::from_raw_parts(sub_base, (side - 1) * bpr + side);
                        ivars.client.scan_esim_qr_luma(
                            &ivars.device_id,
                            luma,
                            side as u32,
                            side as u32,
                            bpr as u32,
                        )
                    } else {
                        false
                    }
                } else {
                    false
                };
                let _ = CVPixelBufferUnlockBaseAddress(pb, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY);
                out
            };

            if matched {
                ivars.running.store(false, Ordering::Release);
                unsafe { set_session_running(&ivars.session, false) };
            }
        }
    }
);

define_class!(
    #[unsafe(super(NSView))]
    #[name = "TelrioMacQrReticleView"]
    #[thread_kind = MainThreadOnly]
    pub struct QrReticleView;

    unsafe impl NSObjectProtocol for QrReticleView {}

    impl QrReticleView {
        #[unsafe(method_id(hitTest:))]
        fn hit_test(&self, _point: NSPoint) -> Option<Retained<NSView>> {
            None
        }

        #[unsafe(method(drawRect:))]
        fn draw_rect(&self, _dirty: NSRect) {
            let bounds = self.bounds();
            let side = (bounds.size.height - 84.0).clamp(136.0, 188.0);
            let rect = NSRect::new(
                NSPoint::new(
                    bounds.origin.x + (bounds.size.width - side) * 0.5,
                    bounds.origin.y + (bounds.size.height - side) * 0.5,
                ),
                NSSize::new(side, side),
            );
            let radius = 22.0_f64;
            let arm = 24.0_f64;

            let mask = NSBezierPath::bezierPath();
            mask.setWindingRule(NSWindingRule::EvenOdd);
            mask.appendBezierPathWithRect(bounds);
            mask.appendBezierPathWithRoundedRect_xRadius_yRadius(rect, radius, radius);
            style::srgb(0, 0, 0, 0.40).setFill();
            mask.fill();

            let rim = NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(rect, radius, radius);
            rim.setLineWidth(1.0);
            style::srgb(255, 255, 255, 0.18).setStroke();
            rim.stroke();

            let corners = NSBezierPath::bezierPath();
            corners.setLineWidth(3.0);
            corners.setLineCapStyle(NSLineCapStyle::Round);
            let (min_x, min_y) = (rect.origin.x, rect.origin.y);
            let (max_x, max_y) = (min_x + side, min_y + side);

            // Bottom-left & top-left / right corners in AppKit unflipped coordinates
            for (cx, cy, sx, sy, start_deg, end_deg, ex, ey) in [
                (min_x + radius, min_y + radius, min_x, min_y + radius + arm, 180.0, 270.0, min_x + radius + arm, min_y),
                (max_x - radius, min_y + radius, max_x - radius - arm, min_y, 270.0, 360.0, max_x, min_y + radius + arm),
                (max_x - radius, max_y - radius, max_x, max_y - radius - arm, 0.0, 90.0, max_x - radius - arm, max_y),
                (min_x + radius, max_y - radius, min_x + radius + arm, max_y, 90.0, 180.0, min_x, max_y - radius - arm),
            ] {
                corners.moveToPoint(NSPoint::new(sx, sy));
                corners.appendBezierPathWithArcWithCenter_radius_startAngle_endAngle_clockwise(
                    NSPoint::new(cx, cy),
                    radius,
                    start_deg,
                    end_deg,
                    false,
                );
                corners.lineToPoint(NSPoint::new(ex, ey));
            }
            style::srgb(255, 255, 255, 0.96).setStroke();
            corners.stroke();
        }
    }
);

pub struct MacQrCameraHost {
    pub root: Retained<NSView>,
    video_host: Retained<NSView>,
    reticle_view: Retained<NSView>,
    hint_label: Retained<NSTextField>,
    queue: Retained<DispatchQueue>,
    running: Arc<AtomicBool>,
    delegate: Option<Retained<QrFrameDelegate>>,
    preview_layer: Option<Retained<CALayer>>,
    session: Option<Retained<AnyObject>>,
    client: Weak<TelrioClient>,
    device_id: String,
    active: bool,
    requested_permission: bool,
}

impl MacQrCameraHost {
    pub fn new(
        mtm: MainThreadMarker,
        client: Weak<TelrioClient>,
        device_id: &str,
        active: bool,
    ) -> Self {
        let box_view = NSBox::new(mtm);
        box_view.setTranslatesAutoresizingMaskIntoConstraints(false);
        box_view.setBoxType(NSBoxType::Custom);
        box_view.setTitlePosition(NSTitlePosition::NoTitle);
        box_view.setBorderWidth(1.0);
        box_view.setBorderColor(&NSColor::separatorColor());
        box_view.setCornerRadius(14.0);
        box_view.setFillColor(&style::srgb(12, 13, 16, 1.0));

        let content = box_view.contentView().expect("camera box contentView");
        content.setWantsLayer(true);
        if let Some(layer) = content.layer() {
            layer.setCornerRadius(13.0);
            layer.setMasksToBounds(true);
        }

        let video_host = NSView::new(mtm);
        video_host.setWantsLayer(true);
        video_host.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewWidthSizable
                | NSAutoresizingMaskOptions::ViewHeightSizable,
        );
        pin_edges(&video_host, &content, Padding::ZERO);

        let reticle_alloc = QrReticleView::alloc(mtm).set_ivars(());
        let reticle_typed: Retained<QrReticleView> = unsafe { msg_send![super(reticle_alloc), init] };
        let reticle_view: Retained<NSView> = Retained::into_super(reticle_typed);
        reticle_view.setTranslatesAutoresizingMaskIntoConstraints(false);
        reticle_view.setHidden(true);
        pin_edges(&reticle_view, &content, Padding::ZERO);

        let hint_label = NSTextField::wrappingLabelWithString(&NSString::from_str(""), mtm);
        hint_label.setTranslatesAutoresizingMaskIntoConstraints(false);
        hint_label.setAlignment(NSTextAlignment::Center);
        hint_label.setFont(Some(&style::font(TextStyle::Body)));
        hint_label.setTextColor(Some(&style::srgb(220, 223, 230, 0.92)));
        content.addSubview(&hint_label);
        NSLayoutConstraint::activateConstraints(&NSArray::from_retained_slice(&[
            hint_label
                .leadingAnchor()
                .constraintEqualToAnchor_constant(&content.leadingAnchor(), 28.0),
            hint_label
                .trailingAnchor()
                .constraintEqualToAnchor_constant(&content.trailingAnchor(), -28.0),
            hint_label
                .centerYAnchor()
                .constraintEqualToAnchor(&content.centerYAnchor()),
        ]));

        let queue = DispatchQueue::new("io.telrio.desktop.qr-camera", DispatchQueueAttr::SERIAL);
        let mut this = Self {
            root: Retained::into_super(box_view),
            video_host,
            reticle_view,
            hint_label,
            queue: queue.into(),
            running: Arc::new(AtomicBool::new(false)),
            delegate: None,
            preview_layer: None,
            session: None,
            client,
            device_id: device_id.to_owned(),
            active,
            requested_permission: false,
        };
        this.refresh();
        this
    }

    pub fn sync(&mut self, device_id: &str, active: bool) {
        if self.device_id != device_id {
            self.stop();
            self.device_id = device_id.to_owned();
        }
        self.active = active;
        self.refresh();
    }

    pub(super) fn refresh(&mut self) {
        if !self.active {
            return self.stop();
        }
        let Some(client) = self.client.upgrade() else {
            return self.show_hint(t().camera_unavailable);
        };
        let Some(dev_cls) = AnyClass::get(c"AVCaptureDevice") else {
            return self.show_hint(t().camera_unavailable);
        };
        let media = NSString::from_str("vide");
        let status: isize = unsafe { msg_send![dev_cls, authorizationStatusForMediaType: &*media] };
        match status {
            3 => {
                if self.session.is_none() && self.try_start(dev_cls, &media, client).is_none() {
                    self.show_hint(t().camera_unavailable);
                }
            }
            0 => {
                self.show_hint(t().camera_permission_needed);
                if !self.requested_permission {
                    self.requested_permission = true;
                    let handler = RcBlock::new(move |_granted: Bool| {
                        DispatchQueue::main().exec_async(super::camera_permission_changed);
                    });
                    unsafe {
                        let _: () = msg_send![
                            dev_cls,
                            requestAccessForMediaType: &*media,
                            completionHandler: &*handler
                        ];
                    }
                }
            }
            _ => {
                self.stop();
                self.show_hint(t().camera_permission_needed);
            }
        }
    }

    fn show_hint(&self, msg: &str) {
        self.reticle_view.setHidden(true);
        self.hint_label.setStringValue(&NSString::from_str(msg));
        self.hint_label.setHidden(false);
    }

    fn try_start(
        &mut self,
        dev_cls: &AnyClass,
        media: &NSString,
        client: Arc<TelrioClient>,
    ) -> Option<()> {
        let (in_cls, out_cls, sess_cls, layer_cls) = (
            AnyClass::get(c"AVCaptureDeviceInput")?,
            AnyClass::get(c"AVCaptureVideoDataOutput")?,
            AnyClass::get(c"AVCaptureSession")?,
            AnyClass::get(c"AVCaptureVideoPreviewLayer")?,
        );
        let device: Option<Retained<AnyObject>> =
            unsafe { msg_send![dev_cls, defaultDeviceWithMediaType: media] };
        let device = device?;
        let mut err: *mut AnyObject = std::ptr::null_mut();
        let input: Option<Retained<AnyObject>> =
            unsafe { msg_send![in_cls, deviceInputWithDevice: &*device, error: &mut err] };
        let input = input?;

        let session: Retained<AnyObject> = unsafe { msg_send![sess_cls, new] };
        let can_in: Bool = unsafe { msg_send![&*session, canAddInput: &*input] };
        if !can_in.as_bool() {
            return None;
        }
        let output: Retained<AnyObject> = unsafe { msg_send![out_cls, new] };
        let can_out: Bool = unsafe { msg_send![&*session, canAddOutput: &*output] };
        if !can_out.as_bool() {
            return None;
        }

        let fmt_key = NSString::from_str("PixelFormatType");
        let fmt_val = NSNumber::numberWithUnsignedInt(K_CV_PIXEL_FORMAT_420F);
        let settings = NSDictionary::from_slices(&[&*fmt_key], &[&*fmt_val]);
        self.running = Arc::new(AtomicBool::new(true));
        let alloc = QrFrameDelegate::alloc().set_ivars(QrDelegateIvars {
            client,
            device_id: self.device_id.clone(),
            running: Arc::clone(&self.running),
            session: session.clone(),
            last_scan: Mutex::new(None),
        });
        let delegate: Retained<QrFrameDelegate> = unsafe { msg_send![super(alloc), init] };

        unsafe {
            let _: () = msg_send![&*session, addInput: &*input];
            let _: () = msg_send![&*output, setVideoSettings: &*settings];
            let _: () = msg_send![&*output, setAlwaysDiscardsLateVideoFrames: Bool::YES];
            let _: () = msg_send![&*session, addOutput: &*output];
            let _: () =
                msg_send![&*output, setSampleBufferDelegate: &*delegate, queue: &*self.queue];
        }

        let preview: Retained<CALayer> =
            unsafe { msg_send![layer_cls, layerWithSession: &*session] };
        let gravity = NSString::from_str("AVLayerVideoGravityResizeAspectFill");
        // Mirror front-facing Mac webcam preview horizontally for natural hand-eye QR aiming
        // while `AVCaptureVideoDataOutput` continues feeding raw un-mirrored frames to `rqrr`.
        let mirror = CGAffineTransform {
            a: -1.0,
            b: 0.0,
            c: 0.0,
            d: 1.0,
            tx: 0.0,
            ty: 0.0,
        };
        unsafe {
            let _: () = msg_send![&*preview, setVideoGravity: &*gravity];
            let _: () = msg_send![&*preview, setAutoresizingMask: LAYER_AUTORESIZE_FILL];
            preview.setAffineTransform(mirror);
        }
        self.video_host.setWantsLayer(true);
        if let Some(host_layer) = self.video_host.layer() {
            preview.setFrame(host_layer.bounds());
            host_layer.addSublayer(&preview);
        }

        self.hint_label.setHidden(true);
        self.reticle_view.setHidden(false);
        self.preview_layer = Some(preview);
        self.delegate = Some(delegate);
        self.session = Some(session.clone());
        self.dispatch_session(session, true);
        Some(())
    }

    fn dispatch_session(&self, session: Retained<AnyObject>, start: bool) {
        let raw_addr = Retained::into_raw(session) as usize;
        let running = Arc::clone(&self.running);
        self.queue.exec_async(move || unsafe {
            let sess = Retained::from_raw(raw_addr as *mut AnyObject).unwrap();
            if !start || running.load(Ordering::Acquire) {
                set_session_running(&sess, start);
            }
        });
    }

    fn stop(&mut self) {
        self.running.store(false, Ordering::Release);
        self.reticle_view.setHidden(true);
        self.delegate = None;
        if let Some(layer) = self.preview_layer.take() {
            layer.removeFromSuperlayer();
        }
        if let Some(session) = self.session.take() {
            self.dispatch_session(session, false);
        }
    }
}

impl Drop for MacQrCameraHost {
    fn drop(&mut self) {
        self.stop();
    }
}
