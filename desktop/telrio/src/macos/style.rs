//! Semantic macOS styling: dynamic Light/Dark `NSColor`s, system typography, and SF Symbols.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ptr::NonNull;

use block2::RcBlock;
use objc2::rc::Retained;
use objc2::AnyThread;
use objc2_app_kit::{
    NSAppearance, NSAppearanceNameAqua, NSAppearanceNameDarkAqua, NSColor, NSFont,
    NSFontWeightBold, NSFontWeightMedium, NSFontWeightRegular, NSFontWeightSemibold, NSImage,
    NSImageSymbolConfiguration,
};
use objc2_core_foundation::CGFloat;
use objc2_foundation::{NSArray, NSData, NSSize, NSString};
use telrio_ui::node::{Icon, SurfaceKind, TextStyle, Tone};

pub fn is_dark(appearance: &NSAppearance) -> bool {
    let names = unsafe { NSArray::from_slice(&[NSAppearanceNameAqua, NSAppearanceNameDarkAqua]) };
    appearance
        .bestMatchFromAppearancesWithNames(&names)
        .is_some_and(|name| unsafe { &*name == NSAppearanceNameDarkAqua })
}

pub fn dynamic_color(
    resolve: impl Fn(bool) -> Retained<NSColor> + 'static,
) -> Retained<NSColor> {
    let provider = RcBlock::new(
        move |appearance: NonNull<NSAppearance>| -> NonNull<NSColor> {
            let col = resolve(is_dark(unsafe { appearance.as_ref() }));
            NonNull::new(Retained::autorelease_ptr(col)).expect("NSColor")
        },
    );
    unsafe { NSColor::colorWithName_dynamicProvider(None, &provider) }
}

pub fn srgb(r: u8, g: u8, b: u8, a: f64) -> Retained<NSColor> {
    NSColor::colorWithSRGBRed_green_blue_alpha(
        (r as CGFloat) / 255.0,
        (g as CGFloat) / 255.0,
        (b as CGFloat) / 255.0,
        a as CGFloat,
    )
}

pub fn color(tone: Tone) -> Retained<NSColor> {
    match tone {
        Tone::Default => NSColor::labelColor(),
        Tone::Secondary => NSColor::secondaryLabelColor(),
        Tone::Tertiary => NSColor::tertiaryLabelColor(),
        Tone::Accent => NSColor::controlAccentColor(),
        Tone::Success => NSColor::systemGreenColor(),
        Tone::Warning => NSColor::systemOrangeColor(),
        Tone::Danger => NSColor::systemRedColor(),
        Tone::OnAccent => NSColor::whiteColor(),
    }
}

fn surface_kind_index(kind: SurfaceKind) -> usize {
    match kind {
        SurfaceKind::Card => 0,
        SurfaceKind::SelectedCard => 1,
        SurfaceKind::Subtle => 2,
        SurfaceKind::DialKey => 3,
        SurfaceKind::BubbleOut => 4,
        SurfaceKind::BubbleIn => 5,
        SurfaceKind::Plain => 6,
    }
}

fn tone_key(tone: Tone) -> u8 {
    match tone {
        Tone::Default => 0,
        Tone::Secondary => 1,
        Tone::Tertiary => 2,
        Tone::Accent => 3,
        Tone::Success => 4,
        Tone::Warning => 5,
        Tone::Danger => 6,
        Tone::OnAccent => 7,
    }
}

pub fn surface_palette_state(
    kind: SurfaceKind,
    hovered: bool,
) -> (Retained<NSColor>, Retained<NSColor>, f64, f64) {
    let idx = surface_kind_index(kind) * 2 + usize::from(hovered);
    SURFACE_PALETTE_CACHE.with(|cache| {
        if let Some(hit) = &cache.borrow()[idx] {
            return hit.clone();
        }
        let built = build_surface_palette(kind, hovered);
        cache.borrow_mut()[idx] = Some(built.clone());
        built
    })
}

/// Native macOS sidebar row palette: clean transparent idle rows (no nested box clutter),
/// soft translucent hover highlight, and crisp accent-tinted selection pill without harsh borders.
pub fn master_row_palette(
    selected: bool,
    hovered: bool,
) -> (Retained<NSColor>, Retained<NSColor>, f64, f64) {
    let idx = (usize::from(selected) << 1) | usize::from(hovered);
    MASTER_ROW_CACHE.with(|cache| {
        if let Some(hit) = &cache.borrow()[idx] {
            return hit.clone();
        }
        let fill = match (selected, hovered) {
            (false, false) => NSColor::clearColor(),
            (false, true) => dynamic_color(|dark| {
                if dark { srgb(255, 255, 255, 0.065) } else { srgb(0, 0, 0, 0.045) }
            }),
            (true, false) => dynamic_color(|dark| {
                if dark { srgb(58, 128, 246, 0.28) } else { srgb(0, 112, 245, 0.13) }
            }),
            (true, true) => dynamic_color(|dark| {
                if dark { srgb(68, 138, 255, 0.33) } else { srgb(0, 112, 245, 0.17) }
            }),
        };
        let built = (fill, NSColor::clearColor(), 0.0, 9.0);
        cache.borrow_mut()[idx] = Some(built.clone());
        built
    })
}

/// Centralized text input container fill & border so read-only/locked fields retain a crisp
/// form outline instead of fading to invisible on white cards.
pub fn input_field_palette(enabled: bool) -> (Retained<NSColor>, Retained<NSColor>) {
    let idx = usize::from(enabled);
    INPUT_PALETTE_CACHE.with(|cache| {
        if let Some(hit) = &cache.borrow()[idx] {
            return hit.clone();
        }
        let fill = if enabled {
            dynamic_color(|dark| {
                if dark {
                    srgb(255, 255, 255, 0.065)
                } else {
                    srgb(245, 246, 249, 1.0)
                }
            })
        } else {
            dynamic_color(|dark| {
                if dark {
                    srgb(255, 255, 255, 0.035)
                } else {
                    srgb(244, 245, 248, 0.85)
                }
            })
        };
        let border = if enabled {
            NSColor::separatorColor()
        } else {
            dynamic_color(|dark| {
                if dark {
                    srgb(255, 255, 255, 0.08)
                } else {
                    srgb(0, 0, 0, 0.07)
                }
            })
        };
        let built = (fill, border);
        cache.borrow_mut()[idx] = Some(built.clone());
        built
    })
}

fn build_surface_palette(
    kind: SurfaceKind,
    hovered: bool,
) -> (Retained<NSColor>, Retained<NSColor>, f64, f64) {
    // Returns (fill_color, border_color, border_width, corner_radius)
    match kind {
        SurfaceKind::Card => (
            dynamic_color(|dark| {
                if dark {
                    srgb(34, 36, 40, 0.94)
                } else {
                    srgb(255, 255, 255, 0.98)
                }
            }),
            NSColor::separatorColor(),
            1.0,
            11.0,
        ),
        SurfaceKind::SelectedCard => (
            dynamic_color(move |dark| {
                if dark {
                    srgb(38, 78, 145, if hovered { 0.45 } else { 0.38 })
                } else {
                    srgb(0, 112, 245, if hovered { 0.15 } else { 0.11 })
                }
            }),
            dynamic_color(|dark| {
                if dark {
                    srgb(88, 152, 255, 0.50)
                } else {
                    srgb(0, 112, 245, 0.36)
                }
            }),
            1.0,
            10.0,
        ),
        SurfaceKind::Subtle => (
            dynamic_color(move |dark| {
                if dark {
                    srgb(255, 255, 255, if hovered { 0.085 } else { 0.055 })
                } else {
                    srgb(0, 0, 0, if hovered { 0.06 } else { 0.035 })
                }
            }),
            NSColor::clearColor(),
            1.0,
            10.0,
        ),
        SurfaceKind::DialKey => (
            dynamic_color(move |dark| {
                if dark {
                    srgb(255, 255, 255, if hovered { 0.13 } else { 0.085 })
                } else if hovered {
                    srgb(235, 238, 244, 1.0)
                } else {
                    srgb(243, 245, 249, 1.0)
                }
            }),
            dynamic_color(|dark| {
                if dark {
                    srgb(255, 255, 255, 0.09)
                } else {
                    srgb(0, 0, 0, 0.07)
                }
            }),
            1.0,
            15.0,
        ),
        SurfaceKind::BubbleOut => (
            NSColor::controlAccentColor(),
            NSColor::clearColor(),
            0.0,
            14.0,
        ),
        SurfaceKind::BubbleIn => (
            dynamic_color(|dark| {
                if dark {
                    srgb(46, 49, 56, 1.0)
                } else {
                    srgb(241, 243, 246, 1.0)
                }
            }),
            NSColor::clearColor(),
            0.0,
            14.0,
        ),
        SurfaceKind::Plain => (
            NSColor::clearColor(),
            NSColor::clearColor(),
            0.0,
            0.0,
        ),
    }
}

type CachedSurfacePalette = (Retained<NSColor>, Retained<NSColor>, f64, f64);
type CachedInputPalette = (Retained<NSColor>, Retained<NSColor>);
type ColoredSymbolKey = (&'static str, u8, u32);

thread_local! {
    static FONT_CACHE: RefCell<HashMap<u8, Retained<NSFont>>> = RefCell::new(HashMap::with_capacity(16));
    static BADGE_FONT_CACHE: RefCell<Option<Retained<NSFont>>> = const { RefCell::new(None) };
    static SYMBOL_CACHE: RefCell<HashMap<(&'static str, u32), Retained<NSImage>>> = RefCell::new(HashMap::with_capacity(32));
    static COLORED_SYMBOL_CACHE: RefCell<HashMap<ColoredSymbolKey, Retained<NSImage>>> = RefCell::new(HashMap::with_capacity(48));
    static SURFACE_PALETTE_CACHE: RefCell<[Option<CachedSurfacePalette>; 14]> = const {
        RefCell::new([None, None, None, None, None, None, None, None, None, None, None, None, None, None])
    };
    static MASTER_ROW_CACHE: RefCell<[Option<CachedSurfacePalette>; 4]> = const {
        RefCell::new([None, None, None, None])
    };
    static INPUT_PALETTE_CACHE: RefCell<[Option<CachedInputPalette>; 2]> = const {
        RefCell::new([None, None])
    };
}

fn text_style_key(style: TextStyle) -> u8 {
    match style {
        TextStyle::PageTitle => 0,
        TextStyle::SectionHeading => 1,
        TextStyle::CardTitle => 2,
        TextStyle::Body => 3,
        TextStyle::BodyMedium => 4,
        TextStyle::Compact => 5,
        TextStyle::Caption => 6,
        TextStyle::Mono => 7,
        TextStyle::Figure => 8,
        TextStyle::DialDisplay => 9,
        TextStyle::DialKeyDigit => 10,
        TextStyle::DialHero => 11,
    }
}

pub fn font(style: TextStyle) -> Retained<NSFont> {
    let key = text_style_key(style);
    FONT_CACHE.with(|cache| {
        if let Some(f) = cache.borrow().get(&key) {
            return f.clone();
        }
        let created = unsafe {
            match style {
                TextStyle::PageTitle => NSFont::systemFontOfSize_weight(18.0, NSFontWeightBold),
                TextStyle::SectionHeading => {
                    NSFont::systemFontOfSize_weight(15.0, NSFontWeightSemibold)
                }
                TextStyle::CardTitle => {
                    NSFont::systemFontOfSize_weight(13.5, NSFontWeightSemibold)
                }
                TextStyle::Body => NSFont::systemFontOfSize_weight(13.0, NSFontWeightRegular),
                TextStyle::BodyMedium => NSFont::systemFontOfSize_weight(13.0, NSFontWeightMedium),
                TextStyle::Compact => NSFont::systemFontOfSize_weight(12.0, NSFontWeightRegular),
                TextStyle::Caption => NSFont::systemFontOfSize_weight(11.0, NSFontWeightRegular),
                TextStyle::Mono => {
                    NSFont::monospacedSystemFontOfSize_weight(12.0, NSFontWeightRegular)
                }
                TextStyle::Figure => {
                    NSFont::monospacedDigitSystemFontOfSize_weight(18.0, NSFontWeightSemibold)
                }
                TextStyle::DialDisplay => {
                    NSFont::monospacedDigitSystemFontOfSize_weight(22.0, NSFontWeightSemibold)
                }
                TextStyle::DialKeyDigit => {
                    NSFont::monospacedDigitSystemFontOfSize_weight(28.0, NSFontWeightRegular)
                }
                TextStyle::DialHero => {
                    NSFont::monospacedDigitSystemFontOfSize_weight(32.0, NSFontWeightRegular)
                }
            }
        };
        cache.borrow_mut().insert(key, created.clone());
        created
    })
}

pub fn badge_font() -> Retained<NSFont> {
    BADGE_FONT_CACHE.with(|c| {
        if let Some(f) = c.borrow().as_ref() {
            return f.clone();
        }
        let f = unsafe { NSFont::systemFontOfSize_weight(10.5, NSFontWeightMedium) };
        *c.borrow_mut() = Some(f.clone());
        f
    })
}

pub fn symbol_name(icon: Icon) -> &'static str {
    match icon {
        Icon::Messages => "bubble.left.and.bubble.right",
        Icon::Phone => "phone",
        Icon::Recents => "clock",
        Icon::Lines => "simcard.2",
        Icon::Settings => "gearshape",
        Icon::Compose => "square.and.pencil",
        Icon::Send => "paperplane.fill",
        Icon::Call => "phone.fill",
        Icon::CallOut => "phone.arrow.up.right",
        Icon::CallIn => "phone.arrow.down.left",
        Icon::CallMissed => "phone.down.fill",
        Icon::Hangup => "phone.down.fill",
        Icon::Mic => "mic.fill",
        Icon::MicOff => "mic.slash.fill",
        Icon::Copy => "doc.on.doc",
        Icon::Backspace => "delete.left",
        Icon::Sim => "simcard",
        Icon::Search => "magnifyingglass",
        Icon::Check => "checkmark",
        Icon::Server => "server.rack",
        Icon::CircleFill => "circle.fill",
        Icon::Trash => "trash",
        Icon::ChevronLeft => "chevron.left",
        Icon::ChevronRight => "chevron.right",
        Icon::More => "ellipsis.circle",
        Icon::QrCode => "qrcode.viewfinder",
    }
}

pub fn tray_template_icon() -> Option<Retained<NSImage>> {
    const TRAY_PNG: &[u8] = include_bytes!("../../icons/tray-macos.png");
    let data = NSData::with_bytes(TRAY_PNG);
    let img = NSImage::initWithData(NSImage::alloc(), &data)?;
    img.setSize(NSSize::new(16.0, 18.0));
    img.setTemplate(true);
    Some(img)
}

pub fn named_symbol(name: &str) -> Option<Retained<NSImage>> {
    NSImage::imageWithSystemSymbolName_accessibilityDescription(&NSString::from_str(name), None)
}

pub fn symbol(icon: Icon) -> Option<Retained<NSImage>> {
    named_symbol(symbol_name(icon))
}

pub fn sized_symbol(icon: Icon, point_size: f64) -> Option<Retained<NSImage>> {
    let name = symbol_name(icon);
    let sz_key = (point_size * 10.0).round() as u32;
    SYMBOL_CACHE.with(|cache| {
        if let Some(hit) = cache.borrow().get(&(name, sz_key)) {
            return Some(hit.clone());
        }
        let cfg = NSImageSymbolConfiguration::configurationWithPointSize_weight(
            point_size,
            unsafe { NSFontWeightMedium },
        );
        let img = named_symbol(name)?.imageWithSymbolConfiguration(&cfg)?;
        img.setTemplate(true);
        cache.borrow_mut().insert((name, sz_key), img.clone());
        Some(img)
    })
}

pub fn colored_symbol_for_tone(
    icon: Icon,
    tone: Tone,
    point_size: f64,
) -> Option<Retained<NSImage>> {
    let name = symbol_name(icon);
    let t_key = tone_key(tone);
    let sz_key = (point_size * 10.0).round() as u32;
    COLORED_SYMBOL_CACHE.with(|cache| {
        if let Some(hit) = cache.borrow().get(&(name, t_key, sz_key)) {
            return Some(hit.clone());
        }
        let col = color(tone);
        let built = colored_symbol(icon, &col, point_size)?;
        cache.borrow_mut().insert((name, t_key, sz_key), built.clone());
        Some(built)
    })
}

pub fn colored_symbol(icon: Icon, col: &NSColor, point_size: f64) -> Option<Retained<NSImage>> {
    let img = symbol(icon)?;
    let pal =
        NSImageSymbolConfiguration::configurationWithPaletteColors(&NSArray::from_slice(&[col]));
    let sz = NSImageSymbolConfiguration::configurationWithPointSize_weight(point_size, unsafe {
        NSFontWeightMedium
    });
    let cfg = pal.configurationByApplyingConfiguration(&sz);
    let built = img.imageWithSymbolConfiguration(&cfg)?;
    built.setTemplate(false);
    Some(built)
}
