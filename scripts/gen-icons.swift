#!/usr/bin/env swift
// Generates all Telrio platform icons from a single geometric specification
// (Concept A · eSIM Crystal Card + Concentric VoWiFi Carrier Waves):
//   - desktop/telrio/icons/icon.icns
//   - desktop/telrio/icons/tray-macos.png
//   - mobile/ios/Telrio/Assets.xcassets/AppIcon.appiconset/*
//   - mobile/ios/Telrio/Resources/telrio_call_template.png
//   - mobile/android/app/src/main/res/drawable/ic_launcher_{background,foreground,monochrome}.xml
//   - mobile/android/app/src/main/res/drawable/ic_stat_telrio.xml
//   - mobile/android/app/src/main/res/mipmap-anydpi-v26/ic_launcher{,_round}.xml

import AppKit
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

let fm = FileManager.default
let scriptPath = URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL
let repoRoot = scriptPath.deletingLastPathComponent().deletingLastPathComponent()

func ensureDir(_ url: URL) throws {
    try fm.createDirectory(at: url, withIntermediateDirectories: true)
}

func rgba(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1.0) -> CGColor {
    CGColor(srgbRed: r / 255.0, green: g / 255.0, blue: b / 255.0, alpha: a)
}

let srgbSpace = CGColorSpace(name: CGColorSpace.sRGB)!

func makeGradient(_ colors: [CGColor], _ locations: [CGFloat]) -> CGGradient {
    CGGradient(colorsSpace: srgbSpace, colors: colors as CFArray, locations: locations)!
}

// MARK: - Canonical 256x256 Design-Space Geometry (Face = [16..240], size = 224, center = 128)

/// Apple continuous-curvature squircle on [16..240] in 256-unit design space.
func buildSquirclePath(map: (CGFloat, CGFloat) -> CGPoint) -> CGPath {
    let p = CGMutablePath()
    p.move(to: map(92.4, 16.0))
    p.addLine(to: map(163.6, 16.0))
    p.addCurve(to: map(225.8, 30.2), control1: map(191.8, 16.0), control2: map(211.9, 16.3))
    p.addCurve(to: map(240.0, 92.4), control1: map(239.7, 44.1), control2: map(240.0, 64.2))
    p.addLine(to: map(240.0, 163.6))
    p.addCurve(to: map(225.8, 225.8), control1: map(240.0, 191.8), control2: map(239.7, 211.9))
    p.addCurve(to: map(163.6, 240.0), control1: map(211.9, 239.7), control2: map(191.8, 240.0))
    p.addLine(to: map(92.4, 240.0))
    p.addCurve(to: map(30.2, 225.8), control1: map(64.2, 240.0), control2: map(44.1, 239.7))
    p.addCurve(to: map(16.0, 163.6), control1: map(16.3, 211.9), control2: map(16.0, 191.8))
    p.addLine(to: map(16.0, 92.4))
    p.addCurve(to: map(30.2, 30.2), control1: map(16.0, 64.2), control2: map(16.3, 44.1))
    p.addCurve(to: map(92.4, 16.0), control1: map(44.1, 16.3), control2: map(64.2, 16.0))
    p.closeSubpath()
    return p
}

/// Rounded 45-degree top-right chamfered eSIM card in 256-unit design space:
/// x in [67, 189] (width 122), y in [52, 204] (height 152).
func buildSimCardPath(map: (CGFloat, CGFloat) -> CGPoint) -> CGPath {
    let p = CGMutablePath()
    p.move(to: map(87.0, 52.0))
    p.addLine(to: map(142.0, 52.0))
    p.addQuadCurve(to: map(154.0, 57.0), control: map(149.0, 52.0))
    p.addLine(to: map(184.0, 87.0))
    p.addQuadCurve(to: map(189.0, 99.0), control: map(189.0, 92.0))
    p.addLine(to: map(189.0, 184.0))
    p.addQuadCurve(to: map(169.0, 204.0), control: map(189.0, 204.0))
    p.addLine(to: map(87.0, 204.0))
    p.addQuadCurve(to: map(67.0, 184.0), control: map(67.0, 204.0))
    p.addLine(to: map(67.0, 72.0))
    p.addQuadCurve(to: map(87.0, 52.0), control: map(67.0, 52.0))
    p.closeSubpath()
    return p
}

enum IconVariant {
    case macosSquircle      // 824/1024 Apple squircle on transparent canvas
    case iosFullBleed       // Full-bleed opaque ceramic white (fixed brand colors)
}

func renderAppIconPNG(size px: Int, variant: IconVariant, to url: URL) throws {
    let opaque: Bool = {
        switch variant {
        case .macosSquircle: return false
        case .iosFullBleed: return true
        }
    }()
    let bitmapInfo = opaque
        ? CGImageAlphaInfo.noneSkipLast.rawValue
        : CGImageAlphaInfo.premultipliedLast.rawValue

    guard let ctx = CGContext(
        data: nil,
        width: px,
        height: px,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: srgbSpace,
        bitmapInfo: bitmapInfo
    ) else {
        fatalError("Failed to create CGContext(\(px))")
    }

    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high

    let fpx = CGFloat(px)
    // Flip to top-left origin (+Y downward) matching SVG / Android coordinates.
    ctx.translateBy(x: 0, y: fpx)
    ctx.scaleBy(x: 1.0, y: -1.0)

    // Face scale: macOS maps 224-unit face onto 824/1024 of canvas; iOS maps onto full 1024/1024.
    let facePixels = (variant == .macosSquircle) ? (fpx * 824.0 / 1024.0) : fpx
    let unit = facePixels / 224.0
    let center = fpx * 0.5
    let map: (CGFloat, CGFloat) -> CGPoint = { ux, uy in
        CGPoint(x: center + (ux - 128.0) * unit, y: center + (uy - 128.0) * unit)
    }

    // 1. Base surface
    switch variant {
    case .macosSquircle:
        let squircle = buildSquirclePath(map: map)
        ctx.saveGState()
        // Note: CGContext shadow offset is always in unflipped device space (+Y up -> negative is down)
        ctx.setShadow(
            offset: CGSize(width: 0, height: -fpx * 0.012),
            blur: fpx * 0.028,
            color: rgba(15, 23, 42, 0.20)
        )
        ctx.addPath(squircle)
        ctx.setFillColor(rgba(255, 255, 255, 1.0))
        ctx.fillPath()
        ctx.restoreGState()

        ctx.saveGState()
        ctx.addPath(squircle)
        ctx.clip()
        let bgGrad = makeGradient([rgba(255, 255, 255), rgba(238, 242, 247)], [0.0, 1.0])
        ctx.drawLinearGradient(
            bgGrad,
            start: map(128, 16),
            end: map(128, 240),
            options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]
        )
        ctx.restoreGState()

        ctx.saveGState()
        ctx.addPath(squircle)
        ctx.setStrokeColor(rgba(15, 23, 42, 0.10))
        ctx.setLineWidth(max(1.0, 1.6 * unit))
        ctx.strokePath()
        ctx.restoreGState()

    case .iosFullBleed:
        let bgGrad = makeGradient([rgba(255, 255, 255), rgba(238, 242, 247)], [0.0, 1.0])
        ctx.drawLinearGradient(
            bgGrad,
            start: CGPoint(x: center, y: 0),
            end: CGPoint(x: center, y: fpx),
            options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]
        )
    }

    // 2. Faceted eSIM Card Emblem
    let cardPath = buildSimCardPath(map: map)
    let shadowCol = rgba(13, 148, 136, 0.28)

    ctx.saveGState()
    ctx.setShadow(
        offset: CGSize(width: 0, height: -6.0 * unit),
        blur: 11.0 * unit,
        color: shadowCol
    )
    ctx.addPath(cardPath)
    ctx.setFillColor(rgba(13, 148, 136))
    ctx.fillPath()
    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(cardPath)
    ctx.clip()

    let cardGrad = makeGradient(
        [rgba(20, 184, 166), rgba(13, 148, 136), rgba(15, 118, 110)],
        [0.0, 0.52, 1.0]
    )
    ctx.drawLinearGradient(
        cardGrad,
        start: map(67, 52),
        end: map(189, 204),
        options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]
    )

    // Upper-left crystal light facet
    let upperFacet = CGMutablePath()
    upperFacet.move(to: map(60, 44))
    upperFacet.addLine(to: map(196, 44))
    upperFacet.addLine(to: map(60, 192))
    upperFacet.closeSubpath()
    ctx.addPath(upperFacet)
    ctx.setFillColor(rgba(255, 255, 255, 0.22))
    ctx.fillPath()

    // Lower-right refractive depth facet
    let lowerFacet = CGMutablePath()
    lowerFacet.move(to: map(196, 90))
    lowerFacet.addLine(to: map(196, 210))
    lowerFacet.addLine(to: map(76, 210))
    lowerFacet.closeSubpath()
    ctx.addPath(lowerFacet)
    ctx.setFillColor(rgba(0, 0, 0, 0.10))
    ctx.fillPath()

    // Inner specular highlight border
    ctx.addPath(cardPath)
    ctx.setStrokeColor(rgba(255, 255, 255, 0.42))
    ctx.setLineWidth(max(1.0, 2.2 * unit))
    ctx.strokePath()
    ctx.restoreGState()

    // 3. Concentric VoWiFi / Radio Waves inside the eSIM card
    let waveColor = rgba(255, 255, 255, 1.0)
    let waveSubColor = rgba(255, 255, 255, 0.93)
    let origin = map(98.0, 159.0)
    let dotR = 10.5 * unit

    ctx.saveGState()
    ctx.setFillColor(waveColor)
    ctx.fillEllipse(in: CGRect(x: origin.x - dotR, y: origin.y - dotR, width: dotR * 2, height: dotR * 2))

    // In flipped top-left coordinates (+Y downward):
    // angle -pi/2 is straight UP (98, 159 - r), angle 0 is straight RIGHT (98 + r, 159).
    // Clockwise in screen space from UP (-pi/2) to RIGHT (0) has clockwise: false in flipped CTM!
    // Let's construct explicit cubic quarter-circle arcs so orientation is 100% CTM-independent!
    func quarterArcUpRight(center c: CGPoint, radius r: CGFloat) -> CGPath {
        let k: CGFloat = 0.552284749831 * r
        let p = CGMutablePath()
        p.move(to: CGPoint(x: c.x, y: c.y - r))
        p.addCurve(
            to: CGPoint(x: c.x + r, y: c.y),
            control1: CGPoint(x: c.x + k, y: c.y - r),
            control2: CGPoint(x: c.x + r, y: c.y - k)
        )
        return p
    }

    ctx.setLineCap(.round)
    ctx.setLineWidth(12.5 * unit)

    ctx.addPath(quarterArcUpRight(center: origin, radius: 33.0 * unit))
    ctx.setStrokeColor(waveColor)
    ctx.strokePath()

    ctx.addPath(quarterArcUpRight(center: origin, radius: 61.0 * unit))
    ctx.setStrokeColor(waveSubColor)
    ctx.strokePath()
    ctx.restoreGState()

    try writeCGContextPNG(ctx, to: url)
}

/// Renders the 24x24 monochrome template glyph (outlined notched SIM card + concentric radio waves)
/// at arbitrary pixel dimensions (`width x height`), either in pure black (macOS NSImage template)
/// or pure white (iOS LiveCommunicationKit template).
func renderMonochromeTemplatePNG(width: Int, height: Int, whiteInk: Bool, to url: URL) throws {
    guard let ctx = CGContext(
        data: nil,
        width: width,
        height: height,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: srgbSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else {
        fatalError("Failed to create template CGContext")
    }
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)

    let fw = CGFloat(width)
    let fh = CGFloat(height)
    ctx.translateBy(x: 0, y: fh)
    ctx.scaleBy(x: 1.0, y: -1.0)

    let scale = min(fw, fh) / 24.0
    let ox = (fw - 24.0 * scale) * 0.5
    let oy = (fh - 24.0 * scale) * 0.5
    let m: (CGFloat, CGFloat) -> CGPoint = { x, y in
        CGPoint(x: ox + x * scale, y: oy + y * scale)
    }

    let ink = whiteInk ? rgba(255, 255, 255, 1.0) : rgba(0, 0, 0, 1.0)

    // Outlined notched SIM card in 24x24 space: x in [5.0, 19.0], y in [2.6, 21.4]
    let card = CGMutablePath()
    card.move(to: m(7.2, 2.6))
    card.addLine(to: m(13.3, 2.6))
    card.addQuadCurve(to: m(14.7, 3.2), control: m(14.1, 2.6))
    card.addLine(to: m(18.4, 6.9))
    card.addQuadCurve(to: m(19.0, 8.3), control: m(19.0, 7.5))
    card.addLine(to: m(19.0, 19.2))
    card.addQuadCurve(to: m(16.8, 21.4), control: m(19.0, 21.4))
    card.addLine(to: m(7.2, 21.4))
    card.addQuadCurve(to: m(5.0, 19.2), control: m(5.0, 21.4))
    card.addLine(to: m(5.0, 4.8))
    card.addQuadCurve(to: m(7.2, 2.6), control: m(5.0, 2.6))
    card.closeSubpath()

    ctx.setStrokeColor(ink)
    ctx.setLineWidth(1.95 * scale)
    ctx.setLineJoin(.round)
    ctx.addPath(card)
    ctx.strokePath()

    // Inner dot + 2 concentric quarter-circle waves
    let c = m(8.7, 15.5)
    let dotR = 1.32 * scale
    ctx.setFillColor(ink)
    ctx.fillEllipse(in: CGRect(x: c.x - dotR, y: c.y - dotR, width: dotR * 2, height: dotR * 2))

    func quarterArc(radius r: CGFloat) -> CGPath {
        let k = 0.552284749831 * r
        let p = CGMutablePath()
        p.move(to: CGPoint(x: c.x, y: c.y - r))
        p.addCurve(
            to: CGPoint(x: c.x + r, y: c.y),
            control1: CGPoint(x: c.x + k, y: c.y - r),
            control2: CGPoint(x: c.x + r, y: c.y - k)
        )
        return p
    }

    ctx.setLineCap(.round)
    ctx.setLineWidth(1.80 * scale)
    ctx.addPath(quarterArc(radius: 3.7 * scale))
    ctx.strokePath()
    ctx.addPath(quarterArc(radius: 7.0 * scale))
    ctx.strokePath()

    try writeCGContextPNG(ctx, to: url)
}

func writeCGContextPNG(_ ctx: CGContext, to url: URL) throws {
    guard let img = ctx.makeImage(),
          let dest = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil)
    else {
        fatalError("Failed to create PNG destination at \(url.path)")
    }
    CGImageDestinationAddImage(dest, img, nil)
    if !CGImageDestinationFinalize(dest) {
        fatalError("Failed to write PNG at \(url.path)")
    }
}

// MARK: - 1. macOS Iconset -> icon.icns + tray-macos.png

let macIconsDir = repoRoot.appendingPathComponent("desktop/telrio/icons")
try ensureDir(macIconsDir)

let tmpIconset = fm.temporaryDirectory.appendingPathComponent("telrio-\(UUID().uuidString).iconset")
try ensureDir(tmpIconset)
defer { try? fm.removeItem(at: tmpIconset) }

let macIconEntries: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

for (name, px) in macIconEntries {
    try renderAppIconPNG(size: px, variant: .macosSquircle, to: tmpIconset.appendingPathComponent(name))
}

let icnsURL = macIconsDir.appendingPathComponent("icon.icns")
let iconutil = Process()
iconutil.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
iconutil.arguments = ["-c", "icns", tmpIconset.path, "-o", icnsURL.path]
try iconutil.run()
iconutil.waitUntilExit()
guard iconutil.terminationStatus == 0 else {
    fatalError("iconutil failed with status \(iconutil.terminationStatus)")
}

// 32x36 (@2x -> 16x18 pt) tight monochrome template for macOS NSStatusBarButton
let trayMacURL = macIconsDir.appendingPathComponent("tray-macos.png")
try renderMonochromeTemplatePNG(width: 32, height: 36, whiteInk: false, to: trayMacURL)

// MARK: - 2. iOS 26+ Native Liquid Glass `AppIcon.icon` (Fixed Ceramic-White + Emerald) + Call Template

let iosDir = repoRoot.appendingPathComponent("mobile/ios/Telrio")
try? fm.removeItem(at: iosDir.appendingPathComponent("Assets.xcassets"))
let iosIconBundle = iosDir.appendingPathComponent("AppIcon.icon")
let iosIconAssets = iosIconBundle.appendingPathComponent("Assets")
try? fm.removeItem(at: iosIconBundle)
try ensureDir(iosIconAssets)

try renderAppIconPNG(
    size: 1024,
    variant: .iosFullBleed,
    to: iosIconAssets.appendingPathComponent("telrio.png")
)

let iconComposerJSON = """
{
  "fill" : {
    "linear-gradient" : [
      "extended-srgb:1.00000,1.00000,1.00000,1.00000",
      "extended-srgb:0.93333,0.94902,0.96863,1.00000"
    ]
  },
  "fill-specializations" : [
    {
      "appearance" : "dark",
      "value" : {
        "linear-gradient" : [
          "extended-srgb:1.00000,1.00000,1.00000,1.00000",
          "extended-srgb:0.93333,0.94902,0.96863,1.00000"
        ]
      }
    }
  ],
  "groups" : [
    {
      "layers" : [
        {
          "glass" : false,
          "image-name" : "telrio.png",
          "name" : "telrio"
        }
      ],
      "shadow" : {
        "kind" : "none",
        "opacity" : 0
      },
      "translucency" : {
        "enabled" : false,
        "value" : 0
      }
    }
  ],
  "supported-platforms" : {
    "squares" : [
      "iOS"
    ]
  }
}
"""
try iconComposerJSON.write(
    to: iosIconBundle.appendingPathComponent("icon.json"),
    atomically: true,
    encoding: .utf8
)

let iosResources = repoRoot.appendingPathComponent("mobile/ios/Telrio/Resources")
try ensureDir(iosResources)
try renderMonochromeTemplatePNG(
    width: 120,
    height: 120,
    whiteInk: true,
    to: iosResources.appendingPathComponent("telrio_call_template.png")
)

// MARK: - 3. Android Adaptive Icon Vectors (108dp) + Notification SmallIcon (24dp)

let androidRes = repoRoot.appendingPathComponent("mobile/android/app/src/main/res")
let androidDrawable = androidRes.appendingPathComponent("drawable")
let androidMipmap = androidRes.appendingPathComponent("mipmap-anydpi-v26")
try ensureDir(androidDrawable)
try ensureDir(androidMipmap)

// Map 256-unit face ([16..240], size 224, center 128) onto Android 72dp visible face (center 54)
func ad(_ u: Double, offsetDesignY: Double = 0.0) -> String {
    let v = 54.0 + (u + offsetDesignY - 128.0) * (72.0 / 224.0)
    return String(format: "%.2f", v)
}
func adLen(_ len: Double) -> String {
    String(format: "%.2f", len * (72.0 / 224.0))
}

func androidSimPathData(dy: Double = 0.0) -> String {
    "M\(ad(87)),\(ad(52, offsetDesignY: dy))"
        + "L\(ad(142)),\(ad(52, offsetDesignY: dy))"
        + "Q\(ad(149)),\(ad(52, offsetDesignY: dy)) \(ad(154)),\(ad(57, offsetDesignY: dy))"
        + "L\(ad(184)),\(ad(87, offsetDesignY: dy))"
        + "Q\(ad(189)),\(ad(92, offsetDesignY: dy)) \(ad(189)),\(ad(99, offsetDesignY: dy))"
        + "L\(ad(189)),\(ad(184, offsetDesignY: dy))"
        + "Q\(ad(189)),\(ad(204, offsetDesignY: dy)) \(ad(169)),\(ad(204, offsetDesignY: dy))"
        + "L\(ad(87)),\(ad(204, offsetDesignY: dy))"
        + "Q\(ad(67)),\(ad(204, offsetDesignY: dy)) \(ad(67)),\(ad(184, offsetDesignY: dy))"
        + "L\(ad(67)),\(ad(72, offsetDesignY: dy))"
        + "Q\(ad(67)),\(ad(52, offsetDesignY: dy)) \(ad(87)),\(ad(52, offsetDesignY: dy))Z"
}

let icLauncherBackground = """
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:aapt="http://schemas.android.com/aapt"
    android:width="108dp"
    android:height="108dp"
    android:viewportWidth="108"
    android:viewportHeight="108">
    <path android:pathData="M0,0h108v108h-108z">
        <aapt:attr name="android:fillColor">
            <gradient
                android:startX="54"
                android:startY="14"
                android:endX="54"
                android:endY="94"
                android:type="linear">
                <item android:offset="0.0" android:color="#FFFFFFFF" />
                <item android:offset="1.0" android:color="#FFEEF2F7" />
            </gradient>
        </aapt:attr>
    </path>
</vector>
"""

let cardMain = androidSimPathData()
let cardShadow = androidSimPathData(dy: 5.5)
let wx = ad(98)
let wy = ad(159)
let dotRVal = (10.5 * 72.0 / 224.0 * 100.0).rounded() / 100.0
let dotR = String(format: "%.2f", dotRVal)
let dotD = String(format: "%.2f", dotRVal * 2.0)
let r1 = adLen(33.0)
let r2 = adLen(61.0)
let r1EndX = ad(98 + 33)
let r1StartY = ad(159 - 33)
let r2EndX = ad(98 + 61)
let r2StartY = ad(159 - 61)
let waveStrokeW = adLen(12.5)

let icLauncherForeground = """
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:aapt="http://schemas.android.com/aapt"
    android:width="108dp"
    android:height="108dp"
    android:viewportWidth="108"
    android:viewportHeight="108">
    <!-- Soft ambient contact shadow -->
    <path
        android:fillColor="#290D9488"
        android:pathData="\(cardShadow)" />
    <!-- Faceted Emerald eSIM Card -->
    <group>
        <clip-path android:pathData="\(cardMain)" />
        <path android:pathData="\(cardMain)">
            <aapt:attr name="android:fillColor">
                <gradient
                    android:startX="\(ad(67))"
                    android:startY="\(ad(52))"
                    android:endX="\(ad(189))"
                    android:endY="\(ad(204))"
                    android:type="linear">
                    <item android:offset="0.0" android:color="#FF14B8A6" />
                    <item android:offset="0.52" android:color="#FF0D9488" />
                    <item android:offset="1.0" android:color="#FF0F766E" />
                </gradient>
            </aapt:attr>
        </path>
        <!-- Upper-left crystal light facet -->
        <path
            android:fillColor="#38FFFFFF"
            android:pathData="M\(ad(60)),\(ad(44))L\(ad(196)),\(ad(44))L\(ad(60)),\(ad(192))Z" />
        <!-- Lower-right refractive depth facet -->
        <path
            android:fillColor="#1A000000"
            android:pathData="M\(ad(196)),\(ad(90))L\(ad(196)),\(ad(210))L\(ad(76)),\(ad(210))Z" />
        <!-- Inner specular bevel highlight -->
        <path
            android:pathData="\(cardMain)"
            android:strokeWidth="0.75"
            android:strokeColor="#6BFFFFFF" />
    </group>
    <!-- Concentric VoWiFi / Radio Waves -->
    <path
        android:fillColor="#FFFFFFFF"
        android:pathData="M\(wx),\(wy)m-\(dotR),0a\(dotR),\(dotR) 0 1,0 \(dotD),0a\(dotR),\(dotR) 0 1,0 -\(dotD),0" />
    <path
        android:pathData="M\(wx),\(r1StartY)A\(r1),\(r1) 0 0,1 \(r1EndX),\(wy)"
        android:strokeWidth="\(waveStrokeW)"
        android:strokeColor="#FFFFFFFF"
        android:strokeLineCap="round" />
    <path
        android:pathData="M\(wx),\(r2StartY)A\(r2),\(r2) 0 0,1 \(r2EndX),\(wy)"
        android:strokeWidth="\(waveStrokeW)"
        android:strokeAlpha="0.93"
        android:strokeColor="#FFFFFFFF"
        android:strokeLineCap="round" />
</vector>
"""

let icStatTelrio = """
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="24dp"
    android:height="24dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path
        android:pathData="M7.2,2.6L13.3,2.6Q14.1,2.6 14.7,3.2L18.4,6.9Q19.0,7.5 19.0,8.3L19.0,19.2Q19.0,21.4 16.8,21.4L7.2,21.4Q5.0,21.4 5.0,19.2L5.0,4.8Q5.0,2.6 7.2,2.6Z"
        android:strokeWidth="1.95"
        android:strokeColor="#FFFFFFFF"
        android:strokeLineJoin="round" />
    <path
        android:fillColor="#FFFFFFFF"
        android:pathData="M8.7,15.5m-1.32,0a1.32,1.32 0 1,0 2.64,0a1.32,1.32 0 1,0 -2.64,0" />
    <path
        android:pathData="M8.7,11.8A3.7,3.7 0 0,1 12.4,15.5"
        android:strokeWidth="1.80"
        android:strokeColor="#FFFFFFFF"
        android:strokeLineCap="round" />
    <path
        android:pathData="M8.7,8.5A7.0,7.0 0 0,1 15.7,15.5"
        android:strokeWidth="1.80"
        android:strokeColor="#FFFFFFFF"
        android:strokeLineCap="round" />
</vector>
"""

let adaptiveIconXML = """
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@drawable/ic_launcher_background" />
    <foreground android:drawable="@drawable/ic_launcher_foreground" />
</adaptive-icon>
"""

try icLauncherBackground.write(to: androidDrawable.appendingPathComponent("ic_launcher_background.xml"), atomically: true, encoding: .utf8)
try icLauncherForeground.write(to: androidDrawable.appendingPathComponent("ic_launcher_foreground.xml"), atomically: true, encoding: .utf8)
try icStatTelrio.write(to: androidDrawable.appendingPathComponent("ic_stat_telrio.xml"), atomically: true, encoding: .utf8)
try adaptiveIconXML.write(to: androidMipmap.appendingPathComponent("ic_launcher.xml"), atomically: true, encoding: .utf8)
try adaptiveIconXML.write(to: androidMipmap.appendingPathComponent("ic_launcher_round.xml"), atomically: true, encoding: .utf8)

print("Generated macOS, iOS, and Android Telrio icons successfully.")
