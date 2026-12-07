import Cocoa
import CoreGraphics

func drawIcon(size: Int, scale: Int) -> NSBitmapImageRep {
    let s = CGFloat(size)
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: size,
        pixelsHigh: size,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    )!

    NSGraphicsContext.saveGraphicsState()
    let nsCtx = NSGraphicsContext(bitmapImageRep: rep)!
    NSGraphicsContext.current = nsCtx
    let ctx = nsCtx.cgContext
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high

    // Scale from 1024-unit coordinate space
    ctx.scaleBy(x: s / 1024.0, y: s / 1024.0)

    let cs = CGColorSpaceCreateDeviceRGB()

    // 1. macOS HIG squircle tile (824x824 centered at 100,100)
    let tileRect = CGRect(x: 100, y: 100, width: 824, height: 824)
    let tilePath = CGPath(roundedRect: tileRect, cornerWidth: 186, cornerHeight: 186, transform: nil)

    // Soft outer drop shadow
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -18), blur: 36, color: CGColor(colorSpace: cs, components: [0, 0, 0, 0.42])!)
    ctx.addPath(tilePath)
    ctx.setFillColor(CGColor(colorSpace: cs, components: [0.11, 0.11, 0.125, 1])!)
    ctx.fillPath()
    ctx.restoreGState()

    // Tile background gradient (deep charcoal-slate)
    ctx.saveGState()
    ctx.addPath(tilePath)
    ctx.clip()

    let bgColors = [
        CGColor(colorSpace: cs, components: [0.18, 0.18, 0.21, 1])!,
        CGColor(colorSpace: cs, components: [0.09, 0.09, 0.11, 1])!,
    ] as CFArray
    let bgGrad = CGGradient(colorsSpace: cs, colors: bgColors, locations: [0.0, 1.0])!
    ctx.drawLinearGradient(bgGrad, start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 100), options: [])

    // Subtle warm radial glow behind the emblem
    let glowColors = [
        CGColor(colorSpace: cs, components: [0.98, 0.55, 0.22, 0.24])!,
        CGColor(colorSpace: cs, components: [0.98, 0.55, 0.22, 0.0])!,
    ] as CFArray
    let glowGrad = CGGradient(colorsSpace: cs, colors: glowColors, locations: [0.0, 1.0])!
    ctx.drawRadialGradient(
        glowGrad,
        startCenter: CGPoint(x: 560, y: 470),
        startRadius: 20,
        endCenter: CGPoint(x: 560, y: 470),
        endRadius: 420,
        options: []
    )

    // Subtle inner rim highlight
    ctx.addPath(tilePath)
    ctx.setStrokeColor(CGColor(colorSpace: cs, components: [1, 1, 1, 0.14])!)
    ctx.setLineWidth(6)
    ctx.strokePath()
    ctx.restoreGState()

    // 2. Stylized Folder (upper-left / center)
    let folderBack = CGMutablePath()
    folderBack.move(to: CGPoint(x: 240, y: 690))
    folderBack.addArc(tangent1End: CGPoint(x: 240, y: 745), tangent2End: CGPoint(x: 295, y: 745), radius: 36)
    folderBack.addLine(to: CGPoint(x: 420, y: 745))
    folderBack.addArc(tangent1End: CGPoint(x: 455, y: 745), tangent2End: CGPoint(x: 482, y: 710), radius: 28)
    folderBack.addLine(to: CGPoint(x: 500, y: 688))
    folderBack.addLine(to: CGPoint(x: 710, y: 688))
    folderBack.addArc(tangent1End: CGPoint(x: 750, y: 688), tangent2End: CGPoint(x: 750, y: 648), radius: 36)
    folderBack.addLine(to: CGPoint(x: 750, y: 360))
    folderBack.addArc(tangent1End: CGPoint(x: 750, y: 318), tangent2End: CGPoint(x: 710, y: 318), radius: 38)
    folderBack.addLine(to: CGPoint(x: 280, y: 318))
    folderBack.addArc(tangent1End: CGPoint(x: 240, y: 318), tangent2End: CGPoint(x: 240, y: 360), radius: 38)
    folderBack.closeSubpath()

    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -14), blur: 28, color: CGColor(colorSpace: cs, components: [0, 0, 0, 0.45])!)
    ctx.addPath(folderBack)
    ctx.setFillColor(CGColor(colorSpace: cs, components: [0.78, 0.78, 0.80, 1])!)
    ctx.fillPath()
    ctx.restoreGState()

    // Folder tab/back gradient
    ctx.saveGState()
    ctx.addPath(folderBack)
    ctx.clip()
    let tabColors = [
        CGColor(colorSpace: cs, components: [0.84, 0.84, 0.86, 1])!,
        CGColor(colorSpace: cs, components: [0.68, 0.68, 0.72, 1])!,
    ] as CFArray
    let tabGrad = CGGradient(colorsSpace: cs, colors: tabColors, locations: [0.0, 1.0])!
    ctx.drawLinearGradient(tabGrad, start: CGPoint(x: 495, y: 745), end: CGPoint(x: 495, y: 318), options: [])
    ctx.restoreGState()

    // Folder front body
    let folderFront = CGPath(
        roundedRect: CGRect(x: 240, y: 318, width: 510, height: 325),
        cornerWidth: 38,
        cornerHeight: 38,
        transform: nil
    )
    ctx.saveGState()
    ctx.addPath(folderFront)
    ctx.clip()
    let frontColors = [
        CGColor(colorSpace: cs, components: [0.96, 0.96, 0.95, 1])!,
        CGColor(colorSpace: cs, components: [0.83, 0.83, 0.84, 1])!,
    ] as CFArray
    let frontGrad = CGGradient(colorsSpace: cs, colors: frontColors, locations: [0.0, 1.0])!
    ctx.drawLinearGradient(frontGrad, start: CGPoint(x: 495, y: 643), end: CGPoint(x: 495, y: 318), options: [])
    // Subtle top edge highlight on folder front
    ctx.setStrokeColor(CGColor(colorSpace: cs, components: [1, 1, 1, 0.7])!)
    ctx.setLineWidth(4)
    ctx.move(to: CGPoint(x: 270, y: 641))
    ctx.addLine(to: CGPoint(x: 720, y: 641))
    ctx.strokePath()
    ctx.restoreGState()

    // 3. Warm Amber-Orange Security Shield Badge (lower-right overlapping folder)
    let sx: CGFloat = 650
    let sy: CGFloat = 415
    let shield = CGMutablePath()
    shield.move(to: CGPoint(x: sx, y: sy + 185))
    shield.addCurve(
        to: CGPoint(x: sx + 152, y: sy + 125),
        control1: CGPoint(x: sx + 55, y: sy + 180),
        control2: CGPoint(x: sx + 115, y: sy + 150)
    )
    shield.addCurve(
        to: CGPoint(x: sx + 140, y: sy - 25),
        control1: CGPoint(x: sx + 156, y: sy + 60),
        control2: CGPoint(x: sx + 154, y: sy + 12)
    )
    shield.addCurve(
        to: CGPoint(x: sx, y: sy - 185),
        control1: CGPoint(x: sx + 118, y: sy - 102),
        control2: CGPoint(x: sx + 55, y: sy - 156)
    )
    shield.addCurve(
        to: CGPoint(x: sx - 140, y: sy - 25),
        control1: CGPoint(x: sx - 55, y: sy - 156),
        control2: CGPoint(x: sx - 118, y: sy - 102)
    )
    shield.addCurve(
        to: CGPoint(x: sx - 152, y: sy + 125),
        control1: CGPoint(x: sx - 154, y: sy + 12),
        control2: CGPoint(x: sx - 156, y: sy + 60)
    )
    shield.addCurve(
        to: CGPoint(x: sx, y: sy + 185),
        control1: CGPoint(x: sx - 115, y: sy + 150),
        control2: CGPoint(x: sx - 55, y: sy + 180)
    )
    shield.closeSubpath()

    // Shield drop shadow
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -12), blur: 26, color: CGColor(colorSpace: cs, components: [0, 0, 0, 0.5])!)
    ctx.addPath(shield)
    ctx.setFillColor(CGColor(colorSpace: cs, components: [0.85, 0.34, 0.08, 1])!)
    ctx.fillPath()
    ctx.restoreGState()

    // Shield gradient fill
    ctx.saveGState()
    ctx.addPath(shield)
    ctx.clip()
    let shieldColors = [
        CGColor(colorSpace: cs, components: [0.99, 0.62, 0.25, 1])!,
        CGColor(colorSpace: cs, components: [0.76, 0.25, 0.05, 1])!,
    ] as CFArray
    let shieldGrad = CGGradient(colorsSpace: cs, colors: shieldColors, locations: [0.0, 1.0])!
    ctx.drawLinearGradient(shieldGrad, start: CGPoint(x: sx, y: sy + 190), end: CGPoint(x: sx, y: sy - 190), options: [])

    // Shield inner stroke
    ctx.addPath(shield)
    ctx.setStrokeColor(CGColor(colorSpace: cs, components: [1, 0.92, 0.82, 0.45])!)
    ctx.setLineWidth(8)
    ctx.strokePath()
    ctx.restoreGState()

    // 4. Crisp 4-point AI Sparkle inside the shield
    let cx = sx
    let cy = sy + 8
    let rOuter: CGFloat = 86
    let rInner: CGFloat = 24
    let star = CGMutablePath()
    star.move(to: CGPoint(x: cx, y: cy + rOuter))
    star.addQuadCurve(to: CGPoint(x: cx + rOuter, y: cy), control: CGPoint(x: cx + rInner, y: cy + rInner))
    star.addQuadCurve(to: CGPoint(x: cx, y: cy - rOuter), control: CGPoint(x: cx + rInner, y: cy - rInner))
    star.addQuadCurve(to: CGPoint(x: cx - rOuter, y: cy), control: CGPoint(x: cx - rInner, y: cy - rInner))
    star.addQuadCurve(to: CGPoint(x: cx, y: cy + rOuter), control: CGPoint(x: cx - rInner, y: cy + rInner))
    star.closeSubpath()

    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -4), blur: 10, color: CGColor(colorSpace: cs, components: [0.35, 0.10, 0.0, 0.35])!)
    ctx.addPath(star)
    ctx.setFillColor(CGColor(colorSpace: cs, components: [1, 1, 1, 0.98])!)
    ctx.fillPath()
    ctx.restoreGState()

    NSGraphicsContext.restoreGraphicsState()
    rep.size = NSSize(width: size / scale, height: size / scale)
    return rep
}

let outPath = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "AppIcon.icns"

// Standard Apple .icns PNG-native chunk types (icp4/icp5 must NOT contain raw PNG on macOS)
let specs: [(String, Int, Int)] = [
    ("ic11", 32, 2),
    ("ic12", 64, 2),
    ("ic07", 128, 1),
    ("ic13", 256, 2),
    ("ic08", 256, 1),
    ("ic14", 512, 2),
    ("ic09", 512, 1),
    ("ic10", 1024, 2),
]

var tocEntries = Data()
var chunks = Data()
for (fourCC, px, scale) in specs {
    let rep = drawIcon(size: px, scale: scale)
    guard let png = rep.representation(using: .png, properties: [:]) else {
        fatalError("Failed to encode \(fourCC)")
    }
    let tagData = fourCC.data(using: .ascii)!
    var len = UInt32(8 + png.count).bigEndian
    tocEntries.append(tagData)
    withUnsafeBytes(of: &len) { tocEntries.append(contentsOf: $0) }

    chunks.append(tagData)
    withUnsafeBytes(of: &len) { chunks.append(contentsOf: $0) }
    chunks.append(png)
}

var tocChunk = Data("TOC ".utf8)
var tocLen = UInt32(8 + tocEntries.count).bigEndian
withUnsafeBytes(of: &tocLen) { tocChunk.append(contentsOf: $0) }
tocChunk.append(tocEntries)

var icns = Data("icns".utf8)
var totalLen = UInt32(8 + tocChunk.count + chunks.count).bigEndian
withUnsafeBytes(of: &totalLen) { icns.append(contentsOf: $0) }
icns.append(tocChunk)
icns.append(chunks)

try icns.write(to: URL(fileURLWithPath: outPath))
print("Generated \(outPath) (\(icns.count) bytes)")
