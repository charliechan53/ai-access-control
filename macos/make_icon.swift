import Cocoa
import CoreGraphics

func loadSourceImage(path: String) -> CGImage {
    guard let nsImg = NSImage(contentsOfFile: path) else {
        fatalError("Failed to load source icon image at \(path)")
    }
    var rect = CGRect(origin: .zero, size: nsImg.size)
    guard let cgImg = nsImg.cgImage(forProposedRect: &rect, context: nil, hints: nil) else {
        fatalError("Failed to decode CGImage from \(path)")
    }
    return cgImg
}

func drawIcon(size: Int, scale: Int, source: CGImage) -> NSBitmapImageRep {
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

    // 1. Apple HIG squircle tile (824x824 centered at 100,100)
    let tileRect = CGRect(x: 100, y: 100, width: 824, height: 824)
    let tilePath = CGPath(roundedRect: tileRect, cornerWidth: 185, cornerHeight: 185, transform: nil)

    // Soft Dock drop shadow
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -18), blur: 34, color: CGColor(colorSpace: cs, components: [0, 0, 0, 0.38])!)
    ctx.addPath(tilePath)
    ctx.setFillColor(CGColor(colorSpace: cs, components: [0.95, 0.97, 1.0, 1])!)
    ctx.fillPath()
    ctx.restoreGState()

    // Clip to squircle, draw full-bleed source artwork aspect-fill across tileRect, and add inner rim highlight
    ctx.saveGState()
    ctx.addPath(tilePath)
    ctx.clip()

    let imgW = CGFloat(source.width)
    let imgH = CGFloat(source.height)
    let fitScale = max(tileRect.width / imgW, tileRect.height / imgH)
    let drawW = imgW * fitScale
    let drawH = imgH * fitScale
    let drawRect = CGRect(
        x: tileRect.midX - drawW / 2.0,
        y: tileRect.midY - drawH / 2.0,
        width: drawW,
        height: drawH
    )
    ctx.draw(source, in: drawRect)

    ctx.addPath(tilePath)
    ctx.setStrokeColor(CGColor(colorSpace: cs, components: [0.0, 0.1, 0.3, 0.08])!)
    ctx.setLineWidth(4)
    ctx.strokePath()
    ctx.restoreGState()

    NSGraphicsContext.restoreGraphicsState()
    rep.size = NSSize(width: size / scale, height: size / scale)
    return rep
}

let outPath = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "AppIcon.icns"
let srcPath = CommandLine.arguments.count > 2 ? CommandLine.arguments[2] : "AppIcon.png"
let sourceImage = loadSourceImage(path: srcPath)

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
    let rep = drawIcon(size: px, scale: scale, source: sourceImage)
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
