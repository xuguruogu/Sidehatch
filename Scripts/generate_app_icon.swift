import AppKit
import Foundation

// Pure-Swift macOS .icns generator (PNG-packed icns container: icp4..ic10 + Retina ic11..ic14).
// Works deterministically with zero external XPC or iconutil dependency.
func drawIcon(in ctx: CGContext, dimension s: CGFloat) {
    ctx.setShouldAntialias(true)
    let colorSpace = CGColorSpaceCreateDeviceRGB()

    let pad = s * 0.098
    let box = CGRect(x: pad, y: pad, width: s - pad * 2, height: s - pad * 2)
    let radius = box.width * 0.225
    let squircle = CGPath(roundedRect: box, cornerWidth: radius, cornerHeight: radius, transform: nil)

    ctx.saveGState()
    ctx.setShadow(
        offset: CGSize(width: 0, height: -s * 0.02),
        blur: s * 0.042,
        color: CGColor(red: 0.0, green: 0.0, blue: 0.0, alpha: 0.38)
    )
    ctx.setFillColor(CGColor(red: 0.05, green: 0.09, blue: 0.16, alpha: 1.0))
    ctx.addPath(squircle)
    ctx.fillPath()
    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(squircle)
    ctx.clip()

    let hullColors = [
        CGColor(red: 0.07, green: 0.13, blue: 0.23, alpha: 1.0),
        CGColor(red: 0.05, green: 0.10, blue: 0.18, alpha: 1.0),
        CGColor(red: 0.04, green: 0.08, blue: 0.14, alpha: 1.0)
    ] as CFArray
    if let hullGrad = CGGradient(colorsSpace: colorSpace, colors: hullColors, locations: [0.0, 0.55, 1.0]) {
        ctx.drawLinearGradient(
            hullGrad,
            start: CGPoint(x: box.midX, y: box.maxY),
            end: CGPoint(x: box.midX, y: box.minY),
            options: []
        )
    }

    let sheenColors = [
        CGColor(red: 0.38, green: 0.68, blue: 0.95, alpha: 0.16),
        CGColor(red: 0.38, green: 0.68, blue: 0.95, alpha: 0.0)
    ] as CFArray
    if let sheen = CGGradient(colorsSpace: colorSpace, colors: sheenColors, locations: [0.0, 1.0]) {
        ctx.drawLinearGradient(
            sheen,
            start: CGPoint(x: box.midX, y: box.maxY),
            end: CGPoint(x: box.midX, y: box.maxY - box.height * 0.32),
            options: []
        )
    }

    let center = CGPoint(x: s * 0.515, y: s * 0.50)
    let portholeR = s * 0.272
    let viewportRect = CGRect(
        x: center.x - portholeR,
        y: center.y - portholeR,
        width: portholeR * 2,
        height: portholeR * 2
    )

    ctx.saveGState()
    ctx.addEllipse(in: viewportRect)
    ctx.clip()

    let glassColors = [
        CGColor(red: 0.04, green: 0.15, blue: 0.25, alpha: 1.0),
        CGColor(red: 0.03, green: 0.08, blue: 0.15, alpha: 1.0)
    ] as CFArray
    if let glassGrad = CGGradient(colorsSpace: colorSpace, colors: glassColors, locations: [0.0, 1.0]) {
        ctx.drawLinearGradient(
            glassGrad,
            start: CGPoint(x: viewportRect.minX, y: viewportRect.maxY),
            end: CGPoint(x: viewportRect.maxX, y: viewportRect.minY),
            options: []
        )
    }

    let glowColors = [
        CGColor(red: 0.16, green: 0.78, blue: 0.95, alpha: 0.26),
        CGColor(red: 0.12, green: 0.82, blue: 0.64, alpha: 0.10),
        CGColor(red: 0.05, green: 0.15, blue: 0.24, alpha: 0.0)
    ] as CFArray
    if let radial = CGGradient(colorsSpace: colorSpace, colors: glowColors, locations: [0.0, 0.52, 1.0]) {
        ctx.drawRadialGradient(
            radial,
            startCenter: center,
            startRadius: 0,
            endCenter: center,
            endRadius: portholeR * 0.98,
            options: [.drawsBeforeStartLocation]
        )
    }

    ctx.setStrokeColor(CGColor(red: 0.55, green: 0.82, blue: 0.98, alpha: 0.14))
    ctx.setLineWidth(s * 0.005)
    for deg in stride(from: 0.0, to: 360.0, by: 45.0) {
        let rad = deg * .pi / 180.0
        let r1 = portholeR * 0.80
        let r2 = portholeR * 0.90
        ctx.move(to: CGPoint(x: center.x + CGFloat(cos(rad)) * r1, y: center.y + CGFloat(sin(rad)) * r1))
        ctx.addLine(to: CGPoint(x: center.x + CGFloat(cos(rad)) * r2, y: center.y + CGFloat(sin(rad)) * r2))
    }
    ctx.strokePath()
    ctx.restoreGState()

    let hingeW = s * 0.064
    let hingeH = s * 0.086
    let hingeX = center.x - portholeR - hingeW * 0.52
    for yOffset in [-s * 0.085, s * 0.085] {
        let hRect = CGRect(x: hingeX, y: center.y + yOffset - hingeH * 0.5, width: hingeW, height: hingeH)
        let hPath = CGPath(roundedRect: hRect, cornerWidth: hingeW * 0.36, cornerHeight: hingeW * 0.36, transform: nil)
        ctx.setFillColor(CGColor(red: 0.74, green: 0.85, blue: 0.95, alpha: 0.95))
        ctx.addPath(hPath)
        ctx.fillPath()
    }

    ctx.saveGState()
    ctx.setShadow(
        offset: CGSize(width: 0, height: -s * 0.008),
        blur: s * 0.018,
        color: CGColor(red: 0, green: 0, blue: 0, alpha: 0.35)
    )
    ctx.setStrokeColor(CGColor(red: 0.80, green: 0.89, blue: 0.97, alpha: 0.94))
    ctx.setLineWidth(s * 0.035)
    ctx.strokeEllipse(in: viewportRect)
    ctx.restoreGState()

    let innerRim = viewportRect.insetBy(dx: s * 0.021, dy: s * 0.021)
    ctx.setStrokeColor(CGColor(red: 0.30, green: 0.78, blue: 0.96, alpha: 0.35))
    ctx.setLineWidth(s * 0.005)
    ctx.strokeEllipse(in: innerRim)

    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    ctx.setLineWidth(s * 0.041)

    let topY = center.y + s * 0.064
    ctx.saveGState()
    ctx.setShadow(offset: .zero, blur: s * 0.024, color: CGColor(red: 0.22, green: 0.76, blue: 0.98, alpha: 0.55))
    ctx.setStrokeColor(CGColor(red: 0.26, green: 0.81, blue: 0.99, alpha: 1.0))
    ctx.move(to: CGPoint(x: center.x - s * 0.135, y: topY))
    ctx.addLine(to: CGPoint(x: center.x + s * 0.132, y: topY))
    ctx.move(to: CGPoint(x: center.x + s * 0.056, y: topY + s * 0.065))
    ctx.addLine(to: CGPoint(x: center.x + s * 0.140, y: topY))
    ctx.addLine(to: CGPoint(x: center.x + s * 0.056, y: topY - s * 0.065))
    ctx.strokePath()
    ctx.restoreGState()

    let botY = center.y - s * 0.064
    ctx.saveGState()
    ctx.setShadow(offset: .zero, blur: s * 0.024, color: CGColor(red: 0.20, green: 0.86, blue: 0.62, alpha: 0.50))
    ctx.setStrokeColor(CGColor(red: 0.23, green: 0.88, blue: 0.65, alpha: 1.0))
    ctx.move(to: CGPoint(x: center.x + s * 0.135, y: botY))
    ctx.addLine(to: CGPoint(x: center.x - s * 0.132, y: botY))
    ctx.move(to: CGPoint(x: center.x - s * 0.056, y: botY + s * 0.065))
    ctx.addLine(to: CGPoint(x: center.x - s * 0.140, y: botY))
    ctx.addLine(to: CGPoint(x: center.x - s * 0.056, y: botY - s * 0.065))
    ctx.strokePath()
    ctx.restoreGState()

    ctx.restoreGState()

    ctx.addPath(squircle)
    ctx.setStrokeColor(CGColor(red: 0.78, green: 0.90, blue: 1.0, alpha: 0.18))
    ctx.setLineWidth(s * 0.008)
    ctx.strokePath()
}

func renderPNGData(size: Int) throws -> Data {
    guard let rep = NSBitmapImageRep(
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
    ) else {
        throw NSError(domain: "IconGen", code: 1)
    }

    NSGraphicsContext.saveGraphicsState()
    guard let nsCtx = NSGraphicsContext(bitmapImageRep: rep) else {
        NSGraphicsContext.restoreGraphicsState()
        throw NSError(domain: "IconGen", code: 2)
    }
    NSGraphicsContext.current = nsCtx
    drawIcon(in: nsCtx.cgContext, dimension: CGFloat(size))
    NSGraphicsContext.restoreGraphicsState()

    guard let png = rep.representation(using: .png, properties: [:]) else {
        throw NSError(domain: "IconGen", code: 3)
    }
    return png
}

func appendUInt32BE(_ value: UInt32, to data: inout Data) {
    var be = value.bigEndian
    withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
}

guard CommandLine.arguments.count >= 2 else {
    fputs("usage: swift generate_app_icon.swift <output-AppIcon.icns>\n", stderr)
    exit(2)
}

let outputURL = URL(fileURLWithPath: CommandLine.arguments[1])
try FileManager.default.createDirectory(at: outputURL.deletingLastPathComponent(), withIntermediateDirectories: true)

// Standard Apple ICNS OSType chunks for PNG-encoded 1x and @2x Retina representations
let chunksSpecs: [(String, Int)] = [
    ("icp4", 16),
    ("icp5", 32),
    ("ic11", 32),
    ("icp6", 64),
    ("ic12", 64),
    ("ic07", 128),
    ("ic08", 256),
    ("ic13", 256),
    ("ic09", 512),
    ("ic14", 512),
    ("ic10", 1024)
]

var pngCache: [Int: Data] = [:]
var body = Data()

for (osType, px) in chunksSpecs {
    let png: Data
    if let cached = pngCache[px] {
        png = cached
    } else {
        let rendered = try renderPNGData(size: px)
        pngCache[px] = rendered
        png = rendered
    }
    body.append(Data(osType.utf8))
    appendUInt32BE(UInt32(8 + png.count), to: &body)
    body.append(png)
}

var icns = Data("icns".utf8)
appendUInt32BE(UInt32(8 + body.count), to: &icns)
icns.append(body)
try icns.write(to: outputURL, options: .atomic)
