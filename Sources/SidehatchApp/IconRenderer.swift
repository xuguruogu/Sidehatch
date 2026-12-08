import AppKit
import Foundation

public enum MenuIconMode: Equatable {
    case paused
    case readOnly
    case readWrite
    case busy
}

public enum IconRenderer {
    /// Bespoke geometric "Sidehatch Airlock Porthole" menu-bar vector icons (zero padlock motif).
    /// All states use `isTemplate = true` so macOS automatically adapts across Light Mode,
    /// Dark Mode, and translucent vibrant menu bars:
    /// - `paused`: 42%-alpha hollow porthole ring with closed horizontal hatch bar
    /// - `readOnly`: crisp 100% outlined porthole ring with single inward arrow (`->`)
    /// - `readWrite`: high-contrast solid filled porthole badge with knocked-out bidirectional arrows (`<->`)
    /// - `busy`: dual-arc orbital porthole spinner with active center beacon
    @MainActor
    public static func menuBarIcon(mode: MenuIconMode) -> NSImage {
        let size = NSSize(width: 18, height: 18)
        let img = NSImage(size: size, flipped: false) { _ in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
            ctx.setShouldAntialias(true)

            let baseAlpha: CGFloat = (mode == .paused) ? 0.50 : 1.0
            let ink = NSColor.black.withAlphaComponent(baseAlpha)
            ink.setStroke()
            ink.setFill()

            let center = CGPoint(x: 9.5, y: 9.0)

            switch mode {
            case .paused:
                // Dimmed hollow circular porthole + port-side hinge + closed horizontal hatch seam
                let hinge = NSBezierPath(roundedRect: NSRect(x: 1.2, y: 7.3, width: 2.0, height: 3.4), xRadius: 0.9, yRadius: 0.9)
                hinge.fill()

                let ring = NSBezierPath(ovalIn: NSRect(x: center.x - 6.3, y: center.y - 6.3, width: 12.6, height: 12.6))
                ring.lineWidth = 1.55
                ring.stroke()

                let seam = NSBezierPath()
                seam.lineWidth = 1.55
                seam.lineCapStyle = .round
                seam.move(to: NSPoint(x: 6.1, y: 9.0))
                seam.line(to: NSPoint(x: 12.7, y: 9.0))
                seam.stroke()

            case .readOnly:
                // Outlined circular porthole + port-side hinge + single crisp inward arrow
                let hinge = NSBezierPath(roundedRect: NSRect(x: 1.1, y: 7.2, width: 2.1, height: 3.6), xRadius: 0.95, yRadius: 0.95)
                hinge.fill()

                let ring = NSBezierPath(ovalIn: NSRect(x: center.x - 6.35, y: center.y - 6.35, width: 12.7, height: 12.7))
                ring.lineWidth = 1.65
                ring.stroke()

                let arrow = NSBezierPath()
                arrow.lineWidth = 1.65
                arrow.lineCapStyle = .round
                arrow.lineJoinStyle = .round
                arrow.move(to: NSPoint(x: 6.2, y: 9.0))
                arrow.line(to: NSPoint(x: 12.2, y: 9.0))
                arrow.move(to: NSPoint(x: 9.9, y: 11.3))
                arrow.line(to: NSPoint(x: 12.35, y: 9.0))
                arrow.line(to: NSPoint(x: 9.9, y: 6.7))
                arrow.stroke()

            case .readWrite:
                // Solid filled porthole badge with clean knocked-out bidirectional slipstream arrows
                let hinge = NSBezierPath(roundedRect: NSRect(x: 0.9, y: 7.0, width: 2.3, height: 4.0), xRadius: 1.0, yRadius: 1.0)
                hinge.fill()

                let disc = NSBezierPath(ovalIn: NSRect(x: center.x - 7.1, y: center.y - 7.1, width: 14.2, height: 14.2))
                disc.fill()

                ctx.saveGState()
                ctx.setBlendMode(.clear)
                ctx.setLineCap(.round)
                ctx.setLineJoin(.round)
                ctx.setLineWidth(1.55)

                // Top right-flowing chevron cutout (centered on center.x = 9.5)
                ctx.move(to: CGPoint(x: 6.2, y: 10.85))
                ctx.addLine(to: CGPoint(x: 12.7, y: 10.85))
                ctx.move(to: CGPoint(x: 10.8, y: 12.45))
                ctx.addLine(to: CGPoint(x: 12.85, y: 10.85))
                ctx.addLine(to: CGPoint(x: 10.8, y: 9.25))
                ctx.strokePath()

                // Bottom left-flowing chevron cutout (centered on center.x = 9.5)
                ctx.move(to: CGPoint(x: 12.8, y: 7.15))
                ctx.addLine(to: CGPoint(x: 6.3, y: 7.15))
                ctx.move(to: CGPoint(x: 8.2, y: 8.75))
                ctx.addLine(to: CGPoint(x: 6.15, y: 7.15))
                ctx.addLine(to: CGPoint(x: 8.2, y: 5.55))
                ctx.strokePath()
                ctx.restoreGState()

            case .busy:
                // Dual orbital porthole arcs + glowing center beacon
                let hinge = NSBezierPath(roundedRect: NSRect(x: 1.1, y: 7.2, width: 2.1, height: 3.6), xRadius: 0.95, yRadius: 0.95)
                hinge.fill()

                for (startA, endA) in [(25.0, 155.0), (205.0, 335.0)] {
                    let arc = NSBezierPath()
                    arc.lineWidth = 1.7
                    arc.lineCapStyle = .round
                    arc.appendArc(withCenter: center, radius: 6.35, startAngle: startA, endAngle: endA)
                    arc.stroke()
                }

                let beacon = NSBezierPath(ovalIn: NSRect(x: center.x - 2.3, y: center.y - 2.3, width: 4.6, height: 4.6))
                beacon.fill()
            }
            return true
        }
        img.isTemplate = true
        return img
    }

    /// Full-color macOS squircle application icon for About, Preferences, Alerts, and Finder bundle.
    @MainActor
    public static func fullColorAppIcon(dimension: CGFloat = 512) -> NSImage {
        let size = NSSize(width: dimension, height: dimension)
        return NSImage(size: size, flipped: false) { _ in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
            drawFullColorIcon(in: ctx, dimension: dimension)
            return true
        }
    }

    public static func drawFullColorIcon(in ctx: CGContext, dimension s: CGFloat) {
        ctx.setShouldAntialias(true)
        let colorSpace = CGColorSpaceCreateDeviceRGB()

        // macOS HIG squircle inset (~80.5% of canvas)
        let pad = s * 0.098
        let box = CGRect(x: pad, y: pad, width: s - pad * 2, height: s - pad * 2)
        let radius = box.width * 0.225
        let squircle = CGPath(roundedRect: box, cornerWidth: radius, cornerHeight: radius, transform: nil)

        // Outer ambient drop shadow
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

        // Deep obsidian-sapphire hull background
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

        // Subtle top hull rim sheen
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

        // Deep glass viewport fill inside porthole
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

        // Smooth center horizon radial glow (startRadius: 0 — zero center pinhole!)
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

        // Subtle instrument horizon gridTicks inside glass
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

        // Port-side machined airlock hinge lugs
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

        // Brushed metallic circular porthole bezel ring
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

        // Fine inner titanium rim accent
        let innerRim = viewportRect.insetBy(dx: s * 0.021, dy: s * 0.021)
        ctx.setStrokeColor(CGColor(red: 0.30, green: 0.78, blue: 0.96, alpha: 0.35))
        ctx.setLineWidth(s * 0.005)
        ctx.strokeEllipse(in: innerRim)

        // Luminous bidirectional slipstream arrows inside porthole
        ctx.setLineCap(.round)
        ctx.setLineJoin(.round)
        ctx.setLineWidth(s * 0.041)

        // Upper electric-cyan arrow (->)
        let topY = center.y + s * 0.064
        ctx.saveGState()
        ctx.setShadow(
            offset: .zero,
            blur: s * 0.024,
            color: CGColor(red: 0.22, green: 0.76, blue: 0.98, alpha: 0.55)
        )
        ctx.setStrokeColor(CGColor(red: 0.26, green: 0.81, blue: 0.99, alpha: 1.0))
        ctx.move(to: CGPoint(x: center.x - s * 0.135, y: topY))
        ctx.addLine(to: CGPoint(x: center.x + s * 0.132, y: topY))
        ctx.move(to: CGPoint(x: center.x + s * 0.056, y: topY + s * 0.065))
        ctx.addLine(to: CGPoint(x: center.x + s * 0.140, y: topY))
        ctx.addLine(to: CGPoint(x: center.x + s * 0.056, y: topY - s * 0.065))
        ctx.strokePath()
        ctx.restoreGState()

        // Lower emerald-mint arrow (<-)
        let botY = center.y - s * 0.064
        ctx.saveGState()
        ctx.setShadow(
            offset: .zero,
            blur: s * 0.024,
            color: CGColor(red: 0.20, green: 0.86, blue: 0.62, alpha: 0.50)
        )
        ctx.setStrokeColor(CGColor(red: 0.23, green: 0.88, blue: 0.65, alpha: 1.0))
        ctx.move(to: CGPoint(x: center.x + s * 0.135, y: botY))
        ctx.addLine(to: CGPoint(x: center.x - s * 0.132, y: botY))
        ctx.move(to: CGPoint(x: center.x - s * 0.056, y: botY + s * 0.065))
        ctx.addLine(to: CGPoint(x: center.x - s * 0.140, y: botY))
        ctx.addLine(to: CGPoint(x: center.x - s * 0.056, y: botY - s * 0.065))
        ctx.strokePath()
        ctx.restoreGState()

        ctx.restoreGState() // end squircle clip

        // Crisp outer squircle glass specular border
        ctx.addPath(squircle)
        ctx.setStrokeColor(CGColor(red: 0.78, green: 0.90, blue: 1.0, alpha: 0.18))
        ctx.setLineWidth(s * 0.008)
        ctx.strokePath()
    }
}
