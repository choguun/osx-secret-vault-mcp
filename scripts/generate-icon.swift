#!/usr/bin/env swift

import CoreGraphics
import Darwin
import Dispatch
import Foundation
import ImageIO
import UniformTypeIdentifiers

struct CLIOptions {
    var outputPath = "Packaging/AppIcon.icns"
    var previewPNGPath: String?
}

func parseCLIOptions(arguments: [String]) -> CLIOptions {
    var options = CLIOptions()
    var index = 0
    while index < arguments.count {
        let arg = arguments[index]
        switch arg {
        case "--output":
            guard index + 1 < arguments.count, !arguments[index + 1].isEmpty else {
                fputs("error: --output requires a path\n", stderr)
                exit(2)
            }
            options.outputPath = arguments[index + 1]
            index += 2
        case "--preview-png":
            guard index + 1 < arguments.count, !arguments[index + 1].isEmpty else {
                fputs("error: --preview-png requires a path\n", stderr)
                exit(2)
            }
            options.previewPNGPath = arguments[index + 1]
            index += 2
        case "-h", "--help":
            print("Usage: swift scripts/generate-icon.swift [--output Packaging/AppIcon.icns] [--preview-png <path>]")
            exit(0)
        default:
            fputs("error: unknown argument: \(arg)\n", stderr)
            exit(2)
        }
    }
    return options
}

func rgba(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1.0, in colorSpace: CGColorSpace) -> CGColor {
    CGColor(colorSpace: colorSpace, components: [r / 255.0, g / 255.0, b / 255.0, a])!
}

func makeContinuousSquirclePath(in rect: CGRect, cornerRadius r: CGFloat) -> CGPath {
    let minX = rect.minX
    let maxX = rect.maxX
    let minY = rect.minY
    let maxY = rect.maxY

    let p = min(r * 1.52866483, min(rect.width, rect.height) * 0.5)
    let c1 = r * 1.08849323
    let c2 = r * 0.86840686
    let c3 = r * 0.66993427
    let c5 = r * 0.37282392
    let c6 = r * 0.16906013
    let c7 = r * 0.07491176

    let path = CGMutablePath()
    path.move(to: CGPoint(x: minX + p, y: maxY))
    path.addLine(to: CGPoint(x: maxX - p, y: maxY))
    path.addCurve(
        to: CGPoint(x: maxX - c3, y: maxY - c7),
        control1: CGPoint(x: maxX - c1, y: maxY),
        control2: CGPoint(x: maxX - c2, y: maxY)
    )
    path.addCurve(
        to: CGPoint(x: maxX - c7, y: maxY - c3),
        control1: CGPoint(x: maxX - c5, y: maxY - c6),
        control2: CGPoint(x: maxX - c6, y: maxY - c5)
    )
    path.addCurve(
        to: CGPoint(x: maxX, y: maxY - p),
        control1: CGPoint(x: maxX, y: maxY - c2),
        control2: CGPoint(x: maxX, y: maxY - c1)
    )

    path.addLine(to: CGPoint(x: maxX, y: minY + p))
    path.addCurve(
        to: CGPoint(x: maxX - c7, y: minY + c3),
        control1: CGPoint(x: maxX, y: minY + c1),
        control2: CGPoint(x: maxX, y: minY + c2)
    )
    path.addCurve(
        to: CGPoint(x: maxX - c3, y: minY + c7),
        control1: CGPoint(x: maxX - c6, y: minY + c5),
        control2: CGPoint(x: maxX - c5, y: minY + c6)
    )
    path.addCurve(
        to: CGPoint(x: maxX - p, y: minY),
        control1: CGPoint(x: maxX - c2, y: minY),
        control2: CGPoint(x: maxX - c1, y: minY)
    )

    path.addLine(to: CGPoint(x: minX + p, y: minY))
    path.addCurve(
        to: CGPoint(x: minX + c3, y: minY + c7),
        control1: CGPoint(x: minX + c1, y: minY),
        control2: CGPoint(x: minX + c2, y: minY)
    )
    path.addCurve(
        to: CGPoint(x: minX + c7, y: minY + c3),
        control1: CGPoint(x: minX + c5, y: minY + c6),
        control2: CGPoint(x: minX + c6, y: minY + c5)
    )
    path.addCurve(
        to: CGPoint(x: minX, y: minY + p),
        control1: CGPoint(x: minX, y: minY + c2),
        control2: CGPoint(x: minX, y: minY + c1)
    )

    path.addLine(to: CGPoint(x: minX, y: maxY - p))
    path.addCurve(
        to: CGPoint(x: minX + c7, y: maxY - c3),
        control1: CGPoint(x: minX, y: maxY - c1),
        control2: CGPoint(x: minX, y: maxY - c2)
    )
    path.addCurve(
        to: CGPoint(x: minX + c3, y: maxY - c7),
        control1: CGPoint(x: minX + c6, y: maxY - c5),
        control2: CGPoint(x: minX + c5, y: maxY - c6)
    )
    path.addCurve(
        to: CGPoint(x: minX + p, y: maxY),
        control1: CGPoint(x: minX + c2, y: maxY),
        control2: CGPoint(x: minX + c1, y: maxY)
    )

    path.closeSubpath()
    return path
}

func makeShieldPath(scale: CGFloat = 1.0, anchor: CGPoint = CGPoint(x: 512, y: 522)) -> CGPath {
    func pt(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
        CGPoint(
            x: anchor.x + (x - anchor.x) * scale,
            y: anchor.y + (y - anchor.y) * scale
        )
    }

    let path = CGMutablePath()
    path.move(to: pt(512, 782))
    path.addCurve(to: pt(722, 724), control1: pt(592, 782), control2: pt(668, 754))
    path.addQuadCurve(to: pt(738, 688), control: pt(738, 714))
    path.addCurve(to: pt(528, 246), control1: pt(738, 468), control2: pt(650, 320))
    path.addQuadCurve(to: pt(496, 246), control: pt(512, 235))
    path.addCurve(to: pt(286, 688), control1: pt(374, 320), control2: pt(286, 468))
    path.addQuadCurve(to: pt(302, 724), control: pt(286, 714))
    path.addCurve(to: pt(512, 782), control1: pt(356, 754), control2: pt(432, 782))
    path.closeSubpath()
    return path
}

func makeKeyholePath(centerY: CGFloat = 516) -> CGPath {
    let path = CGMutablePath()
    let boreCenter = CGPoint(x: 512, y: centerY + 46)
    let boreRadius: CGFloat = 50
    let neckHalfWidth: CGFloat = 23
    let baseHalfWidth: CGFloat = 36
    let baseY: CGFloat = centerY - 96
    let cornerRadius: CGFloat = 12

    let neckDy = sqrt(boreRadius * boreRadius - neckHalfWidth * neckHalfWidth)
    let startAngle = atan2(-neckDy, neckHalfWidth)
    let endAngle = atan2(-neckDy, -neckHalfWidth)

    path.addArc(
        center: boreCenter,
        radius: boreRadius,
        startAngle: startAngle,
        endAngle: endAngle,
        clockwise: false
    )

    path.addLine(to: CGPoint(x: 512 - baseHalfWidth + 2, y: baseY + cornerRadius))
    path.addQuadCurve(
        to: CGPoint(x: 512 - baseHalfWidth + cornerRadius + 2, y: baseY),
        control: CGPoint(x: 512 - baseHalfWidth, y: baseY)
    )
    path.addLine(to: CGPoint(x: 512 + baseHalfWidth - cornerRadius - 2, y: baseY))
    path.addQuadCurve(
        to: CGPoint(x: 512 + baseHalfWidth - 2, y: baseY + cornerRadius),
        control: CGPoint(x: 512 + baseHalfWidth, y: baseY)
    )
    path.closeSubpath()
    return path
}

func renderIconImage(pixelSize: Int) throws -> CGImage {
    let colorSpace = CGColorSpace(name: CGColorSpace.sRGB)!
    let bitmapInfo = CGImageAlphaInfo.premultipliedLast.rawValue
    guard let ctx = CGContext(
        data: nil,
        width: pixelSize,
        height: pixelSize,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: bitmapInfo
    ) else {
        throw NSError(
            domain: "GenerateIcon",
            code: 10,
            userInfo: [NSLocalizedDescriptionKey: "Failed to allocate graphics context for size \(pixelSize)"]
        )
    }

    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high

    let scale = CGFloat(pixelSize) / 1024.0
    ctx.scaleBy(x: scale, y: scale)

    let squircleRect = CGRect(x: 90, y: 90, width: 844, height: 844)
    let cornerRadius: CGFloat = 190
    let squirclePath = makeContinuousSquirclePath(in: squircleRect, cornerRadius: cornerRadius)

    ctx.saveGState()
    ctx.setShadow(
        offset: CGSize(width: 0, height: -15 * scale),
        blur: 28 * scale,
        color: rgba(3, 5, 16, 0.44, in: colorSpace)
    )
    ctx.addPath(squirclePath)
    ctx.setFillColor(rgba(10, 13, 30, 1.0, in: colorSpace))
    ctx.fillPath()
    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(squirclePath)
    ctx.clip()

    let bgGradient = CGGradient(
        colorsSpace: colorSpace,
        colors: [
            rgba(35, 44, 96, 1.0, in: colorSpace),
            rgba(18, 24, 58, 1.0, in: colorSpace),
            rgba(8, 10, 24, 1.0, in: colorSpace),
        ] as CFArray,
        locations: [0.0, 0.46, 1.0]
    )!
    ctx.drawLinearGradient(
        bgGradient,
        start: CGPoint(x: 512, y: 934),
        end: CGPoint(x: 512, y: 90),
        options: []
    )

    let auraGradient = CGGradient(
        colorsSpace: colorSpace,
        colors: [
            rgba(99, 102, 241, 0.50, in: colorSpace),
            rgba(56, 189, 248, 0.19, in: colorSpace),
            rgba(18, 23, 54, 0.0, in: colorSpace),
        ] as CFArray,
        locations: [0.0, 0.48, 1.0]
    )!
    ctx.drawRadialGradient(
        auraGradient,
        startCenter: CGPoint(x: 512, y: 560),
        startRadius: 0,
        endCenter: CGPoint(x: 512, y: 530),
        endRadius: 460,
        options: []
    )

    let lowerGlow = CGGradient(
        colorsSpace: colorSpace,
        colors: [
            rgba(56, 189, 248, 0.18, in: colorSpace),
            rgba(56, 189, 248, 0.0, in: colorSpace),
        ] as CFArray,
        locations: [0.0, 1.0]
    )!
    ctx.drawRadialGradient(
        lowerGlow,
        startCenter: CGPoint(x: 512, y: 190),
        startRadius: 0,
        endCenter: CGPoint(x: 512, y: 190),
        endRadius: 340,
        options: []
    )

    let topSheen = CGGradient(
        colorsSpace: colorSpace,
        colors: [
            rgba(224, 231, 255, 0.14, in: colorSpace),
            rgba(224, 231, 255, 0.0, in: colorSpace),
        ] as CFArray,
        locations: [0.0, 1.0]
    )!
    ctx.drawRadialGradient(
        topSheen,
        startCenter: CGPoint(x: 512, y: 980),
        startRadius: 0,
        endCenter: CGPoint(x: 512, y: 980),
        endRadius: 470,
        options: []
    )

    if pixelSize >= 64 {
        ctx.saveGState()
        ctx.setStrokeColor(rgba(199, 210, 254, 0.055, in: colorSpace))
        ctx.setLineWidth(2.0)
        for radius in [272.0, 354.0] {
            let circleRect = CGRect(
                x: 512 - radius,
                y: 518 - radius,
                width: radius * 2,
                height: radius * 2
            )
            ctx.strokeEllipse(in: circleRect)
        }
        ctx.restoreGState()
    }

    let innerRimRect = squircleRect.insetBy(dx: 3.5, dy: 3.5)
    let innerRimPath = makeContinuousSquirclePath(in: innerRimRect, cornerRadius: cornerRadius - 3.5)
    ctx.saveGState()
    ctx.addPath(innerRimPath)
    ctx.setLineWidth(7.0)
    ctx.replacePathWithStrokedPath()
    ctx.clip()
    let rimGradient = CGGradient(
        colorsSpace: colorSpace,
        colors: [
            rgba(226, 232, 240, 0.38, in: colorSpace),
            rgba(129, 140, 248, 0.15, in: colorSpace),
            rgba(56, 189, 248, 0.24, in: colorSpace),
        ] as CFArray,
        locations: [0.0, 0.55, 1.0]
    )!
    ctx.drawLinearGradient(
        rimGradient,
        start: CGPoint(x: 512, y: 934),
        end: CGPoint(x: 512, y: 90),
        options: []
    )
    ctx.restoreGState()

    let outerShield = makeShieldPath(scale: 1.0)
    let innerShield = makeShieldPath(scale: 0.875)

    ctx.saveGState()
    ctx.setShadow(
        offset: CGSize(width: 0, height: -18 * scale),
        blur: 36 * scale,
        color: rgba(2, 4, 15, 0.62, in: colorSpace)
    )
    ctx.addPath(outerShield)
    ctx.setFillColor(rgba(12, 16, 40, 1.0, in: colorSpace))
    ctx.fillPath()
    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(outerShield)
    ctx.clip()
    let shieldFrameGradient = CGGradient(
        colorsSpace: colorSpace,
        colors: [
            rgba(248, 250, 252, 1.0, in: colorSpace),
            rgba(203, 213, 225, 1.0, in: colorSpace),
            rgba(129, 140, 248, 1.0, in: colorSpace),
            rgba(67, 56, 202, 1.0, in: colorSpace),
        ] as CFArray,
        locations: [0.0, 0.32, 0.72, 1.0]
    )!
    ctx.drawLinearGradient(
        shieldFrameGradient,
        start: CGPoint(x: 310, y: 786),
        end: CGPoint(x: 710, y: 236),
        options: []
    )
    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(innerShield)
    ctx.clip()

    let shieldBodyGradient = CGGradient(
        colorsSpace: colorSpace,
        colors: [
            rgba(40, 49, 114, 1.0, in: colorSpace),
            rgba(21, 28, 72, 1.0, in: colorSpace),
            rgba(10, 14, 38, 1.0, in: colorSpace),
        ] as CFArray,
        locations: [0.0, 0.52, 1.0]
    )!
    ctx.drawLinearGradient(
        shieldBodyGradient,
        start: CGPoint(x: 512, y: 750),
        end: CGPoint(x: 512, y: 270),
        options: []
    )

    let innerGlow = CGGradient(
        colorsSpace: colorSpace,
        colors: [
            rgba(56, 189, 248, 0.44, in: colorSpace),
            rgba(99, 102, 241, 0.22, in: colorSpace),
            rgba(99, 102, 241, 0.0, in: colorSpace),
        ] as CFArray,
        locations: [0.0, 0.52, 1.0]
    )!
    ctx.drawRadialGradient(
        innerGlow,
        startCenter: CGPoint(x: 512, y: 526),
        startRadius: 0,
        endCenter: CGPoint(x: 512, y: 526),
        endRadius: 215,
        options: []
    )

    ctx.saveGState()
    ctx.clip(to: CGRect(x: 0, y: 0, width: 512, height: 1024))
    let facetGradient = CGGradient(
        colorsSpace: colorSpace,
        colors: [
            rgba(255, 255, 255, 0.095, in: colorSpace),
            rgba(255, 255, 255, 0.015, in: colorSpace),
        ] as CFArray,
        locations: [0.0, 1.0]
    )!
    ctx.drawLinearGradient(
        facetGradient,
        start: CGPoint(x: 340, y: 745),
        end: CGPoint(x: 512, y: 285),
        options: []
    )
    ctx.restoreGState()

    let dialCenter = CGPoint(x: 512, y: 520)

    if pixelSize >= 32 {
        let ringRadius: CGFloat = 136
        let ringRect = CGRect(
            x: dialCenter.x - ringRadius,
            y: dialCenter.y - ringRadius,
            width: ringRadius * 2,
            height: ringRadius * 2
        )

        ctx.saveGState()
        ctx.addEllipse(in: ringRect)
        ctx.setLineWidth(6.5)
        ctx.replacePathWithStrokedPath()
        ctx.clip()
        let ringGradient = CGGradient(
            colorsSpace: colorSpace,
            colors: [
                rgba(186, 230, 253, 0.58, in: colorSpace),
                rgba(129, 140, 248, 0.28, in: colorSpace),
                rgba(56, 189, 248, 0.48, in: colorSpace),
            ] as CFArray,
            locations: [0.0, 0.5, 1.0]
        )!
        ctx.drawLinearGradient(
            ringGradient,
            start: CGPoint(x: 512, y: dialCenter.y + ringRadius),
            end: CGPoint(x: 512, y: dialCenter.y - ringRadius),
            options: []
        )
        ctx.restoreGState()

        if pixelSize >= 64 {
            ctx.saveGState()
            ctx.setLineCap(.round)
            for idx in 0..<12 {
                let rad = CGFloat(idx) * (.pi * 2.0 / 12.0)
                let isMajor = idx % 3 == 0
                let innerR: CGFloat = 146
                let outerR: CGFloat = isMajor ? 160 : 154
                ctx.setStrokeColor(rgba(186, 230, 253, isMajor ? 0.52 : 0.26, in: colorSpace))
                ctx.setLineWidth(isMajor ? 5.0 : 3.5)
                ctx.move(to: CGPoint(x: dialCenter.x + cos(rad) * innerR, y: dialCenter.y + sin(rad) * innerR))
                ctx.addLine(to: CGPoint(x: dialCenter.x + cos(rad) * outerR, y: dialCenter.y + sin(rad) * outerR))
                ctx.strokePath()
            }
            ctx.restoreGState()
        }
    }

    let keyholePath = makeKeyholePath(centerY: 526)

    ctx.saveGState()
    ctx.setShadow(
        offset: .zero,
        blur: 28 * scale,
        color: rgba(56, 189, 248, 0.72, in: colorSpace)
    )
    ctx.addPath(keyholePath)
    ctx.setFillColor(rgba(224, 242, 254, 1.0, in: colorSpace))
    ctx.fillPath()
    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(keyholePath)
    ctx.clip()
    let keyholeGradient = CGGradient(
        colorsSpace: colorSpace,
        colors: [
            rgba(255, 255, 255, 1.0, in: colorSpace),
            rgba(224, 242, 254, 1.0, in: colorSpace),
            rgba(125, 211, 252, 1.0, in: colorSpace),
            rgba(56, 189, 248, 1.0, in: colorSpace),
        ] as CFArray,
        locations: [0.0, 0.42, 0.78, 1.0]
    )!
    ctx.drawLinearGradient(
        keyholeGradient,
        start: CGPoint(x: 512, y: 626),
        end: CGPoint(x: 512, y: 428),
        options: []
    )
    ctx.restoreGState()

    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(innerShield)
    ctx.setStrokeColor(rgba(186, 230, 253, 0.42, in: colorSpace))
    ctx.setLineWidth(3.5)
    ctx.strokePath()
    ctx.restoreGState()

    ctx.restoreGState()

    guard let image = ctx.makeImage() else {
        throw NSError(
            domain: "GenerateIcon",
            code: 11,
            userInfo: [NSLocalizedDescriptionKey: "Failed to finalize icon image for size \(pixelSize)"]
        )
    }
    return image
}

func writePNG(_ image: CGImage, to url: URL) throws {
    let parent = url.deletingLastPathComponent()
    try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
    guard let destination = CGImageDestinationCreateWithURL(
        url as CFURL,
        UTType.png.identifier as CFString,
        1,
        nil
    ) else {
        throw NSError(domain: "GenerateIcon", code: 1, userInfo: [NSLocalizedDescriptionKey: "Cannot create PNG at \(url.path)"])
    }
    CGImageDestinationAddImage(destination, image, nil)
    guard CGImageDestinationFinalize(destination) else {
        throw NSError(domain: "GenerateIcon", code: 2, userInfo: [NSLocalizedDescriptionKey: "Failed to finalize PNG at \(url.path)"])
    }
}

let options = parseCLIOptions(arguments: Array(CommandLine.arguments.dropFirst()))
let fileManager = FileManager.default
let tempRoot = fileManager.temporaryDirectory
    .appendingPathComponent("secretvault-icon-\(ProcessInfo.processInfo.processIdentifier)-\(UUID().uuidString)", isDirectory: true)
let iconsetURL = tempRoot.appendingPathComponent("AppIcon.iconset", isDirectory: true)
let outputURL = URL(fileURLWithPath: options.outputPath).standardizedFileURL
let tempOutputURL = outputURL
    .deletingLastPathComponent()
    .appendingPathComponent(
        ".\(outputURL.lastPathComponent).\(ProcessInfo.processInfo.processIdentifier)-\(UUID().uuidString).icns"
    )

func cleanupTemp() {
    try? fileManager.removeItem(at: tempRoot)
    try? fileManager.removeItem(at: tempOutputURL)
}

final class LockedBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()

    func set(_ value: Data) {
        lock.lock()
        data = value
        lock.unlock()
    }

    func get() -> Data {
        lock.lock()
        defer { lock.unlock() }
        return data
    }
}

do {
    try fileManager.createDirectory(at: iconsetURL, withIntermediateDirectories: true)

    let specs: [(filename: String, pixels: Int)] = [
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

    var renderedCache: [Int: CGImage] = [:]
    for spec in specs {
        let image: CGImage
        if let cached = renderedCache[spec.pixels] {
            image = cached
        } else {
            image = try renderIconImage(pixelSize: spec.pixels)
            renderedCache[spec.pixels] = image
        }
        try writePNG(image, to: iconsetURL.appendingPathComponent(spec.filename))
    }

    if let previewPath = options.previewPNGPath {
        let previewURL = URL(fileURLWithPath: previewPath)
        let previewImage: CGImage
        if let cached = renderedCache[512] {
            previewImage = cached
        } else {
            previewImage = try renderIconImage(pixelSize: 512)
        }
        try writePNG(previewImage, to: previewURL)
    }

    try fileManager.createDirectory(at: outputURL.deletingLastPathComponent(), withIntermediateDirectories: true)

    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
    process.arguments = ["-c", "icns", iconsetURL.path, "-o", tempOutputURL.path]
    let stderrPipe = Pipe()
    process.standardError = stderrPipe
    try process.run()

    let stderrBuffer = LockedBuffer()
    let stderrDone = DispatchGroup()
    stderrDone.enter()
    DispatchQueue.global(qos: .userInitiated).async {
        defer { stderrDone.leave() }
        stderrBuffer.set(stderrPipe.fileHandleForReading.readDataToEndOfFile())
    }

    process.waitUntilExit()
    stderrDone.wait()

    guard process.terminationStatus == 0 else {
        let errText = String(decoding: stderrBuffer.get(), as: UTF8.self)
        cleanupTemp()
        fputs("error: iconutil failed (exit \(process.terminationStatus)): \(errText)\n", stderr)
        exit(1)
    }

    guard Darwin.rename(tempOutputURL.path, outputURL.path) == 0 else {
        let err = errno
        cleanupTemp()
        fputs("error: failed to replace \(outputURL.path): \(String(cString: strerror(err)))\n", stderr)
        exit(1)
    }

    cleanupTemp()
    print("Generated icon: \(outputURL.path)")
    if let previewPath = options.previewPNGPath {
        print("Generated preview: \(previewPath)")
    }
} catch {
    cleanupTemp()
    fputs("error: \(error.localizedDescription)\n", stderr)
    exit(1)
}
