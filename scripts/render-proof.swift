#!/usr/bin/env swift

import CoreGraphics
import CoreText
import Foundation
import ImageIO
import UniformTypeIdentifiers

struct CLIOptions {
    let title: String
    let status: String
    let outputPath: String
}

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("render-proof: \(message)\n".utf8))
    exit(2)
}

func parseArguments(_ args: [String]) -> CLIOptions {
    var title: String?
    var status: String?
    var outputPath: String?

    var index = 1
    while index < args.count {
        let flag = args[index]
        guard index + 1 < args.count else {
            fail("missing value for \(flag)")
        }
        let value = args[index + 1]
        switch flag {
        case "--title":
            title = value
        case "--status":
            status = value.uppercased()
        case "--out":
            outputPath = value
        default:
            fail("unknown argument: \(flag)")
        }
        index += 2
    }

    guard let title, !title.isEmpty else {
        fail("usage: render-proof.swift --title <title> --status <PASS|FAIL> --out <png-path>")
    }
    guard let status, status == "PASS" || status == "FAIL" else {
        fail("--status must be PASS or FAIL")
    }
    guard let outputPath, !outputPath.isEmpty else {
        fail("--out path is required")
    }

    return CLIOptions(title: title, status: status, outputPath: outputPath)
}

func wrapLines(_ raw: String, maxColumns: Int, maxLines: Int) -> [String] {
    let normalized = raw
        .replacingOccurrences(of: "\r\n", with: "\n")
        .replacingOccurrences(of: "\r", with: "\n")
        .replacingOccurrences(of: "\t", with: "    ")
    let sourceLines = normalized.isEmpty ? ["(no output)"] : normalized.components(separatedBy: "\n")

    var wrapped: [String] = []
    for line in sourceLines {
        if line.isEmpty {
            wrapped.append("")
            continue
        }
        var current = line[...]
        while current.count > maxColumns {
            let splitIndex = current.index(current.startIndex, offsetBy: maxColumns)
            wrapped.append(String(current[..<splitIndex]))
            current = current[splitIndex...]
        }
        wrapped.append(String(current))
    }

    while wrapped.count > 1 && wrapped.last?.isEmpty == true {
        wrapped.removeLast()
    }

    if wrapped.count > maxLines {
        let headCount = maxLines - 12
        let tailCount = 10
        let omitted = wrapped.count - headCount - tailCount
        return Array(wrapped.prefix(headCount))
            + ["... (\(omitted) lines omitted) ..."]
            + Array(wrapped.suffix(tailCount))
    }
    return wrapped
}

func makeColor(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1.0) -> CGColor {
    CGColor(
        colorSpace: CGColorSpaceCreateDeviceRGB(),
        components: [r / 255.0, g / 255.0, b / 255.0, a]
    )!
}

func drawRoundedRect(
    in context: CGContext,
    rect: CGRect,
    radius: CGFloat,
    fill: CGColor,
    stroke: CGColor? = nil,
    lineWidth: CGFloat = 1.0
) {
    let path = CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)
    context.saveGState()
    context.addPath(path)
    context.setFillColor(fill)
    context.fillPath()
    if let stroke {
        context.addPath(path)
        context.setStrokeColor(stroke)
        context.setLineWidth(lineWidth)
        context.strokePath()
    }
    context.restoreGState()
}

func drawText(
    _ text: String,
    at point: CGPoint,
    font: CTFont,
    color: CGColor,
    in context: CGContext
) {
    let attributes: [NSAttributedString.Key: Any] = [
        NSAttributedString.Key(kCTFontAttributeName as String): font,
        NSAttributedString.Key(kCTForegroundColorAttributeName as String): color,
    ]
    let attributed = NSAttributedString(string: text, attributes: attributes)
    let line = CTLineCreateWithAttributedString(attributed)
    context.textPosition = point
    CTLineDraw(line, context)
}

func measureTextWidth(_ text: String, font: CTFont) -> CGFloat {
    let attributes: [NSAttributedString.Key: Any] = [
        NSAttributedString.Key(kCTFontAttributeName as String): font,
    ]
    let line = CTLineCreateWithAttributedString(NSAttributedString(string: text, attributes: attributes))
    return CGFloat(CTLineGetTypographicBounds(line, nil, nil, nil))
}

func isFailureLine(_ text: String) -> Bool {
    let upper = text.uppercased()
    if upper.contains("FAIL:") || upper.contains("[FAIL]") || upper.contains("ERROR:") {
        return true
    }
    return upper.split { !($0.isLetter || $0.isNumber || $0 == "_") }.contains("FAILED")
}

func lineColor(for text: String) -> CGColor {
    let upper = text.uppercased()
    if isFailureLine(text) {
        return makeColor(252, 165, 165)
    }
    if upper.contains("PASS") || text.hasPrefix("Test Case") && text.contains("passed") {
        return makeColor(134, 239, 172)
    }
    if text.hasPrefix("---") || text.hasPrefix("===") || text.hasPrefix("...") {
        return makeColor(148, 163, 184)
    }
    return makeColor(230, 237, 243)
}

let options = parseArguments(CommandLine.arguments)
let stdinData = FileHandle.standardInput.readDataToEndOfFile()
let stdinText = String(data: stdinData, encoding: .utf8) ?? "(non-UTF-8 output)"
let lines = wrapLines(stdinText, maxColumns: 108, maxLines: 75)

let width: Int = 1400
let outerPadding: CGFloat = 32
let headerHeight: CGFloat = 88
let sectionGap: CGFloat = 20
let bodyTopPadding: CGFloat = 24
let bodyBottomPadding: CGFloat = 24
let lineHeight: CGFloat = 24
let bodyHeight = max(CGFloat(lines.count) * lineHeight + bodyTopPadding + bodyBottomPadding, 220)
let height = Int(ceil(outerPadding * 2 + headerHeight + sectionGap + bodyHeight))

let colorSpace = CGColorSpaceCreateDeviceRGB()
guard let context = CGContext(
    data: nil,
    width: width,
    height: height,
    bitsPerComponent: 8,
    bytesPerRow: width * 4,
    space: colorSpace,
    bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
) else {
    fail("failed to allocate CGContext")
}

context.setShouldAntialias(true)
context.setAllowsFontSmoothing(true)
context.textMatrix = .identity

let canvasRect = CGRect(x: 0, y: 0, width: width, height: height)
context.setFillColor(makeColor(15, 17, 23))
context.fill(canvasRect)

let headerRect = CGRect(
    x: outerPadding,
    y: CGFloat(height) - outerPadding - headerHeight,
    width: CGFloat(width) - outerPadding * 2,
    height: headerHeight
)
drawRoundedRect(
    in: context,
    rect: headerRect,
    radius: 12,
    fill: makeColor(23, 27, 38),
    stroke: makeColor(42, 49, 66),
    lineWidth: 1.5
)

let titleFont = CTFontCreateWithName("Menlo-Bold" as CFString, 22, nil)
let subtitleFont = CTFontCreateWithName("Menlo-Regular" as CFString, 13, nil)
let badgeFont = CTFontCreateWithName("Menlo-Bold" as CFString, 16, nil)
let bodyFont = CTFontCreateWithName("Menlo-Regular" as CFString, 16, nil)

func truncateToWidth(_ text: String, maxWidth: CGFloat, font: CTFont) -> String {
    if measureTextWidth(text, font: font) <= maxWidth {
        return text
    }
    var trimmed = text
    while trimmed.count > 1 && measureTextWidth(trimmed + "...", font: font) > maxWidth {
        trimmed.removeLast()
    }
    return trimmed + "..."
}

let isPass = options.status == "PASS"
let badgeFill = isPass ? makeColor(22, 101, 52) : makeColor(153, 27, 27)
let badgeStroke = isPass ? makeColor(34, 197, 94) : makeColor(239, 68, 68)
let badgeTextColor = isPass ? makeColor(220, 252, 231) : makeColor(254, 226, 226)
let badgeTextWidth = measureTextWidth(options.status, font: badgeFont)
let badgeWidth = max(badgeTextWidth + 36, 92)
let badgeHeight: CGFloat = 38
let badgeRect = CGRect(
    x: headerRect.maxX - 24 - badgeWidth,
    y: headerRect.midY - badgeHeight / 2,
    width: badgeWidth,
    height: badgeHeight
)

let maxTitleWidth = headerRect.width - badgeWidth - 68
drawText(
    truncateToWidth(options.title, maxWidth: maxTitleWidth, font: titleFont),
    at: CGPoint(x: headerRect.minX + 24, y: headerRect.maxY - 38),
    font: titleFont,
    color: makeColor(240, 244, 248),
    in: context
)

let formatter = ISO8601DateFormatter()
formatter.formatOptions = [.withInternetDateTime]
let subtitle = "osx-secret-vault-mcp verification proof | \(formatter.string(from: Date()))"
drawText(
    subtitle,
    at: CGPoint(x: headerRect.minX + 24, y: headerRect.minY + 18),
    font: subtitleFont,
    color: makeColor(139, 148, 158),
    in: context
)

drawRoundedRect(
    in: context,
    rect: badgeRect,
    radius: 8,
    fill: badgeFill,
    stroke: badgeStroke,
    lineWidth: 1.5
)
drawText(
    options.status,
    at: CGPoint(
        x: badgeRect.midX - badgeTextWidth / 2,
        y: badgeRect.midY - 6
    ),
    font: badgeFont,
    color: badgeTextColor,
    in: context
)

let bodyRect = CGRect(
    x: outerPadding,
    y: outerPadding,
    width: CGFloat(width) - outerPadding * 2,
    height: bodyHeight
)
drawRoundedRect(
    in: context,
    rect: bodyRect,
    radius: 12,
    fill: makeColor(11, 14, 20),
    stroke: makeColor(35, 42, 59),
    lineWidth: 1.5
)

var baselineY = bodyRect.maxY - bodyTopPadding - 16
for line in lines {
    if !line.isEmpty {
        drawText(
            line,
            at: CGPoint(x: bodyRect.minX + 24, y: baselineY),
            font: bodyFont,
            color: lineColor(for: line),
            in: context
        )
    }
    baselineY -= lineHeight
}

guard let image = context.makeImage() else {
    fail("failed to render CGImage")
}

let outputURL = URL(fileURLWithPath: options.outputPath)
let parentDir = outputURL.deletingLastPathComponent()
do {
    try FileManager.default.createDirectory(at: parentDir, withIntermediateDirectories: true)
} catch {
    fail("failed to create parent directory: \(error)")
}

guard let destination = CGImageDestinationCreateWithURL(
    outputURL as CFURL,
    UTType.png.identifier as CFString,
    1,
    nil
) else {
    fail("failed to create PNG image destination at \(options.outputPath)")
}

CGImageDestinationAddImage(destination, image, nil)
guard CGImageDestinationFinalize(destination) else {
    fail("failed to write PNG file at \(options.outputPath)")
}
