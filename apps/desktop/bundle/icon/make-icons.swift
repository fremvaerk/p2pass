// Draws the p2pass mark (two rings) with CoreGraphics: the app icon and the menu bar icon.
// Usage: swift make-icons.swift <out-dir>
// Writes <out-dir>/AppIcon.icns and <out-dir>/StatusIcon.pdf. The output is committed
// (apps/desktop/bundle); make-app.sh copies it and does not run Swift.
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

guard CommandLine.arguments.count == 2 else {
    FileHandle.standardError.write(Data("usage: swift make-icons.swift <out-dir>\n".utf8))
    exit(2)
}
let out = URL(fileURLWithPath: CommandLine.arguments[1])
let accent = CGColor(srgbRed: 0x0E / 255.0, green: 0x7C / 255.0, blue: 0x66 / 255.0, alpha: 1)
let white = CGColor(srgbRed: 1, green: 1, blue: 1, alpha: 1)

/// The mark in 24-unit logo space: two rings r 4 at x 9.5 and 14.5, y 12, stroke 2.
func rings(scale s: CGFloat, origin o: CGPoint) -> CGPath {
    let p = CGMutablePath()
    for cx in [9.5, 14.5] as [CGFloat] {
        p.addEllipse(in: CGRect(x: o.x + (cx - 4) * s, y: o.y + (12 - 4) * s, width: 8 * s, height: 8 * s))
    }
    return p
}

func writePNG(_ ctx: CGContext, _ url: URL) {
    let img = ctx.makeImage()!
    let dest = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil)!
    CGImageDestinationAddImage(dest, img, nil)
    guard CGImageDestinationFinalize(dest) else { fatalError("cannot write \(url.path)") }
}

/// The app icon at `px` pixels: Apple's 1024 grid (824 body, 100 margin, radius 185).
func appIcon(px: Int) -> CGContext {
    let ctx = CGContext(data: nil, width: px, height: px, bitsPerComponent: 8, bytesPerRow: 0,
                        space: CGColorSpace(name: CGColorSpace.sRGB)!,
                        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    let k = CGFloat(px) / 1024
    let body = CGRect(x: 100 * k, y: 100 * k, width: 824 * k, height: 824 * k)
    ctx.addPath(CGPath(roundedRect: body, cornerWidth: 185 * k, cornerHeight: 185 * k, transform: nil))
    ctx.setFillColor(accent)
    ctx.fillPath()
    let s = 824 * k / 24
    ctx.addPath(rings(scale: s, origin: body.origin))
    ctx.setStrokeColor(white)
    ctx.setLineWidth(2 * s)
    ctx.strokePath()
    return ctx
}

// AppIcon.icns: the ten iconset PNGs in a temporary folder, then iconutil.
let work = FileManager.default.temporaryDirectory.appendingPathComponent("p2pass-icons-\(UUID().uuidString)")
let iconset = work.appendingPathComponent("AppIcon.iconset")
try FileManager.default.createDirectory(at: iconset, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: work) }
for base in [16, 32, 128, 256, 512] {
    writePNG(appIcon(px: base), iconset.appendingPathComponent("icon_\(base)x\(base).png"))
    writePNG(appIcon(px: base * 2), iconset.appendingPathComponent("icon_\(base)x\(base)@2x.png"))
}
let iconutil = Process()
iconutil.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
iconutil.arguments = ["-c", "icns", iconset.path, "-o", out.appendingPathComponent("AppIcon.icns").path]
try iconutil.run()
iconutil.waitUntilExit()
guard iconutil.terminationStatus == 0 else { fatalError("iconutil failed") }

/// The menu bar template: a 16 pt rounded square with the rings cut out, in an 18 pt box.
func statusPath() -> CGPath {
    let side: CGFloat = 16
    let o = CGPoint(x: 1, y: 1)
    let square = CGPath(roundedRect: CGRect(origin: o, size: CGSize(width: side, height: side)),
                        cornerWidth: side / 4, cornerHeight: side / 4, transform: nil)
    let s = side / 24
    let stroke = rings(scale: s, origin: o).copy(strokingWithWidth: 2.2 * s, lineCap: .round,
                                                  lineJoin: .round, miterLimit: 10)
    return square.subtracting(stroke)
}

var box = CGRect(x: 0, y: 0, width: 18, height: 18)
let pdf = CGContext(out.appendingPathComponent("StatusIcon.pdf") as CFURL, mediaBox: &box, nil)!
pdf.beginPDFPage(nil)
pdf.addPath(statusPath())
pdf.setFillColor(CGColor(gray: 0, alpha: 1))
pdf.fillPath()
pdf.endPDFPage()
pdf.closePDF()
