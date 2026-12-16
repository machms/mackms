// Render the Finder background at 1x and 2x using the system fonts.
// Only artwork is drawn here. Both icons and their labels belong to Finder.
import AppKit

let size = NSSize(width: 660, height: 400)
func rgb(_ hex: Int) -> NSColor {
  NSColor(srgbRed: CGFloat(hex >> 16) / 255, green: CGFloat((hex >> 8) & 255) / 255,
          blue: CGFloat(hex & 255) / 255, alpha: 1)
}

func drawBackground(scale: Int) -> NSBitmapImageRep {
  let image = NSBitmapImageRep(
    bitmapDataPlanes: nil, pixelsWide: Int(size.width) * scale,
    pixelsHigh: Int(size.height) * scale, bitsPerSample: 8, samplesPerPixel: 4,
    hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
  image.size = size
  NSGraphicsContext.saveGraphicsState()
  defer { NSGraphicsContext.restoreGraphicsState() }
  NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: image)
  let ink = rgb(0x242528), yellow = rgb(0xffdf00)
  func polygon(_ points: [(CGFloat, CGFloat)], _ color: NSColor) {
    let shape = NSBezierPath()
    for (index, pair) in points.enumerated() {
      let point = NSPoint(x: pair.0, y: size.height - pair.1)
      if index == 0 { shape.move(to: point) } else { shape.line(to: point) }
    }
    shape.close()
    color.setFill()
    shape.fill()
  }
  func text(_ string: String, left: CGFloat? = nil, centerY: CGFloat, font: NSFont) {
    let label = NSAttributedString(string: string, attributes: [.font: font, .foregroundColor: ink])
    let width = label.size().width
    label.draw(at: NSPoint(x: left ?? ((size.width - width) / 2).rounded(),
                           y: (size.height - centerY - label.size().height / 2).rounded()))
  }
  NSGradient(starting: rgb(0xf8f9fa), ending: rgb(0xe9ebee))!.draw(
    in: NSRect(origin: .zero, size: size), angle: -68)
  // Fine registration grid behind the drag targets.
  rgb(0xd3d6d9).setFill()
  for x in stride(from: 30, through: 630, by: 20) {
    for y in stride(from: 84, through: 284, by: 20) {
      NSRect(x: x, y: 400 - y, width: 1, height: 1).fill()
    }
  }
  // Three offset planes echo the app icon.
  for (y, color): (CGFloat, NSColor) in [(47, ink), (40, yellow), (33, ink)] {
    polygon([(32, y), (48, y-9), (64, y), (48, y+9)], color)
  }
  text("MacKMS", left: 74, centerY: 40, font: .systemFont(ofSize: 21, weight: .bold))
  for (x, color): (CGFloat, NSColor) in [(578, ink), (595, ink), (612, yellow)] {
    polygon([(x, 49), (x+12, 31), (x+23, 31), (x+11, 49)], color)
  }
  // A graphite edge keeps the signal yellow legible against the light canvas.
  polygon([(282,161),(346,161),(346,149),(381,172),(346,195),(346,183),(270,183)], ink)
  polygon([(282,157),(346,157),(346,145),(381,168),(346,191),(346,179),(270,179)], yellow)
  for x: CGFloat in [284, 299] {
    polygon([(x,179),(x+12,157),(x+17,157),(x+5,179)], ink)
  }
  rgb(0xc9cdd1).setFill()
  NSRect(x: 32, y: 95, width: 596, height: 1).fill()
  text("将 MacKMS 拖入「应用程序」文件夹", centerY: 326,
       font: .systemFont(ofSize: 16, weight: .medium))
  text("Drag MacKMS to Applications", centerY: 352,
       font: .systemFont(ofSize: 15, weight: .medium))
  return image
}

let output = URL(fileURLWithPath: CommandLine.arguments[1])
let reps = [1, 2].map(drawBackground)
let data = NSBitmapImageRep.representationOfImageReps(in: reps, using: .tiff, properties: [
  .compressionMethod: NSBitmapImageRep.TIFFCompression.lzw.rawValue
])!
try data.write(to: output)
