// onscreen <pid> <timeout_ms>: ms until a normal-layer window of pid is on screen (-1 on timeout).
import CoreGraphics; import Foundation
let pid = Int32(CommandLine.arguments[1])!; let lim = Double(CommandLine.arguments[2])!
let t0 = Date()
while Date().timeIntervalSince(t0)*1000 < lim {
  let l = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as! [[String: Any]]
  if l.contains(where: { ($0[kCGWindowOwnerPID as String] as? Int32) == pid && ($0[kCGWindowLayer as String] as? Int) == 0 && (($0[kCGWindowBounds as String] as? [String: Any])?["Height"] as? Double ?? 0) > 100 }) {
    print(Int(Date().timeIntervalSince(t0)*1000)); exit(0) }
  usleep(2000)
}
print(-1)
