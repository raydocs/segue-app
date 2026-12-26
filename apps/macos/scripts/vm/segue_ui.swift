// Drives the installed Segue.app's menu-bar popover through the macOS
// Accessibility API, the way a person clicks it. Not part of the product:
// vm-app-e2e.sh compiles it with swiftc and runs it as the console user.
//
//   segue_ui open            click the status item until the popover is up
//   segue_ui close           click the status item until the popover is gone
//   segue_ui dump            one line per element: role, enabled, label
//   segue_ui texts           every static text and labelled element, one per line
//   segue_ui press <label>   press the enabled button with that label
//   segue_ui has <text>      exit 0 when some element's label contains <text>
//
// Exit codes: 0 ok, 1 not found or not trusted, 2 usage.
import AppKit
import ApplicationServices
import CoreGraphics
import Foundation

let bundleID = "com.raydocs.segue"

struct Element {
    var role: String
    var label: String
    var enabled: Bool
    var ref: AXUIElement
}

func attribute(_ element: AXUIElement, _ name: String) -> AnyObject? {
    var value: AnyObject?
    guard AXUIElementCopyAttributeValue(element, name as CFString, &value) == .success else {
        return nil
    }
    return value
}

func text(_ value: AnyObject?) -> String {
    if let string = value as? String {
        return string
    }
    if let attributed = value as? NSAttributedString {
        return attributed.string
    }
    if let number = value as? NSNumber {
        return number.stringValue
    }
    return ""
}

/// SwiftUI buttons with a custom style carry their title only as
/// AXAttributedDescription, and an `.accessibilityLabel` lands there too.
func label(of element: AXUIElement) -> String {
    for name in ["AXDescription", "AXAttributedDescription", "AXTitle", "AXValue", "AXHelp"] {
        let value = text(attribute(element, name)).trimmingCharacters(in: .whitespacesAndNewlines)
        if !value.isEmpty {
            return value
        }
    }
    return ""
}

func walk(_ element: AXUIElement, into out: inout [Element], depth: Int = 0) {
    guard depth < 40 else { return }
    let children = (attribute(element, kAXChildrenAttribute) as? [AXUIElement]) ?? []
    for child in children {
        let role = text(attribute(child, kAXRoleAttribute))
        let enabled = (attribute(child, kAXEnabledAttribute) as? Bool) ?? true
        out.append(Element(role: role, label: label(of: child), enabled: enabled, ref: child))
        walk(child, into: &out, depth: depth + 1)
    }
}

func app() -> (AXUIElement, pid_t)? {
    guard let running = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID).first else {
        return nil
    }
    return (AXUIElementCreateApplication(running.processIdentifier), running.processIdentifier)
}

/// The pointer rests on the status item after a click, so the item's tooltip
/// shows up as a window too.
func windows(_ app: AXUIElement) -> [AXUIElement] {
    ((attribute(app, kAXWindowsAttribute) as? [AXUIElement]) ?? [])
        .filter { text(attribute($0, kAXRoleAttribute)) != "AXHelpTag" }
}

func elements() -> [Element] {
    guard let (application, _) = app() else { return [] }
    var out: [Element] = []
    for window in windows(application) {
        walk(window, into: &out)
    }
    return out
}

func statusItemCenter(_ application: AXUIElement) -> CGPoint? {
    guard let bar = attribute(application, "AXExtrasMenuBar") else { return nil }
    // swiftlint:disable:next force_cast
    let barElement = bar as! AXUIElement
    let items = (attribute(barElement, kAXChildrenAttribute) as? [AXUIElement]) ?? []
    guard let item = items.first,
          let positionValue = attribute(item, kAXPositionAttribute),
          let sizeValue = attribute(item, kAXSizeAttribute)
    else { return nil }
    var position = CGPoint.zero
    var size = CGSize.zero
    // swiftlint:disable force_cast
    AXValueGetValue(positionValue as! AXValue, .cgPoint, &position)
    AXValueGetValue(sizeValue as! AXValue, .cgSize, &size)
    // swiftlint:enable force_cast
    return CGPoint(x: position.x + size.width / 2, y: position.y + size.height / 2)
}

/// AXPress on a MenuBarExtra status item does not open its window; a real
/// click does.
func click(_ point: CGPoint) {
    let source = CGEventSource(stateID: .hidSystemState)
    let kinds: [CGEventType] = [.mouseMoved, .leftMouseDown, .leftMouseUp]
    for kind in kinds {
        CGEvent(mouseEventSource: source, mouseType: kind, mouseCursorPosition: point, mouseButton: .left)?
            .post(tap: .cghidEventTap)
        usleep(80_000)
    }
}

func waitFor(_ seconds: Double, _ condition: () -> Bool) -> Bool {
    let deadline = Date().addingTimeInterval(seconds)
    repeat {
        if condition() { return true }
        usleep(200_000)
    } while Date() < deadline
    return condition()
}

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("segue_ui: \(message)\n".utf8))
    exit(1)
}

let args = Array(CommandLine.arguments.dropFirst())
guard let command = args.first else {
    FileHandle.standardError.write(Data("usage: segue_ui open|close|dump|texts|probe|press <label>|has <text>\n".utf8))
    exit(2)
}
guard AXIsProcessTrusted() else {
    fail("this process is not trusted for Accessibility")
}

switch command {
case "open":
    guard let (application, _) = app() else { fail("Segue is not running") }
    if !windows(application).isEmpty { exit(0) }
    for _ in 0..<3 {
        guard let point = statusItemCenter(application) else { fail("no status item") }
        click(point)
        if waitFor(3, { !windows(application).isEmpty && !elements().isEmpty }) { exit(0) }
    }
    fail("the popover did not open")
case "close":
    // The popover is not key, so Escape does not reach it; a second click
    // on the status item closes it, as it does for a person.
    guard let (application, _) = app() else { exit(0) }
    for _ in 0..<3 {
        if windows(application).isEmpty { exit(0) }
        guard let point = statusItemCenter(application) else { fail("no status item") }
        click(point)
        if waitFor(3, { windows(application).isEmpty }) { exit(0) }
    }
    fail("the popover did not close")
case "dump":
    for element in elements() {
        print("\(element.role)\t\(element.enabled ? "enabled" : "disabled")\t\(element.label)")
    }
case "texts":
    for element in elements() where !element.label.isEmpty {
        print(element.label)
    }
case "probe":
    // Why the popover cannot be read: is the app there, does it have a
    // status item on the screen, and has it any window?
    for running in NSRunningApplication.runningApplications(withBundleIdentifier: bundleID) {
        print("pid=\(running.processIdentifier) launched=\(running.isFinishedLaunching)")
    }
    guard let (application, _) = app() else { fail("Segue is not running") }
    print("status_item=\(statusItemCenter(application).map { "\($0)" } ?? "none")")
    for window in windows(application) {
        var out: [Element] = []
        walk(window, into: &out)
        print("window role=\(text(attribute(window, kAXRoleAttribute))) elements=\(out.count)")
    }
case "press":
    guard args.count == 2 else { exit(2) }
    let wanted = args[1]
    guard let button = elements().first(where: { ["AXButton", "AXCheckBox", "AXSwitch"].contains($0.role) && $0.label == wanted }) else {
        fail("no button labelled \(wanted)")
    }
    guard button.enabled else { fail("button \(wanted) is disabled") }
    guard AXUIElementPerformAction(button.ref, kAXPressAction as CFString) == .success else {
        fail("AXPress on \(wanted) failed")
    }
case "has":
    guard args.count == 2 else { exit(2) }
    exit(elements().contains(where: { $0.label.contains(args[1]) }) ? 0 : 1)
default:
    exit(2)
}
