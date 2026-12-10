import Darwin
import Foundation

/// Calls `onChange` when a file may have changed: created, replaced by a
/// rename, written in place, or removed. It watches the file and its
/// directory with kqueue vnode sources, so nothing runs while the file sits
/// still. A directory that does not exist yet, or goes away, is looked for
/// again every `retryInterval`. `onChange` also runs once each time the
/// directory is (re)attached, to catch up on what changed while unwatched.
/// Every callback runs on one serial queue.
final class FileChangeWatch {
    private let path: String
    private let directory: String
    private let retryInterval: TimeInterval
    private let onChange: () -> Void
    private let queue = DispatchQueue(label: "segue.file-change-watch", qos: .utility)
    private var directorySource: DispatchSourceFileSystemObject?
    private var fileSource: DispatchSourceFileSystemObject?
    private var cancelled = false

    init(path: String, retryInterval: TimeInterval = 5, onChange: @escaping () -> Void) {
        self.path = path
        directory = URL(fileURLWithPath: path).deletingLastPathComponent().path
        self.retryInterval = retryInterval
        self.onChange = onChange
    }

    func start() {
        queue.async { self.attachDirectory() }
    }

    func cancel() {
        queue.async {
            self.cancelled = true
            self.directorySource?.cancel()
            self.directorySource = nil
            self.fileSource?.cancel()
            self.fileSource = nil
        }
    }

    private func attachDirectory() {
        guard !cancelled, directorySource == nil else { return }
        guard let source = makeSource(directory, [.write, .delete, .rename, .revoke]) else {
            queue.asyncAfter(deadline: .now() + retryInterval) { self.attachDirectory() }
            return
        }
        source.setEventHandler { [unowned source] in
            guard !self.cancelled else { return }
            if !source.data.isDisjoint(with: [.delete, .rename, .revoke]) {
                source.cancel()
                self.directorySource = nil
                self.attachDirectory()
            } else {
                // An entry was added, removed or renamed: the file may be a
                // new inode now.
                self.attachFile()
            }
            self.onChange()
        }
        directorySource = source
        source.resume()
        attachFile()
        onChange()
    }

    private func attachFile() {
        fileSource?.cancel()
        fileSource = nil
        guard !cancelled,
              let source = makeSource(path, [.write, .extend, .attrib, .delete, .rename, .revoke])
        else { return }
        source.setEventHandler {
            guard !self.cancelled else { return }
            self.attachFile()
            self.onChange()
        }
        fileSource = source
        source.resume()
    }

    private func makeSource(
        _ path: String,
        _ mask: DispatchSource.FileSystemEvent
    ) -> DispatchSourceFileSystemObject? {
        let fd = path.withCString { Darwin.open($0, O_EVTONLY | O_CLOEXEC) }
        guard fd >= 0 else { return nil }
        let source = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: mask,
            queue: queue
        )
        source.setCancelHandler { _ = Darwin.close(fd) }
        return source
    }
}
