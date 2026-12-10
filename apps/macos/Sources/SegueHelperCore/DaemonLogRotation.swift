import Darwin

/// launchd opens a daemon's `StandardOutPath` / `StandardErrorPath`
/// (`/Library/Logs/Segue/*.log`) for append and never trims them. Each
/// daemon calls this first thing at start: a stream that is a regular file
/// of at least `rotateBytes` moves to `<path>.1`, replacing the previous
/// backup, and the stream reopens on a fresh file at the same path and
/// mode. A `KeepAlive` daemon that crash-loops restarts often, so that is
/// where an unbounded log comes from; one stream then costs at most about
/// `rotateBytes * 2` plus what one run writes. A terminal, pipe, or a file
/// below the cap is left alone, and any failure keeps the old stream.
public enum DaemonLogRotation {
    public static func rotateStandardStreams(
        _ fds: [Int32] = [STDOUT_FILENO, STDERR_FILENO],
        rotateBytes: Int = 1 << 20
    ) {
        // Files already rotated, by their old identity, so two streams on
        // one file rotate it once and both move to the fresh file.
        var reopened: [(dev: dev_t, ino: ino_t, fd: Int32)] = []
        for fd in fds {
            var info = stat()
            guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG else { continue }
            if let done = reopened.first(where: { $0.dev == info.st_dev && $0.ino == info.st_ino }) {
                _ = dup2(done.fd, fd)
                continue
            }
            guard info.st_size >= off_t(rotateBytes) else { continue }
            var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN))
            guard fcntl(fd, F_GETPATH, &buffer) == 0 else { continue }
            let path = String(cString: buffer)
            guard rename(path, path + ".1") == 0 else { continue }
            let fresh = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, info.st_mode & 0o777)
            guard fresh >= 0 else { continue }
            // `open` applies the umask; the new file keeps the old mode so
            // the app can still read it for diagnostics.
            _ = fchmod(fresh, info.st_mode & 0o777)
            if dup2(fresh, fd) >= 0 {
                reopened.append((info.st_dev, info.st_ino, fd))
            }
            close(fresh)
        }
    }
}
