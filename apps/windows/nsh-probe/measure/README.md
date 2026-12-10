# Tray-app measurement scripts (windowsbox and macOS)

Used for the NSH probe on 2026-12-10. To measure another build, change the process name
(`SegueNsh`) and the window coordinates. The window sits at the top left; ✕ is at (333,15)
and minimize at (241,15). The tray icon is found by its colours #3b6cf5 and #8a8f98.

Windows: copy the scripts to `C:\Users\dev\lab`. Run anything that clicks or reads
the screen in dev's console session with `ui.sh <task> <script> [args]` (a `/it`
scheduled task). Results go to `nmeasure.log`, `pinyin.log`, `tray.log` and `uia.log`.

- `nlaunch.ps1 [-Flip ms]`: start, then time from launch to a visible titled window.
- `nmeasure.ps1 -Label L [-CpuSec N]`: process tree count, private bytes,
  working set, private working set and CPU over N seconds.
- `ncycle.ps1`: ✕ then 25 s then a 60 s CPU reading; 5 rounds of reopening from the tray
  (click to painted 登录 button) and closing; then minimize.
- `addzh.ps1`, then set `HKCU\Software\Microsoft\InputMethod\Settings\CHS\Default Mode=0`,
  then `pinyin.ps1 -Shift 0|1`: Microsoft Pinyin with real key events, reading
  values back through UI Automation. `pynote.ps1` is the Notepad control.
- `uia.ps1`: the UIA tree Narrator reads (type, name, value, patterns).
- `promote.ps1`, `tray.ps1 -Tag T`, `scale.ps1 -Rel 1|0`: tray icon colour samples
  across a live 125% scale change; restart Explorer between samples (#5302).

macOS: `macrun.sh <label> <binary>` gives launch-to-window time (`onscreen`),
`footprint` while shown and hidden, CPU time and `top` idle wakeups.
