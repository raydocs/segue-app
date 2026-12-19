# Segue Lite

The personal launcher runs a separate, unmodified sing-box process in the foreground. It does not install the regular Segue service, talk to the account API, or provide a kill switch. Closing the tunnel restores ordinary connectivity. Stop with Ctrl+C before switching modes, updating or uninstalling. If the Windows launcher is forcibly terminated, stop the foreground process separately.

**Treat each package as a bearer credential.** Anyone with the file can extract the profile. Use a trusted single-user device and private transfer. Never upload a real build to CI, releases, logs or source control. To revoke access, remove its UUID on the server. Use a separate input per device for separate revocation.

## Build offline on macOS or Linux

Use Python 3.10+, `dpkg-deb` and `makensis` 3. Supply a trusted personal JSON profile outside the checkout with one auto-routing TUN, one IPv4 VLESS Vision REALITY outbound and one IPv4 HTTPS resolver. Only connection parameters are imported. The packaged settings use IPv4 DNS via the tunnel, direct LAN access, and optional direct routing by mainland China destination IP. The offline IP snapshot does not classify apps or domains.

Prepare a private cache matching the SHA-256 pins in `package.py`:

- Official sing-box 1.14.10 release archives, saved as `linux-amd64.tar.gz` and `windows-amd64.zip`.
- Official Wintun 0.14.1 zip as `wintun.zip`, and the version 3 license text from GNU as `COPYING`.
- `geoip-cn.srs` from the SagerNet rule-set revision in `NOTICE`.

Run `python3 apps/lite/package.py ubuntu "$PROFILE" "$NEW_OUTPUT_DIR" --cache "$CACHE"` from the repository root. For Windows use `windows` and a different new output directory. Extract without installing and run the matching engine's `check -D "$EXTRACTED_ENGINE_DIR" -c "$ABSOLUTE_MODE_JSON"` for both profiles. The personal packages are unsigned.

Run `python3 -B -m unittest discover -s apps/lite` for synthetic fixtures. Set `LITE_CHECK_DIR` to a directory containing the native binary and pinned rule set to also run native config checks. Only exercise elevated activation and route recovery in disposable target VMs.
