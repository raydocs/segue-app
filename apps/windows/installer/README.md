# Segue Windows installer and signing (lane W4)

Builds `SegueSetup-<version>-<build>.exe`, a per-machine NSIS setup executable
that prompts for UAC once, ships WireGuard's signed `wintun.dll` 0.14.1, and
runs `segue-update.exe apply` to place versioned folders and register services.
Design: `docs/design/windows.md` §4 and §5.

## Installed layout

| Path | Owner | Contents |
| --- | --- | --- |
| `%ProgramFiles%\Segue\bin\<build>\` | `segue-update` | `SegueService.exe`, `SegueRelease.exe`, `segue-update.exe`, `segue-kernel.exe`, `wintun.dll` (0.14.1), `ai-lock.txt`, `cloud.json` |
| `%ProgramFiles%\Segue\app\<build>\` | `segue-update` | `Segue.exe`, `cloud.json` |
| `%ProgramFiles%\Segue\uninstall.exe` | `SegueSetup` | Pre-signed NSIS uninstaller invoking `segue-update.exe uninstall` |
| `%ProgramData%\Segue\current` | `segue-update` | Active `<build>`, swapped via write-temp + `MoveFileExW(MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH)` |
| `%ProgramData%\Segue\boot\segue-update.exe` | `segue-update` | Known-good committed updater invoked at boot by `\Segue\BootRepair` |
| `%ProgramData%\Segue\update\result.json` | `segue-update` | Written before and after every update step; never read by `SegueService` IPC (rule 8) |
| `%ProgramData%\Segue\*.last-failure.json` | services, `segue-update` | Closed stage/reason records with `Users` read-only DACL (rule 5) |
| `%ProgramData%\Microsoft\Windows\Start Menu\Programs\Segue.lnk` | `segue-update` | Targets `%ProgramFiles%\Segue\app\<current>\Segue.exe` |

Old `<build>` folders stay until the next committed update so a running binary
is never overwritten or deleted underneath itself. Reinstalling the active
healthy build is a no-op; reinstalling over a damaged or stopped install
repairs it. If a new build fails to answer `status_read` with the new build and
an AI layer matching `ai-lock.intent` within 60 s, `segue-update` rolls
`current`, both SCM `ImagePath`s, and `Segue.lnk` back to the previous build.

## Packaging with the dev test certificate

On an elevated Windows machine with NSIS (`makensis`), Rust, and a built
`segue-kernel.exe`, in a PowerShell prompt at the repository root. Call the
scripts with `&`, not `pwsh <script>` or `powershell -File`: a new process
gets `(Get-Content ...)` as separate arguments, `sign-dev.ps1` refuses them,
and nothing is signed.

```powershell
cargo build --release --locked -p segue-service
cargo build --release --locked --manifest-path apps/windows/ui/src-tauri/Cargo.toml

python apps/windows/installer/package.py stage `
  --stage-dir target/win-stage `
  --build 1 `
  --version 0.1.0 `
  --service-bin-dir target/release `
  --app-exe apps/windows/ui/src-tauri/target/release/Segue.exe `
  --kernel-exe C:\path\to\segue-kernel.exe `
  --cloud-json C:\path\to\cloud.json

& apps/windows/installer/sign-dev.ps1 `
  -Files (Get-Content target/win-stage/sign-inner.txt) `
  -PfxPath target/win-stage/dev-test.pfx `
  -TrustMachine

python apps/windows/installer/package.py pack `
  --stage-dir target/win-stage `
  --build 1 `
  --version 0.1.0 `
  --allow-dev `
  --out target/win-dist/SegueSetup-0.1.0-1.exe

& apps/windows/installer/sign-dev.ps1 `
  -Files target/win-dist/SegueSetup-0.1.0-1.exe `
  -PfxPath target/win-stage/dev-test.pfx

& apps/windows/installer/verify-signatures.ps1 `
  -StageDir target/win-stage `
  -SetupExe target/win-dist/SegueSetup-0.1.0-1.exe
```

## Switching CI to Azure Artifact Signing

`.github/workflows/ci.yml` (`windows-installer` job) defaults to `sign-dev.ps1`
until the Azure Artifact Signing account and identity validation are active. To
enable production signing, configure these repository variables and OIDC
federation on GitHub:

- `WINDOWS_ARTIFACT_SIGNING_ENABLED`: `true`
- `WINDOWS_CLOUD_JSON`: contents of `cloud.json` produced by `services/cloud/deploy/production/deploy.sh cloud-json` (the same `api_urls` and public keys passed to `package-macos.sh --cloud-json`)
- `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`
- `AZURE_SIGNING_ENDPOINT` (for example `https://eus.codesigning.azure.net/`)
- `AZURE_SIGNING_ACCOUNT`
- `AZURE_SIGNING_CERT_PROFILE`

## Releasing a beta

`.github/workflows/release-windows.yml` does every step below in one run:
`gh workflow run release-windows.yml --ref feat/segue-windows -f version=0.1.0 -f build=7 -f dry_run=false`.
It builds `segue-kernel` and takes `ai-lock.txt` from `raydocs/segue-core`,
signs with Azure Artifact Signing, attaches `SegueSetup` to a GitHub
prerelease, and publishes it to the feed. It needs the `AZURE_*` variables
above and an Azure federated credential for the `windows-release` environment,
not `WINDOWS_ARTIFACT_SIGNING_ENABLED`. The default `dry_run=true` signs with
the dev certificate and rehearses the publish locally. The full credential
checklist is `services/cloud/deploy/production/RELEASE.md` on `main`.

## Publishing to the Windows release feed

After outer signing, generate `release.json` and publish to
`GET /api/v1/release/windows` without touching the macOS feed:

```sh
python3 apps/windows/installer/package.py manifest \
  --setup-exe target/win-dist/SegueSetup-0.1.0-1.exe \
  --build 1 \
  --minimum-build 1 \
  --version 0.1.0 \
  --url https://downloads.example.test/SegueSetup-0.1.0-1.exe \
  --out target/win-dist/release.json

cd services/cloud
pnpm ops publish-release --platform windows --url https://cloud.example.test --file ../../target/win-dist/release.json
```
