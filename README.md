# surfaceproof

> Proves which of an Android app's exported components, deep links and WebView bridges are exploitable by firing real intents at a device.

Most Android scanners list what *might* be exposed — "exported activity", "possible deep link", "WebView uses addJavascriptInterface" — and leave a human to work out whether any of it can actually be reached and abused. surfaceproof takes the next step: it parses the APK's attack surface, fires real intents, content queries and deep links at a device or emulator, watches what happens, and reports a finding only when it can show the effect. Every verdict carries its proof, and a correctly guarded component is reported as such instead of being flagged.

## At a glance

| | |
|---|---|
| Kind | Original |
| Status | Active |
| Language | Python |
| Requires | Python 3.10+ and `adb` (Android platform-tools) |
| Scope | Authorized testing only |
| Skill area | Exploitation |
| License | MIT |

## Why

Exported components, deep links and WebView bridges are where an Android app meets everything else on the phone, and they are OWASP MASVS-PLATFORM territory — the MASTG has dedicated tests for [deep links](https://mas.owasp.org/MASTG-TEST-0028/), [content provider access](https://mas.owasp.org/MASTG-TEST-0251/) and [WebViews](https://mas.owasp.org/MASTG-KNOW-0018/). The usual tools stop at listing them: MobSF and apkleaks read the manifest and the code and print what *could* be exposed, which leaves a tester to confirm by hand whether a given component is actually reachable and whether reaching it does anything. That confirmation step — craft the intent, fire it, see if a protected screen opened or a file came back — is the slow, error-prone part, and a status code or a launched activity on its own does not prove impact. surfaceproof is for an app-security tester who wants that step done and evidenced: it is the Android counterpart of [authzcheck](https://github.com/thecyberfarhan/authzcheck), which does the same confirm-don't-guess job for web and API access control.

## What this shows

Written for someone deciding whether to interview me. Each point is backed by something in this repo:

- **I read the binary formats myself, not through a wrapper.** The manifest reader decodes Android's binary XML (both the UTF-8 and UTF-16 string-pool layouts), and the DEX reader parses the string, type and method tables to reconstruct API references like `Landroid/webkit/WebView;->addJavascriptInterface`. No aapt, no apktool, no third-party library. See [`surfaceproof/axml.py`](surfaceproof/axml.py) and [`surfaceproof/dex.py`](surfaceproof/dex.py).
- **It confirms, it does not guess.** A component being reachable is a lead, not a bug. A finding is CONFIRMED only with proof in hand — attacker input reflected in the app's own log, data returned from a provider that should have refused, a traversal path that read a file — and a reachable-but-unproven probe is SUSPECTED, a working guard NOT_EXPLOITABLE, a probe that never ran NOT_TESTED. See [`surfaceproof/confirm.py`](surfaceproof/confirm.py).
- **It is tested for its false-positive rate.** A deliberately vulnerable app ships in [`testbed/`](testbed/) as a real binary APK built with no Android SDK, with a correctly guarded sibling next to every broken component. The suite asserts the broken ones are CONFIRMED *with evidence* and the guarded ones stay NOT_EXPLOITABLE, so the test measures false positives, not just that the tool runs. See [`tests/test_falsepositive.py`](tests/test_falsepositive.py).
- **It drops into a pipeline.** Console, JSON, a Markdown pentest appendix and SARIF 2.1.0, plus a configurable exit code and a coverage receipt that lists every component and whether it was probed, so a thin run can never read as a clean bill of health. See [`surfaceproof/report.py`](surfaceproof/report.py).

## Requirements

- Python 3.10 or newer
- No third-party Python packages; the standard library only
- `adb` (Android platform-tools) on your PATH, and a device or emulator you are authorized to test, for the confirm step. Without one, `--static` still parses the surface
- Tested on Linux; the code is OS-independent

## Install

### Arch Linux, Kali Linux, Parrot OS, macOS

```bash
pipx install git+https://github.com/thecyberfarhan/surfaceproof
surfaceproof --version
```

Or from a clone:

```bash
git clone https://github.com/thecyberfarhan/surfaceproof
cd surfaceproof
pip install .
surfaceproof --version
```

No third-party dependencies; the Python standard library is all it needs.

## Usage

### Confirm against a connected device

Point it at an APK with one device/emulator attached (it is picked automatically):

```bash
surfaceproof app.apk
```

Read-only by default: it launches exported activities, opens deep links and reads content providers, but does not broadcast or write.

### Pick a device, and test the write-paths too

```bash
surfaceproof --serial emulator-5554 --include-writes app.apk
```

`--include-writes` also fires broadcasts and provider inserts, which can change device state — use a disposable test device.

### Static only (no device)

```bash
surfaceproof --static app.apk
```

Parses the surface and reports what is exposed; nothing is CONFIRMED because nothing was fired.

### Feed a pipeline

```bash
surfaceproof --serial emulator-5554 --sarif surface.sarif --json surface.json app.apk
```

### Try it against the bundled testbed

No device needed — a recorded session is replayed:

```bash
python3 -m testbed.build_apk vulnerable.apk
surfaceproof --replay examples/testbed-session.json --include-writes vulnerable.apk
```

## Options

| Flag | What it does | Default |
|---|---|---|
| `--serial ID` | adb serial of the device/emulator to probe | the single attached device |
| `--static` | do not touch a device: static analysis only (nothing can be CONFIRMED) | off |
| `--replay FILE` | replay a recorded session instead of a live device | — |
| `--include-writes` | also fire broadcasts and provider inserts (they change device state) | off |
| `--adb PATH` | path to the adb binary | `adb` |
| `--timeout SECONDS` | per-probe timeout | 20 |
| `--list-devices` | list attached devices and exit | — |
| `--json FILE` | write findings + coverage as JSON | — |
| `--md FILE` | write a Markdown report (pentest appendix) | — |
| `--sarif FILE` | write SARIF 2.1.0 (CI code scanning) | — |
| `--fail-on LEVEL` | exit 1 at `confirmed`, `suspected`, or never (`none`). Exit 2 = nothing testable | confirmed |
| `--no-color` | disable coloured output | off |

## Example output

Against the bundled testbed (trimmed):

```
surfaceproof - Android exposed-surface exploit confirmer
  package com.example.vault (targetSdk 33), testbed (simulated device) (replayed)
  15 candidates probed: 9 confirmed, 0 suspected, 6 not exploitable

  [CONFIRMED] content provider: .VaultFilesProvider
         content provider com.example.vault.files exported grantUriPermissions=true
         probe content read --uri content://com.example.vault.files/..%2f..%2f..%2fdatabases%2fsecret.db
         leaked SECRET_TOKEN=cafebabe (databases/secret.db)
  [CONFIRMED] deep link: .DeepLinkActivity
         deep link vault://open handled by com.example.vault.DeepLinkActivity
         probe am start -a VIEW -d vault://open/go?next=https://evil.example/steal
         attacker input honoured evil.example/steal, evil.example, next
         in app log I/vault  : REDIRECT opening vault://open/go?next=https://evil.example/steal
  [CONFIRMED] WebView bridge: .WebActivity
         a WebView enables JavaScript and registers a native bridge via addJavascriptInterface
         with @JavascriptInterface methods; file URLs may reach any origin
         probe am start -a VIEW -d vault://web/open?url=https://evil.example/steal
         bridge reached readFile, evil.example, SECRET

  Coverage
    components           : 14 (12 exported, 2 internal, not probed)
    exported activity    : 5 probed
    deep link            : 3 probed
    content provider     : 2 probed
    exported receiver    : 2 probed
    exported service     : 2 probed
    WebView bridge       : 1 probed
```

The guarded siblings in the same testbed (`GuardedTransferActivity` behind a signature permission, the `AppLinkActivity` that validates its redirect, `SafeFilesProvider`, `GuardedReceiver`, `GuardedSyncService`) are all reported NOT_EXPLOITABLE, not flagged.

## What it checks

| Surface | How it is parsed | How it is confirmed |
|---|---|---|
| Exported activities | manifest: `exported`, implicit export via intent filter, Android-12 rule | `am start` with hostile extras; CONFIRMED when the app acts on them |
| Exported services | manifest | `am startservice` with hostile extras |
| Exported receivers | manifest | `am broadcast` (write-gated) |
| Content providers | manifest: `authorities`, `grantUriPermissions`, read/write permission, path-permission | `content read`/`query`, including a path-traversal URI; CONFIRMED when data comes back |
| Deep links / app links | manifest: `VIEW`+`BROWSABLE` filters, scheme/host/path, `autoVerify` | `am start -a VIEW -d` with a hostile parameter; CONFIRMED when it is honoured, NOT_EXPLOITABLE when refused |
| WebView JS bridges | DEX: `addJavascriptInterface`, `setJavaScriptEnabled`, `setAllowUniversalAccessFromFileURLs`, `@JavascriptInterface` | drive the hosting deep link; CONFIRMED when the bridge is reached |

Guard strength is read, not assumed: a signature/internal permission is treated as a real barrier, a normal/dangerous one as little barrier (any app can request it).

## How it works

1. Open the APK (a ZIP), parse the binary `AndroidManifest.xml` and merge the `classes*.dex` tables.
2. Build the surface model: which components are exported (explicitly, or implicitly through an intent filter), what intent filters and deep links point at them, what permission guards each one and how strong it is.
3. Enumerate candidates — one per externally reachable thing — each with the exact probe to fire. A signature-guarded or non-exported component is marked reachable-behind-a-guard, and still probed so a working guard is proven, not assumed.
4. Fire each probe through adb, injecting attacker-controlled sentinels (an inflated amount, a wipe command, a traversal path, an `evil.example` redirect). Observe the result: a denial, a launched screen, rows or bytes returned, and the app's own log after a marker.
5. Decide the verdict from the evidence: CONFIRMED when a sentinel is honoured or data leaks, NOT_EXPLOITABLE when the guard refuses (even if the app logs that it refused), SUSPECTED when reachable but unproven, NOT_TESTED when nothing ran. Write it all to the console, JSON, Markdown and SARIF, ending with a coverage receipt.

## Comparison

| | surfaceproof | drozer | MobSF | apkleaks |
|---|---|---|---|---|
| Confirms by firing real intents | yes, evidence-based | yes, interactive | no (static) | no (static) |
| Needs an agent app on the device | no — stock adb only | yes — the drozer agent APK | n/a | n/a |
| CONFIRMED / SUSPECTED / NOT_EXPLOITABLE ladder | yes | no | no | no |
| Parses manifest + DEX in the same run | yes | no | yes | strings only |
| SARIF / CI output | yes | no | JSON report | no |
| False-positive tested testbed | yes | no | no | no |
| Runs offline, free, scriptable | yes | yes | yes | yes |
| Use that instead when… | — | you want an interactive on-device exploration shell | you want a broad one-shot static report | you only want secrets/endpoints from strings |

The closest tool is [drozer](https://github.com/ReversecLabs/drozer) (maintained by Reversec), which can fire intents and query providers from an on-device agent — but it is an interactive framework that leaves the verdict to you and needs its agent installed. surfaceproof is a one-shot, agentless confirmer: it drives stock `adb`, decides each case from the evidence, and emits a report a pipeline can read. [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) and [apkleaks](https://github.com/dwisiswant0/apkleaks) are static and do not confirm.

## Limitations

- `adb shell` runs as the `shell` user, which already holds some permissions a third-party app would not. surfaceproof reports what it can observe and bases CONFIRMED on returned data and reflected attacker input, never on a bare exit code; but a provider that only `shell` can read may read differently from a real malicious app. The output says which probe produced each verdict so you can judge.
- Effect inference is honest about its reach: CONFIRMED needs an observable effect (a sentinel reflected in the log, data returned). An app that is vulnerable but silent — it acts on your input without logging or returning anything — is reported SUSPECTED, for a human to drive further (e.g. with Frida).
- The WebView check is a DEX reference scan plus a deep-link drive. It shows a bridge is wired and reachable; it does not do taint analysis of the bridge method's body.
- It tests the surface the manifest declares. Components registered at runtime (a receiver from `registerReceiver`) are not in the manifest and are not seen.
- The confirm step was developed and validated against the bundled testbed through a simulated adb transport that models that app's behaviour; see [Testing](#testing). The same engine drives a real device through `adb` unchanged.

## Testing

```bash
pip install pytest && python3 -m pytest
```

61 tests. They build the vulnerable testbed as a real binary APK (no Android SDK needed), run the tool against it, and assert the result of every probe: each broken component must be CONFIRMED *with the attacker's input or the leaked data as evidence*, and the correctly guarded sibling beside it must stay NOT_EXPLOITABLE — so the false-positive rate is tested, not just that the tool runs. The confirm engine runs against a simulated adb transport ([`testbed/fake_device.py`](testbed/fake_device.py)) that models the testbed app's real behaviour, so the verdicts are deterministic; the same engine drives a physical device through `adb` with the exact commands shown in each finding's `probe` line. Other tests cover the binary AXML and DEX readers, the exported/guard logic, the write gate, and the JSON, Markdown, SARIF and coverage-receipt output. CI runs them on Python 3.10, 3.12 and 3.13.

## Responsible use

surfaceproof fires intents and reads providers on a device you point it at, against an APK you supply. Run it only against apps and devices you own or are explicitly authorized to test. `--include-writes` sends broadcasts and provider writes that change device state, so use it only on a disposable test device. It is a tool for finding your own app's exposed surface before someone else does.

## License

MIT. See [LICENSE](LICENSE).
