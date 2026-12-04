<p align="center">
<img src="assets/logo.png" width="200" alt="Android Deep Link Inquisitor">
</p>

<h1 align="center">Android Deep Link Inquisitor</h1>

<p align="center">
Map the externally reachable attack surface of an Android app -
deep links, App Links and exported components - straight from an APK.
<br><b>No apktool. No aapt. No third-party packages. Pure Python 3 standard library.</b>
</p>

<p align="center">
<img alt="python" src="https://img.shields.io/badge/python-3.8%2B-blue">
<img alt="deps" src="https://img.shields.io/badge/dependencies-none-success">
<img alt="tests" src="https://img.shields.io/badge/tests-22%20passing-success">
<img alt="license" src="https://img.shields.io/badge/license-MIT-lightgrey">
</p>

---

## What it does

Deep links are a favourite entry point for Android bugs: intent redirection,
link hijacking, WebView takeover, auth-callback theft and exposed content
providers all live here. Inquisitor reads the compiled `AndroidManifest.xml`,
reconstructs the component tree with **correct Android export semantics**,
classifies every externally reachable entry point by risk, and emits
ready-to-run `adb` proof-of-concept commands.

It reads the manifest **itself** - point it at an `.apk`, a split bundle
(`.xapk` / `.apkm` / `.apks`) or a raw manifest, and it decodes Android's binary
XML format in pure Python. No decompilation step, no toolchain to install.

## Why it is different from the old version

This is a ground-up rewrite (the original was a line-by-line regex scan of a
pre-decoded manifest). Highlights:

| | Old | Now |
|---|---|---|
| Input | pre-decoded `AndroidManifest.xml` only | `.apk` / `.xapk` / `.apkm` / `.apks` / binary or text manifest |
| Parsing | line-by-line regex (breaks on multi-line tags) | real binary-AXML decoder + proper tree |
| Export logic | "exported=true" string match | explicit **and** implicit-via-intent-filter, per Android rules |
| Deep links | flags every exported activity | distinguishes **custom scheme / unverified HTTPS / verified App Link** |
| App Links | not handled | `autoVerify` + assetlinks reasoning |
| Providers/services/receivers | ignored | exported + permission + `grantUriPermissions` analysis |
| Output | console only | console + JSON + Markdown, severity-ranked, CI exit codes |
| Deps | Go toolchain | none (stdlib Python) |

## Install

```bash
git clone https://github.com/ikpehlivan/Andro-Deep-Link-Inquisitor
cd Andro-Deep-Link-Inquisitor
# nothing to install - Python 3.8+ is the only requirement
python3 inquisitor.py --help
```

## Usage

```bash
# Analyse an app (apk / split bundle) directly
python3 inquisitor.py app.apk
python3 inquisitor.py app.xapk

# A pre-decoded or binary AndroidManifest.xml also works
python3 inquisitor.py AndroidManifest.xml

# Machine-readable reports
python3 inquisitor.py app.apk --json report.json --md report.md

# Only show HIGH and above, no color (good for logs/CI)
python3 inquisitor.py app.apk --min-severity HIGH --no-color

# Generate redirect PoCs against your own OOB host
python3 inquisitor.py app.apk --collab samples/collaborator-urls.sample.txt
```

### Try it on the bundled synthetic sample

```bash
python3 inquisitor.py samples/AndroidManifest.sample.xml
```

```
Package : com.example.deeplinkdemo
Source  : text-manifest
Components: 10 total, 9 exported & enabled

Findings: HIGH:3  MEDIUM:4  LOW:3
------------------------------------------------------------------------------
[HIGH] Browsable deep link
   component : com.example.deeplinkdemo.ui.WebDeepLinkActivity
   uri       : https://app.example.com/go
   detail    : Unverified HTTP(S) deep link - autoVerify not set, so ANY installed
               app can also register this host and intercept the link.
   poc       : adb shell am start -W -a android.intent.action.VIEW \
               -d "https://app.example.com/go" com.example.deeplinkdemo

[HIGH] Exported ContentProvider
   component : com.example.deeplinkdemo.data.ExportedProvider
   detail    : authorities=com.example.deeplinkdemo.files (no read permission
               required; grantUriPermissions=true). Probe with content:// queries.
   poc       : adb shell content query --uri content://com.example.deeplinkdemo.files/
...
```

> All packages, schemes and hosts in this repository are fictitious
> (`example.com`, RFC 2606). Nothing here targets a real application.

## How risk is assigned

| Entry point | Severity | Reasoning |
|---|---|---|
| Exported ContentProvider, no/weak permission or `grantUriPermissions` | **HIGH** | Direct data exposure, SQLi / path traversal surface |
| Unverified `http(s)` deep link (`autoVerify` not set) | **HIGH** | Any app can claim the host - link hijacking / token theft |
| Deep link whose path looks like a redirect sink | **HIGH** | Intent-redirection / open-redirect / in-app SSRF candidate |
| Exported service, no signature permission | **MEDIUM** | Reachable by any app; review handled intents |
| Custom-scheme deep link (`myapp://...`) | **MEDIUM** | Routes into WebViews / auth callbacks / internal screens |
| Verified App Link (`autoVerify=true`) | **LOW** | Safe only while `assetlinks.json` is correct - verify it |
| Component gated by a signature-level permission | **LOW** | Not reachable by third-party apps |

Export is computed the way Android does it: an explicit `android:exported`
wins; otherwise a component is treated as **implicitly exported** when it
declares an `intent-filter`, and the finding says so.

> URIs are matcher approximations built from `scheme` x `host` x `path`.
> Always confirm the actual sink in decompiled smali/Java before reporting.

## Reports

- **Console** - colored, severity-ranked summary.
- **`--json`** - full model (components + findings) for tooling/diffing.
- **`--md`** - a Markdown report you can drop into notes or a write-up.
- **Exit code** - `2` if any HIGH+, `1` if any MEDIUM, else `0` (CI-friendly).

## Testing

```bash
python3 -m unittest discover -s tests -v
```

The suite (22 tests) runs entirely on the synthetic sample plus a hand-built
binary-AXML fixture - no real APK required.

## Project layout

```
inquisitor.py                     # CLI + analysis + reporting
axml.py                           # dependency-free binary AXML decoder
samples/AndroidManifest.sample.xml
samples/collaborator-urls.sample.txt
tests/test_inquisitor.py
```

## Disclaimer

For **authorized** security testing and education only. Use it only against
apps you own or are explicitly permitted to test. The authors take no
responsibility for misuse.

## License

MIT - see [LICENSE](LICENSE).
