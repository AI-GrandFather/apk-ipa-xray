# apk-ipa-xray

[![CI](https://github.com/AI-GrandFather/apk-ipa-xray/actions/workflows/ci.yml/badge.svg)](https://github.com/AI-GrandFather/apk-ipa-xray/actions/workflows/ci.yml)
[![Node](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen)](https://nodejs.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-blue)](./package.json)
[![npm](https://img.shields.io/npm/v/apk-ipa-xray)](https://www.npmjs.com/package/apk-ipa-xray)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](./LICENSE)

**Zero-dependency iOS `.ipa` & Android `.apk` binary inspector, security auditor, SDK fingerprinter, and interactive HTML treemap generator.**

Drop a release build into `apk-ipa-xray` to inspect its binary headers, manifest flags, Apple Required-Reason privacy compliance, embedded third-party SDKs, hardcoded secrets/endpoints, and build-over-build regressions — without installing Java, Xcode, `aapt`, `otool`, or a single npm dependency.

![Terminal demo of apk-ipa-xray](docs/demo.svg)

Run it without cloning or installing (Node.js 20 or newer):

```bash
npx apk-ipa-xray scan MyApp.ipa
```

[What changed in the latest version](CHANGELOG.md)

## What It Parses (Natively in Node.js)

| Module | What It Actually Does |
| :--- | :--- |
| `src/zip.mjs` | Pure-Node ZIP & ZIP64 reader (EOCD, Central Directory, Local File Headers, `node:zlib` inflate) |
| `src/axml.mjs` | Binary Android XML (`AndroidManifest.xml` AXML) decoder — UTF-8 & UTF-16LE string pools, typed `Res_value` attributes, exported component & flag auditing |
| `src/macho.mjs` | Mach-O 32/64-bit & Fat/Universal (`0xCAFEBABE`) parser — CPU slices (`arm64`, `arm64e`, `x86_64`), `MH_PIE`/ASLR, `LC_LOAD_DYLIB`, `LC_ENCRYPTION_INFO_64`, `LC_RPATH`, `LC_CODE_SIGNATURE` |
| `src/plist.mjs` | XML plist & Binary plist (`bplist00`) parser + `Info.plist` ATS audit + Apple `PrivacyInfo.xcprivacy` Required-Reason API validator |
| `src/sdks.mjs` | 68-SDK mobile fingerprint database (AdMob, AppLovin, Unity, Flutter, React Native, Firebase, RevenueCat, Sentry, AppsFlyer, Stripe, etc.) |
| `src/scanner.mjs` | Secret, API key, & endpoint scanner with Shannon entropy filtering, false-positive suppression, and automatic secret redaction |
| `src/sarif.mjs` | SARIF 2.1.0 generator for GitHub Code Scanning |
| `src/report-html.mjs` | Self-contained interactive HTML report (zero CDNs, inline SVG size treemap, security gauge, searchable findings) |

## Architecture

```mermaid
flowchart LR
  A[".apk / .ipa"] --> B["src/zip.mjs<br/>Pure-Node ZIP Reader"]
  B --> C["src/axml.mjs<br/>Binary AndroidManifest"]
  B --> D["src/macho.mjs<br/>Mach-O & Fat Headers"]
  B --> E["src/plist.mjs<br/>Info.plist & PrivacyInfo"]
  B --> F["src/scanner.mjs<br/>Entropy Secret & URL Scan"]
  C & D & E & B --> G["src/sdks.mjs<br/>68+ SDK Fingerprinter"]
  C & D & E & F & G --> H["src/index.mjs<br/>Security Score & Diff Engine"]
  H --> I["CLI / JSON"]
  H --> J["src/sarif.mjs<br/>SARIF 2.1.0"]
  H --> K["src/report-html.mjs<br/>Interactive HTML Treemap"]
```

## Quick Start

```bash
git clone https://github.com/AI-GrandFather/apk-ipa-xray.git
cd apk-ipa-xray

# Scan an iOS .ipa or Android .apk
node bin/apk-ipa-xray.mjs scan app-release.apk --html report.html --sarif results.sarif

# Fail CI if any high or critical finding is present (exit code 2)
node bin/apk-ipa-xray.mjs scan MyApp.ipa --fail-on high

# Compare two builds for size bloat, new permissions, new SDKs, and new secrets
node bin/apk-ipa-xray.mjs diff app-v1.0.apk app-v1.1.apk
```

## Sample CLI Output

```text
=== apk-ipa-xray :: DemoApp.ipa (IOS) ===
App:      DemoApp (org.example.demoapp) v1.4.2 (142)
OS:       min iOS 15.0 | target iOS SDK 18.0
Size:     6.4 KB archive (23.7 KB uncompressed, 6 files)
Score:    80/100 (Grade B) — 0 critical, 1 high, 1 medium, 0 low
Mach-O:   arm64 | PIE: yes | CodeSig: yes
SDKs (6): Google AdMob (GMA), Firebase Analytics, Sentry, RevenueCat, Lottie Animations

Findings (3):
  [HIGH    ] IOS_ATS_ARBITRARY_LOADS: App Transport Security disabled (NSAllowsArbitraryLoads=true) (Payload/DemoApp.app/Info.plist)
  [MEDIUM  ] SECRET_GOOGLE_API_KEY: Google / Firebase API Key (Payload/DemoApp.app/GoogleService-Info.plist)
  [INFO    ] IOS_UNENCRYPTED_BINARY: Mach-O slice (arm64) has cryptid=0 (unencrypted) (Payload/DemoApp.app/DemoApp)
```

## GitHub Actions (Code Scanning with SARIF)

```yaml
- name: Audit mobile release bundle
  run: |
    node bin/apk-ipa-xray.mjs scan build/app-release.apk \
      --sarif apk-xray.sarif \
      --html apk-xray-report.html \
      --fail-on critical

- name: Upload SARIF to GitHub Security
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: apk-xray.sarif
```

## Programmatic API

```js
import { inspectBundle, diffBundles } from "apk-ipa-xray";
import { toSarif } from "apk-ipa-xray/sarif";
import { generateHtmlReport } from "apk-ipa-xray/html";

const report = inspectBundle("./app-release.apk");
console.log(report.security.score, report.sdks.map((s) => s.name));
```

## Running Tests

```bash
npm test
```

The test suite programmatically synthesizes real binary AXML manifests (UTF-8 & UTF-16LE), 64-bit & Fat Mach-O binaries, XML & `bplist00` plists, and full `.apk`/`.ipa` archives to verify every parser, CLI flag, SARIF output, and inline HTML script syntax.

## Author

Built by [Mian Muhammad Athar](https://atharbuilds.com) ([@AI-GrandFather](https://github.com/AI-GrandFather)).

## License

MIT — see [LICENSE](./LICENSE).
