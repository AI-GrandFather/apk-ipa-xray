# Contributing to apk-ipa-xray

Contributions are welcome — especially new mobile SDK signatures, binary parser edge cases, and additional static security checks.

## Design Rules

1. **Zero external runtime dependencies.** Everything runs on built-in Node.js 20+ modules (`node:fs`, `node:zlib`, `node:crypto`, `node:path`). Do not add npm dependencies.
2. **Real parsers, no shell-outs.** Never shell out to `unzip`, `otool`, `aapt`, or `plutil`.
3. **Prove it works.** Every parser change or new rule must ship with a deterministic binary fixture test in `test/run.mjs`.

## Adding a Mobile SDK Fingerprint

Add an entry to `SDK_DATABASE` in `src/sdks.mjs` with at least one concrete signal (`paths`, `dylibs`, `manifest`, or `plistKeys`), then run:

```bash
npm test
```

## Submitting Changes

1. Fork the repository and create a branch from `main`.
2. Keep diffs focused on one change per PR.
3. Ensure `npm test` passes cleanly on Node 20+.
