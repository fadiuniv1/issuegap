# Changelog

## 0.2.0

- Added four probes: `pinned-head`, `unhandled-os-error`, `index-continuity`
  and `mutable-defaults`.
- Probes now understand sealed files with an anchor, so a fixed target reports
  clean instead of showing stale findings.
- Added a saved copy of the fixed ToolReplay source as a test fixture. The test
  suite checks that all probes stay quiet on it.
- Added the original scan screenshot to the README.

## 0.1.0

- First release: three probes, GitHub issue cross-referencing, Markdown and
  JSON reports, and a small standard-library CLI.
