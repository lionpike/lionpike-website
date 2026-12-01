# Changelog

Newest first.

## 2026-12-01
- Maintenance mode removed; the site is live again (commit 70bd62c). Contact form tested.
- Added a nosniff response header.
- Favicon now points at logo.svg on all pages (commit badd142).
- Docs restructured: README, WEBSITE, DECISIONS, CHANGELOG, BACKLOG.
- Node.js LTS installed on the main laptop.
- Rebuilt on Astro with a shared layout (phase 1). Pages and URLs unchanged; the workflow
  now builds the site and deploys dist.
- Phase 2 started: new visual home page and Platform page (replaces Solutions, with a permanent redirect), role picker, illustrative dashboard widgets, and a running-today / can-build-next section. Contact form unchanged.
- Home page polish: hero headline balanced, hero cards no longer overlap, role picker shows the bullets.
- Iceberg section redrawn as an iceberg silhouette; the large faint LP watermark removed.
- Added the lpweb session shortcut (tools/lpweb.ps1) and its setup notes.