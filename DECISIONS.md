# Decisions

Numbered, newest last. Each entry says what was decided and why.

## D1 - 2026-12-01 - Host stays on Azure Static Web Apps, not a VM
Free, served from a CDN, certificates handled by the platform, deploys from GitHub, and no
server to patch. The Azure VM is locked down to SSH only and is planned as an off-site
backup target, so it should not serve public web traffic.

## D2 - 2026-12-01 - Restore the existing site as a stopgap and improve it live
Traffic is negligible, and the existing pages are better than a holding page. The contact
form can only be tested on the live www site (CORS and reCAPTCHA are tied to it), so it was
tested in production right after the restore and worked.

## D3 - 2026-12-01 - Demo system is separate from the website and tabled
Revisit after the site upgrades. When built: its own isolated VM, synthetic data only, a
read-only demo login, and no connection to any client system. Screenshots may come first,
using the same synthetic dataset.

## D4 - 2026-12-01 - Rebuild with Astro on the same Static Web App
One shared layout instead of copy-pasted headers and styles, simple text files for use
cases, optimised images for screenshots, and room for interactive demo components later.
Needs Node.js LTS on any machine used for editing or previewing. A custom Python/Jinja
build script was considered and rejected as a weaker base for the demo work.

## D5 - 2026-12-01 - Audience and positioning
The audience is manufacturing decision makers, and the goal of the site is to get them to
make contact. Copy speaks to manufacturers in general. Food and beverage is one area of
experience, not the identity of the company.

## D6 - 2026-12-01 - No client is named
No client is named on the site, in use cases, in screenshots, or in this repo. Use cases are
general and anonymous. All screenshots and demos use made-up data.

## D7 - 2026-12-01 - Keep the brand
Keep the dark navy and gold palette and the logo. Modernise layout and typography.

## D8 - 2026-12-01 - Describe ERP support accurately
Say what is proven (Microsoft Business Central) and that other ERPs are supported by
adapting the connectors. Replace the line "If your system has an API, we can connect to it."

## D9 - 2026-12-01 - Commit and doc conventions
Commit messages are plain, descriptive messages with no tool attribution lines. Docs
describe things neutrally.

## D10 - 2026-12-01 - Build in GitHub Actions and deploy the built folder
The workflow installs Node 22, runs the Astro build, and deploys dist/ to the Static Web App
with Azure's own build step skipped. This keeps the Node version under our control and runs
the same build locally and in CI.
## D11 - 2026-12-01 - Pages lead with visuals and keep text short
Selling an idea needs pictures, not blocks of text. Each section gets one visual and a line
or two. Sales is a full part of the story alongside operations, planning, purchasing,
finance, quality and the floor.

## D12 - 2026-12-01 - Visuals are illustrative widgets with made-up numbers
Dashboard visuals are drawn in code (src/components/Mock.astro) with invented figures and
are labelled "Illustrative data". No real client data appears. Real screenshots from the
synthetic demo dataset may replace them later (see D3).

## D13 - 2026-12-01 - Label what is live and what is buildable
The site separates "Running in production today" from "What we can build next". What exists
today is a small part of what the platform can do, for example on the floor: downtime
capture, WIP inventory and station assignment. Keeping the two clearly labelled protects
credibility.

## D14 - 2026-12-01 - Data statement
The ERP connection is read-only and the ERP stays the source of truth. The platform keeps a
copy of the data it needs, plus anything captured on the floor, on infrastructure managed by
Lion Pike, so the site must not claim that no data is stored. Ownership and retention terms
for stored and captured data are not stated on the site until they are decided.

## D15 - 2026-12-01 - NDA and commercial terms stay out of the site
The NDA is raised in the first conversation, not on the public pages. The Platform page
replaces Solutions, and /solutions.html redirects to it (301).