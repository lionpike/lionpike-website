# Website notes

Last verified: 2026-12-01

## Pages
Source pages are Astro files in src/pages (index, platform, about, contact) using the shared
layout src/layouts/Base.astro. Files in public/ are copied as-is: styles.css, logo.svg,
staticwebapp.config.json, maintenance.html. The built site goes to dist/ (not committed).
maintenance.html is a holding page used only when maintenance mode is on.
Visual building blocks are in src/components (Mock.astro draws the illustrative dashboard widgets with made-up numbers; RolePicker, Flow, Iceberg, Cta, SectionHead). Role content is in src/data/roles.js. /solutions.html redirects to /platform.html (rule in public/staticwebapp.config.json).
Google Analytics tag G-B6CK35S1XB is in the shared layout.

## Hosting
- Azure Static Web App `lionpike-website`, resource group `lionpike-rg`, Free tier, Central US.
- Default hostname: polite-river-0c2327910.4.azurestaticapps.net
- Source: github.com/lionpike/lionpike-website, branch `main`.
- Deploy: GitHub Actions workflow in .github/workflows, runs on every push to `main`
  (a couple of minutes). The workflow installs Node 22, runs the Astro build, and deploys
  the dist folder with Azure's own build step skipped. The deploy token is a GitHub
  repository secret, not stored in the repo.

## DNS
- Zone served by NS1 nameservers (dns*.p01.nsone.net).
- www.lionpike.com is a CNAME to the Azure default hostname. Azure shows it as Ready.
- lionpike.com (bare domain) points at Squarespace addresses, which answer with a 301
  redirect to https://www.lionpike.com. Azure lists lionpike.com as a custom domain in
  Failed state; this is harmless while the Squarespace redirect is in place.
- MX points to Microsoft 365 (lionpike-com.mail.protection.outlook.com).
- The same zone also holds the platform app subdomains. Check before changing any record.

## Contact form
- The contact page posts to the Azure Function App `lionpike-contact-fn` (West US 2,
  Linux consumption plan). Source is in lionpike-contact-fn/ in this repo.
- The Static Web App workflow does NOT deploy the function. How the function is deployed
  is not yet documented (see BACKLOG.md).
- The function verifies a reCAPTCHA v3 token (score 0.5 or higher), reads its secrets from
  Key Vault `lionpike-kv` through a managed identity, and sends mail through Microsoft
  Graph as pauriccollins@lionpike.com to info@lionpike.com.
- The mailer app registration secret `lionpike-mailer-secret` expires 2028-03-25. Renew
  it before then or the form will stop sending.
- CORS allows only https://www.lionpike.com, and the reCAPTCHA keys are tied to the same
  domain, so the form can only be tested on the live site.
- Health check: GET https://lionpike-contact-fn.azurewebsites.net/api/contact returns OK.

## Maintenance mode
The site was in maintenance mode from 2026-04-30 to 2026-12-01. To switch it on, replace
public/staticwebapp.config.json with the following, then commit and push to `main`:

    {
      "routes": [
        { "route": "/maintenance.html" },
        { "route": "/*", "rewrite": "/maintenance.html" }
      ],
      "globalHeaders": { "Retry-After": "3600" }
    }

To switch it off, restore the config to the version without the routes (see git history).
Known limitation: the holding page is served with HTTP 200, not 503.

## Dev setup (any machine used to edit the site)
- Git, with the repo cloned: git clone https://github.com/lionpike/lionpike-website
- Node.js LTS. Astro needs an even-numbered Node, minimum 22.12.0. Windows:
  winget install OpenJS.NodeJS.LTS (then reopen PowerShell and check node --version).
  Installed on the main laptop 2026-12-01. Still to do on the second machine.
- Azure CLI (az), signed in, for the Azure checks used in this document.
- First time on a machine: npm install. Then npm run dev to preview with live reload
  (http://localhost:4321), or npm run build followed by npm run preview to check the real
  build (stop it with Ctrl+C). Page links end in .html (for example /about.html).
- The contact form only works on the live www site (see Contact form).
- Session shortcut: the command lpweb prints these docs, recent commits and uncommitted changes to the terminal. Its source is tools/lpweb.ps1. Set up on the main laptop 2026-12-01 (copied into the PowerShell profile). Still to do on the second machine: after cloning the repo, run the line  Add-Content $PROFILE '. "$HOME\lionpike-website\tools\lpweb.ps1"'  then open a new PowerShell window.