# Website notes

Last verified: 2026-12-01

## Pages
index.html, about.html, solutions.html, contact.html, styles.css, logo.svg.
maintenance.html is a holding page used only when maintenance mode is on.
Google Analytics tag G-B6CK35S1XB is in the head of each page.

## Hosting
- Azure Static Web App `lionpike-website`, resource group `lionpike-rg`, Free tier, Central US.
- Default hostname: polite-river-0c2327910.4.azurestaticapps.net
- Source: github.com/lionpike/lionpike-website, branch `main`.
- Deploy: GitHub Actions workflow in .github/workflows, runs on every push to `main`
  (a couple of minutes). Static files only, no build step. The deploy token is a GitHub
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
- contact.html posts to the Azure Function App `lionpike-contact-fn` (West US 2,
  Linux consumption plan). Source is in lionpike-contact-fn/ in this repo.
- The Static Web App workflow does NOT deploy the function (api_location is empty).
  How the function is deployed is not yet documented (open item).
- The function verifies a reCAPTCHA v3 token (score 0.5 or higher), reads its secrets from
  Key Vault `lionpike-kv` through a managed identity (secret names: recaptcha-secret-key,
  mailer-tenant-id, mailer-client-id, mailer-client-secret), and sends mail through
  Microsoft Graph as pauriccollins@lionpike.com to info@lionpike.com.
- The mailer app registration secret `lionpike-mailer-secret` expires 2028-03-25. Renew
  it before then or the form will stop sending.
- CORS allows only https://www.lionpike.com, and the reCAPTCHA keys are tied to the same
  domain, so the form can only be tested on the live site.
- Health check: GET https://lionpike-contact-fn.azurewebsites.net/api/contact returns OK.

## Maintenance mode
The site was in maintenance mode from 2026-04-30 to 2026-12-01. To switch it on, replace
staticwebapp.config.json with the following, then commit and push to `main`:

    {
      "routes": [
        { "route": "/maintenance.html" },
        { "route": "/*", "rewrite": "/maintenance.html" }
      ],
      "globalHeaders": { "Retry-After": "3600" }
    }

To switch it off, restore the config to the version without the routes (see git history).
Known limitation: the holding page is served with HTTP 200, not 503.

## Open items
- favicon.ico is referenced by the pages but does not exist in the repo.
- Contact function: no length limits on fields, no email validation, no reCAPTCHA
  hostname/action check.
- Mail sending permission: confirm the Graph app is restricted to one mailbox
  (Exchange application access policy).
- Document how lionpike-contact-fn is deployed.
- Clean up the failed lionpike.com custom domain entry in Azure.
- No custom 404 page.
- Content refresh: the site predates most of the current platform.

## Change log
- 2026-12-01: maintenance mode removed; README and these notes added.