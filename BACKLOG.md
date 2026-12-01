# Backlog

## Roadmap
1. DONE 2026-12-01: Astro rebuild of the four existing pages with shared layouts. Same look
   as today. The deploy workflow gained a build step.
2. IN PROGRESS (home and Platform pages first, then How it works, About and security): content refresh: new home page, a Platform page organised by who uses it, a How it works
   page, a refreshed About page, accurate ERP wording (D8), and a short security section
   listing only verifiable facts.
3. Use cases: short, general, anonymous (problem, what was built, result).
4. Search basics: sitemap, page titles and descriptions, social share previews, a custom 404
   page, Google Search Console.
5. Traffic, outside the repo: LinkedIn company page and personal profile, one short post per
   use case, a downloadable checklist for lead capture, outreach and industry groups.
6. Demo (tabled, see D3): synthetic dataset, then screenshots and short recordings, then a
   live demo on its own VM.

## Housekeeping
- Contact function: add length limits on fields, validate the email address, check the
  reCAPTCHA hostname and action.
- Mail permission: confirm the Graph app is restricted to one mailbox (Exchange application
  access policy).
- Document how lionpike-contact-fn is deployed.
- Clean up the failed lionpike.com custom domain entry in Azure.
- Decide whether this repo should be private. It is public, and WEBSITE.md and the function
  source list infrastructure names (resource group, Key Vault, mailbox).
- Install Node.js LTS on the second machine.
- Add the lpweb session shortcut on the second machine (steps in WEBSITE.md, Dev setup).

## Refinements (from the first review of the new pages)
- Make the dashboard widgets follow the real page layouts, with made-up data and generic labels. Needs reference screenshots.
- Closing call-to-action section is plain.
- Flow strip: add simple icons to the boxes.
## Next session: widgets from real screens
- Rebuild the Mock widgets to follow the layout of the real system pages (Operations home and alerts, Performance and downtime, Sales, Planning grid, Purchasing coverage, Finance materials, QC results, Floor check).
- Source: screenshots supplied by the owner. Screenshots are reference only and are never committed to the repo.
- Every widget uses invented data and generic labels: no client names, item or order numbers, people, plant or product names, or real figures. Review each widget for anything identifying before it goes live.