export const roles = [
  {
    id: "ops", name: "Plant manager", title: "Plant & operations", kind: "alerts",
    line: "One screen for what needs attention today.",
    bullets: ["Alerts that link to the detail", "Performance by order and day", "Downtime by reason"],
  },
  {
    id: "sales", name: "Sales", title: "Sales", kind: "sales",
    line: "See what is selling, and what is wrong, before the invoice goes out.",
    bullets: ["Sales by customer, region and item", "New-order alerts within minutes", "Nightly pricing and discount check"],
  },
  {
    id: "planning", name: "Planning", title: "Planning", kind: "supply",
    line: "Know what to make before you run out.",
    bullets: ["Weeks of supply with low-stock flags", "Open purchase and production orders", "Planner inputs for safety stock and MOQ"],
  },
  {
    id: "purchasing", name: "Purchasing", title: "Purchasing", kind: "coverage",
    line: "See the shortage before the line does.",
    bullets: ["Open lines and cash due", "Materials at risk of stopping production", "Clear action flags"],
  },
  {
    id: "finance", name: "Finance", title: "Finance", kind: "variance",
    line: "Usage and cost in dollars, not guesses.",
    bullets: ["Expected vs actual material usage", "Labour cost from timecards", "Materials valued in dollars"],
  },
  {
    id: "quality", name: "Quality", title: "Quality", kind: "control",
    line: "Enter results once. See the trend automatically.",
    bullets: ["Results captured at the source", "Trends over time"],
  },
  {
    id: "floor", name: "Floor", title: "Production floor", kind: "floor",
    line: "Capture it at the source, no reading required.",
    bullets: ["Weight and size checks", "Big buttons, pictures and colour", "Works on a plain floor PC"],
    next: ["Downtime capture", "WIP inventory", "Station assignment"],
  },
];