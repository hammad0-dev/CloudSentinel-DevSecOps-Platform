// Recharts colors from the shared palette (styles.css :root). Recharts writes these into SVG attributes and
// inline styles, where CSS variables resolve.
export const SEVERITY_FILL = {
  CRITICAL: "var(--sev-critical)",
  HIGH: "var(--sev-high)",
  MEDIUM: "var(--sev-medium)",
  LOW: "var(--sev-low)",
  INFO: "var(--sev-info)",
  INFORMATIONAL: "var(--sev-info)",
  UNKNOWN: "var(--sev-info)",
};

// Categorical series that carry no security meaning (licenses, projects): brand teal and neutral grays only.
export const CATEGORY_FILLS = ["var(--accent)", "var(--accent-hover)", "var(--text-secondary)", "var(--border-strong)", "var(--text-primary)"];

export const SERIES_COLOR = "var(--accent)";

export const axisProps = {
  tick: { fill: "var(--text-secondary)", fontSize: 12 },
  stroke: "var(--border)",
};

export const gridProps = { stroke: "var(--border-subtle)" };

export const tooltipProps = {
  contentStyle: { background: "var(--bg-elevated)", border: "1px solid var(--border)", borderRadius: 6, color: "var(--text-primary)" },
  labelStyle: { color: "var(--text-primary)" },
  itemStyle: { color: "var(--text-secondary)" },
  cursor: { fill: "var(--bg-hover)" },
};

export const legendProps = { wrapperStyle: { color: "var(--text-secondary)" } };
