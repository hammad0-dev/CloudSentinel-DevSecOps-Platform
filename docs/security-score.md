# Security score

CloudSentinel uses one security score. The Dashboard, Security Analytics, Compliance, the PDF reports and the CSV
exports all read it from `GET /api/governance/summary` (`score`). It is computed in
`backend/services/governance/securityScore.js`, and every page has a "How this is calculated" note next to it.

## Formula

For each project that has at least one complete scan from a core scanner (SAST, Dependency, IaC, container image,
DAST):

```
project score = max(0, 100 − 25 × Critical − 10 × High − min(20, 2 × Medium) − min(5, 0.5 × Low))
```

- **Which findings count:** unique unresolved findings, meaning open or accepted risk. Resolved findings and false
  positives do not count. A finding reported by two scanners at the same location counts once (see
  "De-duplication" below).
- **Severities:** Unknown counts as Medium. Info counts as nothing.
- **Overall score:** the rounded average of the scored projects.
- **Projects without a complete scan:** shown as "Not assessed". They are left out of the average and never treated
  as clean.
- **Coverage:** complete scanner results out of 5 per project. It is reported next to the score ("partial
  coverage") and never multiplied into it.

## Why the Medium and Low deductions are capped

Many Medium or Low findings must not hide the difference between a project with real Critical or High problems and
one without:

- a project with no Critical or High finding scores **at least 75**;
- one Critical finding costs 25 points and one High costs 10, so these dominate the score.

The previous formula multiplied the score by scanner coverage and did not cap Medium and Low. It could put a project
without any Critical or High finding at 8/100.

## Examples

| Open findings | Score |
|---|---|
| none | 100 |
| 1 High | 90 |
| 1 Critical | 75 |
| 60 Medium + 40 Low (no Critical / High) | 75 |
| 2 Critical + 3 High | 20 |
| 5 Critical | 0 |
| Two projects scoring 100 and 90, a third never scanned | 95 (third shown as Not assessed) |

## What it is not

The score is a prioritisation indicator. It is not CVSS, a certification or proof of security. Compliance has its
own pass rate (assessed controls passed / assessed controls) per OWASP category and CIS control, described in
`docs/ui-redesign.md`.

## De-duplication

- **Findings page and exports** (`services/governance/query.js`): one row per project + rule or CVE + location. The
  most severe record stands for the group, and `sources` lists every scanner that reported it.
- **Dependency and IaC pages** (`services/findingDedup.js`): rows come from the latest completed scan only. Before
  this, rows of every past scan were returned. Then:
  - Dependency keeps one row per CVE + package + version;
  - IaC keeps one row per misconfiguration + file + line;
  - the totals are computed from those rows.
