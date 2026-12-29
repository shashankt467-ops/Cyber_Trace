# UI contract

React + TypeScript + Tailwind + Vite. Generate types from FastAPI OpenAPI during build. Bundle every asset locally.

- **Import** shows source hashes, parser, fallback, quarantined spans, recovery and coverage assumptions before sealing.
- **Timeline** provides four domain filters, a gap lane and an undated lane. Show source timestamp, UTC, effective time, uncertainty and correction witnesses side by side. Label AMBIGUOUS, ORDER_UNCERTAIN and SUPPRESSED in text. Keep suppressed events visible by default.
- **Evidence drawer** opens any citation at its source ordinal and offset with record and file hashes. Show raw bytes as hex or escaped text. Never render evidence as markup or follow embedded links. Use React text interpolation only, no dangerouslySetInnerHTML.
- **Graph** distinguishes observed links from uncertain associations. Select an edge to see witnesses. Show truncation, policy reason and alternative gap explanations.
- **Report** shows each cited clause, verification scope and checkpoint status. Disable downloads on failure or missing checkpoint. Prefer JSON. Explain any summary fallback and CSV limitations. All actions keyboard accessible with visible focus.
