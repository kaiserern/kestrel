# Dashboard redesign — Wazuh-shaped module console

Date: 2026-12-28. Skill route: `design-inspiration-hub` → `redesign-existing-projects` (structural
redesign), reference inspected: Wazuh `Home > Overview` (`dashboard-home-overview1.png`),
`dashboard-quick-access1.png`, `dashboard-menus-security-threat1.png` from
documentation.wazuh.com (downloaded and reviewed, not just listed).

## Working brief

- **Audience**: an office IT team of 2–4 people who are not security analysts, watching
  100–300 Linux VMs, and the auditor who reads the compliance export afterwards.
- **Main action**: answer "what needs attention right now" in one screen, then open the server
  or alert, and keep the compliance evidence current.
- **Real content**: one enrolled agent in the lab (`vm-office-svc`), 189 alerts / 17,468 events
  in 24 h, 8,978 watched files, 105,365 open vulnerability findings, SCA 61 %, PCI DSS 5 pass /
  15 fail, ISO 27001 3 pass / 8 fail / 1 waiting. All numbers come from the live database.
- **Functional invariants**: every existing form/action (enroll token, user add, group config,
  alert actions, case note, task dispatch, active response, revoke/rotate, compliance export,
  logout, CSRF, RBAC) keeps working; `/fleet` stays the landing page; `/hosts/{id}` unchanged.
- **Brand**: Alderson Fleet is its own product; no Kryvora/Shoal colour or terminology carries
  over. Dark console kept (the operator's stated preference); serif display type is dropped.

## Rejected baseline (what "jangan kayak sekarang" rejects)

- Editorial "duty desk": serif spoken headline ("Five things need a look."), mono micro-labels,
  hairline ledger rows, flat 6-link nav with mono group labels, no chart of any kind.
- The whole page is one vertical stream of rows; nothing is a card, nothing is a KPI, the eye
  has no anchor except the lime "Add a server" button which outranks the alert queue.
- Numbers contradict each other in the same fold (5 / 137 / 12,116) with no grouping.
- Mobile: table scrolls sideways, "swipe the table" cue, no summary at the top.

## Reference principles taken from Wazuh (and adapted, not copied)

1. **Module IA**: grouped side navigation (Home, Endpoint security, Threat intelligence, Security
   operations, Agents management …) instead of a flat link list.
2. **Overview = fleet health + severity KPI + top-N bar cards + module panels** built from real
   counts, not a raw list.
3. **"Agents by status" card** with a progress bar and a legend (active / disconnected / pending).
4. **Severity KPI strip** (Critical / High / Medium / Low) as the first number a human reads.
5. **Agents management page** as its own destination (agents table), separate from the overview.
6. **Module cards** ("Configuration assessment", "File integrity monitoring", "Vulnerability
   detection") with a KPI trio / headline number and a top-5 list.
7. **Compliance as cards per framework** with pass / fail / waiting.

Adapted for a 2–4 person team (the "user friendly" part):

- Wazuh jargon is removed: "Threat hunting", "MITRE ATT&CK", "CTI", "ISM", "ruleset/CDB" do not
  appear; the modules are **Overview, Agents, Alerts, Cases, Compliance, Audit log, Settings**.
- Every card is a question in plain language ("Are all servers reporting?", "What fired in the
  last 24 hours?", "Is the configuration still passing?").
- "Needs attention" stays — it is the one thing Wazuh lacks and the reason a non-analyst can use
  this at breakfast: the 5 alerts that are still `new` and CRITICAL/HIGH, plus silent servers.
- Severity colour is semantic only; the accent is one blue used for the active nav item, the one
  primary button and the progress tracks.

## Visible delta contract

| | Rejected (04:00 render) | New |
|---|---|---|
| Shell | brand block at the top of a left rail, 6 flat nav links, mono group labels | full-width top bar (brand, environment, user, sign out) + grouped module sidebar with counts and collapsible-capable section labels |
| Landing page | serif headline + 3 stacked hairline sections | KPI row (agents / alerts 24 h / events 24 h / compliance) → Needs-attention + alerts-per-hour chart → Endpoint security cards → Compliance cards |
| Data graphic | one grey progress bar in a table cell | severity KPI tiles, agents-by-status bar with legend, 24-bucket alerts-per-hour bar chart, top-N horizontal bars in each module card, SCA score meter |
| Typography | serif display + mono micro-labels | sans (Instrument Sans) headings/body, mono (JetBrains Mono) for figures and ids only |
| Colour | pine ink + volt accent | neutral graphite surfaces + one blue accent, semantic red/orange/yellow/blue/green for severities and results |
| Agents | a table at the bottom of Today | its own page (`/agents`) with a status strip and the same columns |
| Mobile | table scrolls sideways with a swipe cue | KPI tiles 2×2, cards stack, tables become stacked cards under 900 px, no horizontal page scroll |

Preserved: dark theme, the data, the routes' behaviour, CSRF/roles, the plain-language copy tone,
the single primary CTA ("Add a server" / "Deploy a server").

## Files

- `alderson_fleet/dashboard/static/console.css` — rewritten (tokens, shell, cards, charts, tables,
  forms, mobile rules).
- `alderson_fleet/dashboard/templates/base.html` — new top bar + grouped module navigation.
- `alderson_fleet/dashboard/templates/overview.html` — new landing page (rendered at `/fleet`).
- `alderson_fleet/dashboard/templates/agents.html` — new page at `/agents`.
- `fleet.html` — kept as the agents table partial used by `agents.html` (block reuse) — see
  `fleet.html`.
- `alerts.html`, `cases.html`, `case.html`, `compliance.html`, `audit.html`, `host.html`,
  `settings.html`, `login.html` — same data and forms, new shell classes, no serif display.
- `alderson_fleet/manager/app.py` — overview context queries + `/agents` route + nav badge count.

## Verification log

- Baseline captures: `docs/design/baseline/{today,alerts,compliance,host}-{1440,390}.png`
  (the rejected "duty desk" render, taken 2026-12-28 07:00 UTC against 0.5.0).
- Final captures: `docs/design/final/{overview,agents,alerts,host,compliance}-{1440,390}.png`
  taken from the **deployed** `/opt/alderson-fleet` 0.6.0 service on 127.0.0.1:8100 after the
  last CSS patch.
- Technical gates (measured in the browser DOM, not asserted):
  - 1440: document width 1425 (scrollbar) == viewport; 390: document width 390 == viewport on
    every page; zero leaf elements with `scrollWidth > clientWidth` on Overview, Agents, Alerts,
    Cases, Compliance, Settings and Host (390 and 1440) after the final patch.
  - Overview: 4 KPI cards (`[254,148,277,146]` …), 24 chart columns, severity tiles 137 px wide
    with no clipped digits, endpoint cards 374 px wide.
  - Agents table header/cell right edges aligned (`Alerts` header right 967 == cell right 967).
  - Mobile nav: 2-column grid with the last item (Settings) spanning both columns; KPI cards
    switch to a single column under 700 px.
  - Text contrast measured on card surfaces: body 14.7:1, muted meta 6.6:1, accent link 6.2:1,
    critical tile number 5.8:1, good number 9.9:1 — all above 4.5:1.
  - Fixes found by the checks and applied: severity tiles clipped 3-digit counts inside the
    277 px KPI (severity moved to its own full-width card); host-page alert rows collapsed the
    title link to 26 px on mobile (`.row-item` now wraps); `event_retention_12m` overflowed its
    118 px compliance column (`overflow-wrap:anywhere` on `.ev-row > *`).
- `pytest tests` — 173 passed on the final tree.
- Deployed: `/opt/alderson-fleet` reports 0.6.0 on `/healthz`; `/fleet /agents /alerts /cases
  /compliance /audit /settings` all answer 200 when signed in (303 to /login when not).
- Vision review was intermittent during the pass (external vision endpoint timed out several
  times); the notes above come from DOM geometry, computed-style contrast and the screenshots
  in `docs/design/final/`.
