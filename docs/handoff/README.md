# Handoffs

`01-handoff.md` to `03-handoff.md` are preserved for context, not as the current plan.
`04-handoff.md` is the current implementation/release handoff.

- `01-handoff.md` — the original Thin Guard concept. It assumed a stdio MCP wrapper would protect Axiom's built-in tools and that Blackbox compatibility could be implemented as a custom ruleset. Both assumptions are wrong.
- `02-handoff.md` — the first revision. It corrected the Axiom target to the wrong project (`astrea-foundation/axiom-desktop`) and described the legacy MCP lifecycle for `2026-07-28`.
- `03-handoff.md` — the second revision. It corrected the target to OpenDKG/Axiom and rewrote the MCP section around SEP-2575. Its remaining gaps are addressed by the five corrections in `docs/00-plan.md`.
- `04-handoff.md` — the current implementation handoff: what is built, what evidence exists, and the remaining release and Axiom integration work.

The current authoritative documents are:

- `docs/00-plan.md` — accepted plan and five corrections;
- `docs/04-decisions.md` — ADRs;
- `docs/05-phase0-results.md` — measured Phase 0 results;
- `docs/06-axiom-ipc-contract.md` — proposed Axiom IPC contract.
