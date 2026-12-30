---

### 3. `phase.md`

```markdown
# Phased Implementation Plan: Lock Guard + Firedrill

## Phase 0: Environment & Validation Spike (Pre-Hackathon / Rule 04 Head Start)
**Goal:** Eliminate all Chainguard Checks & Wolfi package unknowns before Jan 28.
- [ ] Sign up for Chainguard Checks, copy Organization UID, complete Checkmate registration.
- [ ] Install `chainctl` and link GitHub repo via `chainctl develop init`.
- [ ] Create minimal `.chainguard/ci.yaml` declaring `[bash, git, go, <verified-postgres-pkg>]` with zero `network.egress`.
- [ ] Run `chainctl checks validate .` locally and confirm exit `0`.
- [ ] Verify `initdb` + `pg_ctl start` + `psql -c "SELECT version();"` works inside the Chainguard microVM on a test PR.
**Exit Criteria:** Green PR check running ephemeral Postgres inside Chainguard microVM with zero outbound network access.

## Phase 1: Core Parser & Static Hazard Rules (Day 1 — Thu, Jan 28)
**Goal:** Fast, deterministic SQL statement splitter + exact `file:line` hazard detection.
- [ ] Implement `parser.go`: split SQL files into statements with exact 1-based line numbers (comments, quotes, `$$` blocks, `-- lockguard:ignore` directives).
- [ ] Implement `rules.go`: all 8 core hazard rules + structured zero-downtime replacement templates.
- [ ] Implement `main.go`: git diff discovery against base ref, auto-detect `.sql` files, clean exit `0` no-op when none changed.
- [ ] Emit both `::error file=...,line=...::` annotations and structured agent-readable failure blocks.
- [ ] Write table-driven unit tests (`go test ./...`) covering every rule, safe patterns (`CONCURRENTLY`, `NOT VALID`), and no-op diffs.
**Exit Criteria:** `go test ./...` passes; static layer catches all 8 hazards with exact line numbers.

## Phase 2: Live Ephemeral Postgres Lock & Rewrite Engine (Day 2 — Fri, Jan 29)
**Goal:** Upgrade from static heuristics to ground-truth runtime proof inside the microVM.
- [ ] Implement `pg.go`: boot ephemeral Postgres in `/tmp/lockguard-pgdata` via Unix socket; cleanly tear down via `defer`.
- [ ] Replay baseline migrations from the base branch in lexical order; if baseline fails (missing extension/seed), log warning and degrade cleanly to Layer 2 static rules without crashing.
- [ ] Implement `inspector.go`: snapshot `pg_class.relfilenode` before/after each PR migration statement and query `pg_locks` on `pg_backend_pid()` to record real lock modes (`AccessExclusiveLock`, `ShareLock`, `ShareRowExclusiveLock`).
- [ ] Merge Layer 1 runtime proof with Layer 2 fix suggestions (suppress false positives when Postgres proves no rewrite occurred—e.g., PG 11+ non-volatile `ADD COLUMN ... DEFAULT`).
- [ ] Run end-to-end integration tests verifying live lock & `relfilenode` detection.
**Exit Criteria:** Check catches real live locks and rewrites inside Chainguard Checks with zero `network.egress`.

## Phase 3: Unseen-Repo Stress Test, Best Save PR & Firedrill Side Track (Day 3 — Sat, Jan 30)
**Goal:** Bulletproof portability (20 pts) + capture Best Save PR + secure Firedrill interview path.
- [ ] **Unseen-Repo Test (Morning):** Copy `.chainguard/` blindly into 3 unrelated repos:
  1. A repo with Prisma/Supabase/raw SQL migrations (test real catch + clean pass).
  2. A repo with custom Postgres extensions that fail baseline replay (verify graceful static fallback).
  3. A pure Go/JS repo with zero `.sql` files (verify fast clean exit `0`).
- [ ] **Best Save PR (Midday):** Open a real PR in `lock-guard` adding a dangerous migration (`CREATE INDEX` + `ALTER COLUMN TYPE`) -> confirm Check fails with inline annotations -> run `chainctl checks failures .` in coding agent -> let agent auto-apply the suggested fix -> push commit -> confirm Check turns green.
- [ ] **Firedrill Side Track (Afternoon):** Point Firedrill at an owned deployed app (sandbox/test data only). Start with 2–3 AI user personas on one clear goal -> save failing session replay -> fix the root bug -> capture passing second run replay.
**Exit Criteria:** 3/3 unseen repos pass/fail accurately; Best Save PR is green; Firedrill before/after replays are saved.

## Phase 4: Polish, README, Demo Video & Submission (Day 4 — Sun, Jan 31)
**Goal:** Ship a judge-ready package before midnight IST.
- [ ] Write copy-paste README: 3-step install, supported hazards table, Best Save PR link, unseen-repo guarantee, MIT license.
- [ ] Run final `chainctl checks validate .` and ensure no secrets/keys exist in repo.
- [ ] Record and edit <= 3-minute demo video (see storyboard below).
- [ ] Submit main track (Track 01) + Firedrill side track before midnight IST.
- [ ] Optional bonus: Publish technical blog post ("Catching Production DB Locks Inside Ephemeral MicroVMs") for the iPad track + recruiter portfolio link.