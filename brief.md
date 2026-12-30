# Project Brief: Lock Guard (Chainguard Checks)

## One-Liner
A zero-egress, drop-in Chainguard Check (Track 01) that executes PostgreSQL PR migrations inside an ephemeral microVM, catches production-blocking locks and full table rewrites live, and prints agent-fixable zero-downtime replacements.

## Problem
Static SQL linters miss real lock behavior, and teams routinely merge migrations (`CREATE INDEX`, `ALTER TABLE ... ADD COLUMN ... NOT NULL`, column type changes, unvalidated constraints) that acquire `ACCESS EXCLUSIVE` or `SHARE` locks and cause production downtime.

## Target Outcome & Scorecard Alignment
- **Useful to others (30 pts):** Prevents live DB outages on every PR touching `.sql` migrations.
- **Easy to reuse (20 pts):** Copy one `.chainguard/` folder into any unseen repo with zero configuration. Cleanly exits `0` when a repo or PR has no SQL migrations.
- **Well built (20 pts):** Zero external network access, deterministic execution, exact `file:line` GitHub annotations (`::error file=...,line=...::`), and actionable fix snippets that coding agents can auto-apply.
- **Original idea (20 pts):** Exploits Chainguard's isolated microVM by booting a disposable local PostgreSQL instance to observe ground-truth `pg_locks` and `pg_class.relfilenode` changes rather than relying on regex or LLM guesswork.
- **Clear demo (10 pts):** <= 3-minute video + one live "Best Save" PR from Jan 28–31 showing Red -> Agent Fix -> Green.

## Optional Side Track (Firedrill)
Run Firedrill AI user personas against an existing owned web app (using test data / sandbox checkout only), capture a real UX/flow breakdown via session replay, ship the fix, and verify with a passing second run.

## Non-Negotiable Constraints
1. **Zero Egress:** No `network.egress` hosts allowed. Zero third-party Go modules; use Go stdlib + local `psql` binary.
2. **Unseen-Repo Safe:** Auto-discover migration directories (`migrations/`, `db/migrations/`, `prisma/migrations/`, `supabase/migrations/`, `drizzle/`, or any `**/*.sql` in PR diff). Never hardcode paths; never crash if historical migrations fail to bootstrap (gracefully fall back to static DDL analysis).
3. **Self-Healing Diagnostics:** Every failure must output: exact `file:line`, observed lock mode / table rewrite proof, why it blocks production traffic, and the exact zero-downtime SQL replacement.
4. **Submission Compliance:** Public GitHub repo, MIT license, `.chainguard/` config passing `chainctl checks validate .`, copy-paste README, hackathon-window Best Save PR (Jan 28–31), and <= 3-minute demo video.