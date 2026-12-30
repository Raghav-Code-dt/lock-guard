package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestParseRelfilenodesAndDiff(t *testing.T) {
	before := parseRelfilenodes("public.users\t16384\npublic.orders\t16390\n")
	after := parseRelfilenodes("public.users\t16384\npublic.orders\t16405\npublic.invoices\t16420\n")

	rewrites := diffRelfilenodes(before, after)
	if len(rewrites) != 1 {
		t.Fatalf("expected 1 rewrite, got %d: %+v", len(rewrites), rewrites)
	}
	if rewrites[0].Table != "public.orders" || rewrites[0].Before != 16390 || rewrites[0].After != 16405 {
		t.Errorf("unexpected rewrite: %+v", rewrites[0])
	}
}

func TestParseObservedLocks(t *testing.T) {
	raw := "public.orders\tShareLock\npublic.orders\tShareLock\npublic.users\tAccessExclusiveLock\n"
	locks := parseObservedLocks(raw)
	if len(locks) != 2 {
		t.Fatalf("expected 2 deduplicated locks, got %d: %+v", len(locks), locks)
	}
	if locks[0].Table != "public.orders" || locks[0].Mode != "ShareLock" {
		t.Errorf("unexpected lock[0]: %+v", locks[0])
	}
	if locks[1].Table != "public.users" || locks[1].Mode != "AccessExclusiveLock" {
		t.Errorf("unexpected lock[1]: %+v", locks[1])
	}
}

func TestMergeFindingsEnrichesAndSuppresses(t *testing.T) {
	t.Run("enriches LG001 with observed ShareLock", func(t *testing.T) {
		st := ParseSQL("m.sql", "CREATE INDEX idx_orders_user ON orders(user_id);")[0]
		static := analyzeStatement(st)
		res := InspectionResult{
			CheckedLive: true,
			Locks:       []ObservedLock{{Table: "public.orders", Mode: "ShareLock"}},
		}
		got := MergeFindings(st, static, res)
		if len(got) != 1 {
			t.Fatalf("expected 1 finding, got %d", len(got))
		}
		if !strings.Contains(got[0].LockProof, "Observed lock: ShareLock on public.orders") {
			t.Errorf("expected live lock proof, got %q", got[0].LockProof)
		}
	})

	t.Run("suppresses LG006 false positive when PG proves no rewrite", func(t *testing.T) {
		st := ParseSQL("m.sql", "ALTER TABLE orders ADD COLUMN token DOUBLE PRECISION DEFAULT random();")[0]
		static := analyzeStatement(st)
		if len(static) != 1 || static[0].RuleID != "LG006" {
			t.Fatalf("expected static LG006, got %+v", static)
		}
		res := InspectionResult{
			CheckedLive: true,
			Rewrites:    nil,
		}
		got := MergeFindings(st, static, res)
		if len(got) != 0 {
			t.Fatalf("expected false-positive LG006 to be suppressed, got %+v", got)
		}
	})

	t.Run("emits LG099 when live PG proves unexpected rewrite", func(t *testing.T) {
		st := ParseSQL("m.sql", "ALTER TABLE orders ADD COLUMN note TEXT;")[0]
		res := InspectionResult{
			CheckedLive: true,
			Locks:       []ObservedLock{{Table: "public.orders", Mode: "AccessExclusiveLock"}},
			Rewrites:    []TableRewrite{{Table: "public.orders", Before: 16390, After: 16405}},
		}
		got := MergeFindings(st, nil, res)
		if len(got) != 1 || got[0].RuleID != "LG099" {
			t.Fatalf("expected LG099 finding, got %+v", got)
		}
		if !strings.Contains(got[0].TableRewrite, "16390 -> 16405") {
			t.Errorf("expected relfilenode delta in TableRewrite, got %q", got[0].TableRewrite)
		}
	})

	t.Run("marks LG003 relfilenode unchanged when binary-compatible", func(t *testing.T) {
		st := ParseSQL("m.sql", "ALTER TABLE users ALTER COLUMN email TYPE VARCHAR(255);")[0]
		static := analyzeStatement(st)
		res := InspectionResult{
			CheckedLive: true,
			Locks:       []ObservedLock{{Table: "public.users", Mode: "AccessExclusiveLock"}},
			Rewrites:    nil,
		}
		got := MergeFindings(st, static, res)
		if len(got) != 1 {
			t.Fatalf("expected 1 finding, got %d", len(got))
		}
		if got[0].TableRewrite != "no (relfilenode unchanged)" {
			t.Errorf("expected unchanged relfilenode note, got %q", got[0].TableRewrite)
		}
	})
}

func TestLiveEphemeralPGInspection(t *testing.T) {
	for _, bin := range []string{"initdb", "pg_ctl", "psql"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("skipping live PostgreSQL integration test: %s not in PATH", bin)
		}
	}

	pg, err := StartEphemeralPG()
	if err != nil {
		t.Skipf("skipping live PostgreSQL integration test: %v", err)
	}
	defer pg.Close()

	// Seed a baseline table.
	if _, err := pg.ExecSQL(pg.DBName, `
CREATE TABLE orders (
    id BIGSERIAL PRIMARY KEY,
    amount_cents INTEGER NOT NULL
);
INSERT INTO orders (amount_cents) VALUES (100), (200);
`); err != nil {
		t.Fatalf("seed baseline failed: %v", err)
	}

	// 1. CREATE INDEX without CONCURRENTLY must observe ShareLock on public.orders.
	idxStmt := ParseSQL("002.sql", "CREATE INDEX idx_orders_amount ON orders(amount_cents);")[0]
	idxRes := InspectStatement(pg, idxStmt)
	if !idxRes.CheckedLive {
		t.Fatalf("expected CheckedLive=true, got err=%q", idxRes.ExecErr)
	}
	if !strings.Contains(formatLocks(idxRes.Locks), "ShareLock") {
		t.Errorf("expected live ShareLock on CREATE INDEX, got %+v", idxRes.Locks)
	}

	// 2. ALTER COLUMN TYPE int -> text must observe AccessExclusiveLock AND relfilenode rewrite.
	typeStmt := ParseSQL("003.sql", "ALTER TABLE orders ALTER COLUMN amount_cents TYPE TEXT;")[0]
	typeRes := InspectStatement(pg, typeStmt)
	if !typeRes.CheckedLive {
		t.Fatalf("expected CheckedLive=true, got err=%q", typeRes.ExecErr)
	}
	if !strings.Contains(formatLocks(typeRes.Locks), "AccessExclusiveLock") {
		t.Errorf("expected live AccessExclusiveLock on ALTER COLUMN TYPE, got %+v", typeRes.Locks)
	}
	if len(typeRes.Rewrites) == 0 {
		t.Errorf("expected live relfilenode rewrite on int -> text type change, got none")
	}

	// 3. PG 11+ constant DEFAULT must NOT rewrite the table.
	constStmt := ParseSQL("004.sql", "ALTER TABLE orders ADD COLUMN currency TEXT NOT NULL DEFAULT 'USD';")[0]
	constRes := InspectStatement(pg, constStmt)
	if !constRes.CheckedLive {
		t.Fatalf("expected CheckedLive=true, got err=%q", constRes.ExecErr)
	}
	if len(constRes.Rewrites) != 0 {
		t.Errorf("expected NO rewrite for PG 11+ constant DEFAULT, got %+v", constRes.Rewrites)
	}
}
