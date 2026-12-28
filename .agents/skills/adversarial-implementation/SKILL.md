---
name: adversarial-implementation
description: >-
  Run a 3-wave isolated subagent workflow (Implementor -> Fresh Tester/Breaker -> Fresh Bugfixer)
  for implementing features or fixes with adversarial test breaking, strictly numbered TESTING_REPORT.md
  findings, and minimal DONE/NOT DONE bugfix verification. Use when the user asks for adversarial
  implementation, independent test-breaking, or multi-stage implement/test/fix subagent execution.
---

# Adversarial Implementation Workflow

Execute every scoped feature or fix across **three freshly booted, isolated subagents** so the author never grades their own work and tests actively try to break both the implementation and `TESTING_PLAN.md`.

## Roles & Isolation Rules

1. **`adversarial-implementor` (Wave 1):** Implements the feature/fix inside strictly scoped paths, compiles/rebuilds in dependency order, updates affected specs (`.ctx/`, `README.md`), and writes/updates `TESTING_PLAN.md` in each modified service directory.
2. **`adversarial-breaker` (Wave 2 — Fresh Instance):** Spawned in a **new conversation** (no fork / no author bias). **Strictly forbidden from modifying production `src/` files.** Writes unit and integration tests designed to **break** both `TESTING_PLAN.md` and the implementation, runs them, and writes a strictly numbered `TESTING_REPORT.md` (`#1`, `#2`, ...).
3. **`adversarial-bugfixer` (Wave 3 — Fresh Instance):** Spawned in a **new conversation**. Reads `TESTING_REPORT.md` and fixes every numbered finding in production code. **Strictly forbidden from deleting, skipping, or weakening valid adversarial tests.** Replies strictly with minimal `#N: DONE` / `#N: NOT DONE` lines.

> **Termination hygiene:** Kill each wave's subagent (`manage_subagents(Action='kill', ConversationIds=[...])`) before invoking the next wave so each stage runs completely fresh and no stale subagents linger.

---

## Step-by-Step Procedure

### 1. Define Subagent Types (Once per Conversation)

Call `define_subagent` in parallel for the three roles (`EnableWriteTools: true`, `EnableSubagentTools: false`):
- `adversarial-implementor`: Implements scoped changes per repo rules (`AGENTS.md`) and `.ctx/` specs, rebuilds affected `dist/` outputs in dependency order, updates `TESTING_PLAN.md` and specs, and verifies clean compilation.
- `adversarial-breaker`: Fresh adversarial QA/security engineer. Never edits production `src/` files. Attacks edge cases, bypasses, race conditions, fail-open bugs, prototype pollution, PII leaks, and performance limits. Produces strictly numbered `TESTING_REPORT.md` findings tagged `[BUG]`, `[SECURITY]`, `[FLAKY]`, `[PERF]`, or `[SPEC-GAP]` with file/line pointers and repro test names.
- `adversarial-bugfixer`: Fresh fixer. Fixes every numbered item in `TESTING_REPORT.md` without weakening valid adversarial tests. Rebuilds in dependency order, runs full verification, and reports **only** `#N: DONE` or `#N: NOT DONE` per finding.

### 2. Wave 1 — Implementor

Invoke `adversarial-implementor` with:
- Exact allowed directories/files and explicit **out-of-scope / prohibited** constraints.
- Required context docs (`.ctx/*.md`, `AGENTS.md`, package contracts).
- Environment rules (e.g., Windows PowerShell 5.1 `;` chaining, `npm` workspaces not `pnpm`, per-package `Push-Location <pkg>; npx vitest run; Pop-Location`).
- Required outputs: production code + fresh `dist/` builds + updated `TESTING_PLAN.md` + spec/doc sync (with Migration/Breaking Change note if public API changed).

Wait for Wave 1 completion, verify it reported clean compilation, then **kill** the Wave 1 subagent.

### 3. Wave 2 — Fresh Tester / Breaker

Invoke a fresh `adversarial-breaker` with:
- Paths to the modified service(s), `TESTING_PLAN.md`, and relevant `.ctx/` specs.
- Explicit rule: **DO NOT edit production `src/` files.**
- Explicit adversarial attack checklist covering:
  - Missing, empty, whitespace, malformed, tampered, expired, and oversized inputs.
  - Security bypasses (auth/RBAC, fail-open fallbacks, replay/concurrency races, prototype pollution, SSRF/XSS/header spoofing).
  - Zero-PII canary leak audit (no raw names, phones, emails, or IPs persisted in DBs, caches, or logs).
  - Regression & performance budgets.
- Required output: automated unit/integration test files + `TESTING_REPORT.md` containing strictly numbered findings (`#1`, `#2`, ...). Leave failing tests exposing real bugs **in place** (never weaken assertions to pass).

Wait for Wave 2 completion, read its summary, then **kill** the Wave 2 subagent.

### 4. Wave 3 — Fresh Bugfixer

Invoke a fresh `adversarial-bugfixer` with:
- Path to `TESTING_REPORT.md` and the failing adversarial test files.
- Explicit rule: **DO NOT delete, skip, or weaken valid adversarial tests.** (Only adjust a test if the test itself contains an explicit bug noted in the report.)
- Required verification: dependency-order rebuild + full per-package Vitest/Go test runs + `AGENTS.md` post-breaking-change checklist if public SDK/shared contracts changed.
- **Strict minimal reporting format:**
  ```text
  path/to/TESTING_REPORT.md
  #1: DONE
  #2: DONE
  #3: NOT DONE
  ```

Wait for Wave 3 completion, then **kill** the Wave 3 subagent.

### 5. Coordinator Closure

Run one final read-only verification command confirming:
- Clean `tsc` / `go build` across all touched packages (in dependency order).
- Passing per-package test suites (`Push-Location <pkg>; npx vitest run; Pop-Location` or `go test ./...`).
- All repo invariants in `AGENTS.md` hold (Zero-PII, bundle size `<= 14,336 B` gzipped for `fd.min.js`, no `globalThis.fetch` monkey-patching, live-key override rejection).

Return a concise final summary with the minimal `DONE` / `NOT DONE` status for every finding and clickable links to `TESTING_PLAN.md`, `TESTING_REPORT.md`, and modified files.
