# Persistent Learning Loop

Run investigation iterations on the **same evidence** until *verifiable* success
criteria are met or progress stagnates — preserving the result the loop starts from and
every iteration, so the starting and final results can be compared, with full execution
traces preserved.

The loop **reuses** the existing `--iterate` machinery (Phase-3+ re-run),
`self-correction.md` and `verification.md`. It never uses ground truth.

---

## Invocation

```
/investigate --loop <case-id> [--max-iterations N]
```

- `--max-iterations N` — hard stop (default **5**) so the loop always terminates.

There is no ground-truth option. Ground truth is **never** shown to the agent: you must
not read a ground-truth file (e.g. anything under `eval/ground_truth/`) or any
`eval/run_eval.py` output, before, during or after the loop. If the invocation includes
`--truth <path>` (an older form), do not open that path; tell the user that benchmark
scoring is done by the operator after the loop (see "Operator scoring" below) and
continue without it. Scoring between iterations and steering toward missed items would
be training on the test set.

---

## What "improvement" means here (verifiable, not subjective)

Each iteration computes signals that are grounded in tool re-execution, so progress
is auditable rather than the model simply asserting it got better:

| Signal | Definition | Direction |
|--------|------------|-----------|
| `grounded_ratio` | CONFIRMED ÷ asserted findings (from the verification ledger) | ↑ better |
| `unverified` | count of asserted-but-ungrounded findings | ↓ better |
| `open_high_issues` | unresolved Layer-1/Layer-2 HIGH self-correction issues | ↓ better |
| `kill_chain_coverage` | phases evidenced **or** explicitly marked absent ÷ 7 | ↑ better |

These are the only progress signals. Precision, recall or F1 against ground truth are
never computed, estimated or recorded during the loop; an operator computes them after
the loop from the preserved findings files.

---

## Loop algorithm

```
n = (highest existing N in synthesis.vN.json or report/findings.vN.json) + 1   # 1 on a fresh case
0. Preserve the starting result, once, before the first iteration. If synthesis.json
   exists and differs from the highest-numbered synthesis.vN.json, or there is none
   (compare with sha256sum), it is a result nothing has preserved yet: the initial
   investigation's, or an --iterate run's. Preserve whichever of the three files in
   step 4 exist as iteration n, copying report/findings.json as it is. Append a progress
   record for it with decision BASELINE, its signals computed from its verification
   ledger, or null when Phase 5 has not run on it (never estimate them). Then n += 1.
repeat:
  1. Re-run the investigation from Phase 3 (as --iterate does, but skip its archive
     step: step 4 below preserves each iteration) → synthesis.json + findings
  2. Phase 5: self-correction.md, then verification.md → verification-ledger.json
  3. Compute the signals above from the verification ledger and self-correction output
  4. Preserve iteration n (never modify these files afterwards):
       - copy synthesis.json to synthesis.v<n>.json
       - write this iteration's findings to report/findings.v<n>.json as a JSON array in
         templates/finding-template.json format: each finding with its verification
         block and every concrete artifact it asserts (path, process, IP, registry key,
         hash) in its `artifacts` array, as the template requires
       - copy corrections/verification-ledger.json to corrections/verification-ledger.v<n>.json
  5. Append one record to logs/progress.jsonl (schema below)
  6. SUCCESS?  grounded_ratio == 1.0 (no UNVERIFIED asserted findings)
              AND open_high_issues == 0
              AND every kill-chain phase is evidenced or explicitly marked absent
              → stop (decision = SUCCESS)
  7. STAGNATED?  no new CONFIRMED finding since last iteration
              AND unverified did not decrease
              → stop (decision = STAGNATED)
  8. this loop has run max-iterations iterations (the BASELINE does not count)
     → stop (decision = MAX_ITERATIONS)
  9. otherwise: set next_focus from the open items (see below), n += 1, continue
```

### Deriving `next_focus` (how the agent course-corrects)

The next iteration is **targeted**, not a blind re-run. Build the focus list from the
current iteration's open items, in priority order:

1. **UNVERIFIED asserted findings** → re-run the specific technique that can ground
   them (e.g. re-run `netscan` to confirm a claimed C2), or remove the claim if a
   second grounded attempt still fails. Record a removal as a correction (see
   `self-correction.md`); never drop a claim silently.
2. **Open HIGH self-correction issues** → address the temporal/artifact inconsistency.
3. **Missing kill-chain phases** → add the technique that best covers the gap
   (e.g. add `logs` for an un-evidenced Lateral Movement phase), or record the phase
   as absent when the evidence does not cover it.
4. **Contradictions** flagged by `artifact-correlation.md` → re-derive both sides.

Record `next_focus` in the progress record so a reviewer can see *why* the approach
changed between iterations.

---

## `logs/progress.jsonl` — one record per iteration

```json
{
  "iteration": 1,
  "timestamp": "<ISO-8601>",
  "techniques_run": ["timeline", "memory", "persistence"],
  "findings": {"total": 7, "confirmed": 4, "inferred": 2, "unverified": 1},
  "grounded_ratio": 0.80,
  "open_high_issues": 1,
  "corrections_applied": 2,
  "kill_chain_coverage": "5/7 evidenced, 1 marked absent",
  "preserved": {"synthesis": "synthesis.v1.json", "findings": "report/findings.v1.json",
                "verification_ledger": "corrections/verification-ledger.v1.json"},
  "cost": {"wall_clock_seconds": 142.7, "tokens": {"total": 93330}},
  "decision": "CONTINUE",
  "next_focus": "re-run netscan to ground F-002 (claimed C2); add logs technique for Lateral Movement"
}
```

A record for the starting result (step 0) has `decision: "BASELINE"`. The final record's
`decision` is one of `SUCCESS | STAGNATED | MAX_ITERATIONS`.

---

## Report integration

After the loop ends, the report's **Persistent Learning Loop** section summarizes
`progress.jsonl`:

- a per-iteration table of the signals above,
- the **start → final** delta for `grounded_ratio`, `unverified` and `open_high_issues`,
  where start is the result this loop started from: the BASELINE record when step 0
  wrote one; otherwise the already-preserved record whose synthesis.vN.json matches
  synthesis.json at the start (an earlier loop's last iteration); otherwise, when there
  was no starting result, this loop's first iteration. Never use a record from before
  that point,
- the terminal `decision` and a one-line rationale.

The report contains no accuracy figures against ground truth.

Full execution traces are preserved across iterations by the per-iteration files from
steps 0 and 4, `logs/progress.jsonl`, and the `execution_id`-stamped `logs/tool-execution.jsonl`.

---

## Operator scoring (after the loop; never run by the agent)

For benchmark runs, the operator scores each preserved iteration once the loop has
ended, writing results outside the case directory so that a later `--resume` or
`--loop` cannot read them:

```bash
for f in <case directory>/report/findings.v*.json; do
  python eval/run_eval.py --findings "$f" --truth <ground_truth.json> \
    --out <results dir outside /cases>/"$(basename "$f" .json)"
done
```

Score the `report/findings.vN.json` files, not `synthesis.vN.json`: Phase 4 synthesis
findings have no `artifacts`, `iocs` or `verification` fields, so `run_eval.py` would see
no asserted claims in them and could never count a fabricated artifact.

---

## Guards

- The loop **always terminates** (success, stagnation, or `--max-iterations`).
- It never edits evidence; iterations only re-run read-only forensic techniques.
- A monotonic **regression guard**: if an iteration's `grounded_ratio` *drops* versus
  the previous record's, restore the files listed in that record's `preserved`
  (`synthesis.v<n-1>.json`, `report/findings.v<n-1>.json`,
  `corrections/verification-ledger.v<n-1>.json`) as the authoritative `synthesis.json`,
  `report/findings.json` and `corrections/verification-ledger.json`, regenerate the report
  (Phase 6) from the restored files, and stop (decision = STAGNATED) — the loop never ships
  a worse result than it already had. A BASELINE record whose `grounded_ratio` is null has
  nothing to compare: the guard does not apply to the iteration after it.
- Loop state lives entirely in the case directory, so `--resume`/`--loop` can continue
  an interrupted run.
