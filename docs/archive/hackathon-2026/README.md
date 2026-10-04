# Archive: SANS Find Evil! 2026 hackathon material

This directory preserves documents written for the SANS **Find Evil!** hackathon
(April–June 2026). VALKYRIE was **not submitted**. The material is kept for
history only. It does **not** describe the current project or its direction.

The October 2026 audit, `docs/audit/2026-10-project-audit.md`, explains why each
of these documents is unreliable. In particular:

| File | Status |
|---|---|
| `sample-output/` | Outputs from April 2026 runs. They predate the verification, execution-ID, eval and cloud features. They do not conform to the finding template and cannot be scored by `eval/run_eval.py`. They contain wrong ATT&CK mappings, e.g. T1021.006 (WinRM) used for WMI, and T1003.006 (DCSync) for `sekurlsa::logonpasswords`. |
| `sample-output/TEST-001/logs/tool-execution.RECONSTRUCTED-NOT-A-CAPTURE.jsonl` | **Not a genuine audit log.** It matches neither the MCP server's log format nor the hook's. It references a Volatility plugin (`info`) and an `extract_strings` parameter (`pattern`) that never existed in this code. Every timestamp equals the previous timestamp plus the previous duration. It appears to have been reconstructed after the fact, and has been renamed so it cannot be mistaken for evidence of a real run. |
| `accuracy-report.md`, `sample-output/*/report/accuracy-report.md` | Self-assessed, with no answer key. Claims such as "0 hallucinated artifacts" and "100% verified correct" are not supported. |
| `architecture-diagram.md` | Describes "5 architectural layers" of evidence protection that were not actually enforced. See audit §2.2. |
| `devpost-submission.md`, `demo-recording-guide.md`, `live-run-runbook.md` | Hackathon submission drafts and runbooks. |
| `evidence-dataset-docs.md` | Dataset documentation written for the hackathon deliverables. |
| `sift-wsl-setup.md` | SIFT-on-WSL notes for the hackathon-era setup. Some statements, such as the Volatility binary fallbacks, were wrong at the time. |
| `2026-04-16-ai-adversary-detection-design.md` | Design notes for the "AI-adversary" technique protocol. Its heuristics have no baselines (audit §3.3). |

The code as it stood at the end of the hackathon is tagged `v0.1.0-hackathon`.
