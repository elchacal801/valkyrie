# decisions.md (the design-v3 decisions file) (recovered)

Original size: 11,527 characters (printed at 2026-10-11T23:01:31Z). State: fragments only: 23 grep-matched lines (of about 130), three of them withheld under the privacy gate.

Markers: `[removed: privacy gate; present in log]` means the log holds the text but it is withheld here; `[not recovered]` means the log does not hold it.

## Passage 1: VERBATIM, grep-matched lines

Source: main-agent Bash `sed -n 1,200p decisions.md | grep -n -i 'open\|maintainer\|Q-2[0-9]\|Q-3[0-9]' | head -40` at 2026-10-11T23:01:35Z (tool_use ending `numJ4D5V`). Each line is prefixed with its line number; lines between them were not printed. Lines 113, 124 and 129 and two phrases (in lines 27 and 45) are withheld because they concern the planned test tenants and trials.

~~~~
3:## 1. Binding maintainer decisions and how design v3 applies them
16:| Q-1 Schedule | Superseded by MD-1; staffing is open as Q-20 |
27:| Q-12 Licensing, partner, [removed: privacy gate; present in log] | Accepted with MD-2 and MD-3; partner and capture-license parts continue as Q-23 and Q-27 |
28:| Q-13 Roadmap edits | Accepted; the roadmap changes give the exact edits and the dependent documents; dates follow Q-20 and Q-24 |
44:refused; 3.5 `license_return_gap` and P7 never "not accessed"; 4.1 horizon items synthetic only (Q-22); 4.4 and 6.4
45:Q-23; [removed: privacy gate; present in log]; 5.2 identity resolution in v0.3.0; 5.3 seed kinds; 6.1, 6.2, 6.5, 6.6
46:decided by MD-1; 6.3 Q-22; 6.7 host release v0.3.2 (Q-24, Q-25); 6.8 one tenant per case; 7 ten playbooks, the spine a
70:## 5. Further decisions in design v3 (the maintainer can overturn each)
94:13. Every v0.3.0 report, timeline manifest and pivot output opens with "valkyrie-ir 0.3.0 runs no detections. A result
107:## 6. Open for the maintainer
109:- **Q-20 Staffing.** Two engineers from 2026-11-09: v0.3.0 plan end 2027-03-10 (2027-03-23 with contingency, about
110:  March 2027), v0.3.1 2027-07-01 (2027-07-16, about July 2027). One maintainer: about July 2027 and about February 2028.
112:- **Q-21 Coverage-input snapshot kinds in v0.3.0** (+5 days). [Yes]
113: [removed: privacy gate; present in log]
114:- **Q-23 Lead-rate gate without a design partner.** [Publish "not measured on current-shape production data"; gate on
116:- **Q-24 Knock-on for v0.4 to v1.0.** Two engineers: v0.4 about November 2027, v0.5 about January 2028, v0.6 about
117:  March 2028, v1.0 about Q2 2028, v1.1 to v1.6 about Q3 2028 to Q4 2029. One maintainer: v0.4 about June 2028 to v1.0
119:- **Q-25 Host milestone M2** after 2026-12-08. [Yes]
120:- **Q-26 CLAUDE.md** when v0.3.0 work starts: `analyze_cloud_logs` leaves at v0.3.1; the v1.0 date; the recipient rule
122:- **Q-27 Capture license** and confirmation that MES and DFIR-O365RC output of our own runs is project data. [Apache-2.0;
124: [removed: privacy gate; present in log]
125:- **Q-29 (new) v0.2.0 reader check** before 2026-11-06 (1.5 days): older versions refuse cases with a newer
129: [removed: privacy gate; present in log]
~~~~

## Everything else

[not recovered] The decision table rows other than Q-1, Q-12 and Q-13; §2 to §4; items 1 to 12 and 14 onward of §5; the continuation lines of Q-23, Q-24, Q-26 and Q-27; and the end of the file.

## Related: the main agent's own note of what it accepted (2026-10-11T23:01:48Z, verbatim, privacy cuts marked)

~~~~
- M0 done: design v3 (out/design-v3.md), roadmap-changes.md, decisions.md copied to _keep/v030. Staged excerpts: scratchpad/v030/fixtures-staging (81 files,
  NOT committable until a keyed re-pseudonymizer exists; Splunk files lacking replacement statements + Invictus real-tenant excerpt need it).
  Design dates use human engineer-days: re-plan at our pace. Q-29: add a v0.2.0 reader check (older versions refuse newer cases) BEFORE v0.2.0 release.
  [removed: privacy gate; present in log] Accept Q-21,23,25,26,27(Apache-2.0 own captures),[removed: privacy gate; present in log].
~~~~
