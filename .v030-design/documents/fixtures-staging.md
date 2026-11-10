# v030/fixtures-staging/ (recovered: facts only)

State: not recovered, and withheld by design. Under the privacy gate, no excerpt content, file listing or personal-data note is reproduced here.

- Count: 81 data files, 957,323 bytes in total (staging agent's report, printed 2026-10-11T23:01:31Z). An earlier round had 64; 17 ScubaGear files were added after the verifier's findings.
- Also in the folder: README.md, NOTICE-lines.txt, provenance.json, SHA256SUMS and a licenses/ folder.
- Sources (six):
  - splunk-attack-data (Splunk attack_data, Apache-2.0)
  - splunk-botsv3 (Splunk BOTS v3, CC0-1.0)
  - invictus-o365-dataset (Invictus IR o365_dataset, CC-BY-4.0)
  - otrf-goldensaml-adfs-mail-access (OTRF Security-Datasets GoldenSAMLADFSMailAccess, MIT)
  - azure-sentinel-training-lab (Azure-Sentinel training lab, MIT)
  - cisa-scubagear (CISA ScubaGear sample report, CC0-1.0)
- Status: an independent verifier rebuilt all 81 excerpts from the pinned downloads and the hashes matched. The folder was judged not committable until a keyed re-pseudonymizer exists, because some Splunk dataset files carry no replacement statement and the Invictus excerpt holds real tenant records.
- The excerpts themselves exist only in the lost container. They can be re-made from the public sources by re-running the staging step.
