# Event Webhook signature test vectors

Third-party test vectors for `valkyrie_ir.sendgrid.webhook.signature`, kept as published. The tests read them from
these files; nothing is fetched when the tests run.

| File | Source | License |
|---|---|---|
| `sdk_vectors.json` | The values of `test/unit/test_eventwebhook.py` in `sendgrid/sendgrid-python` (commit `76788e70a76b11ce2990821f190e52f887ab9ed6`): one public key, signature, timestamp and payload that SendGrid signed, and the key, signature, payload and timestamp of the SDK's four negative cases. `sendgrid/sendgrid-go` (`helpers/eventwebhook/eventwebhook_test.go`, commit `0f2bb79e71b9d73e40cb19a827089ed1252ab1d1`) holds the same valid case. `body_b64` is the payload the SDK test builds, in base64; the `source`, `license` and `about` keys are added here. | MIT, Copyright (C) 2025, Twilio SendGrid, Inc. The license text is in `LICENSE.sendgrid-python.txt`. |
| `wycheproof_ecdsa_secp256r1_sha256_test.json` | `testvectors_v1/ecdsa_secp256r1_sha256_test.json` of Project Wycheproof (`C2SP/wycheproof`, commit `d5f724a21e449bbf8f142e032a6bf86884f2851c`), unchanged: 484 ECDSA verification cases over P-256 with SHA-256 and DER signatures, 174 valid and 310 invalid. | Apache License 2.0 (the text is the repository's `LICENSE`). |
| `LICENSE.sendgrid-python.txt` | The `LICENSE` file of `sendgrid/sendgrid-python` at the commit above. | |

The events in `sdk_vectors.json` are the only data in the test suite that SendGrid signed. Every other Event Webhook
fixture is built in the tests from the field lists of SendGrid's Event Webhook reference
(<https://www.twilio.com/docs/sendgrid/for-developers/tracking-events/event>, read on 2026-11-10), with invented
values, and signed with test keys by `tests/sg_webhook_sign.py`.
