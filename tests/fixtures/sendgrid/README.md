# SendGrid test fixtures

`activity_schema_derived.csv` is **schema-derived, not a capture**. Its header follows the column list in SendGrid's
support article on the Email Activity CSV export (processed, message_id, event, api_key_id, recv_message_id,
credential_id, subject, from, email, asm_group_id, template_id, originating_ip, reason, outbound_ip, outbound_ip_type,
mx, attempt, url), which was read through search excerpts (see `docs/reference/sendgrid-evidence-sources.md`). The
values are invented: documentation IP ranges (RFC 5737), `.example` domains, and a UNIX-seconds `processed` value as
the article describes. Replace or supplement it with a sanitised real capture when one is available, and label that
file as a capture.

The unit tests in `tests/test_valkyrie_ir_sendgrid.py` also generate small synthetic files inline; those are
labelled synthetic where they are built.
