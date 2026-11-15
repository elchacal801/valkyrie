"""Schema-derived message trace fixtures: the EAC Enhanced summary report CSV file, built from the column list of the
modern EAC message trace page (https://learn.microsoft.com/exchange/monitoring/trace-an-email-message/
message-trace-modern-eac, "Enhanced summary reports", checked 2026-11-15). SYNTHETIC: no real report was read. The
page gives the column names and their meanings, not the quoting, the line ends or the layout of origin_timestamp, so
those are assumptions of these fixtures (every cell quoted, CRLF line ends, ISO 8601 times with Z); the values use
the page's examples (the message_id and network_message_id forms, the '<email address>##<status>' form of
Recipient_status) and documentation-range addresses (RFC 5737)."""

import csv
import io
from datetime import datetime, timedelta

HEADER = ["origin_timestamp", "sender_address", "Recipient_status", "message_subject", "total_bytes", "message_id",
          "network_message_id", "original_client_ip", "directionality", "connector_id", "delivery_priority"]
START = datetime(2026, 10, 1, 8, 0, 0)
SENDER = "jo@contoso.example"
RECIPIENT = "al@fabrikam.example"


def row(i: int, **over) -> dict:
    t = START + timedelta(minutes=i)
    r = {"origin_timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "sender_address": SENDER,
         "Recipient_status": f"{RECIPIENT}##Receive, Send", "message_subject": f"Quarterly report {i}",
         "total_bytes": str(20480 + i), "message_id": f"<d9683b4c-127b-413a-ae2e-{i:012x}@contoso.example>",
         "network_message_id": f"1341ac7b13fb42ab4d4408cf{i:08x}", "original_client_ip": "192.0.2.10",
         "directionality": "Outbound", "connector_id": "", "delivery_priority": "Normal"}
    r.update(over)
    return r


def rows(n: int, first: int = 0, **over) -> list:
    return [row(first + k, **over) for k in range(n)]


def csv_bytes(rows_: list, *, header: list | None = None, repeat_header_before: tuple = (),
              encoding: str = "utf-8") -> bytes:
    h = header or HEADER
    buf = io.StringIO(newline="")
    w = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    w.writerow(h)
    for k, r in enumerate(rows_):
        if k in repeat_header_before:
            w.writerow(h)
        w.writerow([r.get(c, "") for c in h])
    return buf.getvalue().encode(encoding)
