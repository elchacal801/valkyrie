"""Generators of Email Logs API responses for the tests.

Schema-derived from tsg_logs_v3.json (twilio/sendgrid-oai, spec/json), not a capture: the shapes of the
``POST /v3/logs`` response (EmailLogsGetMessagesByFilterResponse, EmailLogsMessage), the ``GET /v3/logs/{id}``
response (EmailLogsGetMessageByIdResponse) and the events (EmailLogsEvent and its per-event schemas, the received
event among them), and the request body (EmailLogsGetMessagesByFilterRequest) follow that specification. Every value
is invented: RFC 5737 documentation addresses, .example domains, and IDs made in the documented formats
(sg_message_id like 'Xj5LmNkWSOqRbdvOpR34BA.recvd-85abf8d92c-3qfgp-2-7890E356-43C.1', its part before the first '.'
being the request's recv_msgid). Header blocks follow what 'curl -D' writes.
"""

import base64
import gzip
import hashlib
import json
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path

T0 = 1791244800   # 2026-10-06T00:00:00Z


def _b64(seed: str, n: int = 16) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(seed.encode()).digest()[:n]).decode().rstrip("=")


def recv_msgid(n: int) -> str:
    """A send request's ID (22 base64url characters)."""
    return _b64(f"request-{n}")


def sg_message_id(req: int, k: int) -> str:
    """The message ID of recipient k of request req: the request ID, '.recvd-', a host part and a counter."""
    return f"{recv_msgid(req)}.recvd-85abf8d92c-3qfgp-{req % 7}-7890E356-{k:X}.{k}"


def sg_event_id(seed: str) -> str:
    return _b64(f"event-{seed}")


def iso(ts: float, zone: str = "Z") -> str:
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    s = dt.strftime("%Y-%m-%dT%H:%M:%S") + (f".{dt.microsecond:06d}" if dt.microsecond else "")
    return s + zone


def search_message(mid: str, to: str, created: float | str, status: str = "delivered", subject: str = "Invoice",
                   frm: str = "billing@sender.example", **extra) -> dict:
    """An EmailLogsMessage (required: from_email, sg_message_id, subject, to_email, status,
    sg_message_id_created_at; optional: reason)."""
    m = {"from_email": frm, "sg_message_id": mid, "subject": subject, "to_email": to, "status": status,
         "sg_message_id_created_at": created if isinstance(created, str) else iso(created)}
    m.update(extra)
    return m


def search_response(messages: list[dict]) -> dict:
    return {"messages": messages}


def search_body(lo: float | str, hi: float | str, limit: int = 1000, subuser: str | None = None,
                statuses: list[str] | None = None, lo_op: str = ">=", hi_op: str = "<", extra: str = "") -> dict:
    """A search request body (query, limit, subusers)."""
    lo_s = lo if isinstance(lo, str) else iso(lo)
    hi_s = hi if isinstance(hi, str) else iso(hi)
    q = (f'sg_message_id_created_at {lo_op} TIMESTAMP "{lo_s}" AND sg_message_id_created_at {hi_op} '
         f'TIMESTAMP "{hi_s}"')
    if statuses:
        q += " AND status IN (" + ", ".join(f"'{s}'" for s in statuses) + ")"
    if extra:
        q += " AND " + extra
    body = {"query": q, "limit": limit}
    if subuser is not None:
        body["subusers"] = [subuser]
    return body


def received(req: int, ts: int, client_ip: str = "192.0.2.10", useragent: str = "sendgrid/6.12.5;python",
             protocol: str = "HTTP", recipient_count: int = 2, size: int = 4096, api_key_id: str | None = "kA1b2C3d4",
             api_version: str = "3", **extra) -> dict:
    """A ReceivedEvent: required event, recv_msgid, sg_event_id, timestamp, client_ip, protocol, recipient_count,
    size; optional api_key_id, api_version, reseller_id, useragent, v3_payload_details."""
    e = {"event": "received", "recv_msgid": recv_msgid(req), "sg_event_id": sg_event_id(f"recv-{req}"),
         "timestamp": ts, "client_ip": client_ip, "protocol": protocol, "recipient_count": recipient_count,
         "size": size, "api_version": api_version}
    if useragent is not None:
        e["useragent"] = useragent
    if api_key_id is not None:
        e["api_key_id"] = api_key_id
    e.update(extra)
    return e


def event(kind: str, ts: int, email: str, mid: str, seed: str = "", **extra) -> dict:
    """One of processed, delivered, deferred, bounce, dropped, open, click, spamreport, unsubscribe,
    group_unsubscribe, group_resubscribe, with the fields its schema requires."""
    e = {"event": kind, "email": email, "sg_message_id": mid, "sg_event_id": sg_event_id(f"{mid}-{kind}-{ts}-{seed}"),
         "timestamp": ts}
    if kind in ("processed", "delivered", "deferred", "dropped", "drop", "cancel_drop"):
        e["smtp-id"] = f"<{mid.split('.')[0]}@ismtpd-555>"
    if kind == "delivered":
        e.update(ip="198.51.100.25", response="250 2.0.0 OK", tls=1)
    if kind == "deferred":
        e.update(ip="198.51.100.25", response="421 try again later", attempt="0")
    if kind == "bounce":
        e.update(ip="198.51.100.25", type="bounce", reason="550 5.1.1 unknown user", status="5.1.1",
                 bounce_classification="Invalid Address")
    if kind in ("dropped", "drop"):
        e.update(reason="Bounced Address")
    if kind in ("open", "click"):
        e.update(ip="203.0.113.77", useragent="Mozilla/5.0 (recipient mail client)")
    if kind == "click":
        e["url"] = "https://link.sender.example/track?id=1"
    if kind == "unsubscribe":
        e["date"] = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")
    e.update(extra)
    return e


def detail(mid: str, to: str, events: list[dict], api_key_id: str = "kA1b2C3d4", client_ip: str = "192.0.2.10",
               status: str = "delivered", subject: str = "Invoice", frm: str = "billing@sender.example",
               **extra) -> dict:
    """An EmailLogsGetMessageByIdResponse (required: api_key_id, events, from_email, sg_message_id, client_ip,
    status, subject, to_email; optional here: outbound_ip, outbound_ip_type)."""
    d = {"from_email": frm, "sg_message_id": mid, "subject": subject, "to_email": to, "status": status,
         "api_key_id": api_key_id, "client_ip": client_ip, "outbound_ip": "198.51.100.25",
         "outbound_ip_type": "dedicated", "events": events}
    d.update(extra)
    return d


def error_body(message: str = "Too many requests; capacity limit exceeded") -> dict:
    return {"errors": [{"message": message}]}


def header_block(status: int = 200, date: float | None = None, proxy: bool = False, ratelimit: bool = True,
                 extra: dict | None = None) -> str:
    """A response header block as 'curl -D' writes it (CRLF line ends, a blank line at the end); with ``proxy``,
    the proxy's 'Connection established' block before it."""
    when = datetime.fromtimestamp(date if date is not None else T0 + 86400, tz=timezone.utc)
    lines = []
    if proxy:
        lines += ["HTTP/1.1 200 Connection established", ""]
    lines += [f"HTTP/2 {status}", "server: nginx", f"date: {format_datetime(when, usegmt=True)}",
              "content-type: application/json"]
    if ratelimit:
        lines += ["x-ratelimit-limit: 600", "x-ratelimit-remaining: 599", "x-ratelimit-reset: 1791331260"]
    for k, v in (extra or {}).items():
        lines.append(f"{k}: {v}")
    lines.append("")
    return "\r\n".join(lines) + "\r\n"


def write_pull(folder: Path, name: str, responses: list, bodies: list | None = None, lines: list[str] | None = None,
               headers: list[str] | None = None, gz: bool = False, joiner: str = "\n", pretty: bool = False) -> Path:
    """Write responses as one file (one JSON value per response, as appending curl outputs gives) with its
    NAME.request.json, NAME.request.txt and NAME.headers.txt."""
    folder.mkdir(parents=True, exist_ok=True)
    text = joiner.join(json.dumps(r, indent=2 if pretty else None) for r in responses) + "\n"
    path = folder / (name + (".json.gz" if gz else ".json"))
    if gz:
        path.write_bytes(gzip.compress(text.encode("utf-8"), mtime=0))
    else:
        path.write_text(text, encoding="utf-8")
    if bodies is not None:
        (folder / f"{name}.request.json").write_text("".join(json.dumps(b) + "\n" for b in bodies), encoding="utf-8")
    if lines is not None:
        (folder / f"{name}.request.txt").write_text("".join(x + "\n" for x in lines), encoding="utf-8")
    if headers is not None:
        (folder / f"{name}.headers.txt").write_text("".join(headers), encoding="utf-8")
    return path


def scenario(requests: int = 3, per_request: int = 2, start: int = T0, step: int = 60, domain: str = "harbor.example",
             key: str = "kA1b2C3d4", ip: str = "192.0.2.10", ua: str = "sendgrid/6.12.5;python") -> dict:
    """A consistent small case: per request, ``per_request`` recipients, each message processed then delivered one
    second later. Returns the activity CSV rows, the search messages, the details and the request times."""
    rows, msgs, details = [], [], []
    for q in range(requests):
        ts = start + q * step
        for k in range(per_request):
            mid = sg_message_id(q, k)
            to = f"user{q}x{k}@{domain}"
            rows.append({"processed": ts, "message_id": mid, "event": "processed", "api_key_id": "",
                         "recv_message_id": recv_msgid(q), "subject": "Invoice", "from": "billing@sender.example",
                         "email": to, "originating_ip": ip, "outbound_ip": "", "outbound_ip_type": ""})
            rows.append({"processed": ts + 1, "message_id": mid, "event": "delivered", "api_key_id": "",
                         "recv_message_id": recv_msgid(q), "subject": "Invoice", "from": "billing@sender.example",
                         "email": to, "originating_ip": "", "outbound_ip": "198.51.100.25",
                         "outbound_ip_type": "dedicated"})
            msgs.append(search_message(mid, to, ts + 0.25, "delivered"))
            details.append(detail(mid, to, [
                received(q, ts, client_ip=ip, useragent=ua, recipient_count=per_request, api_key_id=key),
                event("processed", ts, to, mid), event("delivered", ts + 1, to, mid, response="250 2.0.0 OK")],
                api_key_id=key, client_ip=ip))
    return {"rows": rows, "messages": msgs, "details": details}


CSV_HEADER = ["processed", "message_id", "event", "api_key_id", "recv_message_id", "subject", "from", "email",
              "originating_ip", "outbound_ip", "outbound_ip_type"]


def write_csv(path: Path, rows: list[dict]) -> Path:
    import csv
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(CSV_HEADER)
        for r in rows:
            w.writerow([r.get(c, "") for c in CSV_HEADER])
    return path


def day(ts: int) -> str:
    return (datetime(1970, 1, 1) + timedelta(seconds=ts)).strftime("%Y-%m-%d")
