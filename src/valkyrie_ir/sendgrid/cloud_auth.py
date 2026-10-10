"""Endpoints, credentials and request signing for Claude on Amazon Bedrock and Google Vertex AI (enrich-run).

Standard library only: no AWS or Google SDK.

- ``bedrock``: Bedrock Runtime InvokeModel, ``POST https://bedrock-runtime.<region>.amazonaws.com/model/<id>/invoke``.
  A Bedrock API key from AWS_BEARER_TOKEN_BEDROCK is sent as ``Authorization: Bearer``; otherwise the request is
  signed with AWS Signature Version 4 (service ``bedrock``) from AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and, for
  temporary credentials, AWS_SESSION_TOKEN. The region comes from --region, AWS_REGION or AWS_DEFAULT_REGION.
- ``vertex``: Vertex AI rawPredict, ``POST https://<region>-aiplatform.googleapis.com/v1/projects/<project>/locations/
  <region>/publishers/anthropic/models/<model>:rawPredict`` (``global``, ``us`` and ``eu`` have their own hosts). The
  OAuth access token comes from GOOGLE_OAUTH_ACCESS_TOKEN, or from ``gcloud auth print-access-token`` (run without a
  shell, with stdin closed, a timeout and a cap on what it prints, again every TOKEN_REFRESH_SECONDS so that a long run
  keeps a valid token; a renewal that fails raises TokenError, which llm.run retries and then stops on).
  The project comes from --project, GOOGLE_CLOUD_PROJECT or CLOUDSDK_CORE_PROJECT; the region from --region or
  CLOUD_ML_REGION.

Every credential read or obtained here (keys, secret keys, session tokens, OAuth tokens) and every recent signature is
remembered in this process only (``secrets()``). llm applies the API key's rule to them: one of llm.SECRET_KEY_MIN
characters or more is a secret, so a reply that contains it is refused, and ``llm.scrub`` replaces it by
``<credential>`` in error messages, transcripts and the audit log. Nothing here writes a file or prints.
"""

import hashlib
import hmac
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.parse
from collections import deque

from valkyrie_ir.case import CaseError

PROVIDERS = ("bedrock", "vertex")
BEDROCK_VERSION = "bedrock-2023-05-31"     # "anthropic_version" in the body of a Bedrock request
VERTEX_VERSION = "vertex-2023-10-16"       # "anthropic_version" in the body of a Vertex AI request
GCLOUD_TIMEOUT = 60.0                      # seconds for 'gcloud auth print-access-token'
GCLOUD_MAX_OUTPUT = 64 * 1024              # bytes it may print (an access token is a few KB)
TOKEN_REFRESH_SECONDS = 120.0              # ask gcloud again when its token is older than this
MODEL_HINT = {"bedrock": "a Bedrock model ID or inference profile ID, as the Bedrock console lists it",
              "vertex": "the Claude model ID as Vertex AI Model Garden lists it"}
_REGION = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
_PROJECT = re.compile(r"[a-z0-9][a-z0-9.:-]{0,99}\Z")
_MODEL = re.compile(r"[A-Za-z0-9._:@/+-]{1,256}\Z")

_SECRETS: set[str] = set()
_SIGNATURES: deque = deque(maxlen=8)


class TokenError(CaseError):
    """gcloud gave no usable access token. Before anything is sent this ends the command like any CaseError; during
    a run (a renewal) llm.run retries it and then stops the run, keeping the answers received."""


def remember(value: str | None) -> None:
    """Keep ``value`` for llm's secret checks (llm leaves out values shorter than llm.SECRET_KEY_MIN)."""
    if value:
        _SECRETS.add(value)


def secrets() -> list[str]:
    """Every credential and recent signature this process has used, longest first."""
    return sorted(_SECRETS | set(_SIGNATURES), key=len, reverse=True)


def _env(name: str) -> str | None:
    """A credential from the environment. One with a character an HTTP header cannot hold is refused unshown."""
    value = os.environ.get(name)
    if not value:
        return None
    if any(not 0x21 <= ord(ch) <= 0x7e or ch in "\"\\" for ch in value):
        raise CaseError(f"{name} contains a character a credential cannot hold (a line break, carriage return, tab, "
                        f"space, quote, backslash or non-ASCII character); the value is not shown. Set it again "
                        f"without it")
    remember(value)
    return value


def _pick(given: str | None, names: tuple[str, ...]) -> tuple[str | None, str]:
    if given:
        return given, ""
    for name in names:
        if os.environ.get(name):
            return os.environ[name], name
    return None, ""


# ----- endpoints ------------------------------------------------------------------------------------------------------

def vertex_host(region: str) -> str:
    if region == "global":
        return "aiplatform.googleapis.com"
    if region in ("us", "eu"):   # multi-region endpoints
        return f"aiplatform.{region}.rep.googleapis.com"
    return f"{region}-aiplatform.googleapis.com"


def endpoint(provider: str, region: str | None, project: str | None) -> dict:
    """{"region", "url"} (and "project" for vertex) from the options and the environment; refuses what is missing."""
    if provider == "bedrock":
        if project:
            raise CaseError("--project applies to --provider vertex only")
        region, src = _pick(region, ("AWS_REGION", "AWS_DEFAULT_REGION"))
        if not region:
            raise CaseError("no AWS region: pass --region (for example --region us-east-1) or set AWS_REGION or "
                            "AWS_DEFAULT_REGION")
    else:
        region, src = _pick(region, ("CLOUD_ML_REGION",))
        if not region:
            raise CaseError("no Google Cloud region: pass --region (for example --region global) or set "
                            "CLOUD_ML_REGION")
    if not _REGION.match(region) or len(region) > 64:
        raise CaseError(f"{src or '--region'} {region[:80]!r} is not a region name (lower-case letters, digits and "
                        f"hyphens)")
    if provider == "bedrock":
        return {"region": region, "url": f"https://bedrock-runtime.{region}.amazonaws.com"}
    project, psrc = _pick(project, ("GOOGLE_CLOUD_PROJECT", "CLOUDSDK_CORE_PROJECT"))
    if not project:
        raise CaseError("no Google Cloud project: pass --project PROJECT_ID or set GOOGLE_CLOUD_PROJECT")
    if not _PROJECT.match(project):
        raise CaseError(f"{psrc or '--project'} {project[:80]!r} is not a Google Cloud project ID")
    return {"region": region, "project": project, "url": f"https://{vertex_host(region)}"}


def check_model(provider: str, model: str) -> None:
    if not _MODEL.match(model) or model in (".", ".."):
        raise CaseError(f"--model {model[:80]!r} is not a {provider} model ID ({MODEL_HINT[provider]})")


def bedrock_path(model: str) -> str:
    # ':' stays as it is; '/' (in an inference profile ARN) is percent-encoded.
    return f"/model/{urllib.parse.quote(model, safe=':')}/invoke"


def vertex_path(project: str, region: str, model: str) -> str:
    return (f"/v1/projects/{urllib.parse.quote(project, safe=':')}/locations/{region}/publishers/anthropic/models/"
            f"{urllib.parse.quote(model, safe='@:')}:rawPredict")


# ----- AWS Signature Version 4 ----------------------------------------------------------------------------------------

def host_header(url: str) -> str:
    """The Host header for ``url``: lower-case host, port only when it is not the scheme's default."""
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    if parts.port and parts.port != {"https": 443, "http": 80}.get(parts.scheme):
        host += f":{parts.port}"
    return host


def canonical_request(method: str, url: str, headers: dict, body: bytes) -> tuple[str, str]:
    """(canonical request, signed header names) for SigV4. ``headers`` are the headers to sign; names any case.

    The path is URI-encoded once more as sent (every service but S3 signs a doubly encoded path); query parameters
    are sorted by name and value; header values are trimmed with inner runs of spaces collapsed; the payload is
    signed as its SHA-256."""
    parts = urllib.parse.urlsplit(url)
    path = urllib.parse.quote(parts.path or "/", safe="/~")
    pairs = sorted(p.partition("=")[::2] for p in parts.query.split("&")) if parts.query else []
    query = "&".join(f"{k}={v}" for k, v in pairs)
    lower: dict[str, str] = {}
    for name, value in headers.items():
        lower[name.lower().strip()] = " ".join(str(value).split())
    names = sorted(lower)
    signed = ";".join(names)
    canon = "".join(f"{n}:{lower[n]}\n" for n in names)
    return "\n".join([method.upper(), path, query, canon, signed, hashlib.sha256(body).hexdigest()]), signed


def string_to_sign(amz_date: str, scope: str, creq: str) -> str:
    return "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(creq.encode("utf-8")).hexdigest()])


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def sign_v4(method: str, url: str, headers: dict, body: bytes, region: str, service: str, access_key: str,
            secret_key: str, session_token: str | None = None, amz_date: str | None = None) -> dict:
    """``headers`` plus host, x-amz-date, x-amz-security-token (with a session token) and authorization, all signed.

    Send exactly these headers with exactly ``body``."""
    amz_date = amz_date or time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    out = {k.lower(): v for k, v in headers.items()}
    out["host"] = host_header(url)
    out["x-amz-date"] = amz_date
    if session_token:
        out["x-amz-security-token"] = session_token
    creq, signed = canonical_request(method, url, out, body)
    scope = f"{amz_date[:8]}/{region}/{service}/aws4_request"
    key = _hmac(_hmac(_hmac(_hmac(f"AWS4{secret_key}".encode("utf-8"), amz_date[:8]), region), service),
                "aws4_request")
    signature = hmac.new(key, string_to_sign(amz_date, scope, creq).encode("utf-8"), hashlib.sha256).hexdigest()
    out["authorization"] = (f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, "
                            f"Signature={signature}")
    return out


# ----- credentials ----------------------------------------------------------------------------------------------------

class BedrockAuth:
    """A Bedrock API key (AWS_BEARER_TOKEN_BEDROCK), or AWS access keys for SigV4."""

    def __init__(self, region: str):
        self.region = region
        self._token = _env("AWS_BEARER_TOKEN_BEDROCK")
        if self._token:
            self.method = "Bedrock API key (AWS_BEARER_TOKEN_BEDROCK)"
            return
        ak, sk = _env("AWS_ACCESS_KEY_ID"), _env("AWS_SECRET_ACCESS_KEY")
        if not ak and not sk:
            raise CaseError("no AWS credentials: set AWS_BEARER_TOKEN_BEDROCK (a Bedrock API key), or "
                            "AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (and AWS_SESSION_TOKEN for temporary "
                            "credentials) in the environment")
        if not ak or not sk:
            raise CaseError(f"{'AWS_SECRET_ACCESS_KEY' if ak else 'AWS_ACCESS_KEY_ID'} is not set; AWS access keys "
                            f"need both AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY")
        self._keys = (ak, sk, _env("AWS_SESSION_TOKEN"))
        self.method = "AWS Signature Version 4 (AWS_ACCESS_KEY_ID" + (", AWS_SESSION_TOKEN)" if self._keys[2] else ")")

    def headers(self, method: str, url: str, body: bytes) -> dict:
        if self._token:
            return {"authorization": f"Bearer {self._token}"}
        ak, sk, st = self._keys
        out = sign_v4(method, url, {"content-type": "application/json"}, body, self.region, "bedrock", ak, sk, st)
        _SIGNATURES.append(out["authorization"].rsplit("Signature=", 1)[1])
        return out


class VertexAuth:
    """An OAuth access token from GOOGLE_OAUTH_ACCESS_TOKEN (used as given) or from gcloud (asked again when old)."""

    def __init__(self, region: str, project: str):
        self.region, self.project = region, project
        self._token = _env("GOOGLE_OAUTH_ACCESS_TOKEN")
        self._gcloud = None
        if self._token:
            self.method = "OAuth access token (GOOGLE_OAUTH_ACCESS_TOKEN)"
            return
        self._gcloud = shutil.which("gcloud")
        if not self._gcloud:
            raise CaseError("no Google Cloud access token: set GOOGLE_OAUTH_ACCESS_TOKEN, or install the Google Cloud "
                            "CLI (gcloud was not found on PATH) and sign in with 'gcloud auth login'")
        self.method = "OAuth access token (gcloud auth print-access-token)"
        self._fetch()

    def _fetch(self) -> None:
        cmd = "'gcloud auth print-access-token'"
        try:
            code, out = _run_capped([self._gcloud, "auth", "print-access-token"], GCLOUD_TIMEOUT, GCLOUD_MAX_OUTPUT)
        except subprocess.TimeoutExpired:
            raise TokenError(f"{cmd} did not finish within {GCLOUD_TIMEOUT:g} seconds; run it in a terminal to see "
                             f"why, or set GOOGLE_OAUTH_ACCESS_TOKEN") from None
        except OSError as e:
            raise TokenError(f"{cmd} could not be run ({type(e).__name__}); check the Google Cloud CLI installation, "
                             f"or set GOOGLE_OAUTH_ACCESS_TOKEN") from None
        if out is None:
            raise TokenError(f"{cmd} printed more than {GCLOUD_MAX_OUTPUT // 1024} KiB, which is not an access token; "
                             f"it was stopped and what it printed is not shown")
        if code != 0:
            raise TokenError(f"{cmd} failed with exit code {code}; run it in a terminal to see why (for example "
                             f"'gcloud auth login' may be needed), or set GOOGLE_OAUTH_ACCESS_TOKEN")
        token = out.decode("ascii", "replace").strip()
        if not token:
            raise TokenError(f"{cmd} printed no access token; run it in a terminal to see why")
        if any(not 0x21 <= ord(ch) <= 0x7e or ch in "\"\\" for ch in token):
            raise TokenError(f"{cmd} printed something that is not an access token; it is not shown")
        remember(token)
        self._token, self._at = token, time.monotonic()

    def headers(self) -> dict:
        if self._gcloud and time.monotonic() - self._at >= TOKEN_REFRESH_SECONDS:
            self._fetch()
        return {"authorization": f"Bearer {self._token}"}


def _run_capped(argv: list[str], timeout: float, cap: int) -> tuple[int, bytes | None]:
    """Run ``argv`` without a shell, with no input and stderr discarded: (exit code, stdout), or (exit code, None)
    when it printed more than ``cap`` bytes, in which case it is killed at once. Raises subprocess.TimeoutExpired
    when it has not exited and closed stdout within ``timeout`` seconds (it is killed), and OSError when it cannot
    be started. Never holds more than about ``cap`` bytes of output in memory."""
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            shell=False)
    buf = bytearray()

    def read() -> None:   # a thread, so that the time limit holds also while nothing is printed (any platform)
        try:
            while len(buf) <= cap:
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                buf.extend(chunk)
        except (OSError, ValueError):
            pass
        finally:
            proc.stdout.close()

    deadline = time.monotonic() + timeout
    reader = threading.Thread(target=read, name="gcloud-output", daemon=True)
    try:
        reader.start()
        reader.join(timeout)
        if reader.is_alive():   # still printing, or a child of it holds stdout open
            raise subprocess.TimeoutExpired(argv, timeout)
        if len(buf) > cap:
            return proc.poll() or 0, None
        return proc.wait(max(deadline - time.monotonic(), 0.001)), bytes(buf)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def credentials(provider: str, where: dict) -> "BedrockAuth | VertexAuth":
    if provider == "bedrock":
        return BedrockAuth(where["region"])
    return VertexAuth(where["region"], where["project"])
