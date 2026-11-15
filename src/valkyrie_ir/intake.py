"""The intake driver, independent of the source type: every file is hashed before it is read, gzip and zip
containers are opened within size limits, files read with an evidence file (sidecars) are recorded, members that
were not parsed are tried again, and the manifest entries are built and committed one file at a time. Working
copies and partial extractions left by a failed or interrupted intake are removed (remove_work_files,
remove_extraction_leftovers).

What depends on the source type comes from ``reader``, an object with these methods:

- ``check_options(opts)``: refuse an option that does not fit the source type;
- ``source(name)``: the source type (its ``name``, ``zip_ok`` and ``repeat_ok``);
- ``reads_sidecars(name)`` and ``is_sidecar(path)``: whether the source type reads sidecars, and whether a file is
  named like one (it is then not taken in on its own);
- ``redact(text)``: ``text`` with what case.json and the audit log must not record (an e-mail address or an API
  key value) masked;
- ``parse_one(con, path, comp, stats, entry, opts, label)``: parse one file into the store; returns its entry;
- ``member_kind(path, opts, label)``: (compression, reason a zip member is not parsed, or None);
- ``parse_options(opts)``: the options that decide how a file is parsed (recorded on members that were not parsed);
- ``check_maps(entries, opts, label)``: refuse column mappings that no member used.

``sendgrid.ingest`` defines the SendGrid reader (``READER``) and re-exports the names of this module.
"""

import contextvars
import gzip
import hashlib
import os
import re
import shutil
import stat
import tempfile
import zipfile
import zlib
from pathlib import Path

from valkyrie_ir.audit import utc_now
from valkyrie_ir.case import Case, CaseError, _inside, raise_if_interrupted

MAX_BLANK_POSITIONS = 1_000_000
# The largest compression ratio (uncompressed size / compressed size) of a zip member or a gzip stream. Deflate
# cannot exceed about 1,032, so a stream above this is not an export.
MAX_RATIO = 1000
ZIP_MAX_RATIO = MAX_RATIO
ZIP_METHODS = {zipfile.ZIP_STORED: "stored", zipfile.ZIP_DEFLATED: "deflate", zipfile.ZIP_BZIP2: "bzip2",
               zipfile.ZIP_LZMA: "lzma"}
_GLOB_CHARS = set("*?[]{}")
METADATA_KEYS = ("requested_start", "requested_end", "filter", "received_from", "collected_utc", "note")
MAX_SIDECAR_BYTES = 1024 * 1024


class IntakeError(CaseError):
    pass


class DecompressionLimit(IntakeError):
    """A gzip stream over a decompression limit (MAX_RATIO, or --max-uncompressed-gb during intake). It refuses the
    file, and the zip that holds it, rather than being recorded as a member that was not parsed."""


# The most bytes a gzip stream may decompress to: set by intake() from --max-uncompressed-gb (None elsewhere: verify
# and the report read evidence whose content its SHA-256 fixes, and only MAX_RATIO applies there).
_DECOMPRESSED_LIMIT: contextvars.ContextVar = contextvars.ContextVar("valkyrie_decompressed_limit", default=None)


# ----- byte-level scans ------------------------------------------------------------------------------------------

class _Lines:
    """Line-break statistics over a stream of chunks (bytes, or str for decoded UTF-16).

    Counts line feeds and carriage returns, and blank lines (with their physical line numbers) for both line-ending
    conventions at once: in LF mode a blank line is empty or a lone CR (from CRLF), in CR mode it is empty.
    """

    def __init__(self, text: bool):
        self.NL, self.CR = ("\n", "\r") if text else (b"\n", b"\r")
        self.tail = "" if text else b""
        self.last = self.tail
        self.nl = self.cr = self.size = 0
        self.blank = {"lf": 0, "cr": 0}
        self.positions: dict[str, list[int]] = {"lf": [], "cr": []}
        self.truncated = {"lf": False, "cr": False}

    def feed(self, chunk) -> None:
        if not chunk:
            return
        nl, cr = self.NL, self.CR
        joined = self.tail + chunk
        t = len(self.tail)
        n_nl, n_cr = chunk.count(nl), chunk.count(cr)
        has_cr = n_cr or cr in self.tail
        if n_nl:
            self._blanks("lf", joined, t, (nl + nl, nl + cr + nl) if has_cr else (nl + nl,), nl,
                         self.nl - self.tail.count(nl))
        if n_cr:
            self._blanks("cr", joined, t, (cr + cr,), cr, self.cr - self.tail.count(cr))
        self.nl += n_nl
        self.cr += n_cr
        self.size += len(chunk)
        self.tail = joined[-2:]
        self.last = chunk[-1:]

    def _blanks(self, mode: str, joined, t: int, patterns, term, base: int) -> None:
        hits = []
        for pat in patterns:
            if pat not in joined:   # 'in' is several times faster than find() on large buffers
                continue
            i = joined.find(pat)
            while i != -1:
                if i + len(pat) > t:          # matches wholly inside the carried tail were counted already
                    hits.append(i)
                i = joined.find(pat, i + 1)   # overlapping: three line breaks hold two blank lines
        if not hits:
            return
        hits.sort()
        prev, count = 0, base
        pos = self.positions[mode]
        for i in hits:
            count += joined.count(term, prev, i + 1)
            prev = i + 1
            self.blank[mode] += 1
            if len(pos) < MAX_BLANK_POSITIONS:
                pos.append(count + 1)
            else:
                self.truncated[mode] = True

    def result(self) -> dict:
        mode = "lf" if self.nl else ("cr" if self.cr else "none")
        terminators = self.nl if mode == "lf" else self.cr
        terminated = self.last in (self.NL, self.CR)
        return {"lines": terminators + (0 if terminated or self.size == 0 else 1), "line_breaks": terminators,
                "line_mode": mode, "blank_lines": self.blank.get(mode, 0), "final_newline": terminated,
                "_blank_positions": self.positions.get(mode, []),
                "_blank_positions_complete": not self.truncated.get(mode, False)}


def _scan(chunks) -> dict:
    """SHA-256, size and line-break statistics over a byte stream."""
    h = hashlib.sha256()
    lines = _Lines(text=False)
    for chunk in chunks:
        h.update(chunk)
        lines.feed(chunk)
    return dict(lines.result(), sha256=h.hexdigest(), size=lines.size)


def _line_scan(units, text: bool) -> dict:
    lines = _Lines(text=text)
    for u in units:
        lines.feed(u)
    return lines.result()


def _file_chunks(path: Path):
    with open(path, "rb") as f:
        yield from iter(lambda: f.read(1 << 20), b"")


def _gzip_chunks(path: Path, label=None, max_ratio: int = MAX_RATIO):
    """The decompressed bytes of a gzip file, in chunks of up to 1 MiB. A stream that decompresses to more than
    ``max_ratio`` times the size of the file, or (during intake) to more than --max-uncompressed-gb, raises
    DecompressionLimit before the chunk that crosses the limit is given: the bytes read are never cut short."""
    limit = _DECOMPRESSED_LIMIT.get()
    name = label or path
    try:
        with open(path, "rb") as raw, gzip.GzipFile(fileobj=raw, mode="rb") as f:
            packed = os.fstat(raw.fileno()).st_size
            out = 0
            for chunk in iter(lambda: f.read(1 << 20), b""):
                out += len(chunk)
                if out > max_ratio * max(packed, 1):
                    raise DecompressionLimit(
                        f"{name}: the gzip stream has a compression ratio above {max_ratio} (it decompresses to more "
                        f"than {max_ratio:,} times its {packed:,} bytes), so it is refused")
                if limit is not None and out > limit:
                    raise DecompressionLimit(
                        f"{name}: the gzip stream decompresses to more than {limit:,} bytes, which exceeds the limit "
                        f"(raise it with --max-uncompressed-gb)")
                yield chunk
    except (OSError, EOFError, zlib.error) as e:
        raise IntakeError(f"{name}: the gzip stream is damaged or truncated ({e})") from None


def _compression(path: Path) -> str:
    try:
        with open(path, "rb") as f:
            magic = f.read(4)
    except OSError as e:
        raise IntakeError(f"cannot read {path}: {e}") from None
    if magic[:2] == b"\x1f\x8b":
        return "gzip"
    if magic == b"PK\x03\x04":
        return "zip"
    return "none"


def _head_bytes(path: Path, compression: str, n: int, label=None) -> bytes:
    try:
        if compression == "gzip":
            with gzip.open(path, "rb") as f:
                return f.read(n)
        with open(path, "rb") as f:
            return f.read(n)
    except (OSError, EOFError, zlib.error) as e:
        raise IntakeError(f"{label or path}: cannot read the start of the file ({e})") from None


# ----- zip containers ----------------------------------------------------------------------------------------

def _make_writable(path: Path) -> None:
    for root, dirs, files in os.walk(path):
        for name in dirs + files:
            p = os.path.join(root, name)
            if not os.path.islink(p):
                os.chmod(p, os.stat(p).st_mode | stat.S_IWUSR)
    os.chmod(path, os.stat(path).st_mode | stat.S_IWUSR)


def _remove_tree(case: Case, path: Path) -> None:
    if path.exists():
        case.guard_output(path)
        _make_writable(path)
        shutil.rmtree(path)


def _referenced_extractions(case: Case) -> set[str]:
    out = set()
    for e in case.evidence:
        p = case.resolve(e.get("extracted_path"))
        if p is not None:
            out.add(p.parent.name)
    return out


def work_dir(case: Case) -> Path:
    return case.analysis_dir / "work"


def _has_glob(path) -> bool:
    return bool(_GLOB_CHARS & (set(str(path)) | set(os.path.realpath(path))))


def make_link_dir(case: Case) -> Path | None:
    """A new, empty folder for the links through which intake reads files whose path holds [ ] * ? { }, when the
    working and extraction folders of the case have such a character in their path (the case path has one); None
    otherwise, as links are then made in the working folder. The intake connection names it in
    ``allowed_directories`` (DuckDB 1.4 checks a link's own path), and intake removes it when it ends. Raises
    IntakeError when the system temporary folder has such a character too; the caller creates it before anything
    is changed."""
    if not (_has_glob(work_dir(case)) or _has_glob(case.extracted_dir)):
        return None
    d = Path(tempfile.mkdtemp(prefix="valkyrie-links-"))
    if _has_glob(d):
        shutil.rmtree(d, ignore_errors=True)
        raise IntakeError(f"the path of the case {case.root} has glob characters ([ ] * ? {{ }}), and so does the "
                          f"temporary folder {d.parent}, where intake would read its files through links. Nothing "
                          f"was changed. Set TMPDIR to a temporary folder without them, or move the case to a path "
                          f"without them")
    return d


def remove_extraction_leftovers(case: Case, dry_run: bool = False) -> list[str]:
    """Remove partial extractions (``extracted/.tmp-*``), extraction directories no manifest entry refers to, and
    temporary working copies (``work/``), left by an interrupted or failed intake. Run under the case lock. Returns
    the case-relative paths."""
    removed = []
    d = case.extracted_dir
    if d.is_dir() and not d.is_symlink():
        keep = _referenced_extractions(case)
        for p in sorted(d.iterdir()):
            if p.is_dir() and not p.is_symlink() and p.name not in keep:
                removed.append(case.rel(p))
                if not dry_run:
                    _remove_tree(case, p)
    return removed + remove_work_files(case, dry_run)


def remove_work_files(case: Case, dry_run: bool = False) -> list[str]:
    """Remove the temporary working copies in ``work/`` (stage files, transcoded copies). Run under the case lock.
    Returns the case-relative paths."""
    removed = []
    w = work_dir(case)
    if w.is_dir() and not w.is_symlink():
        for p in sorted(w.iterdir()):
            removed.append(case.rel(p))
            if not dry_run:
                if p.is_dir() and not p.is_symlink():
                    _remove_tree(case, p)
                else:
                    case.guard_output(p)
                    p.unlink(missing_ok=True)
    return removed


def _check_zip(zpath: Path, label) -> None:
    """Refuse encrypted members and compression methods Python cannot read before anything is extracted."""
    try:
        with zipfile.ZipFile(zpath) as z:
            infos = z.infolist()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, EOFError, ValueError) as e:
        raise IntakeError(f"{label}: the zip file is damaged, truncated or unsupported ({e})") from None
    for i in infos:
        if i.is_dir():
            continue
        if i.flag_bits & 0x1:
            raise IntakeError(f"{label}: member {i.filename!r} is encrypted. valkyrie-ir does not decrypt archives. "
                              f"Decrypt a copy with the password from the sender (keep the original and its hash), "
                              f"put the decrypted zip or its files in evidence/ and intake those. Nothing was "
                              f"changed.")
        if i.compress_type not in ZIP_METHODS:
            name = {9: "Deflate64", 12: "bzip2", 14: "LZMA", 93: "Zstandard", 98: "PPMd"}.get(i.compress_type, "")
            raise IntakeError(f"{label}: member {i.filename!r} uses compression method {i.compress_type}"
                              f"{f' ({name})' if name else ''}, which this tool cannot read (Windows Explorer writes "
                              f"Deflate64 for large files). Extract a copy with 7-Zip or unzip into evidence/ "
                              f"(keep the original zip and its hash) and intake the extracted files. Nothing was "
                              f"changed.")


MEMBER_NAME_MAX = 200   # characters of a member's name kept in the name of its extracted copy


def _extract_zip(case: Case, zpath: Path, zsha: str, max_bytes: int, label,
                 redact) -> tuple[Path, list[dict]]:
    """Extract every member into a temporary directory, then move it into place. Returns (dir, members).
    ``redact`` masks what a member's name must not show in the name of its extracted copy."""
    _check_zip(zpath, label)
    final = case.guard_output(case.extracted_dir / zsha[:16])
    tmp = case.guard_output(case.extracted_dir / f".tmp-{zsha[:16]}")
    if zsha[:16] in _referenced_extractions(case):
        raise IntakeError(f"{label}: its extraction directory is already used by evidence in this case")
    _remove_tree(case, final)
    if case.extracted_dir.is_dir():
        for old in case.extracted_dir.glob(f".tmp-{zsha[:16]}*"):   # left by an interrupted run
            _remove_tree(case, old)
    tmp.mkdir(parents=True)
    members = []
    try:
        with zipfile.ZipFile(zpath) as z:
            infos = [i for i in z.infolist() if not i.is_dir()]
            total = sum(i.file_size for i in infos)
            if total > max_bytes:
                raise IntakeError(f"{label}: {total:,} bytes uncompressed exceeds the limit of {max_bytes:,} "
                                  f"(raise it with --max-uncompressed-gb)")
            for idx, i in enumerate(infos):
                name = i.filename
                base = os.path.basename(name)
                if name.startswith("__MACOSX/") or base.startswith("._"):
                    members.append({"member": name, "skipped": "macOS resource-fork stub"})
                    continue
                if i.compress_size and i.file_size / i.compress_size > ZIP_MAX_RATIO:
                    raise IntakeError(f"{label}: member {name!r} has a compression ratio above {ZIP_MAX_RATIO}")
                # the file name of the extracted copy: cut, so that a member with a name as long as a file system
                # allows still gets its number in front
                # (an address in the name is masked first: the extracted copy's path is recorded)
                safe = (re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(redact(name)))
                        or "member")[:MEMBER_NAME_MAX]
                target = case.guard_output(tmp / f"{idx:03d}_{safe}")
                written = 0
                with z.open(i) as src, open(target, "wb") as dst:
                    for chunk in iter(lambda: src.read(1 << 20), b""):
                        written += len(chunk)
                        dst.write(chunk)
                    left = getattr(src, "_compress_left", 0)
                    dec = getattr(src, "_decompressor", None)
                    if left or (dec is not None and hasattr(dec, "eof") and not dec.eof):
                        raise IntakeError(f"{label}: member {name!r} holds more data than its header declares")
                if written != i.file_size:
                    raise IntakeError(f"{label}: member {name!r} is {written:,} bytes, header says {i.file_size:,}")
                members.append({"member": name, "file": target.name})
        os.replace(tmp, final)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, EOFError, OSError) as e:
        _remove_tree(case, tmp)
        raise IntakeError(f"{label}: the zip file is damaged or truncated ({e}); nothing was changed") from None
    except (RuntimeError, NotImplementedError) as e:   # encrypted or unsupported members missed by _check_zip
        _remove_tree(case, tmp)
        raise IntakeError(f"{label}: the zip file cannot be read ({e}); nothing was changed") from None
    except BaseException:
        _remove_tree(case, tmp)
        raise
    if not any("file" in m for m in members):
        # Nothing was extracted (only folders or macOS stubs): no manifest entry would refer to the directory.
        _remove_tree(case, final)
    for m in members:
        if "file" in m:
            m["path"] = final / m.pop("file")
    return final, members


# ----- intake -------------------------------------------------------------------------------------------------

def _readable_path(path: Path, parent=None):
    """DuckDB treats [ ] * ? { } in a path as a glob. Read such files through a link in a glob-free directory, made
    under ``parent`` when given: a folder the connection may read (store.connect ``allowed_directories``), as DuckDB
    1.4 checks the link's own path and DuckDB 1.5 the file it points to. Intake passes its working folder, or the
    folder of make_link_dir when the case path has such a character. A ``parent`` whose own path holds such a
    character is not used."""
    if not (_GLOB_CHARS & set(str(path))):
        return str(path), None
    if parent is not None and _GLOB_CHARS & set(str(parent)):
        parent = None
    if parent is not None:
        Path(parent).mkdir(parents=True, exist_ok=True)
    d = tempfile.mkdtemp(prefix="valkyrie_", dir=parent)
    if _GLOB_CHARS & set(d):
        raise IntakeError(f"{path}: the file name contains glob characters; rename a copy and intake that")
    alias = os.path.join(d, "evidence" + "".join(path.suffixes[-2:]))
    try:
        os.symlink(path, alias)
    except OSError:
        shutil.rmtree(d, ignore_errors=True)
        raise IntakeError(f"{path}: the file name contains glob characters ([ ] * ? {{ }}); rename a copy of the "
                          f"file and intake that") from None
    return alias, d


def _writable(path: Path) -> bool:
    """True when any write permission bit is set (os.access is always true for root, so it is not used)."""
    return bool(os.stat(path).st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def _sidecar_name(path: Path, suffixes) -> bool:
    return path.name.lower().endswith(tuple(suffixes))


def read_sidecar(case: Case, main: Path, role: str, explicit=None, suffixes: tuple[str, ...] = (),
                 max_bytes: int = MAX_SIDECAR_BYTES) -> tuple | None:
    """A file read with evidence file ``main``: ``explicit`` when given (an intake option), else the first of
    ``<base><suffix>`` and ``<name><suffix>`` that exists next to ``main``, where <name> is its file name and
    <base> that name without its last extension (and a '.gz' before it). Returns (manifest record, bytes) or None.
    The record holds role, path, realpath, sha256, size_bytes and writable_at_intake. A sidecar must lie in the
    folder of ``main`` or in an evidence folder of the case, and is at most ``max_bytes``."""
    if explicit is not None:
        cands = [Path(os.path.abspath(explicit))]
    else:
        name = main.name
        base = name[:-3] if name.lower().endswith(".gz") else name
        base = base.rsplit(".", 1)[0] if "." in base else base
        cands = [main.with_name(b + sfx) for sfx in suffixes for b in dict.fromkeys((base, name))]
    for c in cands:
        if not c.exists():
            if explicit is not None:
                raise IntakeError(f"{c} does not exist, so it is not read as the {role} of {main.name}")
            continue
        if not c.is_file():
            raise IntakeError(f"{c} is not a regular file, so it is not read as the {role} of {main.name}")
        real = Path(os.path.realpath(c))
        if real.parent != Path(os.path.realpath(main)).parent and \
                not any(_inside(real, d) for d in case.evidence_dirs()):
            raise IntakeError(f"{c} is neither in the folder of {main.name} nor in an evidence folder of the case, "
                              f"so it is not read as its {role}; copy it next to {main.name}")
        try:
            with open(c, "rb") as fh:
                data = fh.read(max_bytes + 1)
        except OSError as e:
            raise IntakeError(f"{c}: cannot read ({e}), so it is not read as the {role} of {main.name}") from None
        if len(data) > max_bytes:
            raise IntakeError(f"{c}: larger than {max_bytes:,} bytes, so it is not read as the {role} of "
                              f"{main.name}")
        return ({"role": role, "path": case.rel(c), "realpath": case.rel(real),
                 "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data),
                 "writable_at_intake": _writable(c)}, data)
    return None


def intake(case: Case, con, files: list[Path], opts: dict, commit, reader) -> dict:
    """Hash, parse (with ``reader``, see the module docstring) and commit each file in turn.

    ``commit(entries, replaced, protect_dir)`` adds the entries of one file (or one zip with its members) to the
    manifest before the next file is read; the caller writes the manifest and the audit entry of the files committed
    so far from time to time and when the command ends or fails, so a later failure leaves every earlier file
    recorded. A file already in the case at the same path with the same SHA-256 is skipped, so a failed command can be
    re-run. A file whose content is in the case only as a recognized entry (another tool's output, not parsed) at
    another path is read as a new entry, with ``same_content_as`` naming the recognized one. A zip already in the case has its members that were not parsed tried again with this intake's options.
    Returns {"added": [...], "skipped": [...]}. A gzip stream (a file or a zip member) may decompress to at most
    ``opts["max_uncompressed_bytes"]`` (--max-uncompressed-gb) and the reader's ratio limit times its size.
    """
    token = _DECOMPRESSED_LIMIT.set(opts.get("max_uncompressed_bytes"))
    try:
        return _intake(case, con, files, opts, commit, reader)
    except BaseException:
        # Each reader removes its working copies in a finally clause. They are removed here again, in a frame that
        # is waiting on a call: when a signal handler raises Interrupted inside a loop, CPython 3.13 can leave that
        # loop's frame without running its finally clause (seen with 3.13.18; not with 3.12 or 3.10).
        try:
            remove_work_files(case)
        except Exception:
            pass
        raise
    finally:
        _DECOMPRESSED_LIMIT.reset(token)


def _intake(case: Case, con, files: list[Path], opts: dict, commit, reader) -> dict:
    reader.check_options(opts)
    opts = dict(opts, _work_dir=case.guard_output(work_dir(case)), _case=case)
    src = reader.source(opts["source"])
    with_sidecars = reader.reads_sidecars(src.name)
    added, skipped = [], []
    for f in files:
        p = Path(os.path.abspath(f))
        if not p.is_file():
            raise IntakeError(f"{p} is not a regular file")
        protect = case.check_evidence_location(p)
        rel = case.rel(p)
        if reader.redact(rel) != rel:
            # case.json, its copies and the audit log record the path of every evidence file as it is
            raise IntakeError(f"{reader.redact(rel)}: the path of the file holds an e-mail address or an API key "
                              f"value, and case.json and the audit log record evidence paths as they are. Give a "
                              f"copy of the file a name without it, keep the original and its hash, and intake the "
                              f"copy. Nothing was changed.")
        if with_sidecars and reader.is_sidecar(p):
            skipped.append({"path": rel, "evidence_id": None,
                            "reason": "named like a file that is read with the file it belongs to (headers, "
                                      "request or request body), not on its own"})
            continue
        comp = _compression(p)
        if comp == "zip" and not src.zip_ok:
            raise IntakeError(f"{p}: a zip cannot be intaken as --source {src.name}. Extract a copy into evidence/ "
                              f"(keep the zip and record its SHA-256, for example with --note) and intake the files")
        stats = _scan(_file_chunks(p))
        sha = stats["sha256"]
        expected = opts.get("expected_sha256")
        if expected and expected.lower() != sha:
            raise IntakeError(f"{p}: SHA-256 {sha} does not match the collection-time hash {expected}")
        prior = case.find_by_sha256(sha)
        # The entry of this very file, when it is in the case: two files can hold the same bytes (an empty response,
        # for example), and only the first entry with that content is find_by_sha256's.
        here = next((e for e in case.with_sha256(sha) if e.get("path") == rel), None)
        if here is not None:
            prior = here
        if prior and prior.get("role") == "container" and comp == "zip":
            retried = _retry_zip(case, con, prior, p, opts, reader)
            if retried:
                commit(retried, True, protect)
                added.extend(retried)
                continue
        if prior and src.repeat_ok and prior.get("source_type") == src.name and prior.get("path") != rel:
            prior = None   # a repeated observation (the same response pulled again): read and recorded again
        recognized_copy = None
        if prior and prior.get("role") == "recognized" and prior.get("path") != rel:
            # A copy under another name of a file recognized as another tool's output (the copy the recognition
            # message advises): read as a new entry; the recognized entry stays. A parsed entry of the same content
            # still makes it a duplicate.
            recognized_copy = prior
            prior = next((e for e in case.with_sha256(sha) if e.get("role") != "recognized"), None)
        if prior:
            if prior.get("path") == rel:
                reason = "already in the case with the same SHA-256"
                if prior.get("role") == "container":
                    left = [m["evidence_id"] for m in case.members_of(prior["evidence_id"])
                            if m.get("role") == "member-not-parsed"]
                    reason += (f"; {len(left):,} member(s) are still not parsed (evidence "
                               f"{', '.join(map(str, left[:10]))}{' ...' if len(left) > 10 else ''}): they were "
                               f"last tried with these options, and are tried again when the options differ"
                               if left else "; no member is left unparsed")
                skipped.append({"path": rel, "evidence_id": prior["evidence_id"], "reason": reason})
                continue
            raise IntakeError(f"{p} is already in the case as evidence {prior['evidence_id']} ({prior['path']}); "
                              f"to correct its window or filter use 'valkyrie-ir evidence annotate'")
        base = {
            "path": rel,
            "realpath": case.rel(os.path.realpath(p)),
            "sha256": sha,
            "size_bytes": stats["size"],
            "custody": ("SHA-256 matched the collection-time hash supplied at intake" if expected
                        else "pre-intake custody unverified: no collection-time hash was supplied"),
            "writable_at_intake": _writable(p),
            "intake_utc": utc_now(),
            "source_type": opts["source"],
            **{k: opts.get(k) for k in METADATA_KEYS},
        }
        same = case.find_by_sha256(sha) if src.repeat_ok else None
        if same:
            base["same_content_as"] = same["evidence_id"]
        if recognized_copy is not None:
            base["same_content_as"] = recognized_copy["evidence_id"]
        if comp == "zip":
            entries = _intake_zip(case, con, p, sha, base, opts, reader)
        else:
            entry = dict(base, evidence_id=case.next_evidence_id(), role="parsed")
            entries = [reader.parse_one(con, p, comp, stats, entry, opts, rel)]
        commit(entries, False, protect)
        added.extend(entries)
    return {"added": added, "skipped": skipped}


def _delete_rows(con, ids) -> None:
    from valkyrie_ir import store
    ids = [int(i) for i in ids]
    if ids:
        have = store.existing_tables(con)
        for table in store.all_tables():
            if table in have:
                con.execute(f"DELETE FROM {table} WHERE evidence_id IN ({','.join(map(str, ids))})")


def _attempt_member(con, mpath: Path, mstats: dict, entry: dict, opts: dict, label: str, reader) -> dict:
    """Parse one zip member. A member that is not the wanted source, or that cannot be parsed for a reason the
    analyst can address (no timestamp column, wrong delimiter or encoding, unaccounted lines), is recorded as
    'member-not-parsed' with the reason; intaking the zip again retries it."""
    comp, reason = reader.member_kind(mpath, opts, label)
    if reason is None:
        try:
            return dict(reader.parse_one(con, mpath, comp, mstats, entry, dict(opts, map_lenient=True), label),
                        role="parsed")
        except DecompressionLimit:
            raise   # refuses the zip, as a member over the zip's own limits does
        except IntakeError as e:
            raise_if_interrupted()   # an interrupted read is not a reason the analyst can address
            _delete_rows(con, [entry["evidence_id"]])
            reason = str(e)
            if reason.startswith(f"{label}: "):
                reason = reason[len(label) + 2:]
    out = {k: v for k, v in entry.items() if k in _MEMBER_KEYS}
    out.update(role="member-not-parsed", reason=reason, attempt_options=reader.parse_options(opts))
    return out


_MEMBER_KEYS = {"path", "realpath", "sha256", "size_bytes", "custody", "writable_at_intake", "intake_utc",
                "source_type", "evidence_id", "container_evidence_id", "container_sha256", "extracted_path",
                "retries", "annotations", *METADATA_KEYS}
ACK_KEY = "acknowledged_not_parsed"   # set by 'evidence annotate --acknowledge-not-parsed'


def shown_name(text: str) -> str:
    """``text`` with each character that is not printable (str.isprintable: control and format characters such as
    ESC and bidirectional overrides, line breaks, tabs and other white space than the space) written as its Python
    escape (``\\x1b``, ``\\n``, ``\\u202e``), so that a zip member's name, which comes from the evidence, cannot move
    the cursor, start a line or reorder text where its path is printed. Printable text is returned unchanged."""
    if text.isprintable():
        return text
    return "".join(ch if ch.isprintable() else repr(ch)[1:-1] for ch in text)


def _intake_zip(case: Case, con, zpath: Path, zsha: str, base: dict, opts: dict, reader) -> list[dict]:
    """Members that are not the wanted source, or that cannot be parsed for a reason the analyst can fix, are
    recorded as not parsed; any other failure removes the store rows and the extracted files again. A member's path
    (``ZIP!NAME``) holds its name with addresses masked and the characters that are not printable escaped
    (``shown_name(reader.redact(name))``); the container's ``members`` lists the names as the zip gives them,
    with addresses masked."""
    label = base["path"]
    final, members = _extract_zip(case, zpath, zsha, opts["max_uncompressed_bytes"], label, reader.redact)
    next_id = case.next_evidence_id()
    container = dict(base, evidence_id=next_id, role="container",
                     members=[reader.redact(m["member"]) for m in members])
    entries = [container]
    seen: dict[str, int] = {}
    opts = dict(opts, _columns_seen=set())
    try:
        for m in members:
            next_id += 1
            entry = dict(base, path=f"{label}!{shown_name(reader.redact(m['member']))}", realpath=None,
                         evidence_id=next_id,
                         container_evidence_id=container["evidence_id"], container_sha256=zsha)
            if "skipped" in m:
                entry.update(role="member-skipped", sha256="", size_bytes=0, reason=m["skipped"],
                             custody=f"in container evidence {container['evidence_id']}")
                entries.append(entry)
                continue
            mpath = m["path"]
            mstats = _scan(_file_chunks(mpath))
            entry.update(extracted_path=case.rel(mpath), sha256=mstats["sha256"], size_bytes=mstats["size"],
                         custody=f"extracted from container evidence {container['evidence_id']} ({zsha})")
            dup = case.find_by_sha256(mstats["sha256"])
            dup_id = dup["evidence_id"] if dup else seen.get(mstats["sha256"])
            if dup_id is not None:
                entry.update(role="member-duplicate", duplicate_of=dup_id,
                             reason=f"identical to evidence {dup_id}; not parsed again")
                entries.append(entry)
                continue
            done = _attempt_member(con, mpath, mstats, entry, opts, entry["path"], reader)
            entries.append(done)
            if done["role"] == "parsed":
                seen[mstats["sha256"]] = next_id
        reader.check_maps(entries, opts, label)
    except BaseException:
        _delete_rows(con, [e["evidence_id"] for e in entries])
        _remove_tree(case, final)
        raise
    for e in entries:
        if e.get("extracted_path"):
            os.chmod(case.resolve(e["extracted_path"]), stat.S_IRUSR | stat.S_IRGRP)
    return entries


def _retry_zip(case: Case, con, container: dict, zpath: Path, opts: dict, reader) -> list[dict]:
    """Try again, with this intake's options, the members of a zip already in the case that were not parsed.

    Only members whose last attempt used different parse options are tried. The extracted copies from the first
    intake are used after their SHA-256 is checked. Each member keeps its evidence id; its entry records the earlier
    attempt under 'retries'. Returns the updated entries (none when no member is left to try).
    """
    now = reader.parse_options(opts)
    targets = [e for e in case.members_of(container["evidence_id"])
               if e.get("role") == "member-not-parsed" and e.get("attempt_options") != now]
    if not targets:
        return []
    opts = dict(opts, _columns_seen=set())
    updated: list[dict] = []
    seen: dict[str, int] = {}
    try:
        for e in targets:
            label = shown_name(e["path"])   # the recorded path holds a raw name in a case from an earlier version
            mpath = case.resolve(e.get("extracted_path"))
            if mpath is None or not mpath.is_file():
                raise IntakeError(f"{label}: the extracted copy {e.get('extracted_path')} is missing; run "
                                  f"'valkyrie-ir verify'")
            mstats = _scan(_file_chunks(mpath))
            if mstats["sha256"] != e["sha256"]:
                raise IntakeError(f"{label}: the extracted copy changed since intake (SHA-256 {mstats['sha256']}, "
                                  f"recorded {e['sha256']}); run 'valkyrie-ir verify'")
            entry = {k: v for k, v in e.items() if k in _MEMBER_KEYS}
            entry["retries"] = list(e.get("retries") or []) + [
                {"intake_utc": utc_now(), "previous_source_type": e.get("source_type"),
                 "previous_reason": e.get("reason"), "requested_via": case.rel(zpath)}]
            entry["source_type"] = opts["source"]
            for k in METADATA_KEYS:
                if opts.get(k) is not None:
                    entry[k] = opts[k]
            dup = case.find_by_sha256(mstats["sha256"])
            dup_id = dup["evidence_id"] if dup else seen.get(mstats["sha256"])
            if dup_id is not None:
                entry.update(role="member-duplicate", duplicate_of=dup_id,
                             reason=f"identical to evidence {dup_id}; not parsed again")
                updated.append(entry)
                continue
            done = _attempt_member(con, mpath, mstats, entry, opts, label, reader)
            if e.get(ACK_KEY) and done["role"] == "member-not-parsed" and done.get("reason") == e.get("reason"):
                done[ACK_KEY] = e[ACK_KEY]   # the same reason as when it was acknowledged
            updated.append(done)
            if done["role"] == "parsed":
                seen[mstats["sha256"]] = e["evidence_id"]
        reader.check_maps(updated, opts, container["path"])
    except BaseException:
        _delete_rows(con, [e["evidence_id"] for e in targets])
        raise
    return updated
