"""Search windows with inclusive or exclusive bounds, their unions, intersections and gaps.

A bound is a key (time, side) ordered so that an instant t, keyed (t, 0.5), lies in [lo, hi) of keys exactly when
it lies in the window as written: a lower bound '>= t' is (t, 0) and '> t' is (t, 1); an upper bound '< t' is (t, 0)
and '<= t' is (t, 1). Two windows '> a AND < b' and '> b AND < c' then leave the instant b uncovered, as the API
does.
"""

from datetime import datetime


def lo_key(t: datetime, incl: bool) -> tuple:
    return (t, 0 if incl else 1)


def hi_key(t: datetime, incl: bool) -> tuple:
    return (t, 1 if incl else 0)


def union(windows: list[tuple]) -> list[tuple]:
    """The union of windows (lo key, hi key); a window whose lower bound is not before its upper bound is empty and
    adds nothing."""
    out: list[list] = []
    for lo, hi in sorted(w for w in windows if w[0] < w[1]):
        if out and lo <= out[-1][1]:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return [(a, b) for a, b in out]


def intersect(a: list[tuple], b: list[tuple]) -> list[tuple]:
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        lo, hi = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if lo < hi:
            out.append((lo, hi))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return out


def gaps(u: list[tuple]) -> list[tuple]:
    """The stretches between consecutive windows of a union (as (hi key, lo key) pairs)."""
    return [(u[k][1], u[k + 1][0]) for k in range(len(u) - 1)]


def covers_range(u: list[tuple], lo: datetime, hi: datetime) -> bool:
    """Whether [lo, hi) lies wholly inside one window of the union."""
    return any(a <= (lo, 0) and b >= (hi, 0) for a, b in u)


def overlaps(u: list[tuple], lo: datetime, hi: datetime) -> bool:
    return any(a < (hi, 0) and b > (lo, 0) for a, b in u)


def _t(k) -> str:
    t = k[0]   # strftime does not pad a year before 1000 on every platform
    return (f"{t.year:04d}-{t:%m-%dT%H:%M:%S}" + (f".{t.microsecond:06d}" if t.microsecond else "") + "Z")


def lo_text(k) -> str:
    return f"{_t(k)}{'' if k[1] == 0 else ' (excluded)'}"


def hi_text(k) -> str:
    return f"{_t(k)}{' (included)' if k[1] == 1 else ''}"


def gap_text(g) -> str:
    a, b = g
    if a[0] == b[0]:
        return f"the instant {_t(a)} (in neither window)"
    return f"{_t(a)}{' (excluded)' if a[1] == 1 else ''} to {_t(b)}{' (excluded)' if b[1] == 0 else ''}"


def seconds(u: list[tuple]) -> float:
    return sum((b[0] - a[0]).total_seconds() for a, b in u)


def rows(u: list[tuple]) -> list[tuple]:
    """(lo, lo_incl, hi, hi_incl) per window, for SQL."""
    return [(a[0], a[1] == 0, b[0], b[1] == 1) for a, b in u]
