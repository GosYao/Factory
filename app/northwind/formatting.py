"""Canadian English and French formatting for amounts, dates, and times.

Amounts and dates shown to staff are produced here from the stored records,
not by the model, so the numbers on screen always match the data.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from .settings import TORONTO

NBSP = "\u00a0"
MONTHS_EN = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
MONTHS_EN_LONG = ["January", "February", "March", "April", "May", "June", "July", "August",
                  "September", "October", "November", "December"]
MONTHS_FR = ["janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.", "août", "sept.", "oct.", "nov.", "déc."]
MONTHS_FR_LONG = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août",
                  "septembre", "octobre", "novembre", "décembre"]


def _group(n: int, sep: str) -> str:
    return f"{n:,}".replace(",", sep)


def number(n: int, lang: str) -> str:
    return _group(n, NBSP if lang == "fr" else ",")


def money(cents: int, lang: str) -> str:
    whole, part = divmod(abs(int(cents)), 100)
    sign = "-" if cents < 0 else ""
    if lang == "fr":
        return f"{sign}{_group(whole, NBSP)},{part:02d}{NBSP}$ CA"
    return f"{sign}${_group(whole, ',')}.{part:02d} CAD"


def bilingual_money(cents: int) -> dict[str, str]:
    return {"en": money(cents, "en"), "fr": money(cents, "fr")}


def day(d: date, lang: str) -> str:
    if lang == "fr":
        dd = "1er" if d.day == 1 else str(d.day)
        return f"{dd} {MONTHS_FR[d.month - 1]} {d.year}"
    return f"{MONTHS_EN[d.month - 1]} {d.day}, {d.year}"


def bilingual_day(d: date) -> dict[str, str]:
    return {"en": day(d, "en"), "fr": day(d, "fr")}


def parse_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def local(value: str | datetime) -> datetime:
    dt = parse_utc(value) if isinstance(value, str) else value
    return dt.astimezone(TORONTO)


def utc_start(d: date) -> str:
    """UTC timestamp string for 00:00 Eastern on the given day."""
    return datetime.combine(d, datetime.min.time(), tzinfo=TORONTO).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_end(d: date) -> str:
    """UTC timestamp string for 23:59:59 Eastern on the given day."""
    end = datetime.combine(d, datetime.max.time().replace(microsecond=0), tzinfo=TORONTO)
    return end.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def clock(dt: datetime, lang: str) -> str:
    if lang == "fr":
        return f"{dt.hour} h {dt.minute:02d}"
    hour = dt.hour % 12 or 12
    suffix = "a.m." if dt.hour < 12 else "p.m."
    return f"{hour}:{dt.minute:02d} {suffix}"


def moment(value: str | datetime, lang: str) -> str:
    dt = local(value)
    zone = "HE" if lang == "fr" else "ET"
    return f"{day(dt.date(), lang)}, {clock(dt, lang)} {zone}"


def bilingual_moment(value: str | datetime) -> dict[str, str]:
    return {"en": moment(value, "en"), "fr": moment(value, "fr")}


def month_label(month: str, lang: str) -> str:
    year, mon = (int(x) for x in month.split("-"))
    if lang == "fr":
        return f"{MONTHS_FR_LONG[mon - 1]} {year}"
    return f"{MONTHS_EN_LONG[mon - 1]} {year}"


def business_days_between(start: date, end: date) -> int:
    """Weekdays strictly after ``start`` up to and including ``end``."""
    if end <= start:
        return 0
    count = 0
    d = start + timedelta(days=1)
    while d <= end:
        if d.weekday() < 5:
            count += 1
        d += timedelta(days=1)
    return count


def add_business_days(start: date, n: int) -> date:
    d = start
    while n > 0:
        d += timedelta(days=1)
        if d.weekday() < 5:
            n -= 1
    return d
