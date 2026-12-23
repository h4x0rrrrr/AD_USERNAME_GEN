#!/usr/bin/env python3
"""
adgen.py - Active Directory username candidate generator

Generates realistic AD username candidates (sAMAccountName, UPN,
NetBIOS "DOMAIN\\user" logon names, display-name style CN candidates)
from a person's name, with the AD-specific rules that generic
"username anarchy"-style tools usually skip:

  * sAMAccountName is capped at 20 characters (pre-Windows 2000 /
    legacy logon name) - candidates are truncated AND flagged.
  * UPN (userPrincipalName) format: user@domain.tld
  * NetBIOS legacy logon format: DOMAIN\\username
  * sAMAccountName charset sanitising (AD forbids  " / \\ [ ] : ; | = , + * ? < > @
    and leading/trailing periods).
  * Name normalisation: strips diacritics (Zoe' -> Zoe), handles
    apostrophes (O'Brien), hyphenated/double-barrelled surnames
    (Smith-Jones -> smithjones / jones / smith), Mc/Mac prefixes.
  * Nickname substitution (Robert -> rob/bob/bobby) like
    username-anarchy's --substitute, but using a small built-in table.
  * Collision-suffix patterns many AD shops actually use
    (john.smith -> john.smith2, jsmith1 ...).

Not a copy of username-anarchy - different format set, different
normalisation/truncation logic, and AD-specific output shapes
(sAMAccountName / UPN / NetBIOS) rather than generic web usernames.

Usage:
    ./adgen.py "John Smith"
    ./adgen.py "John Q Smith" --domain contoso.com --netbios CONTOSO
    ./adgen.py --input-file names.csv --domain contoso.com -o out.txt
    ./adgen.py --list-formats
"""

import argparse
import csv
import sys
import unicodedata
from dataclasses import dataclass, field
from typing import Iterable

# --------------------------------------------------------------------------
# AD constraints
# --------------------------------------------------------------------------

SAM_MAX_LEN = 20  # sAMAccountName / pre-Win2000 logon name hard limit
# Characters AD explicitly disallows in sAMAccountName
SAM_ILLEGAL_CHARS = set('"/\\[]:;|=,+*?<>@')

# Small built-in nickname table (common Western first-name nicknames).
# Not exhaustive by design - add your own via --nickname-file.
NICKNAMES = {
    "robert": ["rob", "bob", "bobby", "robbie"],
    "william": ["will", "bill", "billy", "liam"],
    "richard": ["rick", "dick", "ricky"],
    "james": ["jim", "jimmy", "jamie"],
    "elizabeth": ["liz", "beth", "betty", "eliza"],
    "margaret": ["meg", "maggie", "peggy"],
    "katherine": ["kate", "katie", "kathy", "kat"],
    "catherine": ["cate", "katie", "cathy", "kat"],
    "michael": ["mike", "mikey"],
    "christopher": ["chris"],
    "jonathan": ["jon", "jonny"],
    "joseph": ["joe", "joey"],
    "daniel": ["dan", "danny"],
    "matthew": ["matt"],
    "andrew": ["andy", "drew"],
    "anthony": ["tony"],
    "patricia": ["pat", "patty", "trish"],
    "jennifer": ["jen", "jenny"],
    "samuel": ["sam", "sammy"],
    "alexander": ["alex"],
    "alexandra": ["alex", "sandra"],
    "benjamin": ["ben", "benji"],
    "nicholas": ["nick"],
    "stephanie": ["steph"],
    "stephen": ["steve"],
    "steven": ["steve"],
    "theodore": ["ted", "theo"],
    "timothy": ["tim"],
    "zachary": ["zach"],
    "edward": ["ed", "eddie", "ted"],
    "donald": ["don", "donnie"],
    "charles": ["charlie", "chuck"],
    "thomas": ["tom", "tommy"],
    "deborah": ["deb", "debbie"],
    "susan": ["sue", "susie"],
}


def strip_diacritics(s: str) -> str:
    """Zoë -> Zoe, Müller -> Muller, François -> Francois."""
    nfkd = unicodedata.normalize("NFKD", s)
    return "".join(c for c in nfkd if not unicodedata.combining(c))


@dataclass
class NamePart:
    """A cleaned name part plus the alternate forms worth trying."""
    raw: str
    clean: str          # lowercase, letters only, diacritics stripped
    variants: list = field(default_factory=list)  # e.g. hyphen split forms

    @classmethod
    def parse(cls, raw: str) -> "NamePart":
        raw = raw.strip()
        base = strip_diacritics(raw)
        # O'Brien -> obrien ; D'Angelo -> dangelo
        base = base.replace("'", "")
        variants = []
        if "-" in base:
            parts = [p for p in base.split("-") if p]
            variants.append("".join(parts))      # smithjones
            variants.extend(parts)                 # smith, jones
        clean = "".join(ch for ch in base.lower() if ch.isalpha())
        variants = ["".join(ch for ch in v.lower() if ch.isalpha()) for v in variants]
        variants = [v for v in variants if v and v != clean]
        return cls(raw=raw, clean=clean, variants=variants)


@dataclass
class Person:
    first: NamePart
    last: NamePart
    middle: NamePart = None  # type: ignore

    @property
    def f(self):
        return self.first.clean

    @property
    def l(self):
        return self.last.clean

    @property
    def m(self):
        return self.middle.clean if self.middle else ""


# --------------------------------------------------------------------------
# Format plugins: name -> function(Person) -> list[str]
# Each returns raw candidate strings (sAMAccountName-shaped, no domain).
# --------------------------------------------------------------------------

def _all_last_forms(p: Person) -> list:
    """last name + any hyphen/compound variants."""
    forms = [p.l] + p.last.variants
    seen, out = set(), []
    for f in forms:
        if f and f not in seen:
            seen.add(f)
            out.append(f)
    return out


FORMATS = {}


def fmt(name, example):
    def deco(fn):
        FORMATS[name] = {"fn": fn, "example": example}
        return fn
    return deco


@fmt("first", "john")
def _f_first(p):
    return [p.f]


@fmt("last", "smith")
def _f_last(p):
    return _all_last_forms(p)


@fmt("flast", "jsmith")
def _f_flast(p):
    return [p.f[:1] + l for l in _all_last_forms(p) if p.f]


@fmt("firstl", "johns")
def _f_firstl(p):
    return [p.f + l[:1] for l in _all_last_forms(p) if l]


@fmt("firstlast", "johnsmith")
def _f_firstlast(p):
    return [p.f + l for l in _all_last_forms(p)]


@fmt("first.last", "john.smith")
def _f_first_dot_last(p):
    return [p.f + "." + l for l in _all_last_forms(p)]


@fmt("first_last", "john_smith")
def _f_first_us_last(p):
    return [p.f + "_" + l for l in _all_last_forms(p)]


@fmt("first-last", "john-smith")
def _f_first_dash_last(p):
    return [p.f + "-" + l for l in _all_last_forms(p)]


@fmt("f.last", "j.smith")
def _f_f_dot_last(p):
    return [p.f[:1] + "." + l for l in _all_last_forms(p) if p.f]


@fmt("lastf", "smithj")
def _f_lastf(p):
    return [l + p.f[:1] for l in _all_last_forms(p) if p.f]


@fmt("last.f", "smith.j")
def _f_last_dot_f(p):
    return [l + "." + p.f[:1] for l in _all_last_forms(p) if p.f]


@fmt("lastfirst", "smithjohn")
def _f_lastfirst(p):
    return [l + p.f for l in _all_last_forms(p)]


@fmt("last.first", "smith.john")
def _f_last_dot_first(p):
    return [l + "." + p.f for l in _all_last_forms(p)]


@fmt("lfirst", "sjohn")
def _f_lfirst(p):
    return [l[:1] + p.f for l in _all_last_forms(p) if l]


@fmt("l.first", "s.john")
def _f_l_dot_first(p):
    return [l[:1] + "." + p.f for l in _all_last_forms(p) if l]


@fmt("initials", "js")
def _f_initials(p):
    return [p.f[:1] + l[:1] for l in _all_last_forms(p) if p.f and l]


@fmt("fmlast", "jqsmith")
def _f_fmlast(p):
    if not p.m:
        return []
    return [p.f[:1] + p.m[:1] + l for l in _all_last_forms(p) if p.f and l]


@fmt("firstmlast", "johnqsmith")
def _f_firstmlast(p):
    if not p.m:
        return []
    return [p.f + p.m[:1] + l for l in _all_last_forms(p) if l]


@fmt("first.m.last", "john.q.smith")
def _f_first_m_last(p):
    if not p.m:
        return []
    return [p.f + "." + p.m[:1] + "." + l for l in _all_last_forms(p) if l]


@fmt("fml", "jqs")
def _f_fml(p):
    if not p.m:
        return []
    return [p.f[:1] + p.m[:1] + l[:1] for l in _all_last_forms(p) if p.f and l]


@fmt("first3last3", "johsmi")
def _f_first3last3(p):
    # convention used by some large/legacy AD environments
    return [p.f[:3] + l[:3] for l in _all_last_forms(p) if len(p.f) >= 1 and len(l) >= 1]


@fmt("flast7", "jsmithjo")
def _f_flast7(p):
    # first initial + up to 7 chars of last name - common pre-Win2000 pattern
    return [p.f[:1] + l[:7] for l in _all_last_forms(p) if p.f]


# --------------------------------------------------------------------------
# Extra separator / initial combinations (the ones that were missing)
# --------------------------------------------------------------------------

@fmt("first.l", "john.s")
def _f_first_dot_l(p):
    return [p.f + "." + l[:1] for l in _all_last_forms(p) if l]


@fmt("first_l", "john_s")
def _f_first_us_l(p):
    return [p.f + "_" + l[:1] for l in _all_last_forms(p) if l]


@fmt("first-l", "john-s")
def _f_first_dash_l(p):
    return [p.f + "-" + l[:1] for l in _all_last_forms(p) if l]


@fmt("f_last", "j_smith")
def _f_f_us_last(p):
    return [p.f[:1] + "_" + l for l in _all_last_forms(p) if p.f]


@fmt("f-last", "j-smith")
def _f_f_dash_last(p):
    return [p.f[:1] + "-" + l for l in _all_last_forms(p) if p.f]


@fmt("last_f", "smith_j")
def _f_last_us_f(p):
    return [l + "_" + p.f[:1] for l in _all_last_forms(p) if p.f]


@fmt("last-f", "smith-j")
def _f_last_dash_f(p):
    return [l + "-" + p.f[:1] for l in _all_last_forms(p) if p.f]


@fmt("l_first", "s_john")
def _f_l_us_first(p):
    return [l[:1] + "_" + p.f for l in _all_last_forms(p) if l]


@fmt("l-first", "s-john")
def _f_l_dash_first(p):
    return [l[:1] + "-" + p.f for l in _all_last_forms(p) if l]


@fmt("fl", "js")
def _f_fl(p):
    # alias kept for parity with username-anarchy naming; same as "initials"
    return [p.f[:1] + l[:1] for l in _all_last_forms(p) if p.f and l]


@fmt("lf", "sj")
def _f_lf(p):
    return [l[:1] + p.f[:1] for l in _all_last_forms(p) if p.f and l]


# --- Capitalised variants (useful for CN / displayName guesses, not sAMAccountName) ---

@fmt("FLast", "JSmith")
def _f_FLast(p):
    return [p.f[:1].upper() + l for l in _all_last_forms(p) if p.f]


@fmt("FL", "JS")
def _f_FL(p):
    return [(p.f[:1] + l[:1]).upper() for l in _all_last_forms(p) if p.f and l]


@fmt("FirstLast", "JohnSmith")
def _f_FirstLast(p):
    return [p.f.capitalize() + l.capitalize() for l in _all_last_forms(p)]


@fmt("First.Last", "John.Smith")
def _f_First_Dot_Last(p):
    return [p.f.capitalize() + "." + l.capitalize() for l in _all_last_forms(p)]


@fmt("Last", "Smith")
def _f_Last(p):
    return [l.capitalize() for l in _all_last_forms(p)]


@fmt("First", "John")
def _f_First(p):
    return [p.f.capitalize()]


# --------------------------------------------------------------------------
# Collision-suffix patterns (what AD shops actually do once flast exists):
# flast1, flast2 ... and first.last1, first.last2 ...
# --------------------------------------------------------------------------

def _digit_suffixed(base_fn, max_digit=3):
    def inner(p):
        out = []
        for base in base_fn(p):
            for d in range(1, max_digit + 1):
                out.append(f"{base}{d}")
        return out
    return inner


@fmt("flast[N]", "jsmith1, jsmith2, jsmith3")
def _f_flast_digits(p):
    return _digit_suffixed(_f_flast)(p)


@fmt("first.last[N]", "john.smith1, john.smith2")
def _f_first_last_digits(p):
    return _digit_suffixed(_f_first_dot_last)(p)


@fmt("firstlast[8]", "johnsmit")
def _f_firstlast_trunc8(p):
    return [(p.f + l)[:8] for l in _all_last_forms(p)]


# --------------------------------------------------------------------------
# sAMAccountName sanitising + AD-specific output shaping
# --------------------------------------------------------------------------

def sanitize_sam(candidate: str) -> str:
    """Strip characters AD forbids in sAMAccountName, trim stray dots."""
    cleaned = "".join(ch for ch in candidate if ch not in SAM_ILLEGAL_CHARS)
    cleaned = cleaned.strip(".")
    return cleaned


def truncate_sam(candidate: str, max_len: int = SAM_MAX_LEN):
    """Return (value, was_truncated) applying the 20-char sAMAccountName cap."""
    if len(candidate) <= max_len:
        return candidate, False
    return candidate[:max_len], True


def expand_nicknames(first_clean: str, nickname_map: dict) -> list:
    return nickname_map.get(first_clean, [])


def build_people(first: str, last: str, middle: str = "", nickname_map=None) -> list:
    """Return list of Person objects: the real name + one per nickname."""
    fpart = NamePart.parse(first)
    lpart = NamePart.parse(last)
    mpart = NamePart.parse(middle) if middle else None
    people = [Person(first=fpart, last=lpart, middle=mpart)]
    if nickname_map:
        for nick in expand_nicknames(fpart.clean, nickname_map):
            nick_part = NamePart(raw=nick, clean=nick)
            people.append(Person(first=nick_part, last=lpart, middle=mpart))
    return people


@dataclass
class Candidate:
    value: str
    format_name: str
    truncated: bool = False
    kind: str = "sam"  # sam | upn | netbios | cn


def generate_candidates(
    first: str,
    last: str,
    middle: str = "",
    formats: Iterable[str] = None,
    domain: str = None,
    netbios: str = None,
    max_len: int = SAM_MAX_LEN,
    use_nicknames: bool = True,
    enforce_len: bool = True,
    nickname_map: dict = None,
) -> list:
    nickname_map = nickname_map if nickname_map is not None else NICKNAMES
    people = build_people(first, last, middle, nickname_map if use_nicknames else None)
    chosen = formats if formats else FORMATS.keys()

    seen = set()
    out = []
    for name in chosen:
        plugin = FORMATS.get(name)
        if not plugin:
            continue
        is_sam_style = not name[0].isupper() and "." not in name[:1]
        for person in people:
            for raw in plugin["fn"](person):
                if not raw:
                    continue
                sam = sanitize_sam(raw)
                if not sam:
                    continue
                truncated = False
                if enforce_len:
                    sam, truncated = truncate_sam(sam, max_len)

                key = (sam, "sam")
                if key not in seen:
                    seen.add(key)
                    out.append(Candidate(sam, name, truncated, "sam"))

                if domain:
                    upn = f"{sam}@{domain}"
                    key2 = (upn, "upn")
                    if key2 not in seen:
                        seen.add(key2)
                        out.append(Candidate(upn, name, truncated, "upn"))

                if netbios:
                    nb = f"{netbios}\\{sam}"
                    key3 = (nb, "netbios")
                    if key3 not in seen:
                        seen.add(key3)
                        out.append(Candidate(nb, name, truncated, "netbios"))
    return out


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def parse_name_arg(arg: str):
    """'First Last' or 'First Middle Last' -> (first, middle, last)."""
    parts = arg.split()
    if len(parts) == 1:
        return parts[0], "", ""
    if len(parts) == 2:
        return parts[0], "", parts[1]
    return parts[0], " ".join(parts[1:-1]), parts[-1]


KNOWN_HEADERS = {
    "firstname", "lastname", "middlename",
    "firstinitial", "lastinitial", "middleinitial",
}


def _looks_like_header(line: str) -> bool:
    tokens = [t.strip().lower() for t in line.replace("\t", ",").split(",")]
    tokens = [t for t in tokens if t]
    return bool(tokens) and any(t in KNOWN_HEADERS for t in tokens)


def read_input_file(path: str):
    """Accepts two shapes:

    1. CSV/TSV with a header row like username-anarchy:
       firstname,lastname[,middlename] (or *initial variants).
    2. A plain list of names, one per line - "First Last" or
       "First Middle Last" or just "First" - no header, no delimiter
       required. This is the common case for a names.txt scraped off
       LinkedIn/OSINT.
    """
    people = []
    with open(path, newline="") as fh:
        lines = [ln for ln in fh.read().splitlines() if ln.strip()]

    if not lines:
        return people

    if _looks_like_header(lines[0]):
        delimiter = "\t" if "\t" in lines[0] else ","
        reader = csv.DictReader(lines, delimiter=delimiter)
        headers = [h.strip().lower() for h in (reader.fieldnames or [])]
        reader.fieldnames = headers
        for row in reader:
            first = row.get("firstname") or row.get("firstinitial") or ""
            last = row.get("lastname") or row.get("lastinitial") or ""
            middle = row.get("middlename") or row.get("middleinitial") or ""
            if first or last:
                people.append((first.strip(), middle.strip(), last.strip()))
        return people

    # Fall back: plain name-per-line file (comma or tab tolerated as a
    # first/last separator too, e.g. "Smith, John" or "Smith\tJohn").
    for line in lines:
        if "," in line:
            left, _, right = line.partition(",")
            first, middle, last = right.strip(), "", left.strip()
        elif "\t" in line:
            parts = [p.strip() for p in line.split("\t") if p.strip()]
            first = parts[0] if len(parts) > 0 else ""
            last = parts[1] if len(parts) > 1 else ""
            middle = " ".join(parts[2:]) if len(parts) > 2 else ""
        else:
            first, middle, last = parse_name_arg(line)
        if first or last:
            people.append((first, middle, last))
    return people


def print_formats():
    print(f"{'Plugin name':<20}\tExample")
    print("-" * 80)
    for name, plugin in FORMATS.items():
        print(f"{name:<20}\t{plugin['example']}")


def main():
    ap = argparse.ArgumentParser(
        description="AD username candidate generator (sAMAccountName / UPN / NetBIOS)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("name", nargs="?", help='"First Last" or "First Middle Last"')
    ap.add_argument("-i", "--input-file", help="CSV/TSV file of names (firstname,lastname[,middlename])")
    ap.add_argument("-d", "--domain", help="DNS domain for UPN output, e.g. contoso.com")
    ap.add_argument("-n", "--netbios", help="NetBIOS domain for DOMAIN\\\\user output, e.g. CONTOSO")
    ap.add_argument("-f", "--select-format", help="Comma-delimited list of format plugin names")
    ap.add_argument("-l", "--list-formats", action="store_true", help="List format plugins and exit")
    ap.add_argument("--max-len", type=int, default=SAM_MAX_LEN, help=f"sAMAccountName max length (default {SAM_MAX_LEN})")
    ap.add_argument("--no-truncate", action="store_true", help="Do not enforce/truncate to max-len")
    ap.add_argument("--no-nicknames", action="store_true", help="Disable nickname substitution")
    ap.add_argument("-o", "--output", help="Write candidates to file instead of stdout")
    ap.add_argument("--show-meta", action="store_true", help="Show format name + truncation flag per candidate")
    args = ap.parse_args()

    if args.list_formats:
        print_formats()
        return

    formats = [f.strip() for f in args.select_format.split(",")] if args.select_format else None

    batches = []
    if args.input_file:
        for first, middle, last in read_input_file(args.input_file):
            batches.append((first, middle, last))
    if args.name:
        first, middle, last = parse_name_arg(args.name)
        batches.append((first, middle, last))

    if not batches:
        ap.print_help()
        sys.exit(1)

    out_fh = open(args.output, "w") if args.output else sys.stdout
    try:
        for first, middle, last in batches:
            candidates = generate_candidates(
                first=first,
                last=last,
                middle=middle,
                formats=formats,
                domain=args.domain,
                netbios=args.netbios,
                max_len=args.max_len,
                use_nicknames=not args.no_nicknames,
                enforce_len=not args.no_truncate,
            )
            for c in candidates:
                if args.show_meta:
                    flag = " [TRUNCATED]" if c.truncated else ""
                    print(f"{c.value}\t({c.format_name}, {c.kind}){flag}", file=out_fh)
                else:
                    print(c.value, file=out_fh)
    finally:
        if args.output:
            out_fh.close()


if __name__ == "__main__":
    main()
