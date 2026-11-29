"""Makes pep440.tsv: pairs of version strings and what Python's packaging says of them.

One pair a line: a, b, then -1, 0 or 1 from comparing packaging.version.Version(a) with
Version(b), or "invalid" when either raises InvalidVersion; then
packaging.utils.canonicalize_version of a and of b, empty for one that is not a version. Run by
pep440.sh inside a throwaway container; see ../README.md.

The pairs come from two places: every version a dozen well-used projects ever published, read
from PyPI's own metadata (nothing is installed or downloaded but that JSON); and versions made
up from a grammar of PEP 440, with every spelling it allows and near misses that are not
versions. The grammar's random choices come from a fixed seed, so the same registry metadata
always makes the same file.
"""

import json
import random
import sys
import urllib.request
from datetime import UTC, datetime

import packaging
from packaging.utils import canonicalize_version
from packaging.version import InvalidVersion, Version

SEED = 20261126
# Only versions uploaded before this moment are read, so that the file can be made again.
CUTOFF = datetime(2026, 11, 26, tzinfo=UTC)
# ctx, which the spec names, was taken off PyPI after its compromise: its metadata is gone
# (HTTP 404), so its versions cannot be read from there.
PACKAGES = [
    "requests", "numpy", "django", "setuptools", "pip", "pytz", "mistralai", "tensorflow",
    "cryptography", "pytest", "sqlalchemy", "pyyaml",
]

# Only random() is used: Python promises the same sequence from the same seed in every version.
rng = random.Random(SEED)


def below(n):
    return int(rng.random() * n)


def pick(seq):
    return seq[below(len(seq))]


def chance(p):
    return rng.random() < p


def parse(v):
    try:
        return Version(v)
    except InvalidVersion:
        return None


def escape(s):
    """Writes a field as the inside of a Go string literal: backslash, quote, tab, newline and
    carriage return by their escapes, other control characters as \\xHH, and anything beyond
    ASCII as \\uHHHH or \\UHHHHHHHH. The file is then plain ASCII, one pair a line."""
    named = {"\\": "\\\\", '"': '\\"', "\t": "\\t", "\n": "\\n", "\r": "\\r"}
    out = []
    for ch in s:
        c = ord(ch)
        if ch in named:
            out.append(named[ch])
        elif c < 0x20 or c == 0x7F:
            out.append(f"\\x{c:02x}")
        elif c < 0x80:
            out.append(ch)
        elif c <= 0xFFFF:
            out.append(f"\\u{c:04x}")
        else:
            out.append(f"\\U{c:08x}")
    return "".join(out)


lines = []
seen = set()
counts = {}
inconsistent = []


def add(source, a, b):
    """Writes one pair, either way round, once; everything after the pair is packaging's."""
    if chance(0.5):
        a, b = b, a
    if (a, b) in seen or (b, a) in seen:
        return
    seen.add((a, b))
    x, y = parse(a), parse(b)
    result = "invalid" if x is None or y is None else str((x > y) - (x < y))
    canon_a = "" if x is None else canonicalize_version(a)
    canon_b = "" if y is None else canonicalize_version(b)
    if result != "invalid" and (result == "0") != (canon_a == canon_b):
        inconsistent.append((a, b))
    lines.append("\t".join([escape(a), escape(b), result, escape(canon_a), escape(canon_b)]))
    counts[source] = counts.get(source, 0) + 1


def in_order(versions):
    return sorted(versions, key=lambda v: (parse(v), v))


# ---- The grammar

SEPARATORS = ["", "", ".", "-", "_"]
SPELLINGS = {"a": ["a", "alpha"], "b": ["b", "beta"], "rc": ["rc", "c", "pre", "preview"]}
POST = ["post", "rev", "r"]
LOCAL_WORDS = [
    "ubuntu", "cpu", "cu118", "abc", "git", "g1a2b3c", "deb", "el9", "local", "dirty", "1a", "a1",
    "z", "0x", "torch",
]
# White characters around a version: the six PEP 440 names, and others Python's \s also reads.
SPACES = [
    " ", "  ", "\t", "\n", "\r\n", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x1f", "\x85", "\xa0",
    "\u1680", "\u2000", "\u200a", "\u2028", "\u2029", "\u202f", "\u205f", "\u3000", "\ufeff",
    "\u180e", "\u200b",
]


def number():
    r = rng.random()
    if r < 0.25:
        return 0
    if r < 0.6:
        return below(10)
    if r < 0.75:
        return 10 + below(90)
    if r < 0.87:
        return below(100000)
    if r < 0.95:
        return pick([2004, 2024, 2025, 2026, 20261126])
    # Far past any machine integer: 20 to 34 digits.
    return int("9" + "".join(str(below(10)) for _ in range(19 + below(15))))


def maybe_number():
    """A number, or None for one left out ("1.0a" is "1.0a0")."""
    return number() if chance(0.8) else None


def local_piece():
    r = rng.random()
    if r < 0.4:
        return number()
    if r < 0.8:
        return pick(LOCAL_WORDS)
    return "".join(pick("0123456789abcdefghijklmnopqrstuvwxyz") for _ in range(1 + below(6)))


def version():
    """A version as its parts: post and dev are None or a one-item list holding their number."""
    return {
        "epoch": number() if chance(0.1) else None,
        "release": [number() for _ in range(pick([1, 2, 2, 3, 3, 3, 4, 5]))],
        "pre": (pick(["a", "b", "rc"]), maybe_number()) if chance(0.35) else None,
        "post": [maybe_number()] if chance(0.25) else None,
        "dev": [maybe_number()] if chance(0.25) else None,
        "local": [local_piece() for _ in range(1 + below(3))] if chance(0.15) else None,
    }


def zeros():
    return pick(["", "", "", "", "", "", "0", "00"])


def sep():
    return pick(SEPARATORS)


def case(word):
    r = rng.random()
    if r < 0.7:
        return word
    if r < 0.85:
        return word.upper()
    return "".join(c.upper() if chance(0.5) else c for c in word)


def numbered(n):
    return "" if n is None else sep() + zeros() + str(n)


def spell(v):
    """Writes a version one of the many ways PEP 440 allows: a leading v, an epoch of 0, leading
    zeros, trailing zeros, every separator and spelling of a pre, post and development release,
    the implicit post release, letters in either case, and space around."""
    s = pick(["v", "V"]) if chance(0.06) else ""
    if v["epoch"] is not None:
        s += f"{zeros()}{v['epoch']}!"
    elif chance(0.03):
        s += "0!"
    s += ".".join(f"{zeros()}{n}" for n in v["release"])
    if chance(0.1):
        s += ".0" * (1 + below(2))
    if v["pre"] is not None:
        letter, n = v["pre"]
        s += sep() + case(pick(SPELLINGS[letter])) + numbered(n)
    if v["post"] is not None:
        n = v["post"][0]
        if n is not None and chance(0.3):
            s += f"-{zeros()}{n}"
        else:
            s += sep() + case(pick(POST)) + numbered(n)
    if v["dev"] is not None:
        s += sep() + case("dev") + numbered(v["dev"][0])
    if v["local"] is not None:
        pieces = [f"{zeros()}{p}" if isinstance(p, int) else case(p) for p in v["local"]]
        s += "+" + pieces[0] + "".join(pick(".-_") + p for p in pieces[1:])
    if chance(0.03):
        space = pick(SPACES)
        s = pick([space + s, s + space, space + s + space])
    return s


def parts(x):
    """The parts of a parsed version, as version() makes them."""
    local = None if x.local is None else x.local.split(".")
    return {
        "epoch": x.epoch or None,
        "release": list(x.release),
        "pre": x.pre,
        "post": None if x.post is None else [x.post],
        "dev": None if x.dev is None else [x.dev],
        "local": None if local is None else [int(p) if p.isdigit() else p for p in local],
    }


def near(n):
    """A number next to n: one more or one less, ten times, or past the next power of ten."""
    return pick([n + 1, max(n - 1, 0), n * 10, n + 9])


def mutate(v):
    """Makes a version close to v, so that the pair tests one rule of the order at a time."""
    w = {k: (list(x) if isinstance(x, list) else x) for k, x in v.items()}
    release = w["release"]
    k = below(11)
    if k == 0:  # a release number moves, and the ones after it may go
        i = below(len(release))
        release[i] = near(release[i])
        if chance(0.5):
            del release[i + 1 :]
    elif k == 1:  # one release number more: 1.2 against 1.2.0 or 1.2.1
        release.append(pick([0, 0, 1, 2]))
    elif k == 2:  # one release number less
        if len(release) > 1:
            release.pop()
        else:
            release.append(0)
    elif k == 3:  # the epoch
        w["epoch"] = None if w["epoch"] is not None and chance(0.5) else near(w["epoch"] or 0)
    elif k == 4:  # the pre-release: gone, another letter, or another number
        if w["pre"] is None:
            w["pre"] = (pick(["a", "b", "rc"]), maybe_number())
        else:
            letter, n = w["pre"]
            w["pre"] = pick([None, (pick(["a", "b", "rc"]), n), (letter, near(n or 0))])
    elif k in (5, 6):  # the post release or the development release
        key = "post" if k == 5 else "dev"
        if w[key] is not None and chance(0.5):
            w[key] = None
        else:
            w[key] = [number() if w[key] is None else near(w[key][0] or 0)]
    elif k == 7:  # the local version: gone, one piece more, or one piece changed
        local = w["local"]
        if local is None:
            w["local"] = [local_piece()]
        elif chance(0.3):
            w["local"] = None
        elif chance(0.5):
            local.append(local_piece())
        else:
            i = below(len(local))
            local[i] = near(local[i]) if isinstance(local[i], int) else pick(LOCAL_WORDS)
    elif k == 8:  # a piece of the local version: a number against a word
        local = w["local"]
        if local is None:
            w["local"] = [pick(LOCAL_WORDS)]
        else:
            i = below(len(local))
            local[i] = pick(LOCAL_WORDS) if isinstance(local[i], int) else number()
    elif k == 9:  # a pre-release against a development release of the release itself
        w["pre"], w["post"], w["dev"] = None, None, [maybe_number()]
    # Otherwise the very same version, most likely spelt another way.
    return w


# Not PEP 440, each for its own reason, and some that look wrong and are not: packaging decides.
NEAR_MISSES = [
    "", "v", "V", "vv1.0", "1.0v", "a1.0", "1.", ".1", "1..0", "1.0.", "1.0-", "1.0_", "1.0+",
    "1.0++a", "1.0+a+b", "1.0+.a", "1.0+a.", "1.0+a..b", "1.0+-a", "1.0+a_", "1.0+a b",
    "1.0+\u00e9", "1.0+a/b", "1!", "!1.0", "1!!2.0", "1!2!3", "-1!1.0", "1.0!", "a!1.0",
    "1.0a1a", "1.0a1b1", "1.0alpha.beta", "1.0-gamma", "1.0final", "1.0-final", "1.0.final",
    "1.0-alpha_beta", "1.0rc1rc2", "1.0.dev1.post1", "1.0dev1post1", "1.0post1a1", "1.0.dev1a1",
    "1.0.post-", "1.0--1", "1.0-1-1", "1.0.post1-1", "1.0a.1.2", "1.0-dev-", "1.0.dev.1.2",
    "1.0 a1", "1.0a1 b", "1 .0", "1. 0", "1.0\x001", "1.0*", "1.0.*", "*", "1.*.0", "==1.0",
    "~=1.0", ">=1.0", "<1.0", "!=1.0", "===1.0", "1.0;python_version>'3'", "1.0,<2", "1,0",
    "1e3", "0x10", "1_000", "1-0", "1.0-r", "1.0-rev", "1.0-post", "1.0-dev", "1.0.devA", "1.0a.",
    "1.0.post.", "1.0-1.", "\uff11.0", "\u0661.0", "1.\u0663", "\u00b2", "1.0\u00b2",
    "1.0+\u00b2", "1.0+\u0661", "1.0.po\u017ft1", "1.0+\u212a", "1.0prev\u0131ew1",
    "\u01301.0", "1.0+\u0130", "1.0a\u0131", "1.0.d\u0435v1", "1.0\ufeff", "\ufeff1.0",
    "1.0\u200b", "\u180e1.0", '1.0"', "1.0\\", "1.0'", "x" * 300, "1." * 200 + "x", "2004d",
    "2013d", "0.6a9dev-r41475", "1.0-SNAPSHOT", "1.0.0-beta+exp.sha.5114f85",
    "1.0.0-rc.1+build.1", "1.0.0-x.7.z.92", "1.0.0-alpha.1", "1.0.0-0.3.7", "1.0.0+20130313144700",
]

EDITS = "0123456789.-_+!*= vVaAbBcCrRpPdDeE\u00e9\u00a0\t\x00\x1cx#,~;"


def edit(v):
    """One character added, taken away or changed: mostly near misses, now and then a version."""
    i = below(len(v) + 1)
    r = below(3)
    if r == 0:
        return v[:i] + pick(EDITS) + v[i:]
    if r == 1:
        return v[:i] + v[i + 1 :]
    return v[:i] + pick(EDITS) + v[i + 1 :]


def long_release(length):
    """A release of exactly the given length: 1.1.1...1."""
    s = "1." * ((length - 1) // 2)
    return s + "1" * (length - len(s))


def from_grammar():
    for _ in range(1800):
        v = version()
        w = mutate(mutate(v)) if chance(0.3) else mutate(v)
        add("grammar: close pairs", spell(v), spell(w))
    for _ in range(700):
        v = version()
        add("grammar: one version spelt two ways", spell(v), spell(v))
    pool = in_order(p for p in (spell(version()) for _ in range(400)) if parse(p) is not None)
    for x, y in zip(pool, pool[1:]):
        add("grammar: neighbours in order", x, y)
    for _ in range(400):
        add("grammar: random pairs", spell(version()), spell(version()))
    for v in NEAR_MISSES:
        add("grammar: near misses", v, spell(version()))
        add("grammar: near misses", v, "1.0")
    for space in SPACES:
        v = spell(version()).strip()
        add("grammar: space around", space + v, v)
        add("grammar: space around", v + space, v)
        add("grammar: space around", space + v + space, spell(version()))
    for _ in range(800):
        v = spell(version())
        add("grammar: one character changed", edit(v), v if chance(0.5) else spell(version()))
    # Either side of 128 characters, the longest this package reads, and far past it.
    for length in [100, 127, 128, 129, 130, 200, 300]:
        add("grammar: long", long_release(length), "1")
        add("grammar: long", long_release(length), long_release(length)[:-1] + "2")
        add("grammar: long", "1.0+" + "a" * (length - 4), "1.0")


# ---- The registry


def published(name):
    url = f"https://pypi.org/pypi/{name}/json"
    with urllib.request.urlopen(url, timeout=120) as response:
        releases = json.load(response)["releases"]

    def before(files):
        # A release with no files left cannot be dated; every new one has files.
        uploads = [datetime.fromisoformat(f["upload_time_iso_8601"]) for f in files]
        return not uploads or min(uploads) < CUTOFF

    return sorted(v for v, files in releases.items() if before(files))


def from_registry():
    every = []
    for name in PACKAGES:
        versions = published(name)
        valid = in_order(v for v in versions if parse(v) is not None)
        invalid = [v for v in versions if parse(v) is None]
        # Each version against the next one up: the whole history in packaging's order.
        for x, y in zip(valid, valid[1:]):
            add("registry: neighbours in order", x, y)
        for v in invalid:
            add("registry: not PEP 440", v, pick(valid) if valid else v)
        for v in valid:
            if chance(0.25):
                add("registry: spelt another way", v, spell(parts(parse(v))))
        print(f"{name}: {len(versions)} versions, {len(invalid)} of them not PEP 440", file=sys.stderr)
        every += versions
    for _ in range(400):
        add("registry: across packages", pick(every), pick(every))


def main():
    print(f"packaging {packaging.__version__}, Python {sys.version.split()[0]}, seed {SEED}", file=sys.stderr)
    # The grammar first, so that its pairs do not change when the registry does.
    from_grammar()
    from_registry()
    sys.stdout.write("a\tb\tresult\tcanon_a\tcanon_b\n" + "\n".join(lines) + "\n")
    for source, n in counts.items():
        print(f"{source}: {n} pairs", file=sys.stderr)
    results = {}
    for line in lines:
        result = line.split("\t")[2]
        results[result] = results.get(result, 0) + 1
    print(f"{len(lines)} pairs: " + ", ".join(f"{n} {r}" for r, n in results.items()), file=sys.stderr)
    # The test holds Compare to both the order and the canonical forms, so packaging has to
    # agree with itself on when two versions are one.
    for a, b in inconsistent:
        print(f"packaging disagrees with itself: {a!r} against {b!r}", file=sys.stderr)


main()
