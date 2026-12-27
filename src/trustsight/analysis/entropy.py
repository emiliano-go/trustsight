"""E-series: entropy / distribution analysis.

The statistical twin of the X-series: an attacker who writes
resolvable-but-obfuscated code defeats the refusal coupling, but a
distribution does not care *why* the content is weird.  E rules read the
added text as a distribution - no patterns, no refusal semantics.

Nature-doc honesty contract: an E finding is suspicion, never a verdict.
The thresholds ship *empty* (the rules do not fire until an operator or the
calibration job sets them from the first corpus measurement), so the series
never moves the locked-corpus figures on its own; the benign fire rate is
the published number once measured.  Never FATAL.
"""

from __future__ import annotations

import gzip
import math
import re

from ..tokenizer import split_lines

__all__ = [
    "added_literals",
    "added_text",
    "compression_ratio",
    "encoded_fraction",
    "identifier_bigram_entropy",
    "identifier_entropy",
    "entropy_findings",
]

_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_BASE32_RE = re.compile(r"(?<![A-Z2-7])[A-Z2-7]{16,}={0,6}(?![A-Z2-7=])")
_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{16,}(?![0-9A-Fa-f])")
_IDENT_RE = re.compile(r"(?:^|[\s;&|(){}])([A-Za-z_][A-Za-z0-9_]{2,})\s*=")


def _thresholds(config) -> dict:
    """Explicit caller thresholds, else the calibrated thresholds.toml."""
    explicit = (config or {}).get("thresholds")
    if explicit is not None:
        return explicit
    from ..config import load_thresholds

    return load_thresholds()


def added_text(diff_text: str) -> str:
    """The added content lines of a diff, as one string (typed projection)."""
    from ..diffdoc import parse_diff_lines
    from ..tokenizer import split_lines

    return "\n".join(
        line.content for line in parse_diff_lines(split_lines(diff_text)).lines
        if line.side == "add"
    )


def compression_ratio(text: str) -> float:
    """gzip size / raw size for *text* (0.0 for empty input)."""
    raw = text.encode("utf-8", "replace")
    if not raw:
        return 0.0
    return len(gzip.compress(raw, mtime=0)) / len(raw)


def added_literals(text: str, min_length: int = 64) -> list[str]:
    """The encoded-alphabet runs of at least *min_length* chars (G002 feed).

    Returns the literal strings themselves (bounded by the caller) so the
    corpus builder can record them for cross-package joining.
    """
    out: list[str] = []
    for pattern in (_BASE64_RE, _BASE32_RE, _HEX_RE):
        for match in pattern.finditer(text):
            value = match.group(0)
            if len(value) >= min_length:
                out.append(value)
    return out


def encoded_fraction(text: str, min_length: int = 64) -> float:
    """Fraction of non-whitespace tokens that look encoded above *min_length*.

    Counts base64/base32/hex runs at least *min_length* characters long
    against the total whitespace-separated token count.  The alphabet sets
    match X029's, so the statistical and staging views agree on what
    "encoded" means.
    """
    tokens = text.split()
    if not tokens:
        return 0.0
    encoded = 0
    for token in tokens:
        if len(token) < min_length:
            continue
        if (_BASE64_RE.search(token) or _BASE32_RE.search(token)
                or _HEX_RE.search(token)):
            encoded += 1
    return encoded / len(tokens)


_CHECKSUM_ARRAY_RE = re.compile(
    r"^\s*(?:sha(?:1|224|256|384|512)|md5|b2)sums(?:_[a-z0-9_]+)?"
    r"\s*\+?=\s*\(",
    re.IGNORECASE,
)

#: Dependency lockfiles are resolver output, not authored source.  Their
#: versioned digests and tarball names are metadata the entropy series must
#: not read as an encoded or obfuscated payload.
_LOCKFILE_NAMES = frozenset({
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
    "pnpm-lock.yaml", "bun.lock", "bun.lockb", "cargo.lock", "poetry.lock",
    "uv.lock", "pdm.lock", "pipfile.lock", "pylock.toml", "go.sum",
    "go.work.sum", "gemfile.lock", "composer.lock", "pubspec.lock",
    "mix.lock", "stack.yaml.lock", "shard.lock", "package.resolved",
    "cabal.project.freeze", "flake.lock", "gradle.lockfile", "conan.lock",
    "conda-lock.yml", "renv.lock", "paket.lock", "packages.lock.json",
    "deno.lock",
})

#: Files whose bodies are generated or minified by a tool, not written by
#: the package author.  The entropy series reads authored text only.
_GENERATED_PATH_RE = re.compile(
    r"(?:^|/)(?:dist|generated|node_modules|vendor|__pycache__)/"
    r"|\.min\.(?:js|css|mjs|cjs)$"
    r"|(?:^|/)[^/]*\.(?:bundle|bundle\.min)\.js$"
    r"|\.js\.map$|\.css\.map$"
    r"|(?:^|/)\.srcinfo$",
    re.IGNORECASE,
)


def _is_lockfile_path(path: str) -> bool:
    base = str(path or "").rsplit("/", 1)[-1].lower()
    return (base in _LOCKFILE_NAMES
            or base.endswith((".lock", ".lockb", ".sum"))
            or base.endswith("-lock.json")
            or base.endswith(("lock.yaml", "lock.yml")))


def _is_generated_path(path: str) -> bool:
    return bool(_GENERATED_PATH_RE.search(str(path or "")))


def _looks_minified(line: str) -> bool:
    """A long, dense single line is minified output, not authored code."""
    if len(line) < 1000:
        return False
    return line.count(";") >= 20 or len(line.split()) <= 2


def _entropy_text(diff_text: str) -> str:
    """Added text from authored files, without lockfiles or minified blobs."""
    from ..diffdoc import parse_diff_lines
    from ..tokenizer import split_lines

    out: list[str] = []
    for line in parse_diff_lines(split_lines(diff_text)).lines:
        if line.side != "add":
            continue
        path = getattr(line, "file", "") or ""
        if _is_lockfile_path(path) or _is_generated_path(path):
            continue
        if _looks_minified(line.content):
            continue
        out.append(line.content)
    return "\n".join(out)


def strip_checksum_arrays(text: str) -> str:
    """Drop checksum digests before the text statistics run.

    A recipe that declares a dozen ``sha256sums`` entries adds a block of
    64-hex tokens and nothing else; E002 read that as an encoded payload and
    E001 as compressed text (noto-fonts-variable-*, arbinel-bin).  A digest
    list is metadata: the bytes it names are what the build consumes, and the
    digest itself cannot execute.  Only the contents of a ``*sums`` array are
    blanked - the array name, the surrounding code and every other added line
    still count.
    """
    out: list[str] = []
    parens = 0
    for line in split_lines(text):
        if parens == 0 and _CHECKSUM_ARRAY_RE.search(line):
            parens = line.count("(") - line.count(")")
            # Always blank the digests, including a single-line array
            # (parens == 0): the old guard kept those lines whole, so a
            # one-line sha256sums=('...64hex...') still fed E002 a block
            # of hex tokens and read as an encoded payload.
            if parens > 0:
                out.append(_CHECKSUM_ARRAY_RE.sub("", line))
            # parens == 0: the whole array is on this line; drop it.
            continue
        if parens > 0:
            parens += line.count("(") - line.count(")")
            continue
        out.append(line)
    return "\n".join(out)


_RECIPE_METADATA_NAMES = frozenset({
    "pkgname", "pkgbase", "pkgver", "pkgrel", "epoch", "pkgdesc", "arch",
    "url", "license", "depends", "makedepends", "checkdepends", "optdepends",
    "provides", "conflicts", "replaces", "source", "noextract", "backup",
    "options", "install", "changelog", "groups", "validpgpkeys",
    "md5sums", "sha1sums", "sha224sums", "sha256sums", "sha384sums",
    "sha512sums", "b2sums",
})

_ASSIGNMENT_LINE_RE = re.compile(
    r"^\s*(?:export\s+|local\s+)?([A-Za-z_][A-Za-z0-9_]{2,})\s*\+?=(.*)$"
)
_GENERATED_VALUE_RE = re.compile(
    r"(?:\b[0-9a-f]{8,}\b|\b\d+\.\d+(?:\.\d+)*\b)", re.IGNORECASE
)
_HEX_IDENT_RE = re.compile(r"[0-9a-f]{8,}", re.IGNORECASE)


def _identifier_names(text: str) -> list[str]:
    """New identifier names, excluding generated/system/metadata identifiers."""
    generated: set[str] = set()
    for line in split_lines(text):
        match = _ASSIGNMENT_LINE_RE.match(line)
        if not match:
            continue
        name, value = match.group(1), match.group(2)
        # A hash or dotted version assigned to a name means the name labels a
        # generated value (``_commit=07e5...``, ``_gradio=6.32.0``), not a
        # code identifier a packer chose.
        if _GENERATED_VALUE_RE.search(value.strip().strip("'\"")):
            generated.add(name)

    raw = _IDENT_RE.findall(text)
    raw += re.findall(
        r"\bread\s+(?:-\S+\s+)*([A-Za-z_][A-Za-z0-9_]{2,})\b", text
    )
    names = []
    for name in raw:
        if name in _RECIPE_METADATA_NAMES or name in generated:
            continue
        if name.isupper() or _HEX_IDENT_RE.search(name):
            continue
        names.append(name)
    return names


def identifier_entropy(text: str) -> float:
    """Shannon entropy (bits/char) of the newly assigned identifier names."""
    names = _identifier_names(text)
    if not names:
        return 0.0
    joined = "".join(names)
    counts: dict[str, int] = {}
    for char in joined:
        counts[char] = counts.get(char, 0) + 1
    length = len(joined)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def identifier_bigram_entropy(text: str) -> float:
    """Second-order entropy (bits/bigram) of the new identifiers.

    A unigram distribution flattens structure; the bigram distribution keeps
    it.  Generated names (`a`, `b`, `x1`) collapse to a handful of bigrams,
    and packed names spread across many - which is why the second-order
    statistic separates them more reliably than the first (the same argument
    that makes conditional entropy outperform raw entropy in the literature).
    """
    names = _identifier_names(text)
    if not names:
        return 0.0
    joined = "".join(names)
    if len(joined) < 2:
        return 0.0
    counts: dict[str, int] = {}
    for i in range(len(joined) - 1):
        bigram = joined[i:i + 2]
        counts[bigram] = counts.get(bigram, 0) + 1
    total = len(joined) - 1
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def entropy_findings(diff_text: str, config, add) -> None:
    """E001-E003 over the added text, gated on configured thresholds.

    Each rule is silent until its threshold key is set: the series ships
    empty and is calibrated before it scores.  A finding names the measured
    value, never the content.
    """
    thresholds = _thresholds(config)
    text = _entropy_text(diff_text)
    text = strip_checksum_arrays(text)
    if not text:
        return

    e001 = thresholds.get("e001", {})
    max_ratio = e001.get("max_ratio")
    if max_ratio is not None:
        ratio = compression_ratio(text)
        if ratio <= float(max_ratio):
            add("E001", "Added-Text Compression Ratio", "MEDIUM", "entropy",
                f"added text compresses to {ratio:.3f} "
                f"(floor {max_ratio})",
                line=None, ratio=round(ratio, 4))

    e002 = thresholds.get("e002", {})
    min_fraction = e002.get("min_fraction")
    if min_fraction is not None:
        floor = int(e002.get("min_length", 64))
        fraction = encoded_fraction(text, floor)
        if fraction >= float(min_fraction):
            add("E002", "Encoded-Alphabet Fraction", "MEDIUM", "entropy",
                f"{fraction:.2f} of added tokens are encoded runs of at "
                f"least {floor} chars (threshold {min_fraction})",
                line=None, fraction=round(fraction, 4))

    e003 = thresholds.get("e003", {})
    lo = e003.get("min_entropy")
    hi = e003.get("max_entropy")
    blo = e003.get("min_bigram")
    bhi = e003.get("max_bigram")
    if any(v is not None for v in (lo, hi, blo, bhi)):
        entropy = identifier_entropy(text)
        bigram = identifier_bigram_entropy(text)
        below = lo is not None and entropy < float(lo)
        above = hi is not None and entropy > float(hi)
        b_below = blo is not None and bigram < float(blo)
        b_above = bhi is not None and bigram > float(bhi)
        if below or above or b_below or b_above:
            add("E003", "Identifier Entropy", "MEDIUM", "entropy",
                f"new identifier names: entropy {entropy:.2f} bits/char "
                f"(expected {lo}..{hi}), bigram entropy {bigram:.2f} "
                f"bits/bigram (expected {blo}..{bhi})",
                line=None, entropy=round(entropy, 4),
                bigram=round(bigram, 4))
