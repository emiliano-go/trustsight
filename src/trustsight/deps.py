"""Dependency-array extraction for the D-series rules.

``rules.py`` strips ``depends``/``makedepends``/``optdepends``/``checkdepends``
lines before any pattern runs, because dependency churn is routine and matching
inside it produces false positives.  That filter is why the dependency graph is
invisible to the rule engine, and why this module reads the diff directly
instead of going through :func:`~trustsight.rules.apply_rules`.
"""

import os
import re
from functools import lru_cache

from .config import DEFAULT_ECOSYSTEM_PREFIXES, DEFAULT_VARIANT_SUFFIXES, load_naming
from .diffdoc import parse_diff_lines
from .tokenizer import split_lines
from .tokenizer import resolve_added_lines
from .tokenizer import resolve_removed_lines
from .tokenizer import split_lines
DEP_FIELDS = (
    "depends", "makedepends", "optdepends", "checkdepends",
    # Not dependencies, but parsed by the same machinery: `provides`,
    # `replaces` and `conflicts` all declare how this package stands in
    # relation to another name.  The first two claim to *be* it; the third
    # makes pacman refuse to install it alongside, which removes the real
    # package just as effectively.  `conflicts` was absent, so
    # `replaces=('firefox')` scored HIGH and `conflicts=('firefox')` scored
    # nothing at all.
    "provides", "replaces", "conflicts",
)

# `name>=1.2`, `name<3`, `name=1:2.3-4`, and the `name: why you want it`
# form that only optdepends uses.
_CONSTRAINT_RE = re.compile(r"[<>=].*$")

# Arch-suffixed arrays (depends_x86_64) are where -bin packages put their
# real dependencies, so they count too.  The compound assignment `+=` is
# the same declaration appended: requiring a bare `=` made
# `depends+=('evil-pkg')` invisible to every D-rule and to the change
# summary, so the parser had to see it before any rule could.
_ARRAY_START_RE = re.compile(
    r"^\s*(" + "|".join(DEP_FIELDS) + r")(?:_[a-z0-9_]+)?\s*\+?=\s*\("
)

# Any other array assignment (`sha256sums=(`, `source=(`, ...).  It carries
# no dependency names, but seeing one while an array is open marks the same
# hunk boundary as a tracked opener would.
_UNTRACKED_ARRAY_START_RE = re.compile(r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*\+?=\s*\(")

_QUOTED_RE = re.compile(r"""['"]([^'"]+)['"]""")

# Arch package names are lowercase alphanumerics plus @._+- and must start
# with an alphanumeric.  Validating against this is what keeps shell
# fragments ("if", "[[", "!", "git+https") out of the dependency set when a
# diff hunk leaves an array looking unterminated.
_PACKAGE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9@._+-]*$")

# Longest dependency array worth believing before checking whether the
# closing paren is actually in this diff.  The count is a soft trigger: a
# real meta-package can carry hundreds of entries, while an array whose
# closer fell outside the hunk must not read the rest of the file as
# dependencies.
_MAX_ARRAY_SPAN = 60

#: How far the "is the closer in this diff?" lookahead scans.  A dependency
#: array longer than this is not a PKGBUILD; stopping bounds a hostile diff.
_MAX_ARRAY_LOOKAHEAD = 4096


def _is_package_name(token: str) -> bool:
    """check if a token matches the package name pattern"""
    # Source array syntax, not a package name: `https://...` and the
    # rename form `name.tar.bz2::https://...`.  A hunk boundary can leave a
    # dependency array looking open and feed the next hunk's `source=(`
    # entries through this filter; normalising the URL at its first colon
    # would otherwise yield the "package" `https` (or a tarball filename).
    if "://" in token or "::" in token:
        return False
    return bool(_PACKAGE_NAME_RE.match(normalize_dependency(token)))


#: Entries retained by the comment-stripping cache.  The keys are
#: attacker-controlled lines, so the cache is a bounded constant rather than
#: an unbounded memo: A14 applies to memory a rule pass accumulates just as
#: much as to memory it reads.
_STRIP_COMMENT_CACHE = 8192

#: Characters after which an unquoted ``#`` starts a comment.  Bash starts
#: a comment only where a new word could begin; a ``#`` glued to the
#: previous word (``x=1#; curl …``) is ordinary data.
_WORD_BREAK = frozenset(" \t;&|()<>")


@lru_cache(maxsize=_STRIP_COMMENT_CACHE)
def _strip_comment(body: str) -> str:
    """Drop an unquoted ``#`` comment and everything after it.

    Memoised because it is pure and called repeatedly on the same lines:
    the rule modules each strip comments independently, which came to
    roughly thirty calls per diff line and 7% of a large scan.

    Maintainers annotate dependency arrays freely::

        makedepends=(
          krisp   # required because the bundled one is disabled
        )

    Without this, every word of that note is read as a dependency name.
    A ``#`` inside quotes is data, not a comment.

    A ``#`` glued to the preceding word is data too: in ``x=1#; curl url``
    the shell assigns ``1#`` and then runs the second command, while a
    naive cut at the first ``#`` hid the curl from every consumer of this
    helper.
    """
    quote: str | None = None
    for index, char in enumerate(body):
        if quote:
            if char == quote:
                quote = None
        elif char in "'\"":
            quote = char
        elif char == "#" and (index == 0 or body[index - 1] in _WORD_BREAK):
            return body[:index]
    return body


_SHELL_QUOTE_RE = re.compile(r"""'([^']*)'|"((?:\\.|[^"\\])*)\"""")


def unquote_shell_words(body: str) -> str:
    """Drop one layer of shell quoting so a quoted command word reads plainly.

    Command-position patterns cannot see through quotes: the shell runs
    ``"$venv/bin/pip" install`` as surely as ``$venv/bin/pip install``,
    and ``"pip" install`` as ``pip install``.  A quoted or escaped manager
    name therefore walked past X011 and the registry-resolution gap.  This
    is a lexical unquote for matching only; it is never executed and never
    used to build a path.  Comments are stripped by the callers first, so a
    quoted ``#`` cannot reappear.
    """
    def _repl(match: "re.Match[str]") -> str:
        if match.group(1) is not None:
            return match.group(1)
        return re.sub(r"\\([\\\"$`])", r"\1", match.group(2))

    return _SHELL_QUOTE_RE.sub(_repl, body)


def _closes_array(body: str) -> bool:
    """True when an unquoted ``)`` ends the array on this line.

    A ``)`` inside a quoted optdepends description ("foo: (optional) bar")
    does not close anything, and treating it as a terminator would silently
    truncate the array.
    """
    depth = 0
    quote: str | None = None
    for char in body:
        if quote:
            if char == quote:
                quote = None
        elif char in "'\"":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            if depth == 0:
                return True
            depth -= 1
    return False

# Suffixes that mark a variant of the same upstream project rather than a
# different project.  Lived in code as ``_VARIANT_SUFFIXES``; the list now
# ships in naming.toml with the code default as the fallback.
def _variant_suffixes() -> tuple[str, ...]:
    suffixes = load_naming().get("naming", {}).get("variant_suffixes")
    return tuple(suffixes) if suffixes else DEFAULT_VARIANT_SUFFIXES


@lru_cache(maxsize=16384)
def normalize_dependency(raw: str) -> str:
    """Reduce a dependency entry to the bare package name.

    Shared with ``scripts/generate_seed.py`` on purpose: if the seed
    normalised names differently from the runtime lookup, every query would
    miss and every dependency would read as novel.
    """
    name = raw.split(":", 1)[0]
    name = _CONSTRAINT_RE.sub("", name)
    return name.strip().strip("'\"").lower()


def _package_stem(pkgbase: str) -> str:
    """Strip variant suffixes so companion packages can be recognised."""
    stem = pkgbase.lower()
    suffixes = _variant_suffixes()
    changed = True
    while changed:
        changed = False
        for suffix in suffixes:
            if stem.endswith(suffix) and len(stem) > len(suffix):
                stem = stem[: -len(suffix)]
                changed = True
    return stem


# Prefixes shared by thousands of unrelated packages.  Two names both
# starting with "python-" say nothing about a common project, so these must
# not be treated as evidence of relatedness or `python-evil` claiming
# `python-requests` would be suppressed.
def _ecosystem_prefixes() -> frozenset:
    prefixes = load_naming().get("naming", {}).get("ecosystem_prefixes")
    return frozenset(prefixes) if prefixes else frozenset(DEFAULT_ECOSYSTEM_PREFIXES)


#: Arch virtual/capability names that are not packages of their own.  A Mesa
#: replacement must provide `opengl-driver`/`vulkan-driver`/`libva-driver`;
#: the observation-count fallback in :func:`is_established_package` sees
#: thousands of packages depending on those tokens and certifies them as
#: established, so D004/H064 read the ordinary replacement pattern as a
#: hijack of an unrelated package (mesa-kraid-git).  Real packages that
#: happen to be widely provided (`libglvnd`, `polkit`, `bash`) are not here.
VIRTUAL_PROVIDES = frozenset({
    "opengl-driver",
    "vulkan-driver",
    "libva-driver",
    "libgl",
    "libegl",
    "libgles",
    "jack",
    "ttf-font",
    "java-runtime",
    "java-runtime-headless",
    "java-environment",
    "sh",
    "cron",
    "initramfs",
    "xdg-desktop-portal-impl",
    "wayland-compositor",
})


def is_virtual_provide(name: str) -> bool:
    """True when *name* is a capability token, not an impersonable package."""
    return name.strip().lower() in VIRTUAL_PROVIDES


def is_related_package(name: str, pkgbase: str) -> bool:
    """True when *name* belongs to the same project as *pkgbase*.

    ``htop-vim`` providing ``htop`` and ``lmstudio-bin`` providing
    ``lmstudio`` are the ordinary variant pattern, and accounted for every
    ``provides``/``replaces`` hit in the benign corpus.  A package claiming
    an *unrelated* name is the hijack D004 looks for.

    Siblings count as related even when neither name is a prefix of the
    other: ``linux-cachyos`` provides ``linux-headers`` and
    ``mutter-hdr-update`` provides ``mutter-devkit``.  A shared leading
    token is enough, unless that token is a generic ecosystem prefix.
    """
    if not pkgbase or not name:
        return False
    stem = _package_stem(pkgbase)
    other = _package_stem(name)
    if not stem or not other:
        return False
    if stem.startswith(other) or other.startswith(stem):
        return True
    # `python-mytimer` providing `mytimer` is the module/CLI split of one
    # upstream, not a hijack: strip the ecosystem prefix from the pkgbase
    # and compare again before falling through to the shared-token test.
    for prefix in _ecosystem_prefixes():
        marker = prefix + "-"
        if stem.startswith(marker):
            stripped = _package_stem(stem[len(marker):])
            if stripped and (stripped == other
                             or stripped.startswith(other)
                             or other.startswith(stripped)):
                return True
            break
    head = stem.split("-")[0]
    other_head = other.split("-")[0]
    if (
        head == other.split("-")[0]
        and head not in _ecosystem_prefixes()
        and len(head) >= 3
    ):
        return True
    if (
        head not in _ecosystem_prefixes()
        and other_head not in _ecosystem_prefixes()
        and min(len(head), len(other_head)) >= 6
        and (head.startswith(other_head) or other_head.startswith(head))
    ):
        return True
    stem_tokens = [token for token in stem.split("-") if token]
    claim_tokens = [token for token in other.split("-") if token]
    if len(claim_tokens) >= 2 and len(claim_tokens) <= len(stem_tokens):
        width = len(claim_tokens)
        return any(
            stem_tokens[index:index + width] == claim_tokens
            for index in range(len(stem_tokens) - width + 1)
        )
    return False


_CLAIM_FIELD_RE = re.compile(
    r"^\s*(?:provides|replaces|conflicts)(?:_[A-Za-z0-9_]+)?\s*\+?=")


def _without_claim_fields(recipe_text: str) -> str:
    """Recipe text with its own provides/replaces/conflicts arrays removed."""
    kept: list[str] = []
    skipping = False
    depth = 0
    text_lines = split_lines(recipe_text)
    for line in text_lines:
        code = line.split("#", 1)[0]
        if not skipping and _CLAIM_FIELD_RE.match(line):
            depth = code.count("(") - code.count(")")
            skipping = depth > 0
            continue
        if skipping:
            depth += code.count("(") - code.count(")")
            if depth <= 0:
                skipping = False
            continue
        kept.append(line)
    return "\n".join(kept)


def is_related_claim(name: str, pkgbase: str, recipe_text: str = "") -> bool:
    """True when a provides/replaces claim names this package's own project."""
    if is_virtual_provide(name) or is_related_package(name, pkgbase):
        return True
    if not name or not recipe_text:
        return False
    text = _without_claim_fields(recipe_text).lower()
    if not text:
        return False
    tokens = set(re.findall(r"[a-z0-9]+", text))
    normalized = normalize_dependency(name)
    claim_tokens = [
        token for token in re.split(r"[^a-z0-9]+", normalized) if token
    ]
    if not claim_tokens:
        return False
    significant = [
        token for token in claim_tokens
        if len(token) >= 3 and token not in _ecosystem_prefixes()
    ]
    if len(claim_tokens) >= 2:
        if significant and all(token in tokens for token in significant):
            return True
    token = "".join(claim_tokens)
    if len(token) < 4:
        return False
    if token in tokens:
        return True
    return any(
        len(other) >= 6 and len(token) >= 6
        and (other.startswith(token) or token.startswith(other))
        for other in tokens
    )


def is_ignorable(name: str, pkgbase: str = "") -> bool:
    """Names that must never be treated as novel dependencies.

    Each case was measured as a false positive against the benign corpus:

    - ``$_pkgname`` / ``${pkgbase}``: a reference the tokenizer could not
      resolve. It is not a name at all, so it cannot be looked up.
    - ``libwlroots-0.21.so``: a soname, satisfied by whichever package
      provides that ABI rather than by a package of that name.
    - ``jellyfin-desktop-libcef-bin`` alongside ``jellyfin-desktop-git``: a
      companion package from the same split build, which is expected to be
      globally unknown because it belongs to this project alone.
    """
    if not name or "$" in name:
        return True
    if ".so" in name:
        return True
    if pkgbase:
        stem = _package_stem(pkgbase)
        if stem and len(stem) >= 4 and name.startswith(stem):
            return True
    return False


def declared_package_names(recipe_text: str) -> set[str]:
    """The recipe's own ``pkgname=`` entries, resolved.

    A split package legitimately depends on its own outputs - the linux
    `-versioned-bin` family depends on the versioned names it builds in
    the same PKGBUILD.  Those names are globally unknown by construction,
    so D001 read them as novel dependencies and H030 counted them as a
    novel set whenever the whole recipe was analysed as newly added.

    The typed recipe keeps array entries literal, so the scalars
    (already resolved by the tokenizer) are folded into them here.  A
    parse failure returns nothing rather than guessing: an unread recipe
    must not stand a rule down.
    """
    if not recipe_text:
        return set()
    from .recipedoc import parse_recipe

    try:
        doc = parse_recipe(recipe_text)
    except Exception:
        return set()
    entries = doc.arrays.get("pkgname")
    if not entries:
        scalar = doc.scalars.get("pkgname")
        entries = (scalar,) if scalar else ()
    # Longest name first so `${_pkg}` cannot rewrite the head of
    # `${_pkgver}`.  Scalar values are already interpolation-folded.
    ordered = sorted(doc.scalars.items(), key=lambda kv: len(kv[0]), reverse=True)
    names: set[str] = set()
    for entry in entries:
        value = entry
        for name, replacement in ordered:
            value = value.replace("${" + name + "}", replacement)
            value = value.replace("$" + name, replacement)
        names.add(normalize_dependency(value))
    return {name for name in names if name and "$" not in name}


def _array_closes_later(parsed, start: int, file_name: str,
                        wanted: str) -> bool:
    """True when *field*'s closing paren is still ahead in this file.

    A hunk can cut an array off before its ``)``.  The old fixed line count
    could not tell that shape from a genuinely long array, and truncated
    every ``depends``/``optdepends`` array past 60 lines - losing a real
    addition after the bound.  The closer's presence is the actual
    question: if it is in the diff, keep reading; if the next array opener
    or file boundary arrives first, the array is unterminated and the field
    is dropped.
    """
    for later in parsed[start : start + _MAX_ARRAY_LOOKAHEAD]:
        if later.file != file_name or os.path.basename(later.file) != "PKGBUILD":
            return False
        if later.raw.startswith(("diff --git ", "+++", "---")):
            return False
        if later.side in ("add", "remove") and later.side != wanted:
            continue
        body = later.content if later.side in ("add", "remove") else later.raw
        if _ARRAY_START_RE.match(body) or _UNTRACKED_ARRAY_START_RE.match(body):
            return False
        if _closes_array(_strip_comment(body)):
            return True
    return False


def _side_names(lines: list[str], marker: str) -> dict[str, set[str]]:
    """Dependency names on one side of the diff, keyed by field.

    *marker* is ``+`` or ``-``; context lines belong to both sides.  The two
    sides are reconstructed and then compared, rather than simply reading
    ``+`` lines, so that re-wrapping an array does not read as though every
    dependency were newly added.
    """
    found: dict[str, set[str]] = {f: set() for f in DEP_FIELDS}
    field: str | None = None
    span = 0
    span_checked = False
    parsed = list(parse_diff_lines(lines).lines)
    # *marker* is still "+" or "-"; the typed side is derived from it.
    wanted = "add" if marker == "+" else "remove"
    for index, line in enumerate(parsed):
        # Dependency arrays exist only in the PKGBUILD.  A commit diff also
        # carries a LICENSE, a .patch and a companion CMakeLists, and letting
        # those be read as the continuation of a `depends=(` a hunk left open
        # scored a BSD-3-Clause licence and a CMake diff as dependencies
        # (litehtml0.9).  Headerless diffs are attributed to PKGBUILD by the
        # parser, so a bare edit keeps working.
        if os.path.basename(line.file) != "PKGBUILD":
            continue
        # A *file* boundary ends any array an earlier file left open: the
        # lines in another file cannot continue it.  A hunk boundary does not,
        # because two hunks of one PKGBUILD are the same array and a change
        # near each end of a long `depends=(...)` must keep both additions
        # (the pre-existing `_UNTRACKED_ARRAY_START_RE` and `_MAX_ARRAY_SPAN`
        # still stop a genuinely unterminated array).  `diff --git` is matched
        # explicitly because the header lines that precede a file's `+++` are
        # attributed to the *previous* file.
        if line.raw.startswith("diff --git ") or line.raw.startswith(("+++", "---")):
            field = None
            span = 0
            span_checked = False
            continue
        if line.raw.startswith("@@"):
            # A hunk header names the line that opened its section.  When
            # that line is an array assignment, it is the real field for the
            # hunk's indented entries, whatever array an earlier hunk left
            # open: a `makedepends=(` cut off at one hunk end must not read
            # the next hunk's `source=(` entries as dependency names.
            header = line.raw.split("@@", 2)[-1].strip()
            opener = _ARRAY_START_RE.match(header)
            if opener:
                field = opener.group(1)
                span = 0
                span_checked = False
            elif _UNTRACKED_ARRAY_START_RE.match(header):
                field = None
                span = 0
                span_checked = False
            continue
        if line.side in ("add", "remove") and line.side != wanted:
            continue
        body = line.content if line.side in ("add", "remove") else line.raw

        match = _ARRAY_START_RE.match(body)
        if match:
            # A fresh opener ends whatever array an earlier hunk left open:
            # hunks cut arrays off, and the next hunk's `sha256sums=(...)`
            # is not a continuation of the `depends=(` the last one opened.
            # The field is the capture group, not `group(0).split("=")`:
            # the operator may be `+=` and the name may carry an arch
            # suffix, and the old split left `depends+` as the key.
            field = match.group(1)
            body = body[match.end():]
            span = 0
            span_checked = False
        elif field is None:
            continue
        elif _UNTRACKED_ARRAY_START_RE.match(body):
            # Same boundary for an array we do not track (sha256sums,
            # source, ...): the open array ends here, nothing to follow.
            field = None
            continue

        else:
            # A diff is a fragment: a hunk can open an array whose closing
            # paren is simply not in the patch.  Without a bound, every
            # later line in the file would be read as a dependency.
            span += 1
            if span > _MAX_ARRAY_SPAN and not span_checked:
                span_checked = True
                if not _array_closes_later(
                        parsed, index, line.file, wanted):
                    field = None
                    continue

        body = _strip_comment(body)

        for token in _QUOTED_RE.findall(body):
            if _is_package_name(token):
                found[field].add(token)
        # Unquoted entries are legal in a PKGBUILD array, but the fallback
        # has to be validated rather than trusted: a diff hunk can leave an
        # array looking unterminated, and splitting arbitrary shell on
        # whitespace then yields "if", "[[", and "!" as dependency names.
        for token in re.split(r"[\s()]+", _QUOTED_RE.sub(" ", body)):
            if _is_package_name(token):
                found[field].add(token)

        if _closes_array(body):
            field = None
    return found


#: A scalar assignment whose value is not an array.  Used only to widen the
#: variable table; a `depends=(` opener is deliberately excluded so promoting
#: a context line cannot turn an unchanged dependency array into an added one.
_SCALAR_ASSIGN_RE = re.compile(r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*\+?=\s*[^(\s]")


def _with_context_assignments(diff_text: str, marker: str = "+") -> str:
    """*diff_text* with context-line scalar assignments marked as *marker*.

    ``resolve_added_lines`` builds its variable table from ``+`` lines only,
    so ``depends=("$_evil")`` added beside a *context* ``_evil=malware``
    resolved to nothing and the dependency disappeared.  A context scalar
    assignment is a fact about the file the diff is applied to, so it is
    promoted for the resolution pass.  Only scalar assignments are promoted:
    a promoted array opener would be read as an added dependency.  The
    ``-`` side is resolved by the same routine with ``marker="-"``, so a
    removed line's variables resolve against the recipe it came from.
    """
    out: list[str] = []
    for line in parse_diff_lines(split_lines(diff_text)).lines:
        if (line.side == "context" and not line.raw.rstrip().endswith("\\")
                and _SCALAR_ASSIGN_RE.match(line.content)):
            out.append(marker + line.content)
        else:
            out.append(line.raw)
    return "\n".join(out)


def _post_dependency_names(recipe, field: str) -> set[str] | None:
    """Names in *field*'s post-state family, or ``None`` when unsafe.

    The diff projection is ambiguous where two hunks meet: a hunk that ends
    on an ``optdepends=(`` opener and the next hunk's ``source=(...)`` body
    look like one array.  The whole post recipe settles that without
    guessing, so claims are intersected with the names this field actually
    holds after the change - including its ``field_<arch>`` arrays.

    ``None`` means the comparison is unsafe, not that the field is empty: a
    ``$``-bearing entry (the typed table does not resolve array entries)
    could stand for a claimed name, so that field keeps its diff-derived
    claims rather than losing a real addition.
    """
    entries = [
        entry
        for key, values in recipe.arrays.items()
        if key == field or key.startswith(field + "_")
        for entry in values
    ]
    # Lazy import: changes imports this module lazily inside change_delta,
    # and the scalar fold is its shared helper.
    if field in ("provides", "replaces", "conflicts"):
        from .changes import _resolve_relational

        entries = list(_resolve_relational(tuple(entries), recipe.scalars))
    else:
        from .changes import _fold_scalars

        entries = list(_fold_scalars(tuple(entries), recipe.scalars))
    if any("$" in entry for entry in entries):
        return None
    return {normalize_dependency(entry) for entry in entries}


def extract_dependency_changes(
    diff_text: str,
    pkgbase: str = "",
    current_text: str | None = None,
) -> dict[str, set[str]]:
    """Return ``{field: {added names}}`` for a PKGBUILD diff.

    Variables are resolved first, so ``depends=("$_pkgname-x11")`` is
    compared as its expanded value where that value is known.

    When *current_text* is the authoritative post-state PKGBUILD, each claim
    is intersected with the names that field actually holds after the change.
    A hunk boundary can make one dependency array look like the continuation
    of another; the full recipe answers that without guessing.  A parse
    failure returns the unvalidated diff result, so validation never becomes
    a new refusal path.
    """
    # Resolved so that depends=("$_pkgname-x11") is compared by its real
    # name where the value is known; positions are preserved.  Context
    # assignments are promoted so a variable declared outside the hunk still
    # resolves the added line that uses it.  Both sides are resolved: the
    # removed side with its own table, so a re-emitted array entry holding
    # ``${pkgbase%-bin}`` resolves to the same names it held before the
    # diff instead of the raw literal failing the package-name filter and
    # dropping out of the before set.
    after = _side_names(
        resolve_added_lines(_with_context_assignments(diff_text, "+")), "+"
    )
    before = _side_names(
        resolve_removed_lines(_with_context_assignments(diff_text, "-")), "-"
    )

    added: dict[str, set[str]] = {}
    for f in DEP_FIELDS:
        names = {normalize_dependency(n) for n in after[f]} - {
            normalize_dependency(n) for n in before[f]
        }
        # The stem check suppresses companion packages, which is right for
        # dependencies but is the whole signal for provides/replaces: a
        # package claiming to be an *unrelated* one is the hijack.  That
        # comparison is made by the rule, so only the universal filters
        # (unresolved variables, sonames) apply here.
        if f in ("provides", "replaces", "conflicts"):
            added[f] = {n for n in names if not is_ignorable(n)}
        else:
            added[f] = {n for n in names if not is_ignorable(n, pkgbase)}

    if current_text and current_text.strip():
        try:
            from .recipedoc import parse_recipe

            recipe = parse_recipe(current_text)
        except Exception:
            return added
        for field in DEP_FIELDS:
            actual = _post_dependency_names(recipe, field)
            if actual is not None:
                added[field] = added[field] & actual
    return added
