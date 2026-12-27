"""Extracted from structural.py: _checksums."""

import re
from ...differ import (
    checksum_array_parity_in_text,
)
from ..build import (
    _INTERPRETER_FETCH,
)
from ...config import NETWORK_CLIENT
from ...coverage import note_stage_failure
from ...findings import stamp
from ...recipedoc import recipe_states
from ...rules import find_line_in_diff
from ...diffdoc import parse_diff_lines
from ...tokenizer import split_lines

__all__ = ['_CHECKSUM_ADDED_RE', '_CHECKSUM_ARRAY_NAMES', '_CHECKSUM_EMPTIED_RE', '_CHECKSUM_REMOVED_LINE_RE', '_CHECKSUM_SKIP_RE', '_CHECKSUM_STRENGTH', '_FETCH_IN_PACKAGE_RE', '_HARDENING_OPTIONS', '_INTERPRETER_FETCH_RE', '_SCHEME_MARKERS', '_family_values', '_first_insertion_index', '_ip_literal_hosts', '_is_checksum_array', '_is_subsequence', '_line_has_scheme', '_package_fetch_client', '_removed_declarations', '_require_content_change', '_skip_positions', '_url_host', '_userinfo_urls', 'addendum4_findings', 'array_order_changes', 'isolated_checksum_insertion', 'only_local_checksums_changed', 'per_arch_checksums_cover_sources', 'recipe_checksum_parity_finding', 'substantive_change_outside_checksums']

_CHECKSUM_SKIP_RE = re.compile(
    r"sha256sums\s*=\s*\(?\s*[\'\"]?(?:SKIP|NONE)"
)

_CHECKSUM_EMPTIED_RE = re.compile(
    r"sha256sums\s*=\s*\(\s*\)"
)

_CHECKSUM_ADDED_RE = re.compile(
    r"sha256sums\s*=\s*\('[a-fA-F0-9]"
)

_CHECKSUM_REMOVED_LINE_RE = re.compile(
    r"sha256sums"
)

_FETCH_IN_PACKAGE_RE = re.compile(
    r"(?:^|[;&|(])\s*(?:" + NETWORK_CLIENT + r")\b",
    re.IGNORECASE | re.MULTILINE,
)

_INTERPRETER_FETCH_RE = re.compile(_INTERPRETER_FETCH, re.IGNORECASE)

_SCHEME_MARKERS = ("://", "magnet:", "ipfs:", "ipns:")

def _line_has_scheme(line: str) -> bool:
    lowered = line.lower()
    return any(marker in lowered for marker in _SCHEME_MARKERS)

def _mask_quoted(line: str) -> str:
    """Blank out quoted literals, keeping ``$(...)`` bodies visible.

    Inside single quotes nothing expands, so the whole span is data.  Inside
    double quotes only the literal characters are data; a command
    substitution still runs, so its body is copied through.
    """
    out: list[str] = []
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if ch == "'":
            i += 1
            while i < n and line[i] != "'":
                i += 1
            i += 1
            out.append(" ")
            continue
        if ch == '"':
            i += 1
            while i < n and line[i] != '"':
                if line[i] == "$" and i + 1 < n and line[i + 1] == "(":
                    depth = 0
                    start = i
                    while i < n:
                        if line[i] == "(":
                            depth += 1
                        elif line[i] == ")":
                            depth -= 1
                            if depth == 0:
                                i += 1
                                break
                        i += 1
                    out.append(line[start:i])
                    continue
                i += 1
            i += 1
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _package_fetch_client(body: str) -> str | None:
    """The first fetch command in a function body, or ``None``.

    Command-position only (see the regexes above); an assignment whose
    value is literal data is skipped, while a command substitution
    (``x=$(curl ...)``) is still a fetch.
    """
    for raw_line in split_lines(body):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if (re.match(r"(?:export\s+|local\s+)?[A-Za-z_]\w*\s*\+?=", stripped)
                and "$(" not in stripped and "`" not in stripped):
            continue
        # A client inside a quoted string is text, not a command: the
        # `hush install  (links the config …)` message in an install hook
        # read as `links` the browser and made C015 claim package() fetched.
        # Command substitutions stay visible, because `x="$(curl …)"` runs.
        probe = _mask_quoted(raw_line)
        match = _FETCH_IN_PACKAGE_RE.search(probe)
        if match:
            return match.group(0).strip()
        interpreter = _INTERPRETER_FETCH_RE.search(probe)
        if interpreter and _line_has_scheme(raw_line):
            return interpreter.group(0)
    return None

_CHECKSUM_ARRAY_NAMES = frozenset({
    "md5sums", "sha1sums", "sha224sums", "sha256sums", "sha384sums",
    "sha512sums", "b2sums",
})

def _is_checksum_array(name: str) -> bool:
    return (name in _CHECKSUM_ARRAY_NAMES
            or name.split("_", 1)[0] in _CHECKSUM_ARRAY_NAMES)

def _skip_positions(entries) -> set[int]:
    return {
        index for index, entry in enumerate(entries)
        if entry.strip().upper() in ("SKIP", "NONE")
    }

def _require_content_change(config) -> bool:
    """The ``c014.require_content_change`` gate (``h099`` alias)."""
    thresholds = (config or {}).get("thresholds", {})
    section = thresholds.get("c014") or thresholds.get("h099") or {}
    return bool(section.get("require_content_change", True))

def array_order_changes(diff_text: str, config: dict | None = None,
                        pre=None, post=None):
    """Checksum arrays whose entries moved, with delta and span.

    Returns ``[(array_name, ArrayDelta, span)]``.  Ordering facts come from
    the typed recipe arrays (positions are preserved there); the rule never
    re-reads diff text.  A reorder with no content change and no SKIP
    movement is reformatting, so the default gate stands it down.
    """
    from ...recipedoc import array_diff
    from ...changes import _drop_unclosed_arrays

    try:
        doc = parse_diff_lines(split_lines(diff_text))
        if pre is None or post is None:
            pre, post = recipe_states(doc)
        # A hunk can show an array opener without its closer; the projection
        # then reads the next hunk's lines as entries.  Fail closed per side
        # (the same rule change_delta applies) so a checksum array cut by a
        # hunk boundary is not diffed against an unrelated hunk's text.
        pre_arrays = _drop_unclosed_arrays(
            pre.arrays, "\n".join(doc.pre_lines()))
        post_arrays = _drop_unclosed_arrays(
            post.arrays, "\n".join(doc.post_lines()))
    except Exception:
        note_stage_failure("checksum-array-parse")
        if pre is None or post is None:
            return []
        pre_arrays, post_arrays = pre.arrays, post.arrays
    require_content = _require_content_change(config)
    names = {name for name in pre_arrays if _is_checksum_array(name)}
    names |= {name for name in post_arrays if _is_checksum_array(name)}
    changes = []
    for name in sorted(names):
        old = pre_arrays.get(name, ())
        new = post_arrays.get(name, ())
        # A hunk can show part of a closed array; entries outside it become
        # empty placeholders. Position is then unknown, and a difference
        # between two partial projections is not evidence of a reorder
        # (pacman-static: removing one zlib patch shifted the SKIP slots).
        if any(not str(entry).strip() for entry in (*old, *new)):
            continue
        delta = array_diff(old, new)
        if not delta.reordered:
            continue
        content_changed = bool(delta.gained or delta.lost)
        skip_moved = _skip_positions(old) != _skip_positions(new)
        if require_content and not (content_changed or skip_moved):
            continue
        spans = post.array_spans.get(name) or pre.array_spans.get(name) or ()
        changes.append((name, delta, spans[0] if spans else None))
    return changes

def _is_subsequence(small, big) -> bool:
    """True when ``small`` appears in ``big`` in order (insertions allowed)."""
    it = iter(big)
    return all(item in it for item in small)

def _first_insertion_index(old, new):
    """Index of the first entry that only exists in ``new``, or None.

    ``old`` must be a subsequence of ``new`` (pure insertion).  Returns the
    first position at which ``new`` diverges from ``old``.
    """
    if len(new) <= len(old):
        return None
    for i in range(len(old)):
        if new[i] != old[i]:
            return i
    return len(old)

def isolated_checksum_insertion(pre, post, name: str):
    """The mildest shape: a checksum entry inserted out of parity.

    A checksum array gains an entry (relative order of the rest preserved)
    whose index differs from the index at which the corresponding ``source``
    entry was inserted, so the hash/source positional pairing is perturbed
    without a reorder.  Returns ``(checksum_index, source_index)`` or None.
    """
    if pre is None or post is None:
        return None
    old_ck = pre.arrays.get(name, ())
    new_ck = post.arrays.get(name, ())
    old_src = pre.arrays.get("source", ())
    new_src = post.arrays.get("source", ())
    if not (old_ck and new_ck and old_src and new_src):
        return None
    # The pairing must have been aligned before the change.  A package whose
    # checksum array was already a different length (a partial hunk, or a
    # pre-existing misalignment) cannot prove this diff perturbed the slots.
    if len(old_ck) != len(old_src):
        return None
    if not (_is_subsequence(old_ck, new_ck) and _is_subsequence(old_src, new_src)):
        return None
    # Repeated values such as several SKIP entries make the insertion slot
    # ambiguous: deleting any one of the equal neighbours reproduces the old
    # array, so an index comparison cannot claim a slot moved.
    def _insertion_positions(old_values, new_values) -> set[int]:
        if len(new_values) != len(old_values) + 1:
            return set()
        positions = set()
        for index in range(len(new_values)):
            if new_values[:index] + new_values[index + 1:] == old_values:
                positions.add(index)
        return positions

    ck_positions = _insertion_positions(old_ck, new_ck)
    src_positions = _insertion_positions(old_src, new_src)
    if not ck_positions or not src_positions:
        return None
    if len(ck_positions) != 1 or len(src_positions) != 1:
        return None
    ck_idx = _first_insertion_index(old_ck, new_ck)
    src_idx = _first_insertion_index(old_src, new_src)
    if ck_idx is None or src_idx is None or ck_idx == src_idx:
        return None
    return ck_idx, src_idx

_CHECKSUM_STRENGTH = ("b2sums", "sha512sums", "sha256sums", "sha1sums",
                      "md5sums")

_HARDENING_OPTIONS = frozenset(
    {"!strip", "!debug", "!lto", "!fortify", "!debugsplit"})


def per_arch_checksums_cover_sources(arrays) -> bool:
    """True when arch-scoped checksum arrays back every arch-scoped source.

    ``source=()``/``sha256sums=()`` beside ``source_x86_64``/
    ``sha256sums_x86_64`` is the documented per-architecture form, not an
    emptied checksum list: makepkg pairs each ``source_<arch>`` with the
    checksum array that carries the same suffix.  H002 owns "the source is
    unbacked", so it must read the scoped arrays before calling the empty
    generic ones emptied (openviking-bin shipped exactly this shape).
    """
    if getattr(arrays, "get", None) is None:
        return False
    arch_sources = {
        key: (arrays.get(key) or ())
        for key in arrays
        if key.startswith("source_") and key != "source_"
    }
    if not arch_sources or arrays.get("source"):
        return False
    for key, sources in arch_sources.items():
        suffix = key[len("source_"):]
        sums = next(
            (arrays.get(base + "_" + suffix) for base in _CHECKSUM_STRENGTH
             if arrays.get(base + "_" + suffix)),
            (),
        )
        if not sums or len(sums) != len(sources):
            return False
        if any(str(value).strip().upper() in ("SKIP", "NONE") for value in sums):
            return False
    return True


def _family_values(arrays, base: str) -> tuple[str, ...]:
    """Every ``base``/``base_<arch>`` array's entries, concatenated."""
    out: list[str] = []
    for key in sorted(arrays):
        if key == base or key.startswith(base + "_"):
            out.extend(arrays[key])
    return tuple(out)

_SIGNATURE_SOURCE_RE = re.compile(r"\.(?:sig|asc|sign)(?:[?#].*)?$", re.IGNORECASE)


def _signature_source(arrays) -> bool:
    """True when a declared source is a detached signature file."""
    for entry in _family_values(arrays, "source"):
        target = str(entry).split("::", 1)[-1].strip()
        if _SIGNATURE_SOURCE_RE.search(target):
            return True
    return False


def _validpgpkeys_gained(pre, post) -> bool:
    """True when this diff adds a trusted signing key."""
    if pre is None or post is None:
        return False
    before = set(_family_values(pre.arrays, "validpgpkeys"))
    after = set(_family_values(post.arrays, "validpgpkeys"))
    return bool(after - before)


def _signature_verification_introduced(pre, post) -> bool:
    """True when this diff newly trusts a key *and* ships its signature.

    A hash-length reduction beside a newly added ``validpgpkeys`` entry is not
    a verification downgrade: makepkg verifies the source signature itself, so
    the artifact is authenticated independently of the hash.  The key change
    is owned by H078/T001/T003, so C022 stands down rather than double-count
    the same diff (the lttng-tools shape: sha512 -> sha256 + ``.asc`` +
    ``validpgpkeys``).
    """
    if pre is None or post is None:
        return False
    before = set(_family_values(pre.arrays, "validpgpkeys"))
    after = set(_family_values(post.arrays, "validpgpkeys"))
    return bool(after - before) and _signature_source(post.arrays)


def _removed_declarations(doc) -> set[str]:
    """Array names whose declaration line is removed and not re-added."""
    if doc is None:
        return set()
    removed: set[str] = set()
    added: set[str] = set()
    for line in doc.lines:
        match = re.match(r"\s*([A-Za-z_]\w*)\s*\+?=", line.content)
        if not match:
            continue
        if line.side == "remove":
            removed.add(match.group(1))
        elif line.side == "add":
            added.add(match.group(1))
    return removed - added

def _array_opener_name(content: str) -> str | None:
    """The array name when *content* opens a ``name=(`` assignment.

    Hand-rolled (not a module-level regex) because a leading-``\\s*``
    assignment pattern trips the adversarial regex audit while buying
    nothing here: the caller only needs the name at the line's first
    non-blank character.
    """
    s = content.lstrip()
    i = 0
    n = len(s)
    if i < n and (s[i].isalpha() or s[i] == "_"):
        i += 1
        while i < n and (s[i].isalnum() or s[i] == "_"):
            i += 1
    else:
        return None
    name = s[:i]
    while i < n and s[i].isspace():
        i += 1
    if i < n and s[i] == "+":
        i += 1
    if i < n and s[i] == "=":
        i += 1
    else:
        return None
    while i < n and s[i].isspace():
        i += 1
    return name if i < n and s[i] == "(" else None

_HEX_CHECKSUM_VALUE_RE = re.compile(r"[0-9a-fA-F]{32,128}")


def only_local_checksums_changed(diff_text: str, current_text: str | None) -> bool:
    """True when every changed checksum backs a committed (non-URL) source.

    C001's silent-swap shape is a *remote* artifact blessed again at the same
    version.  A checksum that changed for a file committed beside the recipe
    (a locally maintained ``.patch``) is the maintainer editing that file,
    and the recipe diff shows it; demote to C002 instead of claiming a remote
    swap.  Returns False whenever a changed hash backs a URL source so a real
    remote rotation keeps the HIGH fire.
    """
    if not current_text:
        return False
    try:
        doc = parse_diff_lines(split_lines(diff_text))
    except Exception:  # noqa: BLE001 - an unparsable diff must not demote
        return False
    changed = set()
    for line in doc.lines:
        if line.side != "add" or line.raw.startswith("+++"):
            continue
        for match in _HEX_CHECKSUM_VALUE_RE.finditer(line.content):
            changed.add(match.group(0).lower())
    if not changed:
        return False
    from ...recipedoc import parse_recipe

    try:
        arrays = parse_recipe(current_text, file="PKGBUILD").arrays
    except Exception:  # noqa: BLE001 - an unparsable recipe must not demote
        return False
    saw_local = saw_remote = False
    for name, values in arrays.items():
        if not _is_checksum_array(name):
            continue
        base, _, suffix = name.partition("_")
        source_name = "source" + (f"_{suffix}" if suffix else "")
        sources = arrays.get(source_name)
        if sources is None:
            sources = arrays.get("source", ())
        for index, value in enumerate(values):
            if str(value).lower() not in changed:
                continue
            source = sources[index] if index < len(sources) else None
            if not source:
                return False
            target = source.split("::", 1)[-1]
            if "://" in target:
                saw_remote = True
            else:
                saw_local = True
    return saw_local and not saw_remote


def substantive_change_outside_checksums(diff_text: str) -> bool:
    """True when the diff changes recipe content beyond the checksum arrays.

    C001's HIGH claim is the *surgical* shape: sha256sums move while the
    recipe otherwise stands still, which is how a swapped artifact is
    blessed without a version bump.  A checksum refresh in the middle of a
    broader maintenance revision (pkgdesc, options, build() rewritten at a
    standing version - the nuvio-desktop shape) is routine packaging; the
    HIGH fire there is a false positive, so the engine demotes it to C002.
    Statement membership is tracked by paren depth: a ``*sums*=(`` opener
    starts a checksum statement that ends when the depth returns to zero,
    and any other added/removed content line counts as substantive.
    """
    try:
        doc = parse_diff_lines(split_lines(diff_text))
    except Exception:
        return True
    in_checksum = False
    depth = 0
    for line in doc.lines:
        content = line.content
        opener_name = _array_opener_name(content)
        starts_checksum = opener_name is not None and _is_checksum_array(opener_name)
        if not in_checksum and not starts_checksum:
            if line.side in ("add", "remove"):
                stripped = content.strip()
                if stripped and not stripped.startswith("#"):
                    return True
            continue
        if starts_checksum and not in_checksum:
            in_checksum = True
            depth = 0
        depth += content.count("(") - content.count(")")
        if in_checksum and depth <= 0:
            in_checksum = False
    return False

def _url_host(url: str) -> str:
    from ...buckets import canonical_host

    if "://" not in url:
        return ""
    return canonical_host(url.split("://", 1)[1].split("/", 1)[0])

_CREDENTIAL_QUERY_KEYS = {
    "token", "key", "secret", "password", "passwd", "sig", "signature",
    "access_token", "x-amz-credential", "x-amz-signature", "apikey",
    "api_key", "auth",
}


def _credential_urls(urls) -> list[str]:
    """URLs carrying credentials in userinfo or a known query key."""
    out = []
    for url in urls:
        if "://" not in url:
            continue
        if "@" in url.split("://", 1)[1].split("/", 1)[0]:
            out.append(url)
            continue
        try:
            from urllib.parse import parse_qsl, urlsplit

            keys = {
                str(key).lower()
                for key, _value in parse_qsl(
                    urlsplit(url).query, keep_blank_values=True)
            }
        except (TypeError, ValueError):
            keys = set()
        if keys & _CREDENTIAL_QUERY_KEYS:
            out.append(url)
    return out


def _userinfo_urls(urls) -> list[str]:
    """URLs carrying userinfo before the host (credentials in a source)."""
    return [url for url in urls if "://" in url
            and "@" in url.split("://", 1)[1].split("/", 1)[0]]

def _ip_literal_hosts(hosts) -> list[str]:
    import ipaddress

    out: list[str] = []
    for host in hosts:
        try:
            ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            continue
        out.append(host)
    return out

def addendum4_findings(diff_text, scope_doc, pre, post, source_changes,
                       config, add, tree_manifest=None,
                       post_text=None) -> None:
    """G1/G3/G4/G5/G6/G7 predicates over the typed core."""
    from ...recipedoc import array_diff

    # G1 (C020): credentials embedded in a gained source URL.  The value
    # itself is never printed - evidence shows the host only.
    if _credential_urls(source_changes.added_urls):
        hosts = []
        for url in _credential_urls(source_changes.added_urls):
            host = _url_host(url)
            if host and host not in hosts:
                hosts.append(host)
        add("C020", "Credentials In A Source URL", "HIGH", "source",
            "gained source URL(s) carry embedded credentials for "
            + ", ".join(hosts),
            line=find_line_in_diff(diff_text, r"://[^/\s'\"]*@"),
            hosts=", ".join(hosts))

    # G6 (C024): an added/modified .install no install= declaration names.
    # This is the "dead hook" case: either install= is entirely absent, or it
    # names a different file, so pacman never runs the shipped hook.
    if scope_doc is not None:
        declared = post.scalars.get("install", "") if post is not None else ""
        # The diff reconstruction holds only what the hunks show, so an
        # `install=` that is unchanged and sits outside the hunk reads as
        # absent, and C024 fired on packages that do declare their install
        # file (keymux/sonarr-develop: `install=keymux.install`).  The
        # complete new recipe is authoritative whenever the caller has it.
        if post_text:
            try:
                from ...recipedoc import parse_recipe

                declared = parse_recipe(post_text).scalars.get("install", "")
            except Exception:  # noqa: BLE001 - a refusal keeps the diff read
                note_stage_failure("checksum-install-parse")
        declared_base = declared.rsplit("/", 1)[-1] if declared else ""
        # A variable-bearing declaration cannot be basename-compared without
        # resolution; treat it as declaring rather than guess a mismatch.
        if "$" in declared:
            declared_base = ""
        for file in scope_doc.files:
            if not file.path.endswith(".install") or file.status == "removed":
                continue
            base = file.path.rsplit("/", 1)[-1]
            if not declared:
                add("C024", "Install Script Not Declared", "MEDIUM",
                    "composition",
                    f"{file.path} is shipped but install= does not name "
                    "it; pacman never runs the hook",
                    file=file.path, line=None)
                break
            if declared_base and base and base != declared_base:
                add("C024", "Install Script Not Declared", "MEDIUM",
                    "composition",
                    f"{file.path} is shipped but install= names "
                    f"{declared_base}, not it; pacman never runs this hook",
                    file=file.path, line=None)
                break
        # G6(a) (C027): install= names a file the diff/tree does not carry -
        # a dangling declaration, almost always benign but worth an INFO.
        # Tree knowledge is required (never guess): without the manifest the
        # absence could just be an unchanged file outside the hunk.
        if declared and tree_manifest is not None:
            wanted = declared.rsplit("/", 1)[-1]
            seen = {f.path.rsplit("/", 1)[-1] for f in scope_doc.files}
            seen |= {str(p).rsplit("/", 1)[-1] for p, _body in tree_manifest}
            if wanted not in seen:
                add("C027", "Declared Install Script Is Absent", "INFO",
                    "integrity",
                    f"install= names {declared}, which the diff and the tree "
                    "do not carry",
                    file="PKGBUILD", line=None)

    if pre is None or post is None:
        return

    # G3 (C021): the test-dependency array removed while a build function
    # changed - dropping the checks that would catch a payload.  Dropping
    # `checkdepends` eliminates the test-suite execution outright, which is
    # the shape this rule claims.  `optdepends` is not that shape: it lists
    # optional runtime suggestions, so removing one (yapfast dropped
    # vulkan-icd-loader when it moved rendering to GL) removes no check and
    # cannot hide a payload.
    # A transitional package removes the build function itself; there is no
    # build change left to hide a removed check behind.  C021's claim is
    # "tests/dependencies were dropped while the build changed", not "the
    # package stopped building".
    build_remains = any(post.functions.get(fn) for fn in
                        ("build", "prepare", "check"))
    # A dependency moved between arrays (optdepends -> checkdepends) was
    # reclassified, not lost.
    def dependency_name(entry: str) -> str:
        # `foo: description`, `foo>=1.0`, `foo=1:2` all name `foo`.
        return re.split(r"[:<>=]", str(entry), maxsplit=1)[0].strip().lower()

    post_dependencies = {
        dependency_name(entry)
        for field in ("depends", "makedepends", "checkdepends",
                      "optdepends", "provides", "replaces", "conflicts")
        for entry in _family_values(post.arrays, field)
    }
    if build_remains:
        name = "checkdepends"
        lost = [
            entry for entry in array_diff(
                _family_values(pre.arrays, name),
                _family_values(post.arrays, name)).lost
            if dependency_name(entry) not in post_dependencies
        ]
        if lost:
            # Removing a coverage/lint plugin while the runner and the rest
            # of the check dependencies remain does not eliminate the
            # test-suite execution C021 claims to protect.  Only a removed
            # runner (or an emptied array) is the HIGH shape.
            runners = [
                entry for entry in lost
                if re.search(r"(?:^|[-_])(?:pytest|py\.test|nose2?|tox|"
                             r"unittest|bats|prove)$", dependency_name(entry))
            ]
            if runners or not _family_values(post.arrays, name):
                lost = runners or lost
                check_removed = (
                    bool(pre.functions.get("check"))
                    and not post.functions.get("check")
                )
                test_removed = (
                    bool(runners)
                    or check_removed
                    or (not _family_values(post.arrays, name)
                        and not post.functions.get("check"))
                )

                def resolved_function(scope, function_name: str) -> str:
                    body = (scope.functions or {}).get(function_name)
                    if not body:
                        return ""
                    scalars = getattr(scope, "scalars", {}) or {}
                    text = str(body)
                    for scalar_name, value in sorted(
                        scalars.items(), key=lambda kv: len(kv[0]), reverse=True
                    ):
                        text = text.replace("${" + scalar_name + "}", str(value))
                        text = text.replace("$" + scalar_name, str(value))
                    text = re.sub(r"[\"'`]", "", text)
                    text = re.sub(r"\s+", " ", text).strip()
                    text = text.replace("/ ", " ")
                    while text.endswith("/"):
                        text = text[:-1]
                    while "//" in text:
                        text = text.replace("//", "/")
                    return text

                build_changed = any(
                    resolved_function(pre, fn) != resolved_function(post, fn)
                    for fn in ("build", "prepare")
                )

                def source_hosts(scope) -> set[str]:
                    hosts: set[str] = set()
                    for entry in _family_values(scope.arrays, "source"):
                        match = re.search(r"://([^/?#\s]+)", str(entry))
                        if match:
                            hosts.add(match.group(1).lower())
                    return hosts

                def source_count(scope) -> int:
                    entries = list(_family_values(scope.arrays, "source"))
                    scalar = (getattr(scope, "scalars", {}) or {}).get("source")
                    if scalar:
                        entries.append(str(scalar))
                    return len(entries)

                source_changed = (
                    source_hosts(pre) != source_hosts(post)
                    or source_count(pre) != source_count(post)
                )
                if test_removed and (build_changed or source_changed):
                    add("C021", "Dependency Removal During A Build Change",
                        "HIGH", "composition",
                        f"{name} lost {', '.join(sorted(set(lost))[:3])} while "
                        "a build function changed",
                        line=None, field=name,
                        lost=", ".join(sorted(set(lost))[:5]))

    # G4 (C022): verification downgraded to a weaker algorithm.  The
    # strongest array must be *declared removed in this diff* (a partial
    # post projection that simply does not show it is not a removal), and
    # a strictly weaker array must remain.
    present = {base: _family_values(pre.arrays, base)
               for base in _CHECKSUM_STRENGTH}
    post_present = {base: _family_values(post.arrays, base)
                    for base in _CHECKSUM_STRENGTH}
    removed_names = _removed_declarations(scope_doc)
    strongest = next((base for base in _CHECKSUM_STRENGTH if present[base]), None)
    strongest_gone = strongest is not None and (
        strongest in removed_names
        or (strongest in post.arrays and not post_present[strongest])
    )
    if (strongest is not None and strongest_gone
            and not _signature_verification_introduced(pre, post)):
        # Only a *strictly weaker* array remaining is a downgrade.  The
        # order is strongest first, so the weaker arrays are the ones after
        # `strongest`; a stronger array that merely appears in the same diff
        # (sha256 -> sha512) is an upgrade, not a downgrade.
        weaker = [base for base in _CHECKSUM_STRENGTH[
            _CHECKSUM_STRENGTH.index(strongest) + 1:] if post_present[base]]
        # Dropping sha512/b2 while sha256 remains is not an integrity
        # downgrade: every retained array is still collision-resistant.
        # The downgrade claim starts below sha256 (sha1/md5), where the
        # remaining digest no longer carries the same guarantee.
        retained = [base for base in _CHECKSUM_STRENGTH if post_present[base]]
        best_retained = retained[0] if retained else None
        # A newly trusted key is the trust-root change the downgrade
        # guards: the key can authenticate a *future* artifact whose hash
        # this recipe no longer checks at the same strength.  It is only
        # safe to read as an upgrade when the diff also ships the
        # signature (the `_signature_verification_introduced` stand-down
        # above); a bare `validpgpkeys` entry verifies nothing.
        still_strong = (
            best_retained is not None
            and _CHECKSUM_STRENGTH.index(best_retained)
            <= _CHECKSUM_STRENGTH.index("sha256sums")
            and not _validpgpkeys_gained(pre, post)
        )
        # Stands down when every array was removed together: H002 owns it.
        if weaker and any(post_present.values()) and not still_strong:
            add("C022", "Checksum Strength Downgraded", "HIGH", "integrity",
                f"{strongest} removed or emptied while "
                f"{', '.join(weaker)} remains",
                line=None, lost=strongest, retained=", ".join(weaker))

    # G5 (C023): a gained host that is a bare IP literal.
    literal_hosts = _ip_literal_hosts(
        sorted({_url_host(url) for url in source_changes.added_urls} - {""}))
    if literal_hosts:
        add("C023", "IP-Literal Source Host", "MEDIUM", "source",
            "gained source host(s) are IP literals: "
            + ", ".join(literal_hosts[:3]),
            line=None, hosts=", ".join(literal_hosts[:5]))

    # G7 (C025): a hardening option gained.
    gained_options = array_diff(
        pre.arrays.get("options", ()), post.arrays.get("options", ())).gained
    # !debug, !strip and !lto describe debug-info/optimisation choices, not
    # a mitigation on the installed binary.  Only count one when the recipe
    # switches a previously enabled option off; declaring it for the first
    # time is not a hardening regression.
    old_options = {
        str(option).strip("\"'") for option in pre.arrays.get("options", ())
    }
    hardening = sorted(
        option for option in set(gained_options) & _HARDENING_OPTIONS
        if (option[1:] in old_options
            if option in {"!debug", "!strip", "!lto"}
            else True)
    )
    # A prebuilt (-bin) recipe ships upstream binaries: !strip/!debug
    # there describes the artifact, not a build the recipe hardened
    # away (ztty).  Only charge recipes that compile something.
    _pkgname = ""
    try:
        _pkgname = str(post.scalars.get("pkgname", "") or "")
    except Exception:
        _pkgname = ""
    if hardening and not _pkgname.rstrip("\"'").endswith(("-bin", "_bin")):
        add("C025", "Hardening Option Disabled", "LOW", "build",
            "options gained hardening-disabling entries: "
            + ", ".join(hardening),
            line=None, options=", ".join(hardening))

def recipe_checksum_parity_finding(recipe_text: str) -> dict | None:
    """H091 for a first-seen recipe, which has no diff to read arrays from.

    A new package is exactly where a source slipped in beside a checksum
    list nobody recounted is least likely to be noticed, and the fresh
    analysis path ran no integrity rule at all.
    """
    if not recipe_text:
        return None
    parity = checksum_array_parity_in_text(recipe_text)
    if parity is None:
        return None
    n_src, n_sum, var = parity
    return stamp({
        "rule_id": "H091", "name": "Checksum Array Shorter Than Source Array",
        "severity": "HIGH", "category": "integrity",
        "match": f"{n_src} sources declared against {n_sum} {var} entries",
        "file": "PKGBUILD", "line": None,
        "params": {"sources": n_src, "sums": n_sum, "var": var},
    })
