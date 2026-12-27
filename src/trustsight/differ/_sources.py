"""Extracted from differ.py: _sources."""

import re
from ..diffdoc import parse_diff_lines
from ..expansion import resolve_text, text_variable_table, variable_table
from ..schema import SourceChanges
from ..line_lex import _heredoc_body_indices, strip_comment_stateful
from ..tokenizer import split_lines
from ._bounds import MAX_URLS_PER_SIDE, MAX_URL_TOKEN_BYTES
from ._checksums import detect_checksum_changes, detect_checksum_removed
from ._common import (
    _SOURCE_ARRAY_START_RE, _clean_url, _is_metadata_path, _post_diff_lines,
)

__all__ = ['_ARRAY_TOKEN_RE', '_CMD_SUBST_RE', '_DKMS_RE', '_GIT_PKG_RE', '_SIG_SRC_RE', '_SKIP_JUSTIFICATION_CHECKS', '_SOURCE_CMD_SUBST_RE', '_SOURCE_OPEN_RE', '_URL_TOKEN_RE', '_VALIDPGPKEYS_RE', '_VCS_SOURCE_RE', 'extract_source_array_urls', 'extract_urls_from_diff', 'is_skip_justified', 'local_source_names', 'resolved_source_urls', 'source_array_has_command_substitution', 'urls_from_pkgbuild_text']

_VCS_SOURCE_RE = re.compile(
    r"^[+ ](?:.*\b(?:git\+https?://|git://|svn://|hg://|bzr://|svn\+https?://|git\+ssh://))",
    re.IGNORECASE,
)

_GIT_PKG_RE = re.compile(r"^[+ ]\s*source\s*=.*\.git\b", re.IGNORECASE)

_SIG_SRC_RE = re.compile(r"\.(?:sig|asc)[\'\"]?(?:\s|\)|$)", re.IGNORECASE)

_VALIDPGPKEYS_RE = re.compile(r"^[+ ]\s*validpgpkeys\s*=\s*\(", re.IGNORECASE)

_DKMS_RE = re.compile(r"^[+ ]\s*DKMS", re.IGNORECASE)

_SKIP_JUSTIFICATION_CHECKS = [
    ("vcs source", lambda t: bool(_VCS_SOURCE_RE.search(t) or _GIT_PKG_RE.search(t) or _DKMS_RE.search(t))),
    ("validpgpkeys present", lambda t: bool(_VALIDPGPKEYS_RE.search(t))),
]

_OPENSSL_VERIFY_RE = re.compile(
    r"\bopenssl\s+(?:pkeyutl\b[^\n;&|]*-verify\b"
    r"|dgst\b[^\n;&|]*-verify\b|verify\b)",
    re.IGNORECASE,
)
_PINNED_KEY_ASSIGN_RE = re.compile(
    r"(?m)^[+\s]*(?:export\s+|local\s+|readonly\s+)?"
    r"([A-Za-z_][A-Za-z0-9_]*key[A-Za-z0-9_]*)\s*=\s*"
    r"(?:['\"]([A-Za-z0-9+/=]{16,})['\"]|([A-Za-z0-9+/=]{16,}))\s*$",
    re.IGNORECASE,
)
_PEM_KEY_RE = re.compile(r"-----BEGIN (?:PUBLIC KEY|CERTIFICATE)-----")


def _pinned_signature_verification(text: str) -> bool:
    """True when the recipe verifies with a static, embedded public key."""
    if not text or not _OPENSSL_VERIFY_RE.search(text):
        return False
    return bool(_PINNED_KEY_ASSIGN_RE.search(text) or _PEM_KEY_RE.search(text))

#: A VCS scheme inside a resolved ``source`` array entry.  The diff-side check
#: is line-anchored; this one reads the value the tokenizer produced.
_VCS_ENTRY_RE = re.compile(
    r"git\+https?://|git\+ssh://|git://|svn\+https?://|svn://|hg://|bzr://",
    re.IGNORECASE,
)


def _recipe_skip_justification(recipe_text: str) -> str:
    """The justification for a SKIP that the *head recipe* carries.

    Read through the typed recipe (``recipedoc``), not a raw line walk: a
    ``source`` entry is a resolved value, so a VCS source or a
    ``validpgpkeys`` declaration that sits outside the diff hunk is still
    seen.  A parse the tokenizer refuses justifies nothing (it is not a
    licence to assume the SKIP is fine).
    """
    from ..recipedoc import parse_recipe

    try:
        recipe = parse_recipe(recipe_text)
    except Exception:  # noqa: BLE001 - a refusal justifies nothing
        return ""
    sources = recipe.arrays.get("source", ())
    if any("PKGBUILD_EXTRAS" in str(s) for s in sources):
        # A python-packaging sentinel source: the checksum array is a
        # placeholder for the generated extras, and the real wheel is hashed
        # in the same array (python-ffmpeg-core/typed-ffmpeg).
        return "generated extras placeholder"
    if any(_VCS_ENTRY_RE.search(str(s)) or str(s).rstrip("'\"").endswith(".git")
           for s in sources):
        return "vcs source"
    if "validpgpkeys" in recipe.arrays or "validpgpkeys" in recipe.scalars:
        return "validpgpkeys present"
    keys = list(recipe.arrays) + list(recipe.scalars)
    if any(str(k).upper().startswith("DKMS") for k in keys):
        return "vcs source"
    # The source archive is unreadable (a build-server archive, a redirect),
    # but the recipe verifies the extracted payload against a hash list.
    # ttf-google-sans SKIPs the gitiles tarball and runs `sha256sum -c` over
    # every font; that is verification, not a disabled checksum.
    if re.search(r"\b(?:sha256sum|sha512sum|b2sum|md5sum|shasum)\b[^\n]*"
                 r"(?:-c|--check)", recipe_text):
        return "verified after extraction"
    if _pinned_signature_verification(recipe_text):
        return "pinned upstream signature"
    return ""


def is_skip_justified(diff_text: str, current_text: str | None = None) -> str:
    """Check whether a ``SKIP`` checksum has a valid justification.

    Returns a short reason string (truthy) or ``""`` (falsy).

    The signature check reads the post-diff text, so a `.sig` entry the diff
    removes cannot justify a new `SKIP`.

    *current_text* is the full head recipe when the caller has it.  A SKIP
    is justified by the ``source=()`` entry it belongs to (a VCS source, a
    ``validpgpkeys`` declaration), and that entry is frequently unchanged and
    outside the hunk - a ``-git`` package bumping its ``pkgver`` shows only
    the ``sha256sums=('SKIP')`` line, so reading the diff alone reports an
    unjustified SKIP on every such update.
    """
    post = "\n".join(_post_diff_lines(diff_text))
    if _SIG_SRC_RE.search(post):
        return "signature file"
    for reason, check in _SKIP_JUSTIFICATION_CHECKS:
        if any(check(line.raw)
               for line in parse_diff_lines(split_lines(diff_text)).lines):
            return reason
    if current_text:
        recipe_reason = _recipe_skip_justification(current_text)
        if recipe_reason:
            return recipe_reason
    elif _pinned_signature_verification(diff_text):
        return "pinned upstream signature"
    return ""

_URL_TOKEN_RE = re.compile(r"https?://[^\s\'\"\)]+")

#: A long hexadecimal path segment is a signing/lease token, not a version.
#: `20261024` is all digits and stays a version; the tokens that rotate on
#: every request carry at least one a-f letter.
_OPAQUE_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{8,}$")
_OPAQUE_LETTER_RE = re.compile(r"[a-fA-F]")


def _url_rotation_key(url: str) -> tuple[str, str, str, str]:
    """The version-stable identity of a source URL, ignoring lease tokens.

    Yandex Disk (and similar signed endpoints) mint a fresh hex path segment
    per request.  The local name, host, non-token path and query are what the
    recipe actually asked for; the token is not a source change and must not
    reach buckets, novelty or the URL-change rules.
    """
    local, sep, rest = url.partition("::")
    if not sep:
        local, rest = "", url
    body, _, query = rest.partition("?")
    _, _, hostpath = body.partition("://")
    host, _, path = hostpath.partition("/")
    segments = [
        "{token}"
        if _OPAQUE_TOKEN_RE.match(segment) and _OPAQUE_LETTER_RE.search(segment)
        else segment
        for segment in path.split("/")
    ]
    return (local, host.lower(), "/".join(segments), query)


def _drop_rotated_source_replacements(
    added: set[str], removed: set[str]
) -> tuple[set[str], set[str]]:
    """Remove a same-source URL swap whose only change is a lease token."""
    if not added or not removed:
        return added, removed
    rotated = (
        {_url_rotation_key(url) for url in added}
        & {_url_rotation_key(url) for url in removed}
    )
    if not rotated:
        return added, removed
    return (
        {url for url in added if _url_rotation_key(url) not in rotated},
        {url for url in removed if _url_rotation_key(url) not in rotated},
    )


#: A source whose only job is documentation: licence text, copying terms,
#: readme/changelog prose.  Its host is not build provenance and its first
#: sighting is not novelty; treating `LICENSE` as a fetched artifact charged
#: a licence file as a raw-hosting source and made a documentation addition
#: look like a source-host move.
_DOC_SOURCE_RE = re.compile(
    r"(?:licen[cs]e|copying|readme|changelog|authors|notice|patent)"
    r"(?:[-_.](?:txt|md|rst|html|lesser|mit|apache|gpl|lgpl|agpl|bsd|mpl|isc"
    r"|[0-9][0-9a-z.-]*))?",
    re.IGNORECASE,
)

#: Hosts where a documentation-named source is still documentation rather
#: than a payload.  A source on the declared upstream or a sibling source
#: host is covered by the caller; these are the public forges whose raw
#: file endpoints legitimately serve LICENSE/README files.
_DOC_HOSTS = frozenset({
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
})


def _canonical_doc_name(token: str) -> bool:
    local, sep, url = token.partition("::")
    if not sep:
        local, url = "", local
    candidate = local
    if not candidate:
        path = url.split("?", 1)[0].split("#", 1)[0].rstrip("/")
        candidate = path.rsplit("/", 1)[-1]
    return bool(candidate and _DOC_SOURCE_RE.fullmatch(candidate))


def _source_host(token: str) -> str:
    _local, _sep, url = token.partition("::") if "::" in token else ("", "", token)
    if "://" not in url:
        return ""
    from ..buckets import canonical_host
    from urllib.parse import urlsplit

    try:
        return canonical_host(urlsplit(url).hostname or "")
    except (TypeError, ValueError):
        return ""


def _is_documentation_source(
    token: str, *, upstream_host: str = "",
    source_hosts: frozenset[str] = frozenset(),
) -> bool:
    """True when a ``name::url`` source is documentation, not a build input.

    The name is only half the claim.  A file named ``LICENSE`` on an unknown
    host is exactly where an attacker puts a payload while the provenance
    rules stand down; it is documentation only when the host is the declared
    upstream, a sibling source host, a trusted forge/official host, or a
    public forge's raw-file endpoint.
    """
    if not _canonical_doc_name(token):
        return False
    host = _source_host(token)
    if not host:
        return True  # a bare local file has no fetched host to charge
    if host == upstream_host or host in source_hosts or host in _DOC_HOSTS:
        return True
    from ..buckets import classify_url
    bucket, _ = classify_url(f"https://{host}")
    return bucket in {"trusted_forge", "official"}


#: A scalar ``url=``/``*_url=`` declaration.  This is the package's declared
#: upstream, not a fetched source: the URL is metadata.  Treating it as a
#: source charged SOURCE_BUCKET and novelty for a host no build downloads
#: from (a project homepage, a bug tracker, a vendor CDN named in the URL).
_URL_DECL_RE = re.compile(r"^\s*(?:url|[A-Za-z0-9_]*_url)\s*=")


#: A package-manager registry variable.  The URL it carries is the endpoint
#: a build asks *which* code to run, not an artifact it downloads directly:
#: ``source=()`` never names it, and the artifact is fetched from the
#: registry's own storage afterwards.  Reading it as a source charged a
#: build tool's default registry as an unknown download host, and novelty
#: as a first-seen one, on the electron-wrapper template's
#: ``YARN_NPM_REGISTRY_SERVER="${...:-https://registry.yarnpkg.com}"``.
_REGISTRY_ENDPOINT_RE = re.compile(
    r"\b(?:npm_config_registry|NPM_CONFIG_REGISTRY|COREPACK_NPM_REGISTRY"
    r"|YARN_NPM_REGISTRY_SERVER|YARN_REGISTRY|PIP_INDEX_URL"
    r"|PIP_EXTRA_INDEX_URL|UV_INDEX|GOPROXY|GONOSUMDB|GOPRIVATE"
    r"|CARGO_REGISTRIES_[A-Z0-9_]+|GEM_SOURCES)\s*=",
    re.IGNORECASE,
)

#: Registries whose URL is always a resolution endpoint, even when it is not
#: on an assignment line: the wrapper template also rewrites ``yarn.lock``
#: with ``sed "s|https://registry.yarnpkg.com/|${_reg}/|g"``.  A tarball
#: fetched from these hosts is canonical ecosystem content, so nothing is
#: lost by keeping them out of the provenance prior.
_REGISTRY_HOSTS = frozenset({"registry.npmjs.org", "registry.yarnpkg.com"})

def _is_install_hook_path(path: str) -> bool:
    """True for the ``.install`` hook file: runtime commands, not origins."""
    return path.endswith(".install")

def extract_urls_from_diff(diff_text: str) -> SourceChanges:
    """Extract added and removed URLs from a diff."""
    added_urls: set[str] = set()
    removed_urls: set[str] = set()
    declared_urls: set[str] = set()

    # Raw lines, headers included: the text walk matched on them, so the
    # typed document supplies them unchanged.  The quote state is carried
    # across lines: a line that starts with `#` inside a multi-line quoted
    # string is data in bash, and a per-line scan dropped the URL on it.
    doc = parse_diff_lines(split_lines(diff_text))
    lines = [line.raw for line in doc.lines]
    # A source URL is often built from the recipe's own variables
    # (``source=($url/...$pkgver...)``).  The literal token names no host, so
    # resolving each side against its own assignments is what lets the
    # buckets, novelty and pinning see the URL that will actually be fetched.
    old_table = variable_table(lines, frozenset({"-", " "}))
    new_table = variable_table(lines, frozenset({"+", " "}))
    from ..buckets import url_host_is_non_routable, url_line_is_inert

    # A registry host is a resolution endpoint unless the recipe actually
    # lists it in ``source=()``: fetching a tarball from the registry is a
    # real source, and the bucket must still judge that host.  Read both
    # sides so a source that is also being removed keeps its bucket.
    registry_source_urls = (
        extract_source_array_urls(diff_text, "after")
        | extract_source_array_urls(diff_text, "before")
    )

    # A heredoc body is data, not a command: a URL printed in a message or
    # written into a config file is not a source.  Executed bodies
    # (`bash <<EOF`, `cat <<EOF | sh`) stay eligible.
    heredoc_bodies = _heredoc_body_indices(split_lines(diff_text))
    quote = ""
    upstream_host = ""
    for line in doc.lines:
        raw = line.raw
        if raw.startswith("+++ "):
            # A new file cannot continue a quote from the previous one.
            quote = ""
            continue
        # Only the files the analysis reads can declare a source.  A URL in
        # an added LICENSE/README/patch/asset file is content, not a fetch:
        # harvesting it charged a licence-prose URL as a raw-hosting source
        # (nhiicc) and turned a committed patch into a host move.
        if not _is_metadata_path(line.file):
            continue
        if raw.startswith(("diff --git ", "@@ ", "--- ")) or raw in ("---", "+++"):
            continue
        prefix = raw[:1] if raw[:1] in "+-" else ""
        # A URL in a comment cannot reach the build: it is not in
        # ``source=()``, not ``url=``, and no function runs it.  The comment
        # boundary is the tokenizer's: a `#` inside quotes, in a URL
        # fragment (``x#sha256=``) or in ``${var#…}`` is data, so a plain
        # split on `#` would cut a real URL.
        body, quote = strip_comment_stateful(raw[len(prefix):], quote)
        if prefix not in ("+", "-") or line.index in heredoc_bodies:
            continue
        # `url=`/`_url=` is the declared upstream, not a fetched source.
        # The URL is still collected here (callers use the generic list for
        # host changes), but it is marked so buckets and novelty can exclude
        # it.  A `source=()` line is not a declaration.
        is_declaration = bool(
            _URL_DECL_RE.match(body)
            and not _SOURCE_ARRAY_START_RE.match(body))
        is_registry = bool(_REGISTRY_ENDPOINT_RE.search(body))
        resolved = resolve_text(body, new_table if prefix == "+" else old_table)
        if "http" not in resolved:
            continue
        # A line that only prints text (``echo``/``printf``/``cat``/``tee``)
        # names no source; harvesting its URL fed H003, C011, the buckets and
        # novelty a URL no fetch ever touches.  Anything else is kept: a bare
        # URL line, a multi-line string assigned and later fetched, and a
        # ``source=()`` continuation all reach the build, and a narrower
        # allowlist dropped them (evaluated and rejected - it opened a recall
        # gap on exactly those shapes).
        if url_line_is_inert(resolved):
            continue
        target = added_urls if prefix == "+" else removed_urls
        for u in _URL_TOKEN_RE.findall(resolved):
            if len(target) >= MAX_URLS_PER_SIDE or len(u) > MAX_URL_TOKEN_BYTES:
                continue
            # A loopback/private host distributes nothing; it is not a source.
            cleaned = _clean_url(u)
            if url_host_is_non_routable(cleaned):
                continue
            target.add(cleaned)
            # A URL in an install hook is a runtime endpoint, not a declared
            # source artifact: `pip --extra-index-url` in post_install is not
            # a `source=()` entry, and charging it SOURCE_BUCKET/NOVELTY read
            # as a provenance change on an ordinary release.  It stays in
            # `target` so the install-hook rules still see it.
            if (is_declaration or is_registry
                    or _is_install_hook_path(line.file)
                    or (_source_host(cleaned) in _REGISTRY_HOSTS
                        and cleaned not in registry_source_urls)):
                declared_urls.add(cleaned)
                if is_declaration:
                    upstream_host = _source_host(cleaned) or upstream_host

    # Documentation sources are excluded from provenance only when the host
    # is already part of the recipe (declared upstream, sibling source host)
    # or a trusted forge/official/raw-file host.  The name alone is attacker
    # controlled: `https://evil.test/LICENSE` is a payload.
    source_hosts = frozenset(
        _source_host(u) for u in (added_urls | removed_urls)
        if _source_host(u) and not _canonical_doc_name(u)
    )
    for url in added_urls:
        if _is_documentation_source(
                url, upstream_host=upstream_host, source_hosts=source_hosts):
            declared_urls.add(url)

    checksum_behavior = detect_checksum_changes(diff_text)
    # A declaration deleted with no replacement is also a checksum change,
    # and the strongest one: the end state verifies nothing.  It used to
    # live only in `detect_checksum_removed`, a second notion the summary
    # and verification-evidence paths never consulted, so C004 fired while
    # `changes` said "no declared facts changed" and the end-state was read
    # as having a checksum at all.  Checked before `checksum_entry_removed`
    # because a removed declaration also trips the entry-removal signal.
    if detect_checksum_removed(diff_text):
        checksum_behavior = "checksum_array_removed"

    # A line re-spelled without changing the URL (a local name moved, a
    # variable notation changed) is not a source swap.  Keeping it on both
    # sides charged a bufferless SOURCE_BUCKET prior for an unchanged archive
    # (nhiicc's vendor zip) and made a cosmetic rewrite look like a host move.
    # Keep the swap when verification was weakened: then the URL's bucket is
    # still evidence about the source whose checksum just disappeared.
    weakened = checksum_behavior in (
        "changed_from_sha256_to_skip", "checksum_array_emptied",
        "checksum_entry_removed", "checksum_array_removed",
    )
    if not weakened:
        unchanged = added_urls & removed_urls
        if unchanged:
            added_urls -= unchanged
            removed_urls -= unchanged

    # A rotating signed-URL token is not a source change.  Only collapse the
    # swap while a checksum still pins the content: with the verification
    # gone, a changed URL is exactly the event the rules must keep.
    if checksum_behavior == "unchanged":
        added_urls, removed_urls = _drop_rotated_source_replacements(
            added_urls, removed_urls)

    return SourceChanges(
        added_urls=sorted(added_urls),
        removed_urls=sorted(removed_urls),
        checksum_behavior=checksum_behavior,
        declared_urls=sorted(declared_urls),
    )

#: Makepkg's architecture-keyed source arrays (`source_x86_64=(...)`).  A
#: variable that merely starts with `source_` is not one: `source_version`
#: is a recipe's own scalar, and a command substitution in it is not C007.
_SOURCE_ARCH = (
    r"(?:x86_64|aarch64|i[3-6]86|arm\w*|any|riscv64|loong64|ppc64le|s390x)"
)

_SOURCE_CMD_SUBST_RE = re.compile(
    # A source declaration is the scalar/array `source=`, or an
    # architecture array `source_<arch>=(...)`.  `_?\w*source\w*` matched
    # any variable whose name merely contains "source", so
    # `source_version=$(python ...)` in prepare() scored C007 CRITICAL.
    r"^\+\s*(?:"
    r"source\s*=[^)]*(?:\$\(|`)"
    rf"|_?source_{_SOURCE_ARCH}\s*=\s*\([^)]*(?:\$\(|`)"
    r")",
    re.IGNORECASE,
)

def extract_source_array_urls(diff_text: str, side: str = "after") -> set[str]:
    """URLs declared in ``source=()``, on one side of the diff.

    Distinct from :func:`extract_urls_from_diff`, which collects URLs from
    *any* added line.  H016 asks whether a download inside ``build()`` is
    also a declared source, and the broader helper would include the
    download's own URL, so the comparison could never fail.

    ``side="after"`` is the post-diff end-state (the default, which H016
    relies on); ``side="before"`` is the pre-diff state, so H019 can tell a
    URL that was downgraded from one that was always plain http.
    """
    skip = "-" if side == "after" else "+"
    skip_side = "remove" if side == "after" else "add"
    urls: set[str] = set()
    in_array = False
    raw_lines = split_lines(diff_text)
    from ..expansion import resolve_text, variable_table
    from .._tokenizer_engine._apply import _normalise_builtin_assignment
    table_lines = [
        _normalise_builtin_assignment(line) if line[:1] in "+- " else line
        for line in raw_lines
    ]
    table = variable_table(
        table_lines, frozenset({"+", " "} if side == "after" else {"-", " "}))
    for line in parse_diff_lines(raw_lines).lines:
        if line.raw.startswith(("+++", "---", "@@")):
            continue
        if line.side == skip_side or line.raw.startswith(skip):
            continue
        # Context lines keep their leading prefix space, as the text walk
        # produced them; only the +/- sides lose a character.
        body = line.content if line.side in ("add", "remove") else line.raw

        if not in_array:
            if not _SOURCE_ARRAY_START_RE.match(body):
                continue
            in_array = True
        body = resolve_text(body, table)
        for candidate in re.findall(r"https?://[^\s'\"\)]+", body):
            urls.add(_clean_url(candidate))
        if ")" in body:
            in_array = False
    return urls

_SOURCE_OPEN_RE = re.compile(
    rf"^\+\s*(?:source\s*=\s*\(|_?source_{_SOURCE_ARCH}\s*=\s*\()",
    re.IGNORECASE,
)

_CMD_SUBST_RE = re.compile(r"\$\(|`")

def source_array_has_command_substitution(diff_text: str) -> bool:
    """Detect command substitution inside an added ``source=()`` array.

    Multi-line aware: the opener and the ``$(...)`` continuation line are
    usually different physical lines, so the whole open array is tracked, not
    just the single line the substitution shares with ``source=``.
    """
    in_array = False
    for line in parse_diff_lines(split_lines(diff_text)).lines:
        raw = line.raw
        if raw.startswith(("+++", "---", "@@")):
            continue
        if _SOURCE_CMD_SUBST_RE.search(raw):
            return True
        if not in_array:
            if _SOURCE_OPEN_RE.match(raw) and ")" not in raw:
                in_array = True
            continue
        # Inside an open array: only added/context lines belong to it.
        if line.side == "add" and _CMD_SUBST_RE.search(raw):
            return True
        if ")" in raw:
            in_array = False
    return False

_ARRAY_TOKEN_RE = re.compile(r"""'([^']*)'|"([^"]*)"|([^\s()'"]+)""")

def local_source_names(pkgbuild_text: str) -> set[str]:
    """Basenames of the local (non-URL) entries in the ``source=()`` arrays.

    A ``name::url`` rename is a download and is skipped; a bare filename,
    quoted or not, is a companion file the recipe ships.  ``source_x86_64``
    and friends count.
    """
    names: set[str] = set()
    in_array = False
    for raw in split_lines(pkgbuild_text):
        line = raw.strip()
        if not in_array:
            if not _SOURCE_ARRAY_START_RE.match(line):
                continue
            in_array = True
            line = line[line.index("(") + 1:]
        segment = line.split(")", 1)[0] if ")" in line else line
        for q1, q2, bare in _ARRAY_TOKEN_RE.findall(segment):
            tok = q1 or q2 or bare
            if not tok or "://" in tok:
                continue
            names.add(tok.rsplit("/", 1)[-1])
        if ")" in line:
            in_array = False
    return names

def urls_from_pkgbuild_text(pkgbuild_text: str) -> set[str]:
    """URLs declared in ``source=()`` anywhere in a whole PKGBUILD.

    The post-diff counterpart of :func:`extract_source_array_urls`, which
    reads one side of a diff and therefore misses a declaration outside the
    changed hunk.  A rule that asks "is this fetch already declared?" must
    read the file as it now stands; reading only the diff found an empty
    array and reported a declared URL as undeclared (H016 false positive).
    """
    if not pkgbuild_text:
        return set()
    urls: set[str] = set()
    in_array = False
    for raw in split_lines(pkgbuild_text):
        if not in_array:
            if not _SOURCE_ARRAY_START_RE.match(raw):
                continue
            in_array = True
            raw = raw[raw.index("(") + 1:]
        segment = raw.split(")", 1)[0] if ")" in raw else raw
        for candidate in re.findall(r"https?://[^\s'\"\)]+", segment):
            urls.add(_clean_url(candidate))
        # A `name::url` rename keeps its URL after the `::`; the token scan
        # above already catches the scheme, so nothing extra is needed.
        if ")" in raw:
            in_array = False
    return urls


def resolved_source_urls(pkgbuild_text: str) -> set[str]:
    """URLs in a whole PKGBUILD's ``source=()`` arrays, variables resolved.

    A recipe that writes ``source=($url/...$pkgver.tar.gz)`` names no host in
    the literal text, so the URL that will actually be fetched is visible only
    after resolving the recipe's own assignments.  This is what pinning must
    read to state a source's pin at all.
    """
    if not pkgbuild_text:
        return set()
    resolved = resolve_text(pkgbuild_text, text_variable_table(pkgbuild_text))
    return urls_from_pkgbuild_text(resolved)
