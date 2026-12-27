"""Extracted from delivery.py: _transitions."""

import re
from ...config import (
    _SUBCOMMAND_OPTS as _SUBCOMMAND_OPTS,
)
from ...diffdoc import parse_diff_lines
from ...tokenizer import split_lines
from ._common import _VCS_SOURCE_RE, _source_basename
from ...deps import _strip_comment
from ...line_lex import _printed_heredoc_body_indices
from ...rules import _PRINTER_LINE_RE, _blank_quoted, _printer_quote_body_indices

__all__ = ['_FLOATING_PATH_RE', '_SOURCE_ARRAY_NAME_RE', '_URL_HOST_RE', '_pinning_of', '_recipe_states', '_registered_domain_of', '_source_urls_by_local_name', 'install_hook_is_first_submission', 'install_hook_notice_only', 'install_hook_transition', 'pinning_lost', 'source_name_host_swaps']

_HOOK_PATH_RE = re.compile(r"^[A-Za-z0-9@._+/-]{1,255}$")


def _hook_name(value: str) -> str:
    """An `install=` value, only when it can name a file in the repo."""
    text = str(value or "").strip().strip("\"'")
    if not text or not _HOOK_PATH_RE.match(text):
        return ""
    if text.startswith("/") or ".." in text.split("/"):
        return ""
    return text


_SOURCE_ARRAY_NAME_RE = re.compile(r"^source(?:_[a-z0-9_]+)?$")

_URL_HOST_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://([^/'\"]+)")

def _recipe_states(diff_text: str):
    """The ``(pre, post)`` RecipeDocs of what the diff shows."""
    from ...recipedoc import recipe_states

    return recipe_states(parse_diff_lines(split_lines(diff_text)))

def _source_urls_by_local_name(recipe) -> dict[str, tuple[str, object | None]]:
    """``local name -> (url, span)`` for every ``source*`` array resolved.

    The local name is the ``name::url`` rename when present, else the URL's
    basename, which is what makepkg calls the downloaded file either way.
    Only http(s) entries key in: a bare local file has no host to swap.
    The span is the entry's line in the recipe's provenance, or None when
    the recipe was built without origins.
    """
    out: dict[str, tuple[str, object | None]] = {}
    for array, entries in recipe.arrays.items():
        if not _SOURCE_ARRAY_NAME_RE.match(array):
            continue
        spans = recipe.array_spans.get(array, ())
        for index, entry in enumerate(entries):
            # `source=("'git+https://…'")` carries the inner quotes as part
            # of the value; they are quoting, not part of the address.
            entry = entry.strip("\"'")
            name, sep, url = entry.partition("::")
            if not sep:
                url = name
                name = _source_basename(url)
            url = url.strip("\"'")
            # A VCS transport without `://` (`bzr+lp:user/proj`) is still
            # a source entry the pinning rules compare; only a bare local
            # file has no address to swap.
            if not name or not (_URL_HOST_RE.match(url)
                                or _VCS_SOURCE_RE.match(url)):
                continue
            span = spans[index] if index < len(spans) else None
            # Last occurrence wins: a diff fragment can show a name twice,
            # and the one that changed is the later one.
            out[name] = (url, span)
    return out

def _registered_domain_of(url: str) -> str:
    host = _URL_HOST_RE.match(url)
    if not host:
        return ""
    from ..structural import _registered_domain

    return _registered_domain(host.group(1))

def source_name_host_swaps(
    diff_text: str,
) -> list[tuple[str, str, str, str, str, object | None]]:
    """``(local name, old host, new host, old domain, new domain, span)``.

    H099's shape: the name survived but the registered domain moved.
    makepkg's source cache keys on the local name, so renaming the server
    under a kept name refetches nothing a reviewer would recognise as new:
    the quiet-swap attack.  Only names visible on both sides of the diff
    compare, so a partially shown array cannot pair a name with the wrong
    URL.  The span is the new entry's line.
    """
    pre, post = _recipe_states(diff_text)
    old = _source_urls_by_local_name(pre)
    new = _source_urls_by_local_name(post)
    swaps: list[tuple[str, str, str, str, str, object | None]] = []
    for name in sorted(set(old) & set(new)):
        old_url = old[name][0]
        new_url, new_span = new[name]
        if old_url == new_url:
            continue
        old_host_m, new_host_m = _URL_HOST_RE.match(old_url), _URL_HOST_RE.match(new_url)
        old_host = old_host_m.group(1) if old_host_m else ""
        new_host = new_host_m.group(1) if new_host_m else ""
        old_dom = _registered_domain_of(old_url)
        new_dom = _registered_domain_of(new_url)
        if old_dom and new_dom and old_dom != new_dom:
            swaps.append((name, old_host, new_host, old_dom, new_dom, new_span))
    return swaps

_HOOK_SAFE_LINE_RE = re.compile(
    r"^(?:_?[A-Za-z]\w*\s*\(\)\s*\{.*|"
    r"cat|echo|printf|msg|note|warning|error|info|local|unset|tput|true|false|:|"
    # Desktop/icon/mime cache refreshers: a root hook that only rebuilds
    # a cache changes nothing an attacker can use (trilium-cn-bin).
    r"command\s+-[vV]\b|update-desktop-database|update-mime-database|"
    r"gtk-update-icon-cache|xdg-desktop-menu|xdg-icon-resource|fc-cache|"
    r"if|then|else|elif|fi|\[\[?|\]\]?|"
    r"case|esac|exit|return|&&|\|\|)",
    re.IGNORECASE,
)
_CAT_LINE_RE = re.compile(r"^\s*cat\b")
#: Commands a hook may run that only rebuild a cache or probe for a tool.
#: They are inert: no file outside the cache directory changes.
_HOOK_CACHE_REFRESH_RE = re.compile(
    r"^(?:command\s+(?:-[vV]\b|(?:update-desktop-database|"
    r"update-mime-database|gtk-update-icon-cache|xdg-desktop-menu|"
    r"xdg-icon-resource|fc-cache)\b)|update-desktop-database|"
    r"update-mime-database|gtk-update-icon-cache|xdg-desktop-menu|"
    r"xdg-icon-resource|fc-cache)\b",
    re.IGNORECASE,
)
_HOOK_DANGER_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat|socat|bash|sh|zsh|dash|ksh|python3?|perl|ruby|node|"
    r"php|lua|chmod|chown|chattr|rm|mv|cp|install|ln|mkdir|touch|tee|dd|"
    r"systemctl|pacman|unshare|sudo|su|doas|eval|source)\b|(?:^|[;&|]\s*)\."
)
#: A hook that only compares versions (makepkg's ``$1``/``$2`` or
#: ``vercmp``) and prints a migration notice has no behaviour to score.
_HOOK_VERSION_GUARD_RE = re.compile(
    r"\bvercmp\b|\bexit\b|\breturn\b|^\s*(?:case|esac)\b|"
    r"\$\{?[12]\}?(?![0-9])|\$\{?pkgver\}?",
    re.IGNORECASE,
)


def install_hook_notice_only(diff_text: str, hook_name: str = "") -> bool:
    """True when the added install hook only prints text or refreshes a cache.

    A notice-only hook (libfprint's transitional package, aqua's PATH hint)
    runs as root but changes nothing: it is a real `install=` transition,
    not a reason to raise H100 to HIGH.  A hook that only rebuilds the
    desktop/mime/icon caches (trilium-cn-bin) is the same inert shape.  Heredoc
    bodies and printer-quoted text are blanked before the line scan, so a
    message that mentions a dangerous command is still a message.
    """
    doc = parse_diff_lines(split_lines(diff_text))
    for file in doc.files:
        if not file.path.endswith(".install") or file.status == "removed":
            continue
        if hook_name and file.path.rsplit("/", 1)[-1] != hook_name:
            continue
        text = "\n".join(
            line.content for line in doc.lines
            if line.file == file.path and line.side in ("add", "context")
        )
        if not text.strip():
            return False
        body_lines = split_lines(text)
        defined = {
            match.group(1) for line in body_lines
            if (match := re.match(r"\s*([A-Za-z_]\w*)\s*\(\)", line))
        }
        heredoc_delimiters = {
            match.group(1)
            for line in body_lines
            if (match := re.search(r"<<-?\s*[\"']?([A-Za-z_]\w*)", line))
        }
        printed = _printed_heredoc_body_indices(body_lines)
        quoted = _printer_quote_body_indices(body_lines)
        saw_inert = False
        continued_print = False
        for index, raw in enumerate(body_lines):
            if index in printed or index in quoted:
                continue
            line = _strip_comment(raw).strip()
            if not line:
                continue
            if _PRINTER_LINE_RE.match(raw) or _CAT_LINE_RE.match(raw):
                saw_inert = True
                continued_print = raw.rstrip().endswith("\\")
                line = _blank_quoted(line)
            elif continued_print:
                # A shell line continuation carries the printer's later
                # arguments.  Skip a line made only of quoted text and a
                # trailing backslash; a real command after the quote is
                # still behaviour and falls through.
                continued_print = raw.rstrip().endswith("\\")
                if not _blank_quoted(line).strip().strip("\\").strip():
                    continue
            if line in ("{", "}") or line in heredoc_delimiters:
                continue
            if _HOOK_DANGER_RE.search(line):
                return False
            call = re.match(r"^([A-Za-z_]\w*)\s*;?$", line)
            if call and call.group(1) in defined:
                continue
            if _HOOK_SAFE_LINE_RE.match(line):
                if (_HOOK_CACHE_REFRESH_RE.match(line)
                        or _HOOK_VERSION_GUARD_RE.search(line)):
                    saw_inert = True
                continue
            # A command not on the safe list is behaviour, not a notice.
            return False
        return saw_inert
    return False


def install_hook_is_first_submission(diff_text: str) -> bool:
    """True when this diff adds a PKGBUILD that had no pre-image.

    H100 reports a hook that *appears or is retargeted*.  On a first
    submission every declaration is an addition, so the transition says
    nothing: the whole recipe is new and the hook's behaviour is H017's
    and the package's novelty is H021's.  Reading the file status rather
    than the recipe state keeps a diff fragment with only added lines
    from masquerading as a new package.
    """
    doc = parse_diff_lines(split_lines(diff_text))
    return any(
        f.path.rstrip("/") == "PKGBUILD" and f.status == "added"
        for f in doc.files
    )


def install_hook_transition(
    diff_text: str,
) -> tuple[str, str, bool, object | None]:
    """``(old install=, new install=, hook script in this diff, span)``.

    H100's shape: an ``install=`` scalar appearing or retargeting hands
    root to a hook that was not there before; H017 inspects hook
    *content*, nothing watched the declaration itself.  The span is the
    declaration's own line.
    """
    pre, post = _recipe_states(diff_text)
    old_hook = _hook_name(pre.scalars.get("install", ""))
    new_hook = _hook_name(post.scalars.get("install", ""))
    doc = parse_diff_lines(split_lines(diff_text))
    hook_in_diff = any(
        f.path.endswith(".install") and f.status != "removed"
        for f in doc.files
    )
    return old_hook, new_hook, hook_in_diff, post.scalar_spans.get("install")

_FLOATING_PATH_RE = re.compile(r"/(?:latest|HEAD)(?:/|$)")

def _pinning_of(url: str) -> str:
    """``"pinned"`` or ``"floating"`` for one source URL (H101).

    A VCS entry is pinned by a `#commit=` or `#tag=` fragment and floating
    on a branch ref, HEAD, or no fragment at all.  A tag is a declared pin
    (P006) even though it is movable: H101 reports the *loss* of a pin, so
    calling a tag-pinned source unpinned contradicted P006 and fired on a
    package that had just moved from a dummy archive to a signed tag.  A
    plain archive URL is floating only when it names a moving target
    (`/latest/`, `/HEAD`); every other archive carries its version in the
    path by convention.
    """
    # Any `transport+address` spelling (`git+`, `hg+`, `bzr+lp:`) is a VCS
    # fetch: floating without a commit/tag fragment, whatever the transport.
    # A plain archive URL with a `#` is not a VCS fetch: `${pkgver##*.}` in a
    # version-derived archive path made the `#` look like a fragment, so a
    # pinned archive read as a moving branch (H101 on every such release).
    is_vcs = bool(
        re.match(r"\w+\+", url)
        or url.startswith("git://")
        or re.search(r"\.git(?:[#?]|$)", url)
    )
    fragment = url.split("#", 1)[1] if is_vcs and "#" in url else ""
    if is_vcs:
        if fragment.startswith(("commit=", "tag=")):
            return "pinned"
        return "floating"
    if _FLOATING_PATH_RE.search(url):
        return "floating"
    return "pinned"

def pinning_lost(
    diff_text: str,
    package_name: str = "",
) -> list[tuple[str, str, str, object | None, bool]]:
    """``(local name, old url, new url, span, renamed)`` where an entry went
    pinned to floating (H101).

    P008 flags a floating source wherever it stands; the transition rule
    catches the moment a verifiable package becomes upstream-controlled,
    which in a watch replay is the signal that matters.  Only same-name
    entries on both sides compare, the H099 keying.  *renamed* is True when
    the local name itself changed - a pinned tarball replaced by a floating
    VCS entry under a new name, a stronger loss than a pin moving in place.

    A package whose own name carries a VCS suffix (``-git``, ``-svn``,
    ``-hg``, ``-bzr``, ``-cvs``, ``-darcs``) is expected to track that
    source; a ``git+`` entry there is the package's shape, not a lost pin.
    polo-git moved a vendored build patch into its git source and read as a
    pin dropped, which no reviewer of a ``-git`` package would call a loss.
    """
    by_design = _VCS_PACKAGE_SUFFIX_RE.search(package_name or "") is not None
    pre, post = _recipe_states(diff_text)
    old = _source_urls_by_local_name(pre)
    new = _source_urls_by_local_name(post)
    lost: list[tuple[str, str, str, object | None, bool]] = []
    for name in sorted(set(old) & set(new)):
        old_url = old[name][0]
        new_url, new_span = new[name]
        if old_url == new_url:
            continue
        if by_design and _VCS_SOURCE_RE.search(new_url):
            continue
        if _pinning_of(old_url) == "pinned" and _pinning_of(new_url) == "floating":
            lost.append((name, old_url, new_url, new_span, False))
    if lost:
        return lost
    # A rename carries the same lost pinning under a new local name: the
    # pinned `v1.0.0.tar.gz` is deleted and a floating
    # `git+https://…/repo.git` appears in its place.  Comparing only
    # same-name entries let that swap score nothing.
    gone_pinned = [n for n in old
                   if n not in new and _pinning_of(old[n][0]) == "pinned"]
    new_floating = [n for n in new
                    if n not in old and _pinning_of(new[n][0]) == "floating"]
    if by_design:
        new_floating = [n for n in new_floating
                        if not _VCS_SOURCE_RE.search(new[n][0])]
    if gone_pinned and new_floating:
        old_name = gone_pinned[0]
        new_name = new_floating[0]
        lost.append((new_name, old[old_name][0],
                     new[new_name][0], new[new_name][1], True))
    return lost


#: Package names that are a VCS checkout by convention.
_VCS_PACKAGE_SUFFIX_RE = re.compile(
    r"-(?:git|svn|hg|bzr|cvs|darcs)$", re.IGNORECASE)
