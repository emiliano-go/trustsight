import logging
import re
import subprocess
from urllib.parse import urlparse

from ..buckets import PINNING_ORDER, classify_pinning_level
from ..config import ensure_default_configs, load_patterns
from ..db import get_db_path
from ..sandbox.store_client import dependency_observation_counts, init_db
from ..differ import _has_checksum_in_post_diff
from ..shell_words import COMMAND_ANCHOR
from ..subproc import minimal_env, trusted_tool

log = logging.getLogger(__name__)

_initialized_for: str | None = None

#: Command position: start of a line, or just after a shell separator.
#: The definition lives in ``shell_words`` so every rule family reads one.
_CMD = COMMAND_ANCHOR


def _ensure_init() -> None:
    global _initialized_for

    # Keyed on the database path, not a bare boolean: the tests point
    # DATA_DIR at a fresh tmpdir per case, and a one-shot guard spent the
    # schema creation on the first directory, leaving every later one
    # without tables.
    path = str(get_db_path())
    if _initialized_for != path:
        ensure_default_configs()
        init_db()
        _initialized_for = path


def compile_configured_patterns(key: str, default) -> list[re.Pattern]:
    """Compile a configured pattern list, falling back to its shipped default."""
    patterns = load_patterns().get("patterns", {})
    fragments = patterns.get(key) or default
    return [re.compile(fragment, re.IGNORECASE) for fragment in fragments]


def _rarities_of(deps: list[str]) -> list[float]:
    counts = dependency_observation_counts(deps)
    return [1.0 / (1.0 + counts.get(d, 0)) for d in deps]


def _pkgver_changed_in_diff(
    diff_text: str, current_text: str | None = None
) -> bool:
    """True when the diff moved ``pkgver``, resolving its own variables.

    Delegates to :func:`trustsight.analysis.version.pkgver_move_in_diff` so
    ``pkgver=${_gtkver}`` is judged by the value the recipe assigns, not by
    the unchanged reference text.
    """
    from .version import pkgver_move_in_diff

    return pkgver_move_in_diff(diff_text, current_text)[0]


_GLOBAL_URL_KEY = "\x00__global__"

# Scheme characters per RFC 3986, and the default delimiters that end a URL
# token inside a shell line.
_SCHEME_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-"
)
_DEFAULT_URL_STOP = frozenset(" \t\r\n'\"();|>")


def iter_scheme_urls(text: str, stop_chars: frozenset = _DEFAULT_URL_STOP):
    """Yield ``(scheme, url)`` for every ``scheme://...`` token in *text*.

    This is a scan, not a regex, on purpose.  ``[a-zA-Z][a-zA-Z0-9+.-]*://``
    is quadratic on a line that has no ``://``: at every start position the
    character class runs to the end of the line before the match fails, so a
    single 200 KB word - which a PKGBUILD may legally contain, and which an
    attacker may choose to contain - took ~30s to *not* match.  Anchoring on
    the literal ``://`` and expanding outwards is linear and cannot be made
    to backtrack.
    """
    index = text.find("://")
    while index != -1:
        start = index
        while start > 0 and text[start - 1] in _SCHEME_CHARS:
            start -= 1
        if start < index and text[start].isalpha():
            end = index + 3
            while end < len(text) and text[end] not in stop_chars:
                end += 1
            if end > index + 3:
                yield text[start:index], text[start:end]
        index = text.find("://", index + 3)

_NO_CHECKSUM_BEHAVIORS = (
    "changed_from_sha256_to_skip",
    "checksum_array_emptied",
    "checksum_array_removed",
)

_CODE_RULE_DEFAULTS = {
    "D001": True, "D002": True, "D003": True, "D004": True,
    "H015": True,
    "H016": True, "H017": True, "H018": True, "H019": True,
    "H106": True, "H108": True,
}

#: Pre-rename name of the ``[code_rules]`` config table.  Kept readable so an
#: existing config.toml is not silently ignored: these rules default to *true*,
#: so dropping an old ``D001 = false`` would re-enable a rule the user turned
#: off.  Remove the fallback once the rename has shipped for a couple of
#: releases.
_LEGACY_RULE_SECTION = "experimental_rules"
_warned_legacy_section = False


#: A non-empty install= value: `tool.install`, `"$pkgname.install"`,
#: `'${pkgname}.install'`.  A bare or empty-quoted assignment declares no hook.
_INSTALL_VALUE = r"""["']?[^\s"']+"""

_INSTALL_FILE_IN_DIFF_RE = re.compile(
    r"(?:^|\n)(?:\+[ \t]*install[ \t]*=[ \t]*" + _INSTALL_VALUE + r"|"
    r"(?:---|^\+\+\+)\s+[ab]/.+\.install\b)",
    re.MULTILINE,
)


def _has_install_hook(diff_text: str) -> bool:
    if _INSTALL_FILE_IN_DIFF_RE.search(diff_text):
        return True
    from ..differ import _post_diff_lines
    post = "\n".join(_post_diff_lines(diff_text))
    return bool(re.search(
        r"^[ \t]*install[ \t]*=[ \t]*" + _INSTALL_VALUE,
        post, re.MULTILINE))


def _without_notice_only_install_modifications(findings, diff_text: str):
    """Keep R007 for behaviour changes, not inert hook edits.

    A hook that only prints notices or guards on the installed version is
    not a behaviour change.  The finding can name the hook file header or
    the ``install=`` declaration that wires it, so read both shapes.
    """
    from .delivery import install_hook_notice_only

    kept = []
    for finding in findings:
        if finding.get("rule_id") != "R007":
            kept.append(finding)
            continue
        evidence = finding.get("evidence") or {}
        match = str(evidence.get("match") or finding.get("match") or "")
        header = re.fullmatch(r"\+\+\+\s+b/(.+\.install)", match.strip())
        if header:
            hook_name = header.group(1).rsplit("/", 1)[-1]
        else:
            declared = re.search(
                r"install\s*=\s*[\"']?([^\s\"']+\.install)", match)
            hook_name = (
                declared.group(1).rsplit("/", 1)[-1] if declared else ""
            )
        if not hook_name or not install_hook_notice_only(diff_text, hook_name):
            kept.append(finding)
    return kept


def _url_domain(url: str) -> str:
    """The host of *url*, through the one canonical spelling.

    C006 compares old and new source domains.  Computing ``netloc.lower()``
    here while the classifier used ``canonical_host`` meant a URL with
    userinfo or a default port read as a *new* domain to C006 while the
    classifier called it the same trusted host.
    """
    from ..buckets import canonical_host

    return canonical_host(urlparse(url).netloc)


#: A VCS source, by its local name.  ``urls_from_pkgbuild_text`` keeps the
#: ``.git`` (it drops only the ``git+`` scheme), so the suffix identifies it.
_VCS_URL_RE = re.compile(r"\.git(?:[#?]|$)", re.IGNORECASE)


def _aggregate_pinning(
    diff_text: str,
    added_urls: list[str],
    checksum_behavior: str = "",
    declared_urls=None,
) -> str:
    """The weakest pin among the recipe's sources.

    *declared_urls* is the post-diff ``source=()`` set (resolved); when given
    it replaces *added_urls*, because a pin is a property of what the recipe
    now declares, not only of what this diff touched.  A source whose URL is
    unchanged - a tag-pinned ``git+`` source, typically - otherwise never had
    its pin read at all.

    A VCS source is never checksum-pinned: makepkg fetches it at build time
    and its checksum is ``SKIP``, so applying the recipe's checksum to it made
    a tag pin read as a checksum pin.
    """
    has_checksum = (
        _has_checksum_in_post_diff(diff_text)
        and checksum_behavior not in _NO_CHECKSUM_BEHAVIORS
    )
    urls = sorted(declared_urls) if declared_urls else added_urls
    levels = [
        classify_pinning_level(
            url, checksum_present=has_checksum and not _VCS_URL_RE.search(url)
        )
        for url in urls
    ]
    if not levels:
        return "unpinned"
    return PINNING_ORDER[max(PINNING_ORDER.index(p) for p in levels)]


def _code_rule_enabled(config: dict, rule_id: str) -> bool:
    """Whether the code-emitted *rule_id* is enabled.

    Reads ``[code_rules]`` first, then the pre-rename ``[experimental_rules]``
    table for configs written before the rename.
    """
    global _warned_legacy_section
    section = config.get("code_rules") if config else None
    if section is None and config:
        section = config.get(_LEGACY_RULE_SECTION)
        if section is not None and not _warned_legacy_section:
            log.warning(
                "[%s] in config.toml is deprecated; rename it to [code_rules]",
                _LEGACY_RULE_SECTION,
            )
            _warned_legacy_section = True
    if section is None:
        return _CODE_RULE_DEFAULTS.get(rule_id, False)
    return bool(section.get(rule_id, _CODE_RULE_DEFAULTS.get(rule_id, False)))


def _get_installed_version(pkg_name: str) -> str:
    try:
        # "--" ends option parsing: a package name is attacker-influenced
        # data (it comes from the AUR metadata dump), and a name beginning
        # with "-" would otherwise be read by pacman as a flag.
        pacman = trusted_tool("pacman")
        if pacman is None:
            return ""
        result = subprocess.run(
            [pacman, "-Q", "--", pkg_name],
            capture_output=True, text=True, timeout=10, env=minimal_env(),
        )
        if result.returncode == 0 and result.stdout:
            parts = result.stdout.strip().split()
            if len(parts) >= 2:
                return parts[1]
    except (subprocess.SubprocessError, FileNotFoundError):
        pass
    return ""


# ---------------------------------------------------------------------------
# File scoping inside a multi-file diff
# ---------------------------------------------------------------------------

_DIFF_FILE_RE = re.compile(r"^\+\+\+ [ab]/(.+?)\s*$")


def mask_to_recipe(lines: list[str]) -> list[str]:
    """Blank the hunk lines that belong to files other than the recipe.

    An AUR commit carries more than the PKGBUILD: the .SRCINFO, install
    hooks, and any patch files the package ships.  A rule about what the
    *recipe* declares must not read a Makefile fragment inside a shipped
    patch as if the PKGBUILD had written it - ``LDFLAGS = @LDFLAGS@`` in a
    vendored configure script is not the packager overriding the build
    flags.

    Lines are blanked rather than dropped so that indices stay aligned with
    ``resolve_added_lines``/``_classify_enclosing_function`` and with the
    diff's own line numbers.
    """
    return _mask_to(lines, ("PKGBUILD",), install_hooks=True)


def mask_to_pkgbuild(lines: list[str]) -> list[str]:
    """Blank every hunk line that is not the PKGBUILD.

    `mask_to_recipe` keeps ``.install`` scriptlets because their commands are
    package logic.  A rule whose claim is about *makepkg* (H097 function
    shadowing) must not read a scriptlet: pacman runs the hook, makepkg's
    helpers are not in scope, and a local ``msg()`` notice helper is
    ordinary.  Same blanking/indices as `mask_to_recipe`.
    """
    return _mask_to(lines, ("PKGBUILD",), install_hooks=False)


def _mask_to(lines: list[str], names: tuple[str, ...], *,
             install_hooks: bool) -> list[str]:
    out: list[str] = []
    in_recipe = True
    for line in lines:
        match = _DIFF_FILE_RE.match(line)
        if match:
            name = match.group(1).rsplit("/", 1)[-1]
            in_recipe = name in names or (
                install_hooks and name.endswith(".install"))
        out.append(line if in_recipe else "")
    return out
