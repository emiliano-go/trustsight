"""- Class C longitudinal rules.

These rules consume ``PropertyBreak`` objects from
``full_aur/properties.py`` plus the diff.  The property layer runs on every
cycle and records even when no consumer exists; this module is the consumer.

Rules are keyed by tracked property (see the deferred-spec tracking table):

- H047 - ``configure_flags`` changed, dropping or adding a security-relevant
  hardening flag.
- H048 - ``depends`` changed such that a dependency was removed *and* the diff
  vendors a new source whose name matches the removed dependency (the narrowed,
  mechanical case).
- H049 - ``source_hosts`` / ``source_orgs`` changed after a long-stable run.
- H050 - ``version_scheme`` changed (semver -> hash, ...). Context only, weight 0.
- H051 - ``pkgdesc_tokens`` changed.
- H054 - ``build_system_markers`` / ``build_line_count`` changed.
- H037 - a tracked-but-otherwise-unowned property (``license``,
  ``install_hook_present``) changed after stability.

All of them require the break to clear STABILITY_FLOOR: ``PropertyBreak``
objects are only emitted by ``update_properties`` once a value has held for
``stability_floor`` observations, which is what makes fire_rate(cold_db) == 0.
"""

import json

from ..config import (
    DEFAULT_SECURITY_RELEVANT_FLAGS,
    DEFAULT_SECURITY_RELEVANT_LIBRARIES,
    load_patterns,
    load_thresholds,
)
from ..differ import extract_urls_from_diff
from ..findings import stamp

# Property keys each rule owns.  H037 claims the tracked-but-quoted residue
# (license, install_hook_present); ``depends`` is H048's (needs the diff).
_H049_KEYS = ("source_hosts", "source_orgs")

_RULE_FOR_KEY = {
    "configure_flags": "H047",
    "source_hosts": "H049",
    "source_orgs": "H049",
    "version_scheme": "H050",
    "pkgdesc_tokens": "H051",
    "build_system_markers": "H054",
    "build_line_count": "H054",
}

_ARCHIVE_SUFFIXES = (
    ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar.lz", ".tgz",
    ".tar", ".zip", ".gz", ".bz2", ".xz", ".zst", ".7z", ".Z", ".lzma",
)


def _stability_floor(config) -> int:
    thresholds = load_thresholds().get("longitudinal", {})
    return int(thresholds.get("stability_floor", 10))


def _security_flags() -> frozenset:
    patterns = load_patterns().get("patterns", {})
    flags = patterns.get("security_relevant_flags")
    return frozenset(flags) if flags else frozenset(DEFAULT_SECURITY_RELEVANT_FLAGS)


def _security_libs() -> frozenset:
    patterns = load_patterns().get("patterns", {})
    libs = patterns.get("security_relevant_libraries")
    return frozenset(libs) if libs else frozenset(DEFAULT_SECURITY_RELEVANT_LIBRARIES)


def _deserialize(value: str):
    """Recover a property value from its canonical serialization."""
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return value


def _changed_by(break_) -> tuple[set, set]:
    """Return the (old, new) element sets of a break.

    Forge owners are case-insensitive, but rows written before the extractor
    normalised them still hold the original case.  Comparing those literally
    made the one-time representation change from ``github.com/Owner`` to
    ``github.com/owner`` look like a source move; normalise both sides here
    so a real owner change still fires and a case-only change does not.
    """
    old = set(_deserialize(break_.old_value) or ())
    new = set(_deserialize(break_.new_value) or ())
    if break_.key == "source_orgs":
        old = {str(value).lower() for value in old}
        new = {str(value).lower() for value in new}
    return old, new


def _source_name(url: str) -> str:
    """Project-name approximation from a source URL's basename.

    ``https://x/openssl-3.0.1.tar.gz`` -> ``openssl``.  Good enough for H048's
    mechanical dep-vs-source name match; exact archive layouts are not assumed.
    """
    base = url.split("/")[-1].split("?")[0].split("#")[0]
    for suffix in _ARCHIVE_SUFFIXES:
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            break
    return base.split("-")[0].split("_")[0]


def _vendored_in_diff(diff_text: str, removed_deps: set[str]) -> set[str]:
    """Removed deps for which the diff adds a source whose name matches."""
    added = extract_urls_from_diff(diff_text).added_urls
    vendored: set[str] = set()
    for url in added:
        name = _source_name(url)
        for dep in removed_deps:
            if name and dep and name == dep:
                vendored.add(dep)
    return vendored


def _h049_findings(breaks: list) -> list[dict]:
    """One H049 finding for the source property changes in this cycle.

    ``source_hosts`` and ``source_orgs`` are two views of the same source
    set, so they score once and both triggers are reported.  A change to an
    empty set is source removal, which H002 owns; it is not a host change.
    """
    changed = []
    for break_ in breaks:
        old, new = _changed_by(break_)
        if not new:
            continue
        changed.append((break_, old, new))
    if not changed:
        return []
    # An org set that only *lost* entries while the host set stayed the same
    # is not a source move: it is the representation change from counting a
    # non-forge path segment as an owner (or an existing database losing those
    # entries).  A real move adds an owner or changes the host, and still
    # fires; an empty new set was already skipped above.
    hosts_changed = any(break_.key == "source_hosts" for break_, _, _ in changed)
    if hosts_changed:
        # Adding a source host is an expansion, not an origin move: the
        # previous hosts remain.  A project that starts shipping one more
        # artifact from its own release host is not changing where its
        # source comes from (proxmox-backup-client, 2026-11-06).  The new
        # host is still classified by SOURCE_BUCKET, so an unknown host is
        # not hidden.  A replacement or removal still fires below.
        host_changes = [
            (old, new) for break_, old, new in changed
            if break_.key == "source_hosts"
        ]
        if host_changes and all(
            old and set(new) > set(old) for old, new in host_changes
        ):
            changed = [
                (break_, old, new) for break_, old, new in changed
                if break_.key != "source_hosts"
                and not (break_.key == "source_orgs" and set(new) <= set(old))
            ]
            if not changed:
                return []
            hosts_changed = False
    if not hosts_changed:
        changed = [
            (break_, old, new)
            for break_, old, new in changed
            if not (break_.key == "source_orgs" and set(new) <= set(old))
        ]
        if not changed:
            return []
    keys = [key for key in _H049_KEYS if any(b.key == key for b, _, _ in changed)]
    triggers = [
        {
            "key": break_.key,
            "stable_for_n": break_.stable_for_n,
            "old": sorted(old),
            "new": sorted(new),
        }
        for break_, old, new in changed
    ]
    stable_for_n = min(break_.stable_for_n for break_, _, _ in changed)
    return [stamp({
        "rule_id": "H049", "name": "Source Origin Changed",
        "severity": "MEDIUM", "category": "source",
        "match": f"source {', '.join(keys)} changed after "
                 f"{stable_for_n} stable obs",
        "params": {
            "key": ", ".join(keys),
            "keys": keys,
            "stable_for_n": stable_for_n,
            "triggers": triggers,
        },
    })]


def longitudinal_findings(
    diff_text: str,
    package_name: str,
    breaks: list,
    config: dict | None = None,
    current_text: str | None = None,
) -> list[dict]:
    """Concrete findings from a cycle's property breaks (H047-H051/H054/H037).

    *breaks* come from ``update_properties`` in the same analysis.  Anything
    below the stability floor has weight 0 and is never present here anyway;
    a defensive re-check keeps the gating explicit.
    """
    config = config or {}
    floor = _stability_floor(config)
    gated = [
        break_ for break_ in breaks
        if break_.weight > 0.0 and break_.stable_for_n >= floor
    ]
    # A declared version move is the ordinary reason a description or a build
    # recipe changes.  H051/H054 still fire when either changes at a stable
    # version, which is the shape worth a prompt; a version bump would
    # otherwise make every legitimate upstream release alert (waycentral-git).
    from .version import any_version_scalar_moved

    version_moved = any_version_scalar_moved(diff_text, current_text)
    version_move_stands_down = (
        "pkgdesc_tokens", "build_system_markers", "build_line_count",
    )
    findings: list[dict] = _h049_findings(
        [break_ for break_ in gated if break_.key in _H049_KEYS]
    )
    for break_ in gated:
        if break_.key in _H049_KEYS:
            continue
        if version_moved and break_.key in version_move_stands_down:
            continue
        findings.extend(_finding_for_break(diff_text, break_, config))
    return findings


def _finding_for_break(diff_text, break_, config) -> list[dict]:
    key = break_.key

    if key == "depends":
        return _h048(diff_text, break_)

    rule_id = _RULE_FOR_KEY.get(key)
    if rule_id is None:
        if key in ("license", "install_hook_present"):
            rule_id = "H037"
        else:
            return []

    if rule_id == "H047":
        old, new = _changed_by(break_)
        sec = _security_flags()
        sec_changed = sorted((old ^ new) & sec)
        if not sec_changed:
            return []
        severity = "HIGH" if (old - new) & sec else "MEDIUM"
        return [stamp({
            "rule_id": "H047", "name": "Security-Relevant Build Flag Change",
            "severity": severity, "category": "build",
            "match": f"configure_flags changed security flags after "
                     f"{break_.stable_for_n} stable obs: {sec_changed}",
            "params": {"flags": ", ".join(sec_changed),
                       "stable_for_n": break_.stable_for_n},
        })]

    if rule_id == "H050":
        return [stamp({
            "rule_id": "H050", "name": "Version Scheme Changed",
            "severity": "INFO", "category": "context",
            "match": f"version scheme changed {break_.old_value} -> {break_.new_value}",
            "params": {"old_scheme": break_.old_value,
                       "new_scheme": break_.new_value,
                       "stable_for_n": break_.stable_for_n},
        })]

    if rule_id == "H051":
        return [stamp({
            "rule_id": "H051", "name": "Package Description Changed",
            "severity": "MEDIUM", "category": "integrity",
            "match": f"pkgdesc changed after {break_.stable_for_n} stable obs",
            "params": {"stable_for_n": break_.stable_for_n},
        })]

    if rule_id == "H054":
        return [stamp({
            "rule_id": "H054", "name": "Build System Changed",
            "severity": "MEDIUM", "category": "build",
            "match": f"build {key} changed after {break_.stable_for_n} stable obs: "
                     f"{break_.old_value} -> {break_.new_value}",
            "params": {"key": key, "stable_for_n": break_.stable_for_n,
                       "old_value": break_.old_value, "new_value": break_.new_value},
        })]

    if rule_id == "H037":
        if key == "install_hook_present" and _notice_only_install_hook(diff_text):
            return []
        return [stamp({
            "rule_id": "H037", "name": "Long-Stable Property Changed",
            "severity": "MEDIUM", "category": "temporal",
            "match": f"{key} changed after {break_.stable_for_n} stable obs",
            "params": {"key": key, "stable_for_n": break_.stable_for_n},
        })]

    return []


def _notice_only_install_hook(diff_text: str) -> bool:
    """True when the install hook whose presence changed only prints a notice.

    ``install_hook_present`` is a tracked boolean, so adding a hook that only
    greets the user (workfort) looked like a behaviour change.  H100 already
    identifies that shape; it is not a behaviour-changing property change.
    """
    from .delivery import install_hook_notice_only, install_hook_transition

    try:
        _, new_hook, _, _ = install_hook_transition(diff_text)
    except Exception:  # noqa: BLE001 - an unparsable diff keeps the finding
        return False
    if not new_hook:
        return False
    return install_hook_notice_only(diff_text, new_hook)


def _h048(diff_text: str, break_) -> list[dict]:
    """A dependency was removed and the diff vendors a matching source (H048).

    Narrowed to the mechanical case: the removed name must match the added
    source's project name, so a routine dep swap with a differently-named
    source stays quiet.
    """
    old, new = _changed_by(break_)
    removed = old - new
    if not removed:
        return []
    vendored = _vendored_in_diff(diff_text, removed)
    if not vendored:
        return []
    sec = _security_libs()
    severity = "HIGH" if vendored & sec else "MEDIUM"
    return [stamp({
        "rule_id": "H048", "name": "Dependency Vendored Into Source",
        "severity": severity, "category": "dependency",
        "match": f"removed dep(s) {sorted(vendored)} now sourced in-tree after "
                 f"{break_.stable_for_n} stable obs",
        "params": {"vendored": ", ".join(sorted(vendored)),
                   "stable_for_n": break_.stable_for_n},
    })]
