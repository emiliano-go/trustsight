import time

from ..coverage import note_stage_failure
from ..sandbox.store_client import get_package
from ..findings import stamp
from ..maintainer_email import split_maintainer
from ..sandbox.git_client import GitOpError, GitSandboxUnavailable


def _t_thresholds(config, name: str, key: str, default: int) -> int:
    return int(((config or {}).get("thresholds", {}).get(name, {}) or {})
               .get(key, default))


def t_key_findings(change: dict, config, *, diff_text: str = "",
                   current_text: str = "",
                   maintainer_changed: bool = False) -> list[dict]:
    """T001 - signing-key novelty.

    A ``validpgpkeys`` entry added in this diff whose fingerprint has never
    been observed in the ecosystem index.  Distinct from package novelty:
    the xz lesson is a *key* story.  Cold index (fewer than
    ``[thresholds] t_key.min_observations`` keys, default 1) declines to
    avoid firing on every key a fresh install sees.
    """
    from ..sandbox.store_client import key_observed_before, observed_key_count
    from ..signing_keys import signed_source_declared

    gained = list((change or {}).get("pgp_keys", {}).get("gained", ()) or ())
    if not gained:
        return []
    if observed_key_count() < _t_thresholds(config, "t_key", "min_observations", 1):
        return []
    upstream_release_key = signed_source_declared(diff_text, current_text)
    out = []
    for key in gained:
        if key and not key_observed_before(key):
            if upstream_release_key and not maintainer_changed:
                continue
            out.append(stamp({
                "rule_id": "T001",
                "name": "Signing-Key Novelty",
                "severity": "HIGH", "category": "temporal",
                "match": ("validpgpkeys adds a signing key never observed in "
                          f"the ecosystem: {key[:20]}..."),
                "params": {"key": key[:64]},
            }))
    return out


def t_key_rotation(change: dict, *, diff_text: str = "",
                   maintainer_changed: bool = False) -> list[dict]:
    """T003 - signing-key rotation.

    A ``validpgpkeys`` key removed *and* a different one added in the same
    diff.  The xz backdoor's shape: the trusted signer is swapped, not merely
    widened or narrowed.  Distinct from H078 (which reports the change) and
    from T001 (a brand-new key): the rotation of trust in one commit is its
    own fact and does not need ecosystem history.
    """
    gained = list((change or {}).get("pgp_keys", {}).get("gained", ()) or ())
    lost = list((change or {}).get("pgp_keys", {}).get("lost", ()) or ())
    if not (gained and lost):
        return []
    from ..signing_keys import documented_rotation

    if documented_rotation(diff_text, gained, lost) and not maintainer_changed:
        return []
    return [stamp({
        "rule_id": "T003",
        "name": "Signing Key Rotated",
        "severity": "HIGH", "category": "temporal",
        "match": ("validpgpkeys removed "
                  f"{len(lost)} key(s) and added {len(gained)} in one diff; "
                  "the trusted signer changed"),
        "params": {"removed": len(lost), "added": len(gained)},
    })]


def t_domain_findings(maintainer: str, config) -> list[dict]:
    """T002 - maintainer domain novelty.

    A maintainer email whose domain first appeared in the ecosystem within
    the observation window: a domain never seen before first appears now, and
    one first seen this week is as novel as brand new.  Cold index declines
    (see T001).
    """
    from ..sandbox.store_client import domain_first_seen, domain_seen_within, observed_domain_count
    from ..maintainer_email import maintainer_domain

    domain = maintainer_domain(maintainer)
    if not domain:
        return []
    if observed_domain_count() < _t_thresholds(
            config, "t_dom", "min_observations", 1):
        return []
    window = int(_t_thresholds(config, "t_dom", "window_days", 30))
    first_seen = domain_first_seen(domain)
    if first_seen is None or domain_seen_within(domain, window):
        reason = ("has never been observed in the ecosystem" if first_seen is None
                  else f"first appeared within the last {window} days")
        return [stamp({
            "rule_id": "T002",
            "name": "Maintainer Domain Novelty",
            "severity": "MEDIUM", "category": "temporal",
            "match": f"maintainer domain '{domain}' {reason}",
            "params": {"domain": domain, "window_days": window},
        })]
    return []


def t_metadata_git_divergence(project, head_commit, last_modified,
                              config) -> list[dict]:
    """T006 - AUR LastModified ahead of the git tip commit date.

    In aurweb, pushes set both the AUR ``LastModified`` timestamp and the git
    commit timestamp, so divergence means commits were pushed and later
    stripped (a history rewrite).  The benign explanations (staff reset,
    maintainer cleanup force-push) are themselves security-relevant, so this
    is MEDIUM, review-queue verdict.  The finding's output is designed to be
    pasted into a report to AUR security, where push logs survive even when
    git history does not.
    """
    if not head_commit or not last_modified:
        return []
    try:
        records = project.commit_meta([head_commit])
        if not records:
            return []
        tip_time = records[0].commit_time
        margin = int(_t_thresholds(
            config, "t006", "min_divergence_hours", 24)) * 3600
        if last_modified > tip_time + margin:
            divergence_hours = int((last_modified - tip_time) / 3600)
            return [stamp({
                "rule_id": "T006",
                "name": "Metadata-Git Divergence",
                "severity": "MEDIUM", "category": "temporal",
                "match": (f"AUR LastModified is {divergence_hours}h ahead "
                          "of git tip commit date"),
                "params": {
                    "last_updated": last_modified,
                    "tip_commit_time": tip_time,
                    "divergence_hours": divergence_hours,
                },
            })]
    except (GitSandboxUnavailable, GitOpError):
        note_stage_failure("temporal")
    return []


def t_packager_not_in_history(project, head_commit, maintainer,
                              config) -> list[dict]:
    """T007 - AUR maintainer not found in the retained git history (weight 0).

    A weight-0 corroboration signal: the AUR says this account packaged the
    project, but no commit in the retained git history mentions them.  The
    message is only one place an identity appears: a maintainer who imported
    the package often signs the commit with the same name or address and
    writes no message at all, so the author and committer identities count
    too.  Name matching is fuzzy (display name vs email vs git config), so
    this corroborates T006 and G008 but never scores alone.
    """
    if not maintainer or not head_commit:
        return []
    name, address = split_maintainer(maintainer)

    def normalise(value: str) -> str:
        return " ".join(str(value or "").casefold().split())

    name_lower = normalise(name)
    address_lower = normalise(address)
    if not name_lower and not address_lower:
        return []
    try:
        for commit in project.walk(head_commit, 200):
            message = normalise(getattr(commit, "message", ""))
            names = [
                normalise(getattr(commit, "author_name", "")),
                normalise(getattr(commit, "committer_name", "")),
            ]
            emails = [
                normalise(getattr(commit, "author_email", "")),
                normalise(getattr(commit, "committer_email", "")),
            ]
            if name_lower and (
                    any(name_lower in identity for identity in names + emails)
                    or name_lower in message):
                return []
            if address_lower and (
                    any(address_lower in identity for identity in emails)
                    or address_lower in message):
                return []
        return [stamp({
            "rule_id": "T007",
            "name": "Packager Not In History",
            "severity": "INFO", "category": "temporal",
            "match": (f"AUR maintainer '{maintainer}' not found in any "
                      "commit identity in the retained git history"),
            "params": {"maintainer": maintainer},
        })]
    except (GitSandboxUnavailable, GitOpError):
        note_stage_failure("temporal")
    return []


def _recent_update(project, head_commit):
    if not head_commit:
        return None
    try:
        records = project.commit_meta([head_commit])
        if not records:
            return None
        hours_ago = (time.time() - records[0].commit_time) / 3600
        if hours_ago < 72:
            return stamp({
                "rule_id": "H020",
                "name": "Very Recent Update",
                "severity": "INFO",
                "category": "temporal",
                "match": f"updated {int(hours_ago)}h ago (< 72h)",
                "params": {"detail": f"updated {int(hours_ago)}h ago (< 72h)"},
            })
    except (GitSandboxUnavailable, GitOpError):
        note_stage_failure("temporal")
    return None


def _package_is_new(project, head_commit, pkg_name=None):
    if not head_commit:
        return None
    try:
        if pkg_name and get_package(pkg_name):
            return None

        # 100 rather than the default: this only asks whether the *root*
        # commit is recent, and a package with more history than that is
        # not new by any reading.
        root_age = None
        for c in project.walk(head_commit, 100):
            if not c.parents:
                root_age = (time.time() - c.commit_time) / 86400
                break
        if root_age is not None and root_age < 30:
            return stamp({
                "rule_id": "H021",
                "name": "Brand New Package",
                "severity": "INFO",
                "category": "temporal",
                "match": f"first AUR commit {int(root_age)} days ago (< 30)",
                "params": {"detail": f"first AUR commit {int(root_age)} days ago (< 30)"},
            })
    except (GitSandboxUnavailable, GitOpError):
        note_stage_failure("temporal")
    return None


def _stale_revival(project, old_commit, head_commit,
                   diff_text: str = "", current_text: str | None = None):
    if not old_commit or not head_commit:
        return None
    try:
        records = {r.id: r for r in project.commit_meta([old_commit, head_commit])}
        old = records.get(old_commit)
        head = records.get(head_commit)
        if old is None or head is None:
            return None
        gap_days = (head.commit_time - old.commit_time) / 86400
        if gap_days > 365 and _revival_diff_is_risky(diff_text, current_text):
            return stamp({
                "rule_id": "H022",
                "name": "Stale Package Revived",
                "severity": "MEDIUM",
                "category": "temporal",
                "match": f"dormant {int(gap_days)} days, now has a new update (> 1 year)",
                "params": {"detail": f"dormant {int(gap_days)} days, now has a new update (> 1 year)"},
            })
    except (GitSandboxUnavailable, GitOpError):
        note_stage_failure("temporal")
    return None


def _revival_diff_is_risky(diff_text: str, current_text: str | None) -> bool:
    """A revival is only a scored revival when the new diff is risky.

    Reviving a dormant package to refresh an upstream release is ordinary
    maintenance.  The finding describes a takeover-shaped revival, so it
    needs a new capability (fetch/execution), a changed source host, or
    another build-time risk in the revival diff.  A caller that supplies no
    diff (the direct history predicate) keeps the historical behaviour.
    """
    if not diff_text:
        return True
    try:
        from .structural._hygiene import capability_in_diff

        if capability_in_diff(diff_text, current_text):
            return True
    except Exception:  # noqa: BLE001 - a parse failure must not hide the revival
        pass
    try:
        from ..differ._sources import extract_urls_from_diff
        from ..buckets import canonical_host
        from urllib.parse import urlsplit

        urls = extract_urls_from_diff(diff_text)
        def _source_host(url: str) -> str:
            value = str(url or "")
            if "://" not in value:
                return ""
            return canonical_host(urlsplit(value).netloc) or ""

        added_hosts = {_source_host(url) for url in urls.added_urls}
        removed_hosts = {_source_host(url) for url in urls.removed_urls}
        if (added_hosts - removed_hosts) - {""}:
            return True
    except Exception:  # noqa: BLE001
        pass
    return False
