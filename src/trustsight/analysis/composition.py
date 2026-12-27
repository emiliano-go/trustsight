"""- kill-chain composition rules.

H040 and H043 share one threat model: a PKGBUILD diff that carries a *staged
attack* rather than a single suspicious act.  Both are weight-0 annotations;
neither changes the score.

H040 (host reconnaissance) fires at INFO when a build/install function runs
a host-profiling command from the config-driven ``recon_commands`` list.
Probing "who am I / what machine am I on" has no packaging purpose, but a
single `uname -m` arch check is common and benign, so H040 is deliberately
quiet: it is the recon stage that H043 composes, nothing more.

H043 (attack-chain composition) is computed over the *aggregated*
``triggered_rules`` of a diff scan.  Every rule in the plan maps to a
kill-chain stage; when the hits of one diff span ``[thresholds] h043
attack_chain_stages`` distinct stages, the diff is annotated as a staged
attack.  H043 is an annotation of rule hits, never an additive score, and
its own ``meta`` finding is excluded from every stage count.
"""

import re

from ..config import (
    DEFAULT_RECON_COMMANDS,
    load_thresholds,
)
from ..deps import _strip_comment
from ..findings import stamp
from ..novelty import package_typosquat_match
from .base import compile_configured_patterns
from .delivery import (
    _SCOPE_FUNCTIONS,
    _find_line,
)

# ---------------------------------------------------------------------------
# H040 - host reconnaissance
# ---------------------------------------------------------------------------


def _recon_probes(config=None) -> list[re.Pattern]:
    """Compile the H040 recon-command fragments from patterns.toml."""
    return compile_configured_patterns("recon_commands", DEFAULT_RECON_COMMANDS)


def edge_recon(ctx, add) -> None:
    """H040 predicate over the shared graph context.

    A build/install line runs a host-profiling command (INFO).  The probe
    list is config-driven; the scope is the call closure.
    """
    probes = _recon_probes(ctx.config)
    if not probes:
        return
    lines = ctx.lines
    scopes = ctx.scopes
    heredoc_body = ctx.heredoc_body
    for i, line in enumerate(lines):
        if not line.startswith("+") or not scopes.within(i, _SCOPE_FUNCTIONS):
            continue
        if i in heredoc_body:
            continue
        body = _strip_comment(line[1:])
        for probe in probes:
            m = probe.search(body)
            if m:
                add("H040", "Host Reconnaissance", "INFO", "recon",
                    f"{scopes.label(i, _SCOPE_FUNCTIONS)}() profiles the host: {body.strip()[:80]}",
                    line=_find_line(ctx.diff_text, m.group(0)),
                    position=scopes.within(i, _SCOPE_FUNCTIONS),
                    probe=m.group(0)[:60])
                return


# ---------------------------------------------------------------------------
# H043 - attack-chain composition
# ---------------------------------------------------------------------------

# Stage map: each rule id belongs to exactly one kill-chain stage.
# Meta rules (H027, H043, H024) are absent - they annotate, they do not
# stage.
_STAGE_OF = {
    "H026": "takeover", "H044": "takeover", "H074": "takeover",
    # The June 2026 chain is a takeover, a recipe-only change and a
    # registry resolution.  H086/H087/H088 name those three parts; the
    # stage map predates them, so H043 could not annotate the campaign it
    # was written for.
    "H086": "takeover", "H088": "takeover", "H105": "takeover",
    "H087": "integrity_removed",
    "W002": "registry",
    "H106": "registry",
    "H107": "exfil",
    "H108": "persistence",
    "H045": "mass_adoption", "H073": "mass_adoption",
    "H023": "install_hook", "H017": "install_hook",
    "H100": "install_hook",
    "R001": "foreign_fetch", "H035": "foreign_fetch", "H066": "foreign_fetch",
    "H075": "foreign_fetch",
    "H068": "payload", "H069": "payload",
    "H036": "obfuscation", "H065": "obfuscation",
    "H067": "anti_analysis", "H080": "anti_analysis",
    "H072": "write_then_exec", "H081": "write_then_exec",
    "C032": "write_then_exec",
    "H038": "staging",
    "H040": "recon",
    "H039": "persistence", "H062": "persistence", "H076": "persistence",
    "H093": "persistence", "H095": "persistence",
    "H041": "exfil", "H071": "exfil",
    "H042": "hidden_drop",
    "H034": "foreign_fetch",
    # The map was written when the R-series was the whole ruleset, and it
    # stopped there. A diff carrying nothing but evasion, or nothing but
    # sabotage, could not reach the stage count however many rules fired -
    # which inverts the rule's purpose, because a staged attack spelled in
    # the families designed to *avoid* the R-series is the case H043 is
    # most wanted for.
    "R041": "foreign_fetch", "H082": "write_then_exec",
    "H083": "write_then_exec", "H090": "foreign_fetch",
    "R144": "persistence", "H089": "persistence", "R054": "persistence",
    "H091": "integrity_removed",
    "C035": "takeover",
    "C036": "foreign_fetch",
    "X001": "obfuscation", "X002": "obfuscation", "X003": "obfuscation",
    "X005": "obfuscation", "X008": "obfuscation", "X018": "obfuscation",
    "X004": "anti_analysis",
    "X006": "foreign_fetch", "X009": "foreign_fetch",
    "X010": "foreign_fetch", "X013": "foreign_fetch",
    "X016": "foreign_fetch",
    "X011": "payload", "X017": "payload",
    "X012": "write_then_exec", "X014": "write_then_exec",
    "X015": "persistence",
    "X019": "exfil",
    "S001": "sabotage", "S002": "sabotage", "S003": "sabotage",
    "S004": "sabotage", "S005": "sabotage", "S006": "sabotage",
    "S007": "sabotage", "S008": "anti_analysis",
}

# Rules that fire on the *same* evidence as a heavier rule and must never be
# counted as extra stages of their own.  No such rule exists today; the plan's
# no-cascade guarantees (H057/H060/H061 never additive) are satisfied because
# those rules are not in the stage map at all.
_CASCADE_ONLY = frozenset()


def _attack_chain_threshold(config=None) -> int:
    """Return the H043 stage threshold from thresholds.toml."""
    thresholds = load_thresholds().get("h043", {})
    return thresholds.get("attack_chain_stages", 3)


def _attack_chain_stages(triggered_rules: list[dict]) -> dict[str, list[str]]:
    """Map the distinct kill-chain stages present in *triggered_rules*.

    Returns ``{stage: [rule_id, ...]}`` in rule-hit order; a rule id appears
    in at most one stage, and meta annotations are never counted.
    """
    stages: dict[str, list[str]] = {}
    for r in triggered_rules:
        rule_id = r.get("rule_id", "")
        if rule_id in _CASCADE_ONLY:
            continue
        stage = _STAGE_OF.get(rule_id)
        if stage and stage not in stages:
            stages[stage] = []
        if stage:
            stages[stage].append(rule_id)
    return stages


def _meta_annotations(triggered_rules: list[dict], config=None) -> list[dict]:
    """Compose the meta annotations of a diff scan (H027, H043).

    H027 keeps its exact historical behavior (distinct categories excluding
    only H027 itself).  H043 is appended when the distinct kill-chain stages
    reach ``[thresholds] h043 attack_chain_stages``.  Both are INFO/weight-0.
    """
    out = []
    categories = {r.get("category", "") for r in triggered_rules
                  if r.get("category") and r["rule_id"] != "H027"}
    if len(categories) >= 3:
        out.append(stamp({
            "rule_id": "H027", "name": "Capability Density Anomaly",
            "severity": "INFO", "category": "meta",
            "match": f"rule hits span {len(categories)} distinct capability categories",
            "params": {"n_categories": len(categories)},
        }))

    stages = _attack_chain_stages(triggered_rules)
    threshold = _attack_chain_threshold(config)
    if len(stages) >= threshold:
        names = ", ".join(sorted(stages))
        out.append(stamp({
            "rule_id": "H043", "name": "Attack-Chain Composition",
            "severity": "INFO", "category": "meta",
            "match": f"rule hits span {len(stages)} distinct kill-chain stages: {names}",
            "params": {"n_stages": len(stages), "stages": names},
        }))
    return out


# ---------------------------------------------------------------------------
# H029 - package-name typosquat finding
# ---------------------------------------------------------------------------


def naming_typosquat_finding(
    pkg_name: str,
    *,
    candidates: list[tuple[str, int]] | None = None,
    self_popularity: int | None = None,
    min_length: int | None = None,
) -> dict | None:
    """The H029 finding for *pkg_name*, or None when no candidate qualifies.

    Shared by the live, corpus and first-seen paths so the tiered check and
    its evidence cannot drift between them.  The corpus path passes AUR
    popularity *candidates* (``NumVotes``); the git path leaves them None
    and keeps the dependency index.
    """
    match = package_typosquat_match(
        pkg_name,
        candidates=candidates,
        self_popularity=self_popularity,
        min_length=min_length,
    )
    if not match:
        return None
    squatted, tier = match
    return stamp({
        "rule_id": "H029", "name": "Package-Name Typosquat",
        "severity": "HIGH", "category": "naming",
        "match": f"'{pkg_name}' resembles the far more popular '{squatted}'",
        "params": {"pkg_name": pkg_name, "squatted": squatted, "tier": tier},
    })


# ---------------------------------------------------------------------------
# H098 - naming/deception cluster
# ---------------------------------------------------------------------------

#: Rule ids that each report one independent naming/deception fact.  H098
#: fires when a package carries two or more of them: H029 alone is a name,
#: H029 plus a typosquatted dependency or a lookalike source domain is a
#: method.  Meta rules are absent - they annotate, they do not signal.
_NAMING_CLUSTER_MEMBERS: dict[str, str] = {
    "H029": "name resemblance",
    "D001": "novel dependency",
    "D002": "typosquatted dependency",
    "D004": "dependency hijack",
    "H064": "provides/replaces scope",
    "C012": "source domain lookalike",
    "U003": "new upstream source host",
    "U004": "registry redirect",
    "U011": "upstream origin change",
    "H053": "name/host divergence",
    "H059": "name/repo divergence",
    "H026": "new maintainer without prior history",
}

#: Rules that restate the same underlying identity fact.  Counting both
#: members of a pair would turn one claim into a "cluster".
_IDENTITY_FACT_GROUPS: dict[str, str] = {
    "D004": "provides/replaces claim",
    "H064": "provides/replaces claim",
    "U003": "upstream manifest origin",
    "U004": "upstream manifest origin",
    "U011": "upstream manifest origin",
    "H053": "name/repo divergence",
    "H059": "name/repo divergence",
}

#: Rule categories that describe observed behaviour rather than identity,
#: provenance or configuration.
_BEHAVIOUR_CATEGORIES = frozenset({
    "fetch-and-execution", "obfuscation", "deception",
    "install-and-persist", "staging-and-recon", "sabotage", "crossfire",
})


def _behavioural_signal(rule: dict) -> bool:
    """True when *rule* is a weight-bearing behavioural claim."""
    from ..categories import category_of

    rid = str(rule.get("rule_id") or "")
    if not rid or rid in _NAMING_CLUSTER_MEMBERS:
        return False
    category = category_of(rid)
    if category is None or str(category.value) not in _BEHAVIOUR_CATEGORIES:
        return False
    severity = str(rule.get("severity") or "").upper()
    if severity in ("", "INFO", "LOW"):
        return False
    if rule.get("weight_override") == 0:
        return False
    return True


def _naming_cluster_threshold(config=None) -> int:
    """Return the H098 signal threshold from thresholds.toml."""
    thresholds = load_thresholds().get("h098", {})
    return int(thresholds.get("min_signals", 2))


def naming_cluster_annotation(triggered_rules: list[dict], config=None) -> dict | None:
    """H098: at least *min_signals* distinct naming/deception signals.

    Unlike the weight-0 H027/H043 annotations, H098 is deliberately
    weight-bearing: a package that both impersonates a name and redirects
    its dependencies or source is the attack H029 exists to surface, and
    the combination is worth points over the single signals.  It runs after
    H029 is appended, so it sees the name finding, and it is never fed back
    into H027/H043, which keep their own counts.
    """
    identity: dict[str, str] = {}
    for rid, label in _NAMING_CLUSTER_MEMBERS.items():
        if any(r.get("rule_id") == rid for r in triggered_rules):
            fact = _IDENTITY_FACT_GROUPS.get(rid, rid)
            identity.setdefault(fact, f"{rid} ({label})")
    behavioural: list[str] = []
    seen_behaviour: set[str] = set()
    for rule in triggered_rules:
        if not _behavioural_signal(rule):
            continue
        rid = str(rule.get("rule_id") or "")
        if rid not in seen_behaviour:
            seen_behaviour.add(rid)
            behavioural.append(f"{rid} (behavioural signal)")
    if not identity or not behavioural:
        return None
    present = list(identity.values()) + behavioural
    if len(present) < _naming_cluster_threshold(config):
        return None
    return stamp({
        "rule_id": "H098", "name": "Naming/Deception Cluster",
        "severity": "HIGH", "category": "meta",
        "match": f"{len(present)} naming/deception signals: {', '.join(present)}",
        "params": {"count": len(present), "members": ", ".join(present)},
    })


# ---------------------------------------------------------------------------
# H102 - maintainer change with a signing-key change
# ---------------------------------------------------------------------------


def maintainer_keyring_composition(
    triggered_rules: list[dict], maintainer_changed: bool
) -> dict | None:
    """H102: the maintainer changed and the keyring moved in the same diff.

    The xz shape: a new maintainer plus a `validpgpkeys` change means the
    person now able to sign the sources is not the person the keyring was
    built for.  Each fact scores on its own (H078, the maintainer tier);
    the conjunction is the attack, so it stacks HIGH the way X007 stacks
    its members.  H078's own detection stands in for the keyring delta,
    the same member-rule composition H098 uses.
    """
    if not maintainer_changed:
        return None
    if not any(r.get("rule_id") == "H078" for r in triggered_rules):
        return None
    return stamp({
        "rule_id": "H102", "name": "Maintainer Change With Signing Key Change",
        "severity": "HIGH", "category": "meta",
        "match": "maintainer changed and validpgpkeys moved in the same diff",
        "params": {"members": "maintainer, H078"},
    })
