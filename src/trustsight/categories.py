"""The rule taxonomy: what kind of claim a rule makes.

Every rule already carries a ``category`` field, but that field answers a
different question.  ``category`` names the *capability* a single match
touched (``network``, ``obfuscation``, ``persistence``), which is what H027
counts when it looks for capability density.  It is deliberately
fine-grained, it is set per-rule in ``rules.toml`` by whoever wrote the
rule, and several values exist that only one rule uses.

:class:`RuleCategory` answers "what sort of thing does this rule detect?"
There is exactly one per rule, the set is closed, and it is the axis the
reference documentation is organised along: each member owns one page under
``docs/rules/``.  The two are not interchangeable - H027 is
``category = "meta"`` and :data:`RuleCategory.COMPOSITION`, because the
capability it reports is "none of them" while the claim it makes is "several
stages co-occurred".

Nothing here changes what a finding contains.  Adding the taxonomy to the
report payload would rewrite every baseline for a field no scoring path
reads, so this module is a lookup: docs are generated and checked against
it, and callers that want to group findings by claim can ask for it.
"""

from __future__ import annotations

from enum import StrEnum

__all__ = [
    "RuleCategory",
    "RULE_CATEGORIES",
    "category_of",
    "rules_in",
]


class RuleCategory(StrEnum):
    """The kind of claim a rule makes.

    The value is the slug, which is also the basename of the reference page
    that documents every rule in the category.
    """

    FETCH_AND_EXECUTION = "fetch-and-execution"
    OBFUSCATION = "obfuscation"
    DECEPTION = "deception"
    INSTALL_AND_PERSIST = "install-and-persist"
    STAGING_AND_RECON = "staging-and-recon"
    INTEGRITY = "integrity"
    NAMING_AND_DEPENDENCY = "naming-and-dependency"
    MAINTAINER_AND_METADATA = "maintainer-and-metadata"
    TEMPORAL = "temporal"
    COMPOSITION = "composition"
    COUNT_BASED = "count-based"
    CORPUS_BEHAVIORAL = "corpus-behavioral"
    CROSSFIRE = "crossfire"
    SABOTAGE = "sabotage"
    #: The W series. Not a risk claim: a statement about what the analysis
    #: could not verify, on a surface too common to price. See
    #: `unverifiable.md` for why these carry no weight.
    UNVERIFIABLE = "unverifiable"    # The M series. Predicates over the finding set itself:
    #: a declared practice contradicted by structure, or a composition of
    #: weak signals. Fires at the layer of its inputs.
    META = "meta"
    #: The E series. Distribution/entropy of the added content (the
    #: statistical twin of the X-series). Suspicion, never a verdict;
    #: thresholds are calibrated from the locked benign corpus.
    ENTROPY = "entropy"
    # The G series. Cross-package correlation: joins
    #: over the set of recent analyses, run at cycle end, never per package.
    CORRELATION = "correlation"
    # The A series. Artifact inspection: the optional L9
    #: build lane.  Reads the built package manifest, never the diff, and
    #: is never blended into the static score.
    ARTIFACT = "artifact"
    # The I series. Indicator membership: a declared
    #: surface matches an entry in signed external data.  H056 and the IOC
    #: federation are the same mechanism, so H056 is filed here (its id is
    #: unchanged); new federation matches take ``I`` ids.
    INDICATOR = "indicator"
    #: The U series. Committed upstream dependency manifests: what the
    #: repository itself shows about the dependency surface, read from the
    #: existing tree walk and diff - never a fetch and never an extraction.
    UPSTREAM_MANIFESTS = "upstream-manifests"
    #: The U series extension. Upstream CI and release integrity: what a
    #: recipe *declares* about upstream (URLs, sources, access mode) and what
    #: the diff shows an added CI surface. A2/A8 forbid reading upstream
    #: content, so the exfil and history-sweep shapes arrive over the signed
    #: federation channel; the rest are pure diff projections.
    UPSTREAM_RELEASE = "upstream-release"

    @property
    def doc_page(self) -> str:
        """Path of the reference page, relative to ``docs/rules/``."""
        return f"{self.value}.md"

    @property
    def title(self) -> str:
        """Human-readable heading for the category's page."""
        return _TITLES[self]

    @property
    def summary(self) -> str:
        """One sentence stating what a rule in this category claims."""
        return _SUMMARIES[self]

    @property
    def implemented(self) -> bool:
        """False for a category that is specified but ships no rules yet."""
        return True


_TITLES: dict[RuleCategory, str] = {
    RuleCategory.FETCH_AND_EXECUTION: "Fetch and Execution",
    RuleCategory.OBFUSCATION: "Obfuscation",
    RuleCategory.DECEPTION: "Deception and Anti-Analysis",
    RuleCategory.INSTALL_AND_PERSIST: "Install and Persistence",
    RuleCategory.STAGING_AND_RECON: "Staging and Reconnaissance",
    RuleCategory.INTEGRITY: "Integrity and Verification",
    RuleCategory.NAMING_AND_DEPENDENCY: "Naming and Dependencies",
    RuleCategory.MAINTAINER_AND_METADATA: "Maintainer and Metadata",
    RuleCategory.TEMPORAL: "Temporal Context",
    RuleCategory.COMPOSITION: "Composition",
    RuleCategory.COUNT_BASED: "Count-Based",
    RuleCategory.CORPUS_BEHAVIORAL: "Corpus Behavioral",
    RuleCategory.CROSSFIRE: "Crossfire",
    RuleCategory.SABOTAGE: "Sabotage",
    RuleCategory.UNVERIFIABLE: "Unverifiable",
    RuleCategory.META: "Meta and Confluence",
    RuleCategory.ENTROPY: "Entropy",
    RuleCategory.CORRELATION: "Correlation",
    RuleCategory.ARTIFACT: "Artifact",
    RuleCategory.INDICATOR: "Indicators",
    RuleCategory.UPSTREAM_MANIFESTS: "Upstream Manifests",
    RuleCategory.UPSTREAM_RELEASE: "Upstream Release Integrity",
}

_SUMMARIES: dict[RuleCategory, str] = {
    RuleCategory.FETCH_AND_EXECUTION: (
        "Code reaches the machine and runs: a fetch, an execution, or the "
        "path between the two."
    ),
    RuleCategory.OBFUSCATION: (
        "The recipe hides what it does from a reader by encoding, "
        "indirection, or runtime assembly."
    ),
    RuleCategory.DECEPTION: (
        "The recipe targets whoever reviews it rather than the shell that "
        "runs it, or checks whether it is being watched."
    ),
    RuleCategory.INSTALL_AND_PERSIST: (
        "Something survives the build: a root-time hook, a unit, a "
        "privileged bit, a file in the user's profile."
    ),
    RuleCategory.STAGING_AND_RECON: (
        "The build steps outside its staging roots, hides a drop, or "
        "profiles the host it is running on."
    ),
    RuleCategory.INTEGRITY: (
        "A verification the recipe used to carry is weakened, removed, or "
        "cannot cover what it claims to."
    ),
    RuleCategory.NAMING_AND_DEPENDENCY: (
        "A name is claimed or a dependency set changes in a way that "
        "redirects what gets installed."
    ),
    RuleCategory.MAINTAINER_AND_METADATA: (
        "Who owns the package, or a long-stable declared property, changed."
    ),
    RuleCategory.TEMPORAL: (
        "How recently the package or this revision appeared, independent of "
        "any diff content."
    ),
    RuleCategory.COMPOSITION: (
        "Distinct kinds of finding co-occurred; the combination is the "
        "signal. H027 and H043 annotate at weight 0; H098 scores the "
        "naming/deception cluster."
    ),
    RuleCategory.COUNT_BASED: (
        "A count of indicators crossed a fixed threshold within one artifact "
        "or one cluster."
    ),
    RuleCategory.CORPUS_BEHAVIORAL: (
        "The package's position in, or deviation from, the corpus baseline - "
        "silent without prior observations."
    ),
    RuleCategory.CROSSFIRE: (
        "The evasion technique itself, not the payload it hides: a rule here "
        "fires on how a thing was written rather than on what it does."
    ),
    RuleCategory.SABOTAGE: (
        "A payload aimed at the operator's machine rather than at getting "
        "something out of it: resource exhaustion, deletion, permission "
        "sabotage, service disruption, resource theft."
    ),
    RuleCategory.UNVERIFIABLE: (
        "Not a claim about the recipe but about the analysis: something the "
        "package will run that this run could not read. Weight 0 always, "
        "and always shown."
    ),
    RuleCategory.META: (
        "A claim about other findings: a declared practice contradicted by "
        "structure, or a composition only visible from the whole profile."
    ),
    RuleCategory.ENTROPY: (
        "The added content is statistically abnormal - a distribution "
        "outlier, not a known pattern. Suspicion, never a verdict."
    ),
    RuleCategory.CORRELATION: (
        "The pattern is across packages, not inside one: a host, literal "
        "or adopter shared by several packages in a window."
    ),
    RuleCategory.ARTIFACT: (
        "The built package does not match the recipe: the L9 artifact "
        "layer, off by default, never blended into the static score."
    ),
    RuleCategory.INDICATOR: (
        "A declared surface matches an entry in signed external data: the "
        "IOC list, or a federated publisher's indicator set.  Outside the "
        "heuristic score and alerted at maximum priority."
    ),
    RuleCategory.UPSTREAM_MANIFESTS: (
        "A committed dependency manifest changed: a dependency moved, a new "
        "remote source entered the recipe's reach, or the resolver is being "
        "redirected.  Read from the repository, never fetched."
    ),
    RuleCategory.UPSTREAM_RELEASE: (
        "What a recipe declares about upstream - its URL, its sources, their "
        "access mode - and the CI surface it commits.  Upstream content is "
        "never read (A2/A8); the CI exfil and history-sweep shapes arrive "
        "over the signed federation channel instead."
    ),
}


# Every documented rule id, mapped to the one category that owns it.
#
# `H026` is documented twice, once for the per-package path and once for the
# corpus path; both sections live on the maintainer page, so the id appears
# once here.  Ids listed in the reference as reserved (`R015`, `R026`-`R038`,
# `R078`, `R091`, `R099`, `R103`-`R104`, `R109`, `R113`) are absent by
# design: an unassigned id has no claim to categorise.  The `P` series is
# absent too - a declared practice is not a detection.
_C = RuleCategory

RULE_CATEGORIES: dict[str, RuleCategory] = {
    # --- fetch and execution -------------------------------------------
    "R001": _C.FETCH_AND_EXECUTION,
    "R002": _C.FETCH_AND_EXECUTION,
    "H003": _C.FETCH_AND_EXECUTION,
    "R008": _C.FETCH_AND_EXECUTION,
    "H004": _C.FETCH_AND_EXECUTION,
    "R010": _C.FETCH_AND_EXECUTION,
    "R011": _C.FETCH_AND_EXECUTION,
    "H009": _C.FETCH_AND_EXECUTION,
    "H011": _C.FETCH_AND_EXECUTION,
    "R041": _C.FETCH_AND_EXECUTION,
    "R042": _C.FETCH_AND_EXECUTION,
    "R044": _C.FETCH_AND_EXECUTION,
    "R046": _C.FETCH_AND_EXECUTION,
    "R047": _C.FETCH_AND_EXECUTION,
    "R048": _C.FETCH_AND_EXECUTION,
    "R152": _C.FETCH_AND_EXECUTION,
    "R051": _C.FETCH_AND_EXECUTION,
    "R055": _C.FETCH_AND_EXECUTION,
    "R056": _C.FETCH_AND_EXECUTION,
    "R057": _C.FETCH_AND_EXECUTION,
    "H015": _C.FETCH_AND_EXECUTION,
    "H016": _C.FETCH_AND_EXECUTION,
    "H031": _C.FETCH_AND_EXECUTION,
    "H034": _C.FETCH_AND_EXECUTION,
    "H041": _C.FETCH_AND_EXECUTION,
    "H068": _C.FETCH_AND_EXECUTION,
    "H069": _C.FETCH_AND_EXECUTION,
    "H071": _C.FETCH_AND_EXECUTION,
    "H072": _C.FETCH_AND_EXECUTION,
    "H075": _C.FETCH_AND_EXECUTION,
    "H077": _C.FETCH_AND_EXECUTION,
    "H081": _C.FETCH_AND_EXECUTION,
    "H082": _C.FETCH_AND_EXECUTION,
    "H083": _C.FETCH_AND_EXECUTION,
    "C007": _C.FETCH_AND_EXECUTION,
    # --- obfuscation ---------------------------------------------------
    "R003": _C.OBFUSCATION,
    "H014": _C.OBFUSCATION,
    "R039": _C.OBFUSCATION,
    "R040": _C.OBFUSCATION,
    "R043": _C.OBFUSCATION,
    "R045": _C.OBFUSCATION,
    "H065": _C.OBFUSCATION,
    "H080": _C.OBFUSCATION,
    # --- deception and anti-analysis -----------------------------------
    "R012": _C.DECEPTION,
    "R013": _C.DECEPTION,
    "H012": _C.DECEPTION,
    "H013": _C.DECEPTION,
    "H067": _C.DECEPTION,
    "C012": _C.DECEPTION,
    # --- install and persistence ---------------------------------------
    "R007": _C.INSTALL_AND_PERSIST,
    "R017": _C.INSTALL_AND_PERSIST,
    "R052": _C.INSTALL_AND_PERSIST,
    "R053": _C.INSTALL_AND_PERSIST,
    "R054": _C.INSTALL_AND_PERSIST,
    "R059": _C.INSTALL_AND_PERSIST,
    "H017": _C.INSTALL_AND_PERSIST,
    "H023": _C.INSTALL_AND_PERSIST,
    "H032": _C.INSTALL_AND_PERSIST,
    "H035": _C.INSTALL_AND_PERSIST,
    "H106": _C.NAMING_AND_DEPENDENCY,
    "H107": _C.FETCH_AND_EXECUTION,
    "H109": _C.FETCH_AND_EXECUTION,
    "H110": _C.DECEPTION,
    "H111": _C.FETCH_AND_EXECUTION,
    "H112": _C.INSTALL_AND_PERSIST,
    "H113": _C.FETCH_AND_EXECUTION,
    "H114": _C.FETCH_AND_EXECUTION,
    "H116": _C.DECEPTION,
    "H117": _C.FETCH_AND_EXECUTION,
    "A017": _C.ARTIFACT,
    "G017": _C.CORRELATION,
    "G018": _C.CORRELATION,
    "H115": _C.CORRELATION,
    "H108": _C.INSTALL_AND_PERSIST,
    "H039": _C.INSTALL_AND_PERSIST,
    "H062": _C.INSTALL_AND_PERSIST,
    "H084": _C.INSTALL_AND_PERSIST,
    # --- staging and reconnaissance ------------------------------------
    "H007": _C.STAGING_AND_RECON,
    "H010": _C.STAGING_AND_RECON,
    "R058": _C.STAGING_AND_RECON,
    "H038": _C.STAGING_AND_RECON,
    "H040": _C.STAGING_AND_RECON,
    "H042": _C.STAGING_AND_RECON,
    "H076": _C.STAGING_AND_RECON,
    "H085": _C.STAGING_AND_RECON,
    "H086": _C.MAINTAINER_AND_METADATA,
    "H087": _C.INTEGRITY,
    "H088": _C.MAINTAINER_AND_METADATA,
    "H105": _C.MAINTAINER_AND_METADATA,
    "R144": _C.INSTALL_AND_PERSIST,
    "H089": _C.INSTALL_AND_PERSIST,
    "H090": _C.FETCH_AND_EXECUTION,
    "H091": _C.INTEGRITY,
    "H092": _C.INTEGRITY,
    "H103": _C.INTEGRITY,
    "H099": _C.INTEGRITY,
    "H101": _C.INTEGRITY,
    "H093": _C.INSTALL_AND_PERSIST,
    "H094": _C.FETCH_AND_EXECUTION,
    "H095": _C.INSTALL_AND_PERSIST,
    "H100": _C.INSTALL_AND_PERSIST,
    "H102": _C.COMPOSITION,
    "W001": _C.UNVERIFIABLE,
    "W002": _C.UNVERIFIABLE,
    "W003": _C.UNVERIFIABLE,
    "W004": _C.UNVERIFIABLE,
    "W005": _C.UNVERIFIABLE,
    "W006": _C.UNVERIFIABLE,
    "W007": _C.UNVERIFIABLE,
    "W008": _C.UNVERIFIABLE,
    "W009": _C.UNVERIFIABLE,
    "W010": _C.UNVERIFIABLE,
    "W011": _C.UNVERIFIABLE,
    "W012": _C.UNVERIFIABLE,
    "W013": _C.UNVERIFIABLE,
    "W014": _C.UNVERIFIABLE,
    "C035": _C.INTEGRITY,
    "C036": _C.INTEGRITY,
    "W015": _C.UNVERIFIABLE,
    "U001": _C.UPSTREAM_MANIFESTS,
    "U002": _C.UPSTREAM_MANIFESTS,
    "U003": _C.UPSTREAM_MANIFESTS,
    "U004": _C.UPSTREAM_MANIFESTS,
    "U005": _C.UPSTREAM_MANIFESTS,
    "U006": _C.UPSTREAM_MANIFESTS,
    "U011": _C.UPSTREAM_MANIFESTS,
    "U012": _C.UPSTREAM_MANIFESTS,
    "U007": _C.UPSTREAM_RELEASE,
    "U008": _C.UPSTREAM_RELEASE,
    "U009": _C.UPSTREAM_RELEASE,
    "U010": _C.UPSTREAM_RELEASE,
    "U013": _C.UPSTREAM_RELEASE,
    "U014": _C.UPSTREAM_RELEASE,
    "U015": _C.UPSTREAM_MANIFESTS,
    "M001": _C.META,
    "M002": _C.META,
    "M003": _C.META,
    "M004": _C.META,
    "M005": _C.META,
    "M006": _C.META,
    "E001": _C.ENTROPY,
    "E002": _C.ENTROPY,
    "E003": _C.ENTROPY,
    "T001": _C.TEMPORAL,
    "T002": _C.TEMPORAL,
    "T003": _C.TEMPORAL,
    "T004": _C.TEMPORAL,
    "T005": _C.TEMPORAL,
    "T006": _C.TEMPORAL,
    "T007": _C.TEMPORAL,
    "T008": _C.TEMPORAL,
    "T009": _C.TEMPORAL,
    "T010": _C.NAMING_AND_DEPENDENCY,
    "T011": _C.TEMPORAL,
    "T012": _C.TEMPORAL,
    "G001": _C.CORRELATION,
    "G002": _C.CORRELATION,
    "G003": _C.CORRELATION,
    "G004": _C.CORRELATION,
    "G005": _C.CORRELATION,
    "G006": _C.CORRELATION,
    "G007": _C.CORRELATION,
    "G008": _C.CORRELATION,
    "G009": _C.CORRELATION,
    "G010": _C.CORRELATION,
    "G011": _C.CORRELATION,
    "G012": _C.CORRELATION,
    "G013": _C.CORRELATION,
    "G014": _C.CORRELATION,
    "G015": _C.CORRELATION,
    "G016": _C.CORRELATION,
    "A001": _C.ARTIFACT,
    "A002": _C.ARTIFACT,
    "A003": _C.ARTIFACT,
    "A004": _C.ARTIFACT,
    "A005": _C.ARTIFACT,
    "A006": _C.ARTIFACT,
    "A007": _C.ARTIFACT,
    "A008": _C.ARTIFACT,
    "A009": _C.ARTIFACT,
    "A010": _C.ARTIFACT,
    "A014": _C.ARTIFACT,
    "A015": _C.ARTIFACT,
    "A016": _C.ARTIFACT,
    "A011": _C.ARTIFACT,
    "A012": _C.ARTIFACT,
    "A013": _C.ARTIFACT,
    "X001": _C.CROSSFIRE,
    "X002": _C.CROSSFIRE,
    "X003": _C.CROSSFIRE,
    "X004": _C.CROSSFIRE,
    "X005": _C.CROSSFIRE,
    "X006": _C.CROSSFIRE,
    "X007": _C.CROSSFIRE,
    "X008": _C.CROSSFIRE,
    "X009": _C.CROSSFIRE,
    "X010": _C.CROSSFIRE,
    "X011": _C.CROSSFIRE,
    "X012": _C.CROSSFIRE,
    "X013": _C.CROSSFIRE,
    "X014": _C.CROSSFIRE,
    "X015": _C.CROSSFIRE,
    "X016": _C.CROSSFIRE,
    "X017": _C.CROSSFIRE,
    "X018": _C.CROSSFIRE,
    "X019": _C.CROSSFIRE,
    "X020": _C.CROSSFIRE,
    "X021": _C.CROSSFIRE,
    "X022": _C.CROSSFIRE,
    "X023": _C.CROSSFIRE,
    "X024": _C.CROSSFIRE,
    "X025": _C.CROSSFIRE,
    "X026": _C.CROSSFIRE,
    "X027": _C.CROSSFIRE,
    "X028": _C.CROSSFIRE,
    "X029": _C.CROSSFIRE,
    "X030": _C.CROSSFIRE,
    "X031": _C.CROSSFIRE,
    "X032": _C.CROSSFIRE,
    "X033": _C.CROSSFIRE,
    "X034": _C.CROSSFIRE,
    "S001": _C.SABOTAGE,
    "S002": _C.SABOTAGE,
    "S003": _C.SABOTAGE,
    "S004": _C.SABOTAGE,
    "S005": _C.SABOTAGE,
    "S006": _C.SABOTAGE,
    "S007": _C.SABOTAGE,
    "S008": _C.SABOTAGE,
    "S009": _C.SABOTAGE,
    "S010": _C.SABOTAGE,
    "S011": _C.SABOTAGE,
    # --- integrity and verification ------------------------------------
    "H001": _C.INTEGRITY,
    "H002": _C.INTEGRITY,
    "H005": _C.INTEGRITY,
    "H008": _C.INTEGRITY,
    "R049": _C.INTEGRITY,
    "R050": _C.INTEGRITY,
    "H018": _C.INTEGRITY,
    "H019": _C.INTEGRITY,
    "H024": _C.INTEGRITY,
    "H025": _C.INTEGRITY,
    "H033": _C.INTEGRITY,
    "H047": _C.INTEGRITY,
    "H066": _C.INTEGRITY,
    "H070": _C.INTEGRITY,
    "H078": _C.INTEGRITY,
    "H079": _C.INTEGRITY,
    "R078": _C.INTEGRITY,
    "R091": _C.INTEGRITY,
    "R099": _C.INTEGRITY,
    "R104": _C.INTEGRITY,
    "H096": _C.INTEGRITY,
    "H097": _C.INTEGRITY,
    "C001": _C.INTEGRITY,
    "C002": _C.INTEGRITY,
    "C003": _C.INTEGRITY,
    "C004": _C.INTEGRITY,
    "C005": _C.INTEGRITY,
    "C008": _C.INTEGRITY,
    "C009": _C.INTEGRITY,
    "C010": _C.INTEGRITY,
    "C011": _C.INTEGRITY,
    "C013": _C.INTEGRITY,
    "C014": _C.INTEGRITY,
    "C018": _C.INTEGRITY,
    "C019": _C.INTEGRITY,
    "C020": _C.INTEGRITY,
    "C022": _C.INTEGRITY,
    "C015": _C.FETCH_AND_EXECUTION,
    "C016": _C.FETCH_AND_EXECUTION,
    "C021": _C.COMPOSITION,
    "C024": _C.COMPOSITION,
    "C023": _C.INTEGRITY,
    "C017": _C.INSTALL_AND_PERSIST,
    "C025": _C.STAGING_AND_RECON,
    "C028": _C.STAGING_AND_RECON,
    "C026": _C.INTEGRITY,
    "C027": _C.INTEGRITY,
    "C029": _C.INSTALL_AND_PERSIST,
    "C030": _C.MAINTAINER_AND_METADATA,
    "C031": _C.INSTALL_AND_PERSIST,
    "C032": _C.INSTALL_AND_PERSIST,
    "C033": _C.INTEGRITY,
    "C034": _C.MAINTAINER_AND_METADATA,
    # --- naming and dependencies ---------------------------------------
    "H006": _C.NAMING_AND_DEPENDENCY,
    "H029": _C.NAMING_AND_DEPENDENCY,
    "H104": _C.NAMING_AND_DEPENDENCY,
    "H048": _C.NAMING_AND_DEPENDENCY,
    "H053": _C.NAMING_AND_DEPENDENCY,
    "H059": _C.NAMING_AND_DEPENDENCY,
    "H064": _C.NAMING_AND_DEPENDENCY,
    "D001": _C.NAMING_AND_DEPENDENCY,
    "D002": _C.NAMING_AND_DEPENDENCY,
    "D003": _C.NAMING_AND_DEPENDENCY,
    "D004": _C.NAMING_AND_DEPENDENCY,
    "D005": _C.NAMING_AND_DEPENDENCY,
    # --- maintainer and metadata ---------------------------------------
    "H026": _C.MAINTAINER_AND_METADATA,
    "H037": _C.MAINTAINER_AND_METADATA,
    "H044": _C.MAINTAINER_AND_METADATA,
    "H049": _C.MAINTAINER_AND_METADATA,
    "H050": _C.MAINTAINER_AND_METADATA,
    "H051": _C.MAINTAINER_AND_METADATA,
    "H054": _C.MAINTAINER_AND_METADATA,
    "H058": _C.MAINTAINER_AND_METADATA,
    "H063": _C.MAINTAINER_AND_METADATA,
    "H074": _C.MAINTAINER_AND_METADATA,
    "C006": _C.MAINTAINER_AND_METADATA,
    # --- temporal context ----------------------------------------------
    "H020": _C.TEMPORAL,
    "H021": _C.TEMPORAL,
    "H022": _C.TEMPORAL,
    # --- composition ---------------------------------------------------
    "H027": _C.COMPOSITION,
    "H043": _C.COMPOSITION,
    "H098": _C.COMPOSITION,
    # --- count-based ---------------------------------------------------
    "H030": _C.COUNT_BASED,
    "H036": _C.COUNT_BASED,
    "H045": _C.COUNT_BASED,
    "H052": _C.COUNT_BASED,
    "H055": _C.COUNT_BASED,
    # --- corpus behavioral ---------------------------------------------
    "H028": _C.CORPUS_BEHAVIORAL,
    "H046": _C.CORPUS_BEHAVIORAL,
    "H056": _C.INDICATOR,
    "H057": _C.CORPUS_BEHAVIORAL,
    "H060": _C.CORPUS_BEHAVIORAL,
    "H061": _C.CORPUS_BEHAVIORAL,
    "H073": _C.CORPUS_BEHAVIORAL,
}

del _C


def category_of(rule_id: str) -> RuleCategory | None:
    """Return the category owning *rule_id*, or None if it is not a rule.

    Reserved and unassigned ids return None rather than raising: callers
    read ids out of stored findings and old baselines, and an id that no
    longer exists is a fact about the data, not a programming error.
    """
    return RULE_CATEGORIES.get(rule_id.upper())


def rules_in(category: RuleCategory) -> list[str]:
    """Return the sorted rule ids belonging to *category*."""
    return sorted(rid for rid, cat in RULE_CATEGORIES.items() if cat is category)
