import re
from datetime import datetime, timezone

from .config import (
    DEFAULT_CONFUSABLE_CHARS,
    DEFAULT_H029_MIN_OBSERVATIONS,
    DEFAULT_H029_PLAIN_MIN_OBSERVATIONS,
    DEFAULT_KNOWN_SUFFIXES,
    load_naming,
)
from .db import (
    _get_salt,
    _hash_maintainer_value,
    dependency_observation_count,
    dependency_table_populated,
    effective_observation_count,
    get_connection,
    top_dependency_names,
    top_dependency_pairs,
)
from .deps import normalize_dependency
from .schema import NoveltyContext

# Bounded and possessive, both for cost rather than for meaning. `\d+`
# followed by a group needing `.` is quadratic under `search`: on a long
# digit run every start position consumes to the end before failing, and
# an 8192-byte line - the `rules.MAX_RULE_LINE_BYTES` ceiling - took 3.2
# seconds. Version components are not 32 digits long and versions are not
# 9 components deep, so bounding costs nothing real and this drops to
# 2.2ms.
_VERSION_RE = re.compile(r"\d{1,32}+(?:\.\d{1,32}+){1,8}")
_HASH_RE = re.compile(r"(?<=[./])[a-f0-9]{7,64}(?=[./]|$)", re.IGNORECASE)
_DATE_RE = re.compile(r"\d{4}[-_]\d{2}[-_]\d{2}")
# A bare version in a path segment or file name (llavon-ime-v2-250m-...
# .gguf, model-Q4_K_M.gguf style names, pkg-3.tar.gz): a single number
# or an optional-v number followed by -, _ or a file extension.  The
# dotted _VERSION_RE misses these, so every model-file rename read as a
# first-seen URL.
_BARE_VERSION_RE = re.compile(r"(?<=[/-])(v?)\d{1,32}+(?=[-_.])", re.IGNORECASE)


_URL_HOST_RE = re.compile(r"\A([a-z][\w+.-]*://)([^/?#]*)", re.IGNORECASE)


def _canonicalise_host(url: str) -> str:
    """*url* with its host in the one spelling the program agrees on.

    Case, the root-label dot, the default port and userinfo each name the
    same machine, and novelty treated all five as distinct - so five
    spellings of one resource were five first-seen events, and a
    maintainer rotating the spelling never accumulated any history at all.
    """
    m = _URL_HOST_RE.match(url)
    if not m:
        return url
    from .buckets import canonical_host

    return m.group(1).lower() + canonical_host(m.group(2)) + url[m.end():]


def normalize_url(url: str) -> str:
    """Normalize a URL into a version-stable template for novelty dedup.

    Strips version numbers, hashes, and dates so that routine bumps
    (e.g. ``v2.0.0`` → ``v2.0.1``) do not generate false novelty signals.
    """
    n = _canonicalise_host(url)
    n = _VERSION_RE.sub("0", n)
    n = _HASH_RE.sub("HASH", n)
    n = _DATE_RE.sub("DATE", n)
    n = _BARE_VERSION_RE.sub(lambda m: (m.group(1) or "") + "0", n)
    # `rstrip`, not `/+$`: the regex was quadratic on a run of
    # slashes - it matched them all, failed the anchor, and gave
    # one back at a time, costing 596ms on an 8 KiB line. The
    # string method is the same operation in linear time and
    # cannot backtrack at all.
    n = n.rstrip("/")
    return n


def is_dependency_novel(name: str) -> bool:
    """True when *name* has never been observed anywhere in the AUR.

    Returns False when the dependency corpus has not been seeded.  Without
    that guard a fresh install has an empty table, every dependency looks
    novel, and D001 fires on every package it sees.
    """
    if not dependency_table_populated():
        return False
    normalized = normalize_dependency(name)
    if not normalized:
        return False
    return dependency_observation_count(normalized) == 0


def _damerau_levenshtein(a: str, b: str, limit: int) -> int:
    """Edit distance including transpositions, abandoned once past *limit*."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(cur[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + cost)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[len(b)]


def typosquat_target(name: str, candidates: list[str] | None = None) -> str | None:
    """Return the popular package *name* appears to impersonate, if any.

    Only ever called for a name D001 has already found to be globally
    unknown, which is what makes a runtime edit-distance check affordable
    and correct.  A precomputed pair table cannot work here: any table
    built from existing package names can only contain names that must
    *not* fire, while the names that should fire do not exist yet.

    The threshold scales with length because short names sit close to many
    unrelated real packages (``yay`` is one edit from ``yak``, ``yam``,
    ``jay``, and ``may``).
    """
    if len(name) < 4:
        return None
    limit = 1 if len(name) < 8 else 2
    # Four-letter names sit one insertion away from many unrelated real
    # packages (`cre2` -> `pcre2`).  Requiring the same length keeps the
    # transposition/substitution typos (`crul` -> `curl`) and drops the
    # insertion/deletion coincidences.
    same_length_only = len(name) < 5
    if candidates is None:
        candidates = top_dependency_names()
    best: tuple[int, str] | None = None
    for candidate in candidates:
        if candidate == name or abs(len(candidate) - len(name)) > limit:
            continue
        if same_length_only and len(candidate) != len(name):
            continue
        distance = _damerau_levenshtein(name, candidate, limit)
        if distance <= limit and (best is None or distance < best[0]):
            best = (distance, candidate)
            if distance == 1:
                break
    return best[1] if best else None


# Suffixes that denote expected package variants (fork, build, packaging mode)
# rather than typosquats.  Stripped before edit-distance comparison so that
# ``foo-git``, ``foo-bin``, ``foo-lts`` are never confused with the real ``foo``.
# Lived in code as ``_KNOWN_SUFFIXES``; now ships in naming.toml.
def _known_suffixes() -> tuple[str, ...]:
    suffixes = load_naming().get("naming", {}).get("known_suffixes")
    return tuple(suffixes) if suffixes else DEFAULT_KNOWN_SUFFIXES


def _strip_variant_suffix(
    name: str, suffixes: tuple[str, ...] | None = None
) -> str:
    """strip known variant suffixes like -git or -bin from a package name

    *suffixes* is resolved once per caller: ``_known_suffixes`` loads
    ``naming.toml``, whose cached lookup still ``stat``s the file, and the
    typosquat loop ran it once per candidate name.
    """
    for s in suffixes if suffixes is not None else _known_suffixes():
        if name.endswith(s):
            return name[: -len(s)]
    return name


_SEPARATORS = frozenset("-_. ")


def _confusable_groups() -> tuple[frozenset[str], ...]:
    """Configured confusable character groups, shipped defaults if unset."""
    groups = load_naming().get("naming", {}).get("confusable_chars")
    if not groups:
        groups = DEFAULT_CONFUSABLE_CHARS
    return tuple(frozenset(str(g)) for g in groups if g)


def _is_confusable_pair(a: str, b: str) -> bool:
    """True when *a* and *b* are the same or share a confusable group."""
    if a == b:
        return True
    return any(a in group and b in group for group in _confusable_groups())


def _strip_separators(name: str) -> str:
    return "".join(c for c in name if c not in _SEPARATORS)


def _is_adjacent_transposition(a: str, b: str) -> bool:
    """True when *b* is *a* with exactly one adjacent pair swapped."""
    if len(a) != len(b):
        return False
    wrong = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
    if len(wrong) != 2 or wrong[1] != wrong[0] + 1:
        return False
    i, j = wrong
    return a[i] == b[j] and a[j] == b[i]


def classify_typosquat_edit(name: str, candidate: str) -> str:
    """Classify the edit from *name* to *candidate* as H029 confidence.

    ``"confusable"`` covers the edits a typosquat actually uses: an adjacent
    transposition (``sytsemd`` for ``systemd``), a substitution between
    confusable glyphs or digits (``openss1`` for ``openssl``), or a
    separator-only change (``cross-env`` for ``crossenv``).  ``"plain"`` is
    everything else: two unrelated real words one or two edits apart
    (``plow``/``glow``), which a bare edit distance cannot distinguish from
    an attack.
    """
    if len(name) == len(candidate):
        if _is_adjacent_transposition(name, candidate):
            return "confusable"
        diffs = [(x, y) for x, y in zip(name, candidate) if x != y]
        if not diffs or all(_is_confusable_pair(x, y) for x, y in diffs):
            return "confusable"
        return "plain"
    # A pure separator difference is still the same token.
    if _strip_separators(name) == _strip_separators(candidate):
        return "confusable"
    return "plain"


def package_typosquat_match(
    pkg_name: str,
    *,
    candidates: list[tuple[str, int]] | None = None,
    self_popularity: int | None = None,
    min_length: int | None = None,
) -> tuple[str, str] | None:
    """Return ``(candidate, tier)`` for a package-name squat, or None.

    Asymmetric: only fires when the candidate is *much* more popular (10x+
    observation count), so legitimate variants and forks that have grown
    their own reputation are never flagged.  Two further floors keep the
    long tail out: a candidate must clear ``h029_min_candidate_observations``
    to be considered at all, and a non-confusable (``plain``) edit must clear
    the higher ``h029_plain_min_observations``.  The high floor is the
    safety-first choice: a plain edit against a genuinely popular name still
    fires, at the cost of some false positives.

    *candidates* and *self_popularity* let the corpus path compare against
    the AUR's own popularity (``NumVotes``) instead of the dependency
    index, which never contains AUR helpers or apps (``yay``, ``paru``, a
    browser) that are the actual typosquat targets.  When *candidates* is
    None the dependency index is used, unchanged, so the git review path is
    unaffected.  *min_length* is likewise resolved per source: the corpus
    popularity path admits three-character names (``yau``), which the
    dependency path's floor of four excludes.
    """
    naming = load_naming().get("naming", {})
    suffixes = _known_suffixes()
    if min_length is None:
        if candidates is not None:
            min_length = int(naming.get("h029_popularity_min_length", 3))
        else:
            min_length = int(naming.get("h029_min_name_length", 4))
    if len(pkg_name) < min_length:
        return None
    base = _strip_variant_suffix(pkg_name, suffixes)

    if candidates is None:
        candidate_pairs = top_dependency_pairs()
        pkg_pop = dependency_observation_count(pkg_name)
    else:
        # The AUR popularity list; the package's own votes are its weight.
        candidate_pairs = candidates
        pkg_pop = int(self_popularity or 0)

    # The popularity of every candidate arrives with the candidate list.
    # Asking per name meant one database round-trip each, which for the
    # default 5000-name list dominated the entire analysis.
    #
    # The base is floored at 1: a never-observed package has pkg_pop == 0,
    # which zeroes the threshold and lets *any* candidate through, however
    # thin its own count - the 10x guarantee would be vacuous for exactly
    # the unknown names this check exists for.
    threshold = max(pkg_pop, 1) * 10
    min_obs = int(
        naming.get("h029_min_candidate_observations", DEFAULT_H029_MIN_OBSERVATIONS)
    )
    plain_min = int(
        naming.get("h029_plain_min_observations", DEFAULT_H029_PLAIN_MIN_OBSERVATIONS)
    )
    limit = 1 if len(pkg_name) < 8 else 2

    best: tuple[int, int, str] | None = None
    for cand, cand_pop in candidate_pairs:
        # Edit distance cannot bridge a length gap wider than the limit, so
        # discarding those here keeps the comparison loop small.
        if abs(len(cand) - len(pkg_name)) > limit:
            continue
        if cand_pop < threshold or cand_pop < min_obs:
            continue
        if cand == pkg_name or _strip_variant_suffix(cand, suffixes) == base:
            continue
        distance = _damerau_levenshtein(pkg_name, cand, limit)
        if distance > limit:
            continue
        # Nearest wins; popularity only breaks a tie.  Compared as
        # ``-cand_pop`` so a larger count sorts first with ``<``.
        if best is None or (distance, -cand_pop) < (best[0], -best[1]):
            best = (distance, cand_pop, cand)

    if best is None:
        return None
    _, cand_pop, cand = best
    tier = classify_typosquat_edit(base, _strip_variant_suffix(cand, suffixes))
    if tier == "plain" and cand_pop < plain_min:
        return None
    return cand, tier


def package_typosquat_target(pkg_name: str) -> str | None:
    """Backwards-compatible name-only wrapper around :func:`package_typosquat_match`."""
    match = package_typosquat_match(pkg_name)
    return match[0] if match else None


def check_url_novelty(
    url: str, package_id: int, record: bool = True
) -> tuple[bool, bool]:
    """Return ``(first_for_package, first_globally)`` for *url*.

    The read and the write are separate on purpose.  This function used to
    record the observation unconditionally, so two runs over the same diff
    returned different novelty because the first run had written the URL
    into the database - a deterministic tool whose answer depended on how
    many times you asked.  Persistence is now the caller's explicit choice
    (``record=True``), which is what ``--record`` sets.
    """
    nurl = normalize_url(url)
    with get_connection() as conn:
        cur = conn.cursor()

        pkg_row = cur.execute(
            """SELECT 1 FROM source_urls
               WHERE url = ? AND first_seen_package_id = ?""",
            (nurl, package_id),
        ).fetchone()
        # Seed rows carry ``first_seen_package_id = 0`` and so can never
        # match a real package id.  Without this check every URL on the first
        # review of every package read as "first seen in this package"; a URL
        # the seed already knows is not that.
        seed_row = cur.execute(
            """SELECT 1 FROM source_urls
               WHERE url = ? AND first_seen_package_id = 0""",
            (nurl,),
        ).fetchone()
        url_first_package = pkg_row is None and seed_row is None

        global_row = cur.execute(
            "SELECT id, total_uses FROM source_urls WHERE url = ?", (nurl,)
        ).fetchone()
        url_first_global = global_row is None

        if record:
            if url_first_global:
                cur.execute(
                    """INSERT INTO source_urls (url, first_seen_package_id, first_seen_globally_timestamp, total_uses)
                       VALUES (?, ?, datetime('now'), 1)""",
                    (nurl, package_id),
                )
            else:
                cur.execute(
                    "UPDATE source_urls SET total_uses = total_uses + 1, last_seen_timestamp = datetime('now') WHERE id = ?",
                    (global_row[0],),
                )
            conn.commit()

    return url_first_package, url_first_global


def check_maintainer_novelty(
    maintainer_name: str, package_id: int, record: bool = True
) -> bool:
    """Return whether *maintainer_name* is first seen for *package_id*.

    Writes only when *record* is set, for the same reason as
    :func:`check_url_novelty`.
    """
    if not maintainer_name:
        return False
    with get_connection() as conn:
        cur = conn.cursor()

        salt = _get_salt(conn)
        if salt:
            name_hash = _hash_maintainer_value(maintainer_name, salt)
            existing = cur.execute(
                """SELECT 1 FROM package_maintainers_hashed
                   WHERE name_hash = ? AND package_id = ?""",
                (name_hash, package_id),
            ).fetchone()

            if existing is None:
                # The seed's global corpus knows this maintainer even though
                # this package has no per-package record yet.  Calling that
                # "first seen for this package" charged a long-established
                # maintainer a +15 on every first review.
                seeded = cur.execute(
                    "SELECT 1 FROM maintainers_hashed WHERE name_hash = ?",
                    (name_hash,),
                ).fetchone()
                if record:
                    now = datetime.now(timezone.utc).isoformat()
                    cur.execute(
                        """INSERT INTO package_maintainers_hashed
                           (name_hash, email_hash, package_id, first_seen)
                           VALUES (?, NULL, ?, ?)""",
                        (name_hash, package_id, now),
                    )
                    conn.commit()
                return seeded is None
            return False
        else:
            # No salt yet: fall back to the legacy plaintext table so the
            # first-seen-for-this-package semantics stay intact.
            existing = cur.execute(
                """SELECT id FROM maintainers
                   WHERE name = ? AND first_seen_package_id = ?""",
                (maintainer_name, package_id),
            ).fetchone()

            if existing is None and record:
                cur.execute(
                    "INSERT INTO maintainers (name, first_seen_package_id) VALUES (?, ?)",
                    (maintainer_name, package_id),
                )
                conn.commit()
            return existing is None


#: Buckets whose first-seen URLs carry no novelty suspicion.  An ``official``
#: host is the project's own distribution host: a URL path there the corpus
#: has not seen is a version bump, not a new endpoint.  hmmer moved its
#: source from a forge to eddylab.org (its project host) and the first-seen
#: path charged the full novelty prior on a routine update.  The URL is
#: still recorded, so history accumulates; only the score is spared.
_NOVELTY_EXEMPT_BUCKETS = frozenset({"official"})


def build_novelty_context(
    added_urls: list[str],
    package_id: int,
    maintainer: str = "",
    record: bool = False,
    package_name: str = "",
    source_array=None,
    source_buckets: dict[str, str] | None = None,
) -> NoveltyContext:
    """Build a NoveltyContext by checking URL and maintainer novelty.

    ``record=False`` (the default) is read-only: the context is computed
    from the database as it stands and left unchanged, so the same diff
    against the same state always produces the same context.

    ``source_buckets`` is the caller's URL-to-bucket map; a URL whose bucket
    is in :data:`_NOVELTY_EXEMPT_BUCKETS` is recorded but never scored (see
    the constant).
    """
    ctx = NoveltyContext()

    # Read maturity before this analysis is recorded, so a package is
    # never counted as an observation of itself.  Falls back to a seeded
    # bootstrap count when there is no real history yet.
    ctx.observation_count = effective_observation_count()

    if maintainer:
        ctx.maintainer_first_seen_for_this_package = check_maintainer_novelty(
            maintainer, package_id, record=record
        )

    for url in added_urls:
        # An unresolved expansion leaves a token, not an address.  Scoring it
        # as "first seen" charged novelty for a URL the recipe never emitted
        # (and recorded a phantom row); an unresolved URL is unknown, not new.
        if any(marker in url for marker in ("$", "{", "}")):
            continue
        first_for_pkg, first_global = check_url_novelty(
            url, package_id, record=record
        )
        if (source_buckets is not None
                and source_buckets.get(url) in _NOVELTY_EXEMPT_BUCKETS):
            continue
        if first_for_pkg:
            ctx.url_first_seen_in_this_package = True
            if not ctx.url_first_seen_in_this_package_url:
                ctx.url_first_seen_in_this_package_url = url
        if first_global:
            ctx.url_first_seen_globally = True
            if not ctx.url_first_seen_globally_url:
                ctx.url_first_seen_globally_url = url

    # the exact source-array query. "Has this source-array tuple
    # appeared for this package before" becomes set membership over the
    # recipe index - exact where the per-URL estimate is statistical.
    if package_name and source_array is not None:
        from .db import array_seen_before

        entries = tuple(source_array)
        ctx.source_array_seen_before = bool(entries) and array_seen_before(
            package_name, "source", entries)

    return ctx
