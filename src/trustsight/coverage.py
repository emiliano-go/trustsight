"""Analysis coverage: what a given run was able to look at.

A score answers "what did the evidence say".  It cannot answer "was there
evidence I never saw", and the two read identically in a report unless the
second one is stated.  These things make a run partial:

* the diff was larger than the configured cap, so only its prefix was
  examined (padding a diff past the cap and appending the payload is a
  scoring bypass, and it is the reason this module exists);
* the repository file manifest was not available, so nothing outside the
  PKGBUILD was inspected;
* a ``source=`` entry is computed at build time, so the URL the build will
  actually fetch is not in the text being analysed;
* a command substitution sits at the top level of the recipe, where makepkg
  executes it while *sourcing* the file for metadata, so part of the recipe
  runs before any rule reads it and its result is not in the text either;
* the snapshot archive was refused by a read bound, so the committed file
  tree was not examined and the PKGBUILD came from the text endpoint
  instead;
* a build step resolves dependencies from a package registry, so what the
  build will fetch and run is chosen at build time by a service this
  analysis never contacts.  This is the June 2026 AUR campaign's shape: the
  upstream source was untouched and only the recipe was poisoned, so a
  reader looking at source URLs and checksums saw nothing wrong.

Every one of those is recorded as a *gap*.  A gap does not add points: it
is not evidence of wrongdoing, and inventing a score for it would corrupt
the calibration.  What it does is forbid the run from presenting as clean.
:func:`fail_closed` is where that happens, and it is the single place in
the codebase allowed to turn coverage into a verdict.
"""

import re
import threading
from dataclasses import dataclass
from collections.abc import Collection

from .diffdoc import parse_diff_lines
from .tokenizer import split_lines

# The gap identifiers.  These are part of the report schema and the
# security gates assert on them, so they are values, not prose.
DIFF_TRUNCATED = "diff_truncated"
SCAN_TRUNCATED = "scan_truncated"
LINE_TRUNCATED = "line_truncated"
TREE_NOT_ANALYZED = "tree_not_analyzed"
UPSTREAM_MANIFEST_INCOMPLETE = "upstream_manifest_incomplete"
UNRESOLVED_SOURCE = "unresolved_source"
UNRESOLVED_PARSE_TIME = "unresolved_parse_time"
SNAPSHOT_REFUSED = "snapshot_refused"
UNPINNED_BUILD_DEPS = "unpinned_build_deps"
COMPANION_TRUNCATED = "companion_truncated"
DEPS_NOT_SCANNED = "deps_not_scanned"
PARENT_BASELINE = "parent_baseline"
RULESET_DRIFTED = "ruleset_drifted"
STAGE_DEGRADED = "stage_degraded"
HISTORY_TRUNCATED = "history_truncated"
NOEXTRACT_SUPPRESSED = "noextract_suppressed"
BINARY_METADATA = "binary_metadata"
PARTIAL_HUNK = "partial_hunk"
PARTIAL_FILE_ANALYSIS = "partial_file_analysis"
ENVIRONMENT_KEYED = "environment_keyed"

GAPS = (
    DIFF_TRUNCATED,
    SCAN_TRUNCATED,
    PARTIAL_HUNK,
    PARTIAL_FILE_ANALYSIS,
    LINE_TRUNCATED,
    TREE_NOT_ANALYZED,
    UPSTREAM_MANIFEST_INCOMPLETE,
    COMPANION_TRUNCATED,
    BINARY_METADATA,
    UNRESOLVED_SOURCE,
    UNRESOLVED_PARSE_TIME,
    SNAPSHOT_REFUSED,
    UNPINNED_BUILD_DEPS,
    RULESET_DRIFTED,
    DEPS_NOT_SCANNED,
    PARENT_BASELINE,
    STAGE_DEGRADED,
    HISTORY_TRUNCATED,
    NOEXTRACT_SUPPRESSED,
    ENVIRONMENT_KEYED,
)

GAP_REASONS = {
    DIFF_TRUNCATED: (
        "the diff exceeded the size cap, so only its first bytes were examined"
    ),
    SCAN_TRUNCATED: (
        "the diff held more lines than the matching limit, so its last lines "
        "were not matched against any rule"
    ),
    PARTIAL_HUNK: (
        "a diff hunk carries fewer lines than its header declares without "
        "any truncation bound reporting it, so the change was cut mid-hunk "
        "and its tail was not examined"
    ),
    PARTIAL_FILE_ANALYSIS: (
        "an install script's diff shows only part of the file, so its hook "
        "bodies were not analysed as whole scripts"
    ),
    LINE_TRUNCATED: (
        "a line was longer than the matching limit, so its tail was not "
        "matched against any rule"
    ),
    TREE_NOT_ANALYZED: (
        "the repository file manifest was unavailable, so only the PKGBUILD "
        "was examined"
    ),
    ENVIRONMENT_KEYED: (
        "a payload path is gated on the analysis environment, so a "
        "sandbox that lacks the gate condition does not exercise it"
    ),
    UPSTREAM_MANIFEST_INCOMPLETE: (
        "a committed dependency manifest was larger than the read budget, or "
        "there were more of them than the file limit, so its dependency set "
        "was not recorded and the shared-upstream-dependency comparison "
        "skipped it"
    ),
    COMPANION_TRUNCATED: (
        "a committed file the recipe names was larger than the companion "
        "read budget, or there were more of them than the file limit, so "
        "its content was not matched against any rule"
    ),
    BINARY_METADATA: (
        "a metadata file (PKGBUILD, .SRCINFO or an install script) is binary, "
        "so git emitted no diff body and its content was not matched against "
        "any rule"
    ),
    UNRESOLVED_SOURCE: (
        "a source entry is computed at build time, so the URL that will be "
        "fetched is not in the analysed text"
    ),
    UNRESOLVED_PARSE_TIME: (
        "a command substitution runs when the recipe is parsed, so its "
        "result is not in the analysed text"
    ),
    SNAPSHOT_REFUSED: (
        "the snapshot archive exceeded a read bound and was refused, so the "
        "committed file tree was not examined"
    ),
    UNPINNED_BUILD_DEPS: (
        "a build step resolves dependencies from a package registry, so the "
        "code the build will fetch and execute is not in the analysed text "
        "and no checksum in this recipe covers it"
    ),
    DEPS_NOT_SCANNED: (
        "the AUR dependency walk stopped before the closure was exhausted, so "
        "some packages this build will pull in were never analysed"
    ),
    PARENT_BASELINE: (
        "there was no recorded analysis for this package, so only the change "
        "from the parent commit was examined, not the package's history"
    ),
    RULESET_DRIFTED: (
        "the installed rules.toml differs from the shipped rule set in a "
        "field that changes what a rule detects, so this analysis did not "
        "run the checks this version documents"
    ),
    STAGE_DEGRADED: (
        "an analysis stage could not complete on this input, so the checks it "
        "performs did not run over all of the change"
    ),
    HISTORY_TRUNCATED: (
        "the history walk stopped before yielding the requested number of "
        "results: a ceiling was reached, the run diff budget was exhausted, "
        "or the repository had fewer content-bearing commits than requested"
    ),
    NOEXTRACT_SUPPRESSED: (
        "noextract=() suppresses extraction of source archives whose "
        "contents could not be examined"
    ),
}


# ---------------------------------------------------------------------------
# Stage failures.
# ---------------------------------------------------------------------------
#
# The gaps above are all *anticipated*: a bound was hit, a value was not
# resolvable.  This one covers the other kind, where a stage meant to run
# raised and the handler returned a neutral value.  Every such handler read
# as "no finding here", which is the same thing an analysis that ran and
# found nothing reports - so an unbalanced quote in a `source=` array, or a
# blob that would not stream, removed a whole check and left the verdict
# saying UNFLAGGED with no hint that anything had been skipped.  That is the
# exact condition B2 forbids.
#
# Thread-local, and for the reason the rules memo is: `review` analyses
# packages in a pool, and a shared set would attribute one package's failure
# to whichever report happened to be assembling.
_stages = threading.local()


def begin_stage_tracking() -> None:
    """Start a fresh stage-failure record for the calling thread."""
    _stages.failed = []


def note_stage_failure(stage: str) -> None:
    """Record that *stage* could not complete.

    Called from an exception handler that is about to return a neutral
    value.  Safe to call outside an analysis: without a prior
    :func:`begin_stage_tracking` the note is dropped rather than leaking
    into the next run on this thread.
    """
    failed = getattr(_stages, "failed", None)
    if failed is None:
        return
    if stage not in failed:
        failed.append(stage)


def stage_failures() -> list[str]:
    """The stages that failed since :func:`begin_stage_tracking`."""
    return list(getattr(_stages, "failed", []) or [])

# A source assignment, or a variable whose name says it holds a URL and
# which a source array is built from.  Both halves are declared facts: the
# array name is defined by makepkg, and the variable name is what the
# recipe itself calls it.
_SOURCE_ASSIGN_RE = re.compile(
    r"^\+?\s*(?:"
    r"source(?:_[A-Za-z0-9_]+)?"
    r"|_[A-Za-z0-9_]*(?:url|uri|src|source|mirror|tarball)[A-Za-z0-9_]*"
    r")\s*(?:\+)?=",
    re.IGNORECASE,
)

# Command substitution is the form the tokenizer cannot resolve: the value
# is whatever a program printed on the build machine.  ``${var}`` is not
# included, because the tokenizer does resolve those and R-rules already
# cover the ones it cannot.
_COMMAND_SUBSTITUTION_RE = re.compile(r"\$\((?!\()|`")


#: A VCS source entry.  makepkg spells the scheme as `<vcs>+<url>`.
_VCS_SOURCE_RE = re.compile(
    r"\b(?:git|hg|svn|bzr|fossil)\+(?P<url>[^\s'\"()]+)", re.IGNORECASE
)

#: A fragment that declares which object to fetch: an immutable commit
#: (`#commit=`/`#revision=`) or a tag (`#tag=`).  Both are *declared* pins -
#: reported as P005 and P006 - so neither is an absence of one.  `#branch=`
#: and a bare `git+url` are what P008 is for.
_DECLARED_PIN_RE = re.compile(
    r"#(?:commit|revision)=(?:[0-9a-f]{7,40}|\$\{?[A-Za-z_]\w*\}?)"
    r"|#tag=(?:[^\s'\"()&]+)",
    re.IGNORECASE,
)


def unpinned_source_refs(text: str) -> list[str]:
    """VCS source entries whose content is chosen after this analysis.

    ``git+https://example/x.git#commit=<sha>`` names one immutable tree, and
    changing it changes the diff; ``#tag=v1`` names a tag, which is reported
    as P006.  ``#branch=main`` and a bare ``git+url`` declare no such pin:
    makepkg resolves them when the package is built, so what gets compiled
    and run is whatever upstream publishes at that moment.  Two builds of the
    identical recipe can execute different code and neither the recipe nor
    its diff records that.

    H033 already reports the *transition* - a commit pin replaced by a
    movable ref is an edit, and an edit is evidence.  It cannot report the
    steady state, because a package that has always tracked a branch never
    edits anything, and that is the case this gap covers.  A tag is *not*
    included: a tag is a declared pin with its own line (P006), so listing it
    here would call a pinned source unpinned - the reason text below says
    "branch or unpinned ref", and a tag is neither.

    Reported as P008, a declared-practice fact at weight 0, not as a
    coverage gap: the statement is true of every VCS package by design, and
    a gap fires 20.1% of the locked benign corpus into Inconclusive, which
    buys alert fatigue rather than information.  The reader is told what the
    recipe declares and the band is left alone.

    Returns the offending entries so the report can quote them.
    """
    found: list[str] = []
    for line in parse_diff_lines(split_lines(text)).lines:
        if line.raw.startswith(("---", "+++", "@@")):
            continue
        if line.side == "remove":
            continue
        body = line.content if line.side in ("add", "context") else line.raw
        stripped = body.strip()
        if stripped.startswith("#"):
            continue
        for match in _VCS_SOURCE_RE.finditer(body):
            entry = match.group(0)
            if _DECLARED_PIN_RE.search(entry):
                continue
            if entry not in found:
                found.append(entry[:120])
    return found


def unresolved_source_lines(diff_text: str) -> list[str]:
    """Added ``source=`` entries whose value is computed, not written.

    Returns the offending lines, stripped, so the report can quote what it
    could not resolve rather than asserting it in the abstract.

    A ``source=(`` array spans several physical lines, and the command
    substitution usually rides a continuation line, not the opener.  The
    opener starts an *open array*; every added continuation up to the
    closing ``)`` is part of the same logical assignment and is checked too.
    The logical entry, not the physical line, is the unit the attacker
    controls, the same reason backslash continuations are joined before A5
    measures a line.
    """
    from .line_lex import lex_lines

    found: list[str] = []
    in_source_array = False
    for line in parse_diff_lines(split_lines(diff_text)).lines:
        if line.raw.startswith("+++") or line.raw.startswith("---") or line.raw.startswith("@@"):
            continue
        # A source= assignment is a PKGBUILD declaration; a companion's
        # literal text is not a source the build fetches.
        if line.file and line.file.rsplit("/", 1)[-1] != "PKGBUILD":
            continue
        # A removal cannot introduce an unresolved source; context ("  ")
        # lines inside an added array still belong to the logical entry.
        if line.side == "remove":
            continue
        body = line.content if line.side in ("add", "context") else line.raw
        stripped = body.lstrip()
        code = lex_lines([body], fragment=True)[0].code

        if in_source_array:
            # A comment or single-quoted literal carries no substitution;
            # the lexer has already blanked both.
            if not stripped.startswith("#") and _COMMAND_SUBSTITUTION_RE.search(code):
                found.append(body.strip()[:200])
            if ")" in body:
                in_source_array = False
            continue

        if stripped.startswith("#") or not _SOURCE_ASSIGN_RE.match(body):
            continue
        # The opener line itself, then decide whether the array stays open.
        if _COMMAND_SUBSTITUTION_RE.search(code):
            found.append(body.strip()[:200])
        # Open only when it is an array whose ``)`` has not arrived yet.
        if "(" in body and ")" not in body:
            in_source_array = True
    return found


def parse_time_substitution_lines(
    diff_text: str, current_text: str | None = None
) -> list[str]:
    """Added PKGBUILD lines whose command substitution runs at parse time.

    makepkg *sources* the PKGBUILD to extract metadata, and so does every
    AUR helper's ``--printsrcinfo`` refresh: a ``$(...)`` or backtick
    substitution outside every function body executes on the machine doing
    the reading, before any build step and before any rule here has seen
    its output.  The recipe is then not statically analyzable as text, so
    the line is recorded as a gap rather than matched against rules.

    Only the PKGBUILD is sourced for metadata.  A companion scriptlet's
    top-level ``$(...)`` runs when pacman installs or removes the package,
    not before the analysis, so it is not this gap's.  The body is lexed
    first, because a backtick in a comment or inside single quotes is text,
    not a substitution.

    Lines inside a function body run at build time and are already the
    rule engine's territory; lines a ``source=`` assignment owns are the
    ``unresolved_source`` gap's.  Both are excluded here so each gap
    reports the lines only it can explain.  *current_text* is the full
    post-state PKGBUILD when the caller has it: a hunk can start inside a
    function, so within-hunk depth alone would call a body line top-level.

    A continuation of a top-level array assignment (``_pinned=(`` ...
    ``"$(get_rev)"``) is parse time too: the whole assignment is evaluated
    when the file is sourced.
    """
    from .rules import (
        _FUNCTION_CLOSE_RE,
        _FUNCTION_OPEN_RE,
        _classify_line_context,
    )
    from .line_lex import lex_lines

    found: list[str] = []
    depth = 0
    in_source_array = False
    post_contexts = (
        _classify_line_context(split_lines(current_text))
        if current_text else {}
    )
    for line in parse_diff_lines(split_lines(diff_text)).lines:
        if line.raw.startswith("+++") or line.raw.startswith("---") or line.raw.startswith("@@"):
            continue
        # A source= assignment is a PKGBUILD declaration.  Reading a
        # companion scriptlet here turned pacman-time colour setup into a
        # parse-time gap on every google-chrome review.
        if line.file and line.file.rsplit("/", 1)[-1] != "PKGBUILD":
            continue
        # Removals belong to the old file; context and added lines make up
        # the new one, so both move the function-depth and array state.
        if line.side == "remove":
            continue
        body = line.content if line.side in ("add", "context") else line.raw
        stripped = body.lstrip()

        in_function = False
        if line.side == "add" and post_contexts and line.new_lineno is not None:
            in_function = (
                post_contexts.get(line.new_lineno - 1) == "function_body"
            )
        if in_source_array:
            if ")" in body:
                in_source_array = False
            continue
        if _SOURCE_ASSIGN_RE.match(body) and "(" in body and ")" not in body:
            # An added source array whose command substitution rides a
            # continuation line: unresolved_source_lines reports it.
            if not stripped.startswith("#"):
                in_source_array = True
            continue

        opens = bool(_FUNCTION_OPEN_RE.search(stripped))
        code = lex_lines([body], fragment=True)[0].code
        if (
            line.side == "add"
            and not in_function
            and depth == 0
            and not opens
            and not stripped.startswith("#")
            and not _SOURCE_ASSIGN_RE.match(body)
            and _COMMAND_SUBSTITUTION_RE.search(code)
        ):
            found.append(body.strip()[:200])

        if opens:
            depth += 1
            # Opened and closed on one line: the counter must not stay up.
            if stripped.rstrip().endswith("}"):
                depth -= 1
        elif _FUNCTION_CLOSE_RE.search(stripped):
            depth = max(0, depth - 1)
    return found


def oversized_lines(lines: list[str]) -> int:
    """How many of *lines* the rule engine will only match a prefix of.

    The clamp in :mod:`trustsight.rules` bounds matching cost, which is
    necessary, but a bound that silently drops the tail of a line is a
    skip: a payload placed past the limit is neither matched nor
    mentioned.  Counting them here turns the bound into a declared gap.
    """
    from .rules import MAX_RULE_LINE_BYTES

    return sum(1 for line in lines if len(line) > MAX_RULE_LINE_BYTES)


@dataclass(frozen=True)
class CoverageSignals:
    """The facts that make one analysis partial.

    A plain keyword bag was the previous interface.  Nothing enforced that a
    new signal was forwarded by every producer, and two first-seen paths had
    already stopped supplying four of them.  Making the signal set a type
    means omission is a visible construction, and the completeness test in
    ``tests/test_coverage_gap_machinery.py`` fails if ``gaps_from`` stops
    reading a field.
    """
    diff_truncated: bool = False
    scan_truncated: bool = False
    tree_analyzed: bool = False
    companion_truncated: bool = False
    binary_metadata: bool = False
    unresolved_sources: list[str] | None = None
    long_lines: int = 0
    parse_time_substitutions: list[str] | None = None
    snapshot_refused: bool = False
    unpinned_build_deps: bool = False
    deps_not_scanned: bool = False
    parent_baseline: bool = False
    ruleset_drifted: bool = False
    degraded_stages: list[str] | None = None
    unresolved_assignments: bool = False
    noextract_present: bool = False
    partial_hunks: int = 0
    partial_files: list[str] | None = None
    upstream_manifest_incomplete: bool = False
    environment_keyed: bool = False


def gaps_from(signals: "CoverageSignals") -> list[str]:
    """Assemble the gap list for one analysis, in a stable order."""
    gaps: list[str] = []
    if signals.diff_truncated:
        gaps.append(DIFF_TRUNCATED)
    # Distinct from DIFF_TRUNCATED rather than folded into it: both mean
    # content was dropped, but they point at different dials. A reader who
    # saw only "the diff was truncated" would raise `diff.max_diff_bytes`
    # and find it changed nothing, because the line count was the bound.
    if signals.scan_truncated:
        gaps.append(SCAN_TRUNCATED)
    # A hunk carrying fewer lines than its header declares was cut
    # mid-stream.  The byte and line caps set their own gaps above, so
    # this fires only when the cut reported nothing: a fixture sliced by
    # hand, a stored blob that was capped upstream, a generator that
    # stopped early.  Every array reader downstream then treated a
    # fragment as a whole array with no notice.
    if signals.partial_hunks and not (signals.diff_truncated or signals.scan_truncated):
        gaps.append(PARTIAL_HUNK)
    # an install script shown only in part is not read as a whole
    # script; the hook rules stand down and the gap names the boundary.
    if signals.partial_files:
        gaps.append(PARTIAL_FILE_ANALYSIS)
    if signals.long_lines:
        gaps.append(LINE_TRUNCATED)
    if not signals.tree_analyzed:
        gaps.append(TREE_NOT_ANALYZED)
    # Separate from TREE_NOT_ANALYZED: that gap says no manifest was
    # available at all, this one says a file the recipe *executes* was read
    # only in part, which points at a different dial (MAX_COMPANION_BYTES).
    if signals.companion_truncated:
        gaps.append(COMPANION_TRUNCATED)
    # A binary metadata file is a *different* skip from a truncated
    # companion: the companion was read in part, this was not read at all,
    # and the file is the one that decides what the build runs.
    if signals.binary_metadata:
        gaps.append(BINARY_METADATA)
    if signals.unresolved_sources:
        gaps.append(UNRESOLVED_SOURCE)
    if signals.parse_time_substitutions:
        gaps.append(UNRESOLVED_PARSE_TIME)
    # Reported alongside TREE_NOT_ANALYZED rather than instead of it: that
    # gap says the tree was not examined, and this one says a bound is why.
    # A14 requires a bound that drops content to be visible *as a bound*,
    # and "the manifest was unavailable" would read as an absent snapshot.
    if signals.snapshot_refused:
        gaps.append(SNAPSHOT_REFUSED)
    # A manifest the corpus could not read whole means the dependency set
    # used for G004's comparison is absent, not empty: the package keeps
    # its prior snapshot and the omission is visible rather than reading
    # as "this package gained nothing".
    if signals.upstream_manifest_incomplete:
        gaps.append(UPSTREAM_MANIFEST_INCOMPLETE)
    if signals.environment_keyed:
        gaps.append(ENVIRONMENT_KEYED)
    if signals.unpinned_build_deps:
        gaps.append(UNPINNED_BUILD_DEPS)
    # Only a walk cut short by a ceiling, or one that could not analyse a
    # dependency, is a gap.  Asking for depth 1 and getting depth 1 is a
    # complete answer to the question the operator asked, even though a
    # level 2 exists.
    if signals.deps_not_scanned:
        gaps.append(DEPS_NOT_SCANNED)
    # No prior observation is not "nothing suspicious": the tool compared
    # the parent commit, so the package's earlier history is outside what
    # this run can claim.  The gap keeps a first review from reading as a
    # whole-history verdict.
    if signals.parent_baseline:
        gaps.append(PARENT_BASELINE)
    # `rules.toml` is written once, at install time, and never rewritten.
    # A user who never hand-edits rules therefore runs whatever the
    # defaults were on the day the tool first ran - and `sync-rules`
    # *reports* the divergence but refuses to adopt shipped patterns,
    # because it cannot tell a stale rule from a customised one except
    # through a hand-maintained list of superseded patterns.
    #
    # That is a defensible refusal: overwriting a user's edits would be
    # worse. What is not defensible is doing it silently. A run against a
    # drifted ruleset is a run whose detection surface is not the one this
    # version documents, and B2 says an analysis that could not do what it
    # claims must say so rather than report a clean verdict.
    if signals.ruleset_drifted:
        gaps.append(RULESET_DRIFTED)
    # Last, because it is the least specific: when a named gap already
    # explains the same shortfall the reader wants that one first.  Unresolved
    # assignments use this existing boundary rather than reporting Low beside
    # W008 and a structured refusal list.
    if signals.degraded_stages or signals.unresolved_assignments:
        gaps.append(STAGE_DEGRADED)
    # noextract=() suppresses extraction of specific source archives.
    # When present, the contents of those archives are not available to
    # the analysis, so any rule that would examine them cannot fire.
    if signals.noextract_present:
        gaps.append(NOEXTRACT_SUPPRESSED)
    return gaps

def resolution_coverage(resolved, unresolved, triggered_rules,
                        rules) -> dict:
    """How much of the diff the tokenizer could read.

    ``resolved_target_rules`` names the R-rules whose accuracy is coupled
    to resolution; ``resolved_target_rules_fired`` is the subset that
    actually matched.  A shrinking fire rate beside a non-zero unresolved
    count is the tokenizer's boundary showing through, not silence.
    """
    resolved_ids = {
        str(rule.get("id")) for rule in rules or ()
        if rule.get("match_target") == "resolved"
    }
    fired = {
        str(entry.get("rule_id")) for entry in triggered_rules or ()
        if str(entry.get("rule_id")) in resolved_ids
    }
    return {
        "resolved_lines": len(resolved or ()),
        "unresolved_lines": len(unresolved or ()),
        "resolved_target_rules": sorted(resolved_ids),
        "resolved_target_rules_fired": sorted(fired),
    }


def _function_local_rows(rows, recipe) -> list[dict]:
    """Rows naming a ``local``/``declare`` assignment inside a function body.

    Function locals are ordinary build machinery (``local kernver="$(make
    kernelrelease)"``): they stay in ``recipe.unresolved`` - a rule must
    still treat the name as "not seen" - but they are not a coverage
    boundary the reader can act on, so the report surface drops them.
    """
    function_lines = {
        raw.strip()
        for body in recipe.functions.values()
        for raw in split_lines(body)
    }
    return [
        row for row in rows
        if not (
            row["line"].startswith(("local ", "declare "))
            and row["line"] in function_lines
        )
    ]


def unresolved_assignment_rows(
    text: str, file: str = "", origins=None, extra_lines=None
) -> list[dict]:
    """The structured unresolved list of *text*, for the report.

    Names every assignment the tokenizer refused, with its raw line
    (capped) and its file.  *extra_lines* adds refusals the coverage layer
    knows independently of the tokenizer (a ``source=`` computed at build
    time is kept as a literal line by the tokenizer but is still a value
    the analysis never sees); duplicates are dropped.  Additive: the value
    is still "not seen" to every rule, and this only names the boundary.
    ``local``/``declare`` assignments inside function bodies are excluded:
    build-local machinery, not a boundary the reader can act on.
    """
    from .recipedoc import _ASSIGNMENT_SHAPE_RE, parse_recipe

    rows = []
    recipe = None
    if text:
        recipe = parse_recipe(text, file=file, origins=origins)
        rows = [a.to_dict() for a in recipe.unresolved_assignments]
        rows = _function_local_rows(rows, recipe)
    seen = {row["line"] for row in rows}
    for line in extra_lines or ():
        key = str(line).strip()[:200]
        if not key or key in seen:
            continue
        seen.add(key)
        match = _ASSIGNMENT_SHAPE_RE.match(key)
        rows.append({
            "name": match.group(1) if match else "",
            "line": key,
            "file": file,
        })
    return rows


def cut_hunk_details(cut_hunks) -> list[str]:
    """Human strings for :meth:`DiffDoc.cut_hunks` rows, for gap details.

    The ``partial_hunk`` gap quotes the first of these so the reader sees
    which file and hunk were cut and by how many declared lines, instead
    of only that *some* hunk was.
    """
    return [
        f"{path} @@ {start}: header declares {expected} new line(s), "
        f"{actual} parsed"
        for path, start, expected, actual in cut_hunks
    ]


def describe(gaps: list[str], carried: Collection[str] = (),
             details: dict[str, list[str]] | None = None) -> str:
    """One sentence naming every gap, for the verdict text.

    A gap in *carried* had the same root cause in the previous recorded
    analysis (#19): it is still a gap and still fails closed, but the
    sentence says so instead of reading as a shortfall this diff
    introduced.

    *details* maps a gap id to the offending lines, where the analysis
    knows them (an unresolved source assignment is the one case today):
    the first is quoted so the reviewer is pointed at the exact line
    rather than a category.
    """
    if not gaps:
        return ""
    reasons = []
    for gap in gaps:
        if gap not in GAP_REASONS:
            continue
        reason = GAP_REASONS[gap]
        if details:
            offenders = details.get(gap) or []
            if offenders:
                reason += f" (first: {offenders[0].strip()[:80]})"
        if gap in carried:
            reason += " (unchanged since the previous review)"
        reasons.append(reason)
    if not reasons:
        return ""
    if len(reasons) == 1:
        body = reasons[0]
    else:
        body = ", and ".join([", ".join(reasons[:-1]), reasons[-1]])
    return (
        f"This analysis was incomplete: {body}. "
        "The result describes what was examined, not the whole change."
    )


INCOMPLETE_SUFFIX = " (incomplete analysis)"

# How each gap reads when it is the *cause* of an Inconclusive verdict.
# A gap means "I could not watch that", and what was not watched may be
# where the payload is, so the wording is urgency, not description: it
# must read as more urgent than the cold-start case in inconclusive_label.
GAP_INCONCLUSIVE_REASONS = {
    DIFF_TRUNCATED: "diff truncated: payload may be hidden",
    SCAN_TRUNCATED: "scan truncated: tail of diff not matched by any rule",
    PARTIAL_HUNK: "diff cut mid-hunk without a declared bound: payload may be hidden",
    PARTIAL_FILE_ANALYSIS: (
        "an install script was only partly shown: its hooks were not read "
        "as whole scripts"
    ),
    LINE_TRUNCATED: "line truncated: payload may be hidden",
    ENVIRONMENT_KEYED: (
        "environment-keyed payload path: the sandbox does not exercise "
        "the gated branch, payload may be hidden"
    ),
    TREE_NOT_ANALYZED: "repository files not examined: payload may be hidden",
    COMPANION_TRUNCATED: (
        "a committed file the recipe runs was not read in full: payload may "
        "be hidden"
    ),
    BINARY_METADATA: (
        "a metadata file is binary: its content was never read"
    ),
    UNRESOLVED_SOURCE: (
        "source computed at build time: fetch destination unknown"
    ),
    UNRESOLVED_PARSE_TIME: (
        "code runs at parse time: recipe not statically analyzable"
    ),
    SNAPSHOT_REFUSED: (
        "snapshot refused by a read bound: file tree not examined"
    ),
    UNPINNED_BUILD_DEPS: (
        "build fetches unpinned dependencies: what will execute is unknown"
    ),
    DEPS_NOT_SCANNED: (
        "dependency walk cut short: part of the closure was never analysed"
    ),
    PARENT_BASELINE: (
        "no recorded baseline: only the parent commit was compared"
    ),
    RULESET_DRIFTED: (
        "installed rules differ from shipped: checks did not run as documented"
    ),
    UPSTREAM_MANIFEST_INCOMPLETE: (
        "upstream manifest incomplete: shared-dependency additions not compared"
    ),
    STAGE_DEGRADED: (
        "an analysis stage failed on this input: its checks did not run"
    ),
    HISTORY_TRUNCATED: (
        "history walk stopped early: not all requested diffs were examined"
    ),
    NOEXTRACT_SUPPRESSED: (
        "noextract=() suppresses extraction: source archive contents not examined"
    ),
}


def inconclusive_label(gaps: list[str], cold_start_needed: int | None = None) -> str:
    """The Inconclusive band with its *cause* named, for human render.

    A bare "Inconclusive" flattens two very different situations into one
    string: a coverage gap ("I could not watch that", and that may be
    where the payload is) and a cold database ("I have not watched this
    for long enough yet", the routine reality of a new package).  What
    the flattening buys is alert fatigue, so the label says which one it
    is, and the gap case is worded as the more urgent of the two.

    When both causes are present the gap wording wins, and the cold-start
    count is omitted rather than stacked behind it: trailing a routine
    note after "payload may be hidden" would dilute exactly the signal
    this label exists to sharpen.

    A gap name this build does not know - one written by a newer version
    and read back from an old report - still surfaces, under a generic
    wording, rather than vanishing.
    """
    if gaps:
        reasons = [
            GAP_INCONCLUSIVE_REASONS.get(gap, f"{gap}: analysis incomplete")
            for gap in gaps
        ]
        return f"Inconclusive ({'; '.join(reasons)})"
    if cold_start_needed is not None:
        return f"Inconclusive (cold start: {cold_start_needed} more analyses needed)"
    return "Inconclusive"


def qualified_band(level: str, gaps: list[str]) -> str:
    """The band as it must be *displayed* when coverage is incomplete.

    :func:`fail_closed` protects the clean and merely-elevated bands, but
    it deliberately lets a HIGH or worse keep its band, and that leaves a
    seam: pad the diff past the cap, put the payload after the cut, and
    include one cheap deliberate HIGH in the visible prefix.  The result
    reads "High", which is a confident-looking verdict, and the reviewer's
    attention lands on the decoy rather than on the fact that most of the
    change was never read.

    So the gap travels with the band wherever the band is shown.  A
    reviewer never sees a bare "High" for a run that examined part of a
    diff.  The machine-readable ``risk`` field stays a bare band, with
    ``coverage_gaps`` beside it: consumers get two fields, humans get one
    string that cannot be read without the caveat.
    """
    if not gaps or not level:
        return level
    if level == "Inconclusive":
        return level
    return level + INCOMPLETE_SUFFIX


def fail_closed(level: str, gaps: list[str], breakdown) -> str:
    """Downgrade *level* to ``Inconclusive`` when coverage is incomplete.

    A run that did not see the whole change is not entitled to say the
    change is clean.  It is still entitled to say the change is dangerous:
    a HIGH or worse finding stands on its own evidence, and hiding it
    behind "inconclusive" would lose the signal that matters most.  So the
    downgrade applies to the clean and merely-elevated bands only.
    """
    if not gaps:
        return level
    if level not in ("Low", "Medium"):
        return level
    for entry in breakdown or ():
        if entry.severity in ("HIGH", "CRITICAL", "FATAL"):
            return level
    return "Inconclusive"
