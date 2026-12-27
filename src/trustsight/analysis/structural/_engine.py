"""Extracted from structural.py: _engine."""

import re
from dataclasses import dataclass, field
from ...coverage import note_stage_failure
from ...differ import (
    _touched_checksum_arrays,
    checksum_array_parity_in_text,
    is_skip_justified,
    map_diff_lines,
    source_array_has_command_substitution,
)
from ..base import _url_domain
from ..version import any_version_scalar_moved
from ..crossfire import _crossfire_findings
from ..sabotage import _sabotage_findings
from ..build import (
    _build_findings,
    _build_flag_findings,
    _function_shadow_findings,
    _reconstruction_findings,
)
from ..delivery._buildtree import normalise_tree_manifest
from ..delivery import (
    _delivery_findings,
    install_hook_is_first_submission,
    install_hook_notice_only,
    install_hook_transition,
    pinning_lost,
    source_name_host_swaps,
)
from ..dependencies import _dependency_findings
from ..ioc import _ioc_findings
from ..network import (
    _dlagents_override_findings,
    _moved_git_ref_findings,
)
from ..persistence import (
    _persistence_findings,
)
from ..version import _epoch_findings
from ...differ._common import pre_image_from_post
from ...findings import stamp
from ...recipedoc import recipe_states
from ...rules import find_line_in_diff
from ...diffdoc import parse_diff_lines
from ...tokenizer import split_lines
from ._checksums import _family_values, _is_checksum_array, _package_fetch_client, addendum4_findings, array_order_changes, isolated_checksum_insertion, per_arch_checksums_cover_sources
from ._common import _BINARY_ARTIFACT_RE, _TRUSTED_BUCKETS
from ._hooks import install_script_findings
from ._hygiene import _build_hygiene_findings, _splicing_findings, capability_in_diff, diff_structure_findings
from ._missing_self import missing_self_findings, srcinfo_version_findings
from ._provenance import _PREBUILT_SUFFIX, _declared_upstream_url, _fork_source_divergence, _head_upstream_host, _head_upstream_text, _prebuilt_host_divergence, _registered_domain, _source_divergence_allow, _upstream_domain_typosquat
from ._signing import _signing_key_findings, _unread_carrier_findings

__all__ = ['_structural_findings']

#: An arch-scoped checksum array name, ``sha256sums_x86_64`` or ``md5sums_i686``.
#: ``_touched_checksum_arrays`` tracks only the generic names, so this is how
#: the C004 refactor check sees an arch split.  ``_ARCH_SCOPED_ADDED_SUMS``
#: finds one on an added diff line without walking the diff line by line.
_ARCH_SCOPED_SUMS = re.compile(
    r"(?:md5|sha1|sha224|sha256|sha384|sha512|b2)sums?_[A-Za-z0-9_]+",
    re.IGNORECASE,
)
_ARCH_SCOPED_ADDED_SUMS = re.compile(
    r"^\+.*(?:md5|sha1|sha224|sha256|sha384|sha512|b2)sums?_[A-Za-z0-9_]+",
    re.IGNORECASE | re.MULTILINE,
)

def _upstream_hash_key(current_text: str) -> str:
    """The corroboration key: source URL, version, checksum.

    A signed ``upstream_hash`` baseline names exactly this triple, so the key
    is only usable when the recipe has one source and one checksum for it.
    A multi-source recipe, a ``SKIP`` checksum or an unparsable recipe yields
    no key and therefore no corroboration.
    """
    if not current_text:
        return ""
    from ...recipedoc import parse_recipe

    try:
        recipe = parse_recipe(current_text)
    except Exception:  # noqa: BLE001 - an unparsable recipe cannot corroborate
        return ""
    sources = recipe.arrays.get("source", ())
    sums = recipe.arrays.get("sha256sums", ())
    version = recipe.scalars.get("pkgver", "")
    if len(sources) != 1 or len(sums) != 1 or not version:
        return ""
    url = str(sources[0]).strip().split("::", 1)[-1].strip().strip("'").strip('"')
    checksum = str(sums[0]).strip().strip("'").strip('"').lower()
    if not url or checksum in ("", "skip"):
        return ""
    return f"{url}|{version}|{checksum}"


def _upstream_hash_keys(current_text: str) -> list[tuple[str, str]]:
    """``(key, sha256)`` for each source/checksum slot the recipe declares.

    A repacked package commonly carries several sources or per-arch arrays;
    the single-source key cannot corroborate any of them.  Each slot is its
    own ``url|version|sha256`` triple, the same shape the signed baseline
    records.
    """
    if not current_text:
        return []
    from ...recipedoc import parse_recipe

    try:
        recipe = parse_recipe(current_text)
    except Exception:  # noqa: BLE001 - an unparsable recipe cannot corroborate
        return []
    version = recipe.scalars.get("pkgver", "")
    if not version:
        return []
    out: list[tuple[str, str]] = []
    for name, sums in recipe.arrays.items():
        base, _, suffix = name.partition("_")
        if base != "sha256sums":
            continue
        sources = recipe.arrays.get(
            "source" + (f"_{suffix}" if suffix else ""),
            recipe.arrays.get("source", ()),
        )
        for index, raw_sum in enumerate(sums):
            if index >= len(sources):
                break
            checksum = str(raw_sum).strip().strip("'\"").lower()
            url = str(sources[index]).strip().split("::", 1)[-1].strip()
            url = url.strip("'\"").strip()
            if not url or not checksum or checksum in ("skip", "none"):
                continue
            out.append((f"{url}|{version}|{checksum}", checksum))
    return out


def _upstream_hash_corroborated(current_text: str, verified=None,
                                changed_checksums=None) -> bool:
    """True when the signed baseline *or* a live verified read names the triple.

    ``verified`` is the set of ``url|version|sha256`` triples the opt-in
    upstream lane actually fetched and checksum-verified this cycle.  It is
    evidence of the same fact the signed baseline records, so it downgrades
    C001 to report-only exactly the same way; an empty set changes nothing.
    """
    keys = _upstream_hash_keys(current_text)
    if not keys:
        return False
    verified_lower = {str(v).lower() for v in (verified or ())}

    def _match(key: str) -> bool:
        if key.lower() in verified_lower:
            return True
        try:
            from ...ioc_baseline import match_upstream_hash

            return bool(match_upstream_hash(key))
        except Exception:  # noqa: BLE001 - a broken store never raises a finding
            return False

    if changed_checksums is not None:
        changed = {
            str(value).strip().strip("'\"").lower()
            for value in changed_checksums
        }
        selected = [(key, checksum) for key, checksum in keys
                    if checksum in changed]
        if not selected:
            return False
        return all(_match(key) for key, _checksum in selected)
    return all(_match(key) for key, _checksum in keys)



def _backup_array_finding(scope_pre, scope_post, add) -> None:
    """C029: a backup=() array gained an entry."""
    if scope_pre is None or scope_post is None:
        return
    from ...recipedoc import array_diff

    delta = array_diff(
        scope_pre.arrays.get("backup", ()),
        scope_post.arrays.get("backup", ()),
    )
    if delta.gained:
        add("C029", "Backup Array Gains Entries", "INFO", "persistence",
            "backup=() gained " + ", ".join(delta.gained),
            array="backup", gained=", ".join(delta.gained))


def _package_fetch_finding(scope_post, add) -> None:
    """C015: package() fetches a source instead of prepare/build doing it."""
    if scope_post is None:
        return
    client = _package_fetch_client(scope_post.functions.get("package", ""))
    if client:
        add("C015", "Fetch In package()", "HIGH", "network",
            f"package() fetches with '{client}'; sources must be "
            "fetched in prepare/build where checksums apply",
            span=scope_post.function_spans.get("package"),
            client=client[:40])


def _scope_findings(scope_doc, diff_text, current_text, add) -> list[dict]:
    """C014/C016/C017 and L1 structure findings from the scope parse."""
    from ..edges import _dead_hook_files, _declared_install_basename

    if scope_doc is None:
        return []
    declared = _declared_install_basename(diff_text, current_text)
    dead = _dead_hook_files(
        {i: f.path for i, f in enumerate(scope_doc.files)}, declared)
    findings = install_script_findings(scope_doc, dead_hooks=dead)
    diff_structure_findings(scope_doc, add)
    return findings


@dataclass(frozen=True)
class ScanRequest:
    """The inputs of one structural scan, so the call site is typed."""

    diff_text: str
    source_changes: object
    source_buckets: dict[str, str] = field(default_factory=dict)
    maintainer_changed: bool = False
    package_name: str = ""
    config: dict | None = None
    current_text: str | None = None
    tree_manifest: list | None = None
    whole_recipe: bool = False
    previous_diff: str = ""
    previous_commit: str = ""
    current_commit: str = ""
    delta: object = None
    verified_upstream_hashes: frozenset[str] = frozenset()


def _structural_findings(
    diff_text: str,
    source_changes,
    source_buckets: dict[str, str] | None = None,
    maintainer_changed: bool = False,
    package_name: str = "",
    config: dict | None = None,
    current_text: str | None = None,
    tree_manifest: list[tuple[str, bytes]] | None = None,
    whole_recipe: bool = False,
    previous_diff: str = "",
    previous_commit: str = "",
    current_commit: str = "",
    delta=None,
    verified_upstream_hashes=frozenset(),
) -> list[dict]:
    return _structural_findings_from_request(ScanRequest(
        diff_text=diff_text,
        source_changes=source_changes,
        source_buckets=source_buckets or {},
        maintainer_changed=maintainer_changed,
        package_name=package_name,
        config=config,
        current_text=current_text,
        tree_manifest=tree_manifest,
        whole_recipe=whole_recipe,
        previous_diff=previous_diff,
        previous_commit=previous_commit,
        current_commit=current_commit,
        delta=delta,
        verified_upstream_hashes=frozenset(verified_upstream_hashes),
    ))


def _structural_findings_from_request(request: ScanRequest) -> list[dict]:
    diff_text = request.diff_text
    source_changes = request.source_changes
    source_buckets = request.source_buckets
    maintainer_changed = request.maintainer_changed
    package_name = request.package_name
    config = request.config
    current_text = request.current_text
    tree_manifest = request.tree_manifest
    whole_recipe = request.whole_recipe
    previous_diff = request.previous_diff
    previous_commit = request.previous_commit
    current_commit = request.current_commit
    delta = request.delta
    verified_upstream_hashes = request.verified_upstream_hashes
    source_buckets = source_buckets or {}
    tree_manifest = normalise_tree_manifest(tree_manifest)
    if current_text:
        # Typed metadata sees what the shell will see: scalar and array
        # references resolved once, line count unchanged.
        from ...tokenizer import resolve_added_lines
        lines = current_text.split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        synthetic = (
            "--- a/PKGBUILD\n+++ b/PKGBUILD\n"
            f"@@ -1,{len(lines)} +1,{len(lines)} @@\n"
            + "".join("+" + line + "\n" for line in lines)
        )
        resolved = resolve_added_lines(synthetic)
        current_text = "\n".join(
            line[1:] if line.startswith("+") else line
            for line in resolved[3:])
    findings: list[dict] = []
    # Every code-emitted finding names its location as a 1-based index into
    # the diff stream (`find_line_in_diff`, `_epoch_findings`, the IOC
    # `_line_of`).  That is not a line of the file: a hunk header and every
    # preceding file move the number, so `PKGBUILD line 126` pointed at a
    # comment and a full-recipe finding could cite line 148 of a 115-line
    # file.  The typed parse already knows the true location; project it
    # once here rather than trust each producer to carry it.
    line_map = map_diff_lines(diff_text)
    # the resolved pipeline facts, computed once and
    # shared by the edge-engine predicates dispatched below.
    from ..edges import build_context

    ctx = build_context(diff_text, config or {}, current_text=current_text,
                        tree_manifest=tree_manifest, whole_recipe=whole_recipe)
    # /: the change-as-data object, built once and
    # shared by the dependency, epoch and checksum rules below.
    if delta is None:
        from ...changes import change_delta

        delta = change_delta(diff_text, package_name,
                                     current_text=current_text)
    # Distinct name: the local ``delta`` is reused below for per-array
    # ``ArrayDelta`` values, and the shared change object must survive that.
    cdelta = delta

    def add(rule_id: str, name: str, severity: str, category: str, match: str, file: str = "PKGBUILD", line: int | None = None, span=None, **extra) -> None:
        if span is not None:
            # A typed-core span is already a real file line: the recipe
            # knows where the value was read.
            file = span.file or file
            line = span.line or None
        elif line is not None:
            mapped = line_map.get(line - 1)
            if mapped is not None:
                file, line = mapped
            else:
                # An index the parse does not map is a header or a line
                # that does not exist in the new file; a wrong location is
                # worse than none (B8).
                line = None
        finding = {
            "rule_id": rule_id, "name": name, "severity": severity,
            "category": category, "match": match,
            "file": file, "line": line,
        }
        # A rule may pin its own score weight (U009 is a feed-only
        # annotation at LOW severity and weight 0).  The scorer reads
        # ``weight_override`` off the finding, so it is promoted out of
        # ``params`` rather than buried there.
        weight_override = extra.pop("weight_override", None) if extra else None
        #: Per-finding evasion-technique tags for the harness shape archive.
        #: Additive instrumentation: never rendered, scored or suppressed.
        techniques = extra.pop("techniques", None) if extra else None
        technique_tags = extra.pop("technique_tags", None) if extra else None
        if weight_override is not None:
            finding["weight_override"] = weight_override
        if technique_tags is not None:
            # X007 carries a display string under ``techniques`` and its
            # per-rule tag list separately; keep the string in params.
            finding["techniques"] = list(technique_tags)
            if techniques is not None:
                extra["techniques"] = techniques
        elif techniques is not None:
            finding["techniques"] = list(techniques)
        if extra:
            finding["params"] = extra
        findings.append(stamp(finding))

    cs_behavior = source_changes.checksum_behavior
    added = source_changes.added_urls
    removed = source_changes.removed_urls
    # Declared documentation sources (LICENSE/README/COPYING) are fetched but
    # are not the build input a provenance rule judges.  They are also absent
    # from the bucket map by design, so reading one as "unknown" made C011
    # report a `-bin` package's LICENSE as a non-upstream prebuilt host
    # (snishaper-bin, 2026-10-31).
    declared = set(getattr(source_changes, "declared_urls", ()) or ())
    provenance_added = [url for url in added if url not in declared]
    # The integrity rules' one definition of "the version moved": pkgver,
    # pkgrel or epoch by resolved value.  A pkgrel rebuild with a changed
    # checksum is C002, not the HIGH C001 that claims the version stood still.
    version_moved = any_version_scalar_moved(diff_text, current_text)

    # H003 is about sources that arrive with *no* checksum backing at all.
    # Removing one hash still leaves the array in place, so it is not this
    # rule's business; a whole array removed, or emptied, or set to SKIP,
    # does leave the source unbacked.  Consolidated into the URL engine.
    from ..url_engine import URLContext, run_url_instances

    urlctx = URLContext(diff_text, config or {}, source_changes=source_changes)
    run_url_instances(urlctx, add, only=frozenset({"H003"}))

    if cs_behavior == "changed_from_sha256_to_skip":
        skip_reason = is_skip_justified(diff_text, current_text)
        suffix = f" ({skip_reason})" if skip_reason else ""
        add("H001", "Checksum Disabled", "INFO" if skip_reason else "HIGH", "integrity",
            f"sha256sums=SKIP ({skip_reason})" if skip_reason else "sha256sums=SKIP",
            line=find_line_in_diff(diff_text, r"SKIP|NONE"),
            skip_suffix=suffix)
    elif cs_behavior == "checksum_array_emptied":
        # The generic arrays can be empty because the recipe is built per
        # architecture: makepkg pairs `source_<arch>` with `sha256sums_<arch>`
        # and never reads the generic pair.  Read the scoped arrays first;
        # only a recipe with no arch backing is an emptied checksum list.
        per_arch = False
        if current_text:
            from ...recipedoc import parse_recipe
            per_arch = per_arch_checksums_cover_sources(
                parse_recipe(current_text).arrays)
        if not per_arch:
            add("H002", "Checksum Emptied", "HIGH", "integrity", cs_behavior,
                line=find_line_in_diff(diff_text, r"sha256sums\s*=\s*\(\s*\)"))

    # H091 - makepkg pairs `source=()` with each `*sums=()` by position,
    # and no rule looked at the two lengths together. The shared ChangeDelta
    # Carries the diff-side parity; the whole-recipe fallback stays
    # here because the complete PKGBUILD is not part of a diff object.
    parity = cdelta.checksum_parity
    if parity is None and current_text and cdelta.source_array_grew:
        # The arrays are not wholly added, but the source list grew: the
        # lengths are read from the complete recipe instead of the hunk, so
        # no partially visible array is ever counted.
        parity = checksum_array_parity_in_text(current_text)
    if parity is not None:
        n_src, n_sum, var = parity
        add("H091", "Checksum Array Shorter Than Source Array", "HIGH",
            "integrity",
            f"{n_src} sources declared against {n_sum} {var} entries",
            line=find_line_in_diff(diff_text, r"source\s*=\s*\("),
            sources=n_src, sums=n_sum, var=var)

    # One parse serves the function-scoped rules below, the array-order
    # rule and the install-script analysis; a refusal leaves them silent
    # (the coverage layer already names the boundary).
    scope_doc = None
    try:
        scope_doc = parse_diff_lines(split_lines(diff_text))
        scope_pre, scope_post = recipe_states(scope_doc)
    except Exception:
        note_stage_failure("structural-scope-parse")
        scope_pre = scope_post = None

    # C014 (re-filed from H099): a checksum array
    # reordered during a content change.  Set semantics discard position,
    # so a hash shuffled away from the slot a reviewer checks was invisible;
    # reorder alone is reformatting, so the default gate requires the array
    # to have changed content (or moved a SKIP) too.
    for name, delta, span in array_order_changes(
            diff_text, config, pre=scope_pre, post=scope_post):
        add("C014", "Array Order Manipulation", "MEDIUM", "integrity",
            f"{name} entries changed order"
            + (f" (gained {len(delta.gained)}, lost {len(delta.lost)})"
               if delta.gained or delta.lost else " (SKIP position moved)"),
            span=span, array=name,
            gained=", ".join(delta.gained), lost=", ".join(delta.lost))

    # The missing-self axis: pure-diff removal/downgrade/prose predicates.
    # They run after the aggregate owners above so a change that H024/H091/
    # H001/C004/H019 already names is not repeated.
    missing_self_findings(
        diff_text, scope_doc, scope_pre, scope_post, add, config,
        maintainer_changed=maintainer_changed)
    srcinfo_version_findings(current_text, tree_manifest, add, diff_text)

    # Mildest shape: an isolated checksum insertion whose index does
    # not match the index at which the corresponding source entry appeared, so
    # the hash/source positional pairing shifted without a reorder.  Scored
    # below the reorder shape (LOW).
    if scope_pre is not None and scope_post is not None:
        ck_names = {n for n in scope_post.arrays if _is_checksum_array(n)}
        for name in sorted(ck_names):
            pair = isolated_checksum_insertion(scope_pre, scope_post, name)
            if pair is None:
                continue
            ck_idx, src_idx = pair
            spans = scope_post.array_spans.get(name) or ()
            add("C014", "Array Order Manipulation", "LOW", "integrity",
                f"{name} entry inserted at index {ck_idx} while source "
                f"inserted at index {src_idx}",
                span=spans[0] if spans else None, array=name,
                checksum_index=ck_idx, source_index=src_idx)

    _backup_array_finding(scope_pre, scope_post, add)

    # A checksum array indexed by a variable that the same diff reassigns is
    # a surgical repoint even though the array's literal text is unchanged.
    if re.search(r"^\s*\w*(?:sums|checksums)\w*\s*=\s*\(.*\[\$?\{?\w+",
                 diff_text, re.MULTILINE):
        add("C001", "Checksum Changed Without Source Change With Stable Version",
            "HIGH", "integrity",
            "checksum array selected through a changed index variable",
            line=find_line_in_diff(diff_text, r"(?:sums|checksums)\s*="))

    _package_fetch_finding(scope_post, add)

    findings.extend(_scope_findings(scope_doc, diff_text, current_text, add))

    # G1/G3/G4/G5/G6/G7 predicates over the same parse.
    addendum4_findings(diff_text, scope_doc, scope_pre, scope_post,
                       source_changes, config or {}, add,
                       tree_manifest=tree_manifest, post_text=current_text)

    # the E-series entropy predicates. Silent until their
    # thresholds are configured (they ship empty).
    from ..entropy import entropy_findings

    entropy_findings(diff_text, config or {}, add)

    # Cross-cutting (T8): command splicing (X) and build-hygiene (C) signals.
    _splicing_findings(diff_text, add)
    _build_hygiene_findings(diff_text, add, current_text)

    if cs_behavior == "checksum_added_or_changed" and not added and not removed:
        # C001's own clause is "without source change with a stable
        # version".  A bump never belongs to it, even when the bump also
        # adds a capability: that shape is C002's, at a severity that
        # reflects the new fetch or execution.
        capability = None
        if version_moved:
            capability = capability_in_diff(diff_text, current_text)
        # F9 (nuvio-desktop): at a standing version, the HIGH claim is the
        # *surgical* shape - checksum arrays are the only substantive change
        # in the diff.  A checksum refresh in the middle of a broader
        # maintenance revision (pkgdesc, options, build() rewritten at the
        # same version) is routine packaging work, so the same observation
        # files as C002 unless the maintainer of record also changed (the
        # takeover shape keeps HIGH regardless of diff breadth).
        # Gated by `[thresholds] c001.require_isolated_change` (default
        # true); one config flip restores the old fire.
        isolated_gate = ((config or {}).get("thresholds", {})
                         .get("c001", {}).get("require_isolated_change", True))
        isolated = True
        if not version_moved and isolated_gate:
            from ._checksums import (
                only_local_checksums_changed,
                substantive_change_outside_checksums,
            )

            isolated = not substantive_change_outside_checksums(diff_text)
            # A checksum refresh for a committed source file (a locally
            # maintained .patch) is the maintainer editing that file, not a
            # remote artifact swapped under a standing version.
            if isolated and only_local_checksums_changed(diff_text, current_text):
                isolated = False
        if not version_moved and isolated_gate and not isolated \
                and not maintainer_changed:
            add("C002", "Checksum Updated Without Version Change", "INFO",
                "integrity",
                "sha256sums changed at an unchanged version amid other "
                "recipe changes (not the surgical swap shape)",
                line=find_line_in_diff(diff_text, r"""sha256sums\s*=\s*\('"""))
        elif version_moved and capability:
            add("C036", "Version Bump Used As Cover For New Capability", "MEDIUM",
                "integrity",
                "checksum updated with a version bump that also adds "
                f"{capability}",
                weight_override=15,
                line=find_line_in_diff(diff_text, r"""sha256sums\s*=\s*\('"""))
        elif not version_moved:
            old_sums = (_family_values(scope_pre.arrays, "sha256sums")
                        if scope_pre is not None else ())
            new_sums = (_family_values(scope_post.arrays, "sha256sums")
                        if scope_post is not None else ())
            old_skip = any(str(value).strip().upper() in ("SKIP", "NONE")
                           for value in old_sums)
            new_skip = any(str(value).strip().upper() in ("SKIP", "NONE")
                           for value in new_sums)
            if old_skip and not new_skip:
                # SKIP -> a real digest is a verification improvement for a
                # VCS source, not the surgical swap C001 describes.
                add("C002", "Checksum Updated With Version Bump", "INFO",
                    "integrity",
                    "checksum populated for a VCS source",
                    line=find_line_in_diff(diff_text, r"""sha256sums\s*=\s*\('"""))
            else:
                # A signed upstream_hash baseline that names this exact
                # url|version|sha256 triple is the vendor's own statement of
                # the artifact, so the checksum change is corroborated rather
                # than unexplained: report it, never score it.  An
                # uncorroborated swap keeps the HIGH weight.
                corroborated = _upstream_hash_corroborated(
                    current_text, verified_upstream_hashes,
                    changed_checksums=cdelta.checksums.gained)
                add("C001",
                    "Checksum Changed Without Source Change With Stable Version",
                    "INFO" if corroborated else "HIGH", "integrity",
                    "sha256sums changed but source URLs and pkgver/pkgrel/epoch "
                    "unchanged",
                    weight_override=0 if corroborated else None,
                    line=find_line_in_diff(
                        diff_text, r"""sha256sums\s*=\s*\('"""))
        else:
            add("C002", "Checksum Updated With Version Bump", "INFO", "integrity",
                "sha256sums updated alongside a version move",
                line=find_line_in_diff(diff_text, r"""sha256sums\s*=\s*\('"""))

    if removed and added and not version_moved:
        # A repack can rotate a volatile path token (a signed download URL's
        # sha256 segment) without changing the source.  Compare the same
        # version-stable templates novelty uses; keep the raw URLs in the
        # message so a genuine host change is still legible.
        from ...novelty import normalize_url
        if ({normalize_url(u) for u in removed}
                != {normalize_url(u) for u in added}):
            add("C003", "Source URL Changed Without Version Bump", "INFO", "integrity",
                f"URLs changed: {removed} -> {added}",
                line=find_line_in_diff(diff_text, r"source(?:_[a-z0-9_]+)?\s*=\s*\("),
                added=str(added), removed=str(removed))

    # H099 - the quiet swap: the local name a reviewer recognises stays,
    # the server behind it changes.  Suppressed on a version move, where a
    # new host is the ordinary shape of an upstream that relocated.
    if not version_moved:
        swaps = source_name_host_swaps(diff_text)
        if swaps:
            name, old_host, new_host, old_dom, new_dom, span = swaps[0]
            add("H099", "Source Host Swapped Under A Kept Local Name", "HIGH",
                "source",
                f"source '{name}' moved from {old_host} to {new_host} "
                f"with no version change",
                span=span,
                local_name=name, old_domain=old_dom, new_domain=new_dom,
                old_host=old_host, new_host=new_host)

    # H100 - a root-running hook appears or is retargeted.  HIGH when the
    # hook script itself ships in the same diff, MEDIUM when the
    # declaration alone moves (the script may predate it).
    old_hook, new_hook, hook_in_diff, hook_span = install_hook_transition(diff_text)
    if (new_hook and old_hook != new_hook
            and not install_hook_is_first_submission(diff_text)):
        notice_only = install_hook_notice_only(diff_text, new_hook)
        add("H100", "Install Hook Added Or Retargeted",
            "INFO" if notice_only else ("HIGH" if hook_in_diff else "MEDIUM"),
            "installer",
            (f"install hook retargeted: {old_hook} -> {new_hook}" if old_hook
             else f"install hook added: {new_hook}")
            + ("; hook script is in this diff" if hook_in_diff else "")
            + ("; hook body only prints a notice" if notice_only else ""),
            span=hook_span,
            old=old_hook, new=new_hook,
            weight_override=0 if notice_only else None)

    # H101 - a verifiable source becomes a moving target.  P008 says where
    # a floating source stands; this says the package *lost* pinning,
    # which is the transition a watch replay exists to catch.
    lost = pinning_lost(diff_text, package_name)
    if lost:
        name, old_url, new_url, span, renamed = lost[0]
        # A pin that moved in place (same local name) is MEDIUM, the H099
        # signal.  Deleting a checksummed archive and replacing it with a
        # floating VCS entry under a new name drops the pin outright, which
        # is HIGH on its own.
        add("H101", "Source Pinning Lost", "HIGH" if renamed else "MEDIUM",
            "integrity",
            f"source '{name}' was pinned and now tracks a moving target: "
            f"{old_url} -> {new_url}",
            span=span,
            local_name=name, old_url=old_url, new_url=new_url)

    _unread_carrier_findings(diff_text, version_moved, add)

    # C004 covers both ways verification is weakened with the source left
    # alone: the whole array deleted, and one hash removed from an array
    # that stays.  They were two notions of "checksum removed", and the
    # entry-removal half was invisible on every detector - a multiline array
    # whose opener is a context line lost a hash silently while *adding* one
    # fired.  Both now arrive through `checksum_behavior`, so the rule, the
    # summary and the verification evidence cannot disagree about whether a
    # checksum change happened at all.
    # A pure one-for-one hash replacement (a versioned URL refreshed, the
    # old and new hash both present) keeps the family's entry count level:
    # |post| - |pre| == gained - lost over the delta, so a strictly smaller
    # post-recipe checksum set is required.  Without it, a misclassified
    # `checksum_entry_removed` on a bump whose source lines are context
    # became C004 whenever the added/removed URL sets were both empty.
    _checksum_removal_findings(
        diff_text, current_text, cdelta, added, removed, cs_behavior, add)

    # The declared upstream host serves C005 and C011 alike: a binary
    # artifact, or a prebuilt package's source, on the project's own host (or
    # a host the operator allow-listed as its distribution CDN) is not a
    # third-party fetch.  Computed once here so the two rules cannot disagree
    # about what "the upstream" is.
    _provenance_findings(
        diff_text, current_text, added, provenance_added, removed, source_buckets,
        maintainer_changed, package_name, config, add)

    if source_array_has_command_substitution(diff_text):
        add("C007", "Command Substitution In Source Array", "CRITICAL", "execution",
            "source=() contains $( ) or backtick substitution",
            line=find_line_in_diff(diff_text, r"\$\(|`"))

    _dispatch_families(
        diff_text, config, add, ctx, urlctx, package_name, current_text,
        tree_manifest, source_changes, cdelta, previous_diff,
        previous_commit, current_commit, whole_recipe,
        maintainer_changed=maintainer_changed)
    return findings


def _checksum_removal_findings(diff_text, current_text, cdelta, added, removed,
                               cs_behavior, add):
    """C004: verification weakened while the source set stayed put."""
    checksums_shrank = (
        cdelta is not None
        and len(cdelta.checksums.gained) < len(cdelta.checksums.lost)
    )
    if set(removed) == set(added) and cs_behavior in (
        "checksum_array_removed", "checksum_entry_removed",
    ) and checksums_shrank:
        # A hash "removed" from one array but moved to an arch-scoped one
        # (`sha256sums` -> `sha256sums_x86_64`/`_aarch64`) is a layout
        # refactor, not weakened verification: the hash is still in the
        # recipe.  Fire only when a removed hash is genuinely gone from the
        # whole recipe (the full head text); without it, keep the old
        # behaviour rather than guess.
        removed_hashes = {
            item.strip("'\"")
            for array in _touched_checksum_arrays(diff_text)
            for item in array.removed_items
            if any(c.isalnum() for c in item)
        }
        still_present = bool(current_text and removed_hashes) and all(
            digest in current_text for digest in removed_hashes
        )
        # A generic array whose entries move to arch-scoped arrays
        # (`sha256sums` -> `sha256sums_x86_64`/`_aarch64`) is a layout
        # refactor: the hashes differ per arch, so the removed generic hash is
        # genuinely gone yet every source is still checksummed.  The
        # `still_present` test above only catches the same hash reused; this
        # catches the split where the arch hashes differ.
        arch_split = bool(_ARCH_SCOPED_SUMS.search(current_text or "")) or bool(
            _ARCH_SCOPED_ADDED_SUMS.search(diff_text)
        )
        # A local source (a patch, a launcher, a config file) and its
        # checksum removed together is a deletion, not weakened verification:
        # the file the hash covered is gone.  A remote URL removal is left to
        # the source-change path above.
        # A source entry is local when it names a file the recipe carries
        # rather than a URL.  A `$`-prefixed name is often a local file
        # (`$_pkgname-logtruncate.service`, `$pkgname-$pkgver.tar.gz`); the
        # old filter excluded every `$` entry, so pi-hole's removed service
        # files and their checksums read as "checksums removed, sources
        # unchanged".  Keep excluding absolute/system paths and anything
        # carrying a scheme; a `$`-prefixed entry with a path separator is
        # left to the URL/source-change path rather than guessed at.
        removed_local_sources = []
        if current_text:
            # A hunk can start inside source=(), so the diff-only views see
            # no array and report no lost local entry.  Rebuild the whole
            # pre image from the post file before deciding a source left.
            pre_text = pre_image_from_post(diff_text, current_text)
            if pre_text is not None:
                from ...differ import local_source_names
                removed_local_sources = sorted(
                    local_source_names(pre_text)
                    - local_source_names(current_text)
                )
        if not removed_local_sources:
            removed_local_sources = [
                item for item in (cdelta.sources.lost if cdelta else ())
                if item and "://" not in item
                and not item.startswith(("/", "~", "{"))
                and not (item.startswith("$") and "/" in item)
            ]
        removed_checksums = (
            len(cdelta.checksums.lost) - len(cdelta.checksums.gained)
            if cdelta else 0
        )
        source_left_with_checksum = (
            bool(removed_local_sources)
            and removed_checksums <= len(removed_local_sources)
        )
        if not still_present and not arch_split and not source_left_with_checksum:
            add("C004", "Checksum Removed For Unchanged Source", "CRITICAL",
                "integrity",
                "checksum array deleted while source URLs stayed the same"
                if cs_behavior == "checksum_array_removed" else
                "checksum entry removed while source URLs stayed the same",
                line=find_line_in_diff(diff_text, r"sha256sums", prefix=r"\-"))



def _provenance_findings(diff_text, current_text, added, provenance_added,
                         removed, source_buckets, maintainer_changed,
                         package_name, config, add):
    """C005/C006/C011/C012/C013: where the source really comes from."""
    upstream_host = _head_upstream_host(diff_text, current_text) if added else ""
    upstream_reg = _registered_domain(upstream_host) if upstream_host else ""
    divergence_allow = _source_divergence_allow(config)

    for url in provenance_added:
        if not _BINARY_ARTIFACT_RE.search(url):
            continue
        bucket = source_buckets.get(url, "unknown")
        if bucket in _TRUSTED_BUCKETS:
            continue
        source_reg = _registered_domain(_url_domain(url))
        if source_reg and (source_reg == upstream_reg
                           or source_reg in divergence_allow):
            continue
        # Sliced *before* escaping, not after. Cutting an escaped
        # string can land between a backslash and the character it
        # escapes, which is not a legal pattern - the compile then
        # fails, the fallback escapes the already-escaped text, and
        # the line number is silently lost on exactly the long URLs
        # this rule exists to report.
        escaped = re.escape(url[:80])
        add("C005", "Binary Artifact From Untrusted Source", "MEDIUM", "source",
            f"binary artifact from {bucket} bucket: {url}",
            line=find_line_in_diff(diff_text, escaped),
            url=url, bucket=bucket)
        break

    if maintainer_changed and provenance_added:
        old_domains = {_url_domain(u) for u in removed}
        new_domains = {_url_domain(u) for u in provenance_added} - old_domains
        if new_domains:
            add("C006", "Maintainer Change With New Source Domain", "HIGH", "source",
                f"maintainer changed and new domain(s) appeared: {sorted(new_domains)}",
                line=find_line_in_diff(diff_text, r"#\s*Maintainer"),
                new_domains=", ".join(sorted(new_domains)))

    # C011 - a prebuilt (-bin) package that fetches its artifact from a host
    # that is neither the declared upstream's registered domain nor a known
    # distribution channel.  The upstream `url=` is declared by the same
    # party under review, so this is a heuristic, not proof; it names the
    # divergence a reviewer has to judge.  The upstream-payload gap itself
    # (the bytes behind the URL) stays outside static analysis.
    if package_name.endswith(_PREBUILT_SUFFIX) and upstream_host:
        divergence = _prebuilt_host_divergence(
            provenance_added, source_buckets, package_name, upstream_host,
            divergence_allow,
        )
        if divergence is not None:
            url, source_reg, upstream_reg = divergence
            add("C011", "Prebuilt Binary From Non-Upstream Host", "MEDIUM",
                "source",
                f"prebuilt package sources from {source_reg}, "
                f"not declared upstream {upstream_reg}",
                line=find_line_in_diff(diff_text, re.escape(url[:80])),
                url=url, source_host=source_reg, upstream_host=upstream_reg)

    # C012 - a source domain one or two edits from the declared upstream's own
    # domain.  R013b only sees mixed-script homoglyphs and the package/dep
    # typosquat never looks at domains, so a pure-ASCII `githab.com` was
    # invisible.  Scoped to a trusted-forge/official upstream for precision.
    if provenance_added:
        upstream_host = _head_upstream_host(diff_text, current_text)
        if upstream_host:
            typo = _upstream_domain_typosquat(
                provenance_added, source_buckets, upstream_host)
            if typo is not None:
                url, source_reg, upstream_reg, distance = typo
                add("C012", "Source Domain Resembles Declared Upstream", "MEDIUM",
                    "deception",
                    f"source host {source_reg} is {distance} edit(s) from "
                    f"declared upstream {upstream_reg}",
                    line=find_line_in_diff(diff_text, re.escape(url[:80])),
                    url=url, source_host=source_reg, upstream_host=upstream_reg,
                    distance=distance)

    # C013 - the recipe declares one project as its upstream and fetches the
    # code from a same-named fork under a different owner on the same forge.
    # `-git` packages that build a maintainer's fork hit this, so it names the
    # divergence rather than asserting intent.
    if provenance_added:
        upstream_url = _declared_upstream_url(
            _head_upstream_text(diff_text, current_text)
        )
        if upstream_url:
            fork = _fork_source_divergence(provenance_added, upstream_url)
            if fork is not None:
                url, forge, src_owner, repo, up_owner = fork
                add("C013", "Source Fork Diverges From Declared Upstream", "MEDIUM",
                    "source",
                    f"source is {forge}/{src_owner}/{repo}, upstream declares "
                    f"{forge}/{up_owner}/{repo}",
                    line=find_line_in_diff(diff_text, re.escape(url[:80])),
                    url=url, forge=forge, source_owner=src_owner,
                    repo=repo, upstream_owner=up_owner)



def _dispatch_families(diff_text, config, add, ctx, urlctx, package_name,
                       current_text, tree_manifest, source_changes, cdelta,
                       previous_diff, previous_commit, current_commit,
                       whole_recipe, maintainer_changed=False):
    """Run the rule families that share the prepared structural context."""
    from ..edges import run_edge_instances
    from ..url_engine import run_url_instances

    _crossfire_findings(diff_text, config or {}, add,
                        previous_diff=previous_diff,
                        previous_commit=previous_commit,
                        current_commit=current_commit,
                        current_text=current_text)
    _sabotage_findings(diff_text, config or {}, add)
    _dependency_findings(
        diff_text, package_name, config or {}, add, current_text=current_text,
        delta=cdelta,
    )
    # U-series: committed upstream dependency manifests (spec: Upstream
    # Manifests).  Reads the diff's ManifestDelta and names a refusal.
    from ..upstream_manifests import upstream_manifest_findings

    upstream_manifest_findings(
        diff_text, tree_manifest, cdelta, add, config or {}, package_name
    )
    # U-series extension: upstream CI and release integrity (spec: Upstream CI
    # & Release Integrity).  U007/U008 are federation-fed; U009/U010 read the
    # diff's added CI surface and gained source access modes.
    from ..upstream_release import upstream_release_findings

    upstream_release_findings(
        diff_text, cdelta, add, config or {}, package_name,
        current_text=current_text, source_changes=source_changes,
    )
    _build_findings(diff_text, config or {}, add, current_text=current_text,
                    ctx=ctx)
    from ..persistence_engine import run_persistence_instances

    run_persistence_instances(ctx, add, only=frozenset({"H004"}))
    _build_flag_findings(diff_text, config or {}, add)
    _function_shadow_findings(diff_text, config or {}, add)
    _reconstruction_findings(diff_text, config or {}, add)
    _signing_key_findings(
        diff_text, add, current_text=current_text,
        maintainer_changed=maintainer_changed)
    run_edge_instances(ctx, add, only=frozenset({"H075"}))
    run_edge_instances(ctx, add, only=frozenset({"H080"}))
    _delivery_findings(
        diff_text, config or {}, add, tree_manifest=tree_manifest,
        current_text=current_text, ctx=ctx,
    )
    _persistence_findings(diff_text, config or {}, add, current_text=current_text,
                          ctx=ctx)
    run_edge_instances(ctx, add, only=frozenset({"H040"}))
    run_url_instances(urlctx, add, only=frozenset({"H034"}))
    run_url_instances(urlctx, add, only=frozenset({"H031"}))
    run_edge_instances(ctx, add, only=frozenset({"H077"}))
    _dlagents_override_findings(diff_text, config or {}, add)
    run_edge_instances(ctx, add, only=frozenset({"H041"}))
    # H033 asks the current file which variable feeds a git ref; the diff
    # alone shows only the hunk around the pin.
    _moved_git_ref_findings(diff_text, config or {}, add, current_text=current_text)
    run_edge_instances(ctx, add, only=frozenset({"H071"}))
    _epoch_findings(diff_text, config or {}, add, whole_recipe=whole_recipe,
                    delta=cdelta, current_text=current_text)
    # H056 reads the current file where the caller has it: an indicator that
    # predates this diff is still a fact about the package being reviewed.
    _ioc_findings(diff_text, package_name, config or {}, add,
                  current_text=current_text)
