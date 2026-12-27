"""Shared facts about documented changes to ``validpgpkeys``.

A signing-key rotation is documented when the removed and added fingerprints
carry the same inline owner comment in the diff (the upstream identity that
vouched for both keys).  A recipe that declares a signed source (``?signed``,
``.sig`` or ``.asc``) is using its key list as an upstream release-key list.
"""

from __future__ import annotations

import re

from .diffdoc import parse_diff_lines
from .tokenizer import split_lines

_FINGERPRINT_RE = re.compile(r"[\'\"]([A-Fa-f0-9]{8,40})[\'\"]")
_SIGNED_SOURCE_RE = re.compile(r"\?signed|\.(?:sig|asc)\b", re.IGNORECASE)


def _diff_raw_lines(diff_text: str) -> list[str]:
    return [line.raw for line in parse_diff_lines(split_lines(diff_text)).lines]


def key_owners_from_diff(diff_text: str) -> dict[str, str]:
    """Map fingerprint -> normalised inline owner comment from a diff."""
    owners: dict[str, str] = {}
    if not diff_text:
        return owners
    for raw in _diff_raw_lines(diff_text):
        if not raw or raw.startswith(("+++", "---", "@@", "diff ", "index ")):
            continue
        if raw[0] not in "+- ":
            continue
        body = raw[1:]
        hash_at = body.find("#")
        if hash_at < 0:
            continue
        comment = " ".join(body[hash_at + 1:].split()).strip().lower()
        if not comment:
            continue
        for match in _FINGERPRINT_RE.finditer(body[:hash_at]):
            owners.setdefault(match.group(1).upper(), comment)
    return owners


def documented_rotation(diff_text: str, gained, lost) -> bool:
    """True when removed and added keys share a documented owner comment."""
    gained_keys = {str(key).upper() for key in (gained or ()) if key}
    lost_keys = {str(key).upper() for key in (lost or ()) if key}
    if not gained_keys or not lost_keys:
        return False
    owners = key_owners_from_diff(diff_text)
    if not owners:
        return False
    lost_owned = [key for key in lost_keys if owners.get(key)]
    if not lost_owned:
        return False
    gained_owners = {owners[key] for key in gained_keys if owners.get(key)}
    return all(owners[key] in gained_owners for key in lost_owned)


def signed_source_declared(diff_text: str = "", current_text: str = "") -> bool:
    """True when the recipe declares a signature-bearing source."""
    if current_text:
        try:
            from .recipedoc import parse_recipe

            doc = parse_recipe(current_text, file="PKGBUILD")
            values: list[str] = []
            scalar = doc.scalars.get("source")
            if scalar:
                values.append(str(scalar))
            for name, entries in doc.arrays.items():
                if name == "source" or name.startswith("source_"):
                    values.extend(str(entry) for entry in entries)
            if values:
                return any(_SIGNED_SOURCE_RE.search(value) for value in values)
        except Exception:  # noqa: BLE001 - an unparsable recipe has no proof
            pass
    if diff_text:
        for raw in _diff_raw_lines(diff_text):
            if not raw or raw.startswith(("+++", "---", "@@", "diff ", "index ")):
                continue
            if raw[0] not in "+ ":
                continue
            body = raw[1:].split("#", 1)[0]
            if ("source" in body or "?" in body) and _SIGNED_SOURCE_RE.search(body):
                return True
    return False
