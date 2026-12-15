"""IOC Federation baseline loader and matcher.

A baseline is a directory containing:

  - manifest.json   metadata and Ed25519 signature (hex)
  - iocs.jsonl      one JSON object per line, each an indicator entry

The signature covers ``manifest.json`` concatenated with ``iocs.jsonl``,
so the signed payload is byte-for-byte the files the operator can inspect.
Baselines are additive and idempotent per source: importing a baseline for
``source`` replaces all rows for that source but leaves other sources and
expired rows untouched.
"""

from __future__ import annotations

import io
import json
import logging
import re
from dataclasses import dataclass, field
from functools import lru_cache
from datetime import datetime, timezone
from pathlib import Path

from .bounded_io import read_file_capped
from .db import get_connection, get_metadata, set_metadata
from .iocs import IOC_TYPES, compile_ioc_pattern, normalize as normalize_ioc

import sqlite3

log = logging.getLogger(__name__)

# Ed25519 verification uses the cryptography library, which is a project
# dependency.  Gate it anyway so a minimal install degrades gracefully.
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PublicKey,
    )

    _HAS_CRYPTO = True
except Exception:  # pragma: no cover - defensive import guard
    _HAS_CRYPTO = False


# Ceiling on one baseline file, applied before the signature check that
# reads it.  A federated indicator set is a list of domains, hashes and
# package names; anything at this scale is not one.
MAX_BASELINE_BYTES = 256 * 1024 * 1024

#: Indicators parsed from one baseline. The byte cap bounds the file; this
#: bounds the objects it becomes, which is the larger number: 256 MiB of
#: JSONL is millions of `IocEntry` instances, and a curated indicator set is
#: thousands.
MAX_BASELINE_ENTRIES = 100_000
#: Lines read before the parser gives up.  The entry cap alone let a file of
#: blank lines allocate hundreds of millions of strings before any row counted.
MAX_BASELINE_LINES = 1_000_000
MAX_IOC_LINE_BYTES = 64 * 1024
MAX_IOC_FIELD_CHARS = 4_096
MAX_IOC_DETAIL_CHARS = 4_096

#: The indicator types, re-exported from the single source of truth so the
#: federation layer and the legacy H056 list cannot drift apart.
_IOC_TYPES = IOC_TYPES

_HASH_LENGTHS = frozenset({32, 40, 56, 64, 96, 128})
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


class UnsignedBaselineError(Exception):
    """Raised when a baseline is unsigned and ``allow_unsigned`` is False."""


class InvalidSignatureError(Exception):
    """Raised when the Ed25519 signature does not verify."""


class MalformedBaselineError(Exception):
    """Raised when the baseline files cannot be parsed."""


class ExpiredBaselineError(MalformedBaselineError):
    """Raised when a signed baseline's own expiry has passed."""


class ReplayedBaselineError(MalformedBaselineError):
    """Raised when a signed baseline is older than the one already imported."""


@dataclass(frozen=True)
class BaselineManifest:
    """Parsed ``manifest.json`` for an IOC baseline."""

    version: int = 1
    #: Monotonic release version, bound by the signature.  ``None`` on
    #: manifests built before the field existed.
    release_version: int | None = None
    source: str = ""
    created_at: str = ""
    expires_at: str = ""
    signature: str = ""
    public_key: str = ""
    extra: dict = field(default_factory=dict)


@dataclass(frozen=True)
class IocEntry:
    """One indicator row as stored in and loaded from the database."""

    type: str
    value: str
    source: str
    confidence: str = ""
    provenance: str = ""
    campaign: str = ""
    added: str = ""
    expires_at: str = ""
    #: The observed shape behind an ``upstream_repo`` entry (``exfil`` or
    #: ``history_sweep``); empty for every other type.  The U007/U008
    #: federation feed is the only producer.
    shape: str = ""
    #: The bounded projection behind an ``upstream_manifest`` entry (a compact
    #: JSON string).  Empty for every other type.
    detail: str = ""


@dataclass(frozen=True)
class IocMatch:
    """A single match against an active IOC entry."""

    type: str
    value: str
    source: str
    confidence: str = ""
    provenance: str = ""
    campaign: str = ""
    added: str = ""
    surface: str = ""
    line: int | None = None
    expired: bool = False
    shape: str = ""
    detail: str = ""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_hex_digest(value: str) -> bool:
    if not value:
        return False
    return len(value) in _HASH_LENGTHS and _HEX_RE.match(value) is not None


def _normalize_value(type_: str, value: str) -> str | None:
    """Return the canonical form of *value* for *type_*, or None."""
    value = str(value).strip().strip("'\"")
    if not value or len(value) > MAX_IOC_FIELD_CHARS:
        return None
    if type_ == "hash":
        lowered = value.lower()
        if not _is_hex_digest(lowered):
            return None
        return lowered
    if type_ == "domain":
        return _normalize_domain(value)
    if type_ == "package":
        return value.lower()
    if type_ == "file_path":
        return normalize_ioc("file_path", value)
    if type_ == "pkgbuild_pattern":
        # A pattern is only stored if it is usable and safe; `compile_ioc_pattern`
        # is the same check the legacy list applies, so an import cannot carry a
        # pattern the analyser would refuse to run.
        canonical = normalize_ioc("pkgbuild_pattern", value)
        return canonical if canonical and compile_ioc_pattern(canonical) else None
    if type_ == "upstream_repo":
        return normalize_ioc("upstream_repo", value)
    if type_ == "upstream_hash":
        return _normalize_upstream_hash(value)
    if type_ == "upstream_manifest":
        return _normalize_upstream_manifest(value)
    return None


def _normalize_upstream_manifest(value: str) -> str | None:
    """Canonicalise a ``repo|version`` key for a signed manifest observation.

    The detail travels separately; the value is only the lookup key the local
    U-series can construct from its declared ``url=`` and ``pkgver``.
    """
    parts = value.split("|")
    if len(parts) not in (1, 2):
        return None
    repo = parts[0].strip().lower()
    version = parts[1].strip() if len(parts) == 2 else ""
    if not repo or "/" not in repo or any(ch.isspace() for ch in repo):
        return None
    if len(repo) > MAX_IOC_FIELD_CHARS or len(version) > MAX_IOC_FIELD_CHARS:
        return None
    return f"{repo}|{version}"


def _normalize_upstream_hash(value: str) -> str | None:
    """Canonicalise a ``url|version|checksum`` corroboration triple.

    The baseline is signed, so the value it carries is a precise claim: an
    exact source URL, the version it was observed at, and the digest.  A
    malformed triple is refused rather than stored and silently never
    matched.  The checksum is lowercased (hex is case-insensitive) so a
    differently-spelled digest in a recipe still matches.
    """
    parts = value.split("|")
    if len(parts) != 3:
        return None
    url, version, checksum = (part.strip() for part in parts)
    if not url or not version:
        return None
    checksum = checksum.lower()
    if not _is_hex_digest(checksum):
        return None
    return f"{url}|{version}|{checksum}"


def _normalize_domain(value: str) -> str | None:
    """Return the registered domain for *value*, or the exact host if none."""
    value = value.lower().rstrip(".")
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.split("/", 1)[0].split("@")[-1].split(":", 1)[0]
    if not value:
        return None
    try:
        # IDNA/punycode so unicode and xn-- forms collapse to one value.
        ascii_host = value.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        ascii_host = value
    try:
        extracted = _tldextract(ascii_host)
    except Exception:
        extracted = None
    if extracted and extracted.domain and extracted.suffix:
        registered = f"{extracted.domain}.{extracted.suffix}"
        return registered.lower()
    # Fallback for hosts on suffixes tldextract does not know: use the last
    # two labels as the canonical registered domain so subdomains still match.
    labels = ascii_host.split(".")
    if len(labels) >= 2:
        return ".".join(labels[-2:]).lower()
    return ascii_host


_extractor = None


@lru_cache(maxsize=4096)
def _tldextract(host: str):
    """Lazy, offline tldextract instance mirroring buckets.py.

    Memoised per host: matching a batch of domains asks for the same
    registered-domain split repeatedly.
    """
    global _extractor
    if _extractor is None:
        import tldextract

        _extractor = tldextract.TLDExtract(suffix_list_urls=())
    return _extractor(host)


def _load_text(path: Path) -> bytes:
    if not path.exists():
        raise FileNotFoundError(f"Baseline file not found: {path}")
    # Bounded before the signature is checked, because the signature is
    # computed over these bytes: verification cannot run until they are
    # read, so the bound has to sit in front of it, not behind.
    return read_file_capped(path, MAX_BASELINE_BYTES, f"IOC baseline {path.name}")


def _load_manifest(path: Path) -> BaselineManifest:
    """Parse ``manifest.json`` into a :class:`BaselineManifest`."""
    raw = _load_text(path)
    try:
        data = json.loads(raw.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise MalformedBaselineError(f"manifest.json is not valid JSON: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise MalformedBaselineError("manifest.json is not valid UTF-8") from exc
    if not isinstance(data, dict):
        raise MalformedBaselineError("manifest.json must be a JSON object")
    try:
        version = int(data.get("version", 1))
    except (TypeError, ValueError) as exc:
        raise MalformedBaselineError("manifest.json version must be an integer") from exc
    raw_release_version = data.get("release_version")
    try:
        release_version = (
            int(raw_release_version) if raw_release_version is not None else None
        )
    except (TypeError, ValueError) as exc:
        raise MalformedBaselineError(
            "manifest.json release_version must be an integer"
        ) from exc
    return BaselineManifest(
        version=version,
        release_version=release_version,
        source=str(data.get("source", "")),
        created_at=str(data.get("created_at", "")),
        expires_at=str(data.get("expires_at", "")),
        signature=str(data.get("signature", "")),
        public_key=str(data.get("public_key", "")),
        extra={k: v for k, v in data.items() if k not in {
            "version", "release_version", "source", "created_at",
            "expires_at", "signature", "public_key",
        }},
    )


def _load_iocs(path: Path) -> list[IocEntry]:
    """Parse ``iocs.jsonl`` into :class:`IocEntry` rows."""
    raw = _load_text(path)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MalformedBaselineError("iocs.jsonl is not valid UTF-8") from exc
    entries: list[IocEntry] = []
    seen: set[tuple[str, str, str]] = set()
    for lineno, line in enumerate(io.StringIO(text), start=1):
        if lineno > MAX_BASELINE_LINES:
            raise MalformedBaselineError(
                f"iocs.jsonl exceeds {MAX_BASELINE_LINES} lines")
        if len(entries) >= MAX_BASELINE_ENTRIES:
            log.warning(
                "iocs.jsonl: stopping at %d entries; the rest were not read",
                MAX_BASELINE_ENTRIES,
            )
            break
        if len(line) > MAX_IOC_LINE_BYTES:
            raise MalformedBaselineError(
                f"iocs.jsonl line {lineno} exceeds the line cap")
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise MalformedBaselineError(
                f"iocs.jsonl line {lineno} is not valid JSON: {exc}"
            ) from exc
        if not isinstance(row, dict):
            raise MalformedBaselineError(f"iocs.jsonl line {lineno} is not an object")
        type_ = str(row.get("type", "")).strip().lower()
        if type_ not in _IOC_TYPES:
            log.warning("iocs.jsonl line %d: unknown type %r; skipping", lineno, row.get("type"))
            continue
        value = _normalize_value(type_, row.get("value", ""))
        if value is None:
            log.warning(
                "iocs.jsonl line %d: unusable value %r for type %s; skipping",
                lineno, row.get("value"), type_,
            )
            continue
        source = str(row.get("source", ""))[:MAX_IOC_FIELD_CHARS].strip()
        if not source:
            log.warning("iocs.jsonl line %d: missing source; skipping", lineno)
            continue
        key = (type_, value, source)
        if key in seen:
            log.warning(
                "iocs.jsonl line %d: duplicate %s %r for %s; skipping",
                lineno, type_, value, source,
            )
            continue
        seen.add(key)
        entries.append(
            IocEntry(
                type=type_,
                value=value,
                source=source,
                confidence=str(row.get("confidence", "")).strip().lower(),
                provenance=str(row.get("provenance", ""))[:MAX_IOC_FIELD_CHARS],
                campaign=str(row.get("campaign", ""))[:MAX_IOC_FIELD_CHARS],
                added=str(row.get("added", ""))[:MAX_IOC_FIELD_CHARS],
                expires_at=str(row.get("expires_at", ""))[:MAX_IOC_FIELD_CHARS],
                shape=str(row.get("shape", "")).strip().lower(),
                detail=str(row.get("detail", ""))[:MAX_IOC_DETAIL_CHARS],
            )
        )
    return entries


def _verify_signature(
    manifest_path: Path,
    iocs_path: Path,
    signature_hex: str,
    public_key_hex: str,
) -> bool:
    """Verify the Ed25519 signature over ``manifest.json || iocs.jsonl``.

    The signed manifest is the canonical JSON of ``manifest.json`` with the
    ``signature`` field removed, so the payload is stable regardless of how
    the signed manifest file was pretty-printed.

    Returns ``True`` on success, ``False`` on any verification failure.
    """
    if not _HAS_CRYPTO:
        log.error("cryptography library not available; cannot verify signature")
        return False
    if not signature_hex:
        return False
    if not public_key_hex:
        return False
    try:
        signature = bytes.fromhex(signature_hex)
        pubkey = bytes.fromhex(public_key_hex)
    except ValueError:
        return False
    manifest = _load_manifest(manifest_path)
    manifest_dict = {
        "version": manifest.version,
        "source": manifest.source,
        "created_at": manifest.created_at,
        "expires_at": manifest.expires_at,
        "signature": "",
        "public_key": manifest.public_key,
    }
    if manifest.release_version is not None:
        manifest_dict["release_version"] = manifest.release_version
    manifest_dict.update(manifest.extra)
    manifest_bytes = json.dumps(
        manifest_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    payload = manifest_bytes + _load_text(iocs_path)
    try:
        Ed25519PublicKey.from_public_bytes(pubkey).verify(signature, payload)
        return True
    except Exception:
        return False


def import_baseline(
    path: str | Path,
    source_name: str | None = None,
    allow_unsigned: bool = False,
    trust_manifest_key: bool = False,
    allow_expired: bool = False,
) -> dict:
    """Import an IOC federation baseline directory.

    *path* must contain ``manifest.json`` and ``iocs.jsonl``.  If
    *source_name* is given it overrides ``manifest.source``.  The import is
    idempotent per source: existing rows for the source are deleted and
    replaced with the new baseline.  Expired rows from previous imports are
    kept.

    Returns a dict with ``source``, ``entries_imported``,
    ``entries_skipped``, and ``verified``.
    """
    base = Path(path)
    if not base.is_dir():
        raise FileNotFoundError(f"Baseline directory not found: {base}")
    manifest_path = base / "manifest.json"
    iocs_path = base / "iocs.jsonl"

    manifest = _load_manifest(manifest_path)
    entries = _load_iocs(iocs_path)

    signature_hex = manifest.signature
    manifest_key_hex = manifest.public_key
    verified = False

    # Verify against the pinned distribution key, not the key the artifact
    # carries.  A signature checked with its own embedded key proves only
    # internal consistency: whoever wrote the manifest chose both.  The
    # pinned key is what the seed and corpus baselines already trust
    # (A13/A13b), so the same anchor applies here.
    from .full_aur.export import _load_trusted_pubkey
    from .release import PINNED_PUBKEY_PATH

    try:
        pinned_hex = _load_trusted_pubkey(PINNED_PUBKEY_PATH).hex()
    except Exception:
        pinned_hex = ""

    accepted = False
    if signature_hex and pinned_hex:
        accepted = _verify_signature(
            manifest_path, iocs_path, signature_hex, pinned_hex
        )
        verified = accepted
    if not accepted and signature_hex and manifest_key_hex and trust_manifest_key:
        # Explicit opt-in: the key travels with the artifact, so this proves
        # consistency, never origin.  It is accepted for the import, but the
        # result stays `verified: False`.
        accepted = _verify_signature(
            manifest_path, iocs_path, signature_hex, manifest_key_hex
        )
        if accepted:
            log.warning(
                "baseline verified against its own embedded key; origin is "
                "not authenticated and the import is reported unverified"
            )

    if signature_hex and (pinned_hex or manifest_key_hex):
        if not accepted and not allow_unsigned:
            raise InvalidSignatureError(
                "Baseline signature does not verify against the pinned key. "
                "Use --allow-unsigned only for a baseline you trust locally."
            )
        if not accepted and allow_unsigned:
            log.warning("signature verification failed; importing unsigned as requested")
    elif not allow_unsigned:
        raise UnsignedBaselineError(
            "Baseline is not signed. Use --allow-unsigned for local-only baselines."
        )
    else:
        log.warning("importing unsigned baseline; local builds only, never distribute")

    source = (source_name or manifest.source or "unknown").strip()
    if not source or source == "unknown":
        log.warning("baseline has no source name; using directory name")
        source = base.name or "unknown"

    now = _now_iso()
    if not allow_expired and _is_expired(manifest.expires_at):
        raise ExpiredBaselineError(
            f"the signed baseline for {source!r} expired at "
            f"{manifest.expires_at}; refusing to import it"
        )
    rollback_key = f"ioc_release_version:{source}"
    incoming_version = manifest.release_version
    if incoming_version is not None:
        stored = get_metadata(rollback_key)
        try:
            stored_version = int(stored) if stored is not None else None
        except (TypeError, ValueError):
            stored_version = None
        if stored_version is not None and incoming_version < stored_version:
            raise ReplayedBaselineError(
                f"the signed baseline for {source!r} is release "
                f"{incoming_version}, older than the imported "
                f"{stored_version}; refusing a replay"
            )
    skipped = 0
    with get_connection() as conn:
        # Refresh the current view of the source: manifest rows replace the
        # non-expired entries, while expired rows from previous imports are
        # kept so historical reports stay attributable (see the module
        # docstring and db.py's schema comment).
        rows = conn.execute(
            "SELECT id, expires_at FROM ioc_entries WHERE source = ?", (source,)
        ).fetchall()
        keep_ids = [r["id"] for r in rows if _is_expired(r["expires_at"])]
        if keep_ids:
            placeholders = ",".join("?" * len(keep_ids))
            conn.execute(
                f"DELETE FROM ioc_entries WHERE source = ? AND id NOT IN ({placeholders})",
                (source, *keep_ids),
            )
        else:
            conn.execute("DELETE FROM ioc_entries WHERE source = ?", (source,))
        seen_this_import: set[tuple[str, str]] = set()
        for entry in entries:
            key = (entry.type, entry.value)
            if key in seen_this_import:
                # A second identical row in one file is a duplicate, not a
                # renewal: it must import once.
                skipped += 1
                continue
            seen_this_import.add(key)
            try:
                conn.execute(
                    """INSERT INTO ioc_entries
                       (type, value, source, confidence, provenance, campaign,
                        added, expires_at, imported_at, shape, detail)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        entry.type,
                        entry.value,
                        source,
                        entry.confidence,
                        entry.provenance,
                        entry.campaign,
                        entry.added,
                        entry.expires_at,
                        now,
                        entry.shape,
                        entry.detail,
                    ),
                )
            except sqlite3.IntegrityError:
                # A kept *expired* row already covers this indicator.  The
                # row is kept for attribution, but the source has now
                # re-issued the indicator, so renew it in place: leaving the
                # stale expires_at behind would keep a renewed entry
                # invisible to `active_iocs` forever.
                conn.execute(
                    """UPDATE ioc_entries
                       SET confidence = ?, provenance = ?, campaign = ?,
                           added = ?, expires_at = ?, imported_at = ?,
                           shape = ?, detail = ?
                       WHERE type = ? AND value = ? AND source = ?""",
                    (
                        entry.confidence,
                        entry.provenance,
                        entry.campaign,
                        entry.added,
                        entry.expires_at,
                        now,
                        entry.shape,
                        entry.detail,
                        entry.type,
                        entry.value,
                        source,
                    ),
                )
        conn.commit()

    if incoming_version is not None:
        set_metadata(rollback_key, str(incoming_version))

    return {
        "source": source,
        "entries_imported": len(entries) - skipped,
        "entries_skipped": skipped,
        "verified": verified,
    }


def _row_to_entry(row: sqlite3.Row) -> IocEntry:
    # ``shape`` is an added column; a row read from a database created before
    # the migration (a read-only connection never runs one) simply lacks it.
    shape = ""
    detail = ""
    try:
        shape = row["shape"] or ""
        detail = row["detail"] or ""
    except (IndexError, KeyError):
        pass
    return IocEntry(
        type=row["type"],
        value=row["value"],
        source=row["source"],
        confidence=row["confidence"] or "",
        provenance=row["provenance"] or "",
        campaign=row["campaign"] or "",
        added=row["added"] or "",
        expires_at=row["expires_at"] or "",
        shape=shape,
        detail=detail,
    )


def _is_expired(expires_at: str | None) -> bool:
    if not expires_at:
        return False
    try:
        dt = datetime.fromisoformat(expires_at)
        if dt.tzinfo is None:
            # Naive timestamps are treated as UTC so a hand-written baseline
            # actually expires instead of being compared against an aware
            # clock (which would raise TypeError and never expire).
            dt = dt.replace(tzinfo=timezone.utc)
        return dt < datetime.now(timezone.utc)
    except (ValueError, TypeError):
        return False


def _note_store_unavailable() -> None:
    """Record that an IOC lookup could not read the store.

    A cold store (no table yet) is a legitimate "no indicators".  A store
    that raises ``OperationalError`` is different: the analysis asked and
    was not answered.  Silently returning an empty result made a corrupt or
    half-initialised database look like a clean sheet.
    """
    from .coverage import note_stage_failure

    note_stage_failure("ioc-store")


def active_iocs(source: str | None = None, expired: bool = False) -> list[IocEntry]:
    """Return active IOC entries, optionally filtered by source.

    ``expired=True`` includes entries whose ``expires_at`` has passed.
    """
    query = "SELECT * FROM ioc_entries"
    params: tuple = ()
    if source:
        query += " WHERE source = ?"
        params = (source,)
    with get_connection() as conn:
        try:
            rows = conn.execute(query, params).fetchall()
        except sqlite3.OperationalError:
            _note_store_unavailable()
            return []
    entries = [_row_to_entry(r) for r in rows]
    if not expired:
        entries = [e for e in entries if not _is_expired(e.expires_at)]
    return entries


def has_upstream_repo_entries() -> bool:
    """True when the store carries at least one ``upstream_repo`` entry.

    A store with none is a *cold* federation channel for the U-series: it
    cannot answer U007/U008, so W012 names that rather than a miss.  An
    unreachable, unlocked or schema-less store is cold too, never an error:
    the reader is told the channel has nothing, not that the run failed.
    """
    try:
        with get_connection() as conn:
            row = conn.execute(
                "SELECT 1 FROM ioc_entries WHERE type = 'upstream_repo' LIMIT 1"
            ).fetchone()
    except sqlite3.Error:
        return False
    return row is not None


def all_ioc_sources() -> list[str]:
    """Return the distinct source names currently stored."""
    with get_connection() as conn:
        try:
            rows = conn.execute(
                "SELECT DISTINCT source FROM ioc_entries ORDER BY source"
            ).fetchall()
        except sqlite3.OperationalError:
            _note_store_unavailable()
            return []
    return [r["source"] for r in rows]


def _entry_to_match(entry: IocEntry) -> IocMatch:
    return IocMatch(
        type=entry.type,
        value=entry.value,
        source=entry.source,
        confidence=entry.confidence,
        provenance=entry.provenance,
        campaign=entry.campaign,
        added=entry.added,
        surface="",
        line=None,
        expired=_is_expired(entry.expires_at),
        shape=entry.shape,
        detail=entry.detail,
    )


#: SQLite's bind-parameter ceiling is 999 on older builds.
_MATCH_BATCH = 900


def match_many(type_: str, values) -> dict[str, list[IocMatch]]:
    """Batch form of :func:`match_ioc`: one query per 900 values.

    A diff can name hundreds of hosts, digests and packages; querying the
    store once per value is the N+1 shape the analysis path paid for every
    reviewed package.  The result is keyed by the *original* value, and every
    value that normalises to the same stored value gets the same matches.
    """
    originals: dict[str, list[str]] = {}
    for value in values:
        normalized = _normalize_value(type_, value)
        if normalized is not None:
            originals.setdefault(normalized, []).append(value)
    if not originals:
        return {}

    found: dict[str, list[IocMatch]] = {}
    normalized_values = list(originals)
    with get_connection() as conn:
        for start in range(0, len(normalized_values), _MATCH_BATCH):
            chunk = normalized_values[start:start + _MATCH_BATCH]
            placeholders = ",".join("?" * len(chunk))
            try:
                rows = conn.execute(
                    "SELECT * FROM ioc_entries "
                    f"WHERE type = ? AND value IN ({placeholders})",
                    (type_, *chunk),
                ).fetchall()
            except sqlite3.OperationalError:
                _note_store_unavailable()
                return {}
            for row in rows:
                entry = _row_to_entry(row)
                found.setdefault(entry.value, []).append(_entry_to_match(entry))

    out: dict[str, list[IocMatch]] = {}
    for normalized, sources in originals.items():
        matches = found.get(normalized, [])
        for original in sources:
            out[original] = matches
    return out


def match_domains(hosts) -> dict[str, list[IocMatch]]:
    """Batch form of :func:`match_domain` for a group of hosts."""
    variants = {host: _domain_variants(host) for host in hosts}
    all_variants = sorted({v for vs in variants.values() for v in vs})
    found = match_many("domain", all_variants)
    out: dict[str, list[IocMatch]] = {}
    for host, host_variants in variants.items():
        seen: set[tuple[str, str]] = set()
        matches: list[IocMatch] = []
        for variant in host_variants:
            for match in found.get(variant, ()):
                key = (match.value, match.source)
                if key in seen:
                    continue
                seen.add(key)
                matches.append(match)
        out[host] = matches
    return out


def match_hashes(digests) -> dict[str, list[IocMatch]]:
    return match_many("hash", digests)


def match_packages(names) -> dict[str, list[IocMatch]]:
    return match_many("package", names)


def match_file_paths(paths) -> dict[str, list[IocMatch]]:
    return match_many("file_path", paths)


def match_ioc(type_: str, value: str) -> list[IocMatch]:
    """Return all active IOC entries matching (*type_*, *value*).

    Domain matching uses the registered domain, hash matching is exact and
    case-insensitive, package matching is exact and case-insensitive.
    """
    normalized = _normalize_value(type_, value)
    if normalized is None:
        return []

    query = "SELECT * FROM ioc_entries WHERE type = ? AND value = ?"
    params = (type_, normalized)
    with get_connection() as conn:
        try:
            rows = conn.execute(query, params).fetchall()
        except sqlite3.OperationalError:
            _note_store_unavailable()
            return []

    return [_entry_to_match(_row_to_entry(row)) for row in rows]


def _domain_variants(host: str) -> set[str]:
    """Candidate domain forms to query for a host match.

    Includes the registered domain and the exact host so an indicator written
    as a full hostname still matches.
    """
    variants: set[str] = set()
    normalized = _normalize_domain(host)
    if normalized:
        variants.add(normalized)
    exact = host.lower().rstrip(".").split("://")[-1].split("/")[0].split("@")[-1].split(":")[0]
    if exact:
        try:
            exact = exact.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            pass
        variants.add(exact)
    return variants


def match_domain(host: str) -> list[IocMatch]:
    """Return active domain IOC matches for *host*."""
    matches: list[IocMatch] = []
    seen: set[tuple[str, str]] = set()
    for variant in _domain_variants(host):
        for m in match_ioc("domain", variant):
            key = (m.value, m.source)
            if key in seen:
                continue
            seen.add(key)
            matches.append(m)
    return matches


def match_hash(digest: str) -> list[IocMatch]:
    """Return active hash IOC matches for *digest*."""
    return match_ioc("hash", digest)


def match_package(name: str) -> list[IocMatch]:
    """Return active package IOC matches for *name*."""
    return match_ioc("package", name)


def match_file_path(path: str) -> list[IocMatch]:
    """Return active file_path IOC matches for *path*."""
    return match_ioc("file_path", path)


def match_upstream_repo(repo: str) -> list[IocMatch]:
    """Return active ``upstream_repo`` matches for a declared upstream.

    *repo* is the canonical ``host/owner/repo`` the U007/U008 federation feed
    must name exactly.  A miss is uninformative, as for every other type.
    """
    return match_ioc("upstream_repo", repo)


def match_upstream_manifest(value: str) -> list[IocMatch]:
    """Return active ``upstream_manifest`` matches for ``repo|version``.

    The local U-series builds the key from the declared ``url=`` and
    ``pkgver``; a match means a signed server-side scan observed a manifest
    delta for that exact upstream release.  A miss is uninformative.
    """
    return [match for match in match_ioc("upstream_manifest", value)
            if not match.expired]


def match_upstream_hash(value: str) -> list[IocMatch]:
    """Return active ``upstream_hash`` matches for one corroboration triple.

    *value* is ``url|version|checksum`` as the structural engine built it from
    the current recipe; a match means a signed feed observed that exact
    artifact at the vendor.  An expired entry no longer corroborates anything.
    A miss is uninformative, as for every other type.
    """
    return [match for match in match_ioc("upstream_hash", value)
            if not match.expired]


def active_patterns(source: str | None = None, expired: bool = False):
    """Return ``(entry, compiled)`` for every active pattern indicator.

    The pattern was safety-checked at import; it is compiled again here so a
    stored entry that somehow slipped through is dropped rather than run.
    """
    out = []
    for entry in active_iocs(source=source, expired=expired):
        if entry.type != "pkgbuild_pattern":
            continue
        compiled = compile_ioc_pattern(entry.value)
        if compiled is not None:
            out.append((entry, compiled))
    return out
