import pytest

from trustsight.db import get_connection, get_package_id, init_db, upsert_package
from trustsight.novelty import (
    build_novelty_context,
    check_maintainer_novelty,
    check_url_novelty,
    normalize_url,
)


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr("trustsight.db.DATA_DIR", tmp_path)
    init_db()
    upsert_package("testpkg", "1.0")
    yield


def test_url_first_seen_globally(db):
    first_pkg, first_global = check_url_novelty("https://brandnew.com/pkg.tar.gz", 1)
    assert first_global is True
    assert first_pkg is True


def test_url_seen_again_same_package(db):
    check_url_novelty("https://example.com/pkg.tar.gz", 1)
    first_pkg, first_global = check_url_novelty("https://example.com/pkg.tar.gz", 1)
    assert first_global is False
    assert first_pkg is False  # first_seen_package_id=1 matches current package=1


def test_url_seen_different_package(db):
    check_url_novelty("https://example.com/pkg.tar.gz", 1)
    first_pkg, first_global = check_url_novelty("https://example.com/pkg.tar.gz", 2)
    assert first_global is False
    assert first_pkg is True


def test_maintainer_first_seen(db):
    result = check_maintainer_novelty("newdev", 1)
    assert result is True


def test_maintainer_already_seen(db):
    check_maintainer_novelty("knowndev", 1)
    result = check_maintainer_novelty("knowndev", 1)
    assert result is False


def test_maintainer_seen_different_package(db):
    upsert_package("otherpkg", "1.0")
    pid2 = get_package_id("otherpkg")
    check_maintainer_novelty("shareddev", 1)
    result = check_maintainer_novelty("shareddev", pid2)
    assert result is True


def test_build_novelty_context_url_added(db):
    ctx = build_novelty_context(["https://brandnew.com/pkg.tar.gz"], 1)
    assert ctx.url_first_seen_globally is True
    assert ctx.url_first_seen_in_this_package is True
    # The signal names the URL that made it true: a NOVELTY row without one
    # cannot be checked, and cannot be told from a comment artefact.
    assert ctx.url_first_seen_globally_url == "https://brandnew.com/pkg.tar.gz"
    assert ctx.url_first_seen_in_this_package_url == "https://brandnew.com/pkg.tar.gz"


def test_build_novelty_context_names_the_first_novel_url(db):
    urls = ["https://first.com/a.tar.gz", "https://second.com/b.tar.gz"]
    ctx = build_novelty_context(urls, 1)
    assert ctx.url_first_seen_globally_url == "https://first.com/a.tar.gz"
    assert ctx.url_first_seen_in_this_package_url == "https://first.com/a.tar.gz"


def test_build_novelty_context_skips_already_seen_url_in_the_name(db):
    check_url_novelty("https://existing.com/pkg.tar.gz", 1)
    urls = ["https://existing.com/pkg.tar.gz", "https://brandnew.com/new.tar.gz"]
    ctx = build_novelty_context(urls, 1)
    assert ctx.url_first_seen_globally_url == "https://brandnew.com/new.tar.gz"


def test_build_novelty_context_maintainer(db):
    ctx = build_novelty_context([], 1, maintainer="freshmaintainer")
    assert ctx.maintainer_first_seen_for_this_package is True


def test_build_novelty_context_no_changes(db):
    ctx = build_novelty_context([], 1)
    assert ctx.url_first_seen_globally is False
    assert ctx.url_first_seen_in_this_package is False
    assert ctx.maintainer_first_seen_for_this_package is False


def test_build_novelty_context_multiple_urls(db):
    urls = ["https://first.com/a.tar.gz", "https://second.com/b.tar.gz"]
    ctx = build_novelty_context(urls, 1)
    assert ctx.url_first_seen_globally is True
    assert ctx.url_first_seen_in_this_package is True


def test_build_novelty_context_some_already_seen(db):
    check_url_novelty("https://existing.com/pkg.tar.gz", 1)
    urls = ["https://existing.com/pkg.tar.gz", "https://brandnew.com/new.tar.gz"]
    ctx = build_novelty_context(urls, 1)
    assert ctx.url_first_seen_globally is True
    assert ctx.url_first_seen_in_this_package is True


def test_build_novelty_context_exempts_an_official_host(db):
    # hmmer: a new path on the project's own distribution host is a version
    # bump, not a new endpoint, so it must not carry the novelty prior.
    url = "https://eddylab.org/software/hmmer/hmmer-3.4.tar.gz"
    ctx = build_novelty_context(
        [url], 1, source_buckets={url: "official"}, record=True)
    assert ctx.url_first_seen_globally is False
    assert ctx.url_first_seen_in_this_package is False


def test_build_novelty_context_still_flags_an_unknown_host(db):
    url = "https://mirror.evil.test/hmmer-3.4.tar.gz"
    ctx = build_novelty_context(
        [url], 1, source_buckets={url: "unknown"})
    assert ctx.url_first_seen_globally is True
    assert ctx.url_first_seen_in_this_package is True


def test_url_tracking_increments_counter(db):
    url = "https://example.com/pkg.tar.gz"
    nurl = normalize_url(url)
    check_url_novelty(url, 1)
    check_url_novelty(url, 2)
    check_url_novelty(url, 3)
    with get_connection() as conn:
        row = conn.execute("SELECT total_uses FROM source_urls WHERE url = ?", (nurl,)).fetchone()
    assert row["total_uses"] == 3


# --- URL normalization ---

def test_normalize_strips_version():
    n = normalize_url("https://github.com/user/pro/archive/v2.0.0.tar.gz")
    assert "2.0.0" not in n


def test_normalize_strips_two_part_version():
    n = normalize_url("https://example.com/releases/1.2/file.tar.gz")
    assert "1.2" not in n


def test_normalize_deduplicates_version_templates():
    a = normalize_url("https://example.com/pkg/v2.0.0.tar.gz")
    b = normalize_url("https://example.com/pkg/v2.0.1.tar.gz")
    assert a == b


def test_normalize_strips_hash():
    n = normalize_url("https://example.com/pkg/abc123def456abc789abc123def456abc123def4.tar.gz")
    assert "HASH" in n


def test_normalize_strips_a_sha256_sized_path_hash():
    """A signed download URL can carry a 64-character hex path segment.

    Yandex Disk mints one per request, so every repack looked like a new
    source until the hash template covered sha256.
    """
    a = normalize_url(
        "https://downloader.disk.yandex.ru/disk/" + "a" * 64 + "/pkg.deb")
    b = normalize_url(
        "https://downloader.disk.yandex.ru/disk/" + "b" * 64 + "/pkg.deb")
    assert "HASH" in a
    assert a == b


def test_normalize_strips_date():
    n = normalize_url("https://example.com/snapshots/2024-03-15/file.tar.gz")
    assert "2024" not in n


def test_normalize_unchanged_simple_url():
    n = normalize_url("https://github.com/user/project.git")
    assert n == "https://github.com/user/project.git"


def test_normalize_version_bump_same_template():
    v1 = normalize_url("https://github.com/rust-lang/cargo/archive/0.80.0.tar.gz")
    v2 = normalize_url("https://github.com/rust-lang/cargo/archive/0.81.0.tar.gz")
    assert v1 == v2


def test_novelty_not_fired_on_version_bump(db):
    url_old = "https://github.com/user/proj/archive/v1.0.0.tar.gz"
    url_new = "https://github.com/user/proj/archive/v2.0.0.tar.gz"
    check_url_novelty(url_old, 1)
    first_pkg, first_global = check_url_novelty(url_new, 1)
    assert first_global is False
    assert first_pkg is False


# --- Database maturity (tier C gating) ---

def test_observation_count_starts_at_zero(db):
    from trustsight.db import count_observations

    assert count_observations() == 0


def test_observation_count_tracks_recorded_analyses(db):
    from trustsight.db import count_observations, insert_analysis

    pkg_id = get_package_id("testpkg")
    for i in range(3):
        insert_analysis(
            package_id=pkg_id, old_version="1.0", new_version=f"1.{i}",
            old_commit="a" * 40, new_commit="b" * 40, final_score=0,
            raw_diff="", fact_json="{}", triggered_rules=[],
        )
    assert count_observations() == 3


def test_build_novelty_context_populates_observation_count(db):
    """Regression: observation_count was never assigned, so maturity()
    always saw 0 and every tier C novelty weight scored zero."""
    from trustsight.db import insert_analysis

    pkg_id = get_package_id("testpkg")
    for i in range(5):
        insert_analysis(
            package_id=pkg_id, old_version="1.0", new_version=f"1.{i}",
            old_commit="a" * 40, new_commit="b" * 40, final_score=0,
            raw_diff="", fact_json="{}", triggered_rules=[],
        )

    ctx = build_novelty_context(["https://new.example.com/x.tar.gz"], pkg_id)
    assert ctx.observation_count == 5


def test_novelty_scores_zero_on_a_cold_database(db):
    """The cold-start guarantee: novelty must contribute nothing until
    the database has observations."""
    from trustsight.scoring import calculate_score

    pkg_id = get_package_id("testpkg")
    ctx = build_novelty_context(["https://brand-new.example.com/x.tar.gz"], pkg_id)
    assert ctx.url_first_seen_globally is True
    assert ctx.observation_count == 0

    config = {
        "severity_weights": {},
        "novelty_weights": {"url_first_globally": 15, "url_first_in_package": 10},
    }
    score, breakdown, _ = calculate_score([], {}, ctx, config)
    assert score == 0
    assert not [e for e in breakdown if e.rule_id == "NOVELTY"]


def test_novelty_contributes_once_database_is_warm(db):
    """The counterpart: with observations recorded, tier C is live."""
    from trustsight.db import insert_analysis
    from trustsight.scoring import calculate_score

    pkg_id = get_package_id("testpkg")
    for i in range(50):
        insert_analysis(
            package_id=pkg_id, old_version="1.0", new_version=f"1.{i}",
            old_commit="a" * 40, new_commit="b" * 40, final_score=0,
            raw_diff="", fact_json="{}", triggered_rules=[],
        )

    ctx = build_novelty_context(["https://brand-new.example.com/x.tar.gz"], pkg_id)
    assert ctx.observation_count == 50

    config = {
        "severity_weights": {},
        "novelty_weights": {"url_first_globally": 15, "url_first_in_package": 10},
    }
    score, breakdown, _ = calculate_score([], {}, ctx, config)
    assert score == 25
    assert [e for e in breakdown if e.rule_id == "NOVELTY"]


def test_observation_count_excludes_the_current_analysis(db):
    """Maturity is read before the current run is recorded, so a package
    is never counted as an observation of itself."""
    pkg_id = get_package_id("testpkg")
    ctx = build_novelty_context(["https://x.example.com/a.tar.gz"], pkg_id)
    assert ctx.observation_count == 0


# --- typosquat detection over the batched candidate query ---

def test_package_typosquat_target_finds_a_one_edit_squat(db):
    """A near-miss on a far more popular name is still caught.

    The candidate popularity lookup moved from one query per candidate to
    a single query, so this guards the detection itself rather than the
    plumbing underneath it.
    """
    from trustsight.db import record_dependency_names
    from trustsight.novelty import package_typosquat_target

    record_dependency_names(["openssl"] * 100)
    record_dependency_names(["openss1"])
    assert package_typosquat_target("openss1") == "openssl"


def test_package_typosquat_target_ignores_a_comparably_popular_name(db):
    """Popularity must be asymmetric before the rule fires."""
    from trustsight.db import record_dependency_names
    from trustsight.novelty import package_typosquat_target

    record_dependency_names(["openssl"] * 10)
    record_dependency_names(["openss1"] * 10)
    assert package_typosquat_target("openss1") is None


def test_package_typosquat_target_ignores_known_variant_suffixes(db):
    from trustsight.db import record_dependency_names
    from trustsight.novelty import package_typosquat_target

    record_dependency_names(["firefox"] * 100)
    assert package_typosquat_target("firefox-bin") is None


def test_package_typosquat_target_catches_a_transposition(db):
    from trustsight.db import record_dependency_names
    from trustsight.novelty import package_typosquat_target

    record_dependency_names(["systemd"] * 100)
    assert package_typosquat_target("sytsemd") == "systemd"


def test_package_typosquat_target_ignores_short_names(db):
    from trustsight.db import record_dependency_names
    from trustsight.novelty import package_typosquat_target

    record_dependency_names(["yay"] * 100)
    assert package_typosquat_target("yak") is None


def test_package_typosquat_target_needs_a_popular_candidate_for_an_unknown_name(db):
    """The 10x asymmetry must not vanish when the package was never observed.

    pkg_pop == 0 zeroed the threshold, so any candidate passed the
    popularity filter: a one-observation name read as "far more popular"
    than a package the corpus had never seen - exactly the names the check
    exists for.  The absolute candidate floor is the second guard: a
    candidate in the top-5000 by count can still be globally obscure.
    """
    from trustsight.db import record_dependency_names
    from trustsight.novelty import package_typosquat_target

    # A thin corpus: the candidate itself was observed only once.
    record_dependency_names(["openssl"])
    assert package_typosquat_target("openss1") is None

    # Still below the absolute floor of 100 observations.
    record_dependency_names(["openssl"] * 50)
    assert package_typosquat_target("openss1") is None

    # The check fires when the candidate genuinely clears the bar.
    record_dependency_names(["openssl"] * 100)
    assert package_typosquat_target("openss1") == "openssl"


def test_confusable_edit_fires_at_the_lower_floor(db):
    """A homoglyph/digit edit is a real typosquat shape, so a candidate at
    the absolute floor is enough."""
    from trustsight.db import record_dependency_names
    from trustsight.novelty import package_typosquat_match

    record_dependency_names(["openssl"] * 100)
    assert package_typosquat_match("openss1") == ("openssl", "confusable")
    assert package_typosquat_match("0penssl") == ("openssl", "confusable")


def test_plain_edit_needs_a_popular_candidate(db):
    """Two unrelated real words one edit apart must not fire on an obscure
    candidate.  `plow`/`glow` differ by one leading consonant, which no
    confusable set covers; it only becomes a finding against a genuinely
    popular name."""
    from trustsight.db import record_dependency_names
    from trustsight.novelty import package_typosquat_match

    record_dependency_names(["glow"] * 100)
    assert package_typosquat_match("plow") is None

    # The same plain edit against a far more popular name still fires:
    # safety over precision, at a higher popularity floor.
    record_dependency_names(["glow"] * 1000)
    assert package_typosquat_match("plow") == ("glow", "plain")


def test_insertion_typosquat_lands_in_the_plain_tier(db):
    """`cflash` for `clash` is a non-separator insertion, not a confusable
    edit; it needs the high floor like any other plain edit."""
    from trustsight.novelty import classify_typosquat_edit

    assert classify_typosquat_edit("cflash", "clash") == "plain"
    assert classify_typosquat_edit("sytsemd", "systemd") == "confusable"
    assert classify_typosquat_edit("cross-env", "crossenv") == "confusable"
    assert classify_typosquat_edit("python-pgmpy", "python-numpy") == "plain"


def test_build_novelty_context_is_read_only_by_default(db):
    """The same input against the same database gives the same answer.

    Novelty used to record every observation it looked at, so the first run
    wrote the URL and the second run returned a different context - a
    deterministic tool whose answer depended on how many times you asked.
    """
    url = "https://readonly.example/pkg.tar.gz"
    first = build_novelty_context([url], 1, maintainer="freshdev")
    second = build_novelty_context([url], 1, maintainer="freshdev")

    assert first.url_first_seen_globally is True
    assert second == first
    with get_connection() as conn:
        persisted = conn.execute(
            "SELECT COUNT(*) AS n FROM source_urls WHERE url = ?",
            (normalize_url(url),),
        ).fetchone()["n"]
    assert persisted == 0


def test_record_true_persists_the_observation(db):
    url = "https://recorded.example/pkg.tar.gz"
    build_novelty_context([url], 1, maintainer="freshdev", record=True)
    with get_connection() as conn:
        persisted = conn.execute(
            "SELECT COUNT(*) AS n FROM source_urls WHERE url = ?",
            (normalize_url(url),),
        ).fetchone()["n"]
    assert persisted == 1


# --- the text path names a source file the recipe added ----------------
#
# The change summary reported added source *hosts* only, so a non-URL
# `source=()` entry - a committed patch, a companion file - was invisible
# even after the diff summary started carrying file changes.

@pytest.fixture
def full_db(tmp_path, monkeypatch):
    """An isolated database and config for the full analysis path."""
    import trustsight.config as config

    monkeypatch.setattr("trustsight.db.DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "CONFIG_DIR", tmp_path / "config")
    config.ensure_default_configs()
    init_db()
    yield


_OLD_PKGBUILD = (
    "pkgname=p\npkgver=1\npkgrel=1\narch=('x86_64')\n"
    "source=(\n    'first.patch'\n)\n"
    "sha256sums=(\n    'aaa'\n)\n"
    "prepare() {\n    patch -p1 < \"$srcdir/first.patch\"\n}\n"
)
_NEW_PKGBUILD = (
    "pkgname=p\npkgver=1\npkgrel=1\narch=('x86_64')\n"
    "source=(\n    'first.patch'\n    'second.patch'\n)\n"
    "sha256sums=(\n    'aaa'\n    'bbb'\n)\n"
    "prepare() {\n    for p in \"$srcdir\"/*.patch; do\n"
    "        patch -p1 < \"$p\"\n    done\n}\n"
)


def test_analyze_text_reports_the_source_file_it_added(full_db):
    from trustsight.full_aur.analyze import TemporalContext, analyze_package_text

    fact = analyze_package_text(
        "p", _OLD_PKGBUILD, _NEW_PKGBUILD, maintainer="dev",
        temporal=TemporalContext(last_modified=1, source="git_commit"),
        record=False,
    )
    assert fact.diff_summary.files_changed == ["PKGBUILD"]
    assert any("source file(s) added" in c for c in fact.changes), fact.changes


# --- H029 over AUR popularity (the corpus watcher's typosquat signal) -------


def test_typosquat_uses_aur_popularity_candidates():
    from trustsight.novelty import package_typosquat_match

    candidates = [("yay", 2649), ("paru", 1260), ("brave-bin", 1034)]
    assert package_typosquat_match(
        "yyay", candidates=candidates, self_popularity=0) == ("yay", "plain")
    assert package_typosquat_match(
        "parru", candidates=candidates, self_popularity=0) == ("paru", "plain")
    assert package_typosquat_match(
        "yau", candidates=candidates, self_popularity=0) == ("yay", "plain")


def test_typosquat_ignores_a_legitimate_variant_family():
    """A maintainer's own variant names must never read as typosquats."""
    from trustsight.novelty import package_typosquat_match

    # The upstream project has too few votes to be a candidate floor.
    assert package_typosquat_match(
        "koboldcpp-cuda", candidates=[("koboldcpp", 7)], self_popularity=7
    ) is None
    # Even against a popular name, a variant of the *same* project is not a
    # clone: the known suffix is stripped before comparison.
    assert package_typosquat_match(
        "yay-bin", candidates=[("yay", 2649)], self_popularity=0
    ) is None


def test_typosquat_popularity_path_keeps_a_three_char_floor():
    from trustsight.novelty import package_typosquat_match

    candidates = [("yay", 2649)]
    assert package_typosquat_match(
        "ya", candidates=candidates, self_popularity=0) is None
    assert package_typosquat_match(
        "yau", candidates=candidates, self_popularity=0) == ("yay", "plain")


def test_normalize_url_strips_bare_versions():
    from trustsight.novelty import normalize_url

    a = normalize_url("https://github.com/o/hihat/archive/refs/tags/2.6.0.tar.gz")
    b = normalize_url("https://github.com/o/hihat/archive/refs/tags/2.7.0.tar.gz")
    assert a == b
    c = normalize_url("https://huggingface.co/u/llavon-ime-v2-250m/resolve/main/m.gguf")
    d = normalize_url("https://huggingface.co/u/llavon-ime-v3-250m/resolve/main/m.gguf")
    assert c == d
