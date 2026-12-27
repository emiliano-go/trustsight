"""Representative benign cases from the 27/12/2026 identity/signing triage."""

from __future__ import annotations

import copy

import pytest

from trustsight.analysis import scan_diff
from trustsight.analysis.composition import naming_cluster_annotation
from trustsight.analysis.temporal import t_key_findings, t_key_rotation
from trustsight.config import load_config
from trustsight.db import (
    init_db,
    record_dependency_names,
    record_observed_key,
)
from trustsight.deps import is_related_claim
from trustsight.rules import load_rules


def _ids(diff: str, current_text: str | None = None, package: str = "demo",
         code_rules: dict[str, bool] | None = None) -> set[str]:
    config = copy.deepcopy(load_config())
    if code_rules:
        config.setdefault("code_rules", {}).update(code_rules)
    fact = scan_diff(
        diff, rules=load_rules(), config=config, package_name=package,
        current_text=current_text,
    )
    return {entry.rule_id for entry in fact.score_breakdown}


def _stub(rule_id: str, severity: str = "INFO") -> dict:
    return {"rule_id": rule_id, "name": rule_id, "severity": severity}


def test_h098_requires_behaviour_not_duplicate_identity_rules():
    assert naming_cluster_annotation([
        _stub("D004", "HIGH"), _stub("H064", "HIGH"), _stub("H015"),
    ]) is None
    assert naming_cluster_annotation([
        _stub("U003", "MEDIUM"), _stub("U011", "MEDIUM"),
    ]) is None
    hit = naming_cluster_annotation([
        _stub("H029", "HIGH"), _stub("H017", "HIGH"),
    ])
    assert hit and hit["rule_id"] == "H098"


@pytest.mark.parametrize("pkg,claimed,recipe", [
    (
        "dsh-bin", "deepseek-harness",
        "pkgname=dsh-bin\npkgdesc='DeepSeek Harness: Everything is a Plugin'\n"
        "url='https://github.com/deepseek-ai/deepseek-harness'\n",
    ),
    (
        "nordix-optimized-ananicy-cpp", "ananicy-cpp",
        "pkgname=nordix-optimized-ananicy-cpp\n",
    ),
    (
        "qhostty", "ghostty-terminfo",
        "pkgname=qhostty\npkgdesc='Native Qt frontend for the Ghostty "
        "terminal core'\n# install the Ghostty terminfo and shell integration\n",
    ),
    (
        "open-quickshare", "r-quick-share",
        "pkgname=open-quickshare\n"
        "pkgdesc='Complete Quick Share implementation for Linux'\n",
    ),
    (
        "grok-bot", "sand",
        "pkgname=grok-bot\n"
        "# upstream feed https://api2.cursor.sh/updates/linux-x64/sand/0.0.0\n"
        "package() { ln -s grok-bot \"$pkgdir/usr/bin/sand\"; }\n",
    ),
    (
        "niri-git", "wayland-compositor",
        "pkgname=niri-git\n",
    ),
])
def test_related_provides_claims_are_not_hijacks(pkg, claimed, recipe):
    assert is_related_claim(claimed, pkg, recipe)


def test_unrelated_established_provides_is_still_a_hijack(monkeypatch):
    monkeypatch.setattr(
        "trustsight.analysis.dependencies.is_established_package",
        lambda name: name == "openssl",
    )
    monkeypatch.setattr(
        "trustsight.analysis.dependencies.dependency_observation_count",
        lambda name: 0,
    )
    old = "pkgname=mypkg\npkgver=1\npkgdesc='a small tool'\n"
    new = (
        "pkgname=mypkg\npkgver=1\npkgdesc='a small tool'\n"
        "provides=('openssl')\n"
    )
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,3 +1,4 @@\n"
        " pkgname=mypkg\n pkgver=1\n pkgdesc='a small tool'\n"
        "+provides=('openssl')\n"
    )
    ids = _ids(diff, new, "mypkg", {"D004": True, "H064": True})
    assert {"D004", "H064"} <= ids


@pytest.mark.parametrize("pkg,claimed,recipe", [
    (
        "dsh-bin", "deepseek-harness",
        "pkgname=dsh-bin\npkgdesc='DeepSeek Harness: Everything is a Plugin'\n"
        "url='https://github.com/deepseek-ai/deepseek-harness'\n",
    ),
    (
        "open-quickshare", "r-quick-share",
        "pkgname=open-quickshare\n"
        "pkgdesc='Complete Quick Share implementation for Linux'\n",
    ),
])
def test_d004_h064_silent_for_related_claim(monkeypatch, pkg, claimed, recipe):
    monkeypatch.setattr(
        "trustsight.analysis.dependencies.is_established_package",
        lambda name: name == claimed,
    )
    monkeypatch.setattr(
        "trustsight.analysis.dependencies.dependency_observation_count",
        lambda name: 0,
    )
    new = recipe + f"provides=('{claimed}')\n"
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,2 +1,3 @@\n"
        " pkgname=" + pkg + "\n pkgver=1\n"
        f"+provides=('{claimed}')\n"
    )
    ids = _ids(diff, new, pkg, {"D004": True, "H064": True})
    assert "D004" not in ids and "H064" not in ids


def test_d002_ignores_name_confirmed_by_upstream_manifest(tmp_path, monkeypatch):
    monkeypatch.setattr("trustsight.db.DATA_DIR", tmp_path)
    init_db()
    record_dependency_names(["glibc", "python-pip"] * 10)
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,3 +1,4 @@\n"
        " pkgname=python-sigstore\n pkgver=1\n"
        "+depends=('python-id')\n"
        "--- /dev/null\n+++ b/upstream/requirements.txt\n"
        "@@ -0,0 +1,1 @@\n"
        "+id==1.0\n"
    )
    current = "pkgname=python-sigstore\npkgver=1\ndepends=('python-id')\n"
    ids = _ids(diff, current, "python-sigstore",
               {"D001": True, "D002": True})
    assert "D002" not in ids and "D001" not in ids


def test_c021_ignores_routine_checkdepends_cleanup_while_check_remains():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -2,5 +2,5 @@\n"
        " pkgver=1\n"
        "-checkdepends=('dbus' 'fish' 'git')\n"
        " build() {\n"
        "-  make\n"
        "+  make all\n"
        " }\n"
        " check() {\n"
        "-  go test ./...\n"
        "+  go test ./internal/...\n"
        " }\n"
    )
    current = (
        "pkgname=beam-tv\npkgver=1\nbuild() { make all; }\n"
        "check() { go test ./internal/...; }\n"
    )
    assert "C021" not in _ids(diff, current, "beam-tv")


def test_c021_ignores_test_removal_without_real_build_change():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -2,8 +2,4 @@\n"
        " pkgver=1\n"
        "-checkdepends=('python-nose')\n"
        " source=('https://example.test/pkg.tar.gz')\n"
        " build() {\n"
        "   make\n"
        " }\n"
        "-check() {\n"
        "-  nosetests\n"
        "-}\n"
    )
    current = (
        "pkgname=python-pytest-astropy\npkgver=1\n"
        "source=('https://example.test/pkg.tar.gz')\n"
        "build() { make; }\n"
    )
    assert "C021" not in _ids(diff, current, "python-pytest-astropy")


def test_c021_fires_when_tests_removed_with_substantive_build_change():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -2,7 +2,4 @@\n"
        " pkgver=1\n"
        "-checkdepends=('python-pytest')\n"
        " build() {\n"
        "-  make\n"
        "+  make all\n"
        " }\n"
        "-check() {\n"
        "-  pytest\n"
        "-}\n"
    )
    current = "pkgname=demo\npkgver=1\nbuild() { make all; }\n"
    assert "C021" in _ids(diff, current, "demo")


@pytest.fixture
def identity_db(tmp_path, monkeypatch):
    monkeypatch.setattr("trustsight.db.DATA_DIR", tmp_path)
    init_db()
    record_observed_key("KNOWNKEY0000000000")
    yield


def test_t001_allows_signed_upstream_release_key_without_risk(identity_db):
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,2 +1,3 @@\n"
        " pkgname=demo\n pkgver=1\n"
        "+validpgpkeys=('ABCDEF0123456789ABCDEF0123456789ABCDEF01')\n"
    )
    current = (
        "pkgname=demo\npkgver=1\n"
        "source=('https://example.test/demo.tar.gz{,.sig}')\n"
        "validpgpkeys=('ABCDEF0123456789ABCDEF0123456789ABCDEF01')\n"
    )
    change = {"pgp_keys": {"gained": [
        "ABCDEF0123456789ABCDEF0123456789ABCDEF01"]}}
    assert t_key_findings(
        change, None, diff_text=diff, current_text=current,
        maintainer_changed=False,
    ) == []
    assert t_key_findings(
        change, None, diff_text=diff, current_text=current,
        maintainer_changed=True,
    )


def test_t003_and_h078_allow_documented_key_rotation():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,3 +1,3 @@\n"
        " pkgname=demo\n"
        "-validpgpkeys=('AAAA1111BBBB2222CCCC3333DDDD4444'  # Alice <a@example.test>)\n"
        "+validpgpkeys=('EEEE5555FFFF6666AAAA7777BBBB8888'  # Alice <a@example.test>)\n"
        " pkgver=1\n"
    )
    change = {"pgp_keys": {
        "gained": ["EEEE5555FFFF6666AAAA7777BBBB8888"],
        "lost": ["AAAA1111BBBB2222CCCC3333DDDD4444"],
    }}
    assert t_key_rotation(change, diff_text=diff) == []
    current = (
        "pkgname=demo\npkgver=1\n"
        "validpgpkeys=('EEEE5555FFFF6666AAAA7777BBBB8888'  # Alice <a@example.test>)\n"
    )
    ids = _ids(diff, current, "demo")
    assert "H078" not in ids
    undocumented = diff.replace("# Alice <a@example.test>", "# Bob <b@example.test>", 1)
    assert "H078" in _ids(undocumented, current, "demo")
    assert t_key_rotation(change, diff_text=undocumented)


def test_t004_and_h078_allow_documented_rotation_with_remaining_vouch():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,5 +1,5 @@\n"
        " pkgname=demo\n"
        " validpgpkeys=('1111111111111111'  # Alice\n"
        "-            '2222222222222222'  # Carol)\n"
        "+            '3333333333333333'  # Carol)\n"
        " pkgver=1\n"
    )
    current = (
        "pkgname=demo\npkgver=1\n"
        "validpgpkeys=('1111111111111111'  # Alice\n"
        "            '3333333333333333'  # Carol)\n"
    )
    ids = _ids(diff, current, "demo")
    assert "T004" not in ids and "H078" not in ids
    undocumented = diff.replace(
        "+            '3333333333333333'  # Carol)",
        "+            '3333333333333333'  # Mallory)",
    )
    ids = _ids(undocumented, current, "demo")
    assert "T004" in ids and "H078" in ids


def test_h078_allows_signed_source_key_addition_without_risk():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,4 +1,4 @@\n"
        " pkgname=demo\n"
        "-validpgpkeys=('1111111111111111')\n"
        "+validpgpkeys=('1111111111111111' '2222222222222222')\n"
    )
    current = (
        "pkgname=demo\npkgver=1\n"
        "source=('git+https://example.test/demo#tag=v1?signed')\n"
        "validpgpkeys=('1111111111111111' '2222222222222222')\n"
    )
    assert "H078" not in _ids(diff, current, "demo")
