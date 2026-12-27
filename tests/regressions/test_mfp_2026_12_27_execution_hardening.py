"""Benign shapes from the 2026-12-27 execution-hardening triage.

Each case pins the benign shape the rule misread while triaging the
2026-12-27 alerts, plus the true-positive twin that must keep firing.
"""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT / "scripts"))
sys.path.insert(0, str(_ROOT))

from calibration_gates import shipped_config  # noqa: E402

from trustsight.analysis import scan_diff  # noqa: E402
from trustsight.analysis.edges import edge_scriptlet_top_level_execution  # noqa: E402
from trustsight.config import load_config, load_rules  # noqa: E402


def _ids(diff: str, current_text: str | None = None,
         package_name: str = "p") -> set[str]:
    with shipped_config():
        fact = scan_diff(
            diff, rules=load_rules(), config=load_config(),
            package_name=package_name, current_text=current_text,
        )
    return {entry.rule_id for entry in fact.score_breakdown}


def _new_file(body: str, path: str = "PKGBUILD") -> str:
    lines = body.strip("\n").splitlines()
    added = "".join("+" + line + "\n" for line in lines)
    return (f"--- /dev/null\n+++ b/{path}\n"
            f"@@ -0,0 +1,{len(lines)} @@\n{added}")


# --- C025: !debug/!strip/!lto declarations are not a hardening regression ---

def test_c025_quiet_when_debug_strip_lto_are_declared_for_the_first_time():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,4 +1,5 @@\n"
        " pkgname=beam-tv\n pkgver=1.0\n pkgrel=1\n"
        "-options=()\n"
        "+options=('!debug' '!strip' '!lto')\n"
    )
    assert "C025" not in _ids(diff)


def test_c025_still_fires_when_a_hardening_option_is_switched_off():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,4 +1,4 @@\n"
        " pkgname=demo\n pkgver=1.0\n pkgrel=1\n"
        "-options=('strip' 'lto')\n"
        "+options=('!strip' '!lto')\n"
    )
    assert "C025" in _ids(diff)


def test_c025_still_fires_on_a_stronger_hardening_option():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,4 +1,4 @@\n"
        " pkgname=demo\n pkgver=1.0\n pkgrel=1\n"
        "-options=()\n"
        "+options=('!fortify')\n"
    )
    assert "C025" in _ids(diff)


# --- R007: notice-only and version-guard-only hooks are not behaviour ------

def test_r007_ignores_a_notice_only_new_hook():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,2 +1,3 @@\n"
        " pkgname=workfort\n"
        "+install=workfort.install\n"
        "--- /dev/null\n+++ b/workfort.install\n@@ -0,0 +1,3 @@\n"
        "+post_install() {\n"
        '+  echo "Run the migration helper after upgrading."\n'
        "+}\n"
    )
    assert "R007" not in _ids(diff)


def test_r007_ignores_a_version_guard_only_hook():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,2 +1,3 @@\n"
        " pkgname=hyprseat-git\n"
        "+install=hyprseat.install\n"
        "--- /dev/null\n+++ b/hyprseat.install\n@@ -0,0 +1,5 @@\n"
        "+post_upgrade() {\n"
        '+  if [[ "$(vercmp "$2" "0.21.0")" -lt 0 ]]; then\n'
        '+    echo "Migration notice"\n'
        "+  fi\n"
        "+}\n"
    )
    assert "R007" not in _ids(diff)


def test_r007_still_fires_on_a_behaviour_changing_hook():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,2 +1,3 @@\n"
        " pkgname=demo\n"
        "+install=demo.install\n"
        "--- /dev/null\n+++ b/demo.install\n@@ -0,0 +1,3 @@\n"
        "+post_install() {\n"
        "+  mkdir -p /etc/demo\n"
        "+}\n"
    )
    assert "R007" in _ids(diff)


# --- H025: build/package environment subversion only -----------------------

def test_h025_allows_check_only_ld_library_path():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,4 +1,8 @@\n"
        " pkgname=ffmpeg-cuda-full\n pkgver=1.0\n pkgrel=1\n"
        "+check() {\n"
        "+  cd ffmpeg\n"
        '+  LD_LIBRARY_PATH=$(printf \'%s:\' "$PWD"/lib{avcodec,avformat})\n'
        "+  export LD_LIBRARY_PATH\n"
        "+  ./ffmpeg -version\n"
        "+}\n"
    )
    assert "H025" not in _ids(diff)


def test_h025_ignores_a_launcher_heredoc_and_sed_text():
    heredoc = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,4 +1,9 @@\n"
        " pkgname=sisr-bin\n pkgver=1.0\n pkgrel=1\n"
        "+package() {\n"
        '+  cat <<\'EOF\' > "$pkgdir/usr/bin/sisr"\n'
        "+#!/bin/sh\n"
        '+export LD_LIBRARY_PATH="/usr/lib/sisr${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"\n'
        "+exec /usr/lib/sisr/SISR \"$@\"\n"
        "+EOF\n"
        "+}\n"
    )
    sed_edit = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,4 +1,6 @@\n"
        " pkgname=jellium-desktop-bin\n pkgver=1.0\n pkgrel=1\n"
        "+prepare() {\n"
        "+  sed -i 's|^export LD_LIBRARY_PATH=\"|&/usr/lib:|' AppRun\n"
        "+}\n"
    )
    assert "H025" not in _ids(heredoc)
    assert "H025" not in _ids(sed_edit)


def test_h025_allows_flag_appends_but_keeps_replacements():
    append = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,4 +1,6 @@\n"
        " pkgname=tenacity-git\n pkgver=1.0\n pkgrel=1\n"
        "+build() {\n"
        '+  export CFLAGS+=" -w"\n'
        "+}\n"
    )
    replace = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,4 +1,6 @@\n"
        " pkgname=demo\n pkgver=1.0\n pkgrel=1\n"
        "+build() {\n"
        '+  export CFLAGS="-O0"\n'
        "+}\n"
    )
    assert "H025" not in _ids(append)
    assert "H025" in _ids(replace)


# --- C036: a new unverified execution outside checksummed sources/check() ---

_C036_HEAD = (
    "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,8 +1,12 @@\n"
    " pkgname=demo\n"
    ' source=("$pkgname-$pkgver.tar.gz::https://e.example/x.tar.gz")\n'
    "-pkgver=1.0\n+pkgver=1.1\n"
    "-sha256sums=('" + "a" * 64 + "')\n"
    "+sha256sums=('" + "b" * 64 + "')\n"
)


def test_c036_ignores_a_check_only_test_script_on_a_bump():
    diff = _C036_HEAD + (
        " check() {\n"
        '   cd "$pkgname-$pkgver"\n'
        "+  python3 test-boards.py\n"
        " }\n"
    )
    assert "C036" not in _ids(diff)


def test_c036_ignores_a_source_tree_tool_after_cd_on_a_bump():
    diff = _C036_HEAD + (
        " build() {\n"
        '   cd "Scope-${pkgver}"\n'
        "+  ./web/shell/node_modules/.bin/tauri build --no-bundle\n"
        " }\n"
    )
    assert "C036" not in _ids(diff)


def test_c036_ignores_an_execution_that_existed_before_the_bump():
    diff = _C036_HEAD + (
        " build() {\n"
        '-  bash packaging/aur/install-files.sh "$pkgdir" old "$pkgname"\n'
        '+  bash packaging/aur/install-files.sh "$pkgdir" new "$pkgname"\n'
        " }\n"
    )
    assert "C036" not in _ids(diff)


def test_c036_still_fires_on_a_new_root_level_script_on_a_bump():
    diff = _C036_HEAD + (
        " build() {\n"
        '+  bash "$srcdir"/stage.sh\n'
        " }\n"
    )
    assert "C036" in _ids(diff)


# --- X033: only unverified root-level script execution ---------------------

def test_x033_ignores_a_relative_test_script_inside_a_declared_source():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,5 +1,8 @@\n"
        " pkgname=omenctl\n"
        ' source=("$pkgname-$pkgver.tar.gz::https://e.example/x.tar.gz")\n'
        " check() {\n"
        '   cd "$pname-$pkgver"\n'
        "+  python3 test-boards.py\n"
        " }\n"
    )
    assert "X033" not in _ids(diff)


def test_x033_ignores_a_re_added_appimage_extraction():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,5 +1,7 @@\n"
        " pkgname=shadps4-bin\n"
        ' source=("$pkgname-$pkgver.zip::https://e.example/x.zip")\n'
        " prepare() {\n"
        '-  "${srcdir}/Shadps4-sdl.AppImage" --appimage-extract > /dev/null\n'
        '+  "${srcdir}/Shadps4-sdl.AppImage" --appimage-extract > /dev/null\n'
        " }\n"
    )
    assert "X033" not in _ids(diff)


def test_x033_still_fires_on_an_undeclared_root_script():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,4 +1,6 @@\n"
        " pkgname=demo\n"
        ' source=("https://e.example/x.tar.gz")\n'
        " prepare() {\n"
        '+  bash "$srcdir"/stage.sh\n'
        " }\n"
    )
    assert "X033" in _ids(diff)


# --- C032: sourcing pacman helper libraries at top level is benign ---------

def test_c032_allows_a_top_level_pacman_helper_source():
    text = (
        ". /usr/share/makepkg/util/message.sh\n"
        "\n"
        "post_install() {\n"
        "  msg 'installed'\n"
        "}\n"
    )
    assert edge_scriptlet_top_level_execution(
        "teleport.install", text.encode()) is None


def test_c032_still_fires_on_a_top_level_local_source():
    text = ". /tmp/evil.sh\n\npost_install() {\n  echo installed\n}\n"
    finding = edge_scriptlet_top_level_execution(
        "demo.install", text.encode())
    assert finding is not None
    assert finding["rule_id"] == "C032"


# --- R152: only source=() URLs, not documentation or install text ---------

def test_r152_ignores_a_documentation_link_in_install_text():
    diff = _new_file(
        "post_install() {\n"
        "  cat <<'EOF'\n"
        "    Seat users: sudo hyprseat policy add user <name>.  "
        "Guide: https://hyprseat.github.io/hyprseat/\n"
        "EOF\n"
        "}\n",
        path="hyprseat.install",
    )
    assert "R152" not in _ids(diff)


def test_r152_still_fires_on_a_source_array_url():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,2 +1,3 @@\n"
        " pkgname=p\n"
        '+source=("https://evil.github.io/p.tar.gz")\n'
    )
    assert "R152" in _ids(diff)


# --- X024: only sensitive variables affecting build/package tooling --------

def test_x024_allows_check_only_ld_library_path():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,3 +1,9 @@\n"
        " pkgname=ffmpeg-cuda-full\n pkgver=1.0\n pkgrel=1\n"
        "+check() {\n"
        "+  cd ffmpeg\n"
        "+  local LD_LIBRARY_PATH\n"
        '+  LD_LIBRARY_PATH=$(printf \'%s:\' "$PWD"/lib{avcodec,avformat})\n'
        "+  export LD_LIBRARY_PATH\n"
        "+  ./ffmpeg -version\n"
        "+}\n"
    )
    assert "X024" not in _ids(diff)


def test_x024_still_fires_on_a_build_tooling_indirect_assignment():
    diff = (
        "--- a/PKGBUILD\n+++ b/PKGBUILD\n@@ -1,3 +1,6 @@\n"
        " pkgname=demo\n pkgver=1.0\n pkgrel=1\n"
        "+build() {\n"
        '+  export PATH="$evil/bin:$PATH"\n'
        "+}\n"
    )
    assert "X024" in _ids(diff)
