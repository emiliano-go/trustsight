"""trustsight preinstall: a read-only remote scanner (never installs)."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from trustsight.cli import app
from trustsight.cli import preinstall as pre
from trustsight.schema import DiffSummary, PackageFact

runner = CliRunner()


def _fact(package="demo") -> PackageFact:
    return PackageFact(
        package_name=package,
        old_version="",
        new_version="1.0-1",
        diff_summary=DiffSummary(files_changed=["PKGBUILD"]),
        score_breakdown=[],
        final_score=0,
        risk="Low",
        coverage_gaps=[],
        changes=[],
    )


@pytest.fixture
def isolated(monkeypatch):
    monkeypatch.setattr(pre, "ensure_default_configs", lambda: None)
    monkeypatch.setattr(pre, "init_db", lambda: None)
    monkeypatch.setattr(pre, "load_config", lambda: {})
    monkeypatch.setattr(pre, "maybe_auto_import_seed", lambda **k: None)
    import trustsight.discovery as discovery
    monkeypatch.setattr(discovery, "get_all_installed", lambda: {})
    monkeypatch.setattr(discovery, "get_aur_package_info",
                        lambda names: {n: {"Name": n} for n in names})
    return monkeypatch


def test_uninstalled_is_accepted_and_uses_whole_recipe(isolated):
    calls = []

    def fake_analyze(package, **kwargs):
        calls.append((package, kwargs))
        return _fact(package)

    isolated.setattr(pre, "analyze_package", fake_analyze)
    result = runner.invoke(app, ["preinstall", "brand-new", "--json"])
    assert result.exit_code == 0, result.output
    assert calls and calls[0][0] == "brand-new"
    assert calls[0][1]["full_recipe"] is True
    assert calls[0][1]["record"] is False
    body = json.loads(result.output)
    assert body["package"] == "brand-new"


def test_installed_package_uses_the_diff_by_default(isolated):
    calls = []

    def fake_analyze(package, **kwargs):
        calls.append(kwargs)
        return _fact(package)

    import trustsight.discovery as discovery
    isolated.setattr(discovery, "get_all_installed",
                     lambda: {"demo": {"Name": "demo"}})
    isolated.setattr(pre, "analyze_package", fake_analyze)
    result = runner.invoke(app, ["preinstall", "demo", "--json"])
    assert result.exit_code == 0, result.output
    assert calls[0]["full_recipe"] is False


def test_missing_from_aur_and_not_installed_exits_2(isolated):
    import trustsight.discovery as discovery
    isolated.setattr(discovery, "get_aur_package_info", lambda names: {})
    result = runner.invoke(app, ["preinstall", "nope"])
    assert result.exit_code == 2


def test_analysis_failure_exits_2(isolated):
    def boom(package, **kwargs):
        raise RuntimeError("clone failed")

    isolated.setattr(pre, "analyze_package", boom)
    result = runner.invoke(app, ["preinstall", "demo"])
    assert result.exit_code == 2


def test_seed_auto_import_gets_a_progress_factory(isolated):
    """The auto seed pull downloads; preinstall must offer it a bar.

    ``--json`` keeps the same factory but disables it, because the bar
    would be terminal noise beside a JSON document.
    """
    import trustsight.sandbox.render_client as render_client

    # This test forces use_rich_progress() on, which also enables the
    # analysis spinner; keep it from starting a real render worker.
    isolated.setattr(render_client, "start_progress", lambda *a, **k: None)
    isolated.setattr(render_client, "update_progress", lambda *a, **k: None)
    isolated.setattr(render_client, "stop_progress", lambda *a, **k: None)
    calls = []
    isolated.setattr(
        pre, "maybe_auto_import_seed", lambda **kwargs: calls.append(kwargs))
    isolated.setattr(pre, "use_rich_progress", lambda: True)
    seen_enabled = []
    isolated.setattr(
        pre, "download_progress",
        lambda description, *, enabled=True: seen_enabled.append(enabled))
    isolated.setattr(
        pre, "analyze_package", lambda package, **kwargs: _fact(package))

    assert runner.invoke(app, ["preinstall", "demo"]).exit_code == 0
    assert runner.invoke(app, ["preinstall", "demo", "--json"]).exit_code == 0

    assert callable(calls[0]["progress"])
    assert callable(calls[1]["progress"])
    calls[0]["progress"]("Downloading baseline-seed.tar.gz...")
    assert seen_enabled[-1] is True
    calls[1]["progress"]("Downloading baseline-seed.tar.gz...")
    assert seen_enabled[-1] is False


def test_analysis_draws_progress_and_stops_it_before_the_verdict(isolated):
    """The bar names the package and is gone before the report is printed."""
    import trustsight.sandbox.render_client as render_client

    calls = []
    isolated.setattr(
        render_client, "start_progress",
        lambda task_id, description, **kwargs: calls.append(
            ("start", task_id, description)))
    isolated.setattr(
        render_client, "update_progress",
        lambda task_id, **kwargs: calls.append(
            ("update", task_id, kwargs.get("description"))))
    isolated.setattr(
        render_client, "stop_progress",
        lambda task_id: calls.append(("stop", task_id, None)))
    isolated.setattr(pre, "use_rich_progress", lambda: True)
    isolated.setattr(
        pre, "analyze_package", lambda package, **kwargs: _fact(package))

    result = runner.invoke(app, ["preinstall", "demo"])

    assert result.exit_code == 0, result.output
    assert calls[0][0] == "start"
    assert "demo" in calls[0][2]
    assert any(
        kind == "update" and description and "Analysing demo" in description
        for kind, _task, description in calls
    )
    assert calls[-1][0] == "stop"


def test_preinstall_is_registered():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "preinstall" in result.output


def test_a_package_name_cannot_inject_terminal_escapes(isolated, monkeypatch):
    """The name is echoed back on the not-found path; it must be inert."""
    import trustsight.discovery as discovery

    monkeypatch.setattr(discovery, "get_aur_package_info", lambda names: {})
    result = runner.invoke(app, ["preinstall", "evil\x1b[31mPWN"])
    assert result.exit_code == 2
    assert "\x1b" not in result.output
