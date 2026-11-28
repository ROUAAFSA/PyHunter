import shutil
from collections import deque
from pathlib import Path

import pytest

from pyhunter import ui
from pyhunter.cli import main

ROOT = Path(__file__).resolve().parent.parent


class Scripted(ui.Ui):
    """Feeds pre-recorded answers; fails loudly if the flow asks more than expected."""

    def __init__(self, answers):
        self.answers = deque(answers)
        self.asked = []

    def _next(self, kind, message):
        self.asked.append((kind, message))
        if not self.answers:
            raise AssertionError(f"unexpected {kind} prompt: {message}")
        return self.answers.popleft()

    def select(self, message, choices, default=None):
        ans = self._next("select", message)
        keys = [k for k, _ in choices]
        if callable(ans):
            ans = ans(keys)
        assert ans in keys, f"{ans!r} not offered in {keys}"
        return ans

    def text(self, message, default=""):
        ans = self._next("text", message)
        return default if ans is None else ans

    def confirm(self, message, default=True):
        ans = self._next("confirm", message)
        return default if ans is None else ans

    def pause(self):
        pass


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    shutil.copytree(ROOT / "scenarios", tmp_path / "scenarios")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ui.webbrowser, "open", lambda *a, **k: True)
    return tmp_path


def first(suffix):
    return lambda keys: next(k for k in keys if k.endswith(suffix))


def test_menu_quits_and_banner_has_art(workdir, capsys):
    assert ui.interactive(Scripted(["quit"])) == 0
    out = capsys.readouterr().out
    assert "____" in out and "detect" in out and "Bye" in out


def test_no_arguments_without_terminal_prints_help(capsys):
    assert main([]) == 0
    assert "usage: pyhunter" in capsys.readouterr().out


def test_simulate_then_analyze_flow_creates_report(workdir, capsys):
    answers = [
        "simulate",
        first("sc04_benign.yaml"),   # scenario
        None,                        # output folder: default
        True,                        # analyze these files now?
        "skip",                      # enrichment
        None,                        # auth.log year: default
        None,                        # auth.log timezone: default (UTC)
        True,                        # create the HTML report?
        "quit",
    ]
    assert ui.interactive(Scripted(answers)) == 0
    assert (workdir / "out/sc04_benign/capture.pcap").exists()
    assert (workdir / "out/last_analysis.json").exists()
    assert (workdir / "out/report/report.html").exists()
    assert "Equivalent command" in capsys.readouterr().out


def test_capture_is_cancelled_without_lab_confirmation(workdir, monkeypatch, capsys):
    monkeypatch.setattr("pyhunter.capture.list_interfaces",
                        lambda: [{"name": "eth0", "description": "", "ip": "10.0.0.2"}])
    answers = ["capture", "eth0", "60", "", False, "quit"]  # last False = no lab confirmation
    assert ui.interactive(Scripted(answers)) == 0
    assert "cancelled" in capsys.readouterr().out.lower()
    assert not list((workdir / "out").glob("*.pcap")) if (workdir / "out").exists() else True


def test_errors_do_not_kill_the_menu(workdir, capsys):
    answers = ["analyze", "__none__", "__none__", "quit"]  # nothing to analyze
    assert ui.interactive(Scripted(answers)) == 0
    assert "Nothing to analyze" in capsys.readouterr().out


def test_blindspots_and_tune_flows(workdir, capsys):
    answers = ["blind", "BF-001", "tune", "BF-001", "scenarios", "quit"]
    assert ui.interactive(Scripted(answers)) == 0
    out = capsys.readouterr().out
    assert "BF-001" in out and "Recommended" in out


def test_find_files_skips_tool_folders(tmp_path):
    (tmp_path / "a.pcap").write_bytes(b"x")
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "b.pcap").write_bytes(b"x")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "c.pcap").write_bytes(b"x")
    names = {p.name for p in ui.find_files(["*.pcap"], [tmp_path])}
    assert names == {"a.pcap", "c.pcap"}


def test_hunter_art_shrinks_and_keeps_its_shape():
    from pyhunter.hunter_art import compact_art, full_art, shrink

    full, small = full_art(), compact_art()
    assert len(full) == 43 and max(map(len, full)) == 80
    assert len(small) == 22 and max(map(len, small)) <= 40
    assert any(ch not in " " for line in small for ch in line)
    assert shrink(["@@", "@@"], 2, 2, gain=1.0) == ["@"]


def test_banner_shows_hunter_only_on_wide_terminals(monkeypatch, capsys):
    monkeypatch.setattr(ui.console, "_width", 140, raising=False)
    monkeypatch.setattr(type(ui.console), "width", property(lambda self: 140))
    ui.banner()
    wide = capsys.readouterr().out
    monkeypatch.setattr(type(ui.console), "width", property(lambda self: 70))
    ui.banner()
    narrow = capsys.readouterr().out
    assert "%" in wide and "%" not in narrow  # the hunter art uses '%'; the logo does not
    assert "detect" in wide and "detect" in narrow


def test_about_screen_and_command(capsys):
    assert main(["about"]) == 0
    assert "TEK-UP" in capsys.readouterr().out
