"""Wordlist step: validation and non-interactive selection."""
import pytest

from wifi_hacker import wordlist as wl


def test_validate_rejects_missing_file(tmp_path):
    ok, msg, count = wl.validate(str(tmp_path / "nope.txt"))
    assert not ok and "does not exist" in msg and count == 0


def test_validate_rejects_directory(tmp_path):
    ok, msg, _ = wl.validate(str(tmp_path))
    assert not ok and "directory" in msg


def test_validate_rejects_compressed(tmp_path):
    p = tmp_path / "rockyou.txt.gz"
    p.write_bytes(b"\x1f\x8b\x08")
    ok, msg, _ = wl.validate(str(p))
    assert not ok and "compressed" in msg


def test_validate_rejects_empty_and_binary(tmp_path):
    empty = tmp_path / "empty.txt"
    empty.write_text("\n\n\n")
    assert wl.validate(str(empty))[0] is False

    binary = tmp_path / "binary.bin"
    binary.write_bytes(b"\x00" * 4096)
    ok, msg, _ = wl.validate(str(binary))
    assert not ok


def test_validate_accepts_a_real_wordlist(tmp_path):
    p = tmp_path / "words.txt"
    p.write_text("password1\nqwerty123\niloveyou\nletmein99\n")
    ok, msg, count = wl.validate(str(p))
    assert ok and count == 4
    assert "looks good" in msg


def test_choose_non_interactive_uses_explicit(tmp_path):
    p = tmp_path / "words.txt"
    p.write_text("password1\nqwerty123\n")
    assert wl.choose(None, explicit=str(p), interactive=False) == str(p)


def test_choose_non_interactive_explicit_missing_exits(tmp_path):
    with pytest.raises(SystemExit):
        wl.choose(None, explicit=str(tmp_path / "missing.txt"), interactive=False)


def test_choose_non_interactive_generates_when_nothing_installed(monkeypatch):
    monkeypatch.setattr(wl, "find_system_wordlist", lambda: None)
    assert wl.choose(None, explicit=None, interactive=False) == "__generate__"


def test_choose_non_interactive_prefers_system_wordlist(tmp_path, monkeypatch):
    p = tmp_path / "rockyou.txt"
    p.write_text("password1\nqwerty123\n")
    monkeypatch.setattr(wl, "find_system_wordlist", lambda: str(p))
    assert wl.choose(None, explicit=None, interactive=False) == str(p)


def test_prompt_rejects_then_accepts(tmp_path, monkeypatch):
    good = tmp_path / "good.txt"
    good.write_text("password1\nqwerty123\n")
    answers = iter([str(tmp_path / "bad.txt"), str(good)])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    assert wl.prompt_for_wordlist() == str(good)


def test_prompt_supports_gen_sentinel(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda *_: "gen")
    assert wl.prompt_for_wordlist() == "__generate__"
