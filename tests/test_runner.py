from wifi_hacker.runner import CommandRunner


def test_dry_run_never_executes():
    r = CommandRunner(dry_run=True, verbose=False)
    res = r.run(["rm", "-rf", "/definitely/not/here"])
    assert res.ok and res.stderr == "dry-run"
    assert len(r.history) == 1


def test_missing_binary_reports_127():
    r = CommandRunner(verbose=False)
    res = r.run(["definitely-not-a-real-binary-xyz"])
    assert res.returncode == 127
    assert "definitely-not-a-real-binary-xyz" in res.pretty()


def test_timeout_is_handled():
    r = CommandRunner(verbose=False)
    res = r.run(["sleep", "5"], timeout=0.2)
    assert res.returncode == 124


def test_which_helpers():
    r = CommandRunner(verbose=False)
    assert r.exists("sh")
    assert not r.exists("nope-nope-nope")
