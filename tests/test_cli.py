import json
from pathlib import Path

from typer.testing import CliRunner

from webdoctor.cli import app

run = CliRunner().invoke
EXAMPLE = Path(__file__).parent.parent / "examples" / "broken-shop.har"


def test_example_har():
    result = run(app, ["har", str(EXAMPLE), "--json"])
    assert result.exit_code == 1
    counts = json.loads(result.stdout)["checks"][0]["data"]["counts"]
    assert counts == {"failed": 2, "cors_blocked": 3, "slow": 1, "cancelled": 0}


def test_check_exit_codes(web):
    good = web(lambda *a: (200, {}, b"")).replace("localhost", "127.0.0.1")
    bad = web(lambda *a: (500, {}, b"")).replace("localhost", "127.0.0.1")
    assert run(app, ["check", good]).exit_code == 0
    assert run(app, ["check", bad]).exit_code == 1
    assert run(app, ["check", "ftp://x"]).exit_code == 2
    assert run(app, ["har", "missing.har"]).exit_code == 2


def test_redact_command(tmp_path):
    clean = tmp_path / "clean.har"
    assert run(app, ["redact", str(EXAMPLE), "-o", str(clean)]).exit_code == 0
    assert "FAKE" not in clean.read_text()
    assert run(app, ["redact", str(clean), "-o", str(clean)]).exit_code == 2


def test_init(tmp_path):
    folder = tmp_path / "e2e"
    assert run(app, ["init", str(folder)]).exit_code == 0
    names = {p.name for p in folder.iterdir()}
    assert {"Dockerfile", "pytest.ini", "requirements.txt", "tests", "README.md"} <= names
    assert run(app, ["init", str(folder)]).exit_code == 2
