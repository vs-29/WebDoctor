
from typer.testing import CliRunner

from webdoctor.cli import app

run = CliRunner().invoke


def test_check_exit_codes(web):
    good = web(lambda *a: (200, {}, b"")).replace("localhost", "127.0.0.1")
    bad = web(lambda *a: (500, {}, b"")).replace("localhost", "127.0.0.1")
    assert run(app, ["check", good]).exit_code == 0
    assert run(app, ["check", bad]).exit_code == 1
    assert run(app, ["check", "ftp://x"]).exit_code == 2
