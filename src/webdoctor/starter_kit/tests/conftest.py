import re
from pathlib import Path

import pytest


@pytest.fixture
def browser_context_args(browser_context_args, request):
    """Record a HAR file for every test, so a failure can be read with `webdoctor har`.

    HAR files hold cookies and tokens. Run `webdoctor redact` on one before sharing it.
    """
    name = re.sub(r"[^\w.-]+", "-", request.node.name).strip("-")
    folder = Path("test-results") / "har"
    folder.mkdir(parents=True, exist_ok=True)
    return {
        **browser_context_args,
        "record_har_path": str(folder / f"{name}.har"),
        "record_har_content": "omit",
    }
