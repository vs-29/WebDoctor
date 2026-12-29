# Browser tests

Playwright tests for your site, made with `webdoctor init`.

## Run on your machine

```bash
pip install -r requirements.txt
playwright install chromium
pytest --base-url https://your-site.com
```

Set `base_url` in `pytest.ini` once, and then `pytest` alone is enough.
Add `--headed` to watch the browser.

## Run in Docker

```bash
docker build -t e2e .
docker run --rm --ipc=host e2e --base-url https://your-site.com
```

To test a site on your own machine, add `--network host` on Linux, or use
`http://host.docker.internal:PORT` on Mac and Windows.

## Run on GitHub

Copy `github-actions-e2e.yml` to `.github/workflows/e2e.yml` at the top of your repository. If the
tests are not in a folder named `e2e`, change `E2E_FOLDER` in that file.

## When a test fails

Every test records its network traffic in `test-results/har/`. Read it with:

```bash
webdoctor har test-results/har/<test name>.har
```

HAR files can contain cookies and login tokens. Keep them out of git, and run
`webdoctor redact` on one before you share it.

## What is here

| File | Checks |
|---|---|
| `tests/test_smoke.py` | The home page loads, has no errors, and unknown pages return 404 |
| `tests/test_api.py` | An API path answers with JSON (set `API_PATH` to turn it on) |
