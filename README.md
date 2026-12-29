# WebDoctor

Find out why a website or API is failing.

## Commands

| Command | What it does |
|---|---|
| `webdoctor dns <site>` | Looks up a host's addresses |
| `webdoctor tls <site>` | Checks the certificate chain, its dates and its host name |
| `webdoctor redirects <site>` | Follows redirects one hop at a time |
| `webdoctor latency <site>` | Times each phase of a request |
| `webdoctor check <site>` | Runs every check above |
| `webdoctor har <file>` | Finds failed and CORS-blocked calls in a HAR file |
| `webdoctor redact <file> -o <new file>` | Writes a copy of a HAR file without its secrets |
| `webdoctor mcp` | Starts the MCP server for AI apps |
| `webdoctor check <site> --explain` | Asks Claude or a local Ollama model for the cause and fix |
| `webdoctor diagnose <site>` | Lets an AI agent choose the checks |
| `webdoctor init <folder>` | Creates a Playwright test project |

Add `--json` to a check for scripts.

## Run it

You need Python 3.11 or newer.

```bash
pip install -e . --group dev
webdoctor --help
pytest
```

Or with Docker:

```bash
docker build -t webdoctor .
docker run --rm webdoctor check example.com
```

## License

[MIT](LICENSE)
