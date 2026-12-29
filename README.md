# WebDoctor

Find out why a website or API is failing.

## Commands

| Command | What it does |
|---|---|
| `webdoctor dns <site>` | Looks up a host's addresses |
| `webdoctor tls <site>` | Checks the certificate chain, its dates and its host name |
| `webdoctor redirects <site>` | Follows redirects one hop at a time |

Add `--json` to a check for scripts.

## Run it

You need Python 3.11 or newer.

```bash
pip install -e . --group dev
webdoctor --help
pytest
```

## License

[MIT](LICENSE)
