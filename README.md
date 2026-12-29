# WebDoctor

WebDoctor finds out why a website or API is failing. It checks each step a request goes through,
names the step that broke, and suggests a fix.

"The site is down" can mean a DNS problem, an expired certificate, a redirect loop, a slow server or
a call that the browser blocked. Finding out which one usually takes several tools. WebDoctor does it
from one command line, and an AI assistant can run the same checks through MCP.

```console
$ webdoctor har examples/broken-shop.har
FAIL har       8 requests: 2 failed, 3 blocked by CORS, 1 slow
     fail: 3 call(s) blocked by CORS. First: The response has no Access-Control-Allow-Origin header.
     fix: Send 'Access-Control-Allow-Origin: https://shop.example' from https://api.shop.example.
     ...
```

## What it checks

| Check | Finds |
|---|---|
| **DNS** | Names that do not exist or do not resolve, failing name servers, private addresses |
| **TLS** | Expired, self-signed or wrong-host certificates, and missing intermediates |
| **Redirects** | Loops, long chains, drops from https to http, error pages |
| **Latency** | Which phase is slow: DNS, connect, TLS, server or download |
| **HAR** | Failed, slow and CORS-blocked calls in a recording of browser traffic (a HAR file) |

The checks are plain Python and need no AI. The AI features are optional, and they explain what the
checks measured.

**Built with** Python, Typer, dnspython, cryptography, httpx, the MCP Python SDK, Ollama and Claude
as model options, Playwright, Docker and GitHub Actions.

## Challenges and how they were solved

**A HAR file never says "blocked by CORS".** The browser hides the reason, so a blocked call looks
like any other failure. WebDoctor applies the browser's own CORS rules to the recorded headers. It
marks a result `confirmed` when the headers prove it and `likely` when they only suggest it.

**Python stops at a bad certificate.** The connection fails before the certificate can be examined,
which is exactly when you need to see it. WebDoctor connects a second time without verification, only
to read the certificate chain. It sends no request over that connection.

**It worked in tests, then failed on a real Windows PC.** Every test passed on Linux, but DNS lookups
timed out on Windows. The PC still listed DNS servers that no longer answered, and waiting for them
used up the whole time limit before the working server was asked. Each server now gets a share of the
time, and a regression test puts three silent servers ahead of a working one.

**A wrong message hid that bug.** When the lookup failed but Windows could still find the address,
WebDoctor said the site was "not in DNS". It now reports the real error, such as a timeout. A
diagnostic tool that sounds sure and is wrong is worse than one that says it does not know.

**HAR files are full of secrets.** They hold cookies, login tokens and personal data. Removing known
secrets would miss new ones, so WebDoctor builds a new file from a short list of safe fields.
Anything it does not recognise is left out.

**A website could try to steer the AI agent.** Text from a page could tell the model to contact
another address. The instructions tell the model to ignore such text, but the limit is enforced in
code: the agent can only run checks on your site and the hosts it redirects to.

**Small local models are uneven.** With a 1.5B model (`qwen2.5:1.5b-instruct`), `--explain` correctly
named an expired certificate. In one run of `diagnose` on the same site, the TLS check timed out, and
the model blamed DNS and a slow connection instead of trying again. This is why the measured results
come from code and not from the model.

## Install

You need Python 3.11 or newer.

```bash
pipx install git+https://github.com/vs-29/WebDoctor
webdoctor check example.com
```

Or with Docker:

```bash
docker build -t webdoctor https://github.com/vs-29/WebDoctor.git
docker run --rm webdoctor check example.com
```

## Commands

| Command | What it does |
|---|---|
| `webdoctor check <site>` | Runs DNS, TLS, redirects and latency |
| `webdoctor dns <site>` | Runs one check. Also `tls`, `redirects` and `latency` |
| `webdoctor har <file>` | Reads a HAR file saved from browser dev tools |
| `webdoctor redact <file> -o <new file>` | Writes a copy of a HAR file without its secrets |
| `webdoctor diagnose <site>` | Lets an AI agent choose the checks and find the cause |
| `webdoctor mcp` | Starts the MCP server for AI apps |
| `webdoctor init <folder>` | Creates a Playwright test project for your site |

Add `--json` to a check for scripts. Checks exit with 0 (nothing failed), 1 (a check failed) or
2 (bad input), so they also work as a step in CI.

## AI features

- **Explain:** `webdoctor check example.com --explain` turns the results into a cause and a fix.
- **Agent:** `webdoctor diagnose example.com --problem "login page never loads"` lets a model run a
  check, read the result, and choose the next one.
- **MCP server:** gives AI apps the tools `diagnose_site`, `check_dns`, `check_tls`,
  `check_redirects`, `check_latency` and `analyze_har`.

Explain and the agent work with a cloud model or a local one:

| | `--provider claude` (default) | `--provider ollama` |
|---|---|---|
| Runs | In the cloud | On your machine |
| Setup | Set `ANTHROPIC_API_KEY` | Install Ollama, then `ollama pull qwen3` |

Use `--model` to choose another model. The agent needs one that supports tools.

## How it fits together

```
 terminal (cli.py)     AI apps --> mcp_server.py <-- agent.py
        |                               |
        |                           redact.py
        |                               |
        +---------> checks/ <-----------+
              dns  tls  redirects  latency  har
```

Each check is written once and returns the same result format. The command line and the MCP server
share the checks, and the agent uses the MCP server's tools, so it sees what any other AI app sees.


<img width="1802" height="593" alt="Screenshot 2026-12-29 150934" src="https://github.com/user-attachments/assets/d9f152c7-7089-4641-a17a-2c0e016a5c1c" />
<img width="1040" height="1192" alt="Screenshot 2026-12-29 150145" src="https://github.com/user-attachments/assets/fe03c408-31dd-4ec6-af55-db2ea1f0bb47" />

## Limits

- `likely` CORS results are not proof. The browser console has the final word.
- Host names, paths and status codes stay in a cleaned HAR file, because the diagnosis needs them. A
  short secret in a path can be missed, so look through the file before you share it.
- Other check results are masked by pattern before a model sees them, which is less strict than the
  safe list used for HAR files.
- The DNS, TLS and latency checks connect directly, so they can fail on a network that requires a
  proxy.
- If several listed DNS servers do not answer, a lookup can take a few seconds.
- The Claude option has only been tested against a stand-in server. The Ollama option has been used
  with one small model.

## Develop

```bash
git clone https://github.com/vs-29/WebDoctor
cd WebDoctor
pip install -e . --group dev
ruff check .
pytest
```

The tests start their own DNS, HTTPS and web servers, so they do not need the internet.

## License

[MIT](LICENSE)
