import json

import pytest

from webdoctor.checks.har import HarError, analyze_har
from webdoctor.redact import redact_har, redact_url, scrub_text

PAGE = "https://app.test"
API = "https://api.test/data"


def entry(url=API, status=200, sent=None, received=None, method="GET", kind="fetch", **extra):
    def pairs(headers):
        return [{"name": k, "value": v} for k, v in (headers or {}).items()]

    response = {"status": status, "headers": pairs(received)}
    if "error" in extra:
        response["_error"] = extra.pop("error")
    return {"time": 10, "_resourceType": kind,
            "request": {"method": method, "url": url,
                        "headers": pairs({"Origin": PAGE, **(sent or {})})},
            "response": response, **extra}


def analyze(tmp_path, *entries, **options):
    file = tmp_path / "x.har"
    file.write_text(json.dumps({"log": {"entries": list(entries)}}))
    return analyze_har(file, **options).data


TYPE = {"Content-Type": "application/json"}


@pytest.mark.parametrize("sent, received, blocked", [
    ({}, TYPE, "no Access-Control-Allow-Origin"),
    ({}, {"Access-Control-Allow-Origin": "https://other.test"}, "the server allows"),
    ({}, {"Access-Control-Allow-Origin": f"{PAGE}, *"}, "more than once"),
    ({"Cookie": "a=b"}, {"Access-Control-Allow-Origin": "*"}, "when cookies are sent"),
    ({}, {"Access-Control-Allow-Origin": "*"}, None),
    ({"Cookie": "a=b"}, {"Access-Control-Allow-Origin": PAGE}, None),
    ({"Sec-Fetch-Mode": "no-cors"}, TYPE, None),
    ({"Sec-Fetch-Mode": "navigate"}, TYPE, None),
    ({}, {}, None),  # no headers recorded, so nothing is proven
])
@pytest.mark.parametrize("redact", [False, True])
def test_cors_rules(tmp_path, sent, received, blocked, redact):
    found = analyze(tmp_path, entry(sent=sent, received=received), redact=redact)["cors_blocked"]
    if blocked:
        assert blocked.lower() in found[0]["cause"].lower()
        assert found[0]["confidence"] == "confirmed"
    else:
        assert found == []


def test_same_origin_is_never_cors(tmp_path):
    data = analyze(tmp_path, entry(url=f"{PAGE}:443/api", received=TYPE))
    assert data["cors_blocked"] == []


@pytest.mark.parametrize("asked, received, status, cause", [
    ({"Access-Control-Request-Method": "PUT"},
     {"Access-Control-Allow-Methods": "GET"}, 204, "PUT method"),
    ({"Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization"},
     {"Access-Control-Allow-Headers": "*"}, 204, "authorization"),
    ({"Access-Control-Request-Method": "GET"}, {}, 401, "got 401"),
])
def test_failed_preflight_is_reported_once(tmp_path, asked, received, status, cause):
    data = analyze(
        tmp_path,
        entry(method="OPTIONS", status=status, sent=asked, kind="preflight",
              received={"Access-Control-Allow-Origin": PAGE, **received}),
        entry(method="PUT", status=0, error="net::ERR_FAILED"),
    )
    assert len(data["cors_blocked"]) == 1
    assert cause in data["cors_blocked"][0]["cause"]
    assert data["failed"] == []


def test_hidden_response_is_only_likely_cors(tmp_path):
    data = analyze(tmp_path, entry(status=0, error="net::ERR_FAILED"))
    assert data["cors_blocked"][0]["confidence"] == "likely"


@pytest.mark.parametrize("error, reason", [
    ("net::ERR_NAME_NOT_RESOLVED", "does not resolve"),
    ("net::ERR_CERT_DATE_INVALID", "certificate"),
    ("net::ERR_CONNECTION_REFUSED", "Nothing is listening"),
    ("net::ERR_BLOCKED_BY_CLIENT", "ad blocker"),
])
def test_network_errors_are_not_cors(tmp_path, error, reason):
    data = analyze(tmp_path, entry(status=0, error=error))
    assert data["cors_blocked"] == []
    assert reason in data["failed"][0]["reason"]


def test_playwright_failure_and_cancelled(tmp_path):
    refused = entry(status=-1)
    refused["response"]["_failureText"] = "net::ERR_CONNECTION_REFUSED"
    data = analyze(tmp_path, refused, entry(status=0, error="net::ERR_ABORTED"))
    assert data["counts"] == {"failed": 1, "cors_blocked": 0, "slow": 0, "cancelled": 1}


def test_server_error_without_cors_header_names_both(tmp_path):
    data = analyze(tmp_path, entry(status=500, received=TYPE))
    assert "500" in data["cors_blocked"][0]["cause"]
    assert data["failed"][0]["status"] == 500


@pytest.mark.parametrize("text", ["not json", "[]", '{"log": {}}', '{"log": {"entries": [1]}}'])
def test_bad_files(tmp_path, text):
    file = tmp_path / "bad.har"
    file.write_text(text)
    with pytest.raises(HarError):
        analyze_har(file)


SECRETS = ["COOKIE1", "COOKIE2", "BEARER1", "QUERY1", "BODY1", "REPLY1", "CUSTOM1", "FIELD1",
           "USER1", "HASH1", "SOCKET1", "me@mail.test", "TITLE1", "REF1", "NEXT1"]


def secret_har():
    item = entry(
        url="https://USER1:pw@api.test/u/me@mail.test/data?token=QUERY1#HASH1",
        status=0, error="failed https://x.test/?k=QUERY1",
        sent={"Cookie": "s=COOKIE1", "Authorization": "Bearer BEARER1", "X-Api-Key": "CUSTOM1",
              "Referer": "https://app.test/p?r=REF1"},
        received={"Set-Cookie": "s=COOKIE2", "Location": "/next?code=NEXT1"},
        _webSocketMessages=[{"data": "SOCKET1"}], newField="FIELD1",
    )
    item["request"] |= {"postData": {"text": "BODY1"},
                        "cookies": [{"name": "s", "value": "COOKIE1"}],
                        "queryString": [{"name": "token", "value": "QUERY1"}]}
    item["response"] |= {"content": {"size": 6, "mimeType": "text/plain", "text": "REPLY1"},
                         "redirectURL": "https://app.test/next?code=NEXT1"}
    return {"log": {"pages": [{"id": "p", "title": "Hello TITLE1"}], "entries": [item]}}


def test_redact_har_removes_every_secret():
    clean = json.dumps(redact_har(secret_har()))
    assert [s for s in SECRETS if s in clean] == []
    assert "api.test" in clean and "token=REDACTED" in clean  # still useful


def test_redacted_har_can_be_analyzed(tmp_path):
    file = tmp_path / "clean.har"
    file.write_text(json.dumps(redact_har(secret_har())))
    assert analyze_har(file).data["requests"] == 1


@pytest.mark.parametrize("url, clean", [
    ("https://a.test/reset/abcDEF1234567890abcdef99", "https://a.test/reset/REDACTED"),
    ("https://a.test/js/main.8f3ab21cd9e04477.js", "https://a.test/js/main.8f3ab21cd9e04477.js"),
    ("https://a.test/users/42?x=1&y", "https://a.test/users/42?x=REDACTED&y"),
    ("data:text/plain,secret", "data:REDACTED"),
])
def test_redact_url(url, clean):
    assert redact_url(url) == clean


def test_scrub_text():
    text = scrub_text(
        "Bearer abc.def password=hunter2 /cb?code=xyz me@mail.test eyJhbGci.eyJzdWIi.sig")
    assert not any(s in text for s in ("abc.def", "hunter2", "xyz", "me@mail", "eyJ"))
