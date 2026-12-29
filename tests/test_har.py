import json

import pytest

from webdoctor.checks.har import HarError, analyze_har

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


def analyze(tmp_path, *entries):
    file = tmp_path / "x.har"
    file.write_text(json.dumps({"log": {"entries": list(entries)}}))
    return analyze_har(file).data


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
def test_cors_rules(tmp_path, sent, received, blocked):
    found = analyze(tmp_path, entry(sent=sent, received=received))["cors_blocked"]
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
