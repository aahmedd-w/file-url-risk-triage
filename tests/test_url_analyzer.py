import pytest

from scanner.url_analyzer import registered_domain


def _reasons(r):
    return " | ".join(f["reason"] for f in r["findings"])


@pytest.mark.parametrize("host,expected", [
    ("www.google.com", "google.com"),
    ("news.bbc.co.uk", "bbc.co.uk"),
    ("portal.cu.edu.eg", "cu.edu.eg"),
    ("10.0.0.1", "10.0.0.1"),
])
def test_registered_domain(host, expected):
    assert registered_domain(host) == expected


def test_allowlisted_domain_is_clean(service):
    r = service.scan_url("https://www.google.com/search?q=test", save=False)
    assert r["verdict"] == "Clean"


def test_ioc_exact_url_is_malicious(service):
    r = service.scan_url("http://malware-drop.example/payload/invoice.exe", save=False)
    assert r["verdict"] == "Malicious"
    assert "offline threat feed" in _reasons(r)


def test_ioc_host_match(service):
    assert service.scan_url("http://c2-beacon.invalid/anything", save=False)["verdict"] == "Malicious"


def test_ip_host_and_port(service):
    r = service.scan_url("http://192.0.2.15:8080/office365/login.php", save=False)
    reasons = _reasons(r)
    assert "raw IP address" in reasons and "Non-standard port" in reasons
    assert r["verdict"] != "Clean"


def test_at_sign_trick(service):
    r = service.scan_url("https://www.paypal.com@203.0.113.5/account", save=False)
    assert "'@'" in _reasons(r)


def test_punycode(service):
    assert "Punycode" in _reasons(service.scan_url("https://xn--pypal-4ve.com/", save=False))


def test_brand_on_unrelated_domain(service):
    r = service.scan_url("http://paypal-account-verify.example.xyz/login", save=False)
    assert "Brand name 'paypal'" in _reasons(r)
    assert r["verdict"] == "Suspicious"


def test_javascript_scheme(service):
    assert service.scan_url("javascript:alert(1)", save=False)["verdict"] == "Suspicious"


def test_redirect_parameter(service):
    r = service.scan_url("https://x.example/go?next=https://evil.example", save=False)
    assert "redirect target" in _reasons(r)


def test_scheme_is_added_when_missing(service):
    r = service.scan_url("example.com/page", save=False)
    assert r["details"]["host"] == "example.com" and r["details"]["scheme_assumed"]


def test_malformed_url_does_not_crash(service):
    r = service.scan_url("http://[::1", save=False)
    assert r["findings"]


def test_offline_mode_never_fetches(service):
    r = service.scan_url("http://example.com/", save=False)
    assert r["details"]["redirect_chain"] is None
    assert r["mode"]["online"] is False
