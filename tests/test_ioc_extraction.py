"""Smoke tests for the IOC extractor. Pure regex behavior, no network and no
SDK round-trip — `@tool` wraps the function in an `SdkMcpTool` object, so we
test the underlying `_extract` helper directly."""

from __future__ import annotations

from alert_investigator.tools.ioc_extraction import _extract


def test_extracts_ipv4_and_drops_private():
    # 8.8.4.4 is routable (real public IP); 10.0.0.5 is RFC1918 private.
    # The filter also drops RFC 5737 documentation ranges (e.g. 198.51.100.*),
    # which the `ipaddress` module flags as reserved.
    data = _extract("Beacon to 8.8.4.4 from internal 10.0.0.5")
    assert "8.8.4.4" in data["ips"]
    assert "10.0.0.5" not in data["ips"]


def test_defangs_url_and_extracts_host():
    data = _extract("C2: hxxps://evil[.]example[.]com/path/landing")
    assert any(u.startswith("https://evil.example.com") for u in data["urls"])
    assert "evil.example.com" in data["domains"]


def test_picks_sha256_not_md5_for_same_substring():
    sha256 = "a" * 64
    data = _extract(f"Hash: {sha256}")
    assert sha256 in data["hashes"].get("sha256", [])
    assert all("a" * 32 != h for h in data["hashes"].get("md5", []))


def test_extracts_user_agent_header():
    text = 'GET / HTTP/1.1\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) curl-impersonate'
    data = _extract(text)
    assert any("Mozilla/5.0" in ua for ua in data["user_agents"])


def test_skips_filename_lookalikes():
    data = _extract("Dropper at C:\\Users\\bob\\malware.exe")
    assert "malware.exe" not in data["domains"]


def test_empty_input_returns_structured_empty():
    data = _extract("")
    assert data == {"ips": [], "urls": [], "domains": [], "hashes": {}, "user_agents": []}


def test_detection_id_not_treated_as_md5_hash():
    # CrowdStrike Falcon `detection_id` values look like 32-char hex strings.
    # They must not be enriched as MD5 hashes.
    fake_md5 = "f" * 32
    text = (
        '{"trigger": {"detection": {"detection_id": "' + fake_md5 + '"}}, '
        '"file": {"hash": {"md5": "abcdef1234567890abcdef1234567890"}}}'
    )
    data = _extract(text)
    md5s = data["hashes"].get("md5", [])
    assert fake_md5 not in md5s, "detection_id value leaked into MD5 IOCs"
    # Control: real md5 in a non-metadata field IS extracted.
    assert "abcdef1234567890abcdef1234567890" in md5s


def test_composite_id_and_event_id_not_treated_as_hashes():
    sha1_shaped = "a" * 40
    sha256_shaped = "b" * 64
    text = (
        '"composite_id": "' + sha1_shaped + '", '
        '"event_id": "' + sha256_shaped + '"'
    )
    data = _extract(text)
    assert sha1_shaped not in data["hashes"].get("sha1", [])
    assert sha256_shaped not in data["hashes"].get("sha256", [])


def test_event_reference_url_filtered_out():
    # CrowdStrike alerts contain a console URL back to falcon.crowdstrike.com.
    # That URL is alert-source metadata, not an observable.
    text = (
        '"event_reference_url": "https://falcon.crowdstrike.com/activity-v2/detections/abc", '
        '"c2_callback": "https://evil.example.com/beacon"'
    )
    data = _extract(text)
    assert not any("falcon.crowdstrike.com" in u for u in data["urls"])
    # Real C2 URL still extracted.
    assert any("evil.example.com" in u for u in data["urls"])


def test_falcon_crowdstrike_domain_filtered_from_domains_list():
    # Even outside a metadata field, vendor console hostnames are noise.
    text = "Activity logged at falcon.crowdstrike.com; pivoted to corp-evil.example for staging."
    data = _extract(text)
    assert "falcon.crowdstrike.com" not in data["domains"]
    assert "corp-evil.example" in data["domains"]


def test_vendor_console_subdomain_filtered():
    # Subdomains like `eu-1.falcon.crowdstrike.com` should also be filtered.
    text = "Console URL: https://eu-1.falcon.crowdstrike.com/some/path"
    data = _extract(text)
    assert not any("falcon.crowdstrike.com" in d for d in data["domains"])
    assert not any("falcon.crowdstrike.com" in u for u in data["urls"])


def test_okta_tenant_subdomain_filtered():
    text = "Source console: https://corp.okta.com/admin/dashboard"
    data = _extract(text)
    assert not any("okta.com" in d for d in data["domains"])


def test_real_md5_still_extracted_outside_metadata():
    # Regression guard: the metadata filter must NOT swallow real hashes that
    # happen to appear after a comma that follows a metadata field.
    real = "deadbeefcafebabe0123456789abcdef"
    text = '"detection_id": "f" * 32, "file_hash": "' + real + '"'
    data = _extract(text)
    assert real in data["hashes"].get("md5", [])
