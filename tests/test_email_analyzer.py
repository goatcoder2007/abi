from abi.analyzers.email_analyzer import analyze_email
from abi.parsers.email import parse_email_file


def test_email_analyzer_flags_phishing_indicators():
    msg = parse_email_file("samples/phishing_password_reset.eml")
    assert msg.from_domain == "belizebank-secure-reset.xyz"
    assert msg.auth_results["spf"] == "fail"
    assert msg.auth_results["dmarc"] == "fail"

    result = analyze_email(msg)
    titles = " | ".join(f.title for f in result.findings)
    assert "authentication failure" in titles.lower()
    assert "reply-to" in titles.lower() or "mismatch" in titles.lower()
    assert "lookalike" in titles.lower()
    assert "phishing" in titles.lower() or "lure" in titles.lower()

    url_iocs = [i for i in result.iocs if i.type == "url"]
    assert any("belizebank-secure-reset.xyz/reset" in i.value for i in url_iocs)
    severities = {f.severity.value for f in result.findings}
    assert "High" in severities or "Critical" in severities
