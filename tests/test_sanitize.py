from abi.sanitize import sanitize_log_text, sanitize_email_text


def test_sanitize_log_redacts_pii():
    raw = '{"timestamp":"2026-03-01T03:11:02Z","src_ip":"185.220.101.44","user":"j.brown","email":"j.brown@realbank.bz","message":"Failed for j.brown@realbank.bz from 185.220.101.44"}'
    out = sanitize_log_text(raw, filename="a.json")
    assert "185.220.101.44" not in out
    assert "j.brown@realbank.bz" not in out
    assert "j.brown" not in out
    assert "203.0.113." in out or "10." in out
    assert "user" in out


def test_sanitize_email_redacts_pii():
    eml = """From: \"John Brown\" <john.brown@realbank.bz>
To: finance@realbank.bz
Subject: Reset for john.brown@realbank.bz
Message-ID: <abc123@realbank.bz>
Date: Mon, 02 Mar 2026 04:10:55 -0600

Visit http://realbank.bz/reset from 185.220.101.44"""
    out = sanitize_email_text(eml)
    assert "john.brown@realbank.bz" not in out.lower()
    assert "realbank.bz" not in out.lower()
    assert "185.220.101.44" not in out
    assert "abc123@realbank.bz" not in out
    assert "Redacted User" in out
    assert "example.com" in out
