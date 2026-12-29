"""Adversarial unit tests for outbound PII redaction and shared secret scrubbing."""

import copy

from src.redactor import redact_payload, scrub_secrets


def test_scrub_secrets_redacts_keys_tokens_and_kv_pairs():
    fake_gemini = "AIza" + "Ab12_Cd34-" * 4
    fake_aq = "AQ." + "Xy98_Zw76." * 4
    raw = (
        f"key={fake_gemini} newkey={fake_aq} Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456.xyz789012345 "
        "aws=AKIAIOSFODNN7EXAMPLE password=SuperSecret! token='tok123' api_key=\"k999\""
    )
    scrubbed = scrub_secrets(raw)
    assert fake_gemini not in scrubbed
    assert fake_aq not in scrubbed
    assert "AKIAIOSFODNN7EXAMPLE" not in scrubbed
    assert "SuperSecret!" not in scrubbed
    assert "tok123" not in scrubbed
    assert "k999" not in scrubbed
    assert scrubbed.count("<REDACTED_SECRET>") >= 6


def test_redact_payload_handles_spaces_other_profiles_and_preserves_system_paths():
    telemetry = {
        "paths": [
            r"C:\Users\BIG BOX\OneDrive\file.txt",
            r"C:\Users\Alice Smith\Desktop\doc.txt",
            r"D:\Users\Bob\notes.txt",
            r"C:\Users\Public\shared.txt",
            r"C:\Users\Default\ntuser.dat",
            r"\\?\C:\Volume\device",
            r"\\fileserver\share\dir\a.log",
        ],
        "network": {
            "dns": "8.8.8.8 1.1.1.1 127.0.0.1 ::1",
            "local_ip": "192.168.1.42",
            "mac": "AA:BB:CC:DD:EE:FF",
        },
        "os_version": "10.0.19045.5247",
        "email": "alice@example.com",
        "domain_user": r"CORP\BIG BOX",
    }
    original = copy.deepcopy(telemetry)
    problem = r"Crash in C:\Users\BIG BOX\app.exe contacting 192.168.1.42 on MYWORKSTATION"

    red_data, red_problem = redact_payload(
        telemetry,
        problem,
        active_userprofile=r"C:\Users\BIG BOX",
        active_username="BIG BOX",
        hostname="MYWORKSTATION",
    )

    # Non-mutating
    assert telemetry == original

    # Spaces in active user + distinct non-active profiles + preserved system dirs
    assert red_data["paths"][0] == r"C:\Users\<USER_1>\OneDrive\file.txt"
    assert red_data["paths"][1] == r"C:\Users\<USER_2>\Desktop\doc.txt"
    assert red_data["paths"][2] == r"D:\Users\<USER_3>\notes.txt"
    assert red_data["paths"][3] == r"C:\Users\Public\shared.txt"
    assert red_data["paths"][4] == r"C:\Users\Default\ntuser.dat"
    assert red_data["paths"][5] == r"\\?\C:\Volume\device"
    assert red_data["paths"][6] == "<UNC_1>"

    # Shared table across user_problem and telemetry
    assert "<USER_1>" in red_problem
    assert "<IP_1>" in red_problem
    assert "<HOST_1>" in red_problem
    assert red_data["network"]["local_ip"] == "<IP_1>"

    # Preserved DNS/loopback & version keys
    assert red_data["network"]["dns"] == "8.8.8.8 1.1.1.1 127.0.0.1 ::1"
    assert red_data["os_version"] == "10.0.19045.5247"
    assert red_data["network"]["mac"] == "<MAC_1>"
    assert red_data["email"] == "<EMAIL_1>"


def test_short_username_and_stopwords_do_not_corrupt_prose():
    data = {"msg": "Critical error in network service on Windows PC for dev device."}
    red, _ = redact_payload(
        data,
        "Check error and admin account",
        active_userprofile=r"C:\Users\dev",
        active_username="dev",
        hostname="pc",
    )
    assert red["msg"] == data["msg"]
