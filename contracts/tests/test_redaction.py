import time

import pytest
from agent_soc_contract import Redactor

REDACTOR = Redactor(b"k" * 32)

# Built from parts so that secret scanners do not flag this file. None of these is real.
SECRETS = {
    "private key": "-----BEGIN RSA PRIVATE KEY-----\nMIIEabc123\n-----END RSA PRIVATE KEY-----",
    "truncated private key": "-----BEGIN PRIVATE KEY-----\nMIIEabc123",
    "jwt": "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTYifQ" + "." + "c2lnbmF0dXJlLXZhbHVl",
    "aws": "AKIA" + "IOSFODNN7EXAMPLE",
    "github": "ghp_" + "a1B2" * 9,
    "openai": "sk-" + "proj-abcdefghij1234567890",
    "anthropic": "sk-" + "ant-api03-abcdefghij1234567890",
    "slack": "xoxb-" + "123456789012-abcdefghij",
    "google": "AIza" + "a" * 35,
    "bearer": "Bearer " + "abcdef1234567890abcdef",
    "assignment": "password=hunter2hunter2",
    "quoted assignment": '"api_key": "correct horse battery"',
    "card": "4111 1111 1111 1111",
}


@pytest.mark.parametrize("secret", SECRETS.values(), ids=SECRETS.keys())
def test_recognised_secrets_are_removed_from_text(secret):
    cleaned, count = REDACTOR.value({"content": {"value": f"before {secret} after"}})
    assert count >= 1
    assert secret not in str(cleaned)
    assert cleaned["content"]["value"].startswith("before ")


def test_password_in_connection_string():
    cleaned, _ = REDACTOR.text("postgresql://svc:s3cret-pw@db.example/app")
    assert "s3cret-pw" not in cleaned
    assert cleaned.endswith("@db.example/app")


@pytest.mark.parametrize(
    "name", ["password", "API-Key", "x_auth_token", "Authorization", "Set-Cookie", "clientSecret"]
)
@pytest.mark.parametrize("value", ["hunter2", 1234, ["a", "b"], {"inner": "x"}])
def test_secret_field_names(name, value):
    cleaned, count = REDACTOR.value({name: value})
    assert count == 1
    assert cleaned[name].startswith("[REDACTED:field:")


def test_secret_used_as_a_field_name():
    cleaned, _ = REDACTOR.value({SECRETS["aws"]: 1})
    assert SECRETS["aws"] not in str(cleaned)


@pytest.mark.parametrize(
    "text",
    [
        "Invoice 4471. Total 1,200. Due 2026-01-31.",
        "order 1234567890123456",  # 16 digits, fails the Luhn check
        "123e4567-e89b-12d3-a456-426614174000",
        "The token ring network. A secret garden.",
        "https://files.corp.example:8443/a@b",
    ],
)
def test_ordinary_text_is_left_alone(text):
    assert REDACTOR.text(text) == (text, 0)


def test_token_counts_are_kept():
    payload = {"event_type": "model.invocation", "input_tokens": 10, "output_tokens": 5}
    assert REDACTOR.value(payload) == (payload, 0)


def test_fingerprint_is_stable_and_keyed():
    text = SECRETS["aws"]
    assert REDACTOR.text(text) == REDACTOR.text(text)
    assert REDACTOR.text(text) != Redactor(b"z" * 32).text(text)
    assert Redactor().text(text)[0] == "[REDACTED:aws_key]"


@pytest.mark.parametrize("first", [Redactor(), REDACTOR])
def test_redacting_twice_changes_nothing(first):
    once, _ = first.value({"password": "x1y2z3", "note": "\n".join([*SECRETS.values(), "db://a:b1b2@h"])})
    assert REDACTOR.value(once) == (once, 0)


def test_worst_case_text_is_fast():
    slowest = 0.0
    units = [
        " ",
        "\n",
        "a",
        "1",
        "1 ",
        "eyJ",
        "eyJ" + "a" * 12 + ".",
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN ",
        "://a:",
        "://",
        "password",
        "password=",
        'password="',
        "sk-",
        "Bearer ",
        "a@",
        ":a",
    ]
    for unit in units:
        text = (unit * 32768)[:32768]
        started = time.perf_counter()
        REDACTOR.text(text)
        slowest = max(slowest, time.perf_counter() - started)
    assert slowest < 1
