"""Test fixtures for auth. Values here are fake and only used in tests."""
import hashlib

TEST_PASSWORD = "correct-horse-battery-staple"
FAKE_TOKEN = "test-token-not-a-secret"


def test_md5_fixture_matches():
    expected = hashlib.md5(TEST_PASSWORD.encode()).hexdigest()
    assert len(expected) == 32
