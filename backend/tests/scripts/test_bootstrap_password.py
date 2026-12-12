import pytest

from app.scripts.bootstrap_platform_admin import bootstrap_password_problem


@pytest.mark.parametrize("password", ["change-me", "Change-Me", "short-pw"])
def test_example_and_short_passwords_are_refused(password):
    assert bootstrap_password_problem(password) is not None


def test_a_real_password_is_accepted():
    assert bootstrap_password_problem("a-long-unique-passphrase") is None
