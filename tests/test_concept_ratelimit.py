"""Concept D: login rate limiting. Attack: password guessing, 6 wrong logins in a row from one IP."""
from conftest import login


def guess_six_times(app):
    client = app.test_client()
    return [login(client, "alice", f"Guess-number-{i}").status_code for i in range(6)]


def test_ratelimit_OFF_attack_works(make_app):
    app = make_app(RATELIMIT_ENABLED=False)
    assert guess_six_times(app) == [401] * 6  # every guess is checked; guessing can go on forever


def test_ratelimit_ON_attack_blocked(make_app):
    app = make_app(RATELIMIT_ENABLED=True)
    assert guess_six_times(app) == [401] * 5 + [429]
