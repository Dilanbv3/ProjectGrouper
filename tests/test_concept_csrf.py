"""Concept B: CSRF tokens. Attack: a forged POST (like demo/evil.html) sent with alice's
logged-in session but WITHOUT the hidden csrf_token field."""
from conftest import login, query


def attack(app):
    client = app.test_client()
    login(client, "alice")  # alice is the owner of group 1
    dm = client.post("/dm/2", data={"body": "Forged message"})   # no csrf_token
    remove = client.post("/groups/1/members/2/remove", data={})  # no csrf_token
    return remove, dm


def bob_in_group_1(app):
    return query(app, "SELECT COUNT(*) FROM memberships WHERE user_id = 2 AND group_id = 1")[0][0] == 1


def dm_count(app):
    return query(app, "SELECT COUNT(*) FROM direct_messages")[0][0]


def test_csrf_OFF_attack_works(make_app):
    app = make_app(WTF_CSRF_ENABLED=False)
    remove, dm = attack(app)
    assert remove.status_code == 302 and dm.status_code == 302
    assert not bob_in_group_1(app)
    assert dm_count(app) == 2  # seeded DM plus the forged one


def test_csrf_ON_attack_blocked(make_app):
    app = make_app(WTF_CSRF_ENABLED=True)
    remove, dm = attack(app)
    assert remove.status_code == 400 and dm.status_code == 400
    assert bob_in_group_1(app)
    assert dm_count(app) == 1
