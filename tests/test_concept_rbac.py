"""Concept A: role-based access control. Attack: bob, a MEMBER of group 1, tries owner-only actions."""
from conftest import csrf_token, login, query


def attack(app):
    client = app.test_client()
    login(client, "bob")
    token = csrf_token(client, "/")
    remove = client.post("/groups/1/members/3/remove", data={"csrf_token": token})  # remove carol
    new_section = client.post("/groups/1/sections/new", data={"name": "Hijacked", "csrf_token": token})
    return remove, new_section


def carol_in_group_1(app):
    return query(app, "SELECT COUNT(*) FROM memberships WHERE user_id = 3 AND group_id = 1")[0][0] == 1


def section_count(app):
    return query(app, "SELECT COUNT(*) FROM sections WHERE group_id = 1")[0][0]


def test_rbac_OFF_attack_works(make_app):
    app = make_app(RBAC_ENABLED=False)
    remove, new_section = attack(app)
    assert remove.status_code == 302 and new_section.status_code == 302
    assert not carol_in_group_1(app)  # a member removed someone
    assert section_count(app) == 3   # a member created a section


def test_rbac_ON_attack_blocked(make_app):
    app = make_app(RBAC_ENABLED=True)
    remove, new_section = attack(app)
    assert remove.status_code == 403 and new_section.status_code == 403
    assert carol_in_group_1(app)
    assert section_count(app) == 2


def test_rbac_ON_owner_still_allowed(make_app):
    app = make_app(RBAC_ENABLED=True)
    client = app.test_client()
    login(client, "alice")
    r = client.post("/groups/1/members/3/remove", data={"csrf_token": csrf_token(client, "/")})
    assert r.status_code == 302
    assert not carol_in_group_1(app)
