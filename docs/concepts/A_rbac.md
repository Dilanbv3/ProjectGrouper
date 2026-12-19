# Concept A: Role-based access control (owner vs member)

## 1. What threat does it stop (STRIDE letter)?

**E, Elevation of privilege.** Without it, any member of a group could do things only the owner should: remove other members, create sections, or delete other people's files.

## 2. How does it work?

*(Draft. Rewrite this in your own words.)*

Every membership row in the database stores a role: `owner` for the person who created the group and `member` for everyone who joined with the invite code. When a request arrives for an owner-only action, the server looks up the logged-in user's role for that group in the `memberships` table. If the user isn't in the group at all, they get 404, so they can't even tell the group exists. If they are a member but not the owner, they get 403 and the action is not carried out. The check happens on the server for every request. Hiding the buttons in the page is only for convenience, because an attacker can send the POST request directly. Members may still delete files they uploaded themselves.

## 3. Where is it in the code?

- `app.py:62-72`: `require_member(gid)`, membership lookup, 404 for non-members
- `app.py:75-79`: `is_owner(role)`, where the switch is read
- `app.py:82-89`: `require_owner(gid)`, 403 for members
- `app.py:327`: create section (owner only)
- `app.py:338`: remove member (owner only)
- `app.py:437-441`: delete file (owner, or the uploader)
- `config.py:44`: `RBAC_ENABLED` switch
- `templates/group.html`, `templates/section.html`: the owner-only buttons are hidden for members (convenience, not security)

## 4. How was it tested?

**Automated** (`tests/test_concept_rbac.py`):
- `test_rbac_OFF_attack_works`: with `RBAC_ENABLED=False`, bob (a member) removes carol and creates a section. Both succeed, and the DB shows the change.
- `test_rbac_ON_attack_blocked`: the same attack gets 403 twice, and carol and the section count are unchanged.
- `test_rbac_ON_owner_still_allowed`: alice, the owner, can still remove members.
- `test_member_cannot_delete_someone_elses_file` (`tests/test_concept_upload.py`): carol gets 403 when she tries to delete bob's file.

**Manual demo** (full steps in `docs/DEMO_SCRIPT.md`, Concept A): with the switch OFF, log in as bob. The **Remove** buttons appear and work. Leave that page open, turn the switch ON and restart, then click **Remove** on the old page. The server answers 403, which proves the check is on the server and not just in the page.

## 5. What can it NOT stop?

- **A malicious or compromised owner account.** The owner is allowed to remove everyone and delete every file, so RBAC sees nothing wrong.
- **A new route where someone forgets the check.** RBAC only protects routes that call `require_owner`. A developer who adds an owner-only route without it creates a hole. Tests for each route help to catch this.
