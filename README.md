# small-cloud

CP193 capstone: a cloud for small software. Share a tool you built with one named person through their own link, and revoke it.

Design decisions and the architecture diagram live in the final-year repo under `Capstone/notes/architecture/`.

## Sprint 1 MVP (2026-11-08)

A tool shared through per-person links with revoke, on AWS Lambda (school account, us-west-1).

```
python scripts/deploy.py rivals              # create or update the tool, print its URL
python scripts/share.py add rivals "Ana"     # Ana's own link
python scripts/share.py revoke rivals "Ana"  # Ana's link stops working
python scripts/share.py list rivals          # who has access
```

`tools/rivals/` is a read-only Marvel Rivals team-comp checker (pick heroes, see role balance and active team-ups). The function hashes the link's token and checks it against the `small-cloud-grants` DynamoDB table on every request, so a missing, unknown or revoked link gets a 403 "no access" page. Only token hashes are stored.

Sprint 1 shortcuts, to revisit in Sprint 2: a link alone proves identity (no passkey yet), and one function both checks access and runs the tool. Hosted tools can still reach the internet.
