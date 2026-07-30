# gatekeeper

A minimal authentication and access control system backed by SQLite. Built as a small, self-contained example of how to handle passwords, sessions, and account lockouts correctly without pulling in a framework.

## Features

- Password hashing with bcrypt
- Session tokens with expiry
- Account lockout after repeated failed logins
- Full audit log of every register/login/unlock event
- Simple CLI, no server required

## Install

```bash
pip install -r requirements.txt
```

## Usage

```bash
python -m gatekeeper.cli register alice
python -m gatekeeper.cli login alice
python -m gatekeeper.cli verify <token>
python -m gatekeeper.cli unlock alice
python -m gatekeeper.cli audit --limit 10
```

All commands accept `--db path/to.db` to point at a specific database file (defaults to `gatekeeper.db` in the current directory).

## Design notes

- Accounts lock automatically after 5 consecutive failed logins (`MAX_FAILED_ATTEMPTS` in `auth.py`).
- Sessions expire after 30 minutes (`SESSION_TTL_MINUTES` in `auth.py`).
- Every attempt, successful or not, is written to the `audit_log` table.

## Tests

```bash
python -m unittest discover -s tests
```

## License

MIT
