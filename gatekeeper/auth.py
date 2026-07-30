import secrets
import datetime
import bcrypt

from .db import connect

MAX_FAILED_ATTEMPTS = 5
SESSION_TTL_MINUTES = 30


class AuthError(Exception):
    pass


class UserExistsError(AuthError):
    pass


class InvalidCredentialsError(AuthError):
    pass


class AccountLockedError(AuthError):
    pass


def _log(conn, username, action, success, detail=""):
    conn.execute(
        "INSERT INTO audit_log (username, action, success, detail) VALUES (?, ?, ?, ?)",
        (username, action, int(success), detail),
    )


def register(db_path, username, password):
    if len(password) < 8:
        raise AuthError("password must be at least 8 characters")

    password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

    with connect(db_path) as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if existing:
            _log(conn, username, "register", False, "username taken")
            raise UserExistsError(f"user '{username}' already exists")

        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, password_hash),
        )
        _log(conn, username, "register", True)


def login(db_path, username, password):
    with connect(db_path) as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        if user is None:
            _log(conn, username, "login", False, "no such user")
            raise InvalidCredentialsError("invalid username or password")

        if user["locked"]:
            _log(conn, username, "login", False, "account locked")
            raise AccountLockedError(f"account '{username}' is locked")

        if not bcrypt.checkpw(password.encode(), user["password_hash"].encode()):
            attempts = user["failed_attempts"] + 1
            locked = attempts >= MAX_FAILED_ATTEMPTS
            conn.execute(
                "UPDATE users SET failed_attempts = ?, locked = ? WHERE id = ?",
                (attempts, int(locked), user["id"]),
            )
            _log(
                conn,
                username,
                "login",
                False,
                f"bad password, attempt {attempts}" + (", locked" if locked else ""),
            )
            if locked:
                raise AccountLockedError(f"account '{username}' locked after too many attempts")
            raise InvalidCredentialsError("invalid username or password")

        conn.execute(
            "UPDATE users SET failed_attempts = 0 WHERE id = ?", (user["id"],)
        )

        token = secrets.token_hex(32)
        expires_at = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=SESSION_TTL_MINUTES)
        ).isoformat()
        conn.execute(
            "INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)",
            (token, user["id"], expires_at),
        )
        _log(conn, username, "login", True)
        return token


def verify_session(db_path, token):
    with connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT sessions.user_id, users.username, sessions.expires_at
            FROM sessions JOIN users ON sessions.user_id = users.id
            WHERE token = ?
            """,
            (token,),
        ).fetchone()

        if row is None:
            return None

        expires_at = datetime.datetime.fromisoformat(row["expires_at"])
        if datetime.datetime.now(datetime.timezone.utc) > expires_at:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            return None

        return row["username"]


def unlock_account(db_path, username):
    with connect(db_path) as conn:
        result = conn.execute(
            "UPDATE users SET locked = 0, failed_attempts = 0 WHERE username = ?",
            (username,),
        )
        if result.rowcount == 0:
            raise AuthError(f"user '{username}' not found")
        _log(conn, username, "unlock", True)
