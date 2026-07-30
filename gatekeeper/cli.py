import argparse
import getpass
import sys

from .db import init_db
from . import auth

DEFAULT_DB = "gatekeeper.db"


def cmd_register(args):
    password = args.password or getpass.getpass("password: ")
    try:
        auth.register(args.db, args.username, password)
    except auth.AuthError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
    print(f"user '{args.username}' registered")


def cmd_login(args):
    password = args.password or getpass.getpass("password: ")
    try:
        token = auth.login(args.db, args.username, password)
    except auth.AuthError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
    print(f"login ok, session token: {token}")


def cmd_verify(args):
    username = auth.verify_session(args.db, args.token)
    if username is None:
        print("invalid or expired session")
        sys.exit(1)
    print(f"session valid for user '{username}'")


def cmd_unlock(args):
    try:
        auth.unlock_account(args.db, args.username)
    except auth.AuthError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
    print(f"user '{args.username}' unlocked")


def cmd_audit(args):
    from .db import connect

    with connect(args.db) as conn:
        rows = conn.execute(
            "SELECT timestamp, username, action, success, detail FROM audit_log ORDER BY id DESC LIMIT ?",
            (args.limit,),
        ).fetchall()

    for row in rows:
        status = "OK" if row["success"] else "FAIL"
        print(f"{row['timestamp']}  {status:4}  {row['action']:10}  {row['username'] or '-':15}  {row['detail'] or ''}")


def build_parser():
    parser = argparse.ArgumentParser(prog="gatekeeper", description="minimal auth and access control system")
    parser.add_argument("--db", default=DEFAULT_DB, help="path to sqlite database")

    sub = parser.add_subparsers(dest="command", required=True)

    p_register = sub.add_parser("register", help="create a new user")
    p_register.add_argument("username")
    p_register.add_argument("--password", help="skip prompt, not recommended")
    p_register.set_defaults(func=cmd_register)

    p_login = sub.add_parser("login", help="authenticate and get a session token")
    p_login.add_argument("username")
    p_login.add_argument("--password", help="skip prompt, not recommended")
    p_login.set_defaults(func=cmd_login)

    p_verify = sub.add_parser("verify", help="check whether a session token is valid")
    p_verify.add_argument("token")
    p_verify.set_defaults(func=cmd_verify)

    p_unlock = sub.add_parser("unlock", help="clear a lockout on a user account")
    p_unlock.add_argument("username")
    p_unlock.set_defaults(func=cmd_unlock)

    p_audit = sub.add_parser("audit", help="show recent audit log entries")
    p_audit.add_argument("--limit", type=int, default=20)
    p_audit.set_defaults(func=cmd_audit)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    init_db(args.db)
    args.func(args)


if __name__ == "__main__":
    main()
