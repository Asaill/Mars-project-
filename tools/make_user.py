"""Print one MARS_USERS entry for a new account.

    python tools/make_user.py NAME ROLE        (ROLE is analyst or team)

The password is asked for twice and never shown. Put the printed entry into MARS_USERS in .env
(several entries are separated by commas) and set MARS_SECRET to a long random text, for example
the output of:  python -c "import secrets; print(secrets.token_hex(32))"
"""

import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.auth import ROLES, hash_password  # noqa: E402


def main():
    if len(sys.argv) != 3 or sys.argv[2] not in ROLES or not sys.argv[1].isalnum():
        sys.exit("Usage: python tools/make_user.py NAME ROLE   (NAME: letters and digits; ROLE: analyst or team)")
    password = getpass.getpass("Password: ")
    if len(password) < 10:
        sys.exit("Use a password of at least 10 characters.")
    if password != getpass.getpass("Again: "):
        sys.exit("The two passwords differ.")
    print(f"{sys.argv[1]}:{sys.argv[2]}:{hash_password(password)}")


if __name__ == "__main__":
    main()
