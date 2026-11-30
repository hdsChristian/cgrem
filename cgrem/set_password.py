"""Stores a server's password in Windows Credential Manager.

Usage: uv run cgrem-set-password prod
"""
import getpass
import sys

import keyring

from . import config


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("Usage: cgrem-set-password <server>   e.g. prod or dwh")
    s = config.get_server(sys.argv[1])
    pwd = getpass.getpass(f"Password for {s.login} on {s.label}: ")
    if not pwd:
        sys.exit("Nothing entered, nothing stored.")
    keyring.set_password(s.keyring_service, s.login, pwd)
    print(f"Stored in Windows Credential Manager as '{s.keyring_service}' / {s.login}.")


if __name__ == "__main__":
    main()
