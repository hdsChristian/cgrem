"""Reads config.toml and local.toml, and fetches passwords from Windows Credential Manager.

config.toml is shared (in git): the servers and the linked-server rules.
local.toml is each person's own (git-ignored): the read-only login they connect as.
"""
import tomllib
from dataclasses import dataclass
from pathlib import Path

import keyring

from .guard import Policy

CONFIG_PATH = Path(__file__).resolve().parent.parent / "config.toml"
LOCAL_PATH = Path(__file__).resolve().parent.parent / "local.toml"
KEYRING_PREFIX = "CGRem/"
PLACEHOLDER_LOGIN = "Firstname.Lastname-Read"     # what local.example.toml holds


@dataclass(frozen=True)
class Server:
    key: str
    label: str
    host: str
    port: int
    login: str
    default_database: str
    encrypt: bool
    trust_server_certificate: bool
    # Linked servers. The first is this server's own allowlist; the others are
    # the same for every server (they sit at the top of config.toml).
    linked_servers: tuple[str, ...] = ()            # may be read through from this server
    prod_linked_servers: tuple[str, ...] = ()       # names that lead to live PROD
    never_linked_servers: tuple[str, ...] = ()      # never reachable
    mysql_linked_servers: tuple[str, ...] = ()      # names that lead to MySQL, not SQL Server

    @property
    def keyring_service(self) -> str:
        return KEYRING_PREFIX + self.key


def local_login() -> str:
    """The login from local.toml, or "" when there is no local.toml or no login in it."""
    if not LOCAL_PATH.exists():
        return ""
    with open(LOCAL_PATH, "rb") as f:
        return str(tomllib.load(f).get("login", "")).strip()


def load_servers() -> dict[str, Server]:
    with open(CONFIG_PATH, "rb") as f:
        raw = tomllib.load(f)
    login = local_login()
    prod_links = tuple(raw.get("prod_linked_servers", []))
    never_links = tuple(raw.get("never_linked_servers", []))
    mysql_links = tuple(raw.get("mysql_linked_servers", []))
    servers = {}
    for key, s in raw.get("servers", {}).items():
        links = tuple(s.get("linked_servers", []))
        # A name can't be both allowed and never. Stop here rather than let the
        # guard sort it out: this is a mistake in config.toml that needs fixing.
        clash = [name for name in links if name.upper() in {n.upper() for n in never_links}]
        if clash:
            raise ValueError(
                f"config.toml: server '{key}' lists {', '.join(clash)} in linked_servers, "
                "but it is in never_linked_servers. Remove it from linked_servers"
            )
        servers[key] = Server(
            key=key,
            label=s.get("label", key),
            host=s["host"],
            port=int(s.get("port", 1433)),
            login=login,                            # the same login on every server
            default_database=s.get("default_database", "master"),
            encrypt=bool(s.get("encrypt", True)),
            trust_server_certificate=bool(s.get("trust_server_certificate", False)),
            linked_servers=links,
            prod_linked_servers=prod_links,
            never_linked_servers=never_links,
            mysql_linked_servers=mysql_links,
        )
    return servers


def get_server(key: str) -> Server:
    servers = load_servers()
    if key not in servers:
        raise ValueError(f"Unknown server '{key}'. Known: {', '.join(servers)}")
    s = servers[key]
    if s.login in ("", PLACEHOLDER_LOGIN):
        raise ValueError(
            "No login set up yet: copy local.example.toml to local.toml and put your "
            "read-only login in it (README, 'Setting up for a new person')"
        )
    if "CHANGE_ME" in (s.host, s.login):
        raise ValueError(f"Server '{key}' isn't set up yet: fill in its host in config.toml and your login in local.toml")
    return s


def guard_policy(server: Server) -> Policy:
    """What guard.check() needs to know about a server: check(sql, guard_policy(server))."""
    return Policy(
        server_key=server.key,
        linked_servers=server.linked_servers,
        prod_linked_servers=server.prod_linked_servers,
        never_linked_servers=server.never_linked_servers,
        mysql_linked_servers=server.mysql_linked_servers,
    )


def get_password(server: Server) -> str:
    pwd = keyring.get_password(server.keyring_service, server.login)
    if pwd is None:
        raise ValueError(
            f"No password stored for {server.login} on '{server.key}'. "
            f"Run: uv run cgrem-set-password {server.key}"
        )
    return pwd
