"""Tests for config.toml and cgrem.config. Offline: they read the files, nothing else.

Each test gets its own local.toml (the login), so they pass for anyone, with or
without a local.toml of their own.

These pin down the linked-server lists, because a wrong entry there is what
would let a query reach a server it shouldn't.
"""
import tomllib

import pytest

from cgrem import config
from cgrem.guard import check


def _write_local(path, login):
    path.write_text(f'login = "{login}"' + chr(10), encoding="utf-8")
    return path


@pytest.fixture(autouse=True)
def a_login(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "LOCAL_PATH", _write_local(tmp_path / "local.toml", "Test.Person-Read"))


def test_the_four_servers():
    servers = config.load_servers()
    assert {key: s.host for key, s in servers.items()} == {
        "prod": "172.31.1.12",              # HDS-SQL-2022
        "dwh": "172.31.1.100",              # HDS-SQL-DWH
        "sandbox": "172.31.1.152",          # MASK-SQL-2022
        "sandbox_dwh": "172.31.1.247",      # MASK-SQL-DWH
    }
    assert {s.login for s in servers.values()} == {"Test.Person-Read"}   # from local.toml
    assert servers["sandbox"].default_database == "HDSRouting-SandBox"
    assert servers["sandbox_dwh"].default_database == "HDSDWH-Sandbox"


def test_linked_server_allowlists():
    servers = config.load_servers()
    assert {key: s.linked_servers for key, s in servers.items()} == {
        "prod": ("172.31.1.100",),
        "dwh": ("PROD", "BILLINGMYSQL"),   # live PROD, the billing MySQL
        "sandbox": ("172.31.1.12", "172.31.1.247"),
        "sandbox_dwh": ("172.31.1.152",),
    }
    for s in servers.values():
        assert s.prod_linked_servers == ("PROD", "172.31.1.12")
        assert s.never_linked_servers == ("172.31.1.87",)
        assert s.mysql_linked_servers == ("BILLINGMYSQL",)


def test_the_decommissioned_server_is_on_no_allowlist():
    for s in config.load_servers().values():
        assert "172.31.1.87" not in s.linked_servers
        assert "172.31.1.87" not in s.prod_linked_servers
        assert s.host != "172.31.1.87"


def test_guard_policy_carries_the_lists_to_the_guard():
    servers = config.load_servers()
    dwh = config.guard_policy(servers["dwh"])
    sandbox = config.guard_policy(servers["sandbox"])

    v = check("SELECT TOP 1 * FROM PROD.[HDSRouting-V2].dbo.Run", dwh)
    assert v.allowed and v.linked_servers == ["PROD"] and v.touches_prod

    v = check("SELECT TOP 1 * FROM [172.31.1.12].[HDSRouting-V2].dbo.Run", sandbox)
    assert v.allowed and v.touches_prod

    v = check("SELECT * FROM OPENQUERY(BILLINGMYSQL, 'SELECT id FROM new_schema.pnc_contractors LIMIT 5')", dwh)
    assert v.allowed and v.linked_servers == ["BILLINGMYSQL"] and not v.touches_prod
    v = check("SELECT * FROM OPENQUERY(BILLINGMYSQL, 'SELECT 1 /*! INTO OUTFILE ''/tmp/f'' */')", dwh)
    assert not v.allowed and "comment" in v.reason      # the MySQL rules reach the guard

    for server in servers.values():         # .87 is refused from every server
        v = check("SELECT TOP 1 * FROM [172.31.1.87].HDSRouting.dbo.Run", config.guard_policy(server))
        assert not v.allowed


def test_a_never_server_in_an_allowlist_stops_the_load(tmp_path, monkeypatch):
    bad = tmp_path / "config.toml"
    bad.write_text(
        'never_linked_servers = ["172.31.1.87"]\n'
        "[servers.prod]\n"
        'host = "172.31.1.12"\n'
        'linked_servers = ["172.31.1.100", "172.31.1.87"]\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(config, "CONFIG_PATH", bad)
    with pytest.raises(ValueError, match="never_linked_servers"):
        config.load_servers()


def test_config_toml_holds_no_login():
    # The login is each person's own: it belongs in local.toml, never in the shared file.
    with open(config.CONFIG_PATH, "rb") as f:
        raw = tomllib.load(f)
    for key, s in raw["servers"].items():
        assert "login" not in s, f"config.toml: server '{key}' has a login; it goes in local.toml"


def test_no_local_toml_means_not_set_up(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "LOCAL_PATH", tmp_path / "missing.toml")
    assert {s.login for s in config.load_servers().values()} == {""}
    with pytest.raises(ValueError, match="local.example.toml"):
        config.get_server("prod")


def test_an_unedited_copy_of_the_example_is_not_set_up(tmp_path, monkeypatch):
    example = config.CONFIG_PATH.parent / "local.example.toml"
    with open(example, "rb") as f:
        assert tomllib.load(f)["login"] == config.PLACEHOLDER_LOGIN
    local = tmp_path / "local.toml"
    local.write_bytes(example.read_bytes())
    monkeypatch.setattr(config, "LOCAL_PATH", local)
    with pytest.raises(ValueError, match="local.toml"):
        config.get_server("prod")
