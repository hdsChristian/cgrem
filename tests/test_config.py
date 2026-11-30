"""Tests for config.toml and cgrem.config. Offline: they read the file, nothing else.

These pin down the linked-server lists, because a wrong entry there is what
would let a query reach a server it shouldn't.
"""
import pytest

from cgrem import config
from cgrem.guard import check


def test_the_four_servers():
    servers = config.load_servers()
    assert {key: s.host for key, s in servers.items()} == {
        "prod": "172.31.1.12",              # HDS-SQL-2022
        "dwh": "172.31.1.100",              # HDS-SQL-DWH
        "sandbox": "172.31.1.152",          # MASK-SQL-2022
        "sandbox_dwh": "172.31.1.247",      # MASK-SQL-DWH
    }
    assert {s.login for s in servers.values()} == {"Christian.Garcia-Read"}
    assert servers["sandbox"].default_database == "HDSRouting-SandBox"
    assert servers["sandbox_dwh"].default_database == "HDSDWH-Sandbox"


def test_linked_server_allowlists():
    servers = config.load_servers()
    assert {key: s.linked_servers for key, s in servers.items()} == {
        "prod": ("172.31.1.100",),
        "dwh": ("PROD",),
        "sandbox": ("172.31.1.12", "172.31.1.247"),
        "sandbox_dwh": ("172.31.1.152",),
    }
    for s in servers.values():
        assert s.prod_linked_servers == ("PROD", "172.31.1.12")
        assert s.never_linked_servers == ("172.31.1.87",)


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

    for server in servers.values():         # .87 is refused from every server
        v = check("SELECT TOP 1 * FROM [172.31.1.87].HDSRouting.dbo.Run", config.guard_policy(server))
        assert not v.allowed


def test_a_never_server_in_an_allowlist_stops_the_load(tmp_path, monkeypatch):
    bad = tmp_path / "config.toml"
    bad.write_text(
        'never_linked_servers = ["172.31.1.87"]\n'
        "[servers.prod]\n"
        'host = "172.31.1.12"\n'
        'login = "x"\n'
        'linked_servers = ["172.31.1.100", "172.31.1.87"]\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(config, "CONFIG_PATH", bad)
    with pytest.raises(ValueError, match="never_linked_servers"):
        config.load_servers()
