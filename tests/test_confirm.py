"""Tests for the PROD confirmation: the client's box first, the Windows box when the
client can't be asked mid-call, and refusal whenever neither gives a clear yes.

Offline: the Windows box, the database and the audit file are all stubbed.
"""
import anyio
import pytest
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.exceptions import NoBackChannelError

from cgrem import confirm, server

PROD_SQL = "SELECT TOP 1 Id FROM dbo.Run;"


class Answer:
    def __init__(self, action, run=None):
        self.action = action
        self.data = None if run is None else server.ProdConfirm(run=run)


class Ctx:
    """Stands in for the MCP Context; elicit either answers or raises."""

    def __init__(self, answer=None, error=None):
        self.answer, self.error, self.elicited = answer, error, 0

    async def elicit(self, message, schema):
        self.elicited += 1
        if self.error:
            raise self.error
        return self.answer


@pytest.fixture
def box(monkeypatch):
    """Stub the Windows box. Set box.reply to 'yes' / 'no' / 'timeout' or an exception."""
    class Box:
        reply = "no"
        shown = []

    def fake_ask(text, timeout_s=confirm.TIMEOUT_S):
        Box.shown.append(text)
        if isinstance(Box.reply, Exception):
            raise Box.reply
        return Box.reply

    Box.shown = []
    monkeypatch.setattr(confirm, "ask", fake_ask)
    return Box


@pytest.fixture
def ran(monkeypatch):
    """Stub the database and the audit file; record what ran and what was logged."""
    log = {"executed": [], "audit": []}

    def fake_execute(server_key, database, sql):
        log["executed"].append((server_key, database, sql))
        return {"result_sets": [{"row_count": 1, "csv": None}], "messages": []}

    monkeypatch.setattr(server, "_execute", fake_execute)
    monkeypatch.setattr(server.audit, "write", lambda entry: log["audit"].append(entry))
    return log


def run(ctx, sql=PROD_SQL, server_key="prod", database="HDSRouting-V2"):
    return anyio.run(server.run_query, server_key, database, sql, ctx)


# ------------------------------------------------------------ the box's text

def test_message_shows_where_and_the_full_sql():
    text = confirm.message("Arctech PROD (HDS-SQL-2022)", "HDSRouting-V2", PROD_SQL)
    assert "Arctech PROD (HDS-SQL-2022), database HDSRouting-V2" in text
    assert PROD_SQL in text
    assert "not shown" not in text


def test_message_cuts_very_long_sql_and_says_so():
    sql = "SELECT TOP 1 Id FROM dbo.Run WHERE Id IN (" + ",".join(["1"] * 5000) + ");"
    text = confirm.message("Arctech PROD", "HDSRouting-V2", sql)
    assert sql not in text
    assert f"{len(sql) - confirm.MAX_SQL_CHARS:,} more characters not shown" in text
    assert "Click No" in text


def test_box_defaults_to_no_and_stays_on_top():
    assert confirm.FLAGS & confirm.MB_DEFBUTTON2
    assert confirm.FLAGS & confirm.MB_YESNO
    assert confirm.FLAGS & confirm.MB_TOPMOST


# ------------------------------------------------------------ client's box (elicit)

def test_elicit_yes_runs_without_the_windows_box(box, ran):
    run(Ctx(Answer("accept", run=True)))
    assert len(ran["executed"]) == 1
    assert box.shown == []
    assert ran["audit"][-1]["confirm_via"] == "elicit"


@pytest.mark.parametrize("answer", [
    Answer("accept", run=False),     # accepted but the tick left off
    Answer("accept"),                # accepted with no data
    Answer("decline"),
    Answer("cancel"),
])
def test_elicit_anything_but_a_ticked_yes_is_refused(box, ran, answer):
    with pytest.raises(ToolError, match="declined"):
        run(Ctx(answer))
    assert ran["executed"] == []
    assert box.shown == []


def test_other_elicit_failures_refuse_and_skip_the_windows_box(box, ran):
    box.reply = "yes"
    with pytest.raises(ToolError, match="couldn't ask"):
        run(Ctx(error=RuntimeError("client went away")))
    assert ran["executed"] == []
    assert box.shown == []
    assert ran["audit"][-1]["outcome"] == "not_confirmed"


# ------------------------------------------------------------ Windows box (no back channel)

def test_no_back_channel_yes_on_the_box_runs(box, ran):
    box.reply = "yes"
    run(Ctx(error=NoBackChannelError("elicitation/create")))
    assert len(ran["executed"]) == 1
    assert len(box.shown) == 1 and PROD_SQL in box.shown[0]
    last = ran["audit"][-1]
    assert (last["outcome"], last["confirm_via"], last["approved"]) == ("ok", "windows_box", True)


def test_no_back_channel_no_on_the_box_is_refused(box, ran):
    box.reply = "no"
    with pytest.raises(ToolError, match="declined"):
        run(Ctx(error=NoBackChannelError("elicitation/create")))
    assert ran["executed"] == []
    assert ran["audit"][-1]["outcome"] == "declined"


def test_no_back_channel_no_answer_is_refused(box, ran):
    box.reply = "timeout"
    with pytest.raises(ToolError, match="no answer"):
        run(Ctx(error=NoBackChannelError("elicitation/create")))
    assert ran["executed"] == []
    assert ran["audit"][-1]["confirm_answer"] == "timeout"


def test_no_back_channel_and_no_box_is_refused(box, ran):
    box.reply = OSError("no desktop")
    with pytest.raises(ToolError, match="couldn't ask"):
        run(Ctx(error=NoBackChannelError("elicitation/create")))
    assert ran["executed"] == []
    assert ran["audit"][-1]["outcome"] == "not_confirmed"


# ------------------------------------------------------------ not PROD: no confirmation

def test_sandbox_query_asks_nobody(box, ran):
    ctx = Ctx(error=NoBackChannelError("elicitation/create"))
    run(ctx, sql="SELECT 1 AS x;", server_key="sandbox", database="HDSRouting-SandBox")
    assert ctx.elicited == 0
    assert box.shown == []
    assert len(ran["executed"]) == 1


def test_sandbox_query_through_prod_link_still_asks(box, ran):
    box.reply = "no"
    with pytest.raises(ToolError, match="declined"):
        run(Ctx(error=NoBackChannelError("elicitation/create")),
            sql="SELECT TOP 1 Id FROM [172.31.1.12].[HDSRouting-V2].dbo.Run;",
            server_key="sandbox", database="HDSRouting-SandBox")
    assert len(box.shown) == 1
    assert ran["executed"] == []
