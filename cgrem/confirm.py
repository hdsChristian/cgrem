"""The Windows Yes/No box CGRem shows when the MCP client can't confirm a PROD query.

The Claude desktop app talks the 2026 MCP protocol, which doesn't let a server ask the
client anything in the middle of a tool call, so ctx.elicit fails there with
NoBackChannelError. In that case run_query asks here instead: a plain Windows message
box on Christian's desktop, raised by the CGRem process itself, outside the MCP
conversation, so nothing Claude sends can answer it.

No is the default button, and the box answers No by itself after TIMEOUT_S seconds.
"""
import ctypes
import sys
from ctypes import wintypes

TIMEOUT_S = 120
MAX_SQL_CHARS = 4000

TITLE = "CGRem: run this on Arctech PROD?"

MB_YESNO = 0x00000004
MB_ICONWARNING = 0x00000030
MB_DEFBUTTON2 = 0x00000100        # No is the default button
MB_SYSTEMMODAL = 0x00001000
MB_SETFOREGROUND = 0x00010000
MB_TOPMOST = 0x00040000
FLAGS = MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SYSTEMMODAL | MB_SETFOREGROUND | MB_TOPMOST

IDYES = 6
IDNO = 7
MB_TIMEDOUT = 32000


def message(label: str, database: str, sql: str) -> str:
    """The text of the box: where it runs, then the SQL (cut short only if it's very long)."""
    shown = sql.strip()
    if len(shown) > MAX_SQL_CHARS:
        more = len(shown) - MAX_SQL_CHARS
        shown = (f"{shown[:MAX_SQL_CHARS]}\n\n... {more:,} more characters not shown. "
                 "Click No unless you know the rest.")
    return (f"From: {label}, database {database}\n\n{shown}\n\n"
            f"Yes runs it. No (or no answer within {TIMEOUT_S} s) stops it.")


def ask(text: str, timeout_s: int = TIMEOUT_S) -> str:
    """Show the box and wait. Returns 'yes', 'no' or 'timeout'.

    Raises if the box can't be shown (not Windows, no desktop); run_query then refuses.
    """
    if sys.platform != "win32":
        raise RuntimeError("the PROD confirmation box needs Windows")
    user32 = ctypes.WinDLL("user32", use_last_error=True)

    # MessageBoxTimeoutW is undocumented but has been in user32 since Windows XP.
    # Without it, fall back to a box that waits for a click.
    box = getattr(user32, "MessageBoxTimeoutW", None)
    if box is not None:
        box.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR,
                        wintypes.UINT, wintypes.WORD, wintypes.DWORD]
        box.restype = ctypes.c_int
        rc = box(None, text, TITLE, FLAGS, 0, timeout_s * 1000)
    else:
        box = user32.MessageBoxW
        box.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT]
        box.restype = ctypes.c_int
        rc = box(None, text, TITLE, FLAGS)

    if rc == 0:
        raise ctypes.WinError(ctypes.get_last_error())
    if rc == IDYES:
        return "yes"
    if rc == MB_TIMEDOUT:
        return "timeout"
    return "no"
