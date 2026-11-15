"""Put a doubt to the user directly: one window, two buttons, no terminal.

The window is shown by the hook process itself, outside the conversation, so the agent
cannot answer it by writing something. It stays on top of everything, the safe answer
is the default button, and no answer in time counts as a refusal.

One honest limit: an agent that has been given tools to operate the desktop could, in
principle, click the button. Where that matters, set "confirm_with" to "code".
"""

from __future__ import annotations

import os

YES, NO, TIMEOUT = "yes", "no", "timeout"

_MB_YESNO = 0x4
_MB_ICONWARNING = 0x30
_MB_DEFBUTTON2 = 0x100      # "No" is what Enter gives
_MB_SYSTEMMODAL = 0x1000
_MB_SETFOREGROUND = 0x10000
_MB_TOPMOST = 0x40000


def ask_user(text: str, title: str = "Claude Code Guard", timeout: float = 120) -> str | None:
    """Show a Yes / No window. Returns "yes", "no" or "timeout".

    Returns None where no window can be shown (not Windows, or no desktop to show it
    on); the caller then falls back to an approval code.
    """
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        box = ctypes.WinDLL("user32", use_last_error=True).MessageBoxTimeoutW
    except (OSError, AttributeError):
        return None
    box.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT, wintypes.WORD, wintypes.DWORD]
    box.restype = ctypes.c_int
    flags = _MB_YESNO | _MB_ICONWARNING | _MB_DEFBUTTON2 | _MB_SYSTEMMODAL | _MB_SETFOREGROUND | _MB_TOPMOST
    result = box(None, text, title, flags, 0, int(timeout * 1000))
    return {6: YES, 7: NO, 32000: TIMEOUT}.get(result)


def doubt_text(tool: str, action: str, findings: list[str], timeout: float) -> str:
    """What the window says. The guard's reasons come first; the agent's own words come
    last and are labelled as such, because they are the part an attacker could write."""
    why = "\n".join(f"  -  {line}" for line in findings)
    return (
        "Claude is about to do something this guard is not sure about.\n\n"
        f"WHY IT IS A DOUBT\n{why}\n\n"
        f"WHAT IT WANTS TO DO  ({tool}, in its own words)\n  {action}\n\n"
        "Yes  =  allow it this once.\n"
        "No  =  refuse.\n\n"
        f"No answer in {int(timeout)} seconds counts as No."
    )
