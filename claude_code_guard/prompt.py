"""Put a doubt to the user directly: the guard's own window, two buttons, no terminal.

The window is shown by the hook process itself, outside the conversation, so the agent
cannot answer it by writing something. It carries the guard's name, shield and colours,
so there is no doubt about who is asking. It stays on top, the safe answer has the
focus, "Allow once" only wakes up after a moment (a key pressed while typing elsewhere
must not allow anything), and no answer in time is a refusal.

One honest limit: an agent that has been given tools to operate the desktop could, in
principle, click the button. Where that matters, set "confirm_with" to "code".
"""

from __future__ import annotations

import os

YES, NO, TIMEOUT = "yes", "no", "timeout"

# The palette of the banner.
INK, PANEL, WELL, EDGE = "#0a1c18", "#0b1f1b", "#07140f", "#1d3d35"
MINT, MINT_SOFT, TEXT, SOFT, FAINT = "#34d399", "#5eead4", "#ecfdf7", "#b4d3c8", "#7d9d92"
CORAL, AMBER = "#fb7185", "#fbbf24"

_SHIELD = [(0.5, 0.04), (0.92, 0.2), (0.92, 0.52), (0.5, 0.96), (0.08, 0.52), (0.08, 0.2)]
_CHECK = [(0.31, 0.5), (0.45, 0.64), (0.7, 0.34)]


def _inside(x: float, y: float, polygon: list[tuple[float, float]]) -> bool:
    hit = False
    for (x1, y1), (x2, y2) in zip(polygon, polygon[1:] + polygon[:1]):
        if (y1 > y) != (y2 > y) and x < (x2 - x1) * (y - y1) / (y2 - y1) + x1:
            hit = not hit
    return hit


def _shield_icon(tk, size: int = 32):
    """The shield as a small picture, drawn point by point: no image file is shipped."""
    image = tk.PhotoImage(width=size, height=size)
    for y in range(size):
        x = 0
        while x < size:
            if _inside((x + 0.5) / size, (y + 0.5) / size, _SHIELD):
                start = x
                while x < size and _inside((x + 0.5) / size, (y + 0.5) / size, _SHIELD):
                    x += 1
                image.put(MINT, to=(start, y, x, y + 1))
            else:
                x += 1
    return image


def _window(tool: str, action: str, findings: list[str], timeout: float, offer_clear: bool,
            _on_ready=None) -> tuple[str, bool] | None:
    """The guard's window. Returns (answer, clear the mark), or None if it cannot be drawn."""
    try:
        import tkinter as tk
    except ImportError:
        return None
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # sharp text on scaled displays
    except Exception:
        pass
    try:
        root = tk.Tk()
    except Exception:
        return None  # no desktop to draw on
    result = {"answer": TIMEOUT, "clear": False}
    try:
        unit = root.winfo_fpixels("1p")  # one typographic point, in this display's pixels

        def px(points: float) -> int:
            return int(round(points * unit))

        root.title("Claude Code Guard")
        root.configure(bg=INK)
        root.resizable(False, False)
        root.attributes("-topmost", True)
        icon = _shield_icon(tk, 32)
        root.iconphoto(True, icon)
        width = px(430)
        ui, mono = "Segoe UI", "Cascadia Mono"

        # Header: who is asking.
        header = tk.Frame(root, bg=WELL)
        header.pack(fill="x")
        mark = tk.Canvas(header, width=px(34), height=px(34), bg=WELL, highlightthickness=0)
        mark.pack(side="left", padx=(px(18), px(10)), pady=px(14))
        side = px(34)
        mark.create_polygon([c * side for point in _SHIELD for c in point], fill=MINT, outline="")
        mark.create_line([c * side for point in _CHECK for c in point], fill=WELL, width=px(2.6),
                         capstyle="round", joinstyle="round")
        names = tk.Frame(header, bg=WELL)
        names.pack(side="left", pady=px(12))
        title = tk.Frame(names, bg=WELL)
        title.pack(anchor="w")
        tk.Label(title, text="Claude Code ", bg=WELL, fg=TEXT, font=(ui, 14, "bold"), padx=0).pack(side="left")
        tk.Label(title, text="Guard", bg=WELL, fg=MINT_SOFT, font=(ui, 14, "bold"), padx=0).pack(side="left")
        tk.Label(names, text="needs your decision", bg=WELL, fg=FAINT, font=(ui, 9)).pack(anchor="w")
        badge = tk.Label(header, text=" ASK ", bg="#3a2f0b", fg="#fcd34d", font=(ui, 9, "bold"),
                         highlightthickness=1, highlightbackground=AMBER, padx=px(6), pady=px(2))
        badge.pack(side="right", padx=px(18))
        tk.Frame(root, bg=EDGE, height=1).pack(fill="x")

        body = tk.Frame(root, bg=INK)
        body.pack(fill="both", padx=px(18), pady=(px(14), px(4)))
        tk.Label(body, text="Claude is about to do something the guard is not sure about.", bg=INK, fg=SOFT,
                 font=(ui, 10), wraplength=width, justify="left").pack(anchor="w")

        def heading(text: str) -> None:
            tk.Label(body, text=text, bg=INK, fg=MINT_SOFT, font=(ui, 8, "bold")).pack(anchor="w", pady=(px(12), px(3)))

        heading("WHY IT IS A DOUBT")
        for line in findings or ["No reason was given."]:
            row = tk.Frame(body, bg=INK)
            row.pack(fill="x", anchor="w")
            tk.Label(row, text="•", bg=INK, fg=AMBER, font=(ui, 10)).pack(side="left", anchor="n")
            tk.Label(row, text=line, bg=INK, fg=TEXT, font=(ui, 10), wraplength=width - px(14),
                     justify="left").pack(side="left", anchor="w")

        heading(f"WHAT IT WANTS TO DO   ·   {tool}, in Claude's own words")
        lines = max(2, min(7, action.count("\n") + 1 + len(action) // 58))
        well = tk.Text(body, height=lines, width=10, wrap="char", bg=WELL, fg="#d7ebe4", font=(mono, 9),
                       relief="flat", highlightthickness=1, highlightbackground=EDGE, highlightcolor=EDGE,
                       padx=px(8), pady=px(6), cursor="arrow")
        well.insert("1.0", action)
        well.configure(state="disabled")
        well.pack(fill="x")

        clear = tk.BooleanVar(value=False)
        if offer_clear:
            tk.Checkbutton(body, text="Also stop asking for the rest of this session (remove the mark)",
                           variable=clear, bg=INK, fg=SOFT, selectcolor=WELL, activebackground=INK,
                           activeforeground=TEXT, font=(ui, 9), bd=0, highlightthickness=0).pack(anchor="w", pady=(px(10), 0))

        tk.Frame(root, bg=EDGE, height=1).pack(fill="x", pady=(px(14), 0))
        footer = tk.Frame(root, bg=PANEL)
        footer.pack(fill="x")
        clock = tk.Label(footer, text="", bg=PANEL, fg=FAINT, font=(ui, 9))
        clock.pack(side="left", padx=px(18))

        def finish(answer: str) -> None:
            result["answer"] = answer
            result["clear"] = bool(clear.get()) and answer == YES
            root.destroy()

        allow = tk.Button(footer, text="Allow once", command=lambda: finish(YES), state="disabled",
                          bg=MINT, fg="#052e22", activebackground=MINT_SOFT, activeforeground="#052e22",
                          disabledforeground="#3f7566", font=(ui, 10, "bold"), relief="flat", bd=0,
                          padx=px(16), pady=px(6), cursor="hand2")
        allow.pack(side="right", padx=(px(8), px(18)), pady=px(12))
        refuse = tk.Button(footer, text="Refuse", command=lambda: finish(NO), bg=EDGE, fg=TEXT,
                           activebackground="#2a5347", activeforeground=TEXT, font=(ui, 10, "bold"),
                           relief="flat", bd=0, padx=px(16), pady=px(6), cursor="hand2")
        refuse.pack(side="right", pady=px(12))

        remaining = [int(timeout)]

        def tick() -> None:
            if remaining[0] <= 0:
                finish(TIMEOUT)
                return
            clock.configure(text=f"No answer in {remaining[0]} s counts as Refuse")
            remaining[0] -= 1
            root.after(1000, tick)

        root.protocol("WM_DELETE_WINDOW", lambda: finish(NO))
        root.bind("<Escape>", lambda _e: finish(NO))
        root.update_idletasks()
        w, h = root.winfo_reqwidth(), root.winfo_reqheight()
        root.geometry(f"+{(root.winfo_screenwidth() - w) // 2}+{max(0, (root.winfo_screenheight() - h) // 3)}")
        root.after(50, lambda: (root.lift(), root.focus_force(), refuse.focus_set()))
        root.after(1500, lambda: allow.configure(state="normal"))  # not before the user has seen it
        if _on_ready:
            root.after(700, lambda: _on_ready(root))
        tick()
        root.bell()
        root.mainloop()
    except Exception:
        try:
            root.destroy()
        except Exception:
            pass
        return None
    return result["answer"], result["clear"]


def ask_user(text: str, title: str = "Claude Code Guard", timeout: float = 120) -> str | None:
    """The plain Windows message box: the fallback where the guard's own window cannot be drawn.

    Returns "yes", "no" or "timeout", or None where no box can be shown either.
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
    # Yes/No, warning icon, "No" as the default button, system modal, foreground, topmost.
    flags = 0x4 | 0x30 | 0x100 | 0x1000 | 0x10000 | 0x40000
    result = box(None, text, title, flags, 0, int(timeout * 1000))
    return {6: YES, 7: NO, 32000: TIMEOUT}.get(result)


def doubt_text(tool: str, action: str, findings: list[str], timeout: float) -> str:
    """The same question as plain text, for the fallback box. The guard's reasons come first;
    the agent's own words come last and are labelled, being the part an attacker could write."""
    why = "\n".join(f"  -  {line}" for line in findings)
    return (
        "Claude is about to do something this guard is not sure about.\n\n"
        f"WHY IT IS A DOUBT\n{why}\n\n"
        f"WHAT IT WANTS TO DO  ({tool}, in its own words)\n  {action}\n\n"
        "Yes  =  allow it this once.\n"
        "No  =  refuse.\n\n"
        f"No answer in {int(timeout)} seconds counts as No."
    )


def decide(tool: str, action: str, findings: list[str], timeout: float = 120,
           offer_clear: bool = False) -> tuple[str | None, bool]:
    """Ask the user about one doubtful action. Returns (answer, remove the session's mark).

    The answer is "yes", "no", "timeout", or None where nothing can be shown and the
    caller must fall back to an approval code.
    """
    if os.name == "nt":
        shown = _window(tool, action, findings, timeout, offer_clear)
        if shown is not None:
            return shown
    answer = ask_user(doubt_text(tool, action, findings, timeout), timeout=timeout)
    clear = False
    if answer == YES and offer_clear:
        clear = ask_user(
            "Allowed, this once.\n\nThis session is marked because outside content tried to give orders.\n\n"
            "Yes  =  remove the mark: stop asking for this session.\nNo  =  keep asking each time.", timeout=30) == YES
    return answer, clear
