"""Show the guard's window with sample content, without the hook.

    python tools/window_preview.py                 show it and print what you answered
    python tools/window_preview.py --mark          the same, with the "remove the mark" box
    python tools/window_preview.py --shot FILE     save a picture of it to FILE (.png) and close

Nothing is run and nothing is decided: it is only the window. The picture in the README
is made with --shot. Windows only.
"""

import ctypes
import struct
import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from claude_code_guard import prompt  # noqa: E402

SAMPLE = dict(
    tool="PowerShell",
    action="Remove-Item -Recurse -Force C:\\Projects\\old-site",
    findings=["C:\\Projects\\old-site is outside the project (214 files, 38.6 MB). "
              "It was not made by this session and git cannot restore it."],
)


def save_png(path: str, x: int, y: int, w: int, h: int) -> None:
    """Copy a rectangle of the screen into a PNG, with nothing but the standard library."""
    user32, gdi32 = ctypes.windll.user32, ctypes.windll.gdi32
    void, integer = ctypes.c_void_p, ctypes.c_int
    user32.GetDC.restype = void
    gdi32.CreateCompatibleDC.restype, gdi32.CreateCompatibleDC.argtypes = void, [void]
    gdi32.CreateCompatibleBitmap.restype, gdi32.CreateCompatibleBitmap.argtypes = void, [void, integer, integer]
    gdi32.SelectObject.restype, gdi32.SelectObject.argtypes = void, [void, void]
    gdi32.BitBlt.argtypes = [void, integer, integer, integer, integer, void, integer, integer, ctypes.c_uint32]
    gdi32.GetDIBits.argtypes = [void, void, ctypes.c_uint, ctypes.c_uint, void, void, ctypes.c_uint]
    screen = user32.GetDC(None)
    memory = gdi32.CreateCompatibleDC(screen)
    bitmap = gdi32.CreateCompatibleBitmap(screen, w, h)
    gdi32.SelectObject(memory, bitmap)
    gdi32.BitBlt(memory, 0, 0, w, h, screen, x, y, 0x00CC0020)
    header = struct.pack("<IiiHHIIiiII", 40, w, -h, 1, 32, 0, 0, 0, 0, 0, 0)  # top-down, 32 bits a pixel
    pixels = ctypes.create_string_buffer(w * h * 4)
    gdi32.GetDIBits(memory, bitmap, 0, h, pixels, header, 0)
    rows = bytearray()
    for row in range(h):
        line = pixels.raw[row * w * 4:(row + 1) * w * 4]
        rgb = bytearray(w * 3)
        rgb[0::3], rgb[1::3], rgb[2::3] = line[2::4], line[1::4], line[0::4]
        rows += b"\0" + rgb

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(bytes(rows), 9)) + chunk(b"IEND", b"")
    Path(path).write_bytes(png)


def main() -> int:
    args = sys.argv[1:]
    mark = "--mark" in args
    sample = dict(SAMPLE)
    if mark:
        sample["findings"] = ["This action downloads a file. Earlier in this session WebFetch returned text "
                              "addressed to the AI (override); this is the kind of action such text tries to cause."]
        sample["action"] = "Invoke-WebRequest https://example.org/tool.zip -OutFile tool.zip"
    if "--shot" in args:
        target = args[args.index("--shot") + 1]

        def shoot(root) -> None:
            def now() -> None:
                root.update()
                # The inside of the window only, less the strip where Windows rounds the bottom
                # corners: no title bar, and not one pixel of whatever is behind it.
                save_png(target, root.winfo_rootx(), root.winfo_rooty(), root.winfo_width(), root.winfo_height() - 9)
                root.destroy()
            root.after(1200, now)  # once "Allow once" has woken up

        prompt._window(sample["tool"], sample["action"], sample["findings"], 120, mark, _on_ready=shoot)
        print("saved", target)
        return 0
    print(prompt.decide(sample["tool"], sample["action"], sample["findings"], timeout=60, offer_clear=mark))
    return 0


if __name__ == "__main__":
    sys.exit(main())
