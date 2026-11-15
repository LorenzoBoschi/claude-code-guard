"""The claude-code-guard command by full path, for when the folder is not on PATH:

    python -I <this folder>/command.py verify some-file.exe

Started isolated, like the hook, so the project being worked on cannot shadow it.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from claude_code_guard.cli import main  # noqa: E402

sys.exit(main())
