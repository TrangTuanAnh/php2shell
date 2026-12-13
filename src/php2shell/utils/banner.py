from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from php2shell import __version__

BANNER = r"""
    ____  __  ______  _____ _____ __         ____
   / __ \/ / / / __ \|__  // ___// /_  ___  / / /
  / /_/ / /_/ / /_/ / /_ <\__ \/ __ \/ _ \/ / /
 / ____/ __  / ____/___/ /__/ / / / /  __/ / /
/_/   /_/ /_/_/   /____/____/_/ /_/\___/_/_/
"""


def display_banner() -> None:
    console = Console()
    banner_text = Text(BANNER, style="bold red")
    subtitle = Text.assemble(
        ("CVE-2024-4577", "bold yellow"),
        " + ",
        ("CVE-2026-129538", "bold magenta"),
        " | ", ("PHP-CGI Research Toolkit", "dim"),
        " | ", (f"v{__version__}", "cyan"),
    )
    panel = Panel(
        banner_text,
        subtitle=subtitle,
        border_style="red",
        padding=(0, 2),
    )
    console.print(panel)
