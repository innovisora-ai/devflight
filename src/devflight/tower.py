"""A small hidden command for people who read the source. It inspects nothing."""

from __future__ import annotations

import datetime

from devflight import __version__

TOWER = r"""
          __|__
   ______/_____\______        DEVFLIGHT TOWER
   \__|_|_|_|_|_|_|__/
       |  [] []  |
       |   ___   |            Frequency {version}
       |  |   |  |
  _____|__|___|__|_____
"""

CALLS = (
    "Runway is clear. Read the repo before you let the agent taxi.",
    "Hold short. Unknown MCP traffic on the field.",
    "Cleared to taxi. Hooks were seen, not run.",
    "Winds calm. No subprocesses on the approach.",
    "Squawk 7700 if your agent asks for Bash(*).",
    "Readback correct. Nothing was executed.",
    "Visibility unlimited. Secret values stay off the radio.",
)


def tower(today: datetime.date | None = None) -> str:
    today = today or datetime.date.today()
    call = CALLS[today.toordinal() % len(CALLS)]
    return (
        TOWER.format(version=__version__).rstrip()
        + "\n\n  Tower: "
        + call
        + ("\n  Next: devflight audit --path .\n")
    )
