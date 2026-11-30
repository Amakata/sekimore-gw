#!/bin/sh
# Installed as /usr/local/bin/python in the gateway image. Not an interpreter: there is no Python
# in the gateway since 0.3.0-alpha.8. What runs `python` here is an `sgw` from before 0.3.0-alpha.5
# (`python -m src.maint …` for its log and reload commands, `python -c …` to wait for the gateway).
# This tells whoever reads its output what to do, instead of "python: not found". It runs nothing
# it is given, and exits 127, as a missing command does.
echo "sekimore-gw: this gateway has no Python (removed in 0.3.0-alpha.8). The sgw that ran this command is older than 0.3.0-alpha.5: update it (sgw update) and run the command again." >&2
exit 127
