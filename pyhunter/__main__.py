"""Entry point: `python -m pyhunter ...` (also tolerates `python pyhunter ...`)."""
import os
import sys

if __package__ in (None, ""):  # run as a script: put the repo root on the path
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from pyhunter.cli import main
else:
    from .cli import main

sys.exit(main())
