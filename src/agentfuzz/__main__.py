"""Allow ``python -m agentfuzz`` as an alias for the ``agentfuzz`` CLI."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
