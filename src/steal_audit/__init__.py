"""defi-steal-audit: static analysis for direct-steal flaws in Solidity.

The toolkit scans Solidity source for vulnerability classes that let an
attacker take funds directly (unprotected minting, reentrancy drains,
signature replay, spot-price manipulation surfaces, and similar). It is a
defensive research tool: findings are leads for manual review, not proof of
exploitability.
"""

from .detectors import Finding, run_detectors, run_on_file, run_on_source
from .solidity import Contract, Function, parse_file, parse_source

__version__ = "0.1.0"

__all__ = [
    "Contract",
    "Finding",
    "Function",
    "parse_file",
    "parse_source",
    "run_detectors",
    "run_on_file",
    "run_on_source",
    "__version__",
]
