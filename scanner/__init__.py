"""
Secret Scanner CI & Pre-commit Engine.
"""

from scanner.engine import SecretScanner, mask_secret
from scanner.git_scanner import scan_directory, scan_unified_diff
from scanner.rules import RULES, SecretRule, Severity

__all__ = [
    "RULES",
    "SecretRule",
    "SecretScanner",
    "Severity",
    "mask_secret",
    "scan_directory",
    "scan_unified_diff",
]
