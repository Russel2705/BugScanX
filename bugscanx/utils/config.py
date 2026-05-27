"""User-level configuration for BugScanX.

Configuration lives at ``~/.bugscanx/config.json`` and is created
on first access with sensible defaults. Users can edit it freely with
any text editor (nano, vim, notepad). Missing keys fall back to the
defaults defined here, so partial configs are valid.

Example config::

    {
      "threads": 100,
      "timeout": 5,
      "output_dir": "/sdcard/Download/bugscanx",
      "exclude_locations_patterns": [
        "^https?://jio\\\\.com/BalanceExhaust",
        "^https?://[^/]+/captcha"
      ],
      "user_agent_rotation": true,
      "dns_cache_size": 4096
    }
"""

import json
import os
import re
from pathlib import Path

CONFIG_DIR = Path(os.path.expanduser("~/.bugscanx"))
CONFIG_FILE = CONFIG_DIR / "config.json"

# Default redirect-location patterns we want to exclude from "successful"
# results. These are operator-specific captive-portal/blocking URLs that
# would otherwise be reported as live bug-hosts.
DEFAULT_EXCLUDE_PATTERNS = [
    r"^https?://jio\.com/BalanceExhaust",
]

DEFAULTS = {
    "threads": 50,
    "timeout": 3,
    "output_dir": "",  # empty = current working directory
    "default_http_port": "80",
    "default_https_port": "443",
    "exclude_locations_patterns": DEFAULT_EXCLUDE_PATTERNS,
    "user_agent_rotation": True,
    "dns_cache_size": 4096,
    "port_scan_timeout": 1.0,
    "port_scan_workers": 100,
}

# Lazily-built cache of compiled regex patterns. Reset by reload_config().
_compiled_exclude_patterns = None
_runtime_config = None


def _read_user_config():
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {}


def ensure_default_config():
    """Create ``~/.bugscanx/config.json`` with defaults if absent.

    Best-effort: silently ignores OS errors (e.g. read-only filesystems
    inside containers) so importing this module never fails.
    """
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        if not CONFIG_FILE.exists():
            with open(CONFIG_FILE, "w", encoding="utf-8") as f:
                json.dump(DEFAULTS, f, indent=2)
    except OSError:
        pass


def get_config():
    """Return merged config (defaults overlaid with user values).

    Cached after first call. Use :func:`reload_config` to force re-read.
    """
    global _runtime_config
    if _runtime_config is None:
        ensure_default_config()
        merged = DEFAULTS.copy()
        merged.update(_read_user_config())
        _runtime_config = merged
    return _runtime_config


def get(key, default=None):
    return get_config().get(key, default)


def reload_config():
    """Drop cached config + compiled patterns. Next get() re-reads disk."""
    global _runtime_config, _compiled_exclude_patterns
    _runtime_config = None
    _compiled_exclude_patterns = None


def _compile_patterns(patterns):
    compiled = []
    for raw in patterns or []:
        if not isinstance(raw, str) or not raw:
            continue
        try:
            compiled.append(re.compile(raw, re.IGNORECASE))
        except re.error:
            # Bad user regex shouldn't kill scanning - just skip it
            continue
    return compiled


def get_exclude_location_patterns():
    """Return list of compiled regex patterns for redirect exclusion."""
    global _compiled_exclude_patterns
    if _compiled_exclude_patterns is None:
        _compiled_exclude_patterns = _compile_patterns(
            get("exclude_locations_patterns") or DEFAULT_EXCLUDE_PATTERNS
        )
    return _compiled_exclude_patterns


def is_location_excluded(location):
    """True if the given Location header value matches any exclude pattern."""
    if not location:
        return False
    return any(p.search(location) for p in get_exclude_location_patterns())


# ---------------------------------------------------------------------------
# Backward compatibility: old code imported EXCLUDE_LOCATIONS as a tuple of
# exact-match strings. Keep it exported so any third-party scripts importing
# bugscanx.utils.config.EXCLUDE_LOCATIONS don't break. New code should call
# is_location_excluded() instead.
# ---------------------------------------------------------------------------
EXCLUDE_LOCATIONS = (
    "https://jio.com/BalanceExhaust",
)
