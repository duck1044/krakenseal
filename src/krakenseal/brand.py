"""Single source of truth for all product branding and identifiers.

Changing values in this file renames the entire tool across CLI, state
directories, MCP server, hooks, templates, and local UI without hunting
for hardcoded strings across the codebase.
"""

APP_NAME = "krakenseal"
DISPLAY_NAME = "KrakenSeal"
PACKAGE_NAME = "krakenseal"
STATE_DIR = ".krakenseal"
CLI_COMMAND = "krakenseal"
MCP_SERVER_NAME = "krakenseal"
HOOK_KEY = "krakenseal_guard"
USER_CONFIG_DIR = ".krakenseal"
ENV_PREFIX = "KRAKENSEAL_"
GIT_REF_PREFIX = "refs/krakenseal"
VERSION = "2.0.0"
AUTHOR_NAME = "Ahmed Al-Rashidi"
AUTHOR_NAME_AR = "أحمد الرشيدي"
AUTHOR_GITHUB = "duck1044"
AUTHOR_X = "duck_1044"
GITHUB_URL = f"https://github.com/{AUTHOR_GITHUB}"
REPO_URL = f"https://github.com/{AUTHOR_GITHUB}/{APP_NAME}"
X_URL = f"https://x.com/{AUTHOR_X}"


def env_var(suffix: str) -> str:
    """Return a branded environment variable name."""
    return f"{ENV_PREFIX}{suffix}"
