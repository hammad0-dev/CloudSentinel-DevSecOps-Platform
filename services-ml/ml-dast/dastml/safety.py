"""Safe-scan rules that apply to EVERY ml-dast scan, authenticated or not (v6).

The scanner only ever sends requests that read or probe; it must never trigger an action that changes or ends something
on the target. Everything here is a deny list checked before a request is sent or a link / form is followed:

* methods: DELETE, PUT and PATCH are never sent (POST is sent only to forms the crawler found, for probing and for the
  stored-XSS marker);
* URLs: a path segment, query parameter name or form field that names a destructive or session action (delete, remove,
  clear, logout, signout, reset, drop, ...) is never requested or submitted;
* forms: the action URL, the button texts, the field names and the DEFAULT VALUES of fields (a hidden ``action=clear``) are
  checked. A form that fails is never submitted, not even with its baseline values; the CSRF heuristic still reads it.

``ML_DAST_SAFE_CRAWL=off`` turns the URL / form deny list off (the method block stays). The authenticated scan keeps its
own, wider list (dastml.auth) on top of this one.
"""
import os
import re

BLOCKED_METHODS = frozenset({"DELETE", "PUT", "PATCH"})

WORDS = (
    "logout", "log-out", "log_out", "logoff", "signout", "sign-out", "sign_out",
    "delete", "remove", "destroy", "drop", "purge", "wipe", "erase", "truncate", "clear", "flush",
    "reset", "resetdb", "reset-db", "createdb", "initdb", "init-db", "deactivate", "unregister", "close-account", "uninstall",
)
_PATH = re.compile(r"(?:^|[/_.\-?=&\s])(" + "|".join(re.escape(w) for w in WORDS) + r")(?=$|[/_.\-?=&\s]|\d)", re.I)
_NAME = re.compile(r"^(?:.*[_\-.])?(" + "|".join(re.escape(w) for w in WORDS) + r")(?:[_\-.].*)?$", re.I)
_TEXT = re.compile(r"\b(log ?out|sign ?out|log ?off|delete|remove|clear|reset|drop|wipe|destroy|purge|erase|flush|deactivate|unregister)\b", re.I)


def enabled():
    return os.environ.get("ML_DAST_SAFE_CRAWL", "on").strip().lower() not in ("off", "false", "0", "no")


def unsafe_path(path, names=()):
    """True when the URL path or a parameter NAME names a destructive / session action."""
    return bool(_PATH.search(path or "/")) or any(_NAME.match(str(n)) for n in names)


def unsafe_text(text):
    """True for link text, button text or a field's default value such as "Clear all messages" or "delete"."""
    return bool(text and _TEXT.search(" ".join(str(text).split())))


def unsafe_form(action_path, buttons=(), fields=()):
    """Reason string when a form must never be submitted, otherwise None. fields: [(name, default value)]."""
    if unsafe_path(action_path, ()):
        return f"action {action_path}"
    for b in buttons:
        if unsafe_text(b):
            return f"button {str(b).strip()[:40]!r}"
    for name, value in fields:
        if unsafe_path("/", [name]):
            return f"field {name!r}"
        if value and unsafe_text(value):
            return f"field {name!r} has the value {str(value)[:40]!r}"
    return None
