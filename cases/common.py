"""Helpers for local HTTP contract checks."""
import json
import os
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, build_opener

import yaml


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def get(path):
    opener = build_opener(NoRedirect)
    try:
        response = opener.open(os.environ["ARENA_URL"] + path, timeout=10)
    except HTTPError as exc:
        response = exc
    with response:
        return response.status, response.read()


def config():
    return yaml.safe_load(Path(os.environ["CASE_CONFIG"]).read_text())


def document(path):
    status, body = get(path)
    if status != 200:
        raise SystemExit(f"Expected HTTP 200, got {status}")
    return json.loads(body)
