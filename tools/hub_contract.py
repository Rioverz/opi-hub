"""Reads the hub contract, contracts/openrpc.json, and its names"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "contracts" / "openrpc.json"


class Err(Exception):
    pass


def load_contract(path: Path = CONTRACT) -> dict:
    """The contract at path, read on each call"""
    return json.loads(path.read_text(encoding="utf-8"))


def method_names(doc):
    """Method names in contract order"""
    return [m["name"] for m in doc["methods"]]


def notification_names(doc):
    """Notification names in contract order"""
    return [n["name"] for n in doc["x-notifications"]]


def method_schema(doc, name):
    for m in doc["methods"]:
        if m["name"] == name:
            params = m["params"][0]["schema"] if m["params"] else None
            return params, m["result"]["schema"]
    raise Err(f"unknown method {name}")


def notif_schema(doc, name):
    for n in doc["x-notifications"]:
        if n["name"] == name:
            return n["params"][0]["schema"]
    raise Err(f"unknown notification {name}")
