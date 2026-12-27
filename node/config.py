"""The node's settings: a TOML file (config.example.toml has every one),
with secrets read from the environment or from files outside the
repository, never from the file itself.

SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
SPDX-License-Identifier: MIT
"""

import ipaddress
import os
import re
from pathlib import Path

try:
    import tomllib
except ImportError:  # (Python before 3.11)
    tomllib = None

DEFAULTS = {
    "node": {
        "domain": "localhost",
        "address": "127.0.0.1",
        "port": 8390,
        "data": "./data",
        "database": "",
        "reserved_names": ["admin", "moderator", "staff", "support", "system", "root", "server", "official"],
        "behind_proxy": "auto",
    },
    "list": {
        "games_per_address": 4,
        "console_hosts": [],
        "anchors_file": "",
    },
    "delta_table": {
        "source": "",
        "keys": [],
    },
    "game_files": {
        "source": "",
        "keys": [],
    },
    "identity": {
        "issuer_cert_file": "",
        "roots": [],
        "signer_socket": "",
        "issuer_key_file": "",
        "audiences": [],
    },
    "federation": {
        "network": "",
        "roots_file": "",
        "networks_file": "",
    },
    "matchmaking": {
        "enabled": False,
        "playlists_file": "",
        "gates": [],
        "ticket_key_file": "",
        "pool_file": "",
    },
    "grants": {
        "enabled": False,
    },
    "title_results": {
        "enabled": False,
        "servers_file": "",
    },
    "doorbell": {
        "key_file": "",
        "brokers": [],
        "user": "doorbell-site",
        "password_file": "",
    },
}

# environment variables that take a setting's place (secrets and paths a
# host keeps out of the file): DELTA_<SECTION>_<NAME>
ENVIRONMENT = re.compile(r"^DELTA_([A-Z_]+?)__([A-Z_]+)\Z")
SECRET_ENVIRONMENT = {
    # the doorbell brokers' password itself, in place of a password file
    "DELTA_DOORBELL_PASSWORD": ("doorbell", "password"),
}


class ConfigError(ValueError):
    pass


def load(path: str = "", environ=None) -> dict:
    """the settings: DEFAULTS, then the file's, then DELTA_SECTION__NAME
    environment variables (strings only)"""
    environ = os.environ if environ is None else environ
    settings = {section: dict(values) for section, values in DEFAULTS.items()}
    if path:
        if tomllib is None:
            raise ConfigError("reading a config file needs Python 3.11 or newer (tomllib)")
        with open(path, "rb") as handle:
            loaded = tomllib.load(handle)
        for section, values in loaded.items():
            if section not in settings or not isinstance(values, dict):
                raise ConfigError(f"unknown section [{section}]")
            for name, value in values.items():
                if name not in settings[section]:
                    raise ConfigError(f"unknown setting {section}.{name}")
                settings[section][name] = value
    for variable, value in environ.items():
        match = ENVIRONMENT.match(variable)
        if match:
            section, name = match.group(1).lower(), match.group(2).lower()
            if section in settings and name in settings[section] and isinstance(settings[section][name], str):
                settings[section][name] = value
    for variable, (section, name) in SECRET_ENVIRONMENT.items():
        if environ.get(variable):
            settings[section][name] = environ[variable]
    check(settings)
    return settings


def check(settings: dict) -> None:
    node = settings["node"]
    if not re.fullmatch(r"[a-z0-9.-]{1,253}", str(node["domain"])):
        raise ConfigError("node.domain is this node's host name (a-z, 0-9, dots and dashes)")
    if not isinstance(node["port"], int) or not 0 <= node["port"] <= 65535:
        raise ConfigError("node.port is a port number")
    if isinstance(node["behind_proxy"], str) and node["behind_proxy"].lower() in ("auto", "true", "false"):
        # (from the environment, or "auto" in the file)
        node["behind_proxy"] = {"true": True, "false": False}.get(node["behind_proxy"].lower(), "auto")
    if node["behind_proxy"] not in (True, False, "auto"):
        raise ConfigError('node.behind_proxy is true, false or "auto"')
    for section, name in (("node", "reserved_names"), ("list", "console_hosts"), ("delta_table", "keys"),
                          ("game_files", "keys"), ("identity", "roots"), ("identity", "audiences"), ("doorbell", "brokers")):
        if not isinstance(settings[section][name], list):
            raise ConfigError(f"{section}.{name} is a list")
    for key in settings["delta_table"]["keys"] + settings["game_files"]["keys"] + settings["identity"]["roots"]:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", str(key)):
            raise ConfigError("public keys are 64 hex digits each")
    check_matchmaking(settings)
    check_grants(settings)
    check_title_results(settings)
    check_federation(settings)


def check_grants(settings: dict) -> None:
    section = settings["grants"]
    if isinstance(section["enabled"], str) and section["enabled"].lower() in ("true", "false"):
        section["enabled"] = section["enabled"].lower() == "true"
    if not isinstance(section["enabled"], bool):
        raise ConfigError("grants.enabled is true or false")


def check_title_results(settings: dict) -> None:
    section = settings["title_results"]
    if isinstance(section["enabled"], str) and section["enabled"].lower() in ("true", "false"):
        section["enabled"] = section["enabled"].lower() == "true"
    if not isinstance(section["enabled"], bool):
        raise ConfigError("title_results.enabled is true or false")
    if not isinstance(section["servers_file"], str):
        raise ConfigError("title_results.servers_file is a string")


def check_matchmaking(settings: dict) -> None:
    section = settings["matchmaking"]
    if isinstance(section["enabled"], str) and section["enabled"].lower() in ("true", "false"):
        section["enabled"] = section["enabled"].lower() == "true"
    if not isinstance(section["enabled"], bool):
        raise ConfigError("matchmaking.enabled is true or false")
    if not isinstance(section["gates"], list) or not all(isinstance(g, str) for g in section["gates"]):
        raise ConfigError("matchmaking.gates is a list of names")
    for name in ("playlists_file", "ticket_key_file", "pool_file"):
        if not isinstance(section[name], str):
            raise ConfigError(f"matchmaking.{name} is a string")


def check_federation(settings: dict) -> None:
    """federation.network, or node.domain in its place once the node
    publishes root keys, must be a network's domain (federation.py's rules)"""
    import federation
    network = settings["federation"]["network"]
    for name in ("network", "roots_file", "networks_file"):
        if not isinstance(settings["federation"][name], str):
            raise ConfigError(f"federation.{name} is a string")
    if network and not federation.valid_domain(network):
        raise ConfigError("federation.network is this network's domain (lowercase ASCII a-z, 0-9, dashes and "
                          "dots, no xn--)")
    if settings["federation"]["roots_file"] and not federation.valid_domain(network or settings["node"]["domain"]):
        raise ConfigError("federation.roots_file needs federation.network, a network's domain")


def loopback(address: str) -> bool:
    """whether an address a node listens on, or a request comes from, is
    this machine's own"""
    address = str(address).strip().lower().strip("[]")
    if address == "localhost":
        return True
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


def behind_proxy(settings: dict) -> bool:
    """whether the client's address is taken from X-Forwarded-For (on
    requests from this machine alone): node.behind_proxy, and with "auto",
    when the node listens on the loopback address, where every request
    comes from this machine and a reverse proxy is what the others reach"""
    setting = settings["node"]["behind_proxy"]
    if setting == "auto":
        return loopback(settings["node"]["address"])
    return bool(setting)


def data_folder(settings: dict) -> Path:
    folder = Path(settings["node"]["data"]).expanduser()
    folder.mkdir(parents=True, exist_ok=True)
    return folder
