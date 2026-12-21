#!/usr/bin/env python3
"""Delta's game files (the game repository's docs/delta/services.md, "Game
files"): the message of the day, tips, network settings, playlists and ban
texts, signed per title and language.

Per title and language, one signed manifest lists the files:

    GET /v1/files/<title>/<language>/manifest.json
    GET /v1/files/<title>/<language>/manifest.json.sig
    GET /v1/files/<title>/<language>/<name>

    {"version": 1, "title": "halo1", "language": "en", "serial": 3,
     "files": [{"kind": "motd", "name": "motd.txt", "size": 812, "sha256": "<64 hex>"}]}

manifest.json.sig is the Ed25519 signature, by the network's keys
(Chupathingy's: the delta key set that signs the legacy table), of PREFIX
("chupathingy-game-files 1" and a line feed) followed by the manifest's
exact bytes; the manifest served is the plain bytes, the prefix is only in
what is signed, so a signature over another document of the same keys is
never one of a manifest. It is written as the legacy table's is: 128
lowercase hex digits and a line feed. `sign` below makes it with a key
file. A serial only goes up; its top byte is its epoch, and the primary key signs epoch 0
alone (as the legacy table and the playlist map sets). The files aren't
signed: each is checked against its size and SHA-256 in the verified
manifest.

A node mirrors the sets read-only, as it mirrors the legacy table: with
game_files.source set (where files/index.json and files/<title>/
<language>/... sit, the game repository's game-files branch for
Chupathingy's), it pulls them every few minutes (Puller), checks the
signature with game_files.keys, the serial and every file, and only then
puts the set in its data folder (game_files/<title>/<language>/). Store
serves what is there, checked again; nothing that doesn't verify is ever
served, and the game checks it all again itself (reader_check is the same
check, for the game's reader and the tests). The site (Chupathingy's
list server) has the same module.

    python3 game_files.py build SOURCE --title halo1 --language en (--serial N | --from MANIFEST) --out DIR
    python3 game_files.py sign DIR/manifest.json --key KEY.pem
    python3 game_files.py verify DIR --public-key HEX

SPDX-FileCopyrightText: 2026 The Chupathingy contributors
SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
SPDX-License-Identifier: MIT
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import sys
import threading
import time
import urllib.request
from pathlib import Path

import delta_table
import ed25519

VERSION = 1
# (where the sets are pulled from, and the keys they must be signed by:
# config game_files.source and keys; none by default)
SOURCE = ""
KEYS = {}
FOLDER = "game_files"
MANIFEST = "manifest.json"
# (signed before the manifest's bytes: what is signed is never another
# document's)
PREFIX = b"chupathingy-game-files 1\n"
SIGNATURE = "manifest.json.sig"
INDEX = "index.json"
MANIFEST_SIZE = 16384
SIGNATURE_SIZE = 200
INDEX_SIZE = 4096
FILE_SIZE = 262144
SET_SIZE = 1048576
MAXIMUM_FILES = 32
MAXIMUM_SERIAL = 4294967294
EPOCH_SHIFT = 24
INTERVAL = 300
TIMEOUT = 15
CACHE = "public, max-age=300"

# the titles a set may be for (the game's titles.h and the registry's
# "titles", never "unknown"); a language is two lowercase letters, "en"
# always present
TITLES = ("halo1", "halo2", "halo3", "stubbs", "shadowrun")
LANGUAGE = re.compile(r"[a-z]{2}")
# a file's name: lowercase letters, digits, "_" and "-", one extension
NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}(?:\.[a-z0-9]{1,8})?")
KIND = re.compile(r"[a-z][a-z0-9_]{0,31}")
SHA256 = re.compile(r"[0-9a-f]{64}")
SIGNATURE_TEXT = delta_table.SIGNATURE_TEXT
RESERVED_NAMES = (MANIFEST, SIGNATURE, INDEX)

# the kinds the format names, each with the name build gives its file; a
# kind a copy doesn't know is skipped
KINDS = {
    "motd": "motd.txt",
    "tips": "tips.txt",
    "network": "network.json",
    "playlists": "playlists.json",
    "playlist_descriptions": "playlist_descriptions.json",
    "game_sets": "game_sets.json",
    "ban_texts": "ban_texts.json",
}
TEXT_KINDS = ("motd", "tips")

# Ed25519 private keys as openssl genpkey writes them (PKCS #8, PEM): this
# DER prefix, then the 32-byte seed
PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")


class FilesError(ValueError):
    pass


# ---------- the manifest

def whole(value, low: int, high: int, what: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        raise FilesError(f"{what} is not a whole number from {low} to {high}")
    return value


def validate(document: bytes, title: str = None, language: str = None) -> dict:
    """the manifest, if the document is one (and for title and language,
    when given); unknown fields are ignored; else FilesError"""
    if len(document) > MANIFEST_SIZE:
        raise FilesError(f"the manifest is {len(document)} bytes, more than {MANIFEST_SIZE}")
    try:
        manifest = json.loads(document.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise FilesError("the manifest is not JSON") from None
    if not isinstance(manifest, dict):
        raise FilesError("the manifest is not an object")
    version = manifest.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version != VERSION:
        raise FilesError(f"the manifest is not of version {VERSION}")
    if manifest.get("title") not in TITLES:
        raise FilesError("title is not a title's key")
    if not isinstance(manifest.get("language"), str) or not LANGUAGE.fullmatch(manifest["language"]):
        raise FilesError("language is not a two-letter code")
    if title is not None and manifest["title"] != title:
        raise FilesError(f"the manifest is {manifest['title']}'s, not {title}'s")
    if language is not None and manifest["language"] != language:
        raise FilesError(f"the manifest is in {manifest['language']}, not {language}")
    whole(manifest.get("serial"), 1, MAXIMUM_SERIAL, "serial")
    files = manifest.get("files")
    if not isinstance(files, list) or len(files) > MAXIMUM_FILES:
        raise FilesError(f"files is not a list of at most {MAXIMUM_FILES}")
    names = set()
    total = 0
    for number, entry in enumerate(files):
        what = f"file {number + 1}"
        if not isinstance(entry, dict):
            raise FilesError(f"{what} is not an object")
        if not isinstance(entry.get("kind"), str) or not KIND.fullmatch(entry["kind"]):
            raise FilesError(f"{what}: kind is not a kind")
        name = entry.get("name")
        if not isinstance(name, str) or not NAME.fullmatch(name) or name in RESERVED_NAMES:
            raise FilesError(f"{what}: name is not a file name")
        if name in names:
            raise FilesError(f"{name} is listed twice")
        names.add(name)
        total += whole(entry.get("size"), 0, FILE_SIZE, f"{what}: size")
        if not isinstance(entry.get("sha256"), str) or not SHA256.fullmatch(entry["sha256"]):
            raise FilesError(f"{what}: sha256 is not 64 lowercase hex digits")
    if total > SET_SIZE:
        raise FilesError(f"the files are {total} bytes, more than {SET_SIZE}")
    return manifest


def signature_bytes(text: bytes) -> bytes:
    if len(text) > SIGNATURE_SIZE:
        raise FilesError("the signature is too long")
    match = SIGNATURE_TEXT.fullmatch(text)
    if not match:
        raise FilesError("the signature is not 128 hex digits")
    return bytes.fromhex(match.group(1).decode())


def message(document: bytes) -> bytes:
    """what is signed: PREFIX, then the manifest's exact bytes"""
    return PREFIX + document


def signer(document: bytes, signature_text: bytes, keys=None):
    """which of the keys ("primary", "recovery") signed the manifest (PREFIX
    and its exact bytes), or None"""
    try:
        signature = signature_bytes(signature_text)
    except FilesError:
        return None
    for role, key in (keys or KEYS).items():
        if ed25519.verify(key, message(document), signature):
            return role
    return None


def check(document: bytes, signature_text: bytes, keys=None, title: str = None, language: str = None) -> dict:
    """the manifest, if one of the keys signed it (PREFIX and its exact
    bytes), it reads as
    a manifest (of title and language, when given) and its serial is in an
    epoch that key signs (the primary key: epoch 0 alone); else FilesError"""
    if len(document) > MANIFEST_SIZE:
        raise FilesError(f"the manifest is {len(document)} bytes, more than {MANIFEST_SIZE}")
    role = signer(document, signature_text, keys)
    if role is None:
        raise FilesError("its signature is not ChupathingyCE's")
    manifest = validate(document, title, language)
    if role == "primary" and manifest["serial"] >> EPOCH_SHIFT:
        raise FilesError(f"serial {manifest['serial']} is in epoch {manifest['serial'] >> EPOCH_SHIFT}, "
                         "which the primary key does not sign")
    return manifest


def entry_of(manifest: dict, name: str):
    for entry in manifest["files"]:
        if entry["name"] == name:
            return entry
    return None


def file_matches(entry: dict, data: bytes) -> bool:
    """whether a file's bytes are the ones its manifest entry names"""
    return len(data) == entry["size"] and hashlib.sha256(data).hexdigest() == entry["sha256"]


def reader_check(document: bytes, signature_text: bytes, files: dict, keys=None, title: str = None,
                 language: str = None, last_serial: int = 0) -> tuple:
    """what the game's reader does with a fetched set: the manifest must
    verify (check) and have a serial above the last one it verified, then
    each file must match its size and SHA-256. Returns (manifest, {name:
    bytes} of the files that match); a file missing or not matching is left
    out (the copy keeps its last verified one, else its built-in default).
    FilesError when the manifest itself can't be used (then nothing in the
    set is)"""
    manifest = check(document, signature_text, keys, title, language)
    if manifest["serial"] <= last_serial:
        raise FilesError(f"serial {manifest['serial']} is not newer than {last_serial}")
    good = {}
    for entry in manifest["files"]:
        data = files.get(entry["name"])
        if data is not None and file_matches(entry, data):
            good[entry["name"]] = data
    return manifest, good


# ---------- building and signing (offline)

def content_check(kind: str, data: bytes, name: str):
    if len(data) > FILE_SIZE:
        raise FilesError(f"{name} is {len(data)} bytes, more than {FILE_SIZE}")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise FilesError(f"{name} is not UTF-8") from None
    if kind in TEXT_KINDS:
        if text.startswith("﻿") or "\r" in text:
            raise FilesError(f"{name}: plain text with line feeds only, no byte order mark")
    elif name.endswith(".json"):
        try:
            json.loads(text)
        except ValueError:
            raise FilesError(f"{name} is not JSON") from None


def build(source: Path, title: str, language: str, serial: int, previous: dict = None) -> tuple:
    """(the manifest's bytes, {name: bytes}) of the files in source, each
    named as its kind's file (KINDS), in KINDS' order; serial above the
    previous manifest's"""
    if title not in TITLES:
        raise FilesError(f"{title!r} is not a title's key")
    if not LANGUAGE.fullmatch(language or ""):
        raise FilesError(f"{language!r} is not a two-letter language code")
    whole(serial, 1, MAXIMUM_SERIAL, "serial")
    if previous is not None:
        if previous.get("title") != title or previous.get("language") != language:
            raise FilesError("the previous manifest is another title's or language's")
        if serial <= previous.get("serial", 0):
            raise FilesError(f"serial {serial} is not above the previous manifest's {previous.get('serial')}")
    source = Path(source)
    known = {name: kind for kind, name in KINDS.items()}
    present = sorted(p.name for p in source.iterdir() if p.is_file() and not p.name.startswith("."))
    stray = [name for name in present if name not in known]
    if stray:
        raise FilesError("not a game file's name: " + ", ".join(stray) + " (the names: " +
                         ", ".join(KINDS.values()) + ")")
    files = {}
    entries = []
    for kind, name in KINDS.items():
        if name not in present:
            continue
        data = (source / name).read_bytes()
        content_check(kind, data, name)
        files[name] = data
        entries.append({"kind": kind, "name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    manifest = {"version": VERSION, "title": title, "language": language, "serial": serial, "files": entries}
    document = (json.dumps(manifest, indent=1, ensure_ascii=True) + "\n").encode("ascii")
    validate(document, title, language)
    return document, files


def read_key(path: Path) -> bytes:
    """the 32-byte seed of an Ed25519 private key file: PEM (PKCS #8, as
    openssl genpkey -algorithm ed25519 writes it, the form of command's
    secrets). Never printed"""
    text = Path(path).read_text(encoding="ascii")
    match = re.search(r"-----BEGIN PRIVATE KEY-----\s+([A-Za-z0-9+/=\s]+?)\s+-----END PRIVATE KEY-----", text)
    if not match:
        raise FilesError("the key file is not a PEM private key")
    der = base64.b64decode("".join(match.group(1).split()))
    if len(der) != len(PKCS8_PREFIX) + 32 or not der.startswith(PKCS8_PREFIX):
        raise FilesError("the key file is not an Ed25519 private key")
    return der[len(PKCS8_PREFIX):]


def key_pem(seed: bytes) -> str:
    """a seed as a PEM private key file (tests)"""
    body = base64.b64encode(PKCS8_PREFIX + seed).decode("ascii")
    return f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n"


def signature_text(seed: bytes, document: bytes) -> bytes:
    """the .sig of a manifest (PREFIX and its exact bytes): 128 lowercase
    hex digits and a line feed"""
    return ed25519.sign(seed, message(document)).hex().encode("ascii") + b"\n"


def sign_manifest(path: Path, key: Path, keys=None) -> Path:
    """manifest.json.sig beside the manifest at path, with the key file; a
    serial outside epoch 0 is refused for the network's primary key"""
    path = Path(path)
    document = path.read_bytes()
    manifest = validate(document)
    seed = read_key(key)
    public = ed25519.public_key(seed)
    if public == (keys or KEYS).get("primary") and manifest["serial"] >> EPOCH_SHIFT:
        raise FilesError(f"serial {manifest['serial']} is past epoch 0, which the primary key does not sign")
    out = path.with_name(path.name + ".sig")
    out.write_bytes(signature_text(seed, document))
    return out


# ---------- the data folder

def set_folder(data, title: str, language: str) -> Path:
    return Path(data) / FOLDER / title / language


def valid_place(title: str, language: str) -> bool:
    return title in TITLES and bool(LANGUAGE.fullmatch(language or ""))


def read_set(folder: Path, title: str, language: str, keys=None) -> dict:
    """a set on disk, checked as a copy checks it: {"manifest", "document",
    "signature", "files": {name: bytes}}; FilesError when the manifest
    doesn't verify or any file doesn't match"""
    try:
        document = (folder / MANIFEST).read_bytes()
        signature = (folder / SIGNATURE).read_bytes()
    except OSError:
        raise FilesError("no manifest") from None
    manifest = check(document, signature, keys, title, language)
    files = {}
    for entry in manifest["files"]:
        try:
            data = (folder / entry["name"]).read_bytes()
        except OSError:
            raise FilesError(f"{entry['name']} is missing") from None
        if not file_matches(entry, data):
            raise FilesError(f"{entry['name']} is not the file its manifest names")
        files[entry["name"]] = data
    return {"manifest": manifest, "document": document, "signature": signature, "files": files}


def etag_of(data: bytes) -> str:
    return '"' + hashlib.sha256(data).hexdigest()[:32] + '"'


def content_type(name: str) -> str:
    if name == SIGNATURE:
        return "text/plain; charset=us-ascii"
    if name.endswith(".json"):
        return "application/json"
    if name.endswith(".txt"):
        return "text/plain; charset=utf-8"
    return "application/octet-stream"


class Store:
    """the sets in a data folder, each read and checked again when its
    manifest changes on disk, kept checked in memory between"""

    def __init__(self, data, keys=None):
        self.data = Path(data)
        self.keys = keys or KEYS
        self.lock = threading.Lock()
        self.sets = {}

    def get(self, title: str, language: str):
        """the set served for a title and language (checked), or None"""
        if not valid_place(title, language):
            return None
        folder = set_folder(self.data, title, language)
        try:
            stat = (folder / MANIFEST).stat()
            stamp = (stat.st_mtime_ns, stat.st_size, stat.st_ino)
        except OSError:
            stamp = None
        with self.lock:
            kept = self.sets.get((title, language))
            if kept and kept[0] == stamp:
                return kept[1]
            try:
                found = read_set(folder, title, language, self.keys) if stamp else None
            except (OSError, FilesError):
                found = None
            self.sets[(title, language)] = (stamp, found)
            return found

    def answer(self, path: str):
        """a GET of /v1/files...: (status, bytes, content type, ETag or None);
        the bytes of a 404 are JSON {"error", "reason"} (reason
        "unknown_title", "unknown_language", "no_files" or "not_found")"""
        parts = path.split("?")[0].split("/")
        # ("", "v1", "files", title, language, name)
        if len(parts) != 6 or parts[:3] != ["", "v1", "files"]:
            return missing("Not a game file.", "not_found")
        _, _, _, title, language, name = parts
        if title not in TITLES:
            return missing("No such title.", "unknown_title")
        if not LANGUAGE.fullmatch(language):
            return missing("No such language.", "unknown_language")
        if name not in (MANIFEST, SIGNATURE) and not NAME.fullmatch(name):
            return missing("Not a game file.", "not_found")
        found = self.get(title, language)
        if found is None:
            return missing("No game files for this title and language yet.", "no_files")
        if name == MANIFEST:
            data = found["document"]
        elif name == SIGNATURE:
            data = found["signature"]
        elif name in found["files"]:
            data = found["files"][name]
        else:
            return missing("Not a game file.", "not_found")
        return 200, data, content_type(name), etag_of(data)


def missing(message: str, reason: str):
    return 404, json.dumps({"error": message, "reason": reason}).encode("utf-8"), "application/json", None


def etag_matches(header: str, etag: str) -> bool:
    """whether an If-None-Match header names the ETag"""
    if not header or not etag:
        return False
    tags = [tag.strip() for tag in header.split(",")]
    return "*" in tags or etag in tags or ("W/" + etag) in tags


# ---------- the pull

def fetch(url: str, limit: int) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "delta-server game files"})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as answer:
        data = answer.read(limit + 1)
    if len(data) > limit:
        raise FilesError(f"{url}: more than {limit} bytes")
    return data


def read_index(data: bytes) -> list:
    """the (title, language) pairs index.json lists ({"version": 1,
    "files": {"halo1": ["en"]}}); a title or language that isn't one is
    left out"""
    try:
        index = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise FilesError("the index is not JSON") from None
    listed = index.get("files") if isinstance(index, dict) else None
    if not isinstance(listed, dict):
        raise FilesError("the index lists no files")
    pairs = []
    for title, languages in sorted(listed.items()):
        if title in TITLES and isinstance(languages, list):
            pairs.extend((title, language) for language in sorted(set(languages))
                         if isinstance(language, str) and LANGUAGE.fullmatch(language))
    return pairs


class Puller:
    """the sets on the game-files branch, into the data folder: a set only
    when its manifest verifies, its serial is above the one served and
    every file matches"""

    def __init__(self, data, source: str = SOURCE, interval: int = INTERVAL, keys=None, log=print, fetch=fetch):
        self.data = Path(data)
        self.source = source if source.endswith("/") else source + "/"
        self.interval = interval
        self.keys = keys or KEYS
        self.log = log
        self.fetch = fetch
        self.lock = threading.Lock()
        self.last = {}

    def served_serial(self, title: str, language: str) -> int:
        try:
            return read_set(set_folder(self.data, title, language), title, language, self.keys)["manifest"]["serial"]
        except (OSError, FilesError):
            return 0

    def pull(self) -> dict:
        """one pull of every listed set: {(title, language): "taken", "same"
        or why not}; {} when the index can't be read"""
        with self.lock:
            try:
                pairs = read_index(self.fetch(self.source + INDEX, INDEX_SIZE))
            except FilesError as error:
                self.note("index", f"not taken: {error}")
                return {}
            except Exception as error:  # (the network: tried again next time)
                self.note("index", f"not reached: {type(error).__name__}")
                return {}
            return {pair: self.pull_set(*pair) for pair in pairs}

    def pull_set(self, title: str, language: str) -> str:
        base = f"{self.source}{title}/{language}/"
        where = f"{title}/{language}"
        try:
            document = self.fetch(base + MANIFEST, MANIFEST_SIZE)
            signature = self.fetch(base + SIGNATURE, SIGNATURE_SIZE)
            manifest = check(document, signature, self.keys, title, language)
            if manifest["serial"] <= self.served_serial(title, language):
                return self.note(where, "same")
            files = {}
            for entry in manifest["files"]:
                data = self.fetch(base + entry["name"], FILE_SIZE)
                if not file_matches(entry, data):
                    raise FilesError(f"{entry['name']} is not the file its manifest names")
                files[entry["name"]] = data
        except FilesError as error:
            return self.note(where, f"not taken: {error}")
        except Exception as error:  # (the network: tried again next time)
            return self.note(where, f"not reached: {type(error).__name__}")
        try:
            self.write(title, language, document, signature, files)
        except OSError as error:  # (the data folder: tried again next time)
            return self.note(where, f"not written: {type(error).__name__}: {error}")
        return self.note(where, f"taken: serial {manifest['serial']}", force=True)

    def write(self, title: str, language: str, document: bytes, signature: bytes, files: dict):
        """the set into a new folder, then swapped in for the old (a request
        between the two moves finds none and the game keeps what it has)"""
        folder = set_folder(self.data, title, language)
        folder.parent.mkdir(parents=True, exist_ok=True)
        new = folder.with_name(language + ".new")
        old = folder.with_name(language + ".old")
        for leftover in (new, old):
            if leftover.exists():
                shutil.rmtree(leftover)
        new.mkdir()
        for name, data in files.items():
            (new / name).write_bytes(data)
        (new / SIGNATURE).write_bytes(signature)
        (new / MANIFEST).write_bytes(document)
        if folder.exists():
            os.replace(folder, old)
        os.replace(new, folder)
        if old.exists():
            shutil.rmtree(old)

    def note(self, where: str, text: str, force: bool = False) -> str:
        result = "same" if text == "same" else ("taken" if text.startswith("taken") else text)
        if force or self.last.get(where) != text:
            self.log(f"game files {where}: {text}")
        self.last[where] = text
        return result

    def run(self):
        while True:
            try:
                self.pull()
            except Exception as error:
                self.note("pull", f"failed: {type(error).__name__}: {error}")
            time.sleep(self.interval)

    def start(self):
        threading.Thread(target=self.run, daemon=True).start()


# ---------- the tool

def main(arguments=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("build", help="a set's manifest and files from a source folder")
    make.add_argument("source", type=Path)
    make.add_argument("--title", required=True, choices=TITLES)
    make.add_argument("--language", required=True)
    serial = make.add_mutually_exclusive_group(required=True)
    serial.add_argument("--serial", type=int)
    serial.add_argument("--from", dest="previous", type=Path, metavar="MANIFEST",
                        help="the published manifest: its serial plus one")
    make.add_argument("--out", required=True, type=Path)
    signing = commands.add_parser("sign", help="manifest.json.sig with a key file (PEM)")
    signing.add_argument("manifest", type=Path)
    signing.add_argument("--key", required=True, type=Path)
    checking = commands.add_parser("verify", help="a set as a copy checks it")
    checking.add_argument("folder", type=Path)
    checking.add_argument("--public-key", required=True, help="the network's public key, 64 hex digits")
    args = parser.parse_args(arguments)
    try:
        if args.command == "build":
            previous = None
            if args.previous is not None:
                previous = validate(args.previous.read_bytes())
                number = previous["serial"] + 1
            else:
                number = args.serial
            document, files = build(args.source, args.title, args.language, number, previous)
            args.out.mkdir(parents=True, exist_ok=True)
            for name, data in files.items():
                (args.out / name).write_bytes(data)
            (args.out / MANIFEST).write_bytes(document)
            stale = args.out / SIGNATURE
            if stale.exists():
                stale.unlink()
            print(f"{args.out / MANIFEST}: {args.title}/{args.language} serial {number}, {len(files)} files (unsigned)")
        elif args.command == "sign":
            print(f"{sign_manifest(args.manifest, args.key)}")
        else:
            keys = {"given": bytes.fromhex(args.public_key)}
            document = (args.folder / MANIFEST).read_bytes()
            listed = validate(document)
            found = read_set(args.folder, listed["title"], listed["language"], keys)
            print(f"{listed['title']}/{listed['language']} serial {listed['serial']}: signed by the "
                  f"{signer(found['document'], found['signature'], keys)} key, {len(found['files'])} files match")
    except (OSError, FilesError, ValueError) as error:
        print(f"game_files: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
