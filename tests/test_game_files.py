# SPDX-FileCopyrightText: 2026 The Chupathingy contributors
# SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
# SPDX-License-Identifier: MIT
"""Tests of Delta's game files (game_files.py): the manifest builder and
signer, the reader's check (a tampered file is never used), the pull, and
the node's read-only /v1/files: python3 -m unittest tests.test_game_files"""

import hashlib
import http.client
import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import config
import delta_node
import ed25519
import game_files
from test_delta_table import OPENSSL, openssl

SAMPLE = Path(__file__).resolve().parent / "testdata" / "game_files" / "halo1" / "en"
# (test keys only: made from fixed seeds here, never the network's)
PRIMARY_SEED = bytes(range(32))
RECOVERY_SEED = bytes(range(32, 64))
OTHER_SEED = bytes(range(64, 96))
KEYS = {"primary": ed25519.public_key(PRIMARY_SEED), "recovery": ed25519.public_key(RECOVERY_SEED)}


def quiet(arguments):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = game_files.main(arguments)
    return code, out.getvalue(), err.getvalue()


class Folder(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        self.key = self.root / "test-key.pem"
        self.key.write_text(game_files.key_pem(PRIMARY_SEED))

    def tearDown(self):
        self.folder.cleanup()

    def made(self, serial=1, seed=PRIMARY_SEED, source=SAMPLE, title="halo1", language="en"):
        """a signed set: (document, signature, files)"""
        document, files = game_files.build(source, title, language, serial)
        return document, game_files.signature_text(seed, document), files


class Build(Folder):
    def test_the_manifest_lists_each_file_by_size_and_digest(self):
        document, files = game_files.build(SAMPLE, "halo1", "en", 7)
        manifest = json.loads(document)
        self.assertEqual({k: manifest[k] for k in ("version", "title", "language", "serial")},
                         {"version": 1, "title": "halo1", "language": "en", "serial": 7})
        self.assertEqual([(e["kind"], e["name"]) for e in manifest["files"]], [("motd", "motd.txt"), ("tips", "tips.txt")])
        for entry in manifest["files"]:
            data = (SAMPLE / entry["name"]).read_bytes()
            self.assertEqual((entry["size"], entry["sha256"]), (len(data), hashlib.sha256(data).hexdigest()))
        self.assertEqual(files["motd.txt"], (SAMPLE / "motd.txt").read_bytes())
        # (the same folder makes the same bytes: what is signed is what is served)
        self.assertEqual(game_files.build(SAMPLE, "halo1", "en", 7)[0], document)

    def test_refused(self):
        source = self.root / "source"
        source.mkdir()
        (source / "motd.txt").write_bytes(b"Title\r\nwindows lines\r\n")
        with self.assertRaisesRegex(game_files.FilesError, "line feeds"):
            game_files.build(source, "halo1", "en", 1)
        (source / "motd.txt").write_bytes(b"Title\n")
        (source / "network.json").write_bytes(b"{not json")
        with self.assertRaisesRegex(game_files.FilesError, "not JSON"):
            game_files.build(source, "halo1", "en", 1)
        (source / "network.json").unlink()
        (source / "notes.md").write_bytes(b"x")
        with self.assertRaisesRegex(game_files.FilesError, "not a game file's name"):
            game_files.build(source, "halo1", "en", 1)
        (source / "notes.md").unlink()
        for title, language in (("unknown", "en"), ("halo9", "en"), ("halo1", "eng"), ("halo1", "EN"), ("halo1", "")):
            with self.assertRaises(game_files.FilesError, msg=(title, language)):
                game_files.build(source, title, language, 1)
        previous = {"title": "halo1", "language": "en", "serial": 5}
        with self.assertRaisesRegex(game_files.FilesError, "not above"):
            game_files.build(source, "halo1", "en", 5, previous)
        self.assertTrue(game_files.build(source, "halo1", "en", 6, previous)[0])

    def test_the_tool_builds_signs_and_verifies(self):
        out = self.root / "out"
        code, _, err = quiet(["build", str(SAMPLE), "--title", "halo1", "--language", "en", "--serial", "3",
                              "--out", str(out)])
        self.assertEqual(code, 0, err)
        self.assertFalse((out / "manifest.json.sig").exists())
        code, printed, err = quiet(["sign", str(out / "manifest.json"), "--key", str(self.key)])
        self.assertEqual(code, 0, err)
        # (the key is never printed)
        self.assertNotIn(PRIMARY_SEED.hex(), printed + err)
        self.assertNotIn(game_files.key_pem(PRIMARY_SEED).splitlines()[1], printed + err)
        signature = (out / "manifest.json.sig").read_bytes()
        # (a .sig as the legacy table's: 128 lowercase hex digits and a line feed)
        self.assertRegex(signature, rb"\A[0-9a-f]{128}\n\Z")
        # (over the prefix and the manifest's bytes, the manifest itself unchanged)
        document = (out / "manifest.json").read_bytes()
        self.assertTrue(document.startswith(b"{"))
        raw = bytes.fromhex(signature.decode().strip())
        self.assertTrue(ed25519.verify(KEYS["primary"], b"chupathingy-game-files 1\n" + document, raw))
        self.assertFalse(ed25519.verify(KEYS["primary"], document, raw))
        code, printed, err = quiet(["verify", str(out), "--public-key", KEYS["primary"].hex()])
        self.assertEqual(code, 0, err)
        self.assertIn("serial 3", printed)
        # (not with another key)
        self.assertEqual(quiet(["verify", str(out), "--public-key", ed25519.public_key(OTHER_SEED).hex()])[0], 1)
        # (--from: the published serial plus one, the signature made again)
        code, _, err = quiet(["build", str(SAMPLE), "--title", "halo1", "--language", "en",
                              "--from", str(out / "manifest.json"), "--out", str(out)])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads((out / "manifest.json").read_bytes())["serial"], 4)
        self.assertFalse((out / "manifest.json.sig").exists())

    def test_the_primary_key_signs_epoch_0_alone(self):
        document, _ = game_files.build(SAMPLE, "halo1", "en", (1 << 24) + 1)
        path = self.root / "manifest.json"
        path.write_bytes(document)
        with self.assertRaisesRegex(game_files.FilesError, "epoch"):
            game_files.sign_manifest(path, self.key, KEYS)
        with self.assertRaisesRegex(game_files.FilesError, "epoch"):
            game_files.check(document, game_files.signature_text(PRIMARY_SEED, document), KEYS)
        # (the recovery key opens the next)
        recovered = game_files.check(document, game_files.signature_text(RECOVERY_SEED, document), KEYS)
        self.assertEqual(recovered["serial"], (1 << 24) + 1)

    def test_a_key_that_isnt_ed25519_is_refused(self):
        self.key.write_text("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
        with self.assertRaisesRegex(game_files.FilesError, "Ed25519"):
            game_files.read_key(self.key)
        self.key.write_text("nothing")
        with self.assertRaisesRegex(game_files.FilesError, "PEM"):
            game_files.read_key(self.key)

    @unittest.skipUnless(OPENSSL, "needs OpenSSL 3 ($OPENSSL)")
    def test_openssl_keys_and_signatures(self):
        # (command's keys are openssl's: a key it made reads here, and its
        # signature of the prefix and the manifest's bytes checks)
        pem = openssl("genpkey", "-algorithm", "ed25519")
        self.key.write_bytes(pem)
        public = openssl("pkey", "-pubout", "-outform", "DER", data=pem)[-32:]
        self.assertEqual(ed25519.public_key(game_files.read_key(self.key)), public)
        document, _ = game_files.build(SAMPLE, "halo1", "en", 2)
        signed = self.root / "signed"
        signed.write_bytes(game_files.PREFIX + document)
        raw = openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(self.key), "-in", str(signed))
        signature = raw.hex().encode() + b"\n"
        self.assertEqual(game_files.check(document, signature, {"primary": public})["serial"], 2)
        # (the manifest's bytes alone, as signing.py sign-file would sign them: refused)
        plain = self.root / "manifest.json"
        plain.write_bytes(document)
        raw = openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(self.key), "-in", str(plain))
        with self.assertRaises(game_files.FilesError):
            game_files.check(document, raw.hex().encode() + b"\n", {"primary": public})


class Reader(Folder):
    def test_a_signed_set_reads(self):
        document, signature, files = self.made(serial=4)
        manifest, good = game_files.reader_check(document, signature, files, KEYS, "halo1", "en", last_serial=3)
        self.assertEqual((manifest["serial"], sorted(good)), (4, ["motd.txt", "tips.txt"]))

    def test_a_tampered_file_is_never_used(self):
        document, signature, files = self.made()
        for tampered in (files["motd.txt"] + b"!", files["motd.txt"][:-1], b"X" + files["motd.txt"][1:]):
            _, good = game_files.reader_check(document, signature, dict(files, **{"motd.txt": tampered}), KEYS)
            self.assertEqual(sorted(good), ["tips.txt"])
        # (one missing: the others still read)
        _, good = game_files.reader_check(document, signature, {"tips.txt": files["tips.txt"]}, KEYS)
        self.assertEqual(sorted(good), ["tips.txt"])

    def test_a_manifest_that_doesnt_verify_is_never_used(self):
        document, signature, files = self.made(serial=5)
        changed = document.replace(b'"serial": 5', b'"serial": 6')
        self.assertNotEqual(changed, document)
        cases = {
            "a changed manifest": (changed, signature),
            "another key's": (document, game_files.signature_text(OTHER_SEED, document)),
            "no signature": (document, b""),
            "a raw signature": (document, bytes.fromhex(signature.decode().strip())),
            "a cut signature": (document, signature[:100]),
            "the bytes alone, no prefix": (document, ed25519.sign(PRIMARY_SEED, document).hex().encode() + b"\n"),
            "another prefix": (document, ed25519.sign(PRIMARY_SEED, b"chupathingy-playlist-maps 1\n" + document)
                               .hex().encode() + b"\n"),
        }
        for what, (doc, sig) in cases.items():
            with self.assertRaises(game_files.FilesError, msg=what):
                game_files.reader_check(doc, sig, files, KEYS)
        # (another title's or language's, signed: not this one's)
        with self.assertRaisesRegex(game_files.FilesError, "halo1's, not halo2's"):
            game_files.reader_check(document, signature, files, KEYS, "halo2", "en")
        with self.assertRaisesRegex(game_files.FilesError, "not es"):
            game_files.reader_check(document, signature, files, KEYS, "halo1", "es")

    def test_the_serial_only_goes_up(self):
        document, signature, files = self.made(serial=5)
        for last in (5, 6):
            with self.assertRaisesRegex(game_files.FilesError, "not newer"):
                game_files.reader_check(document, signature, files, KEYS, last_serial=last)

    def test_manifest_rules(self):
        def signed(manifest):
            document = json.dumps(manifest).encode()
            return document, game_files.signature_text(PRIMARY_SEED, document)
        base = json.loads(self.made()[0])
        entry = base["files"][0]
        bad = {
            "version 2": dict(base, version=2),
            "a title that isn't one": dict(base, title="unknown"),
            "a language that isn't one": dict(base, language="english"),
            "serial 0": dict(base, serial=0),
            "serial true": dict(base, serial=True),
            "a path in a name": dict(base, files=[dict(entry, name="../motd.txt")]),
            "a folder in a name": dict(base, files=[dict(entry, name="a/motd.txt")]),
            "a hidden name": dict(base, files=[dict(entry, name=".motd")]),
            "the manifest's own name": dict(base, files=[dict(entry, name="manifest.json")]),
            "a name twice": dict(base, files=[entry, entry]),
            "an upper-case digest": dict(base, files=[dict(entry, sha256=entry["sha256"].upper())]),
            "too big": dict(base, files=[dict(entry, size=game_files.FILE_SIZE + 1)]),
        }
        for what, manifest in bad.items():
            with self.assertRaises(game_files.FilesError, msg=what):
                game_files.check(*signed(manifest), KEYS)
        # (a kind a copy doesn't know, and fields it doesn't know: read, and skipped by the copy)
        manifest = dict(base, extra=1, files=[dict(entry, kind="later_kind", note="x")])
        self.assertEqual(game_files.check(*signed(manifest), KEYS)["files"][0]["kind"], "later_kind")


class Pull(Folder):
    def setUp(self):
        super().setUp()
        self.data = self.root / "data"
        self.data.mkdir()
        self.branch = {}
        self.publish(1)

    def publish(self, serial, seed=PRIMARY_SEED, tamper=None):
        document, signature, files = self.made(serial=serial, seed=seed)
        base = "files/halo1/en/"
        self.branch = {"files/index.json": json.dumps({"version": 1, "files": {"halo1": ["en"], "halo9": ["en"]}}).encode(),
                       base + "manifest.json": document, base + "manifest.json.sig": signature}
        for name, data in files.items():
            self.branch[base + name] = data
        if tamper:
            self.branch[base + tamper] += b"!"

    def fetch(self, url, limit):
        name = url[len("https://example.test/"):]
        if name not in self.branch:
            raise OSError("404")
        return self.branch[name][:limit + 1]

    def puller(self):
        return game_files.Puller(self.data, "https://example.test/files", keys=KEYS, log=lambda text: None,
                                 fetch=self.fetch)

    def test_only_a_newer_set_whose_files_all_match_is_taken(self):
        puller = self.puller()
        self.assertEqual(puller.pull(), {("halo1", "en"): "taken"})
        store = game_files.Store(self.data, KEYS)
        self.assertEqual(store.get("halo1", "en")["manifest"]["serial"], 1)
        self.assertEqual(puller.pull(), {("halo1", "en"): "same"})
        # (a newer one with a file that doesn't match: not taken, the old one stays)
        self.publish(2, tamper="tips.txt")
        self.assertIn("not the file", puller.pull()[("halo1", "en")])
        self.assertEqual(store.get("halo1", "en")["manifest"]["serial"], 1)
        # (another key's: not taken)
        self.publish(2, seed=OTHER_SEED)
        self.assertIn("not ChupathingyCE's", puller.pull()[("halo1", "en")])
        # (an older one, signed: not taken)
        self.publish(2)
        self.assertEqual(puller.pull(), {("halo1", "en"): "taken"})
        self.publish(1)
        self.assertEqual(puller.pull(), {("halo1", "en"): "same"})
        self.assertEqual(store.get("halo1", "en")["manifest"]["serial"], 2)
        self.assertEqual(sorted(p.name for p in (self.data / "game_files" / "halo1").iterdir()), ["en"])

    def test_a_file_changed_on_disk_is_not_served(self):
        self.puller().pull()
        store = game_files.Store(self.data, KEYS)
        self.assertIsNotNone(store.get("halo1", "en"))
        folder = self.data / "game_files" / "halo1" / "en"
        (folder / "tips.txt").write_bytes(b"changed\n")
        os.utime(folder / "manifest.json", ns=(1, 1))
        self.assertIsNone(store.get("halo1", "en"))

    def test_nothing_reached(self):
        self.branch = {}
        self.assertEqual(self.puller().pull(), {})


class Site(Folder):
    @classmethod
    def setUpClass(cls):
        cls.data = tempfile.TemporaryDirectory()
        settings = config.load("", environ={})
        settings["node"].update(domain="node.test", data=cls.data.name)
        # (the puller is never started here: nothing is fetched)
        settings["game_files"].update(source="https://example.test/files/",
                                      keys=[KEYS["primary"].hex(), KEYS["recovery"].hex()])
        cls.node = delta_node.Node(settings, log=lambda text: None)
        cls.httpd = delta_node.make_server(cls.node, "127.0.0.1", 0)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        document, files = game_files.build(SAMPLE, "halo1", "en", 1)
        folder = game_files.set_folder(cls.data.name, "halo1", "en")
        folder.mkdir(parents=True)
        for name, data in files.items():
            (folder / name).write_bytes(data)
        (folder / "manifest.json").write_bytes(document)
        (folder / "manifest.json.sig").write_bytes(game_files.signature_text(PRIMARY_SEED, document))

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.node.close()
        cls.data.cleanup()

    def get(self, path, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("GET", path, headers=headers or {})
        answer = connection.getresponse()
        data = answer.read()
        connection.close()
        return answer.status, dict(answer.getheaders()), data

    def test_a_set_as_the_reader_fetches_it(self):
        base = "/v1/files/halo1/en/"
        status, headers, document = self.get(base + "manifest.json")
        self.assertEqual((status, headers["Content-Type"]), (200, "application/json"))
        self.assertEqual(headers["Cache-Control"], game_files.CACHE)
        status, headers, signature = self.get(base + "manifest.json.sig")
        self.assertEqual((status, headers["Content-Type"]), (200, "text/plain; charset=us-ascii"))
        fetched = {}
        for entry in json.loads(document)["files"]:
            status, headers, fetched[entry["name"]] = self.get(base + entry["name"])
            self.assertEqual((status, headers["Content-Type"]), (200, "text/plain; charset=utf-8"))
        manifest, good = game_files.reader_check(document, signature, fetched, KEYS, "halo1", "en")
        self.assertEqual(sorted(good), ["motd.txt", "tips.txt"])

    def test_etag_and_304(self):
        status, headers, data = self.get("/v1/files/halo1/en/motd.txt")
        etag = headers["ETag"]
        self.assertEqual(etag, game_files.etag_of(data))
        for header in (etag, f'"other", {etag}', "W/" + etag, "*"):
            status, headers, body = self.get("/v1/files/halo1/en/motd.txt", {"If-None-Match": header})
            self.assertEqual((status, body, headers["ETag"]), (304, b"", etag), header)
        self.assertEqual(self.get("/v1/files/halo1/en/motd.txt", {"If-None-Match": '"other"'})[0], 200)

    def test_404s(self):
        cases = {
            "/v1/files/halo9/en/manifest.json": "unknown_title",
            "/v1/files/unknown/en/manifest.json": "unknown_title",
            "/v1/files/HALO1/en/manifest.json": "unknown_title",
            "/v1/files/halo1/english/manifest.json": "unknown_language",
            "/v1/files/halo1/EN/manifest.json": "unknown_language",
            "/v1/files/halo1/es/manifest.json": "no_files",
            "/v1/files/halo2/en/manifest.json": "no_files",
            "/v1/files/halo1/en/network.json": "not_found",
            "/v1/files/halo1/en/..%2fmanifest.json": "not_found",
            "/v1/files/halo1/en/.motd": "not_found",
            "/v1/files/halo1/en/": "not_found",
            "/v1/files/halo1/en": "not_found",
            "/v1/files/halo1/en/motd.txt/x": "not_found",
            "/v1/files/halo1/../../reports.db": "not_found",
            "/v1/files": "not_found",
        }
        for path, reason in cases.items():
            status, headers, data = self.get(path)
            self.assertEqual((status, json.loads(data)["reason"]), (404, reason), path)
            self.assertEqual(headers["Cache-Control"], "no-store")
        # (a query is not part of the name)
        self.assertEqual(self.get("/v1/files/halo1/en/motd.txt?x=1")[0], 200)

    def test_the_node_says_it_mirrors_them(self):
        status, _, data = self.get("/v1/node")
        self.assertTrue(json.loads(data)["services"]["game_files"])
        # (read-only: nothing is taken in)
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("POST", "/v1/files/halo1/en/motd.txt", body=b"x")
        self.assertEqual(connection.getresponse().status, 404)
        connection.close()


class Off(unittest.TestCase):
    def test_none_without_a_source(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        settings = config.load("", environ={})
        settings["node"].update(domain="node.test", data=folder.name)
        node = delta_node.Node(settings, log=lambda text: None)
        self.addCleanup(node.close)
        self.assertIsNone(node.files)
        self.assertFalse(node.info()["services"]["game_files"])
        settings["game_files"]["source"] = "https://example.test/files/"
        with self.assertRaisesRegex(config.ConfigError, "game_files.keys"):
            delta_node.Node(settings, log=lambda text: None)


if __name__ == "__main__":
    unittest.main()
