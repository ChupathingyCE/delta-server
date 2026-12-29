# delta-server

Delta is the online side of Halo 1, 2 and 3: the server list, friends and
parties, matchmaking, profiles and stats. It is an open spec plus a
reference server anyone can run, and this repository is that server, in
standard-library Python.

It is not the dedicated game server (that is chupathingy-server) and not the
Chupathingy website, which runs its own code and stays the live service.

## What's new

Matchmaking, title results, grants and node-to-node federation came over
from the Chupathingy website this week. Each one is off until you turn it on.
Halo 3: ODST now has a title number, and lists can be asked for several
titles at once. [CHANGELOG.md](CHANGELOG.md) has the rest.

## Status

Older games keep working. With no title asked, the text list still gives
Halo 1's games, so a build that predates titles never sees a game it can't
join. Games without device identity keep their player keys. New fields are
added, never repurposed.

| Part | Status | Notes |
| --- | --- | --- |
| Game list (`/v1/announce`, `/v1/games`, text and console lists) | Shipped | By title; signed announcements win the listing |
| Device identity (`/v1/identity/*`) | Shipped | Needs an issuer certificate; 503 without one |
| Presence, friends, invites, parties, clans | Shipped | Strangers learn nothing |
| Doorbell (MQTT rings) | Shipped | When `[doorbell]` is set |
| Titles | Shipped | Halo, Halo 2, Halo 3, Stubbs the Zombie, Shadowrun; 6 and 7 numbered and hidden |
| Legacy table and join rules | Shipped | When `[delta_table]` is set |
| Game files (`/v1/files`) | In testing | Mirrors signed manifests; nothing is uploaded here |
| Matchmaking (`/v1/match`) | In testing | Off by default; pool servers poll with a token |
| Federation: names, roots.json, lists of networks | In testing | Draft in the spec |
| Federation: node certificates, signed node requests | In testing | Friends and presence tested between two networks |
| Grants and nameplates | In testing | Off by default; signed records ride with the certificate |
| Title results (`/v1/title_results`) | In testing | Off by default; Halo 2 and Halo 3 |
| Stats pages, ranks, matchmaking bans | Planned | Paths answer 501 |
| Messages, file share, achievements | Planned | Paths answer 501 |
| Accounts (sign-up, email, web sign-in) | Planned | Still the website's |
| Server control, server badges | Planned | |
| Service status (`/status.json`) | Planned | The format is in the spec |
| Donated matchmaking servers | Planned | An invite-only pilot on the Chupathingy website comes first |
| Cross-network lists, matchmaking and play | Planned | |

Shipped means on by default and covered by tests. Even so, the node needs
a hardening review before it faces the internet (below).

## Run it locally

Python 3.11 or newer (3.9 and 3.10 work without a config file). No
packages to install.

```
cp config.example.toml config.toml        # optional; config.toml stays out of git
python3 node/delta_node.py --config config.toml serve
curl http://127.0.0.1:8390/v1/health
curl http://127.0.0.1:8390/v1/node
```

Make a profile for a copy of the game (until account sign-up is decided):

```
python3 node/delta_node.py --config config.toml profile-add church --player-key <64 hex digits>
python3 node/delta_node.py --config config.toml link <copy's player ID> church
```

Device identity needs an issuer certificate signed by root keys you trust;
without one, `/v1/identity/*` answers 503 and games keep using their player
keys. `python3 node/identity.py issuer-key --out FILE` makes an issuer key
(keep it outside the repository); signing its certificate is up to whoever
holds your root keys.

## Run your own network

A node is one network on the spec's federation ([federation.md](https://github.com/ChupathingyCE/delta-spec/blob/main/federation.md)):
its players' names are `handle:yourdomain`, and any game that trusts your
root keys checks them offline. Keep root keys off the server, on a machine
you trust, and never in a repository:

```
python3 node/federation.py root-keys --domain example.org --dir KEYS     # two root keys + roots.json
python3 node/identity.py issuer-key --out ISSUER.key                      # on the server
python3 node/federation.py issuer-cert --root-key KEYS/example.org-root-primary.key \
    --issuer-public <the issuer's public key> --out issuer.cert           # back on the root keys' machine
```

Then set `[federation] network` and `roots_file` (the roots.json) and
`[identity] issuer_cert_file` and `signer_socket` (or `issuer_key_file` for
local tests). The node serves `/.well-known/open-network/roots.json`; it
must also answer at `https://example.org/.well-known/open-network/roots.json`
(your reverse proxy), which is where lists of networks take your keys from.
Make a new issuer key and certificate every few months.

A list of networks is made from networks' roots.json files and signed by
whoever publishes it, with a key set of its own (never the signed table's);
a node can serve one at `/v1/delta/networks`. For now a game checks its own
network's revocation list, so another network's revoked device stays
verified until its certificate expires (7 days):

```
python3 node/federation.py list-keys --dir LISTKEYS                  # the list's own primary + recovery
python3 node/federation.py list-make --serial 1 --roots a/roots.json b/roots.json --out networks.json
python3 node/federation.py list-sign --key LISTKEYS/list-primary.key networks.json
python3 node/federation.py check --list networks.json --list-key <hex> --home example.org \
    --home-root <hex> --issuer <CISS hex> --device <CDEV hex>
```

Behind a reverse proxy the node needs each client's own address: request
limits and the game list go by it. On the loopback address (the default)
it takes the address from `X-Forwarded-For` on requests from this machine,
so the proxy must set that header itself. `node.behind_proxy` in
config.example.toml says more.

Tests:

```
python3 -m unittest discover -s tests -t .
```

The titles are checked against the spec's registry and the game's
(`tests/test_titles_registry.py`, run by CI): set `DELTA_REGISTRY` to a
registry.json, or check out delta-spec beside this folder.

## What it serves

`node/delta_node.py` lists the paths at the top. In short: the game list
(`/v1/announce`, `/v1/withdraw`, `/v1/games`, `/v1/games.txt`, the console
list), device identity (`/v1/identity/*`), presence, friends, invites,
parties and clans (`/v1/presence`, `/v1/social/*`, `/v1/party`,
`/v1/game/friends`, `/v1/game/clan`), game files (`/v1/files`), and
`/v1/node` (what this node runs). Turned on, it also serves matchmaking
(`/v1/match`, `/v1/match/server`) and title results (`/v1/title_results`),
and certificates carry the profile's grants. It never shows or stores a
whole IP address.

Grants are given from the command line:

```
python3 node/delta_node.py --config config.toml grant church role pro --reason "Game night winner"
python3 node/delta_node.py --config config.toml grants church
```

## Settings and secrets

Every setting is in `config.example.toml`. Secrets never go in the file:
keys are files outside the repository, and the doorbell password can come
from `DELTA_DOORBELL_PASSWORD`. Any string setting can also be set as
`DELTA_<SECTION>__<NAME>`.

## Not done yet

- **Federation beyond friends and presence**: games reading qualified
  names, the network's mark in games, and lists, matchmaking and play
  across networks. The code marks these with `TODO(federation)`.
- **Accounts**: sign-up, passwords, email and web sign-in are the
  website's today. Whether a node keeps passwords, or device keys alone,
  is open.
- **Production hardening**: TLS is a reverse proxy's job; the signer
  process, service user, rate limits under load, backups and logging need
  a review before anyone runs this publicly.
- **Moving a website database into a node**: the tables use the same
  column names, but there is no tool for it yet.
- **More node parts**: the probe, console Link Profile, server control,
  server badges and the stats pages. INVENTORY.md lists them.

## Questions

Running a node or building a client: #run-a-network on the Chupathingy
Discord. The spec itself: #open-network-spec, or an issue on
[delta-spec](https://github.com/ChupathingyCE/delta-spec/issues). Bugs in
this server: an issue here.

## License

MIT (LICENSE). `node/ed25519.py` also carries the RFC 8032
reference code's Simplified BSD notice (LICENSES/BSD-2-Clause.txt).
Authors are in AUTHORS.md.
