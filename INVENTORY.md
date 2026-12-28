# Inventory: what the node is made of

The Delta network node serves the game list, device identity and the
social services. This file lists its modules, what a node does not have
yet, what it reads from its settings, the services it talks to and where
it keeps its data.

## Where things stand

| Part | Status |
| --- | --- |
| Game list, device identity, presence, friends, invites, parties, clans, doorbell, titles, legacy table | Shipped |
| Game files, matchmaking, federation, grants and nameplates, title results | In testing (off by default, or partial) |
| Stats pages, ranks, matchmaking bans, messages, file share, achievements, accounts, server control, server badges | Planned |

The README's status table has the notes.

## How the node is built

- `node/delta_node.py` is the runner: the HTTP server, the request
  handlers for the node's paths and the command line (`serve`,
  `profile-add`, `link`, `grant`, `grants`). It wires up every other module.
- The modules beside it are mostly self-contained: each takes a SQLite
  connection, a lock and a clock.
- `node/config.py` reads the settings (a TOML file; `config.example.toml`
  has every one). Secrets come from the environment or from files outside
  the repository, never from the file itself.
- One SQLite database (`node.db`, or `:memory:`) holds what is kept.

## Modules

| Module | What it is | Notes |
| --- | --- | --- |
| `game_list.py` | Delta List: announce, withdraw, the JSON, text and console lists, the announce fields | Memory only; never shows an address |
| `delta_list.py` | Delta List host fields, filters, listing fields | |
| `game_list_rules.py` | Which games a current release can join | Reads the legacy table |
| `social.py` | The social answers: state, join, invite, the party and clan glue | |
| `accounts.py` | Profiles and links, presence, request limits | No passwords, sessions or email |
| `friends.py` | Friends, requests, blocks, social privacy, game invites | |
| `party.py` | Parties | Memory only |
| `clans.py` | Clans, ranks, invites, emblems | |
| `titles.py` | Titles (which game a copy plays): the list by title, presence title and activity | |
| `doorbell.py` | The doorbell: MQTT rings to game copies | Off unless `[doorbell]` is set |
| `identity.py` | Device identity: enrollment, certificates, tokens, revocation, Quick Connect codes, the signer process | Default audience is `localhost`; the node passes its own |
| `delta_clients.py` | Other apps' client IDs and scopes | |
| `federation.py` | Names as handle:domain, each network's root keys, the signed list of networks, the offline check of a player's certificates | |
| `federation_nodes.py`, `tools/two_nodes.py` | Between nodes: node certificates (CNOD) with the network's mark, signed node requests, the directory of checked nodes, remote players under local IDs; and a two-node test network on loopback | The harness keeps bans in a table of its own. Nothing the node serves uses them yet |
| `matchmaking.py`, `matchmaking/playlists.json` | Matchmaking: playlists per title (map sets, `has`, `needs`, `category`, `min_players`, `skip_after_veto`, bots after a wait), the queue, matches on pool servers, signed match tickets (CMTK), the rows kept for ratings later | Off unless `matchmaking.enabled`. The pool comes from `matchmaking.pool_file`, and pool servers poll `POST /v1/match/server` with a token |
| `grants.py`, `nameplates.py`, `migrations/grants/` | Grants: Halo 3 unlocks, nameplates, badges and roles (Pro) given to a profile with a reason and an end, prize events, staff roles, and an append-only audit kept two years; the signed records (CGRT, CPLT) ride with the certificate | Off unless `grants.enabled`. Grants are given from the command line, and `Grants.handle` serves `/v1/grants` to a node that has staff sessions. Badges plug in when a node keeps them |
| `title_results.py` | Title results: a Halo 2 or Halo 3 host's full results of a game, checked and kept whole (every field, known or not), with the basics in columns, bot games marked, its own rate limit and size caps | Off unless `title_results.enabled`. Trusted servers come from `title_results.servers_file`; a host may send for a game this node lists from its address |
| `services.py` | The Delta services' table: which are live, which planned | Planned paths answer 501 |
| `delta_table.py` | Delta's signed legacy table puller | No default source; the URL and keys are settings |
| `game_files.py` | Delta's signed game files: the manifest check, the puller, the read-only store at `/v1/files`, the build and sign tool | No default source; the URL and keys are settings; the titles listed in the file |
| `blocked_names.py`, `blocked_names.txt` | Blocked names (slurs, hate) | |
| `addresses.py` | Address tags, never a whole address | |
| `ed25519.py` | Ed25519 in pure Python | The RFC 8032 notice kept |
| `mcc_maps.py` | MCC map names (needed by `delta_list.py`) | |

Each module has its tests in `tests/`; `tests/test_node.py` covers the
node's paths end to end.

## Not here yet

These wait on more work or on a decision (see the README's Not done yet).

| Part | What it is | Why not yet |
| --- | --- | --- |
| Accounts with passwords | Sign-up, sign-in, web sessions, Link Profile codes | Whether a node keeps passwords at all is a decision; today an operator makes profiles from the command line |
| Account email | Confirmation, resets | Goes with the decision above |
| Sealed authenticator secrets | Two-factor sign-in | Goes with accounts |
| Quick Connect from a web page | Signing a device in from a signed-in page | Needs web sessions |
| Console link | Link Profile and claims for consoles without TLS | Tied to profiles and statistics |
| Delta Profile in the game | The profile, players, privacy and unlink paths | Their answers read statistics, badges and clans together |
| The host probe, games hosted from a profile, relays | Checking a host can be reached | Needs the game's probe binary |
| Other list sources | Public games from outside the node's own list | A decision whether a node carries them |
| Server badges | Signed server badges on listings | A node needs its own keys and policy |
| Delta Control | Linked dedicated servers, roles, commands, reports, clips, shared bans | Large and tied to profiles; a later step |
| Statistics | Delta Stats, carnage reports, past games | Recent players in the social answers come from here |
| The region lookup and activity counts | Regions on listings; players-online history | The region file is a separate download with its own license notice |
| Service status | `/status` and `/status.json`: each service's state, uptime by day, outages, maintenance ([services.md](https://github.com/ChupathingyCE/delta-spec/blob/main/services.md#service-status)) | A node needs its own checks of its services; the format is in the spec |
| Donated matchmaking servers | Community hosts' servers in a network's pool, after an invite, checks and approval | An invite-only pilot on the Chupathingy website comes first |

## Dependencies between them

- Everything social reads profiles: `friends.py` and `clans.py` join on the
  `profiles` table (`player_id`, `handle`, `display`, `locked`) that
  `accounts.py` keeps.
- `identity.py` asks `accounts.py`'s hooks who owns a copy, the copies of
  an account, and for linking (`account_of`, `copies_of`, `link_copy`,
  `unlink_copy`).
- The social answers read the game list (a friend's game), presence
  (memory), blocks and privacy. With no statistics yet, recent players are
  empty.
- `delta_list.py` imports `mcc_maps.py` (map names) and `blocked_names.py`.
- `game_list_rules.py` reads the legacy table that `delta_table.py` puts in
  the data folder.

## Settings and secrets

Every setting is in `config.example.toml`. The ones that are secret, or
point at one:

| Setting | Secret? |
| --- | --- |
| `identity.issuer_key_file`, `identity.signer_socket` | The key file is; kept outside the repository, 0600 |
| `doorbell.key_file` | Yes |
| `doorbell.password_file` or `DELTA_DOORBELL_PASSWORD` | Yes |
| `matchmaking.ticket_key_file` | Yes |
| `address.key` in the data folder | Yes; made at first start, never in the repository |
| `delta_table.keys`, `game_files.keys`, `identity.roots` | No (public keys) |

## External services

The node talks to: the doorbell brokers when `[doorbell]` is set, the legacy
table's source when `[delta_table]` is set, the game files' source when
`[game_files]` is set, and Steam's public Workshop calls only if something
asks `mcc_maps.Workshop` (nothing in the node does yet). Nothing else.

## Data stores

- One SQLite database (`node.db`, or `:memory:`) with the tables of
  `accounts.py`, `friends.py`, `clans.py`, `identity.py`,
  `delta_clients.py` and, when they are on, matchmaking, grants and title
  results.
- The data folder: the address key, the legacy table and, with
  matchmaking on and no `matchmaking.ticket_key_file`, the match ticket key.
- The list, presence, parties, codes and limits are memory only.

## No built-in hosts

- `identity.audiences` defaults to `localhost`, and the node always passes
  `identity.audiences` or `node.domain`.
- The legacy table's and the game files' sources are empty until set.
- The legacy table puller's User-Agent is `delta-server`.
- The console hosts, the anchors and the doorbell brokers are settings,
  empty by default.
- Reserved handles are `node.reserved_names`.
- Docstrings still mention the Chupathingy game repository's docs where
  they explain where a format comes from; they are descriptions, not
  settings.
