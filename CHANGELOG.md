# What's new

Changes to delta-server, latest at the top. Each part that is still being
tested stays off until you turn it on in `config.toml`.

## 2026-12-27

- **Title results.** A Halo 2 or Halo 3 host can send a game's full results
  when it ends, and the node keeps them whole. A trusted server sends with
  a token. A host can send for a game this node lists from its address.
  (`[title_results]`)
- **Grants.** Staff can give a profile Halo 3 armor, a nameplate or the Pro
  role, with a reason and an optional end. Every change is written to an
  audit kept for two years. The signed records travel with the device
  certificate, so games can check them offline. (`[grants]`, and the
  `grant` and `grants` commands)
- **Federation between nodes.** Nodes carry certificates with their
  network's mark and sign the requests they send each other. Players from
  another network get local IDs here. A test harness runs two networks on
  one machine, and friends and presence have been tested between two
  networks.
- **Matchmaking.** Playlists for Halo 1, 2 and 3, a queue, matches on pool
  servers and signed match tickets. Pool servers check in with a token.
  (`[matchmaking]`)
- **Titles.** Halo 3: ODST has a number (6), and 7 is reserved. Both stay
  hidden. Presence can say a player is in a custom game or matchmaking.
  `/v1/games.txt` takes one title, several, or `all`.
- **Game files.** The services table now marks game files as partial.

## 2026-12-22

- The repository is public.

## 2026-12-21

- **Services.** `/v1/node` lists the Delta services this node runs, with
  the table's version. Paths for services that aren't here yet answer 501
  with a short note.
- **Game files.** The node mirrors Delta's signed game files at
  `/v1/files`.
- **Game list.** An announcement signed by its invite's host wins the
  listing.
- **Addresses.** On the loopback address the node reads the proxy's
  `X-Forwarded-For` by default.
- **Connections.** Each request has a deadline, and each address gets a
  fair share of connections.

## 2026-12-19

- **Titles.** The list can be asked by title. Presence says which title a
  player is in and what they're doing. The text list's field 29 is the
  game's title.
