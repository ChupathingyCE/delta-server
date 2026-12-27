"""The Delta services: one per online feature, the same for every title
(the spec's services.md). Each service is a module of the node,
and every record it keeps or answers carries a title (titles.py); none
said is Halo 1, so older builds keep working.

The services a node runs today answer at their own paths (the list,
identity, presence, social). The ones not built yet have their paths
reserved here and answer 501 with a plain message and the service's key,
so a client can tell "not here yet" from "wrong path":

    GET  /v1/services              {"version": 1, "services": [{"number", "key", "name", "status", "paths", "not_yet"?}]}
    *    /v1/files...              game files (signed, per title, language and version)
    *    /v1/content/sets...       per-title map sets
    *    /v1/playlists...          playlists v2 (matchmaking)
    *    /v1/stats...              per-title stats (the site keeps today's)
    *    /v1/ratings...            ranks and ratings
    *    /v1/bans...               network-wide matchmaking bans
    *    /v1/inbox...              messages, clans in menus
    *    /v1/fileshare...          file share
    *    /v1/achievements...       achievements as per-title badges

SPDX-FileCopyrightText: 2026 The Chupathingy contributors
SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
SPDX-License-Identifier: MIT
"""

# (the answer's shape; the site's /v1/services says the same)
VERSION = 1

LIVE = "live"
PARTIAL = "partial"
PLANNED = "planned"

# (number, key, name, status, the node's module, its paths, the line a
# not-yet path answers): the game's delta_services.c table, in its order
SERVICES = (
    (1, "titles", "Titles", LIVE, "titles", (), ""),
    (2, "identity", "Identity", LIVE, "identity", ("/v1/identity",), ""),
    (3, "sessions", "Sessions and the game list", PARTIAL, "game_list",
     ("/v1/announce", "/v1/withdraw", "/v1/games"), "Matchmade sessions come with playlists."),
    (4, "content", "Content checks", PARTIAL, "mcc_maps", ("/v1/content/sets",),
     "Map sets for each title are coming."),
    (5, "presence", "Presence", LIVE, "accounts", ("/v1/presence",), ""),
    (6, "social", "Friends and invites", LIVE, "social", ("/v1/social", "/v1/party", "/v1/game/friends"), ""),
    (7, "config_files", "Game files", PARTIAL, "game_files", ("/v1/files",), "News and tips from Delta are coming."),
    (8, "playlists", "Playlists", PARTIAL, "matchmaking", ("/v1/playlists", "/v1/match"),
     "Playlists for every title are coming."),
    (9, "stats", "Stats", PLANNED, "", ("/v1/stats",), "Stats aren't kept on this node yet."),
    (10, "ratings", "Ranks", PLANNED, "", ("/v1/ratings",), "Ranks are coming."),
    (11, "bans", "Matchmaking bans", PLANNED, "", ("/v1/bans",), "Network-wide matchmaking bans are coming."),
    (12, "inbox", "Messages", PLANNED, "", ("/v1/inbox",), "Messages are coming."),
    (13, "file_share", "File share", PLANNED, "", ("/v1/fileshare",), "File share is coming."),
    (14, "achievements", "Achievements", PLANNED, "", ("/v1/achievements",), "Achievements are coming as badges."),
)

# the paths a not-yet service has reserved: (prefix, key, message)
NOT_YET = tuple((path, key, message) for _, key, _, status, _, paths, message in SERVICES
                for path in paths if status != LIVE and message and path in (
                    "/v1/content/sets", "/v1/playlists", "/v1/stats", "/v1/ratings", "/v1/bans",
                    "/v1/inbox", "/v1/fileshare", "/v1/achievements"))


def directory() -> list:
    """GET /v1/services: every service, what it is and how far along"""
    rows = []
    for number, key, name, status, module, paths, message in SERVICES:
        row = {"number": number, "key": key, "name": name, "status": status, "paths": list(paths)}
        if status != LIVE and message:
            row["not_yet"] = message
        rows.append(row)
    return rows


def not_yet(path: str):
    """the 501 answer of a reserved path ({"error", "reason", "service"}),
    or None for a path no service reserves"""
    path = path.split("?")[0]
    for prefix, key, message in NOT_YET:
        if path == prefix or path.startswith(prefix + "/"):
            return {"error": message, "reason": "not_yet", "service": key}
    return None
