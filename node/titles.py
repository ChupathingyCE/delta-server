"""Titles: which game a copy plays (the spec's registry numbers them,
"titles"). One Delta profile plays every
title; each title keeps its own list. Anything that says no title is
Halo 1 ("halo1"): every build from before titles. A listing that says none
is still told apart by what it already says: the Shadowrun prototype's game
type (engine 8) or its Delta capability (bit 31).

SPDX-FileCopyrightText: 2026 The Chupathingy contributors
SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
SPDX-License-Identifier: MIT
"""

# the titles by number (titles.h): never reused
TITLES = ("unknown", "halo1", "halo2", "halo3", "stubbs", "shadowrun", "halo3odst", "reserved7")
DEFAULT = "halo1"
NAMES = {"halo1": "Halo", "halo2": "Halo 2", "halo3": "Halo 3",
         "stubbs": "Stubbs the Zombie", "shadowrun": "Shadowrun"}
# numbered but never listed, reported or shown: Halo 3: ODST plays offline
# only, and 7 is reserved (never reused). A record that says one is read
# as saying none
HIDDEN = frozenset(("halo3odst", "reserved7"))

# what a listing already says of the Shadowrun prototype
SHADOWRUN_ENGINE = 8
SHADOWRUN_CAPABILITY = 1 << 31

# what a copy is doing, for presence (none: in a game of its invite);
# "custom" (a custom game's lobby or game) and "matchmaking" (a playlist's)
# are newer builds'
ACTIVITIES = ("menus", "campaign", "multiplayer", "splitscreen", "custom", "matchmaking")



def clean(value, default: str = DEFAULT) -> str:
    """a title's key as sent (a key, or its number), or default for none
    or one that is not a title's ("unknown" is Halo 1)"""
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        value = TITLES[value] if 0 <= value < len(TITLES) else ""
    value = str(value or "").strip().lower()
    if value == "unknown":
        return DEFAULT
    return value if value in TITLES and value not in HIDDEN else default


def of_listing(given, engine=0, capabilities=0) -> str:
    """a listed game's title: the one it says, else the Shadowrun
    prototype's by its engine or capability, else Halo 1"""
    title = clean(given, "")
    if title:
        return title
    try:
        engine = int(engine or 0)
    except (TypeError, ValueError):
        engine = 0
    if isinstance(capabilities, str):
        try:
            capabilities = int(capabilities, 16)
        except ValueError:
            capabilities = 0
    if engine == SHADOWRUN_ENGINE or (int(capabilities or 0) & SHADOWRUN_CAPABILITY):
        return "shadowrun"
    return DEFAULT


def clean_activity(value) -> str:
    """an activity as sent, or "" for none"""
    value = str(value or "").strip().lower()
    return value if value in ACTIVITIES else ""


def wanted_set(value):
    """the titles a list request asks for (?title=): None for every title
    ("all"), else a set of the keys named (a comma list, "halo1,halo2");
    Halo 1 alone when it asks none (an older build plays Halo 1 only, and
    must never be shown a game it would try to join); a title that is not
    one, or a hidden one, is left out, so a request naming only such asks
    for nothing"""
    text = str(value if value is not None else "").strip().lower()
    if not text:
        return {DEFAULT}
    names = [name.strip() for name in text.split(",") if name.strip()]
    if "all" in names:
        return None
    return {name for name in names if name in TITLES and name != "unknown" and name not in HIDDEN}


def presence_fields(detail) -> dict:
    """a presence's (title, activity) as a friend row shows it: nothing
    for none"""
    if not detail:
        return {}
    title, activity = detail
    return {"title": title, "title_name": NAMES.get(title, NAMES[DEFAULT]), "activity": activity}
