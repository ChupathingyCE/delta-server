"""Titles: which game a copy plays (the game repository's
port/linux/include/titles.h numbers them). One Delta profile plays every
title; each title keeps its own list. Anything that says no title is
Halo 1 ("halo1"): every build from before titles. A listing that says none
is still told apart by what it already says: the Shadowrun prototype's game
type (engine 8) or its Delta capability (bit 31).

SPDX-FileCopyrightText: 2026 The Chupathingy contributors
SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
SPDX-License-Identifier: MIT
"""

# the titles by number (titles.h): never reused
TITLES = ("unknown", "halo1", "halo2", "halo3", "stubbs", "shadowrun")
DEFAULT = "halo1"
NAMES = {"halo1": "Halo", "halo2": "Project Ark (Halo 2)", "halo3": "Project Ark (Halo 3)",
         "stubbs": "Stubbs the Zombie", "shadowrun": "Shadowrun"}

# what a listing already says of the Shadowrun prototype
SHADOWRUN_ENGINE = 8
SHADOWRUN_CAPABILITY = 1 << 31

# what a copy is doing, for presence (none: in a game of its invite)
ACTIVITIES = ("menus", "campaign", "multiplayer", "splitscreen")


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
    return value if value in TITLES else default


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


def presence_fields(detail) -> dict:
    """a presence's (title, activity) as a friend row shows it: nothing
    for none"""
    if not detail:
        return {}
    title, activity = detail
    return {"title": title, "title_name": NAMES.get(title, NAMES[DEFAULT]), "activity": activity}
