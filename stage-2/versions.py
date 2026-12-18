"""Validation and version order for the four supported ecosystems."""

import re


ECOSYSTEMS = ("plain", "wren", "heron", "crane")

_NUMBER = r"(?:0|[1-9][0-9]{0,8})"
_TRIPLE = rf"({_NUMBER})\.({_NUMBER})\.({_NUMBER})"
_IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
_PLAIN = re.compile(_TRIPLE)
_WREN = re.compile(rf"{_TRIPLE}(?:-({_IDENTIFIERS}))?(?:\+{_IDENTIFIERS})?")
_HERON = re.compile(
    rf"(?:({_NUMBER})!)?({_NUMBER}(?:\.{_NUMBER}){{0,4}})"
    rf"(?:(a|b|rc|\.post|\.dev)({_NUMBER}))?"
)
_CRANE = re.compile(rf"(?:({_NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_NUMERIC = re.compile(_NUMBER)
_LONG_DIGIT_RUN = re.compile(r"[0-9]{10}")
_CRANE_RUN = re.compile(r"(?=.)([^0-9]*)([0-9]*)")
_HERON_RANK = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
_CRANE_CHARACTER = {"~": -1, ".": 128, "+": 129}
_CRANE_END = ((0,), 0)


def _plain(text):
    match = _PLAIN.fullmatch(text)
    return tuple(map(int, match.groups())) if match else None


def _wren(text):
    match = _WREN.fullmatch(text)
    if not match:
        return None
    major, minor, patch, prerelease = match.groups()
    release = (int(major), int(minor), int(patch))
    if prerelease is None:
        return release, 1, ()
    identifiers = []
    for identifier in prerelease.split("."):
        if identifier.isdigit():
            if not _NUMERIC.fullmatch(identifier):
                return None
            identifiers.append((1, int(identifier)))
        else:
            identifiers.append((0, identifier))
    return release, 0, tuple(identifiers)


def _heron(text):
    match = _HERON.fullmatch(text)
    if not match:
        return None
    epoch, release, suffix, number = match.groups()
    components = tuple(map(int, release.split(".")))
    components += (0,) * (5 - len(components))
    return int(epoch or 0), components, _HERON_RANK[suffix], int(number or 0)


def _crane_part(text):
    runs = []
    for letters, digits in _CRANE_RUN.findall(text):
        ranks = tuple(_CRANE_CHARACTER.get(char, ord(char)) for char in letters)
        # Explicit termination lets a trailing tilde sort before the end of a run.
        runs.append((ranks + (0,), int(digits or 0)))
    return (*runs, _CRANE_END)


def _crane(text):
    match = _CRANE.fullmatch(text)
    if not match or _LONG_DIGIT_RUN.search(text):
        return None
    epoch, upstream, revision = match.groups()
    return int(epoch or 0), _crane_part(upstream), _crane_part(revision or "0")


_PARSERS = {name: (index, parser) for index, (name, parser) in enumerate(
    zip(ECOSYSTEMS, (_plain, _wren, _heron, _crane))
)}


def parse(ecosystem, text):
    """Return a hashable ordering key for a valid version, or None."""
    if not isinstance(text, str) or len(text) > 64 or not isinstance(ecosystem, str):
        return None
    entry = _PARSERS.get(ecosystem)
    if entry is None:
        return None
    index, parser = entry
    key = parser(text)
    return (index, key) if key is not None else None
