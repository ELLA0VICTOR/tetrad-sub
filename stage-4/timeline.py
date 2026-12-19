from bisect import bisect_left, bisect_right
from functools import lru_cache
from math import inf

from validation import version_key


def index_at(events, moment):
    return bisect_right(events, moment, key=lambda event: event[0]) - 1


def insert_scan(events, moment, packages):
    index = bisect_left(events, moment, key=lambda event: event[0])
    previous = events[index - 1][1] if index else {}
    events.insert(index, (moment, packages))
    return previous


def scan_at(events, day, cutoff):
    index = index_at(events, (day, inf))
    while index >= 0:
        moment, packages = events[index]
        if moment[1] <= cutoff:
            return moment[0], packages
        index -= 1
    return None, {}


@lru_cache(maxsize=32768)
def contains(intervals, key):
    return key is not None and any(
        (lower is None or not key < lower) and (upper is None or key < upper)
        for lower, upper in intervals
    )


class PackageHistory:
    def __init__(self, scans, package):
        self.versions = []
        previous = None
        for moment, packages in scans:
            key = version_key(package[0], packages.get(package))
            if key != previous:
                self.versions.append((moment, key))
                previous = key


class ScanView:
    def __init__(self, events):
        self.events = events
        self.packages = events[-1][1] if events else {}
        self.histories = {}

    def history(self, package):
        history = self.histories.get(package)
        if history is None:
            history = self.histories[package] = PackageHistory(self.events, package)
        return history


@lru_cache(maxsize=4096)
def coverage_changes(history, intervals):
    moments = []
    covered = False
    for moment, key in history.versions:
        matches = contains(intervals, key)
        if matches != covered:
            moments.append(moment)
            covered = matches
    return moments


def opening_day(history, day, revisions, revision_index):
    """Walk backward across advisory revisions and their scan coverage."""
    moment = day, inf
    while True:
        revision_moment, _, intervals = revisions[revision_index]
        changes = coverage_changes(history, intervals)
        index = bisect_right(changes, moment) - 1
        if index % 2:
            return moment[0]
        if changes[index] > revision_moment:
            return changes[index][0]
        if revision_index == 0:
            return revision_moment[0]
        moment = revision_moment
        revision_index -= 1
