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
            return moment[0], packages, index
        index -= 1
    return None, {}, -1


@lru_cache(maxsize=32768)
def contains(intervals, key):
    return key is not None and any(
        (lower is None or not key < lower) and (upper is None or key < upper)
        for lower, upper in intervals
    )


def opening_day(scans, scan_index, revisions, revision_index, package, cutoff):
    """Walk back through the consecutive moments on which coverage held."""
    ecosystem = package[0]
    while True:
        scan_moment, packages = scans[scan_index]
        revision_moment, _, intervals = revisions[revision_index]
        if scan_moment > revision_moment:
            previous = scan_index - 1
            while previous >= 0 and scans[previous][0][1] > cutoff:
                previous -= 1
            if previous < 0 or not contains(intervals, version_key(ecosystem, scans[previous][1].get(package))):
                return scan_moment[0]
            scan_index = previous
        else:
            previous = revision_index - 1
            if previous < 0 or not contains(revisions[previous][2], version_key(ecosystem, packages.get(package))):
                return revision_moment[0]
            revision_index = previous
