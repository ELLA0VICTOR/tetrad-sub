from heapq import heappop, heappush


def adjust(totals, advisory_id, count, criticality):
    old_count, old_criticality = totals.get(advisory_id, (0, 0))
    if old_count + count:
        totals[advisory_id] = old_count + count, old_criticality + criticality
    else:
        totals.pop(advisory_id, None)


class ExposureTotals:
    def __init__(self):
        self.open = {}
        self.overdue = {}
        self.by_deadline = {}
        self.deadlines = []

    def update(self, exposure, day, count, criticality):
        advisory_id, deadline = exposure["advisory_id"], exposure["fix_by"]
        adjust(self.open, advisory_id, count, criticality)
        if deadline < day:
            adjust(self.overdue, advisory_id, count, criticality)
        else:
            if deadline not in self.by_deadline:
                self.by_deadline[deadline] = {}
                heappush(self.deadlines, deadline)
            adjust(self.by_deadline[deadline], advisory_id, count, criticality)

    def advance(self, day):
        while self.deadlines and self.deadlines[0] < day:
            deadline = heappop(self.deadlines)
            for advisory_id, (count, criticality) in self.by_deadline.pop(deadline).items():
                adjust(self.overdue, advisory_id, count, criticality)

    def summary(self, day, advisories):
        risk = count = overdue = exploited_open = 0
        for advisory_id, (open_count, open_criticality) in self.open.items():
            advisory = advisories[advisory_id]
            late_count, late_criticality = self.overdue.get(advisory_id, (0, 0))
            exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
            count += open_count
            overdue += late_count
            exploited_open += open_count if exploited else 0
            risk += (open_criticality + 4 * late_criticality) * advisory["severity"] * (10 if exploited else 1)
        return {"day": day, "open_exposures": count, "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}

    def history(self, start, stop, advisories):
        """Summaries before the next write, at each point the overdue totals change."""
        summary = self.summary(start, advisories)
        yield summary
        for deadline in sorted(day for day in self.by_deadline if day + 1 < stop):
            if not self.by_deadline[deadline]:
                continue
            summary = {**summary, "day": deadline + 1}
            for advisory_id, (count, criticality) in self.by_deadline[deadline].items():
                advisory = advisories[advisory_id]
                multiplier = 10 if advisory["exploited_day"] is not None else 1
                summary["overdue"] += count
                summary["risk"] += 4 * criticality * advisory["severity"] * multiplier
            yield summary
