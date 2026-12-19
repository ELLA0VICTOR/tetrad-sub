import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from validation import RequestError


@dataclass(frozen=True)
class Route:
    operation: str
    roles: tuple[str, ...]
    resource: str | None = None
    writes: bool = False


READERS = ("ops", "team")
STATIC_ROUTES = {
    ("POST", "/releases"): Route("release", ("feed",), writes=True),
    ("POST", "/yanks"): Route("yank", ("feed",), writes=True),
    ("POST", "/freezes"): Route("freeze", READERS, writes=True),
    ("POST", "/acceptances"): Route("acceptance", READERS, writes=True),
    ("POST", "/advisories"): Route("advisory", ("feed",), writes=True),
    ("POST", "/tokens"): Route("token", ("ops",), writes=True),
    ("POST", "/plans"): Route("plan", ("ops",), writes=True),
    ("GET", "/exposures"): Route("exposures", READERS),
    ("GET", "/summary"): Route("summary", ("ops",)),
}
DYNAMIC_ROUTES = (
    ("POST", re.compile(r"/advisories/([^/]+)/exploited"), Route("exploit_flag", ("feed",), "advisory", True)),
    ("POST", re.compile(r"/advisories/([^/]+)/amendments"), Route("amendment", ("feed",), "advisory", True)),
    ("POST", re.compile(r"/advisories/([^/]+)/withdrawal"), Route("withdrawal", ("feed",), "advisory", True)),
    ("GET", re.compile(r"/advisories/([^/]+)"), Route("get_advisory", ("ops",), "advisory")),
    ("POST", re.compile(r"/deployments/([^/]+)/scans"), Route("scan", ("scanner",), "deployment", True)),
    ("POST", re.compile(r"/deployments/([^/]+)/changes"), Route("change", ("ops",), "deployment", True)),
    ("GET", re.compile(r"/deployments/([^/]+)"), Route("get_deployment", READERS, "deployment")),
)


def resolve(method, path):
    route = STATIC_ROUTES.get((method, path))
    if route is not None:
        return route, None
    for verb, pattern, candidate in DYNAMIC_ROUTES:
        if verb == method and (match := pattern.fullmatch(path)):
            return candidate, match[1]
    raise RequestError(404, "not_found", "Endpoint not found.")


def split_target(target):
    try:
        parts = urlsplit(target)
        return unquote(parts.path), parts.query
    except ValueError as error:
        raise RequestError(404, "not_found", "Endpoint not found.") from error
