import json
import re
from functools import lru_cache

from versions import ECOSYSTEMS, parse


version_key = lru_cache(maxsize=8192)(parse)


class RequestError(Exception):
    def __init__(self, status, code, message):
        self.status = status
        self.code = code
        self.message = message
        super().__init__(message)

    def response(self):
        return self.status, {"error": {"code": self.code, "message": self.message}}


def require(condition, message):
    if not condition:
        raise RequestError(422, "validation_failed", message)


@lru_cache(maxsize=64)
def field_sets(required, optional):
    needed = frozenset(required)
    return needed, needed.union(optional)


def object_fields(value, required, optional=()):
    needed, allowed = field_sets(required, optional)
    require(
        isinstance(value, dict)
        and needed <= value.keys() <= allowed,
        "Object fields do not match the endpoint schema.",
    )


def integer(value, low, high=None):
    require(
        type(value) is int and value >= low and (high is None or value <= high),
        "Expected an integer in the allowed range.",
    )


def nonempty_string(value):
    require(isinstance(value, str) and bool(value), "Expected a non-empty string.")


def array(value):
    require(isinstance(value, list), "Expected a list.")


def distinct(values):
    require(len(values) == len(set(values)), "Entries must be unique.")


ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


def matching(value, pattern):
    require(isinstance(value, str) and pattern.fullmatch(value), "Invalid name or version.")


def windows(value):
    array(value)
    require(1 <= len(value) <= 7, "Expected one to seven maintenance windows.")
    for day in value:
        integer(day, 0, 6)
    distinct(value)


def package_identity(record):
    return record.get("ecosystem", "plain"), record["package"]


def validate_ecosystem(ecosystem):
    require(ecosystem in ECOSYSTEMS, "Unknown ecosystem.")


def validate_package(record):
    ecosystem, package = package_identity(record)
    validate_ecosystem(ecosystem)
    matching(package, PACKAGE)
    return ecosystem


def validate_version(ecosystem, text):
    require(isinstance(text, str) and len(text) <= 64, "Invalid version for the ecosystem.")
    key = version_key(ecosystem, text)
    require(key is not None, "Invalid version for the ecosystem.")
    return key


def validate_reset(body):
    object_fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    tokens = [body[name] for name in ("feed_token", "scanner_token", "ops_token")]
    for token in tokens:
        nonempty_string(token)
    array(body["teams"])
    team_ids = []
    for team in body["teams"]:
        object_fields(team, ("team_id", "token"))
        matching(team["team_id"], ID)
        nonempty_string(team["token"])
        team_ids.append(team["team_id"])
        tokens.append(team["token"])
    distinct(team_ids)
    distinct(tokens)
    teams = set(team_ids)

    array(body["deployments"])
    deployment_ids = []
    for deployment in body["deployments"]:
        object_fields(deployment, ("deployment_id", "team_id", "criticality", "windows"))
        matching(deployment["deployment_id"], ID)
        matching(deployment["team_id"], ID)
        integer(deployment["criticality"], 1, 5)
        windows(deployment["windows"])
        require(deployment["team_id"] in teams, "A deployment must belong to a listed team.")
        deployment_ids.append(deployment["deployment_id"])
    distinct(deployment_ids)


def validate_range(ecosystem, interval):
    object_fields(interval, ("introduced", "fixed"))
    lower, upper = interval["introduced"], interval["fixed"]
    lower_key = validate_version(ecosystem, lower) if lower is not None else None
    upper_key = validate_version(ecosystem, upper) if upper is not None else None
    require(lower_key is None or upper_key is None or lower_key < upper_key, "Introduced must precede fixed.")


def validate_requirements(ecosystem, package, requirements):
    array(requirements)
    require(len(requirements) <= 10, "Expected at most ten requirements.")
    names = {package}
    for requirement in requirements:
        object_fields(requirement, ("package", "range"))
        name = requirement["package"]
        matching(name, PACKAGE)
        require(name not in names, "Required packages must be distinct and different from the release package.")
        names.add(name)
        validate_range(ecosystem, requirement["range"])


def validate_ranges(ecosystem, ranges):
    array(ranges)
    require(1 <= len(ranges) <= 10, "Expected one to ten advisory ranges.")
    for interval in ranges:
        validate_range(ecosystem, interval)


def validate_operation(operation, body, *, legacy=False, dependencies=True, stage_four=True,
                       advisory_ecosystem=None):
    ecosystem_field = () if legacy else ("ecosystem",)
    if operation in ("release", "yank"):
        release_requirements = ("requires",) if operation == "release" and dependencies and not legacy else ()
        object_fields(body, ("day", "package", "version"), ecosystem_field + release_requirements)
        ecosystem = validate_package(body)
        validate_version(ecosystem, body["version"])
        if "requires" in body:
            validate_requirements(ecosystem, body["package"], body["requires"])
    elif operation == "advisory":
        object_fields(body, ("day", "advisory_id", "package", "ranges", "severity", "likelihood"), ecosystem_field)
        matching(body["advisory_id"], ID)
        ecosystem = validate_package(body)
        integer(body["severity"], 0, 100)
        integer(body["likelihood"], 0, 1000)
        validate_ranges(ecosystem, body["ranges"])
    elif operation == "exploit_flag":
        object_fields(body, ("day",), ("since",) if stage_four else ())
        integer(body["day"], 0)
        if "since" in body:
            integer(body["since"], 0, body["day"])
    elif operation == "amendment":
        object_fields(body, ("day",), ("ranges", "severity"))
        require(len(body) > 1, "Provide ranges or severity.")
        if "ranges" in body:
            validate_ranges(advisory_ecosystem, body["ranges"])
        if "severity" in body:
            integer(body["severity"], 0, 100)
    elif operation == "withdrawal":
        object_fields(body, ("day",))
    elif operation == "acceptance":
        object_fields(body, ("day", "deployment_id", "advisory_id", "until"))
        matching(body["deployment_id"], ID)
        matching(body["advisory_id"], ID)
        integer(body["day"], 0)
        integer(body["until"], body["day"])
    elif operation == "scan":
        object_fields(body, ("day", "packages"))
        array(body["packages"])
        for entry in body["packages"]:
            object_fields(entry, ("package", "version"), ecosystem_field)
            validate_version(validate_package(entry), entry["version"])
        distinct([package_identity(entry) for entry in body["packages"]])
    elif operation == "change":
        object_fields(body, ("day",), ("criticality", "windows"))
        require(len(body) > 1, "Provide criticality or maintenance windows.")
        if "criticality" in body:
            integer(body["criticality"], 1, 5)
        if "windows" in body:
            windows(body["windows"])
    elif operation == "token":
        object_fields(body, ("day", "token"), ("role", "team_id"))
        require(len(body) == 3, "Provide either a role or a team_id.")
        nonempty_string(body["token"])
        if "role" in body:
            require(body["role"] in ("feed", "scanner"), "Invalid token role.")
        else:
            matching(body["team_id"], ID)
    elif operation == "plan":
        object_fields(body, ("day", "slots"))
        integer(body["slots"], 0, 1000)
    elif operation == "freeze":
        object_fields(body, ("day", "deployment_id", "from", "until"))
        matching(body["deployment_id"], ID)
        integer(body["day"], 0)
        integer(body["from"], body["day"])
        integer(body["until"], body["from"])
    else:
        raise ValueError(f"Unknown operation: {operation}")
    integer(body["day"], 0)


def unique_fields(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "JSON object fields must be unique.")
    return result


def invalid_constant(value):
    raise RequestError(422, "validation_failed", f"Invalid JSON constant: {value}.")


def read_json(raw):
    try:
        return json.loads(raw, object_pairs_hook=unique_fields, parse_constant=invalid_constant)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise RequestError(422, "validation_failed", "Invalid JSON body.") from error


def encode(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
