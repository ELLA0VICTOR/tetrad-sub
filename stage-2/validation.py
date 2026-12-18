import json
import re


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


def object_fields(value, required, optional=()):
    require(
        isinstance(value, dict)
        and set(required) <= value.keys() <= set(required) | set(optional),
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
COMPONENT = r"(?:0|[1-9][0-9]{0,8})"
VERSION = re.compile(rf"{COMPONENT}\.{COMPONENT}\.{COMPONENT}")


def matching(value, pattern):
    require(isinstance(value, str) and pattern.fullmatch(value), "Invalid name or version.")


def windows(value):
    array(value)
    require(1 <= len(value) <= 7, "Expected one to seven maintenance windows.")
    for day in value:
        integer(day, 0, 6)
    distinct(value)


def version_tuple(text):
    return tuple(map(int, text.split(".")))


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


def validate_operation(operation, body):
    if operation == "release":
        object_fields(body, ("day", "package", "version"))
        matching(body["package"], PACKAGE)
        matching(body["version"], VERSION)
    elif operation == "advisory":
        object_fields(body, ("day", "advisory_id", "package", "ranges", "severity", "likelihood"))
        matching(body["advisory_id"], ID)
        matching(body["package"], PACKAGE)
        integer(body["severity"], 0, 100)
        integer(body["likelihood"], 0, 1000)
        array(body["ranges"])
        require(1 <= len(body["ranges"]) <= 10, "Expected one to ten advisory ranges.")
        for interval in body["ranges"]:
            object_fields(interval, ("introduced", "fixed"))
            lower, upper = interval["introduced"], interval["fixed"]
            for bound in (lower, upper):
                if bound is not None:
                    matching(bound, VERSION)
            require(
                lower is None or upper is None or version_tuple(lower) < version_tuple(upper),
                "Introduced must precede fixed.",
            )
    elif operation == "exploit_flag":
        object_fields(body, ("day",))
    elif operation == "scan":
        object_fields(body, ("day", "packages"))
        array(body["packages"])
        for entry in body["packages"]:
            object_fields(entry, ("package", "version"))
            matching(entry["package"], PACKAGE)
            matching(entry["version"], VERSION)
        distinct([entry["package"] for entry in body["packages"]])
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
