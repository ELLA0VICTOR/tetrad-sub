import gzip
import hashlib
import hmac
import logging
import os
from pathlib import Path
import sqlite3
from threading import Condition, Lock, Thread

from fleet import Fleet
from routing import resolve
from validation import (
    ID, RequestError, encode, matching, object_fields, package_identity, read_json, require,
    validate_operation, validate_package, validate_reset, validate_version, version_key,
)


LEGACY_FORMAT = "exposure-stage-1-journal-v1"
STAGE_TWO_FORMAT = "exposure-stage-2-journal-v1"
STAGE_THREE_FORMAT = "exposure-stage-3-journal-v1"
FORMAT = "exposure-stage-4-journal-v1"
FORMATS = (LEGACY_FORMAT, STAGE_TWO_FORMAT, STAGE_THREE_FORMAT, FORMAT)
LOGGER = logging.getLogger(__name__)


class PlanResponse(bytes):
    """The original JSON bytes and, for a large plan, its gzip representation."""

    def __new__(cls, response):
        body = super().__new__(cls, response)
        body.gzip = gzip.compress(response, compresslevel=1, mtime=0)
        return body


def prepare_plan_response(response):
    return PlanResponse(response) if len(response) >= 65_536 else response


def new_digest(state_format=FORMAT):
    return hashlib.sha256(state_format.encode("ascii") + b"\0")


def update_digest(digest, record):
    digest.update(record)
    digest.update(b"\0")


def apply_write(fleet, route, identifier, body, caller, saved_upgrades=None):
    try:
        return fleet.write(route.operation, identifier, body, caller, saved_upgrades)
    except RequestError as error:
        return error.response()


def check_plan(fleet, body, upgrades, legacy):
    fields = ("deployment_id", "package", "version")
    if not legacy:
        fields += ("ecosystem",)
    day = body["day"]
    seen = set()
    slots = set()
    for upgrade in upgrades:
        object_fields(upgrade, fields)
        ecosystem = validate_package(upgrade)
        package = package_identity(upgrade)
        version = upgrade["version"]
        key = validate_version(ecosystem, version)
        deployment_id = upgrade["deployment_id"]
        matching(deployment_id, ID)
        deployment = fleet.deployments.get(deployment_id)
        require(
            deployment is not None and day % 7 in deployment["windows"]
            and not fleet.is_frozen(deployment_id, day),
            "Invalid plan deployment.",
        )
        current = deployment["packages"].get(package)
        pair = deployment_id, package
        require(
            pair not in seen and current is not None and fleet.releases.get(package, {}).get(key) == version
            and (*package, version) not in fleet.yanked and version_key(ecosystem, current) < key,
            "Invalid stored upgrade.",
        )
        seen.add(pair)
        slots.add((*package, version, deployment_id) if ecosystem == "plain" else (*package, version))
    require(len(slots) <= body["slots"], "Stored plan exceeds its slot count.")


def legacy_view(value):
    """Project reconstructed response records onto the stage 1 schema."""
    if isinstance(value, dict):
        return {key: legacy_view(item) for key, item in value.items() if key != "ecosystem"}
    if isinstance(value, list):
        return [legacy_view(item) for item in value]
    return value


def replay_write(fleet, record, verify, source_format):
    legacy = source_format == LEGACY_FORMAT
    role, caller_id, key, path, body, status, response_text = record[:7]
    caller = (role, caller_id)
    route, identifier = resolve("POST", path)
    if verify:
        require(route.writes and caller in fleet.tokens and role in route.roles, "Invalid journal caller.")
        require(isinstance(key, str) and 1 <= len(key) <= 200, "Invalid journal key.")
        require((caller, key) not in fleet.completed, "Repeated journal key.")
        require(not legacy or route.operation not in ("yank", "freeze"), "Invalid stage 1 operation.")
        stage_four = source_format == FORMAT
        require(stage_four or route.operation not in ("acceptance", "amendment", "withdrawal"),
                "Invalid earlier stage operation.")
        fleet.check_resource(route.resource, identifier, caller)
        advisory = fleet.advisories.get(identifier)
        validate_operation(route.operation, body, legacy=legacy, dependencies=source_format in FORMATS[2:],
                           stage_four=stage_four, advisory_ecosystem=advisory and advisory["ecosystem"])

    saved_upgrades = None
    if route.operation == "plan" and status == 201:
        saved_upgrades = read_json(response_text)["plan"]["upgrades"]
        require(isinstance(saved_upgrades, list), "Invalid stored plan.")
        if verify:
            check_plan(fleet, body, saved_upgrades, legacy)
        if legacy:
            saved_upgrades = [{**upgrade, "ecosystem": "plain"} for upgrade in saved_upgrades]
    actual_status, payload = apply_write(fleet, route, identifier, body, caller, saved_upgrades)
    response = response_text.encode("ascii")
    if verify:
        if source_format in FORMATS[:2] and route.operation == "release" and actual_status == 201:
            payload["release"].pop("requires")
        if source_format != FORMAT and "advisory" in payload:
            payload = {"advisory": {key: value for key, value in payload["advisory"].items()
                                    if key not in ("amended_day", "withdrawn_day")}}
        if legacy:
            payload = legacy_view(payload)
        require(actual_status == status and encode(payload) == response, "Inconsistent journal response.")
    if source_format == FORMAT and route.operation == "plan" and status == 201:
        response = prepare_plan_response(response)
    fleet.completed[(caller, key)] = (path, encode(body), status, response, 0)


def restore(records, verify=False):
    fleet = Fleet()
    latest_format = 0
    for index, record in enumerate(records):
        if index == 0:
            if verify:
                validate_reset(record)
            fleet = Fleet(record)
            fleet.replaying = True
        else:
            if verify:
                require(
                    isinstance(record, list)
                    and (len(record) == 7 or (len(record) == 8 and record[7] in FORMATS[:-1])),
                    "Invalid journal record.",
                )
            source_format = record[7] if len(record) == 8 else FORMAT
            if verify:
                format_index = FORMATS.index(source_format)
                require(format_index >= latest_format, "Invalid journal format order.")
                latest_format = format_index
            replay_write(fleet, record, verify, source_format)
            if source_format in FORMATS[:2]:
                fleet.history_floor = fleet.day
            if source_format != FORMAT:
                fleet.upgrade_floor = fleet.day
    fleet.replaying = False
    return fleet


class Journal:
    def __init__(self, state_path):
        Path(state_path).parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(state_path, check_same_thread=False)
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=FULL")
        self.connection.execute("CREATE TABLE IF NOT EXISTS journal (seq INTEGER PRIMARY KEY, record BLOB NOT NULL)")
        self.records = [record for record, in self.connection.execute("SELECT record FROM journal ORDER BY seq")]
        self.digest = new_digest()
        for record in self.records:
            update_digest(self.digest, record)
        self.fleet = restore((read_json(record) for record in self.records))
        self.pending = []
        self.enqueued = self.persisted = 0
        commit_lock = Lock()
        self.ready = Condition(commit_lock)
        self.durable = Condition(commit_lock)
        Thread(target=self.flush, name="journal-writer", daemon=True).start()

    def append(self, record):
        encoded = encode(record)
        self.records.append(encoded)
        update_digest(self.digest, encoded)
        with self.ready:
            self.enqueued += 1
            self.pending.append(encoded)
            self.ready.notify()
            return self.enqueued

    def flush(self):
        while True:
            with self.ready:
                self.ready.wait_for(lambda: self.pending)
                batch, self.pending = self.pending, []
                through = self.enqueued
            try:
                with self.connection:
                    self.insert(batch)
            except Exception:
                # Clients may be waiting on results that depend on the in-memory state.
                # Restart from the durable prefix before serving any more requests.
                LOGGER.exception("Could not commit the exposure journal")
                os._exit(1)
            with self.durable:
                self.persisted = through
                self.durable.notify_all()

    def wait_until_durable(self, through):
        if through <= self.persisted:
            return
        with self.durable:
            self.durable.wait_for(lambda: self.persisted >= through)

    def insert(self, records):
        self.connection.executemany("INSERT INTO journal (record) VALUES (?)", ((record,) for record in records))

    def replace(self, records, digest, fleet):
        # The caller holds the state lock, so no new batch can be enqueued while we
        # drain outstanding writes and atomically replace the journal.
        self.wait_until_durable(self.enqueued)
        with self.connection:
            self.connection.execute("DELETE FROM journal")
            self.insert(records)
        self.records, self.digest, self.fleet = records, digest, fleet

    def reset(self, body):
        validate_reset(body)
        record = encode(body)
        digest = new_digest()
        update_digest(digest, record)
        self.replace([record], digest, Fleet(body))

    def capture(self):
        return self.records.copy(), self.digest.hexdigest()


def export_document(records, checksum):
    return (
        b'{"format":"' + FORMAT.encode("ascii") + b'","records":['
        + b",".join(records) + b'],"checksum":"' + checksum.encode("ascii") + b'"}'
    )


def import_document(raw):
    try:
        document = read_json(raw)
        object_fields(document, ("format", "records", "checksum"))
        state_format = document["format"]
        require(state_format in FORMATS, "Unrecognized state format.")
        require(isinstance(document["records"], list), "Invalid state journal.")
        checksum = document["checksum"]
        require(isinstance(checksum, str) and checksum.isascii(), "Invalid state checksum.")
        decoded = document["records"]
        records = [encode(record) for record in decoded]
        digest = new_digest(state_format)
        for record in records:
            update_digest(digest, record)
        require(hmac.compare_digest(digest.hexdigest(), checksum), "Invalid state checksum.")
        if state_format != FORMAT:
            earlier_formats = FORMATS[:FORMATS.index(state_format)]

            def old_record(record):
                return isinstance(record, list) and (
                    len(record) == 7 or
                    (len(record) == 8 and record[7] in earlier_formats)
                )

            require(
                all(old_record(record) for record in decoded[1:]),
                "Invalid earlier stage journal record.",
            )
            decoded = decoded[:1] + [
                [*record, state_format] if len(record) == 7 else record for record in decoded[1:]
            ]
            records = [encode(record) for record in decoded]
            digest = new_digest()
            for record in records:
                update_digest(digest, record)
        fleet = restore(decoded, verify=True)
    except (RequestError, TypeError, ValueError, AttributeError, KeyError, RecursionError) as error:
        raise RequestError(422, "validation_failed", "Expected an exported exposure state document.") from error
    return records, digest, fleet
