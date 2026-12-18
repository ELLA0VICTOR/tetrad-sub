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
    RequestError, encode, object_fields, read_json, require, validate_operation, validate_reset,
    version_tuple,
)


FORMAT = "exposure-stage-1-journal-v1"
LOGGER = logging.getLogger(__name__)


def new_digest():
    return hashlib.sha256(FORMAT.encode("ascii") + b"\0")


def update_digest(digest, record):
    digest.update(record)
    digest.update(b"\0")


def apply_write(fleet, route, identifier, body, saved_upgrades=None):
    try:
        return fleet.write(route.operation, identifier, body, saved_upgrades)
    except RequestError as error:
        return error.response()


def check_plan(fleet, body, upgrades):
    require(len(upgrades) <= body["slots"], "Stored plan exceeds its slot count.")
    seen = set()
    for upgrade in upgrades:
        object_fields(upgrade, ("deployment_id", "package", "version"))
        deployment_id, package, version = (upgrade[key] for key in ("deployment_id", "package", "version"))
        deployment = fleet.deployments.get(deployment_id)
        require(deployment is not None and body["day"] % 7 in deployment["windows"], "Invalid plan deployment.")
        current = deployment["packages"].get(package)
        pair = deployment_id, package
        require(
            pair not in seen and current is not None and version in fleet.releases.get(package, ())
            and version_tuple(version) > version_tuple(current),
            "Invalid stored upgrade.",
        )
        seen.add(pair)


def replay_write(fleet, record, verify):
    role, caller_id, key, path, body, status, response_text = record
    caller = (role, caller_id)
    route, identifier = resolve("POST", path)
    if verify:
        require(route.writes and caller in fleet.tokens and role in route.roles, "Invalid journal caller.")
        require(isinstance(key, str) and 1 <= len(key) <= 200, "Invalid journal key.")
        require((caller, key) not in fleet.completed, "Repeated journal key.")
        fleet.check_resource(route.resource, identifier, caller)
        validate_operation(route.operation, body)

    saved_upgrades = None
    if route.operation == "plan" and status == 201:
        saved_upgrades = read_json(response_text)["plan"]["upgrades"]
        require(isinstance(saved_upgrades, list), "Invalid stored plan.")
        if verify:
            check_plan(fleet, body, saved_upgrades)
    actual_status, payload = apply_write(fleet, route, identifier, body, saved_upgrades)
    response = response_text.encode("ascii")
    if verify:
        require(actual_status == status and encode(payload) == response, "Inconsistent journal response.")
    fleet.completed[(caller, key)] = (path, encode(body), status, response)


def restore(records, verify=False):
    fleet = Fleet()
    for index, record in enumerate(records):
        if index == 0:
            if verify:
                validate_reset(record)
            fleet = Fleet(record)
        else:
            replay_write(fleet, record, verify)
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
        require(document["format"] == FORMAT, "Unrecognized state format.")
        require(isinstance(document["records"], list), "Invalid state journal.")
        checksum = document["checksum"]
        require(isinstance(checksum, str) and checksum.isascii(), "Invalid state checksum.")
        records = [encode(record) for record in document["records"]]
        digest = new_digest()
        for record in records:
            update_digest(digest, record)
        require(hmac.compare_digest(digest.hexdigest(), checksum), "Invalid state checksum.")
        fleet = restore(document["records"], verify=True)
    except (RequestError, TypeError, ValueError, AttributeError, KeyError, RecursionError) as error:
        raise RequestError(422, "validation_failed", "Expected an exported exposure state document.") from error
    return records, digest, fleet
