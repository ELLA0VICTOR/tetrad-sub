from collections import deque
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import contextmanager
import gc
import logging
from multiprocessing import get_context
import os
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from journal import (
    Journal, PlanResponse, apply_write, export_document, import_document, prepare_plan_response,
)
from routing import resolve, split_target
from validation import RequestError, encode, read_json, require, validate_operation


LOGGER = logging.getLogger(__name__)
DASHBOARD = Path(__file__).with_name("dashboard.html").read_bytes()
OPS = ("ops", "")


class PlanFlight:
    def __init__(self, fleet, key, body_identity):
        self.fleet = fleet
        self.key = key
        self.body_identity = body_identity
        self.ready = threading.Event()
        self.result = None


class StateLock:
    """Hand the lock to queued HTTP requests, favoring short write sections."""

    WRITE_BURST = 8

    def __init__(self):
        self.guard = threading.Lock()
        self.owner = None
        self.owner_priority = False
        self.write_streak = 0
        self.queued = deque()
        self.urgent = deque()

    def acquire(self, *, priority=False):
        thread = threading.get_ident()
        with self.guard:
            if self.owner is None:
                self.owner = thread
                self.owner_priority = priority
                return
            turn = threading.Event()
            (self.urgent if priority else self.queued).append((thread, priority, turn))
        turn.wait()

    def release(self):
        with self.guard:
            if not self._is_owned():
                raise RuntimeError("Cannot release the state lock from another thread")
            prefer_write = self.urgent and (not self.queued or self.write_streak < self.WRITE_BURST)
            queue = self.urgent if prefer_write else self.queued
            if queue:
                self.owner, self.owner_priority, turn = queue.popleft()
                self.write_streak = self.write_streak + 1 if self.owner_priority else 0
                turn.set()
            else:
                self.owner = None
                self.write_streak = 0

    def _is_owned(self):
        # Used by Condition for wait and notification ownership checks.
        return self.owner == threading.get_ident()

    def _release_save(self):
        priority = self.owner_priority
        self.release()
        return priority

    def _acquire_restore(self, priority):
        self.acquire(priority=priority)

    def __enter__(self):
        self.acquire()

    def __exit__(self, *_):
        self.release()

    @contextmanager
    def priority(self):
        self.acquire(priority=True)
        try:
            yield
        finally:
            self.release()


class Service:
    def __init__(self, state_path, planner=None):
        self.journal = Journal(state_path)
        self.planner = planner
        self.lock = StateLock()
        self.mutations_ready = threading.Condition(self.lock)
        self.plan_flight = None
        self.planning_day = None

    def handle(self, method, target, raw, authorization, keys):
        try:
            return self.dispatch(method, target, raw, authorization, keys)
        except RequestError as error:
            status, payload = error.response()
            return status, encode(payload)

    def dispatch(self, method, target, raw, authorization, keys):
        path, query = split_target(target)
        if method == "GET" and path == "/health":
            return 200, b'{"status":"ok"}'
        if method == "GET" and path == "/dashboard":
            return 200, DASHBOARD
        if method == "GET" and path == "/_test/export":
            with self.lock:
                snapshot = self.journal.capture()
                through = self.journal.enqueued
            self.journal.wait_until_durable(through)
            return 200, export_document(*snapshot)
        if method == "POST" and path == "/_test/import":
            replacement = import_document(raw)
            with self.mutations_ready:
                self.mutations_ready.wait_for(lambda: self.plan_flight is None)
                self.journal.replace(*replacement)
            return 204, b""
        if method == "POST" and path == "/_test/reset":
            body = read_json(raw)
            with self.mutations_ready:
                self.mutations_ready.wait_for(lambda: self.plan_flight is None)
                self.journal.reset(body)
            return 204, b""

        request = method, path, query, raw, authorization, keys
        is_plan = method == "POST" and path == "/plans"
        while True:
            result = self.plan_replay(raw, authorization, keys) if is_plan else None
            if result is None:
                result = self.locked_outcome(request, is_plan)
            if not isinstance(result, PlanFlight):
                break
            # Same-key callers wait on this result without lining up for the
            # mutation lock. If planning failed before recording a response,
            # the next caller can try the write again through the normal path.
            result.ready.wait()
            if result.result is not None:
                result = result.result
                break
        status, payload, through = result
        # Reads and validation errors can also depend on earlier writes, for example
        # authentication against a token that just rotated. Wait for that prefix too.
        self.journal.wait_until_durable(through)
        return status, payload if isinstance(payload, bytes) else encode(payload)

    def plan_replay(self, raw, authorization, keys):
        if len(keys) != 1 or not 1 <= len(keys[0]) <= 200:
            return None
        fleet = self.journal.fleet
        scheme, separator, token = authorization.partition(" ")
        if not separator or scheme.lower() != "bearer" or fleet.callers.get(token) != OPS:
            return None
        key = keys[0]
        flight = self.plan_flight
        stored = fleet.completed.get((OPS, key))
        if stored is not None:
            path, body_identity, status, response, through = stored
            if path != "/plans":
                return None
            replay = status, response, through
        elif flight is not None and flight.fleet is fleet and flight.key == key:
            body_identity = flight.body_identity
            replay = flight
        else:
            return None
        if raw != body_identity:
            try:
                body = read_json(raw)
                validate_operation("plan", body)
            except RequestError:
                return None
            if encode(body) != body_identity:
                return None
        return replay

    def locked_outcome(self, request, is_plan):
        method, path, _, raw, authorization, keys = request
        access = self.lock.priority() if method == "POST" else self.lock
        with access:
            while method == "POST" and self.plan_flight is not None:
                if is_plan:
                    replay = self.plan_replay(raw, authorization, keys)
                    if replay is not None:
                        return replay
                if (path.startswith("/deployments/") and path.endswith("/scans")
                        and self.scan_commutes_with_plan(path)):
                    result = self.fleet_outcome(request, scan_through_day=self.planning_day)
                    if result is not None:
                        return result
                self.mutations_ready.wait()
            return self.fleet_outcome(request)

    def scan_commutes_with_plan(self, path):
        day = self.planning_day
        if day is None:
            return False
        identifier = path.removeprefix("/deployments/").removesuffix("/scans")
        fleet = self.journal.fleet
        deployment = fleet.deployments.get(identifier)
        return deployment is not None and (
            day % 7 not in deployment["windows"] or fleet.is_frozen(identifier, day)
        )

    def fleet_outcome(self, request, scan_through_day=None):
        try:
            answer = self.fleet_request(*request, scan_through_day=scan_through_day)
        except RequestError as error:
            answer = error.response()
        if answer is None:
            return None
        return *answer, self.journal.enqueued

    def fleet_request(self, method, path, query, raw, authorization, keys, *, scan_through_day=None):
        fleet = self.journal.fleet
        caller = fleet.authenticate(authorization)
        route, identifier = resolve(method, path)
        if caller[0] not in route.roles:
            raise RequestError(403, "forbidden", "This caller cannot use the endpoint.")
        fleet.check_resource(route.resource, identifier, caller)
        if not route.writes:
            return 200, fleet.read(route.operation, identifier, query, caller)

        body = read_json(raw)
        advisory = fleet.advisories.get(identifier)
        validate_operation(route.operation, body, advisory_ecosystem=advisory and advisory["ecosystem"])
        require(len(keys) == 1 and 1 <= len(keys[0]) <= 200, "A valid Idempotency-Key is required.")
        key = keys[0]
        body_identity = encode(body)
        completed = fleet.completed.get((caller, key))
        if completed is not None:
            old_path, old_body, status, response, _ = completed
            if (path, body_identity) != (old_path, old_body):
                raise RequestError(409, "idempotency_key_reuse", "This key belongs to a different request.")
            return status, response
        if scan_through_day is not None and body["day"] > scan_through_day:
            return None

        if (route.operation == "plan" and body["slots"]
                and body["day"] >= fleet.day and body["day"] not in fleet.plans):
            # Reads and scans of ineligible deployments may proceed. A scan
            # cannot advance the day or affect any input to the running plan.
            flight = self.plan_flight = PlanFlight(fleet, key, body_identity)
            if body["day"] == fleet.day:
                self.planning_day = fleet.day
            try:
                self.lock.release()
                try:
                    upgrades = fleet.choose_upgrades(body["day"], body["slots"], self.planner)
                finally:
                    self.lock.acquire(priority=True)
                status, response = self.complete_write(fleet, route, identifier, body, caller,
                                                       key, path, body_identity, upgrades)
                flight.result = status, response, self.journal.enqueued
                return status, response
            finally:
                self.plan_flight = None
                self.planning_day = None
                flight.ready.set()
                self.mutations_ready.notify_all()
        return self.complete_write(fleet, route, identifier, body, caller, key, path, body_identity)

    def complete_write(self, fleet, route, identifier, body, caller, key, path, body_identity, upgrades=None):
        status, payload = apply_write(fleet, route, identifier, body, caller, upgrades)
        response = encode(payload)
        if route.operation == "plan" and status == 201:
            response = prepare_plan_response(response)
        through = self.journal.append([*caller, key, path, body, status, response.decode("ascii")])
        fleet.completed[(caller, key)] = (path, body_identity, status, response, through)
        return status, response


class Server(ThreadingHTTPServer):
    request_queue_size = 128

    def __init__(self, address, service):
        self.service = service
        super().__init__(address, Handler)
        self.connections = ThreadPoolExecutor(max_workers=50, thread_name_prefix="http")

    def process_request(self, request, client_address):
        self.connections.submit(self.process_request_thread, request, client_address)

    def server_close(self):
        super().server_close()
        if hasattr(self, "connections"):
            self.connections.shutdown()

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(15)
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return connection, address


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def parse_request(self):
        valid = super().parse_request()
        # Return the worker to the pool after one request, including clients
        # that would otherwise keep an idle connection open.
        self.close_connection = True
        return valid

    def read_chunks(self):
        chunks = []
        while True:
            line = self.rfile.readline(8192)
            size_text = line.split(b";", 1)[0].strip()
            if not line.endswith(b"\r\n") or not size_text or any(
                digit not in b"0123456789abcdefABCDEF" for digit in size_text
            ):
                raise ValueError("Invalid HTTP chunk size")
            size = int(size_text, 16)
            if size == 0:
                while True:
                    trailer = self.rfile.readline(8192)
                    if trailer == b"\r\n":
                        return b"".join(chunks)
                    if not trailer.endswith(b"\r\n"):
                        raise ValueError("Invalid HTTP chunk trailer")
            chunk = self.rfile.read(size)
            if len(chunk) != size or self.rfile.read(2) != b"\r\n":
                raise ValueError("Incomplete HTTP chunk")
            chunks.append(chunk)

    def request_body(self):
        lengths = self.headers.get_all("Content-Length", [])
        coding = self.headers.get("Transfer-Encoding")
        if coding is not None:
            if coding.lower() != "chunked" or lengths:
                raise ValueError("Invalid HTTP body framing")
            return self.read_chunks()
        if not lengths:
            return b""
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal():
            raise ValueError("Invalid HTTP content length")
        size = int(lengths[0])
        raw = self.rfile.read(size)
        if len(raw) != size:
            raise ValueError("Incomplete HTTP body")
        return raw

    def accepts_gzip(self):
        # Explicit gzip preferences take precedence over a wildcard preference.
        accepted = {}
        for header in self.headers.get_all("Accept-Encoding", ()):
            for item in header.split(","):
                coding, _, quality = item.strip().lower().partition(";")
                if coding.strip() not in ("gzip", "*"):
                    continue
                if quality:
                    name, _, value = quality.strip().partition("=")
                    try:
                        weight = float(value) if name == "q" else 0
                    except ValueError:
                        weight = 0
                else:
                    weight = 1
                accepted[coding.strip()] = 0 < weight <= 1
        return accepted.get("gzip", accepted.get("*", False))

    def serve(self):
        try:
            raw = self.request_body()
        except (ValueError, OverflowError, TimeoutError):
            self.close_connection = True
            raw = b""
        authorization = self.headers.get_all("Authorization", [])
        try:
            status, payload = self.server.service.handle(
                self.command,
                self.path,
                raw,
                authorization[0] if len(authorization) == 1 else "",
                self.headers.get_all("Idempotency-Key", []),
            )
        except Exception:
            LOGGER.exception("Unexpected request failure")
            status, payload = 500, b'{"error":{"code":"internal_error","message":"Internal server error."}}'
        try:
            self.send_response(status)
            if status != 204:
                if payload is DASHBOARD:
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                else:
                    self.send_header("Content-Type", "application/json")
                if isinstance(payload, PlanResponse):
                    self.send_header("Vary", "Accept-Encoding")
                    if self.accepts_gzip():
                        self.send_header("Content-Encoding", "gzip")
                        payload = payload.gzip
                self.send_header("Content-Length", str(len(payload)))
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            if payload:
                self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = serve

    def log_request(self, code="-", size="-"):
        # Application exceptions are logged separately without credentials or bodies.
        pass


if __name__ == "__main__":
    sys.set_int_max_str_digits(0)
    sys.setswitchinterval(0.001)
    # Exposure pages allocate many short-lived containers around retained history.
    gc.set_threshold(7_000, 10, 10)
    state_path = os.environ.get("EXPOSURE_STATE_PATH", "/data/exposure.sqlite3")
    port = int(os.environ.get("PORT", "8080"))
    # Give the planner its own interpreter so CPU-heavy plans and HTTP reads
    # can use separate cores. Spawn before opening the listening socket.
    with ProcessPoolExecutor(max_workers=1, mp_context=get_context("spawn"),
                             initializer=sys.set_int_max_str_digits, initargs=(0,)) as planner:
        planner.submit(os.getpid).result()
        with Server(("", port), Service(state_path, planner)) as server:
            server.serve_forever()
