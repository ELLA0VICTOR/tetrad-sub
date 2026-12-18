from concurrent.futures import ProcessPoolExecutor
from contextlib import nullcontext
import logging
from multiprocessing import get_context
import os
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from journal import Journal, apply_write, export_document, import_document
from routing import resolve, split_target
from validation import RequestError, encode, read_json, require, validate_operation


LOGGER = logging.getLogger(__name__)
DASHBOARD = Path(__file__).with_name("dashboard.html").read_bytes()


class Service:
    def __init__(self, state_path, planner=None):
        self.journal = Journal(state_path)
        self.planner = planner
        self.lock = threading.Lock()
        self.write_lock = threading.Lock()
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
            with self.write_lock, self.lock:
                self.journal.replace(*replacement)
            return 204, b""
        if method == "POST" and path == "/_test/reset":
            body = read_json(raw)
            with self.write_lock, self.lock:
                self.journal.reset(body)
            return 204, b""

        request = method, path, query, raw, authorization, keys
        result = None
        if method == "POST" and path.startswith("/deployments/") and path.endswith("/scans"):
            with self.lock:
                if self.scan_commutes_with_plan(path):
                    result = self.fleet_outcome(request, scan_through_day=self.planning_day)
        if result is None:
            write_guard = self.write_lock if method == "POST" else nullcontext()
            with write_guard, self.lock:
                result = self.fleet_outcome(request)
        status, payload, through = result
        # Reads and validation errors can also depend on earlier writes, for example
        # authentication against a token that just rotated. Wait for that prefix too.
        self.journal.wait_until_durable(through)
        return status, payload if isinstance(payload, bytes) else encode(payload)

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
        validate_operation(route.operation, body)
        require(len(keys) == 1 and 1 <= len(keys[0]) <= 200, "A valid Idempotency-Key is required.")
        key = keys[0]
        body_identity = encode(body)
        completed = fleet.completed.get((caller, key))
        if completed is not None:
            old_path, old_body, status, response = completed
            if (path, body_identity) != (old_path, old_body):
                raise RequestError(409, "idempotency_key_reuse", "This key belongs to a different request.")
            return status, response
        if scan_through_day is not None and body["day"] > scan_through_day:
            return None

        upgrades = None
        if (route.operation == "plan" and body["slots"]
                and body["day"] >= fleet.day and body["day"] not in fleet.plans):
            # Reads and scans of ineligible deployments may proceed. A scan
            # cannot advance the day or affect any input to the running plan.
            if body["day"] == fleet.day:
                self.planning_day = fleet.day
            self.lock.release()
            try:
                upgrades = fleet.choose_upgrades(body["day"], body["slots"], self.planner)
            finally:
                self.lock.acquire()
                self.planning_day = None

        status, payload = apply_write(fleet, route, identifier, body, caller, upgrades)
        response = encode(payload)
        self.journal.append([*caller, key, path, body, status, response.decode("ascii")])
        fleet.completed[(caller, key)] = (path, body_identity, status, response)
        return status, response


class Server(ThreadingHTTPServer):
    request_queue_size = 128

    def __init__(self, address, service):
        self.service = service
        super().__init__(address, Handler)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(15)
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return connection, address


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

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
    state_path = os.environ.get("EXPOSURE_STATE_PATH", "/data/exposure.sqlite3")
    port = int(os.environ.get("PORT", "8080"))
    # Give the planner its own interpreter so CPU-heavy plans and HTTP reads
    # can use separate cores. Spawn before opening the listening socket.
    with ProcessPoolExecutor(max_workers=1, mp_context=get_context("spawn"),
                             initializer=sys.set_int_max_str_digits, initargs=(0,)) as planner:
        planner.submit(os.getpid).result()
        Server(("", port), Service(state_path, planner)).serve_forever()
