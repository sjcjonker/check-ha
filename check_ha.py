#!/usr/bin/env python3
"""Read-only Nagios checks for the Home Assistant Core REST API."""
import argparse
from contextlib import contextmanager
import http.client
import json
import os
import re
import signal
import ssl
import stat
from urllib.parse import urlsplit

VERSION = "0.1.1"
OK, WARNING, CRITICAL, UNKNOWN = range(4)
LABELS = ("OK", "WARNING", "CRITICAL", "UNKNOWN")
ENTITY_ID = re.compile(r"[a-z0-9_]+\.[a-z0-9_]+")
MAX_RESPONSE = 16 * 1024 * 1024


class CheckError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise CheckError(UNKNOWN, "Invalid arguments; see --help")


def read_token(path):
    # O_NONBLOCK ensures a FIFO cannot stall the check before validation.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        metadata = os.fstat(handle.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o037:
            raise CheckError(UNKNOWN, "Token file must be regular and protected (0600 or 0640)")
        token = handle.read(8193).rstrip(b"\r\n")
    if len(token) > 8192 or not re.fullmatch(rb"[A-Za-z0-9._~-]+", token):
        raise CheckError(UNKNOWN, "Invalid token file contents")
    return token.decode("ascii")


@contextmanager
def deadline(seconds):
    def expired(signum, frame):
        raise CheckError(CRITICAL, "Home Assistant request timed out")

    previous = signal.signal(signal.SIGALRM, expired)
    try:
        signal.setitimer(signal.ITIMER_REAL, seconds)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def get_json(origin, context, token, timeout, path, *, allow_missing=False):
    connection = http.client.HTTPSConnection(
        origin.hostname, origin.port or 443, context=context, timeout=timeout
    )
    try:
        connection.request("GET", path, headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/json",
        })
        with connection.getresponse() as response:
            status = response.status
            if status == 404 and allow_missing:
                return None
            if status in (401, 403):
                raise CheckError(UNKNOWN, f"Home Assistant denied API access (HTTP {status})")
            if status in (502, 503, 504):
                raise CheckError(CRITICAL, f"Home Assistant unavailable (HTTP {status})")
            if status != 200:
                raise CheckError(UNKNOWN, f"Unexpected Home Assistant HTTP status {status}")
            if response.headers.get_content_type() != "application/json":
                raise CheckError(UNKNOWN, "Expected a JSON API response")
            body = response.read(MAX_RESPONSE + 1)
            if len(body) > MAX_RESPONSE:
                raise CheckError(UNKNOWN, "Home Assistant API response exceeds 16 MiB")
            if response.length not in (0, None):
                raise CheckError(UNKNOWN, "Incomplete Home Assistant API response")
            payload = json.loads(body)
            if payload is None:
                raise CheckError(UNKNOWN, "Empty Home Assistant API response")
            return payload
    except ssl.SSLError:
        raise CheckError(CRITICAL, "Home Assistant TLS handshake or certificate validation failed") from None
    except TimeoutError:
        raise CheckError(CRITICAL, "Home Assistant request timed out") from None
    except http.client.RemoteDisconnected:
        raise CheckError(CRITICAL, "Home Assistant closed the connection") from None
    except (http.client.HTTPException, ValueError, RecursionError):
        raise CheckError(UNKNOWN, "Malformed Home Assistant HTTP or JSON response") from None
    except OSError:
        raise CheckError(CRITICAL, "Cannot connect to or read from Home Assistant") from None
    finally:
        connection.close()


def parse_entity(value):
    name, separator, expected = value.partition("=")
    if not ENTITY_ID.fullmatch(name) or (separator and not expected):
        raise argparse.ArgumentTypeError("Expected domain.object_id[=state]")
    return name, expected if separator else None


def check_entities(get, entities):
    failures = []
    for name, expected in entities:
        entity = get("/api/states/" + name, allow_missing=True)
        if entity is None:
            failures.append(f"{name}: missing")
            continue
        if not isinstance(entity, dict) or entity.get("entity_id") != name:
            raise CheckError(UNKNOWN, "Invalid entity response")
        state = entity.get("state")
        if not isinstance(state, str) or not state:
            raise CheckError(UNKNOWN, "Invalid entity state")
        if state in ("unavailable", "unknown"):
            failures.append(f"{name}: {state}")
        elif expected is not None and state != expected:
            failures.append(f"{name}: expected state mismatch")
    if failures:
        return CRITICAL, f"{len(failures)}/{len(entities)} essential entities failed", failures
    return OK, f"{len(entities)} essential entities healthy", []


def version(value):
    if not isinstance(value, str) or not value.strip():
        return None
    return re.sub(r"[^a-zA-Z0-9._+:/~@-]", "?", value[:100])


def check_software(get, required):
    config = get("/api/config")
    states = get("/api/states")
    core = version(config.get("version")) if isinstance(config, dict) else None
    components = config.get("components") if isinstance(config, dict) else None
    if (not core or not isinstance(components, list) or not components
            or not all(isinstance(item, str) for item in components)
            or not isinstance(states, list) or not states):
        raise CheckError(UNKNOWN, "Incomplete Core configuration or entity inventory")

    updates = {}
    for entity in states:
        name = entity.get("entity_id") if isinstance(entity, dict) else None
        if not isinstance(name, str) or not ENTITY_ID.fullmatch(name):
            raise CheckError(UNKNOWN, "Invalid entity inventory")
        if name.startswith("update."):
            if name in updates:
                raise CheckError(UNKNOWN, "Duplicate update entity")
            updates[name] = entity

    info = ["Coverage: readable update entities only"]
    for component, label in (("unifi", "UniFi Network"), ("unifiprotect", "UniFi Protect")):
        if component in components:
            info.append(f"{label} loaded; built-in release follows Core")
    if "hacs" in components:
        info.append("HACS loaded; coverage depends on its visible update entities")

    issues = [f"{name}: required update entity missing" for name in sorted(required - updates.keys())]
    available = []
    current = []
    for name, entity in sorted(updates.items()):
        attrs = entity.get("attributes")
        state = entity.get("state")
        installed = version(attrs.get("installed_version")) if isinstance(attrs, dict) else None
        latest = version(attrs.get("latest_version")) if isinstance(attrs, dict) else None
        if state not in ("on", "off") or not installed or not latest:
            issues.append(f"{name}: update status or versions unavailable")
        elif state == "on":
            available.append(f"{name}: {installed} -> {latest}")
        else:
            current.append(f"{name}: {installed} (HA latest {latest})")
    if not updates:
        issues.append("No visible update entities")
    summary = f"Core {core}; {len(available)} updates / {len(updates)} visible update entities"
    if issues:
        return UNKNOWN, f"{summary}; {len(issues)} undetermined", issues + available + info
    return (WARNING if available else OK), summary, available + info + current


def main(argv=None):
    parser = Parser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"check_ha {VERSION}")
    parser.add_argument("mode", choices=("software", "entities"))
    parser.add_argument("--url", required=True, help="HTTPS origin of Home Assistant")
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--ca-file", help="Additional trusted PEM CA")
    parser.add_argument("--allow-legacy-ca", action="store_true",
                        help="Relax strict X.509 rules for legacy CA certificates")
    parser.add_argument("--timeout", type=int, default=8, help="Total request budget, 1–60 seconds")
    parser.add_argument("--entity", type=parse_entity, action="append", default=[],
                        metavar="ID[=STATE]", help="Essential entity; repeat as needed")
    parser.add_argument("--require-update", action="append", default=[], metavar="UPDATE_ID",
                        help="Expected update entity in software mode; repeat as needed")
    token = ""
    details = []
    try:
        args = parser.parse_args(argv)
        origin = urlsplit(args.url)
        if (origin.scheme != "https" or not origin.hostname or origin.username is not None
                or origin.path not in ("", "/") or origin.query or origin.fragment
                or any(ord(char) <= 32 for char in args.url) or "\\" in args.url
                or origin.port == 0 or not 1 <= args.timeout <= 60):
            raise CheckError(UNKNOWN, "Expected an HTTPS origin and a timeout from 1 to 60 seconds")
        required = set(args.require_update)
        if args.mode == "entities":
            if not args.entity or required or len(dict(args.entity)) != len(args.entity):
                raise CheckError(UNKNOWN, "Configure distinct essential entities for entities mode")
        elif args.entity or any(not (ENTITY_ID.fullmatch(name) and name.startswith("update."))
                                for name in required):
            raise CheckError(UNKNOWN, "Invalid software mode arguments")

        token = read_token(args.token_file)
        context = ssl.create_default_context()
        if args.allow_legacy_ca:
            context.verify_flags &= ~ssl.VERIFY_X509_STRICT
        if args.ca_file:
            context.load_verify_locations(cafile=args.ca_file)

        def get(path, **kwargs):
            return get_json(origin, context, token, args.timeout, path, **kwargs)

        with deadline(args.timeout):
            if args.mode == "software":
                code, message, details = check_software(get, required)
            else:
                code, message, details = check_entities(get, args.entity)
    except CheckError as error:
        code, message = error.code, str(error)
    except (OSError, ValueError):
        code, message = UNKNOWN, "Invalid endpoint, unreadable token file or invalid CA configuration"

    lines = [f"HA {LABELS[code]} - {message}", *details]
    if token:
        lines = [line.replace(token, "[redacted]") for line in lines]
    output = lines[:1]
    remaining = 3400 - len(output[0])
    for line in lines[1:]:
        remaining -= len(line) + 1
        if remaining < 0:
            output.append("Additional details omitted")
            break
        output.append(line)
    print("\n".join(output))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
