"""Agent-to-dependency attribution interface schemas, v0.1 (ROADMAP D-3).

schemas/agent-interface/README.md. The schemas are a byte-for-byte copy of
OpenPulse's; these tests pin the copy, validate its examples, and check
that the ``route`` vocabulary still accepts every dependency target SafeAI
can emit (safeai/analysis/package_managers.py). A change on one side
without the other fails here.
"""

import copy
import hashlib
import json
from pathlib import Path

import jsonschema
import pytest
from referencing import Registry
from referencing.jsonschema import DRAFT202012

from safeai.analysis import package_managers as pm

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "schemas" / "agent-interface" / "v0.1"
ROUTES = BASE / "agent-dependency-routes.schema.json"
EVIDENCE = BASE / "dependency-change-evidence.schema.json"

#: SHA-256 of each file as copied from OpenPulse (commit beac836, OpenPulse#381; the
#: change-evidence schema from commit 9898f95, OpenPulse#394, which adds `not_inspected`).
#: Update only together with OpenPulse's canonical copy.
PINNED = {
    "agent-dependency-routes.schema.json":
        "96b97939720e8eb1a0cc4c19e80a492a768f67472049afc43545ce79b08b8511",
    "dependency-change-evidence.schema.json":
        "fe031c41d0234557c1e57b408b6f536a9efe87af411b9f9df29c89b052bf7cb1",
    "examples/agent-dependency-routes.json":
        "75689f9243c14cf0f180e03b3d8afc10de7ed40bfa2dabd292b8d81553e01811",
    "examples/dependency-change-evidence-standalone.json":
        "a1641a3d2704cdbb3f9d36b32539633a63a57bf717a9dcebb6355d470f4bae6d",
    "examples/dependency-change-evidence.json":
        "314f12322c23fca4efdb266fa6460a09b6db7ba72abec70474f6a2ce32de5d8f",
}


def _load(path):
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def validators():
    schemas = {path: _load(path) for path in (ROUTES, EVIDENCE)}
    for schema in schemas.values():
        jsonschema.Draft202012Validator.check_schema(schema)
    registry = Registry().with_resources(
        (schema["$id"], DRAFT202012.create_resource(schema)) for schema in schemas.values()
    )
    return {
        "routes": jsonschema.Draft202012Validator(schemas[ROUTES], registry=registry),
        "evidence": jsonschema.Draft202012Validator(schemas[EVIDENCE], registry=registry),
    }


@pytest.fixture(scope="module")
def route_validator():
    schema = _load(ROUTES)
    return jsonschema.Draft202012Validator({**schema["$defs"]["route"], "$defs": schema["$defs"]})


# --- the copy -------------------------------------------------------------------------------


def test_the_copy_is_the_pinned_openpulse_copy():
    files = sorted(p.relative_to(BASE).as_posix() for p in BASE.rglob("*") if p.is_file())
    assert files == sorted(PINNED)
    for name, digest in PINNED.items():
        assert hashlib.sha256((BASE / name).read_bytes()).hexdigest() == digest, name


def test_the_document_names_and_version():
    routes, evidence = _load(ROUTES), _load(EVIDENCE)
    assert routes["properties"]["document"] == {"const": "safeai.agent-dependency-routes"}
    assert evidence["properties"]["document"] == {"const": "openpulse.dependency-change-evidence"}
    assert routes["properties"]["version"] == {"const": "0.1"}
    assert evidence["properties"]["version"] == {"const": "0.1"}


# --- the examples ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "name"),
    [
        ("routes", "agent-dependency-routes.json"),
        ("evidence", "dependency-change-evidence.json"),
        ("evidence", "dependency-change-evidence-standalone.json"),
    ],
)
def test_the_examples_validate(validators, kind, name):
    errors = list(validators[kind].iter_errors(_load(BASE / "examples" / name)))
    assert errors == [], [e.message for e in errors]


# --- route_status ---------------------------------------------------------------------------


def test_route_status_is_observed():
    agent = _load(ROUTES)["properties"]["agents"]["items"]
    assert "route_status" in agent["required"]
    assert agent["properties"]["route_status"]["const"] == "observed"


@pytest.mark.parametrize("status", ["executed", "inferred", "", None])
def test_a_route_status_other_than_observed_is_refused(validators, status):
    doc = copy.deepcopy(_load(BASE / "examples" / "agent-dependency-routes.json"))
    doc["agents"][0]["route_status"] = status
    assert not validators["routes"].is_valid(doc)


# --- the route vocabulary is package_managers.py's ------------------------------------------


def _emittable_targets():
    """Every dependency target package_managers.py can emit, by construction."""
    targets = set()
    for manager, routes in pm._ROUTES.items():
        targets.update(pm.command_targets(f"{manager}:*"))
        for route, verbs in routes.items():
            for verb in verbs:
                targets.update(pm.command_targets(f"{manager} {verb}"))
                targets.add(f"{manager}:{route}")
    for alias in pm._ALIASES:
        targets.update(pm.command_targets(f"{alias}:*"))
    targets.update(pm.command_targets("python -m pip install requests"))
    targets.update(pm.command_targets("uv pip install requests"))
    # tool_name_targets: a manager-less dependency noun yields `package:<route>`.
    for route in pm._NAME_VERBS:
        targets.update(pm.tool_name_targets(f"{route}_package"))
    for manifest in pm.DEPENDENCY_MANIFESTS:
        for pattern in (manifest, f"./services/api/{manifest}", f"**/{manifest}",
                        f"C:\\repo\\{manifest}"):
            targets.update(pm.manifest_targets(pattern))
    for pattern in ("requirements-dev.txt", "requirements.in.txt", "requirements*.txt",
                    "Cargo.*", "package*.json", "go.?od"):
        targets.update(pm.manifest_targets(pattern))
    return targets


def test_the_enumeration_covers_every_route_kind():
    targets = _emittable_targets()
    managers = {t.split(":", 1)[0] for t in targets if not t.startswith("manifest:")}
    assert set(pm._ROUTES) <= managers
    assert {f"manifest:{m}" for m in pm.DEPENDENCY_MANIFESTS} <= targets
    assert {"package:install", "package:publish"} <= targets
    assert {t.split(":", 1)[1] for t in targets if not t.startswith("manifest:")} == set(
        pm.ROUTE_ACCESS_MODES
    )


def test_every_emittable_target_matches_the_route_pattern(route_validator):
    rejected = sorted(t for t in _emittable_targets() if not route_validator.is_valid(t))
    assert rejected == []


@pytest.mark.parametrize(
    "target",
    ["npm:run", "npm:INSTALL", "manifest:", "manifest:/etc/passwd", "manifest:../go.mod",
     "manifest:a/../go.mod", "manifest:dir\\go.mod", "Npm:install"],
)
def test_the_route_pattern_refuses_what_safeai_never_emits(route_validator, target):
    assert not route_validator.is_valid(target)
