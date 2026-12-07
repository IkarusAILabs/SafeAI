"""The agent dependency routes exporter (ROADMAP D-3, step 2).

``safeai manifest agent-routes`` writes ``safeai.agent-dependency-routes``
v0.1. Every document written here is validated against the adopted schema
(schemas/agent-interface/v0.1/), and its head hashes are recomputed from
the checkout the way OpenPulse's reader does.
"""

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import jsonschema
import pytest

from safeai.analysis.package_managers import is_dependency_manifest
from safeai.cmd.cli import main
from safeai.kya import agent_routes as ar

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads(
    (ROOT / "schemas/agent-interface/v0.1/agent-dependency-routes.schema.json").read_text(
        encoding="utf-8"))
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

SETTINGS = {"permissions": {"allow": [
    "Bash(npm install:*)", "Write(package-lock.json)", "Edit(**/requirements*.txt)", "Bash",
]}}


def _git(repo, *args):
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", *args],
        cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


def _write(repo, rel, text):
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


def _sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


@pytest.fixture
def pr(tmp_path):
    """A repository with a base commit and a head commit that changes dependency files."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    # Hashes are of checkout bytes; keep them independent of this machine's git config.
    _git(repo, "config", "core.autocrlf", "false")
    _write(repo, ".claude/settings.json", json.dumps(SETTINGS))
    _write(repo, "package.json", '{"name": "app"}\n')
    _write(repo, "package-lock.json", '{"lockfileVersion": 3}\n')
    _write(repo, "go.sum", "example.com/m v1.0.0 h1:x\n")
    _write(repo, "README.md", "base\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")
    _write(repo, "package-lock.json", '{"lockfileVersion": 3, "packages": {}}\n')
    _write(repo, "services/api/requirements-dev.txt", "pytest==8.0\n")
    (repo / "go.sum").unlink()
    _write(repo, "README.md", "head\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "head")
    manifest = tmp_path / "manifest.json"
    assert main(["scan", str(repo), "--no-registry", "--manifest", str(manifest),
                 "--sarif", str(tmp_path / "s.sarif")]) == 0
    return repo, base, manifest


def _export(tmp_path, repo, base, manifest, *extra):
    out = tmp_path / "routes.json"
    rc = main(["manifest", "agent-routes", str(manifest), "--base", base, "--repo", str(repo),
               *extra, "--output", str(out)])
    return rc, out


def _args(extra=("--repository", "example-org/app", "--pull-request", "7")):
    return list(extra)


# --- the document ----------------------------------------------------------------------


@needs_git
def test_writes_a_schema_valid_document(tmp_path, pr):
    repo, base, manifest = pr
    rc, out = _export(tmp_path, repo, base, manifest, *_args())
    assert rc == 0
    doc = json.loads(out.read_text(encoding="utf-8"))
    errors = [e.message for e in VALIDATOR.iter_errors(doc)]
    assert errors == []
    assert doc["document"] == "safeai.agent-dependency-routes" and doc["version"] == "0.1"
    assert doc["repository"] == "example-org/app" and doc["pull_request"] == 7
    assert doc["base_commit"] == base
    assert doc["head_commit"] == _git(repo, "rev-parse", "HEAD")


@needs_git
def test_routes_come_from_the_agents_grants(tmp_path, pr):
    repo, base, manifest = pr
    _, out = _export(tmp_path, repo, base, manifest, *_args())
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert len(doc["agents"]) == 1
    agent = doc["agents"][0]
    m = json.loads(manifest.read_text(encoding="utf-8"))
    assert agent["agent_id"] == m["agents"][0]["agent_id"]
    assert agent["routes"] == ["manifest:package-lock.json", "manifest:requirements*.txt",
                               "npm:install"]
    assert agent["route_status"] == "observed"


@needs_git
def test_a_shell_grant_is_an_unknown_not_a_route(tmp_path, pr):
    repo, base, manifest = pr
    _, out = _export(tmp_path, repo, base, manifest, *_args())
    doc = json.loads(out.read_text(encoding="utf-8"))
    shell = [u for u in doc["unknowns"] if "shell grant" in u["reason"]]
    assert shell and shell[0]["field"] == "agents[0].routes"


@needs_git
def test_changed_dependency_files_and_their_hashes(tmp_path, pr):
    repo, base, manifest = pr
    _, out = _export(tmp_path, repo, base, manifest, *_args())
    files = {f["path"]: f for f in json.loads(out.read_text(encoding="utf-8"))[
        "changed_dependency_files"]}
    # README.md changed too, but it is not a dependency file.
    assert sorted(files) == ["go.sum", "package-lock.json", "services/api/requirements-dev.txt"]
    lock = files["package-lock.json"]
    assert lock["head_sha256"] == _sha(repo / "package-lock.json")
    assert lock["base_sha256"] == hashlib.sha256(b'{"lockfileVersion": 3}\n').hexdigest()
    assert files["services/api/requirements-dev.txt"]["base_sha256"] is None
    assert files["go.sum"]["head_sha256"] is None
    assert files["go.sum"]["base_sha256"] == hashlib.sha256(
        b"example.com/m v1.0.0 h1:x\n").hexdigest()


@needs_git
def test_the_head_hashes_bind_the_document_to_the_checkout(tmp_path, pr):
    """What OpenPulse's verify_checkout recomputes: head bytes as checked out."""
    repo, base, manifest = pr
    _, out = _export(tmp_path, repo, base, manifest, *_args())
    for entry in json.loads(out.read_text(encoding="utf-8"))["changed_dependency_files"]:
        path = repo / entry["path"]
        if entry["head_sha256"] is None:
            assert not path.exists()
        else:
            assert _sha(path) == entry["head_sha256"]


@needs_git
def test_the_manifest_digest_is_the_verified_payload_digest(tmp_path, pr):
    from safeai.kya.integrity import payload_digest

    repo, base, manifest = pr
    _, out = _export(tmp_path, repo, base, manifest, *_args())
    m = json.loads(manifest.read_text(encoding="utf-8"))
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["safeai_manifest_digest"] == f"sha256:{payload_digest(m)}"


@needs_git
def test_the_output_is_deterministic(tmp_path, pr):
    repo, base, manifest = pr
    _, out = _export(tmp_path, repo, base, manifest, *_args())
    first = out.read_bytes()
    _, out = _export(tmp_path, repo, base, manifest, *_args())
    assert out.read_bytes() == first


@needs_git
def test_no_dependency_change_gives_an_empty_file_list(tmp_path, pr):
    repo, _, manifest = pr
    rc, out = _export(tmp_path, repo, "HEAD", manifest, *_args())
    assert rc == 0
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["changed_dependency_files"] == [] and VALIDATOR.is_valid(doc)


# --- refusals --------------------------------------------------------------------------


@needs_git
def test_a_tampered_manifest_is_refused(tmp_path, pr, capsys):
    repo, base, manifest = pr
    m = json.loads(manifest.read_text(encoding="utf-8"))
    m["agents"][0]["tools"].append("Injected")
    manifest.write_text(json.dumps(m), encoding="utf-8")
    rc, out = _export(tmp_path, repo, base, manifest, *_args())
    assert rc == 1 and not out.exists()
    assert "mismatch" in capsys.readouterr().out


@needs_git
def test_a_dirty_dependency_file_is_refused(tmp_path, pr, capsys):
    repo, base, manifest = pr
    _write(repo, "package-lock.json", "{}\n")
    rc, out = _export(tmp_path, repo, base, manifest, *_args())
    assert rc == 1 and not out.exists()
    assert "differ from HEAD" in capsys.readouterr().out


@needs_git
def test_an_unknown_base_is_refused(tmp_path, pr):
    repo, _, manifest = pr
    rc, out = _export(tmp_path, repo, "no-such-rev", manifest, *_args())
    assert rc == 1 and not out.exists()


@needs_git
def test_repository_and_pull_request_are_required_outside_ci(tmp_path, pr, monkeypatch):
    for name in ("GITHUB_ACTIONS", "GITHUB_REPOSITORY", "GITHUB_RUN_ID", "GITLAB_CI",
                 "CI_PROJECT_PATH", "TF_BUILD", "SYSTEM_TEAMFOUNDATIONCOLLECTIONURI"):
        monkeypatch.delenv(name, raising=False)
    repo, base, manifest = pr
    rc, out = _export(tmp_path, repo, base, manifest)
    assert rc == 2 and not out.exists()


@needs_git
@pytest.mark.parametrize("extra", [("--repository", "not a repo", "--pull-request", "7"),
                                   ("--repository", "example-org/app", "--pull-request", "0")])
def test_bad_repository_or_pull_request_is_refused(tmp_path, pr, extra):
    repo, base, manifest = pr
    rc, out = _export(tmp_path, repo, base, manifest, *extra)
    assert rc == 1 and not out.exists()


# --- agent_routes, unit ----------------------------------------------------------------


def _surface(key, framework, name, *caps):
    return {"tool_key": key, "tool": {"framework": framework, "name": name}, "capabilities": list(caps)}


def test_routes_inferred_from_a_tool_name_are_unknowns():
    manifest = {
        "agents": [{"agent_id": "agent-1", "framework": "mcp", "tools": ["npm_install"]}],
        "tool_surface": [_surface("tool:npm_install", "mcp", "npm_install",
                                  {"name": "package_manager", "targets": ["npm:install"],
                                   "inferred": True})],
    }
    agents, unknowns = ar.agent_routes(manifest)
    assert agents == [{"agent_id": "agent-1", "routes": [], "route_status": "observed"}]
    assert "inferred from a tool name" in unknowns[0]["reason"]


def test_routes_on_a_tool_no_agent_holds_are_unknowns():
    manifest = {
        "agents": [],
        "tool_surface": [_surface("mcp_server:pkgs", "mcp", "pkgs",
                                  {"name": "package_manager", "targets": ["npm:publish"]})],
    }
    agents, unknowns = ar.agent_routes(manifest)
    assert agents == []
    assert unknowns[0]["field"] == "agents" and "npm:publish" in unknowns[0]["reason"]


def test_an_unscoped_file_write_is_an_unknown():
    manifest = {
        "agents": [{"agent_id": "agent-1", "framework": "claude_code", "tools": ["Write"]}],
        "tool_surface": [_surface("tool:write", "claude_code", "Write",
                                  {"name": "filesystem", "access_mode": "write"})],
    }
    _, unknowns = ar.agent_routes(manifest)
    assert "names no manifest" in unknowns[0]["reason"]


def test_a_tool_is_attributed_within_its_framework_only():
    manifest = {
        "agents": [{"agent_id": "agent-1", "framework": "claude_code", "tools": ["Bash"]}],
        "tool_surface": [_surface("tool:bash", "cursor", "Bash",
                                  {"name": "package_manager", "targets": ["npm:install"]})],
    }
    agents, unknowns = ar.agent_routes(manifest)
    assert agents[0]["routes"] == []
    assert unknowns[0]["field"] == "agents"


def test_every_document_from_unit_inputs_validates():
    agents, unknowns = ar.agent_routes({
        "agents": [{"agent_id": "agent-1", "framework": "claude_code", "tools": ["Bash"]}],
        "tool_surface": [_surface("tool:bash", "claude_code", "Bash",
                                  {"name": "package_manager",
                                   "targets": ["pip:install", "uv:publish"]},
                                  {"name": "shell", "access_mode": "execute"})],
    })
    doc = {"document": ar.ROUTES_DOCUMENT, "version": ar.VERSION,
           "repository": "o/r", "pull_request": 1, "base_commit": "a" * 40,
           "head_commit": "b" * 40, "agents": agents, "changed_dependency_files": [],
           "unknowns": unknowns, "safeai_manifest_digest": "sha256:" + "c" * 64}
    assert [e.message for e in VALIDATOR.iter_errors(doc)] == []


# --- the module's patterns are the schema's --------------------------------------------


def test_the_patterns_are_the_schemas():
    defs = SCHEMA["$defs"]
    assert ar.ROUTE_PATTERN == defs["route"]["pattern"]
    assert ar.PATH_PATTERN == defs["path"]["pattern"]
    assert ar.REPOSITORY_PATTERN == defs["repository"]["pattern"]
    agent = SCHEMA["properties"]["agents"]["items"]["properties"]["agent_id"]
    assert ar.AGENT_ID_PATTERN == agent["pattern"]
    assert SCHEMA["properties"]["agents"]["maxItems"] == ar.MAX_AGENTS
    assert agent and SCHEMA["properties"]["agents"]["items"]["properties"]["routes"][
        "maxItems"] == ar.MAX_ROUTES
    assert SCHEMA["properties"]["changed_dependency_files"]["maxItems"] == ar.MAX_FILES
    assert defs["unknowns"]["maxItems"] == ar.MAX_UNKNOWNS


@pytest.mark.parametrize(("path", "expected"), [
    ("package-lock.json", True), ("a/b/Cargo.lock", True), ("requirements-dev.txt", True),
    ("x\\go.mod", True), ("package.json.bak", False), ("requirements*.txt", False),
    ("README.md", False), ("", False),
])
def test_is_dependency_manifest(path, expected):
    assert is_dependency_manifest(path) is expected
