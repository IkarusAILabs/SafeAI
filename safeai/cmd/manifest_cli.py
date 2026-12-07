"""``safeai manifest`` subcommands — local manifest contract operations.

All operations are offline: read a JSON file, validate or verify it
against the local contract, print deterministic results. No network,
no execution of scanned code.
"""

from __future__ import annotations

import json

from safeai.kya.contract import validate_manifest


def run_manifest_command(args):
    """Dispatch ``safeai manifest <validate|verify>``. Returns exit code."""
    sub = getattr(args, "manifest_command", None)
    if sub == "validate":
        return _validate(args.file)
    if sub == "verify":
        if getattr(args, "attestation", None):
            return _verify_attestation(args.file, args.attestation)
        from safeai.kya.integrity import verify_manifest_file
        return verify_manifest_file(args.file)
    if sub == "export":
        return _export(args)
    if sub == "approve":
        return _approve(args)
    if sub == "agent-routes":
        return _agent_routes(args)
    print("Usage: safeai manifest {validate|verify|export|approve|agent-routes} <file>")
    return 2


def _agent_routes(args):
    """Write ``safeai.agent-dependency-routes`` v0.1 from a verified manifest (D-3)."""
    import hashlib

    from safeai.kya.agent_routes import (
        AgentRoutesError,
        build_routes_document,
        serialize,
    )
    from safeai.kya.ci_context import detect_ci_context
    from safeai.kya.integrity import OK, payload_digest, verify_document

    try:
        with open(args.file, encoding="utf-8") as fh:
            manifest = json.load(fh)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"error: unable to read {args.file}: {exc}")
        return 1
    status, detail = verify_document(manifest)
    if status != OK:
        print(f"{status}: {args.file} ({detail}); no routes document written")
        return 1
    context = detect_ci_context()
    repository = args.repository if args.repository is not None else context.get("repository")
    pull_request = (args.pull_request if args.pull_request is not None
                    else context.get("pr_number"))
    if repository is None or pull_request is None:
        print("error: --repository and --pull-request are required outside a pull-request "
              "CI run")
        return 2
    try:
        document = build_routes_document(
            manifest, payload_digest(manifest), root=args.repo, base=args.base,
            repository=repository, pull_request=pull_request)
    except AgentRoutesError as exc:
        print(f"error: {exc}; no routes document written")
        return 1
    data = serialize(document)
    with open(args.output, "wb") as fh:
        fh.write(data)
    routes = sum(len(a["routes"]) for a in document["agents"])
    print(f"written: {args.output} ({len(document['agents'])} agent(s), {routes} route(s), "
          f"{len(document['changed_dependency_files'])} changed dependency file(s), "
          f"{len(document['unknowns'])} unknown(s); sha256:{hashlib.sha256(data).hexdigest()})")
    return 0


def _verify_attestation(manifest_path, statement_path):
    from safeai.kya.attestation import ATTESTATION_OK, verify_attestation

    try:
        with open(manifest_path, "rb") as fh:
            manifest_bytes = fh.read()
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        with open(statement_path, encoding="utf-8") as fh:
            statement = json.load(fh)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"error: unable to read manifest or attestation: {exc}")
        return 1
    status, detail = verify_attestation(manifest_bytes, manifest, statement)
    if status == ATTESTATION_OK:
        print(f"verified: {manifest_path} with attestation {statement_path} ({detail})")
        return 0
    print(f"{status}: {statement_path} ({detail})")
    return 1


def _export(args):
    """Write an export from a manifest whose integrity digest verifies."""
    from safeai.kya.integrity import OK, verify_document
    from safeai.report.exports import write_export

    try:
        with open(args.file, encoding="utf-8") as fh:
            manifest = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: unable to read {args.file}: {exc}")
        return 1
    status, detail = verify_document(manifest)
    if status != OK:
        print(f"{status}: {args.file} ({detail}); not exported")
        return 1
    count = write_export(args.format, manifest, args.output,
                         issuer=args.ssf_issuer, audience=args.ssf_audience)
    print(f"exported: {count} {args.format} record(s) to {args.output}")
    return 0


def _approve(args):
    """Write a baseline approval record bound to the manifest's integrity digest."""
    import os
    from datetime import UTC, datetime

    from safeai.kya.baseline_approval import (
        BaselineApprovalError,
        build_record,
        sidecar_path,
        write_record,
    )

    try:
        with open(args.file, encoding="utf-8") as fh:
            manifest = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: unable to read {args.file}: {exc}")
        return 1
    try:
        record = build_record(manifest, os.path.basename(args.file), args.approved_by,
                              args.approved_at or datetime.now(UTC).date().isoformat(),
                              args.escalation_owner, args.baseline_owner)
    except BaselineApprovalError as exc:
        print(f"error: {exc}")
        return 1
    path = args.output or sidecar_path(args.file)
    write_record(record, path)
    print(f"approved: {args.file} by {record['approval']['approved_by']} "
          f"(sha256:{record['manifest']['payload_sha256']}) -> {path}")
    return 0


def _validate(path):
    try:
        with open(path, encoding="utf-8") as fh:
            document = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"invalid: unable to read {path}: {exc}")
        return 1
    errors, warnings = validate_manifest(document)
    for warning in warnings:
        print(f"warning: {warning}")
    if errors:
        print(f"invalid: {path} ({len(errors)} error(s))")
        for error in errors:
            print(f"  - {error}")
        return 1
    print(f"valid: {path} (contract safeai-manifest v1, "
          f"schema_version {document.get('schema_version')})")
    return 0
