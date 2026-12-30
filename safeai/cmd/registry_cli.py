"""``safeai registry`` command group: list, show, history, diff, export.

All commands are offline, local-first, and read only static-analysis
evidence from a SQLite registry. Output formats: ``table`` (default),
``json``, and ``html`` (a self-contained, shareable report page).
"""

import json
import os
import sqlite3
import sys

from safeai.kya import STATIC_ANALYSIS_DISCLAIMER
from safeai.kya.enrich import tools_note
from safeai.kya.exporter import export_inventory, write_export
from safeai.kya.registry import (
    RegistryError,
    agent_history,
    connect,
    default_registry_path,
    get_agent,
    get_agent_scan_findings,
    get_snapshot,
    get_tool_snapshots,
    list_agents,
    registry_exists,
    resolve_scan_ref,
    shared_registry_path,
)
from safeai.kya.registry.queries import get_component_agents, list_components_deduped


def _open_registry(path):
    if not registry_exists(path):
        raise RegistryError(
            f"Registry not found at {path}. Run 'safeai scan <dir>' first "
            f"(registry persistence is enabled by default). To inspect another "
            f"project's registry use --project-dir <dir> or --registry <path>."
        )
    return connect(path)


def _print_json(payload):
    print(json.dumps(payload, indent=2, sort_keys=True, default=str))


def _table(rows, headers):
    if not rows:
        print("(no records)")
        return
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    print(line)
    print("  ".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        print("  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row)))


def _freshness_label(freshness):
    """Return a plain-text freshness label for CLI table output."""
    if not freshness:
        return "unknown"
    label = freshness.get("label", "unknown")
    age = freshness.get("age_days")
    if age is not None:
        return f"{label} ({age}d)"
    return label


def cmd_list(args):
    conn = _open_registry(args.registry_path)
    try:
        agents = list_agents(conn, getattr(args, "project", None))
    finally:
        conn.close()
    if args.format == "json":
        _print_json({"agents": agents, "disclaimer": STATIC_ANALYSIS_DISCLAIMER})
        return 0
    if args.format == "html":
        from safeai.report.registry_html import render_agents_list
        sys.stdout.write(render_agents_list(agents, registry_path=args.registry_path))
        return 0
    rows = [
        (
            a["agent_id"],
            (a.get("name") or "")[:28],
            a.get("framework") or "-",
            a.get("agent_type") or "-",
            a.get("first_seen", "-")[:10],
            a.get("last_seen", "-")[:10],
            _freshness_label(a.get("freshness")),
            a.get("scan_count", 0),
            a.get("policy_outcome") or "-",
            a.get("risk_score") if a.get("risk_score") is not None else "-",
        )
        for a in agents
    ]
    print(f"Known agents ({len(rows)}) - static evidence only")
    _table(rows, ["AGENT ID", "NAME", "FRAMEWORK", "TYPE", "FIRST SEEN", "LAST SEEN", "FRESHNESS", "SCANS", "POLICY", "RISK"])
    return 0


def cmd_show(args):
    conn = _open_registry(args.registry_path)
    try:
        agent = get_agent(conn, args.agent_id, scan_id=getattr(args, "scan", None))
    finally:
        conn.close()
    if agent is None:
        print(f"error: agent '{args.agent_id}' not found in registry", file=sys.stderr)
        return 2
    if args.format == "json":
        agent["disclaimer"] = STATIC_ANALYSIS_DISCLAIMER
        _print_json(agent)
        return 0
    if args.format == "html":
        from safeai.report.registry_html import render_agent_show
        sys.stdout.write(render_agent_show(agent, registry_path=args.registry_path))
        return 0

    snapshot = agent.get("snapshot") or {}
    print(f"Agent: {agent.get('name')} ({agent['agent_id']})")
    print(f"  Type: {agent.get('agent_type')}   Framework: {agent.get('framework')}")
    print(f"  First seen: {agent.get('first_seen')}   Last seen: {agent.get('last_seen')}")
    scan = agent.get("scan") or {}
    if scan:
        print(f"  Scan: {scan.get('scan_id')} @ {scan.get('completed_at')}")
        print(f"  Policy outcome: {scan.get('policy_outcome')}   Risk score: {scan.get('risk_score')}")
    locations = snapshot.get("source_locations") or []
    if locations:
        print("  Source locations:")
        for loc in locations:
            print(f"    - {loc.get('path')}:{loc.get('line_start')}")
    caps = snapshot.get("capabilities") or []
    if caps:
        print("  Capabilities (detected in source/configuration):")
        for cap in caps:
            print(f"    - {cap.get('name')} [{cap.get('category')}]")
    tools = snapshot.get("tools") or []
    if tools:
        print("  Tools:", ", ".join(tools))
    note = tools_note(snapshot)
    if note:
        print(f"  Tools, not complete: {note}")
    others = [str(cap.get("name")) for cap in snapshot.get("file_capabilities") or []]
    if others:
        print("  Also in the same file, not known to be this agent's:", ", ".join(others))
    if snapshot.get("previous_agent_ids"):
        print("  Earlier ID:", ", ".join(snapshot["previous_agent_ids"]))
    findings = agent.get("findings") or []
    if findings:
        print(f"  Findings in scan ({len(findings)}):")
        for f in findings:
            print(f"    - [{f.get('severity')}] {f.get('rule_id')} {f.get('path')}:{f.get('line')} ({f.get('status')})")
    print(f"  Confidence: {snapshot.get('confidence', '-')}")
    print()
    print(f"Note: {STATIC_ANALYSIS_DISCLAIMER}")
    return 0


def cmd_history(args):
    conn = _open_registry(args.registry_path)
    try:
        history = agent_history(conn, args.agent_id)
    finally:
        conn.close()
    if not history:
        print(f"error: no history for agent '{args.agent_id}'", file=sys.stderr)
        return 2
    if args.format == "json":
        _print_json({"agent_id": args.agent_id, "history": history})
        return 0
    if args.format == "html":
        from safeai.report.registry_html import render_history
        sys.stdout.write(render_history(args.agent_id, history, registry_path=args.registry_path))
        return 0
    rows = [
        (
            h["scan_id"][:8],
            h.get("completed_at", "-"),
            (h.get("commit_sha") or "-")[:8],
            h.get("policy_outcome") or "-",
            h.get("risk_score") if h.get("risk_score") is not None else "-",
            h.get("capability_count", 0),
            ",".join(f"{k}:{v}" for k, v in sorted((h.get("severity_counts") or {}).items()) if v),
        )
        for h in history
    ]
    print(f"History for agent {args.agent_id} ({len(rows)} scans)")
    _table(rows, ["SCAN", "COMPLETED", "COMMIT", "POLICY", "RISK", "CAPS", "SEVERITIES"])
    return 0


def _index_capabilities(snapshot):
    return {
        str(c.get("name", "")).lower(): c.get("category", "Capability")
        for c in (snapshot.get("capabilities") or [])
    }


def _tool_diff(surface_from, surface_to):
    """Tool-centric view over two persisted tool surfaces."""
    from safeai.analysis.capability_diff import compute_capability_diff

    return compute_capability_diff(
        {"tool_surface": surface_to, "normalized_capabilities": []},
        {"tool_surface": surface_from, "normalized_capabilities": []},
    )


def _print_tool_diff(tool_diff):
    tools = [t for t in tool_diff.get("tools") or [] if t.get("status") != "unchanged"]
    if not tool_diff.get("baseline_tool_attribution"):
        print("  Tools: baseline predates tool-level tracking; showing capability-level diff only.")
        return
    if not tools:
        print("  Tools: no tool-level authority changes")
        return
    print(f"  Tools changed: {len(tools)}")
    for tool in tools:
        summary = tool.get("access_summary") or {}
        before, after = summary.get("before") or "-", summary.get("after") or "-"
        print(f"    {tool['tool_key']} [{tool['status']}] {before} -> {after}")
        for escalation in tool.get("escalations") or []:
            flag = " (inferred)" if escalation.get("inferred") else ""
            print(f"      ! [{escalation['severity']}] {escalation['id']}: {escalation['summary']}{flag}")


def cmd_diff(args):
    conn = _open_registry(args.registry_path)
    try:
        from_id = resolve_scan_ref(conn, args.agent_id, args.from_ref)
        to_id = resolve_scan_ref(conn, args.agent_id, args.to_ref)
        if not from_id or not to_id:
            print("error: unable to resolve scan references (need at least two scans for 'previous')",
                  file=sys.stderr)
            return 2
        snap_from = get_snapshot(conn, args.agent_id, from_id)
        snap_to = get_snapshot(conn, args.agent_id, to_id)
        surface_from = get_tool_snapshots(conn, from_id)
        surface_to = get_tool_snapshots(conn, to_id)
        findings_from = {f.get("fingerprint"): f for f in get_agent_scan_findings(conn, args.agent_id, from_id)}
        findings_to = {f.get("fingerprint"): f for f in get_agent_scan_findings(conn, args.agent_id, to_id)}
    finally:
        conn.close()

    if snap_from is None or snap_to is None:
        print(f"error: no snapshot for agent '{args.agent_id}' in one of the scans", file=sys.stderr)
        return 2

    caps_from, caps_to = _index_capabilities(snap_from), _index_capabilities(snap_to)
    tools_from = {str(t).lower() for t in snap_from.get("tools") or []}
    tools_to = {str(t).lower() for t in snap_to.get("tools") or []}
    fps_from, fps_to = set(findings_from), set(findings_to)

    new_findings = [findings_to[fp] for fp in sorted(fps_to - fps_from)]
    resolved_findings = [findings_from[fp] for fp in sorted(fps_from - fps_to)]
    regressed = [f for f in new_findings if f.get("status") == "regressed"]

    diff = {
        "agent_id": args.agent_id,
        "from_scan": from_id,
        "to_scan": to_id,
        "capabilities": {
            "added": sorted(caps_to.keys() - caps_from.keys()),
            "removed": sorted(caps_from.keys() - caps_to.keys()),
        },
        "tools": {
            "added": sorted(tools_to - tools_from),
            "removed": sorted(tools_from - tools_to),
        },
        "findings": {
            "new": [{"rule_id": f.get("rule_id"), "severity": f.get("severity"),
                     "fingerprint": f.get("fingerprint")} for f in new_findings],
            "resolved": [{"rule_id": f.get("rule_id"), "severity": f.get("severity"),
                          "fingerprint": f.get("fingerprint")} for f in resolved_findings],
            "regressed": [{"rule_id": f.get("rule_id"), "severity": f.get("severity"),
                           "fingerprint": f.get("fingerprint")} for f in regressed],
        },
        "confidence": {"from": snap_from.get("confidence"), "to": snap_to.get("confidence")},
    }

    # v1.4: tool-centric authority view. A pre-1.4 scan has no persisted
    # tool surface; say so instead of rendering a misleading tool diff.
    tool_diff = _tool_diff(surface_from, surface_to)
    if not surface_from:
        tool_diff["baseline_tool_attribution"] = False
    diff["tool_diff"] = tool_diff

    if args.format == "json":
        _print_json(diff)
    elif args.format == "html":
        from safeai.report.registry_html import render_diff
        sys.stdout.write(render_diff(args.agent_id, diff, registry_path=args.registry_path))
    else:
        print(f"Diff for agent {args.agent_id}")
        print(f"  from scan {from_id[:8]} -> to scan {to_id[:8]}")
        print(f"  Capabilities: +{len(diff['capabilities']['added'])} / -{len(diff['capabilities']['removed'])}")
        for name in diff["capabilities"]["added"]:
            print(f"    + {name}")
        for name in diff["capabilities"]["removed"]:
            print(f"    - {name}")
        print(f"  Tools: +{len(diff['tools']['added'])} / -{len(diff['tools']['removed'])}")
        _print_tool_diff(tool_diff)
        print(f"  Findings: {len(new_findings)} new / {len(resolved_findings)} resolved / {len(regressed)} regressed")
        for f in new_findings:
            print(f"    + [{f.get('severity')}] {f.get('rule_id')}")
        for f in resolved_findings:
            print(f"    - [{f.get('severity')}] {f.get('rule_id')}")

    # Documented exit contract: 1 when risk-relevant changes exist.
    changed = bool(
        diff["capabilities"]["added"]
        or new_findings
        or regressed
        or (tool_diff.get("highest_escalation") is not None)
    )
    return 1 if changed else 0


def cmd_export(args):
    conn = _open_registry(args.registry_path)
    try:
        document = export_inventory(
            conn,
            project_id=getattr(args, "project", None),
            include_history=getattr(args, "include_history", False),
            include_suppressed=getattr(args, "include_suppressed", False),
        )
    finally:
        conn.close()
    if args.format == "html":
        from safeai.report.registry_html import render_inventory
        with open(args.output, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(render_inventory(document, registry_path=args.registry_path))
    else:
        write_export(document, args.output)
    print(f"Exported KYA inventory to {args.output}")
    print(f"Note: {STATIC_ANALYSIS_DISCLAIMER}")
    return 0


def cmd_import(args):
    """Import a portable inventory, or preview its deterministic merge plan."""
    from safeai.kya.importer import import_inventory, load_inventory, plan_import
    from safeai.kya.registry import init_registry, migrate

    document = load_inventory(args.file,
                              require_integrity=getattr(args, "require_integrity", False))
    if args.dry_run and not registry_exists(args.registry_path):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        migrate(conn)
    elif args.dry_run:
        conn = connect(args.registry_path)
    else:
        conn, _ = init_registry(args.registry_path)
    try:
        if args.dry_run:
            stats = plan_import(conn, document, force=args.force)
        else:
            stats = import_inventory(conn, document, force=args.force)
    finally:
        conn.close()
    prefix = "Would import" if args.dry_run else "Imported"
    print(f"{prefix} inventory from {args.file}")
    drift = stats.pop("pin_drift", None) or []
    for key, value in stats.items():
        print(f"  {key}: {value}")
    for warning in drift:
        print(f"  warning: pack pin drift — {warning}")
    return 0


def cmd_components(args):
    """List tracked components and optionally their consuming agents."""
    import json as _json

    from safeai.kya.lockfile import build_lockfile, check_lockfile

    conn = _open_registry(args.registry_path)
    try:
        lockfile_path = getattr(args, "lockfile", None)
        project_scope = getattr(args, "project", None)
        if lockfile_path:
            document = build_lockfile(
                conn, component_type=getattr(args, "component_type", None),
                project_id=project_scope,
            )
            with open(lockfile_path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(_json.dumps(document, indent=2, sort_keys=True))
                handle.write("\n")
            print(f"Wrote component lockfile ({len(document['components'])} pins) to {lockfile_path}")
            return 0

        check_path = getattr(args, "check_lockfile", None)
        if check_path:
            with open(check_path, encoding="utf-8") as handle:
                lockfile = _json.load(handle)
            drift = check_lockfile(
                conn, lockfile, component_type=getattr(args, "component_type", None),
                project_id=project_scope,
            )
            total = sum(len(drift[k]) for k in ("added", "removed", "changed"))
            if total == 0:
                print("Component lockfile holds: no drift.")
                return 0
            print(f"Component lockfile drift: {total} difference(s)")
            for kind in ("added", "removed", "changed"):
                for entry in drift[kind]:
                    print(f"  {kind}: {entry}")
            return 1

        components = list_components_deduped(
            conn, component_type=getattr(args, "component_type", None)
        )
        show_agents = getattr(args, "agents", False)
        agent_map = {}
        if show_agents:
            for comp in components:
                agents = get_component_agents(
                    conn, comp["component_type"], comp["file_path"]
                )
                agent_map[(comp["component_type"], comp["file_path"])] = agents
    finally:
        conn.close()

    if args.format == "json":
        result = []
        for comp in components:
            entry = {
                "type": comp["component_type"],
                "name": comp.get("name"),
                "path": comp["file_path"],
                "source": comp.get("source"),
                "content_hash": comp.get("content_hash"),
                "first_seen": comp.get("first_seen_scan"),
                "last_seen": comp.get("last_seen_scan"),
                "scan_count": comp.get("scan_count", 0),
            }
            if show_agents:
                key = (comp["component_type"], comp["file_path"])
                entry["agents"] = [
                    {
                        "agent_id": a.get("agent_id"),
                        "name": a.get("name"),
                        "framework": a.get("framework"),
                        "project_id": a.get("project_id"),
                    }
                    for a in agent_map.get(key, [])
                ]
            result.append(entry)
        _print_json({"components": result, "disclaimer": STATIC_ANALYSIS_DISCLAIMER})
        return 0

    if not components:
        print("No components tracked in registry.")
        print(f"Note: {STATIC_ANALYSIS_DISCLAIMER}")
        return 0

    if show_agents:
        rows = []
        for comp in components:
            key = (comp["component_type"], comp["file_path"])
            agents = agent_map.get(key, [])
            agent_list = ", ".join(
                f"{a.get('name') or a.get('agent_id')}" for a in agents
            ) or "-"
            chash = (comp.get("content_hash") or "-")[:12]
            rows.append((
                comp["component_type"],
                (comp.get("name") or "-")[:30],
                comp["file_path"],
                chash,
                comp.get("first_seen_scan", "-")[:8],
                comp.get("last_seen_scan", "-")[:8],
                comp.get("scan_count", 0),
                agent_list[:50],
            ))
        print(f"Components ({len(rows)}) - with consuming agents")
        _table(rows, ["TYPE", "NAME", "PATH", "HASH", "FIRST", "LAST", "SCANS", "AGENTS"])
    else:
        rows = [
            (
                comp["component_type"],
                (comp.get("name") or "-")[:30],
                comp["file_path"],
                (comp.get("content_hash") or "-")[:12],
                comp.get("first_seen_scan", "-")[:8],
                comp.get("last_seen_scan", "-")[:8],
                comp.get("scan_count", 0),
            )
            for comp in components
        ]
        print(f"Components ({len(rows)}) - static evidence only")
        _table(rows, ["TYPE", "NAME", "PATH", "HASH", "FIRST", "LAST", "SCANS"])

    print(f"Note: {STATIC_ANALYSIS_DISCLAIMER}")
    return 0


def cmd_metadata(args):
    conn = _open_registry(args.registry_path)
    try:
        from safeai.kya.registry import get_agent_metadata, set_agent_metadata
        subcmd = getattr(args, "metadata_command", None)
        if subcmd == "set":
            result = set_agent_metadata(
                conn,
                args.agent_id,
                owner=getattr(args, "owner", None),
                environment=getattr(args, "environment", None),
                purpose=getattr(args, "purpose", None),
                lifecycle_status=getattr(args, "lifecycle_status", None),
            )
            conn.commit()
            if args.format == "json":
                _print_json(result)
            else:
                print(f"Metadata updated for agent {args.agent_id}:")
                for key, value in (result or {}).items():
                    if key != "agent_id" and value is not None:
                        print(f"  {key}: {value}")
            return 0
        elif subcmd == "get":
            result = get_agent_metadata(conn, args.agent_id)
            if not result:
                print(f"No metadata found for agent {args.agent_id}")
                return 0
            if args.format == "json":
                _print_json(result)
            else:
                print(f"Metadata for agent {args.agent_id}:")
                for key, value in result.items():
                    if key != "agent_id" and value is not None:
                        print(f"  {key}: {value}")
            return 0
        else:
            print("error: metadata requires a subcommand: set, get", file=sys.stderr)
            return 2
    finally:
        conn.close()


def resolve_registry_arg(args, scan_root=None):
    """Resolve which registry database a command should read.

    Precedence: ``--registry PATH``, then ``--project-dir DIR`` (the
    per-project ``DIR/.safeai/registry.db``), then the shared org registry
    (``SAFEAI_REGISTRY`` env var or ``~/.safeai/registry.db``).
    """
    explicit = getattr(args, "registry", None)
    if explicit:
        return explicit
    project_dir = getattr(args, "project_dir", None) or scan_root
    if project_dir:
        return default_registry_path(os.path.abspath(project_dir))
    return shared_registry_path()


def run_registry_command(args):
    """Dispatch a parsed ``registry`` subcommand. Returns an exit code."""
    args.registry_path = resolve_registry_arg(args)
    try:
        handler = {
            "list": cmd_list,
            "show": cmd_show,
            "history": cmd_history,
            "diff": cmd_diff,
            "export": cmd_export,
            "import": cmd_import,
            "components": cmd_components,
            "metadata": cmd_metadata,
        }[args.registry_command]
        return handler(args)
    except RegistryError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
