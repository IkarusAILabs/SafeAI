"""Append-only persistence of scan snapshots.

A prior scan snapshot is never overwritten. Finding statuses are refined
using registry history — a fingerprint seen before, absent in the
immediately previous scan, and present again is classified ``regressed``.
Raw source code and unredacted secret values are never stored.
"""

import json
import sqlite3

from safeai.kya.registry.connection import RegistryError
from safeai.kya.util import sha256_text, utc_now_iso


def _previous_scan_fingerprints(conn, project_id, exclude_scan_id):
    # rowid breaks completed_at ties so same-second scans order by insertion.
    row = conn.execute(
        "SELECT scan_id FROM scans WHERE project_id = ? AND scan_id != ? "
        "ORDER BY completed_at DESC, rowid DESC LIMIT 1",
        (project_id, exclude_scan_id),
    ).fetchone()
    if not row:
        return None, set()
    scan_id = row["scan_id"]
    rows = conn.execute(
        "SELECT fingerprint FROM scan_findings WHERE scan_id = ?", (scan_id,)
    ).fetchall()
    return scan_id, {r["fingerprint"] for r in rows}


def _agent_id_for_tool(manifest, tool_entry):
    """Attribute a tool to an agent by shared evidence path, or return None.

    Attribution is evidence-based only. The tool is stored unattributed when
    no agent has a source location matching its evidence, and also when
    several do: a shared file does not say which of them holds the tool.
    Where definitions are recorded, only a definition that lists it counts.
    """
    paths = set()
    for capability in tool_entry.get("capabilities") or []:
        for item in capability.get("evidence") or []:
            path = item.get("path")
            if path:
                paths.add(str(path).replace("\\", "/"))
    # An agent whose definition lists the tool holds it, wherever the tool is.
    name = (tool_entry.get("tool") or {}).get("name")
    holders = {agent["agent_id"] for agent in manifest.get("agents") or []
               if name and "tools_status" in agent and name in (agent.get("tools") or [])}
    if holders:
        return holders.pop() if len(holders) == 1 else None
    if not paths:
        return None
    candidates = set()
    for agent in manifest.get("agents") or []:
        agent_paths = {
            str(loc.get("path")).replace("\\", "/")
            for loc in (agent.get("source_locations") or [])
            if loc.get("path")
        }
        if agent_paths & paths:
            if "tools_status" in agent:
                return None
            candidates.add(agent["agent_id"])
    return candidates.pop() if len(candidates) == 1 else None


def _persist_tool_surface(conn, manifest, scan_id, stats):
    """Store the per-tool capability surface for this scan (schema v2)."""
    surface = manifest.get("tool_surface") or []
    stored = 0
    for tool_entry in sorted(surface, key=lambda t: str(t.get("tool_key"))):
        tool = tool_entry.get("tool") or {}
        capabilities = sorted(
            (
                {
                    "name": c.get("name"),
                    "access_mode": c.get("access_mode"),
                    "confidence": c.get("confidence"),
                    "inferred": bool(c.get("inferred")),
                }
                for c in tool_entry.get("capabilities") or []
            ),
            key=lambda c: (str(c["name"]), str(c["access_mode"])),
        )
        conn.execute(
            "INSERT OR REPLACE INTO agent_tool_snapshots("
            "agent_id, scan_id, tool_key, tool_kind, tool_name, framework, "
            "capabilities_json, access_summary"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                _agent_id_for_tool(manifest, tool_entry),
                scan_id,
                tool_entry.get("tool_key"),
                tool.get("kind"),
                tool.get("name"),
                tool.get("framework"),
                json.dumps(capabilities, sort_keys=True, separators=(",", ":"), default=str),
                tool_entry.get("access_summary"),
            ),
        )
        stored += 1
    stats["tool_snapshots"] = stored
    return stored


def get_tool_snapshots(conn, scan_id):
    """Return the stored per-tool surface for a scan, sorted by tool key."""
    rows = conn.execute(
        "SELECT agent_id, tool_key, tool_kind, tool_name, framework, capabilities_json, access_summary "
        "FROM agent_tool_snapshots WHERE scan_id = ? ORDER BY tool_key",
        (scan_id,),
    ).fetchall()
    surface = []
    for row in rows:
        try:
            capabilities = json.loads(row["capabilities_json"])
        except (TypeError, ValueError):
            capabilities = []
        surface.append({
            "agent_id": row["agent_id"],
            "tool_key": row["tool_key"],
            "tool": {
                "kind": row["tool_kind"],
                "name": row["tool_name"],
                "framework": row["framework"],
            },
            "capabilities": capabilities,
            "access_summary": row["access_summary"],
        })
    return surface


def _carry_over_metadata(conn, manifest, project_id, scan_id, new_ids, stats):
    """Copy an owner stored under an agent's earlier ID, once and only if it is clear.

    Agent IDs used to be built from the constructor, so one entry could stand
    for several agents. Its metadata goes to an agent only when that is the
    only one the entry became. Otherwise nothing is copied and a note says
    which agents need an owner. The earlier entry must be in the previous
    scan of the project, so an agent added later does not inherit an owner.
    """
    row = conn.execute(
        "SELECT scan_id FROM scans WHERE project_id = ? AND scan_id != ? "
        "ORDER BY completed_at DESC, rowid DESC LIMIT 1", (project_id, scan_id)).fetchone()
    if row is None:
        return
    agents = manifest.get("agents") or []
    present = {agent["agent_id"] for agent in agents}
    successors = {}
    for agent in agents:
        for previous in agent.get("previous_agent_ids") or []:
            successors.setdefault(previous, []).append(agent)
    for previous in sorted(successors):
        named = successors[previous]
        if not any(agent["agent_id"] in new_ids for agent in named):
            continue
        old = conn.execute(
            "SELECT m.owner, m.environment, m.purpose, m.lifecycle_status, a.name "
            "FROM agent_metadata m JOIN agents a ON a.agent_id = m.agent_id "
            "JOIN agent_snapshots s ON s.agent_id = m.agent_id AND s.scan_id = ? "
            "WHERE m.agent_id = ?", (row["scan_id"], previous)).fetchone()
        if old is None:
            continue
        ids = ", ".join(f"{agent.get('name')} ({agent['agent_id']})" for agent in named)
        if len(named) == 1 and previous not in present:
            conn.execute(
                "INSERT OR IGNORE INTO agent_metadata(agent_id, owner, environment, purpose, "
                "lifecycle_status, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
                (named[0]["agent_id"], old["owner"], old["environment"], old["purpose"],
                 old["lifecycle_status"], utc_now_iso()))
            stats["notes"].append(f"owner and metadata of {old['name']} ({previous}) "
                                  f"copied to {ids}")
        else:
            rest = ("; the entry itself now stands only for unnamed agents"
                    if previous in present else "")
            stats["notes"].append(f"{old['name']} ({previous}) is now listed as {ids}{rest}. Its "
                                  "owner and metadata were not copied: set them with "
                                  "'safeai registry metadata set'")


def persist_scan(conn, manifest):
    """Persist a scan snapshot (project, scan, agents, findings, policy).

    Append-only: existing scans and snapshots are never overwritten.
    Finding statuses are refined using registry history — a fingerprint
    seen before, absent in the immediately previous scan, and present
    again is classified ``regressed``.

    Returns a stats dict for terminal output.
    """
    project = manifest["project"]
    scan = manifest["scan"]
    safeai = manifest["safeai"]
    summary = manifest["summary"]
    repo = project.get("repository") or {}
    now = utc_now_iso()

    project_id = project["project_id"]
    scan_id = scan["scan_id"]

    manifest_json = json.dumps(manifest, sort_keys=True, default=str)
    manifest_hash = sha256_text(manifest_json)

    stats = {
        "project_id": project_id,
        "scan_id": scan_id,
        "new_agents": 0,
        "updated_agents": 0,
        "new_findings": 0,
        "regressed_findings": 0,
        "notes": [],
        "agent_count": len(manifest.get("agents") or []),
    }

    try:
        with conn:
            conn.execute(
                "INSERT INTO projects(project_id, name, source_root, remote_fingerprint, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(project_id) DO UPDATE SET name=excluded.name, "
                "source_root=excluded.source_root, updated_at=excluded.updated_at",
                (
                    project_id,
                    project.get("name"),
                    project.get("source_root"),
                    repo.get("remote_fingerprint"),
                    now,
                    now,
                ),
            )

            _, previous_fps = _previous_scan_fingerprints(conn, project_id, scan_id)

            # Refine statuses using history before storing the snapshot.
            known_rows = conn.execute(
                "SELECT fingerprint FROM findings"
            ).fetchall()
            known_fps = {r["fingerprint"] for r in known_rows}

            for finding in manifest.get("findings") or []:
                fp = finding.get("fingerprint")
                if not fp:
                    continue
                if fp in known_fps:
                    if previous_fps is not None and fp not in previous_fps:
                        finding["status"] = "regressed"
                        stats["regressed_findings"] += 1
                    elif finding.get("status") == "new":
                        finding["status"] = "existing"
                else:
                    stats["new_findings"] += 1

            # Re-serialize after status refinement so stored + exported
            # manifests carry final statuses.
            manifest_json = json.dumps(manifest, sort_keys=True, default=str)
            manifest_hash = sha256_text(manifest_json)

            policy = summary.get("policy_decision") or {}
            plugin_versions = {
                "analyzers": safeai.get("analyzer_versions") or {},
                "parsers": safeai.get("parser_versions") or {},
                "rule_packs": safeai.get("rule_pack_ids") or [],
            }
            conn.execute(
                "INSERT OR REPLACE INTO scans("
                "scan_id, project_id, started_at, completed_at, files_scanned, "
                "safeai_version, ruleset_version, config_hash, commit_sha, branch, tag, "
                "manifest_json, manifest_hash, policy_outcome, risk_score, "
                "agent_count, finding_count, severity_counts_json, plugin_versions_json"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    scan_id,
                    project_id,
                    scan.get("started_at"),
                    scan.get("completed_at"),
                    scan.get("files_scanned"),
                    safeai.get("version"),
                    safeai.get("ruleset_version"),
                    safeai.get("config_hash"),
                    repo.get("commit_sha"),
                    repo.get("branch"),
                    repo.get("tag"),
                    manifest_json,
                    manifest_hash,
                    policy.get("outcome"),
                    summary.get("risk_score"),
                    summary.get("agent_count"),
                    len(manifest.get("findings") or []),
                    json.dumps(summary.get("severity_counts") or {}, sort_keys=True),
                    json.dumps(plugin_versions, sort_keys=True),
                ),
            )

            new_ids = set()
            for agent in manifest.get("agents") or []:
                agent_id = agent["agent_id"]
                primary_path = (agent.get("source_locations") or [{}])[0].get("path")
                source_paths = {
                    str(loc.get("path")).replace("\\", "/")
                    for loc in (agent.get("source_locations") or [])
                    if loc.get("path")
                }
                scoped_findings = [
                    finding
                    for finding in (manifest.get("findings") or [])
                    if ((finding.get("location") or {}).get("path") or "").replace("\\", "/") in source_paths
                ]
                existing = conn.execute(
                    "SELECT agent_id, first_seen FROM agents WHERE agent_id = ?", (agent_id,)
                ).fetchone()
                if existing:
                    agent["first_seen"] = existing["first_seen"]
                    conn.execute(
                        "UPDATE agents SET name=?, agent_type=?, framework=?, primary_path=?, last_seen=? "
                        "WHERE agent_id=?",
                        (
                            agent.get("name"),
                            agent.get("agent_type"),
                            agent.get("framework"),
                            primary_path,
                            now,
                            agent_id,
                        ),
                    )
                    stats["updated_agents"] += 1
                else:
                    agent["first_seen"] = now
                    conn.execute(
                        "INSERT INTO agents(agent_id, project_id, name, agent_type, framework, "
                        "primary_path, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            agent_id,
                            project_id,
                            agent.get("name"),
                            agent.get("agent_type"),
                            agent.get("framework"),
                            primary_path,
                            now,
                            now,
                        ),
                    )
                    stats["new_agents"] += 1
                    new_ids.add(agent_id)

                conn.execute(
                    "INSERT OR REPLACE INTO agent_snapshots("
                    "agent_id, scan_id, snapshot_json, capability_count, finding_count, confidence"
                    ") VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        agent_id,
                        scan_id,
                        json.dumps(agent, sort_keys=True, default=str),
                        len(agent.get("capabilities") or []),
                        len(scoped_findings),
                        agent.get("confidence"),
                    ),
                )

            _carry_over_metadata(conn, manifest, project_id, scan_id, new_ids, stats)

            for finding in manifest.get("findings") or []:
                fp = finding.get("fingerprint")
                if not fp:
                    continue
                conn.execute(
                    "INSERT INTO findings(fingerprint, rule_id, severity, title, message, "
                    "remediation, confidence, first_seen_scan, last_seen_scan, status) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(fingerprint) DO UPDATE SET last_seen_scan=excluded.last_seen_scan, "
                    "status=excluded.status, severity=excluded.severity",
                    (
                        fp,
                        finding.get("rule_id"),
                        finding.get("severity"),
                        finding.get("title"),
                        finding.get("message"),
                        finding.get("remediation"),
                        finding.get("confidence"),
                        scan_id,
                        scan_id,
                        finding.get("status", "new"),
                    ),
                )
                location = finding.get("location") or {}
                conn.execute(
                    "INSERT OR REPLACE INTO scan_findings("
                    "scan_id, fingerprint, status, severity, rule_id, path, line, finding_json, "
                    "provenance_class, gateability"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        scan_id,
                        fp,
                        finding.get("status", "new"),
                        finding.get("severity"),
                        finding.get("rule_id"),
                        location.get("path"),
                        location.get("line_start"),
                        json.dumps(finding, sort_keys=True, default=str),
                        finding.get("provenance_class"),
                        finding.get("gateability"),
                    ),
                )

            _persist_tool_surface(conn, manifest, scan_id, stats)
            _persist_components(conn, manifest, scan_id)

            recurring_risks = _persist_finding_lifecycle(
                conn, manifest.get("findings") or [], scan_id,
                known_fps, previous_fps,
            )
            stats["recurring_risks"] = recurring_risks

            conn.execute(
                "INSERT OR REPLACE INTO policy_decisions(scan_id, outcome, reasons_json) VALUES (?, ?, ?)",
                (scan_id, policy.get("outcome"), json.dumps(policy.get("reasons") or [])),
            )
            for match in policy.get("matches") or []:
                conn.execute(
                    "INSERT INTO policy_matches(scan_id, policy_id, action, message, matched_json) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        scan_id,
                        match.get("policy_id"),
                        match.get("action"),
                        match.get("message"),
                        json.dumps(match.get("matched") or [], default=str),
                    ),
                )
    except sqlite3.Error as exc:
        raise RegistryError(f"Failed to persist scan {scan_id}: {exc}") from exc

    return stats


def _persist_components(conn, manifest, scan_id):
    """Persist component snapshots from the manifest into the registry.

    Components are stored in the ``component_snapshots`` table (schema v3+)
    with first_seen/last_seen tracking for freshness queries and
    content_hash for accurate change detection.
    """
    components = manifest.get("components") or []
    if not components:
        return

    existing = {}
    for row in conn.execute(
        "SELECT component_type, file_path, last_seen_scan, content_hash FROM component_snapshots"
    ).fetchall():
        key = (row["component_type"], row["file_path"])
        existing[key] = (row["last_seen_scan"], row["content_hash"])

    for comp in components:
        comp_type = comp.get("type") or "unknown"
        comp_path = comp.get("path") or comp.get("file") or ""
        comp_name = comp.get("name") or ""
        comp_subtype = comp.get("subtype") or ""
        comp_source = comp.get("source") or ""
        comp_line = comp.get("line")
        comp_hash = comp.get("content_hash")
        data_json = json.dumps(comp, sort_keys=True, default=str)
        key = (comp_type, comp_path)
        prev = existing.get(key)
        first_seen = prev[0] if prev else scan_id
        conn.execute(
            "INSERT OR REPLACE INTO component_snapshots("
            "scan_id, component_type, component_subtype, name, file_path, "
            "source, line, data_json, first_seen_scan, last_seen_scan, content_hash"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                scan_id,
                comp_type,
                comp_subtype,
                comp_name,
                comp_path,
                comp_source,
                comp_line,
                data_json,
                first_seen,
                scan_id,
                comp_hash,
            ),
        )


def _persist_finding_lifecycle(conn, findings, scan_id, known_fps, previous_fps):
    """Track finding lifecycle events and return recurring-risk escalations.

    For each finding, emits a lifecycle event into the ``finding_lifecycle``
    table and returns a list of ``ESC_RECURRING_RISK`` escalation dicts for
    findings that were previously resolved and have reappeared.

    Lifecycle events:
    - ``introduced`` — fingerprint seen for the first time
    - ``persisting`` — fingerprint seen in the previous scan and still present
    - ``resolved`` — fingerprint was in the previous scan but is absent now
    - ``reopened`` — fingerprint was absent in the previous scan but seen earlier
    """
    recurring_risks = []
    current_fps = set()
    for finding in findings or []:
        fp = finding.get("fingerprint")
        if not fp:
            continue
        current_fps.add(fp)
        status = finding.get("status", "new")
        location = finding.get("location") or {}
        if status == "regressed":
            # Was absent in previous scan but seen earlier — reopened
            event = "reopened"
            # Check if the finding was previously resolved
            prev = conn.execute(
                "SELECT event FROM finding_lifecycle WHERE fingerprint = ? "
                "ORDER BY id DESC LIMIT 1",
                (fp,),
            ).fetchone()
            previous_event = prev["event"] if prev else None
            if previous_event == "resolved":
                recurring_risks.append({
                    "fingerprint": fp,
                    "rule_id": finding.get("rule_id"),
                    "severity": finding.get("severity"),
                    "message": finding.get("message"),
                    "file": location.get("path"),
                    "line": location.get("line_start"),
                })
        elif status == "existing":
            event = "persisting"
            previous_event = None
        elif fp not in known_fps:
            event = "introduced"
            previous_event = None
        else:
            # Known fingerprint with status not matching above branches;
            # treat as persisting (defensive fallback for unexpected statuses).
            event = "persisting"
            previous_event = None

        conn.execute(
            "INSERT INTO finding_lifecycle("
            "fingerprint, scan_id, event, previous_event, rule_id, "
            "severity, file_path, line, message, created_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                fp,
                scan_id,
                event,
                previous_event,
                finding.get("rule_id"),
                finding.get("severity"),
                location.get("path"),
                location.get("line_start"),
                finding.get("message"),
                utc_now_iso(),
            ),
        )

        # Update findings table status for lifecycle tracking
        if event == "reopened":
            conn.execute(
                "UPDATE findings SET status = 'reopened' WHERE fingerprint = ?",
                (fp,),
            )

    # Emit resolved events for fingerprints that were in the previous scan
    # but are absent from the current scan.
    if previous_fps is not None:
        resolved_fps = previous_fps - current_fps
        for fp in sorted(resolved_fps):
            # Get the last known finding details from the findings table
            last = conn.execute(
                "SELECT rule_id, severity, title, message FROM findings "
                "WHERE fingerprint = ? ORDER BY last_seen_scan DESC LIMIT 1",
                (fp,),
            ).fetchone()
            if not last:
                # Try to get from the most recent lifecycle row
                last = conn.execute(
                    "SELECT rule_id, severity, message FROM finding_lifecycle "
                    "WHERE fingerprint = ? ORDER BY id DESC LIMIT 1",
                    (fp,),
                ).fetchone()
            if last:
                rule_id = last["rule_id"]
                severity = last["severity"]
                message = last["message"]
            else:
                # Fallback: we cannot fabricate values, skip this fingerprint
                continue

            # Get the last known location from scan_findings
            loc = conn.execute(
                "SELECT path, line FROM scan_findings "
                "WHERE fingerprint = ? ORDER BY scan_id DESC LIMIT 1",
                (fp,),
            ).fetchone()
            file_path = loc["path"] if loc else None
            line = loc["line"] if loc else None

            # Get the actual previous lifecycle event (not hardcoded)
            prev_event_row = conn.execute(
                "SELECT event FROM finding_lifecycle "
                "WHERE fingerprint = ? ORDER BY id DESC LIMIT 1",
                (fp,),
            ).fetchone()
            previous_event = prev_event_row["event"] if prev_event_row else None

            conn.execute(
                "INSERT INTO finding_lifecycle("
                "fingerprint, scan_id, event, previous_event, rule_id, "
                "severity, file_path, line, message, created_at"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    fp,
                    scan_id,
                    "resolved",
                    previous_event,
                    rule_id,
                    severity,
                    file_path,
                    line,
                    message,
                    utc_now_iso(),
                ),
            )

            # Update findings table status
            conn.execute(
                "UPDATE findings SET status = 'resolved' WHERE fingerprint = ?",
                (fp,),
            )

    return recurring_risks
