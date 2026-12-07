# Agent-to-dependency attribution interface (ROADMAP D-3)

Two versioned JSON documents per pull request, exchanged as files between
SafeAI and OpenPulse, with no code dependency between the tools:

* `safeai.agent-dependency-routes` — written by SafeAI: which agent held
  which dependency route (the v2.9 `dependency` authority dimension,
  `safeai/analysis/package_managers.py`) and which dependency files changed.
* `openpulse.dependency-change-evidence` — written by OpenPulse: its
  evidence about the changed dependencies.

SafeAI states only that an agent *could* and *did* change dependencies;
judging the packages stays OpenPulse's.

`v0.1/` is a byte-for-byte copy of OpenPulse's
`schemas/agent-interface/v0.1/` (OpenPulse commit
`beac8360cb6d25688daf8b5ad3d798a26b86e63c`, IkarusAILabs/OpenPulse#381;
`dependency-change-evidence.schema.json` from
`9898f9577e749ed2b9dd85f7ee235ce81ac08653`, IkarusAILabs/OpenPulse#394,
which adds the `not_inspected` agreement value).
The design is OpenPulse's `docs/AGENT_ATTRIBUTION_INTERFACE.md`. Each
repository keeps one canonical copy; `tests/test_agent_interface_schemas.py`
pins the copy's digests and checks that the route vocabulary still matches
what SafeAI emits, so neither side drifts alone. Change these files only
together with OpenPulse, then update the pinned digests.
