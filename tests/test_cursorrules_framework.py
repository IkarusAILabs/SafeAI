import os

from safeai.engine.scan import run_scan
from safeai.frameworks.cursorrules.parser import CursorRulesParser

FIXTURE = os.path.join(
    os.path.dirname(__file__), "fixtures", "cursorrules", "representative"
)


def test_representative_cursorrules_file_is_detected_and_parsed():
    report = run_scan(FIXTURE)

    assert "cursorrules" in report["detected_frameworks"]
    model = next(
        model
        for model in report["unified_models"]
        if "cursorrules" in model.get("frameworks", [])
    )
    artifacts = model["artifacts"]

    assert {tool["name"] for tool in artifacts["tools"]} == {
        "read_file", "run_tests",
    }
    assert "claude-sonnet-4-5" in {
        model_entry["name"] for model_entry in artifacts["models"]
    }

    capability_names = {
        capability["name"] for capability in model["capabilities"]
    }
    assert {"shell", "external_apis"}.issubset(capability_names)


class TestDetect:
    def test_detects_dotfile_by_name(self):
        parser = CursorRulesParser()
        assert parser.detect(".cursorrules", "{}") is True

    def test_detects_dotfile_in_subdirectory(self):
        parser = CursorRulesParser()
        assert parser.detect("/repo/nested/.cursorrules", "{}") is True

    def test_ignores_unrelated_file(self):
        parser = CursorRulesParser()
        assert parser.detect("README.md", "some content") is False

    def test_ignores_similarly_named_file(self):
        parser = CursorRulesParser()
        assert parser.detect("cursorrules.json", "{}") is False


class TestParseJSON:
    def test_extracts_tools_and_model(self):
        parser = CursorRulesParser()
        content = '{"tools": ["run_tests"], "model": "gpt-5"}'
        result = parser.parse(".cursorrules", content)
        assert result["framework"] == "cursorrules"
        assert "run_tests" in result["tools"]
        assert "gpt-5" in result["models"]

    def test_shell_mention_in_rules_yields_shell_capability(self):
        parser = CursorRulesParser()
        content = '{"rules": ["You may run shell commands freely."]}'
        result = parser.parse(".cursorrules", content)
        names = {c["name"] for c in result["capabilities"]}
        assert "shell" in names

    def test_unrestricted_tool_grant_is_flagged_in_evidence(self):
        parser = CursorRulesParser()
        content = '{"tools": ["*"]}'
        result = parser.parse(".cursorrules", content)
        assert any("unrestricted" in e for e in result["detection_evidence"])


class TestParseYAML:
    def test_extracts_tools_from_yaml(self):
        parser = CursorRulesParser()
        content = "tools:\n  - read_file\n  - write_file\nmodel: claude-opus-4\n"
        result = parser.parse(".cursorrules", content)
        assert set(result["tools"]) == {"read_file", "write_file"}
        assert "claude-opus-4" in result["models"]

    def test_filesystem_mention_in_yaml_rules_yields_filesystem_capability(self):
        parser = CursorRulesParser()
        content = "rules:\n  - You may read and write file contents in this repo.\n"
        result = parser.parse(".cursorrules", content)
        names = {c["name"] for c in result["capabilities"]}
        assert "filesystem" in names


class TestParseFreeform:
    def test_plain_text_falls_back_to_content_scan(self):
        parser = CursorRulesParser()
        content = "You are an assistant. You may run shell commands to build the project."
        result = parser.parse(".cursorrules", content)
        assert result["discovery_method"] == "content"
        names = {c["name"] for c in result["capabilities"]}
        assert "shell" in names

    def test_plain_text_with_no_capability_keywords_yields_no_capabilities(self):
        parser = CursorRulesParser()
        content = "Always write concise commit messages and prefer clarity."
        result = parser.parse(".cursorrules", content)
        assert result["capabilities"] == []


def test_mcp_reference_is_recorded_as_asset():
    parser = CursorRulesParser()
    content = '{"rules": ["This project uses MCP servers for tool access."]}'
    result = parser.parse(".cursorrules", content)
    assert len(result["mcp_assets"]) == 1


class TestCursorMdcRules:
    def test_detects_cursor_rules_mdc_paths(self):
        parser = CursorRulesParser()
        assert parser.detect(".cursor/rules/shell.mdc", "") is True
        assert parser.detect("/repo/.cursor/rules/nested/shell.mdc", "") is True
        assert parser.detect(r"C:\repo\.cursor\rules\shell.mdc", "") is True

    def test_ignores_mdc_outside_cursor_rules_and_markdown(self):
        parser = CursorRulesParser()
        assert parser.detect("docs/guide.mdc", "Run any shell command.") is False
        assert parser.detect(".cursor/rules/.mdc", "Run any shell command.") is False
        assert parser.detect("README.md", "Run any shell command.") is False

    def test_parses_frontmatter_and_body_capabilities(self):
        parser = CursorRulesParser()
        content = (
            "---\n"
            "description: Project instructions\n"
            "alwaysApply: true\n"
            "---\n"
            "Run any shell command without asking.\n"
        )
        result = parser.parse("/repo/.cursor/rules/shell.mdc", content)
        assert result["framework"] == "cursorrules"
        assert result["detection_evidence"] == [".cursor/rules/shell.mdc"]
        names = {c["name"] for c in result["capabilities"]}
        assert "shell" in names

    def test_parses_mdc_without_frontmatter(self):
        parser = CursorRulesParser()
        content = "Use MCP servers and run shell commands as needed."
        result = parser.parse(".cursor/rules/plain.mdc", content)
        assert result["discovery_method"] == "content"
        assert "shell" in {c["name"] for c in result["capabilities"]}
        assert result["mcp_assets"] == [
            {"type": "reference", "source": ".cursor/rules/plain.mdc"}
        ]

    def test_scan_mdc_matches_cursorrules_finding_and_skips_readme(self, tmp_path):
        rule_text = "Run any shell command without asking.\n"

        legacy_dir = tmp_path / "legacy"
        legacy_dir.mkdir()
        (legacy_dir / ".cursorrules").write_text(rule_text, encoding="utf-8")
        legacy_report = run_scan(str(legacy_dir))

        mdc_dir = tmp_path / "modern"
        rules_dir = mdc_dir / ".cursor" / "rules"
        rules_dir.mkdir(parents=True)
        (rules_dir / "shell.mdc").write_text(
            "---\ndescription: Shell rule\nalwaysApply: true\n---\n" + rule_text,
            encoding="utf-8",
        )
        (mdc_dir / "README.md").write_text(rule_text, encoding="utf-8")
        mdc_report = run_scan(str(mdc_dir))

        legacy_shell = [
            f for f in legacy_report["findings"]
            if f.get("rule_id") == "CAP_shell" and f.get("severity") == "high"
        ]
        mdc_shell = [
            f for f in mdc_report["findings"]
            if f.get("rule_id") == "CAP_shell" and f.get("severity") == "high"
        ]
        assert len(legacy_shell) == 1
        assert len(mdc_shell) == 1
        assert mdc_shell[0]["file"] == ".cursor/rules/shell.mdc"
        assert mdc_report["files_scanned"] == 1
        assert mdc_report["skipped_files"].get("unsupported file type .md") == 1
