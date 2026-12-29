"""Capabilities come from what a configuration sets up, not from its prose."""

import pytest
import yaml

from safeai.analysis.config_text import settings_text
from safeai.frameworks.azure_foundry.parser import AzureFoundryParser
from safeai.frameworks.dify.parser import DifyParser


def _capabilities(parser, content):
    assert parser.detect("agent.yaml", content)
    return {c["name"] for c in parser.parse("agent.yaml", content)["capabilities"]}


def _node(**data):
    return yaml.safe_dump({
        "app": {"name": "researcher", "mode": "workflow"},
        "workflow": {"graph": {"nodes": [{"id": "1", "data": data}]}},
    })


@pytest.mark.parametrize("prose", [
    {"app": {"description": "Answers questions about http APIs and SQL databases"}},
    {"app": {"name": "http-api-helper"}},
    {"app": {}, "tools": [{"name": "read_notes", "description": "Never makes an http request"}]},
    {"app": {}, "model_config": {"pre_prompt": "Do not execute shell commands."}},
    {"app": {}, "workflow": {"graph": {"nodes": [{"data": {
        "type": "llm", "title": "Fetch", "desc": "Explains the API",
        "prompt_template": [{"role": "system", "text": "Never run a shell command."}]}}]}}},
])
def test_dify_prose_gives_no_capability(prose):
    assert _capabilities(DifyParser(), yaml.safe_dump(prose)) == set()


@pytest.mark.parametrize("content,expected", [
    (_node(type="http-request", method="get", url="https://notes.example.com"), "external_apis"),
    (_node(type="code", code="import subprocess\nsubprocess.run(cmd)"), "shell"),
    (_node(type="tool", provider_name="postgres", tool_name="run_query"), "databases"),
    ("app: {}\ntools:\n  - name: http_get\n", "external_apis"),
    ("app: {}\ntools:\n  - shell\n", "shell"),
])
def test_dify_settings_give_the_capability(content, expected):
    assert _capabilities(DifyParser(), content) == {expected}


@pytest.mark.parametrize("content", [
    "name: researcher\ndescription: Azure AI Foundry agent\ntools: [read_notes]\n",
    "name: azure_helper\ntools: [read_notes]\n",
    "name: helper\ninstructions: Explain Azure to the user.\n",
    "# Runs on Azure\nname: helper\ntools: [read_notes]\n",
])
def test_azure_prose_gives_no_capability_and_keeps_the_agent(content):
    assert _capabilities(AzureFoundryParser(), content) == set()


@pytest.mark.parametrize("content", [
    "name: a\ndeployment: azure-openai-gpt4\ntools: [read_notes]\n",
    "name: a\ntools:\n  - type: azure_ai_search\n",
    "name: a\ntools:\n  - name: azure_function\n",
    "name: a\ninstructions: Help.\nendpoint: https://x.services.ai.azure.com\n",
    "name: a\ntools: [t]\nazure:\n  project: p\n",
])
def test_azure_settings_give_cloud_service(content):
    assert _capabilities(AzureFoundryParser(), content) == {"cloud_service"}


def test_settings_text_ends_on_yaml_aliases():
    loop = yaml.safe_load("a: &a\n  url: http://x\n  again: *a\n")
    assert "http://x" in settings_text(loop)
    nested = "a0: &a0 [http]\n" + "".join(
        f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 9)}]\n" for i in range(1, 30))
    assert settings_text(yaml.safe_load(nested)).count("http") == 1
