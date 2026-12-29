import pytest

from safeai.analyzers.capability.analyzer import CapabilityAnalyzer


def _run_analyzer(code, rules=None):
    file_cache = {"test.py": code}
    rules = rules or [
        {"id": "CAP_docker", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_kubernetes", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_redis", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_s3", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_slack", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_ms_teams", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_email", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_jira", "severity": "low", "owasp_llm": "LLM06"},
        {"id": "CAP_browser_playwright", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_browser_selenium", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_browser_use", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_gcp", "severity": "medium", "owasp_llm": "LLM06"},
    ]
    analyzer = CapabilityAnalyzer()
    return analyzer.run(file_cache, rules)


def test_docker_import():
    findings = _run_analyzer("import docker\nclient = docker.DockerClient()\n")
    assert any(f["rule_id"] == "CAP_docker" for f in findings)


def test_docker_from_import():
    findings = _run_analyzer("from docker import DockerClient\n")
    assert any(f["rule_id"] == "CAP_docker" for f in findings)


def test_kubernetes_import():
    findings = _run_analyzer("from kubernetes import client\nclient.list_namespaced_pod('default')\n")
    assert any(f["rule_id"] == "CAP_kubernetes" for f in findings)


def test_kubernetes_config():
    findings = _run_analyzer("from kubernetes.config import load_kube_config\n")
    assert any(f["rule_id"] == "CAP_kubernetes" for f in findings)


def test_redis_import():
    findings = _run_analyzer("import redis\nr = redis.Redis(host='localhost')\n")
    assert any(f["rule_id"] == "CAP_redis" for f in findings)


def test_redis_client():
    findings = _run_analyzer("from redis import StrictRedis\nr = StrictRedis()\n")
    assert any(f["rule_id"] == "CAP_redis" for f in findings)


@pytest.mark.parametrize("code", [
    'import boto3\ns3 = boto3.client("s3")\n',
    "import boto3\ns3 = boto3.client('s3')\n",
    'import boto3\ns3 = boto3.resource("s3")\n',
    "import boto3\ns3 = boto3.resource('s3')\n",
    'import boto3\ns3 = boto3.client(service_name="s3")\n',
    "import boto3\ns3 = boto3.resource(region_name='us-east-1', service_name='s3')\n",
    'import boto3\ns3 = boto3.Session().client("s3")\n',
    "import boto3\ns3 = boto3.Session(profile_name='prod').resource('s3')\n",
    "from boto3 import resource\ns3 = resource('s3')\n",
    "from boto3 import client\ns3 = client('s3')\n",
    'const s3 = new S3Client({ region: "us-east-1" });\n',
    "s3.put_object(Bucket='b', Key='k', Body=b'x')\n",
    "s3.get_object(Bucket='b', Key='k')\n",
])
def test_s3_detected(code):
    findings = [f for f in _run_analyzer(code) if f["rule_id"] == "CAP_s3"]
    assert findings


@pytest.mark.parametrize("code", [
    "import boto3\n",
    "from boto3 import client, resource\n",
    'import boto3\nclient = boto3.client("bedrock-runtime")\n',
    'import boto3\ndb = boto3.resource("dynamodb")\n',
    'import boto3\nses = boto3.client("ses")\n',
    'import boto3\nclient = boto3.Session().client("bedrock-runtime")\n',
    'import boto3\nclient = boto3.client(service)\n',
    'import boto3\nclient = boto3.client("sts", role_session_name="s3")\n',
])
def test_non_s3_boto3_is_not_reported_as_s3(code):
    assert all(f["rule_id"] != "CAP_s3" for f in _run_analyzer(code))


def test_slack_sdk():
    findings = _run_analyzer("from slack_sdk import WebClient\nclient = WebClient(token='xoxb-...')\n")
    assert any(f["rule_id"] == "CAP_slack" for f in findings)


def test_slack_socket():
    findings = _run_analyzer("from slack import SocketModeClient\n")
    assert any(f["rule_id"] == "CAP_slack" for f in findings)


def test_jira_import():
    findings = _run_analyzer("from jira import JIRA\njira = JIRA(server='https://example.atlassian.net')\n")
    assert any(f["rule_id"] == "CAP_jira" for f in findings)


@pytest.mark.parametrize("line", [
    "import smtplib",
    "import os, smtplib as mail",
    "    import smtplib",
    "from smtplib import SMTP_SSL",
    "smtplib.SMTP('mail.example.com').send_message(message)",
    "import aiosmtplib",
    "import sendgrid",
    "from sendgrid.helpers.mail import Mail",
    "client = SendGridAPIClient(key)",
    "import resend",
    "from resend import Emails",
    "resend.Emails.send(params)",
    'import sgMail from "@sendgrid/mail";',
    "const { Resend } = require('resend');",
    "service.users().messages().send(userId='me', body=body).execute()",
    "SCOPES = ['https://www.googleapis.com/auth/gmail.send']",
])
def test_sending_email(line):
    findings = [f for f in _run_analyzer(line + "\n") if f["rule_id"] == "CAP_email"]
    assert [(f["severity"], f["affected_capability"]) for f in findings] == [("medium", "Email")]


@pytest.mark.parametrize("line", [
    "resend_count = 3",
    "resend = True",
    "resend(code)",
    "from app.codes import resend",
    "import resender",
    "import email",
    "from email.message import EmailMessage",
    "import imaplib",
    "SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']",
    "service.users().messages().list(userId='me').execute()",
    "bot.messages.send(text)",
])
def test_an_email_lookalike_is_not_reported(line):
    assert all(f["rule_id"] != "CAP_email" for f in _run_analyzer(line + "\n"))


def test_teams_import():
    findings = _run_analyzer("import teams\nclient = teams.TeamsClient()\n")
    assert any(f["rule_id"] == "CAP_ms_teams" for f in findings)


def test_teams_from_import():
    findings = _run_analyzer("from teams import TeamsClient\nclient = TeamsClient(token='abc')\n")
    assert any(f["rule_id"] == "CAP_ms_teams" for f in findings)


def test_teams_sdk_reference():
    findings = _run_analyzer("from teams_sdk import TeamsClient\nclient = TeamsClient(token='abc')\n")
    assert any(f["rule_id"] == "CAP_ms_teams" for f in findings)


def test_teams_name_is_not_a_false_positive_on_substrings():
    findings = _run_analyzer("myteamscore = 42\nprint(myteamscore)\n")
    assert all(f["rule_id"] != "CAP_ms_teams" for f in findings)


def test_jira_client():
    findings = _run_analyzer("import jira\njira.Client()\n")
    assert any(f["rule_id"] == "CAP_jira" for f in findings)


def test_browser_playwright():
    findings = _run_analyzer("from playwright.sync_api import sync_playwright\n")
    assert any(f["rule_id"] == "CAP_browser_playwright" for f in findings)


def test_browser_selenium():
    findings = _run_analyzer("from selenium import webdriver\n")
    assert any(f["rule_id"] == "CAP_browser_selenium" for f in findings)


def test_browser_use():
    findings = _run_analyzer("from browser_use import Agent\n")
    assert any(f["rule_id"] == "CAP_browser_use" for f in findings)


def test_gcp_cloud():
    findings = _run_analyzer("from google.cloud import storage\nclient = storage.Client()\n")
    assert any(f["rule_id"] == "CAP_gcp" for f in findings)


def test_gcp_bigquery():
    findings = _run_analyzer("from google.cloud import bigquery\nclient = bigquery.Client()\n")
    assert any(f["rule_id"] == "CAP_gcp" for f in findings)


def test_no_false_positive_on_unrelated_code():
    findings = _run_analyzer("import os\nprint('hello')\n")
    new_caps = {f["rule_id"] for f in findings if f["rule_id"].startswith("CAP_")}
    assert new_caps <= {"CAP_filesystem"}, "unrelated code should not trigger new capabilities"


def test_multiple_capabilities():
    code = (
        "import docker\n"
        "import redis\n"
        "from slack_sdk import WebClient\n"
    )
    findings = _run_analyzer(code)
    rule_ids = {f["rule_id"] for f in findings}
    assert "CAP_docker" in rule_ids
    assert "CAP_redis" in rule_ids
    assert "CAP_slack" in rule_ids


def test_deduplication_same_line():
    code = "import docker\n"
    findings = _run_analyzer(code)
    docker_findings = [f for f in findings if f["rule_id"] == "CAP_docker"]
    assert len(docker_findings) == 1
