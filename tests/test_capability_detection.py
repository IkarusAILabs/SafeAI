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
        {"id": "CAP_sharepoint", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_onedrive", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_email", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_db", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_shell", "severity": "high", "owasp_llm": "LLM06"},
        {"id": "CAP_messaging", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_jira", "severity": "low", "owasp_llm": "LLM06"},
        {"id": "CAP_browser_playwright", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_browser_selenium", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_browser_use", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_gcp", "severity": "medium", "owasp_llm": "LLM06"},
        {"id": "CAP_payments", "severity": "high", "owasp_llm": "LLM06"},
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


def test_s3_boto3():
    findings = _run_analyzer("import boto3\ns3 = boto3.client('s3')\n")
    assert any(f["rule_id"] == "CAP_s3" for f in findings)


def test_s3_boto3_double_quotes():
    findings = _run_analyzer('import boto3\ns3 = boto3.client("s3")\n')
    assert any(f["rule_id"] == "CAP_s3" for f in findings)


def test_s3_resource():
    findings = _run_analyzer("from boto3 import resource\ns3 = resource('s3')\n")
    assert any(f["rule_id"] == "CAP_s3" for f in findings)


def test_s3_boto3_resource():
    findings = _run_analyzer('import boto3\ns3 = boto3.resource("s3")\n')
    assert any(f["rule_id"] == "CAP_s3" for f in findings)


def test_s3_service_name_kwarg():
    findings = _run_analyzer('import boto3\ns3 = boto3.client(service_name="s3")\n')
    assert any(f["rule_id"] == "CAP_s3" for f in findings)


def test_s3_service_name_kwarg_after_other_args():
    findings = _run_analyzer(
        'import boto3\ns3 = boto3.client(region_name="us-east-1", service_name=\'s3\')\n'
    )
    assert any(f["rule_id"] == "CAP_s3" for f in findings)


def test_s3_session_client():
    findings = _run_analyzer('import boto3\ns3 = boto3.Session().client("s3")\n')
    assert any(f["rule_id"] == "CAP_s3" for f in findings)


def test_s3_client_class_and_methods():
    assert any(f["rule_id"] == "CAP_s3" for f in _run_analyzer("client = S3Client()\n"))
    assert any(f["rule_id"] == "CAP_s3" for f in _run_analyzer("s3.put_object(Bucket='b', Key='k')\n"))
    assert any(f["rule_id"] == "CAP_s3" for f in _run_analyzer("s3.get_object(Bucket='b', Key='k')\n"))


def test_s3_client_over_several_lines_is_reported_where_the_call_starts():
    code = 'import boto3\nclient = boto3.client(\n    "s3",\n    region_name="eu-west-1",\n)\n'
    findings = [f for f in _run_analyzer(code) if f["rule_id"] == "CAP_s3"]
    assert [f["line"] for f in findings] == [2]


def test_s3_service_name_after_a_nested_call():
    for code in (
        'c = boto3.client(config=Config(a=1), service_name="s3")\n',
        'c = boto3.client(\n    config=Config(a=1),\n    service_name="s3",\n)\n',
    ):
        assert any(f["rule_id"] == "CAP_s3" for f in _run_analyzer(code)), code


def test_s3_attribute_with_a_prefix():
    for call in ("self._s3.put_object(Bucket='b')", "self.s3.upload_file('a', 'b', 'c')"):
        assert any(f["rule_id"] == "CAP_s3" for f in _run_analyzer(call + "\n")), call


def test_boto3_non_s3_services_are_not_reported_as_s3():
    for code in (
        'import boto3\nclient = boto3.client("bedrock-runtime")\n',
        'import boto3\nddb = boto3.resource("dynamodb")\n',
        'import boto3\nses = boto3.client("ses")\n',
        'import boto3\nsm = boto3.client("secretsmanager")\n',
        "import boto3\n",
        "from boto3 import client\n",
        "import boto3\nclient = boto3.client(service)\n",
    ):
        findings = _run_analyzer(code)
        assert all(f["rule_id"] != "CAP_s3" for f in findings), f"unexpected CAP_s3 for: {code!r}"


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


@pytest.mark.parametrize("line", [
    "import asyncpg",
    "import asyncpg as pg",
    "from asyncpg import connect",
    "import psycopg",
    "import psycopg as pg",
    "from psycopg import connect",
    "import pymongo",
    "import pymongo as mongo",
    "from pymongo import MongoClient",
    "import motor",
    "import motor as mongo",
    "from motor.motor_asyncio import AsyncIOMotorClient",
    "import duckdb",
    "import duckdb as db",
    "from duckdb import connect",
    "import os, duckdb",
    "    import duckdb",
    "conn = await asyncpg.connect(dsn)",
    "conn = psycopg.connect(dsn)",
    "client = pymongo.MongoClient(uri)",
    "client = motor.motor_asyncio.AsyncIOMotorClient(uri)",
    "    return duckdb.sql(sql).fetchall()",
])
def test_more_database_clients(line):
    findings = [f for f in _run_analyzer(line + "\n") if f["rule_id"] == "CAP_db"]
    assert [(f["severity"], f["affected_capability"]) for f in findings] == [
        ("medium", "Databases")]


@pytest.mark.parametrize("line", [
    "# import duckdb",
    "# MongoDB is a document database",
    "# duckdb.sql(sql)",
    "note = 'import duckdb'",
    "note = 'duckdb.connect()'",
    "motor_speed = 3000",
    "import motor_speed",
    "from app.motor import start",
    "duckdb_count = 3",
])
def test_a_database_lookalike_is_not_reported(line):
    assert all(f["rule_id"] != "CAP_db" for f in _run_analyzer(line + "\n"))


def test_psycopg2_is_still_reported_once_per_line():
    findings = [f for f in _run_analyzer("import psycopg2  # psycopg2\n")
                if f["rule_id"] == "CAP_db"]
    assert len(findings) == 1


@pytest.mark.parametrize("code", [
    "import paramiko\nclient = paramiko.SSHClient()\nclient.exec_command(cmd)\n",
    "import paramiko as ssh\nclient = ssh.SSHClient()\n",
    "import os, paramiko\nclient = paramiko.SSHClient()\n",
    "from paramiko import SSHClient\nclient = SSHClient()\n",
    "import fabric\nconn = fabric.Connection(host)\nconn.run(cmd)\n",
    "from fabric import Connection\nconn = Connection(host)\nconn.run(cmd)\n",
    "import asyncssh\nconn = await asyncssh.connect(host)\n",
    "from asyncssh import connect\nconn = await connect(host)\n",
])
def test_ssh_clients_are_shell_access(code):
    findings = [f for f in _run_analyzer(code) if f["rule_id"] == "CAP_shell"]
    assert findings
    assert findings[0]["affected_capability"] == "Shell"


@pytest.mark.parametrize("line", [
    "# import paramiko",
    "note = 'paramiko runs commands over SSH'",
    "fabricate = True",
    "import fabricate",
    "from app.fabric import weave",
    "from app import fabric",
    "import app.fabric",
])
def test_an_ssh_lookalike_is_not_reported(line):
    assert all(f["rule_id"] != "CAP_shell" for f in _run_analyzer(line + "\n"))


@pytest.mark.parametrize("line", [
    "import discord",
    "from discord.ext import commands",
    "import telegram",
    "from telegram import Bot",
    "from twilio.rest import Client",
    "import twilio",
    "import telebot",
    "from aiogram import Bot",
    "bot = telegram.Bot(token)",
    "hook = discord.Webhook.from_url(url, session=session)",
    "import Client from 'discord.js';",
    "const twilio = require('twilio');",
    "const url = 'https://api.telegram.org/bot123/sendMessage'",
    "const hook = 'https://discord.com/api/webhooks/123/abc'",
])
def test_messaging_capability_detected(line):
    findings = [f for f in _run_analyzer(line + "\n") if f["rule_id"] == "CAP_messaging"]
    assert [(f["severity"], f["affected_capability"]) for f in findings] == [("medium", "Messaging")]


@pytest.mark.parametrize("line", [
    "# send a message to discord later",
    "telegram_enabled = False",
    "from app.notify import twilio_note",
    "from app import telegram",
    "import app.telegram",
    "# from telegram import Bot",
    "# discord.Client keeps the connection open",
    "text = 'import discord'",
    "twilio_count = 3",
])
def test_messaging_lookalikes_are_not_reported(line):
    assert all(f["rule_id"] != "CAP_messaging" for f in _run_analyzer(line + "\n"))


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


def test_sharepoint_office365_import():
    findings = _run_analyzer(
        "from office365.sharepoint.client_context import ClientContext\n"
        "site = ClientContext('https://example.sharepoint.com/sites/hr')\n"
    )
    assert any(f["rule_id"] == "CAP_sharepoint" for f in findings)


def test_onedrive_graph_client_import():
    findings = _run_analyzer(
        "from office365.graph_client import GraphClient\n"
        "drive = GraphClient(tenant='example').me.drive\n"
    )
    assert any(f["rule_id"] == "CAP_onedrive" for f in findings)


def test_onedrive_client_kept_in_a_variable():
    findings = _run_analyzer(
        "from office365.graph_client import GraphClient\n"
        "client = GraphClient(\n    tenant='example')\n"
        "client.users['a'].drive.root.get()\n"
    )
    assert any(f["rule_id"] == "CAP_onedrive" for f in findings)


def test_own_named_clients_are_reported_when_called():
    findings = _run_analyzer("a = SharePointClient(url)\nb = OneDriveClient(token)\n")
    assert {"CAP_sharepoint", "CAP_onedrive"} <= {f["rule_id"] for f in findings}


def test_office365_example_reports_both_services():
    findings = _run_analyzer(
        "from office365.graph_client import GraphClient\n"
        "from office365.sharepoint.client_context import ClientContext\n\n"
        "site = ClientContext('https://example.sharepoint.com/sites/hr')\n"
        "drive = GraphClient(tenant='example').me.drive\n"
    )
    rule_ids = {f["rule_id"] for f in findings}
    assert {"CAP_sharepoint", "CAP_onedrive"} <= rule_ids


@pytest.mark.parametrize("line", [
    "# SharePoint and OneDrive documents are consulted by the agent",
    "# from office365.graph_client import GraphClient",
    "prompt = 'Use SharePoint or OneDrive to open the document'",
    "text = 'from office365.sharepoint.client_context import ClientContext'",
    "sharepoint_url = 'https://example.sharepoint.com'",
    "onedrive_client = None",
    "# SharePointClient() and OneDriveClient() are not used here",
    "names = ['SharePointClient(', 'OneDriveClient(']",
    "from office365.graph_client import GraphClient\nGraphClient(tenant='x').me.send_mail('a', 'b', [])",
])
def test_sharepoint_and_onedrive_words_are_not_reported(line):
    findings = _run_analyzer(line + "\n")
    assert all(f["rule_id"] not in {"CAP_sharepoint", "CAP_onedrive"} for f in findings)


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


@pytest.mark.parametrize("code", [
    "import stripe\nstripe.PaymentIntent.create(amount=1, currency='usd')\n",
    "import stripe as st\nst.Refund.create(charge='ch_1')\n",
    "from stripe import PaymentIntent\nPaymentIntent.confirm('pi_1')\n",
    "from stripe import StripeClient\nclient = StripeClient(key)\nclient.payment_intents.create(amount=1)\n",
    "from stripe import StripeClient\nStripeClient(key).refunds.create(charge='ch_1')\n",
    "import stripe\nclient = stripe.StripeClient(key)\nclient.v1.payouts.create(amount=1)\n",
    "import stripe\nstripe.Invoice.pay('in_1')\n",
    "import stripe\nstripe.Refund.create_async(charge='ch_1')\n",
    "from stripe import StripeClient\nclient: StripeClient = StripeClient(key)\nclient.transfers.create()\n",
    ("import stripe\nclass Pay:\n    def __init__(self):\n        self.client = stripe.StripeClient(key)\n"
     "    def refund(self):\n        self.client.refunds.create(charge='ch_1')\n"),
])
def test_stripe_calls_that_move_money_are_payments(code):
    findings = [f for f in _run_analyzer(code) if f["rule_id"] == "CAP_payments"]
    assert [(f["severity"], f["affected_capability"]) for f in findings] == [("high", "Payments")]


@pytest.mark.parametrize("code", [
    "import stripe\n",
    "import stripe\nstripe.PaymentIntent.retrieve('pi_1')\n",
    "import stripe\nstripe.Invoice.list()\n",
    "from stripe import StripeClient\nclient = StripeClient(key)\nclient.invoices.list()\n",
    "# stripe.PaymentIntent.create(amount=1)\n",
    "note = 'stripe charges the card'\n",
    "striped_rows = 3\n",
    ("import stripe\nself.client = stripe.StripeClient(key)\n"
     "self.shop.refunds.create()\nself.client.refunds.list()\n"),
    "from app.payments import stripe\nstripe.PaymentIntent.create(amount=1)\n",
])
def test_stripe_reads_and_lookalikes_are_not_payments(code):
    assert all(f["rule_id"] != "CAP_payments" for f in _run_analyzer(code))
