"""JSON report writer.

Writes the full scan report as pretty-printed JSON for machine
consumption and integration with external tooling.
"""

import json
import os
import stat
import tempfile
import time

from safeai.kya.util import redact_document

REPORT_SCHEMA_VERSION = "1.0.0"


#: Waits between attempts to move the finished file into place. On Windows
#: the move fails while another process (an editor, a virus scanner, a
#: parallel writer) has the target open.
_REPLACE_DELAYS = (0.05, 0.1, 0.2, 0.4, 0.8)


def _target_mode(path):
    """Permissions the report would get from a plain ``open(path, "w")``."""
    try:
        return stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        umask = os.umask(0)
        os.umask(umask)
        return 0o666 & ~umask


def _replace(tmp, path):
    for delay in _REPLACE_DELAYS + (None,):
        try:
            os.replace(tmp, path)
            return True
        except PermissionError:
            if delay is None:
                return False
            time.sleep(delay)
    return False


def dump_json_atomic(obj, path):
    """Write ``obj`` as indented JSON to ``path``, all or nothing.

    The document is serialised before the file is touched, so a value
    that cannot be serialised leaves any earlier file at ``path``
    unchanged instead of a truncated one that a consumer could mistake
    for a report.
    """
    write_text_atomic(json.dumps(obj, indent=2), path)


def write_text_atomic(text, path, newline=None):
    """Write ``text`` to ``path`` through a temporary file.

    The file is written in the same directory and moved into place, with
    the permissions a plain write would give. If the target stays locked
    (Windows), the text is written to it directly. ``newline`` is passed
    to ``open``.
    """
    directory = os.path.dirname(os.path.abspath(path))
    mode = _target_mode(path)
    fd, tmp = tempfile.mkstemp(prefix=".safeai-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline=newline) as fh:
            fh.write(text)
        os.chmod(tmp, mode)
        if _replace(tmp, path):
            return
        with open(path, "w", encoding="utf-8", newline=newline) as fh:
            fh.write(text)
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


def write_json(report, path):
    """Write the JSON report, with secrets masked for callers of the Python API too."""
    dump_json_atomic(redact_document(report), path)
