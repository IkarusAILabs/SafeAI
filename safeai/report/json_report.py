"""JSON report writer.

Writes the full scan report as pretty-printed JSON for machine
consumption and integration with external tooling.
"""

import json
import os
import tempfile


def dump_json_atomic(obj, path):
    """Write ``obj`` as indented JSON to ``path``, all or nothing.

    The document is serialised before the file is touched and written
    through a temporary file in the same directory, then moved into
    place. A value that cannot be serialised, or a failed write, leaves
    any earlier file at ``path`` unchanged instead of a truncated one
    that a consumer could mistake for a report.
    """
    text = json.dumps(obj, indent=2)
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".safeai-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def write_json(report, path):
    dump_json_atomic(report, path)
