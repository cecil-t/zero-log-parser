import os
import re
import tempfile
from functools import lru_cache
from flask import Flask, request, jsonify, Response
from flask_compress import Compress
from werkzeug.utils import secure_filename

TOKEN = os.environ.get("ZLP_TOKEN", "")
MAX_MB = 32
# several downloads of one board are merged into one log, up to this many
MAX_FILES = 10
# PHP's curl cannot repeat a field name, so it sends file[0], file[1], ...
NUMBERED_FILE_FIELD = re.compile(r"file\[(\d+)\]")

app = Flask(__name__)
Compress(app)
app.config["MAX_CONTENT_LENGTH"] = MAX_MB * 1024 * 1024
app.config['COMPRESS_LEVEL'] = 6  # 1-9, lower = faster/less compression, higher = slower/smaller
app.config['COMPRESS_MIN_SIZE'] = 500  # bytes, skip compressing anything smaller

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"ok": True})


def _git_head(start):
    """The commit SHA checked out in the first git repo found at or above
    start, read from the .git files directly (no git binary needed), or None."""
    d = os.path.abspath(start)
    while True:
        git = os.path.join(d, ".git")
        if os.path.isfile(git):
            # worktree or submodule: ".git" is a file pointing at the real dir
            with open(git) as fh:
                line = fh.read().strip()
            if line.startswith("gitdir:"):
                git = os.path.join(d, line[len("gitdir:"):].strip())
        if os.path.isdir(git):
            break
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent
    with open(os.path.join(git, "HEAD")) as fh:
        head = fh.read().strip()
    if not head.startswith("ref:"):
        return head  # detached HEAD
    ref = head[len("ref:"):].strip()
    # a worktree keeps its HEAD locally but shares refs with the main repo
    common = git
    if os.path.isfile(os.path.join(git, "commondir")):
        with open(os.path.join(git, "commondir")) as fh:
            common = os.path.join(git, fh.read().strip())
    for base in (git, common):
        loose = os.path.join(base, ref)
        if os.path.isfile(loose):
            with open(loose) as fh:
                return fh.read().strip()
    packed = os.path.join(common, "packed-refs")
    if os.path.isfile(packed):
        with open(packed) as fh:
            for line in fh:
                parts = line.split()
                if len(parts) == 2 and parts[1] == ref:
                    return parts[0]
    return None


@lru_cache(maxsize=1)
def _parser_commit():
    """(sha, source) for the parser the app imports. The image is rebuilt
    whenever the parser changes, so this is read once per process."""
    try:
        import zero_log_parser
        sha = _git_head(os.path.dirname(zero_log_parser.__file__))
        if sha:
            return sha, "git"
    except Exception:
        pass
    sha = os.environ.get("ZLP_COMMIT", "").strip()
    if sha:
        return sha, "env"
    return None, None


@app.route("/version", methods=["GET"])
def version():
    sha, source = _parser_commit()
    if not sha:
        return jsonify({"error": "parser commit unknown"}), 500
    return jsonify({"parser_commit": sha, "source": source})


def _uploads():
    """The uploaded files in the order given: the fields file[0], file[1], ...
    by their number, then any repeated "file" fields in the order sent."""
    numbered = []
    for key in request.files.keys():
        m = NUMBERED_FILE_FIELD.fullmatch(key)
        if m:
            numbered += [(int(m.group(1)), f) for f in request.files.getlist(key)]
    numbered.sort(key=lambda kf: kf[0])
    return [f for _, f in numbered] + request.files.getlist("file")


def _saved_name(upload):
    """The name an upload is saved under. It keeps the uploaded name: the
    parser reads a VIN, the log type and the pack from the file name when
    the header has none."""
    name = secure_filename(upload.filename or "")
    if not name.lower().endswith(".bin") or name.lower() == ".bin":
        name = "input.bin"
    return name


def _merge_api():
    """parse_multiple_logs and the error it raises when the files cannot be
    merged, whose message is meant to be shown to the user as is."""
    import zero_log_parser
    try:
        # the installed package loads the parser module as core._standalone
        from zero_log_parser import core
        parser = core._standalone
    except ImportError:
        # zero_log_parser is the parser module itself
        parser = zero_log_parser
    return parser.parse_multiple_logs, parser.MergeRefusedError


def _response(body, fmt, partial):
    mime = {
        "json": "application/json",
        "csv": "text/csv",
        "tsv": "text/tab-separated-values",
        "txt": "text/plain",
    }[fmt]

    resp = Response(body, mimetype=mime)
    resp.headers["X-Parse-Partial"] = "1" if partial else "0"
    return resp


@app.route("/parse", methods=["POST"])
def parse():
    if TOKEN and request.headers.get("X-Auth-Token") != TOKEN:
        return jsonify({"error": "unauthorized"}), 401

    uploads = _uploads()
    if not uploads:
        return jsonify({"error": "no file field"}), 400

    fmt = request.form.get("format", "json")
    if fmt not in ("json", "csv", "tsv", "txt"):
        return jsonify({"error": "bad format"}), 400

    tz = request.form.get("timezone", "America/New_York")

    if len(uploads) > 1:
        return _parse_merged(uploads, fmt, tz)

    # imported here so an import-time failure returns a 500 with a message
    # instead of preventing the whole app from booting
    from zero_log_parser import parse_log

    partial = False

    with tempfile.TemporaryDirectory() as td:
        upload = uploads[0]
        name = _saved_name(upload)
        src = os.path.join(td, name)
        dst = os.path.join(td, "output." + fmt)
        upload.save(src)

        try:
            parse_log(
                bin_file=src,
                output_file=dst,
                output_format=fmt,
                tz_code=tz,
            )
        except Exception as e:
            # the parser writes as it goes, so a crash partway through
            # can still leave usable output. return it and flag it.
            if not (os.path.exists(dst) and os.path.getsize(dst) > 0):
                return jsonify({"error": "parse failed", "detail": str(e)}), 422
            partial = True

        with open(dst, "r", encoding="utf-8", errors="replace") as fh:
            body = fh.read()

    return _response(body, fmt, partial)


def _parse_merged(uploads, fmt, tz):
    """Several downloads of the same board, parsed into one merged log.
    Error bodies are never compressed: Compress skips any status outside 2xx."""
    if len(uploads) > MAX_FILES:
        return jsonify({"error": "Up to %d files can be combined at once." % MAX_FILES}), 413

    names = [_saved_name(u) for u in uploads]
    seen = set()
    for name in names:
        if name in seen:
            return jsonify({"error": "Two of the files have the same name: %s." % name}), 422
        seen.add(name)

    # imported here, as for one file
    parse_multiple_logs, MergeRefusedError = _merge_api()

    partial = False

    with tempfile.TemporaryDirectory() as td:
        srcs = []
        for upload, name in zip(uploads, names):
            src = os.path.join(td, name)
            upload.save(src)
            srcs.append(src)
        dst = os.path.join(td, "output." + fmt)

        try:
            parse_multiple_logs(srcs, dst, output_format=fmt, tz_code=tz)
        except MergeRefusedError as e:
            # not the same board, or a file that cannot be read: the
            # message names the file and the reason
            return jsonify({"error": str(e)}), 422
        except Exception as e:
            if not (os.path.exists(dst) and os.path.getsize(dst) > 0):
                return jsonify({"error": "parse failed", "detail": str(e)}), 422
            partial = True

        with open(dst, "r", encoding="utf-8", errors="replace") as fh:
            body = fh.read()

    return _response(body, fmt, partial)
