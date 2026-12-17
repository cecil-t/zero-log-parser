import os
import tempfile
from functools import lru_cache
from flask import Flask, request, jsonify, Response
from flask_compress import Compress
from werkzeug.utils import secure_filename

TOKEN = os.environ.get("ZLP_TOKEN", "")
MAX_MB = 32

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


@app.route("/parse", methods=["POST"])
def parse():
    if TOKEN and request.headers.get("X-Auth-Token") != TOKEN:
        return jsonify({"error": "unauthorized"}), 401

    if "file" not in request.files:
        return jsonify({"error": "no file field"}), 400

    fmt = request.form.get("format", "json")
    if fmt not in ("json", "csv", "tsv", "txt"):
        return jsonify({"error": "bad format"}), 400

    tz = request.form.get("timezone", "America/New_York")

    # imported here so an import-time failure returns a 500 with a message
    # instead of preventing the whole app from booting
    from zero_log_parser import parse_log

    partial = False

    with tempfile.TemporaryDirectory() as td:
        # keep the uploaded name: the parser reads a VIN and the log type
        # from the file name when the header has none
        upload = request.files["file"]
        name = secure_filename(upload.filename or "")
        if not name.lower().endswith(".bin") or name.lower() == ".bin":
            name = "input.bin"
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

    mime = {
        "json": "application/json",
        "csv": "text/csv",
        "tsv": "text/tab-separated-values",
        "txt": "text/plain",
    }[fmt]

    resp = Response(body, mimetype=mime)
    resp.headers["X-Parse-Partial"] = "1" if partial else "0"
    return resp