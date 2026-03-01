import os
import uuid
import time
import logging
from pathlib import Path

from flask import (
    Flask, request, jsonify, render_template,
    send_file, after_this_request, abort
)
from flask_wtf.csrf import CSRFProtect, generate_csrf
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.middleware.proxy_fix import ProxyFix
from dotenv import load_dotenv
from apscheduler.schedulers.background import BackgroundScheduler

load_dotenv()

# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------
app = Flask(__name__)

# --- Security configuration -------------------------------------------------
_secret = os.environ.get('SECRET_KEY')
if not _secret:
    raise RuntimeError(
        "SECRET_KEY environment variable is not set. "
        "Generate one with: python -c \"import secrets; print(secrets.token_hex(32))\""
    )
app.config['SECRET_KEY'] = _secret
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024   # 10 MB hard cap (enforced by Werkzeug)
app.config['WTF_CSRF_TIME_LIMIT'] = 3600               # CSRF token valid for 1 hour
app.config['WTF_CSRF_SSL_STRICT'] = False              # Set True when behind HTTPS

UPLOAD_FOLDER = Path(os.environ.get('UPLOAD_FOLDER', os.path.join(os.path.dirname(__file__), 'uploads')))
ALLOWED_EXTENSION = 'pdf'
ALLOWED_MIME = 'application/pdf'
FILE_MAX_AGE_SECONDS = 300  # 5 minutes; stale files are auto-deleted

UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)

# Correct client IP when behind a reverse proxy (Nginx, etc.)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# CSRF protection
csrf = CSRFProtect(app)

# Rate limiting (memory storage; use Redis storage_uri in multi-worker production)
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

# Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Security headers — applied to every response
# ---------------------------------------------------------------------------
@app.after_request
def set_security_headers(response):
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self';"
    )
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    # Remove the default Server header to reduce fingerprinting
    response.headers.pop('Server', None)
    return response


# ---------------------------------------------------------------------------
# File validation helpers
# ---------------------------------------------------------------------------
def _allowed_extension(filename: str) -> bool:
    """Verify the file has a .pdf extension (case-insensitive)."""
    return (
        '.' in filename
        and Path(filename).suffix.lower() == f'.{ALLOWED_EXTENSION}'
    )


def _allowed_mime(file_stream) -> bool:
    """
    Detect the actual MIME type by reading the file's magic bytes.
    This catches renamed files (e.g. malware.exe renamed to malware.pdf).
    Falls back gracefully if python-magic is unavailable.
    """
    try:
        import magic as _magic
        header = file_stream.read(2048)
        file_stream.seek(0)
        detected = _magic.from_buffer(header, mime=True)
        return detected == ALLOWED_MIME
    except ImportError:
        # python-magic not available — fall back to Content-Type (weaker, logged)
        logger.warning(
            "python-magic is not installed; falling back to Content-Type header for MIME check. "
            "Install python-magic and python-magic-bin for stronger validation."
        )
        file_stream.seek(0)
        ct = (request.content_type or '').split(';')[0].strip()
        return ct == ALLOWED_MIME


def _validate_file(file) -> tuple:
    """
    Composite validator.
    Returns (is_valid: bool, error_message: str).
    Both extension AND MIME type must pass.
    """
    if not file or not file.filename:
        return False, 'No file selected.'

    if not _allowed_extension(file.filename):
        return False, 'Only PDF files (.pdf) are accepted.'

    if not _allowed_mime(file.stream):
        return False, 'File content does not match a valid PDF. Please upload a genuine PDF file.'

    return True, ''


# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------
def _safe_delete(path: Path) -> None:
    """Delete a file silently, logging warnings on failure."""
    try:
        path.unlink(missing_ok=True)
    except Exception as exc:
        logger.warning("Could not delete %s: %s", path, exc)


def _cleanup_stale_files() -> None:
    """
    Background job: delete any file in UPLOAD_FOLDER older than FILE_MAX_AGE_SECONDS.
    Runs every 2 minutes as a safety net for abandoned uploads / crashed conversions.
    """
    now = time.time()
    try:
        for f in UPLOAD_FOLDER.iterdir():
            if f.is_file() and (now - f.stat().st_mtime) > FILE_MAX_AGE_SECONDS:
                _safe_delete(f)
                logger.info("Stale file removed by scheduler: %s", f.name)
    except Exception as exc:
        logger.error("Cleanup scheduler error: %s", exc)


# Start the background scheduler
_scheduler = BackgroundScheduler(daemon=True)
_scheduler.add_job(_cleanup_stale_files, 'interval', minutes=2)
_scheduler.start()


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route('/')
def index():
    return render_template('index.html', csrf_token=generate_csrf())


@app.route('/csrf-token', methods=['GET'])
def csrf_token_endpoint():
    """Return a fresh CSRF token for SPA usage."""
    return jsonify({'csrf_token': generate_csrf()})


@app.route('/convert', methods=['POST'])
@limiter.limit("5 per minute")
def convert():
    """
    Accepts a PDF upload, converts it to .docx, and returns a one-time download token.

    Security measures:
    - CSRF validated by Flask-WTF via X-CSRFToken header
    - File extension + MIME type double validation
    - UUID4 used as on-disk name (user filename never reaches filesystem)
    - Source PDF deleted immediately after conversion
    - Output .docx deleted after download (via /download endpoint)
    """
    file = request.files.get('pdf_file')

    is_valid, error_msg = _validate_file(file)
    if not is_valid:
        abort(400, description=error_msg)

    # UUID4 hex (32 chars, 122 bits entropy) — unguessable download token
    job_id = uuid.uuid4().hex
    pdf_path = UPLOAD_FOLDER / f'{job_id}.pdf'
    docx_path = UPLOAD_FOLDER / f'{job_id}.docx'

    try:
        file.save(str(pdf_path))

        # Convert PDF → DOCX
        try:
            from pdf2docx import Converter
            cv = Converter(str(pdf_path))
            cv.convert(str(docx_path), start=0, end=None)
            cv.close()
        except Exception as conv_err:
            logger.error("pdf2docx conversion failed for job %s: %s", job_id, conv_err)
            _safe_delete(pdf_path)
            _safe_delete(docx_path)
            abort(500, description='Conversion failed. The PDF may be encrypted, corrupted, or unsupported.')

        # Delete source PDF immediately — only the output .docx is kept briefly
        _safe_delete(pdf_path)

        if not docx_path.exists():
            abort(500, description='Conversion failed: output file was not created.')

        return jsonify({
            'status': 'success',
            'download_token': job_id
        })

    except Exception as exc:
        logger.error("Unexpected error for job %s: %s", job_id, exc)
        _safe_delete(pdf_path)
        _safe_delete(docx_path)
        abort(500, description='An unexpected server error occurred.')


@app.route('/download/<job_id>', methods=['GET'])
@limiter.limit("10 per minute")
def download(job_id: str):
    """
    Serves the converted .docx file for a one-time download, then deletes it.

    Security measures:
    - job_id validated as exactly 32 hex characters (rejects path traversal chars)
    - Path resolved and checked against UPLOAD_FOLDER (defence-in-depth)
    - File deleted after send regardless of success/failure
    - Generic download_name hides original filename
    """
    # Strict token validation: only lowercase hex, exactly 32 chars
    if not job_id or not all(c in '0123456789abcdef' for c in job_id) or len(job_id) != 32:
        abort(400, description='Invalid or missing download token.')

    docx_path = UPLOAD_FOLDER / f'{job_id}.docx'

    # Path traversal defence: resolve symlinks and verify the file is inside UPLOAD_FOLDER
    try:
        resolved = docx_path.resolve()
        resolved.relative_to(UPLOAD_FOLDER.resolve())   # Raises ValueError if outside
    except (ValueError, OSError):
        abort(400, description='Invalid file path.')

    if not resolved.exists():
        abort(404, description='File not found. It may have already been downloaded or expired.')

    @after_this_request
    def delete_file_after_send(response):
        _safe_delete(resolved)
        return response

    return send_file(
        resolved,
        as_attachment=True,
        download_name='converted.docx',
        mimetype='application/vnd.openxmlformats-officedocument.wordprocessingml.document'
    )


# ---------------------------------------------------------------------------
# Error handlers — return JSON for all error responses
# ---------------------------------------------------------------------------
@app.errorhandler(400)
def bad_request(e):
    return jsonify({'status': 'error', 'message': e.description}), 400


@app.errorhandler(404)
def not_found(e):
    return jsonify({'status': 'error', 'message': e.description or 'Not found.'}), 404


@app.errorhandler(413)
def file_too_large(e):
    return jsonify({'status': 'error', 'message': 'File exceeds the 10 MB size limit.'}), 413


@app.errorhandler(429)
def rate_limited(e):
    return jsonify({'status': 'error', 'message': 'Too many requests. Please wait a moment and try again.'}), 429


@app.errorhandler(500)
def server_error(e):
    description = e.description if hasattr(e, 'description') else 'Internal server error.'
    return jsonify({'status': 'error', 'message': description}), 500


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == '__main__':
    # Development only. Use Waitress or Gunicorn in production.
    app.run(debug=False, host='127.0.0.1', port=5000)
