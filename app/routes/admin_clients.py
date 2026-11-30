"""Admin pages for clients and their signed agreements.

Every route is admin-only (``require_api_key`` then ``require_admin``); nothing here is public and no
public page, API response or sitemap names a client. Agreements are PDFs kept in the database like
evidence files and are served only as attachments to an administrator. Writes are audited by the
database triggers on the four tables; a download inserts a ``client_agreement_downloads`` row, which is
its audit-log entry.
"""

import hashlib
import re
import uuid
from datetime import date, datetime, timezone

from flask import Blueprint, Response, abort, flash, g, redirect, render_template, request, url_for

from app.auth import require_admin, require_api_key
from app.models import Client, ClientAgreement, ClientAgreementDownload, db
from app.services import client_notifications

admin_clients_bp = Blueprint("admin_clients", __name__)

MAX_AGREEMENT_BYTES = 10 * 1024 * 1024
NAME_LIMIT = 255
PDF_MAGIC = b"%PDF-"


def _member_id():
    member = getattr(g, "current_team_member", None)
    return member.id if member else None


def _now():
    return datetime.now(timezone.utc)


def _live_client(client_id) -> Client:
    client = db.session.get(Client, client_id)
    if client is None or client.removed_at is not None:
        abort(404)
    return client


def _live_agreement(client_id, agreement_id) -> ClientAgreement:
    agreement = db.session.get(ClientAgreement, agreement_id)
    if agreement is None or agreement.client_id != client_id or agreement.removed_at is not None:
        abort(404)
    return agreement


def _clean_name(value) -> str | None:
    value = " ".join((value or "").split())
    return value if value and len(value) <= NAME_LIMIT else None


def pdf_problem(data: bytes, file_name: str) -> str | None:
    """Why ``data`` is not an acceptable PDF (by content, not only by extension), or None."""
    if not file_name.lower().endswith(".pdf"):
        return "The file must be a PDF (a name ending in .pdf)."
    if not data:
        return "The file is empty."
    if len(data) > MAX_AGREEMENT_BYTES:
        return f"The file is larger than {MAX_AGREEMENT_BYTES // (1024 * 1024)} MiB."
    if not data.startswith(PDF_MAGIC) or b"%%EOF" not in data[-1024:]:
        return "The file is not a PDF."
    return None


def _safe_file_name(name: str) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", (name or "").rsplit("/", 1)[-1].rsplit("\\", 1)[-1]).strip("._")
    return (base or "agreement.pdf")[:200]


@admin_clients_bp.route("/clients")
@require_api_key
@require_admin
def clients():
    """Clients, their agreements and whether problem notifications can be posted."""
    rows = Client.query.filter(Client.removed_at.is_(None)).order_by(db.func.lower(Client.name)).all()
    agreements = {c.id: c.agreements.filter(ClientAgreement.removed_at.is_(None))
                  .order_by(ClientAgreement.signed_on.desc()).all() for c in rows}
    return render_template("admin/clients.html", clients=rows, agreements=agreements,
                           channel=client_notifications.channel_status(),
                           max_mib=MAX_AGREEMENT_BYTES // (1024 * 1024))


@admin_clients_bp.route("/clients", methods=["POST"])
@require_api_key
@require_admin
def client_add():
    name = _clean_name(request.form.get("name"))
    if name is None:
        flash(f"A client name of 1 to {NAME_LIMIT} characters is required.", "error")
        return redirect(url_for("admin_clients.clients"))
    db.session.add(Client(id=str(uuid.uuid4()), name=name,
                          notify_about_problems=request.form.get("notify_about_problems") == "on"))
    db.session.commit()
    flash("Client added.", "success")
    return redirect(url_for("admin_clients.clients"))


@admin_clients_bp.route("/clients/<client_id>/edit", methods=["POST"])
@require_api_key
@require_admin
def client_edit(client_id):
    client = _live_client(client_id)
    name = _clean_name(request.form.get("name"))
    if name is None:
        flash(f"A client name of 1 to {NAME_LIMIT} characters is required.", "error")
        return redirect(url_for("admin_clients.clients"))
    client.name = name
    client.notify_about_problems = request.form.get("notify_about_problems") == "on"
    db.session.commit()
    flash("Client saved.", "success")
    return redirect(url_for("admin_clients.clients"))


@admin_clients_bp.route("/clients/<client_id>/remove", methods=["POST"])
@require_api_key
@require_admin
def client_remove(client_id):
    """Remove a client and its agreements from every list; the rows stay as contract records."""
    client = _live_client(client_id)
    now = _now()
    client.removed_at = now
    client.notify_about_problems = False
    for agreement in client.agreements.filter(ClientAgreement.removed_at.is_(None)):
        agreement.removed_at = now
    db.session.commit()
    flash("Client removed.", "success")
    return redirect(url_for("admin_clients.clients"))


@admin_clients_bp.route("/clients/<client_id>/agreements", methods=["POST"])
@require_api_key
@require_admin
def agreement_upload(client_id):
    client = _live_client(client_id)
    back = redirect(url_for("admin_clients.clients"))
    title = _clean_name(request.form.get("title"))
    try:
        signed_on = date.fromisoformat(request.form.get("signed_on", "").strip())
    except ValueError:
        signed_on = None
    upload = request.files.get("file")
    if title is None or signed_on is None or upload is None or not upload.filename:
        flash("A title, the date signed and a PDF file are required.", "error")
        return back
    data = upload.stream.read(MAX_AGREEMENT_BYTES + 1)
    problem = pdf_problem(data, upload.filename)
    if problem:
        flash(problem, "error")
        return back
    db.session.add(ClientAgreement(
        id=str(uuid.uuid4()), client_id=client.id, title=title, signed_on=signed_on,
        file_name=_safe_file_name(upload.filename), file_size=len(data),
        file_sha256=hashlib.sha256(data).hexdigest(), file_data=data, uploaded_by=_member_id()))
    db.session.commit()
    flash("Agreement uploaded.", "success")
    return back


@admin_clients_bp.route("/clients/<client_id>/agreements/<agreement_id>/download")
@require_api_key
@require_admin
def agreement_download(client_id, agreement_id):
    agreement = _live_agreement(client_id, agreement_id)
    db.session.add(ClientAgreementDownload(id=str(uuid.uuid4()), agreement_id=agreement.id,
                                           downloaded_by=_member_id()))
    db.session.commit()
    response = Response(agreement.file_data, mimetype="application/pdf")
    response.headers.set("Content-Disposition", "attachment", filename=agreement.file_name)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@admin_clients_bp.route("/clients/<client_id>/agreements/<agreement_id>/remove", methods=["POST"])
@require_api_key
@require_admin
def agreement_remove(client_id, agreement_id):
    agreement = _live_agreement(client_id, agreement_id)
    agreement.removed_at = _now()
    db.session.commit()
    flash("Agreement removed.", "success")
    return redirect(url_for("admin_clients.clients"))
