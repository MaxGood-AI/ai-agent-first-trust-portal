"""Clients, their signed agreements and the problem notifications that name them.

A client is an organisation the portal's owner has signed an agreement with. These tables are private
to signed-in administrators. Rows are never deleted by the application role: a removed client or
agreement keeps its row with ``removed_at`` set, because a signed agreement is a contract record
(``cli.db_cmd.NO_DELETE_TABLES``).
"""

from datetime import datetime, timezone

from app.models import db


def _now():
    return datetime.now(timezone.utc)


class Client(db.Model):
    """A client. ``notify_about_problems`` puts it on the list in every problem notification."""
    __tablename__ = "clients"

    id = db.Column(db.String(36), primary_key=True)
    name = db.Column(db.String(255), nullable=False)
    notify_about_problems = db.Column(db.Boolean, nullable=False, default=False, server_default=db.false())
    removed_at = db.Column(db.DateTime(timezone=True))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_now)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_now, onupdate=_now)

    agreements = db.relationship("ClientAgreement", backref="client", lazy="dynamic")


class ClientAgreement(db.Model):
    """One signed agreement (a PDF kept in ``file_data``, like evidence files) of one client."""
    __tablename__ = "client_agreements"
    __table_args__ = (db.Index("ix_client_agreements_client", "client_id"),)

    id = db.Column(db.String(36), primary_key=True)
    client_id = db.Column(db.String(36), db.ForeignKey("clients.id"), nullable=False)
    title = db.Column(db.String(255), nullable=False)
    signed_on = db.Column(db.Date, nullable=False)
    file_name = db.Column(db.String(255), nullable=False)
    file_size = db.Column(db.Integer, nullable=False)
    file_sha256 = db.Column(db.String(64), nullable=False)
    file_data = db.Column(db.LargeBinary, nullable=False)
    uploaded_by = db.Column(db.String(36))
    removed_at = db.Column(db.DateTime(timezone=True))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_now)


class ClientAgreementDownload(db.Model):
    """One download of an agreement; the insert is the audit-log entry for the read. Ids and time only."""
    __tablename__ = "client_agreement_downloads"
    __table_args__ = (db.Index("ix_client_agreement_downloads_agreement", "agreement_id"),)

    id = db.Column(db.String(36), primary_key=True)
    agreement_id = db.Column(db.String(36), db.ForeignKey("client_agreements.id"), nullable=False)
    downloaded_by = db.Column(db.String(36))
    downloaded_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_now)


class ProblemNotification(db.Model):
    """A control or test that turned to failing (``failing``) or recovered (``recovered``), and its post.

    ``status``: ``pending`` (to post), ``claimed`` (a worker is posting it), ``sent``, ``failed`` (retried
    by the next run), ``skipped`` (no client ticked or the channel off at posting time) or ``expired``
    (still failing to post after a day). Ids, names of controls and tests, state and times only.
    """
    __tablename__ = "problem_notifications"
    __table_args__ = (
        db.CheckConstraint("subject_kind IN ('test', 'control')", name="ck_problem_notifications_kind"),
        db.CheckConstraint("new_state IN ('failing', 'recovered')", name="ck_problem_notifications_state"),
        db.CheckConstraint("status IN ('pending', 'claimed', 'sent', 'failed', 'skipped', 'expired')",
                           name="ck_problem_notifications_status"),
        db.Index("ix_problem_notifications_open", "status", "created_at"),
    )

    id = db.Column(db.String(36), primary_key=True)
    subject_kind = db.Column(db.String(16), nullable=False)
    subject_id = db.Column(db.String(36), nullable=False)
    subject_name = db.Column(db.String(255), nullable=False)
    control_id = db.Column(db.String(36))
    new_state = db.Column(db.String(16), nullable=False)
    status = db.Column(db.String(16), nullable=False, default="pending", server_default="pending")
    error_class = db.Column(db.String(100))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_now)
    claimed_at = db.Column(db.DateTime(timezone=True))
    sent_at = db.Column(db.DateTime(timezone=True))
