"""Database models."""

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

from app.models.control import Control
from app.models.system import System
from app.models.vendor import Vendor, vendor_systems
from app.models.policy import Policy, policy_controls
from app.models.evidence import Evidence
from app.models.test_record import TestRecord
from app.models.risk_register import RiskRegister
from app.models.pentest_finding import PentestFinding
from app.models.decision_log import DecisionLogSession, DecisionLogEntry, DecisionLogTranscript
from app.models.policy_version import PolicyVersion
from app.models.team_member import TeamMember
from app.models.person_requirement import PersonRequirement
from app.models.person_obligation import PersonObligation
from app.models.person_submission import PersonSubmission
from app.models.people_reminder import PeopleReminderEpisode, PeopleReminderSend
from app.models.people_access_notice import PeopleAccessNotice
from app.models.people_key_claim import PeopleKeyClaim
from app.models.people_orientation import PeopleOrientationTemplate
from app.models.client import Client, ClientAgreement, ClientAgreementDownload, ProblemNotification
from app.models.audit_log import AuditLog
from app.models.portal_settings import PortalSettings
from app.models.collector_config import CollectorConfig
from app.models.collector_run import CollectorRun
from app.models.collector_check_result import CollectorCheckResult
from app.models.collector_trigger_credential import CollectorTriggerCredential
from app.models.auth_rate_limit import AuthRateLimitWindow
from app.models.git_source import GitSource, GitSourceFile, GitFileVersion, GitCommit, GitSyncRun
from app.models.audit_witness import AuditWitnessArming, AuditWitnessPublication
from app.models.evidence_store import (EvidenceDocument, EvidenceDocumentLink, EvidenceStoreObject,
                                       EvidenceStoreRetentionFloor, EvidenceStoreSyncRun)

__all__ = [
    "db", "Control", "System", "Vendor", "vendor_systems", "Policy", "policy_controls",
    "Evidence", "TestRecord", "RiskRegister", "PentestFinding",
    "DecisionLogSession", "DecisionLogEntry", "DecisionLogTranscript", "PolicyVersion", "TeamMember",
    "AuditLog", "PortalSettings",
    "CollectorConfig", "CollectorRun", "CollectorCheckResult", "CollectorTriggerCredential",
    "AuthRateLimitWindow",
    "GitSource", "GitSourceFile", "GitFileVersion", "GitCommit", "GitSyncRun",
    "AuditWitnessArming", "AuditWitnessPublication",
    "EvidenceStoreObject", "EvidenceStoreSyncRun", "EvidenceStoreRetentionFloor", "EvidenceDocument",
    "EvidenceDocumentLink",
    "PersonRequirement", "PersonObligation", "PersonSubmission",
    "PeopleReminderEpisode", "PeopleReminderSend", "PeopleAccessNotice", "PeopleKeyClaim", "PeopleOrientationTemplate",
    "Client", "ClientAgreement", "ClientAgreementDownload", "ProblemNotification",
]
