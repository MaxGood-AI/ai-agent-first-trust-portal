"""The security awareness orientation: a template-driven reading each person completes in the portal.

The requirement
---------------
A ``person_requirements`` row of kind ``orientation`` (at most one active; the loader refuses a second)
says who must complete the orientation (``applies_to``), how long a completion lasts (``renew.every_days``,
which is also the yearly cycle of ``people_keylinks``), which test it feeds and the closing statement
(``statement``). It has no form fields. The person never submits it by hand: completing the orientation
page records the requirement's submission, approved by the portal at once (review note
``COMPLETED_NOTE``), carrying the time, the SHA-256 of the rendered Markdown and the (policy title,
version) pairs and control short ids the text contained.

The template
------------
The template is Markdown, loaded as the ``people-orientation`` dataset (``orientation.md`` in the evidence
repository, ``PeopleOrientationLoader``) and stored in ``people_orientation_templates``; until one is
loaded the portal uses its shipped neutral default (``people_orientation_default.md``). The only template
logic is three directives, each alone on its line outside a code fence::

    {{policy "<exact policy title>" section "<exact heading text>"}}
    {{policy "<exact policy title>"}}
    {{controls "<ID-1>" "<ID-2>" ...}}

The first inserts the current text of that section of the approved policy stored in the portal (the
heading's body up to the next heading of the same or a higher level) as a bold source line (the policy's
title and version linked to the policy's page, a middle dot and the excerpt's own heading text) followed by
the excerpt as a Markdown blockquote. The source line between two excerpts keeps them two blockquotes. The
excerpt passes through ``app.security.normalize_markdown_lists`` before every line is prefixed with ``> ``,
so a list in the policy renders as a list inside the quote. The second a line linking to the policy with its title and
version; the third a list of those controls (by ``control_id_short``) with their current names and
descriptions. A line that starts with ``{{`` and is none of these is a problem; nothing else is evaluated
(no Jinja, no HTML, no code) and the result goes through ``app.security.render_markdown``.

Each ``## `` heading starts a section; the person ticks "I have read and understood this section" for each
one and then accepts the closing statement. Rendering happens when the page is viewed, from the policies and
controls as stored then, so a policy update shows at once. The sync validates every directive against the
stored policies and controls (``store_template``) and refuses a template with a problem, keeping the stored
one; the problem is stored (``PeopleOrientationTemplate.problem``) and shown in the sync result and on the
admin People compliance page.

The gate
--------
While a person's orientation item applies and is not satisfied, :func:`gate_applies` is true and
``app.auth.require_api_key`` redirects every page to ``/people/orientation`` and answers every API call
with 403 (except sign-out, the orientation itself and ``/api/health``, which has no authentication).
Agent and report-access keys are never gated: only the roles ``human`` and ``member`` are people.
"""

from __future__ import annotations

import hashlib
import logging
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from app.models import Control, PeopleOrientationTemplate, PersonObligation, PersonRequirement, PersonSubmission, Policy, db
from app.models.people_orientation import TEMPLATE_ID
from app.security import normalize_markdown_lists
from app.services import people_permissions as perms
from app.services import people_service

logger = logging.getLogger(__name__)

DEFAULT_TEMPLATE_PATH = Path(__file__).with_name("people_orientation_default.md")
MAX_TEMPLATE_BYTES = 200 * 1024
MAX_PROBLEM_CHARS = 2000
COMPLETED_NOTE = "completed in the portal"
DEFAULT_STATEMENT = ("I have read and understood this security awareness orientation and I will follow what "
                     "it describes.")
GATE_ERROR = "complete the security awareness orientation first"
# Endpoints a person whose orientation is outstanding may still use (``/api/health`` has no authentication).
GATE_EXEMPT_ENDPOINTS = frozenset({"people.orientation", "people.logout"})

POLICY_DIRECTIVE = re.compile(r'^\{\{\s*policy\s+"([^"\n]{1,255})"(?:\s+section\s+"([^"\n]{1,255})")?\s*\}\}$')
CONTROLS_DIRECTIVE = re.compile(r'^\{\{\s*controls((?:\s+"[^"\n]{1,50}")+)\s*\}\}$')
QUOTED = re.compile(r'"([^"\n]+)"')
HEADING = re.compile(r"^(#{1,6})[ \t]+(.*?)[ \t]*$")
FENCE = re.compile(r"^ {0,3}(```|~~~)")
MARKDOWN_SPECIALS = re.compile(r"([\\`*_{}\[\]()#+!|<>~&])")


class OrientationError(people_service.PeopleError):
    """A refused orientation request."""


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------

@dataclass
class Block:
    kind: str  # "text", "policy" or "controls"
    text: str = ""
    title: str = ""
    section: str | None = None
    ids: tuple = ()
    line: int = 0


@dataclass
class Section:
    title: str
    blocks: list = field(default_factory=list)


@dataclass
class Parsed:
    preamble: list = field(default_factory=list)
    sections: list = field(default_factory=list)
    problems: list = field(default_factory=list)


def heading_of(line):
    """``(level, text)`` of an ATX heading line, else None."""
    match = HEADING.match(line)
    if not match:
        return None
    text = re.sub(r"[ \t]+#+$", "", match.group(2)).strip()
    return len(match.group(1)), text


def _outside_fences(lines):
    """Yield ``(index, line, fenced)``; a fence line itself counts as fenced."""
    fence = None
    for index, line in enumerate(lines):
        match = FENCE.match(line)
        if fence is None and match:
            fence = match.group(1)
            yield index, line, True
        elif fence is not None:
            if match and match.group(1) == fence:
                fence = None
            yield index, line, True
        else:
            yield index, line, False


def parse(template: str) -> Parsed:
    """Split ``template`` into a preamble and sections of text and directive blocks; collect syntax problems."""
    parsed = Parsed()
    if not isinstance(template, str) or not template.strip():
        parsed.problems.append("the template is empty")
        return parsed
    if "\x00" in template:
        parsed.problems.append("the template contains a NUL character")
        return parsed
    lines = template.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    current = parsed.preamble
    buffer: list = []

    def flush():
        if buffer:
            current.append(Block("text", "\n".join(buffer)))
            buffer.clear()

    for index, line, fenced in _outside_fences(lines):
        if not fenced:
            heading = heading_of(line)
            if heading and heading[0] == 2:
                flush()
                section = Section(heading[1])
                parsed.sections.append(section)
                current = section.blocks
                buffer.append(line)
                flush()
                continue
            stripped = line.strip()
            if stripped.startswith("{{"):
                flush()
                policy = POLICY_DIRECTIVE.match(stripped)
                controls = CONTROLS_DIRECTIVE.match(stripped)
                if policy:
                    current.append(Block("policy", title=policy.group(1).strip(),
                                         section=policy.group(2).strip() if policy.group(2) else None,
                                         line=index + 1))
                elif controls:
                    current.append(Block("controls", ids=tuple(QUOTED.findall(controls.group(1))),
                                         line=index + 1))
                else:
                    parsed.problems.append(f"line {index + 1}: unknown directive")
                continue
        buffer.append(line)
    flush()
    if not parsed.sections:
        parsed.problems.append("the template has no section: each '## ' heading starts one")
    return parsed


# --------------------------------------------------------------------------
# Policies and controls
# --------------------------------------------------------------------------

def section_body(body: str, heading_text: str):
    """The body of the section headed ``heading_text`` in a policy's Markdown, or None.

    The body runs from the line after the heading to the next heading of the same or a higher level
    (headings inside code fences do not count); surrounding blank lines are dropped.
    """
    lines = body.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    start = level = None
    collected = []
    for index, line, fenced in _outside_fences(lines):
        heading = None if fenced else heading_of(line)
        if start is None:
            if heading and heading[1] == heading_text:
                start, level = index, heading[0]
            continue
        if heading and heading[0] <= level:
            break
        collected.append(line)
    if start is None:
        return None
    return "\n".join(collected).strip("\n")


def _escape(text) -> str:
    return MARKDOWN_SPECIALS.sub(r"\\\1", str(text))


def _one_line(text) -> str:
    return " ".join(str(text or "").split())


@dataclass
class Rendered:
    preamble: str = ""
    sections: list = field(default_factory=list)  # [{"title", "markdown"}]
    policies: list = field(default_factory=list)  # [(title, version)]
    controls: list = field(default_factory=list)  # [short id]
    problems: list = field(default_factory=list)
    stale: bool = False  # the last successful rendering, used while the current template cannot render
    live_problems: list = field(default_factory=list)  # what stops the current template (only when ``stale``)

    @property
    def markdown(self) -> str:
        parts = [self.preamble] if self.preamble else []
        parts += [f"## {s['title']}\n\n{s['markdown']}".rstrip() for s in self.sections]
        return "\n\n".join(parts).strip() + "\n"

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.markdown.encode("utf-8")).hexdigest()


class _Resolver:
    """Looks policies and controls up once per render."""

    def __init__(self):
        self.policies, self.documents, self.controls = {}, {}, {}

    def policy(self, title):
        if title not in self.policies:
            rows = Policy.query.filter_by(status="approved", title=title).all()
            self.policies[title] = rows
        rows = self.policies[title]
        if not rows:
            return None, f'policy "{title}" is not an approved policy'
        if len(rows) > 1:
            return None, f'policy "{title}" names more than one approved policy'
        return rows[0], None

    def body(self, policy):
        if policy.id not in self.documents:
            from app.services.governance_docs import policy_document_state

            state, document = policy_document_state(policy)
            self.documents[policy.id] = document.body if state == "published" and document else None
        return self.documents[policy.id]

    def control(self, short_id):
        if short_id not in self.controls:
            self.controls[short_id] = Control.query.filter_by(control_id_short=short_id).all()
        rows = self.controls[short_id]
        if not rows:
            return None, f'control "{short_id}" does not exist'
        if len(rows) > 1:
            return None, f'control "{short_id}" names more than one control'
        return rows[0], None


def _policy_link(policy, label) -> str:
    return f"[{label}](/policies/{policy.public_ref})"


def _excerpt_block(policy, version, heading, text) -> str:
    """A policy section excerpt: a bold source line (policy link and the excerpt's own heading), then the
    excerpt as a Markdown blockquote, every line prefixed with ``> ``."""
    source = f"{_policy_link(policy, f'{_escape(policy.title)}, version {_escape(version)}')} \u00b7 {_escape(heading)}"
    body = normalize_markdown_lists(text)
    quoted = "\n".join(f"> {line}" if line.strip() else ">" for line in body.split("\n"))
    return f"**{source}**\n\n{quoted}"


def _expand(block, resolver, out: Rendered) -> str:
    """The Markdown a directive block stands for; problems are appended to ``out``."""
    if block.kind == "text":
        return block.text
    if block.kind == "controls":
        lines = []
        for short_id in block.ids:
            control, problem = resolver.control(short_id)
            if problem:
                out.problems.append(problem)
                continue
            if short_id not in out.controls:
                out.controls.append(short_id)
            line = f"- **{_escape(short_id)} - {_escape(control.name)}**"
            description = _one_line(control.description)
            lines.append(f"{line}: {description}" if description else line)
        return "\n".join(lines)
    policy, problem = resolver.policy(block.title)
    if problem:
        out.problems.append(problem)
        return ""
    version = policy.version or "unspecified"
    if (policy.title, version) not in out.policies:
        out.policies.append((policy.title, version))
    if block.section is None:
        return _policy_link(policy, f"{_escape(policy.title)}, version {_escape(version)}")
    body = resolver.body(policy)
    if body is None:
        out.problems.append(f'policy "{block.title}" has no published document')
        return ""
    text = section_body(body, block.section)
    if text is None:
        out.problems.append(f'policy "{block.title}" has no section "{block.section}"')
        return ""
    if not text.strip():
        out.problems.append(f'section "{block.section}" of policy "{block.title}" is empty')
        return ""
    return _excerpt_block(policy, version, block.section, text)


def render(template: str | None = None) -> Rendered:
    """Render ``template`` (the stored or default one when None) from the policies and controls stored now."""
    template = current_template() if template is None else template
    parsed = parse(template)
    out = Rendered(problems=list(parsed.problems))
    if parsed.problems and not parsed.sections:
        return out
    resolver = _Resolver()
    out.preamble = "\n\n".join(_expand(b, resolver, out) for b in parsed.preamble).strip()
    for section in parsed.sections:
        # The first block is the section's own heading line; the section title is shown separately.
        body = [_expand(b, resolver, out) for b in section.blocks[1:]]
        out.sections.append({"title": section.title, "markdown": "\n\n".join(p for p in body if p).strip()})
    out.problems = list(dict.fromkeys(out.problems))
    return out


def snapshot(rendered) -> dict:
    """What is stored of a successful rendering: text, policy versions, control ids and digest."""
    return {"preamble": rendered.preamble, "sections": rendered.sections,
            "policies": [list(pair) for pair in rendered.policies], "controls": list(rendered.controls),
            "sha256": rendered.sha256, "rendered_at": people_service.now_utc().isoformat()}


def remember(rendered) -> None:
    """Store ``rendered`` (a rendering without problems) as the last good one, when it differs (no commit)."""
    row = stored_row()
    if row is None:
        row = PeopleOrientationTemplate(id=TEMPLATE_ID)
        db.session.add(row)
    if (row.last_render or {}).get("sha256") != rendered.sha256:
        row.last_render = snapshot(rendered)
        db.session.flush()


def render_for_use() -> Rendered:
    """The rendering people read and complete: the current one, stored as the last good one when it renders
    without problems; while it cannot render, that last good rendering (``stale``, the current problems in
    ``live_problems``) so people can still complete the orientation. With no good rendering stored, the
    current one, problems and all, which cannot be completed."""
    live = render()
    if not live.problems:
        remember(live)
        return live
    row = stored_row()
    saved = row.last_render if row is not None else None
    if not isinstance(saved, dict) or not saved.get("sections"):
        return live
    return Rendered(preamble=saved.get("preamble") or "", sections=list(saved["sections"]),
                    policies=[tuple(pair) for pair in saved.get("policies") or []],
                    controls=list(saved.get("controls") or []), stale=True, live_problems=list(live.problems))


def validate(template: str) -> list:
    """Every problem that keeps ``template`` from being used (empty = valid)."""
    if len(template.encode("utf-8", "replace")) > MAX_TEMPLATE_BYTES:
        return [f"the template is larger than {MAX_TEMPLATE_BYTES // 1024} KiB"]
    return render(template).problems


# --------------------------------------------------------------------------
# The stored template and the dataset sync
# --------------------------------------------------------------------------

def default_template() -> str:
    return DEFAULT_TEMPLATE_PATH.read_text(encoding="utf-8")


def stored_row():
    return db.session.get(PeopleOrientationTemplate, TEMPLATE_ID)


def current_template() -> str:
    row = stored_row()
    return row.content if row is not None and row.content else default_template()


def template_problem():
    """The problem that kept the latest ``orientation.md`` out, or None."""
    row = stored_row()
    return row.problem if row is not None and row.problem else None


def store_template(path, data, ctx) -> "ImportCounts":  # noqa: F821 - defined in evidence_import
    """Validate and store the ``orientation.md`` ``data`` (the ``people-orientation`` dataset import).

    A valid template replaces the stored one and clears the stored problem; a template with a problem is
    refused (counted skipped, with its problem as the error) and the stored template stays. Only real
    differences are written, nothing in a dry run.
    """
    from app.services.evidence_import import ImportCounts

    counts = ImportCounts()
    if isinstance(data, (bytes, bytearray)):
        try:
            text = bytes(data).decode("utf-8-sig")
        except UnicodeDecodeError:
            text = None
        problems = ["the file is not UTF-8 text"] if text is None else validate(text)
    else:
        text = str(data)
        problems = validate(text)
    row = stored_row()
    if problems:
        message = "; ".join(problems)[:MAX_PROBLEM_CHARS]
        counts.skipped += 1
        counts.error(f"{path}: template refused ({message}); the stored template stays")
        if not ctx.dry_run and (row is None or row.problem != message):
            if row is None:
                row = PeopleOrientationTemplate(id=TEMPLATE_ID)
                db.session.add(row)
            row.problem = message
            db.session.flush()
        return counts
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    if row is None:
        counts.created += 1
        if not ctx.dry_run:
            clear_render_cache()
            db.session.add(PeopleOrientationTemplate(id=TEMPLATE_ID, content=text, content_sha256=digest,
                                                     source_path=path))
    elif row.content_sha256 != digest or row.content != text or row.problem is not None:
        counts.updated += 1
        if not ctx.dry_run:
            clear_render_cache()
            row.content, row.content_sha256, row.source_path, row.problem = text, digest, path, None
    else:
        counts.unchanged += 1
    if not ctx.dry_run:
        db.session.flush()
        remember(render(text))  # the template renders without problems: it is the last good rendering
    return counts


# --------------------------------------------------------------------------
# The requirement, the gate and the completion
# --------------------------------------------------------------------------

def requirement():
    """The active orientation requirement (the lowest id when a stored set holds more than one), or None."""
    return PersonRequirement.query.filter_by(kind="orientation", active=True).order_by(
        PersonRequirement.id).first()


def obligation_of(member, req=None):
    req = req or requirement()
    if req is None:
        return None
    return PersonObligation.query.filter_by(member_id=member.id, requirement_id=req.id, subject_key="").first()


def state_of(member):
    """``(requirement, obligation, state)`` of ``member``'s orientation; ``(None, None, None)`` when none applies."""
    req = requirement()
    if req is None or not perms.acts(member) or not people_service.applies(req, member):
        return None, None, None
    obligation = obligation_of(member, req)
    if obligation is None:
        return req, None, None
    return req, obligation, people_service.evaluate(obligation, req, member)


GATE_PROBLEM_CACHE_SECONDS = 60
_problem_cache: dict = {}


def clear_render_cache() -> None:
    """Forget the cached render result of the gate exemption (tests and template changes)."""
    _problem_cache.clear()


def current_problems() -> list:
    """The problems the template in use has when rendered, cached for ``GATE_PROBLEM_CACHE_SECONDS`` so the
    gate does not render on every request of every gated admin."""
    import time

    from flask import current_app

    row = stored_row()
    key = (id(current_app._get_current_object()), row.content_sha256 if row is not None else None)
    hit = _problem_cache.get(key)
    if hit is not None and time.monotonic() - hit[0] < GATE_PROBLEM_CACHE_SECONDS:
        return hit[1]
    problems = render().problems
    _problem_cache[key] = (time.monotonic(), problems)
    return problems


def record_gate_exemption(member, problems) -> None:
    """Audit that ``member`` (a human compliance admin) passed the orientation gate because the template has a
    problem: once per admin per day, an audited update of the template row that names the admin's account id
    and the first problem (the audit row's actor is the admin)."""
    from flask import g

    today = people_service.now_utc().date().isoformat()
    row = stored_row()
    if row is None:
        row = PeopleOrientationTemplate(id=TEMPLATE_ID)
        db.session.add(row)
    exemptions = dict(row.gate_exemptions or {})
    if (exemptions.get(member.id) or {}).get("day") == today:
        return
    exemptions[member.id] = {"day": today, "problem": str(problems[0])[:500]}
    row.gate_exemptions = exemptions
    g.current_team_member = member
    db.session.commit()


def gate_applies(member) -> bool:
    """True while ``member``'s orientation applies and is not satisfied (an agent or report key never is)."""
    if member is None or not member.is_person:
        return False
    req, obligation, state = state_of(member)
    if req is None:
        return False
    if obligation is not None and state["status"] in ("satisfied", "waived", "not_applicable"):
        return False
    # A human compliance admin is never locked out by a template problem: they are the people who fix it.
    if perms.is_admin(member):
        problems = current_problems()
        if problems:
            record_gate_exemption(member, problems)
            return False
    return True


def ensure_obligation(member):
    """Create ``member``'s orientation item now when the requirement applies and the item is missing."""
    req = requirement()
    if req is None or not people_service.applies(req, member) or obligation_of(member, req) is not None:
        return obligation_of(member, req)
    people_service.reconcile(person=member)
    db.session.commit()
    return obligation_of(member, req)


def closing_statement(req) -> str:
    statement = req.rules.get("statement")
    return statement.strip() if isinstance(statement, str) and statement.strip() else DEFAULT_STATEMENT


def latest_completion(member, req=None):
    """The newest approved orientation submission of ``member`` (or None)."""
    obligation = obligation_of(member, req)
    if obligation is None:
        return None
    rows = obligation.submissions.filter(PersonSubmission.review_status.in_(("approved", "self_attested"))).all()
    return max(rows, key=lambda s: people_service.as_utc(s.submitted_at), default=None)


def complete(member, rendered_sha256, ticked_sections, accepted):
    """Record ``member``'s completion of the orientation (the caller commits); returns the submission.

    Refused (``OrientationError``) when no orientation applies, it is already satisfied, the template cannot
    be rendered, the text changed since the page was shown (``rendered_sha256``), a section is not ticked
    (``ticked_sections``: the section numbers, from 0) or the closing statement is not accepted.
    """
    req, obligation, state = state_of(member)
    if req is None:
        raise OrientationError("no orientation applies to you", 404)
    if obligation is None:
        raise OrientationError("your orientation item is being prepared; reload the page", 409)
    if state["status"] in ("satisfied", "waived"):
        raise OrientationError("your orientation is already complete", 409)
    rendered = render_for_use()
    if rendered.problems:
        raise OrientationError("the orientation cannot be shown right now; tell your Security Officer", 503)
    if rendered_sha256 != rendered.sha256:
        raise OrientationError("the orientation changed while you were reading it: read it again", 409)
    if set(ticked_sections) != set(range(len(rendered.sections))):
        raise OrientationError("tick \"I have read and understood this section\" for every section")
    if accepted is not True:
        raise OrientationError("accept the closing statement to finish")
    people_service._check_submission_limits(member, obligation, 0)
    now = people_service.now_utc()
    statement = closing_statement(req)
    submission = PersonSubmission(
        id=str(uuid.uuid4()), obligation_id=obligation.id, submitted_by=member.id, submitted_at=now,
        kind="orientation", statement=statement,
        statement_sha256=hashlib.sha256(statement.encode("utf-8")).hexdigest(),
        fields={"rendered_sha256": rendered.sha256, "completed_at": now.isoformat(),
                "policies": [{"title": t, "version": v} for t, v in rendered.policies],
                "controls": list(rendered.controls)},
        review_status="pending", valid_until=people_service.valid_until(req, now))
    db.session.add(submission)
    db.session.flush()  # a row always enters pending (the database refuses any other INSERT)
    submission.review_status, submission.reviewed_by, submission.reviewed_at = "approved", member.id, now
    submission.review_note = COMPLETED_NOTE
    db.session.flush()
    people_service.refresh(obligation, member, req)
    return submission


def admin_problems() -> list:
    """What the admin People compliance page shows: the problem that kept the latest ``orientation.md`` out,
    and any problem the template in use has when rendered now (a policy or control it names changed)."""
    problems = []
    clear_render_cache()  # the admin page always shows the present state
    stored = template_problem()
    if stored:
        problems.append(f"the latest orientation.md was refused: {stored}")
    live = render().problems
    problems += [f"the template in use: {problem}" for problem in live]
    if live:
        problems.append("people complete the last version that rendered without a problem; admins are not gated "
                        "until the template renders again")
    return problems
