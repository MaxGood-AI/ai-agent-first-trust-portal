"""AWS CodeCommit checks for the git collector.

The change-approval control the portal recognises is an independent AI
red-team review (an AI agent on a different model from the one that made
the change), an automated security scan and the accountable human's "done."
verification, with each change pushed directly to the repository's default
branch. The review and the verification live in the decision log; on the
branch, every change carries a structured commit message with ``## Problem``,
``## Solution`` and ``## Verified`` sections. These checks read that record:

``check_repository_inventory``
    The account's CodeCommit repositories, and which of them are in the
    change-management scope.
``check_change_management``
    For each repository in scope, every commit at the head of the default
    branch that this check has not checked before passes only when its
    message carries the three sections, each a ``##`` heading line (any case)
    followed by text before the next ``#`` or ``##`` heading; a closing
    paragraph of git trailers (``Co-Authored-By:``, ``Signed-off-by:``) is
    not section text. A merge commit (more than one parent) records no change
    of its own; the commits it brings in are checked one by one.

Each commit is checked once, and a run reads only the head of the default
branch and the commits that reached it after the previous check. A
repository's marker is the head commit its latest completed check recorded
(``detail["head_commit"]``); a run checks the commits reachable from the head
and not from the marker, as ``git rev-list head ^marker`` lists them, so a
commit undone and made again is checked as the new commit it is, and an undo
alone brings no new commit. A repository with no marker, or whose marker
commit no longer exists or shares no history with the head, checks the head
commit alone. A commit that lacks the sections fails the run that finds it
(that run's result is the record of the exception) and the next run, finding
no such commit, passes. A repository with no new commit passes with "no new
commits". More new commits than the walk reads (``MAX_COMMITS_PER_REPO``)
fail the run as ``incomplete``, and the head becomes the marker all the same.

Scope: every repository in the account, or those named in ``repositories``,
less those named in ``exclude_repositories`` (the repositories the risk
register designates as neither customer-facing nor processing customer
data). An empty scope fails.

Bounds: at most ``MAX_REPOSITORIES`` repositories per run and
``MAX_COMMITS_PER_REPO`` GetCommit calls per repository. Check names are at
most ``MAX_CHECK_NAME_LENGTH`` characters (the database column): a longer
repository name is shortened and suffixed with a hash of the full name, and
the full name is in the result's ``detail``.

Each function takes a boto3 session (and, for the change-management check, a
``markers`` function that returns a repository's marker commit id or None) and returns ``list[CheckResult]``. The
functions never raise; any exception becomes a ``status="error"`` result,
which makes the collector run partial or failed.
"""

import hashlib
import heapq
import logging
import re
from datetime import datetime, timezone
from typing import Any, Callable

from app.services.git_sources.providers import _parse_codecommit_date
from collectors.base import CheckResult

logger = logging.getLogger(__name__)

CHANGE_MANAGEMENT_TEST = "Change management process"
CHECK_PREFIX = "codecommit_change_management"

REQUIRED_SECTIONS = ("Problem", "Solution", "Verified")
_HEADING = re.compile(r"^[ \t]*(#{1,2})[ \t]+(.*?)[ \t]*$")
_TRAILER = re.compile(r"^([A-Za-z][A-Za-z0-9-]*):[ \t]")

MAX_REPOSITORIES = 200
MAX_COMMITS_PER_REPO = 500
MAX_CHECK_NAME_LENGTH = 128
SHORT_ID_LENGTH = 7
MESSAGE_ID_LIMIT = 10


def _is_trailer_block(lines: list[str]) -> bool:
    """A closing paragraph of git trailers: every line ``Key: value`` and at
    least one key a standard attribution trailer (``*-by``, ``Change-Id``)."""
    keys = [_TRAILER.match(line.strip()) for line in lines]
    if not lines or not all(keys):
        return False
    return any(k.group(1).lower().endswith("-by") or k.group(1).lower() == "change-id" for k in keys)


def _section_lines(message: str) -> list[str]:
    """The message's lines without its closing git trailer paragraph."""
    lines = (message or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    end = len(lines)
    while end and not lines[end - 1].strip():
        end -= 1
    start = end
    while start and lines[start - 1].strip():
        start -= 1
    if _is_trailer_block(lines[start:end]):
        return lines[:start]
    return lines[:end]


def missing_sections(message: str) -> list[str]:
    """Return the required sections a commit message lacks or leaves empty, in order."""
    wanted = {name.lower() for name in REQUIRED_SECTIONS}
    has_text: dict[str, bool] = {}
    current = None
    for line in _section_lines(message):
        heading = _HEADING.match(line)
        if heading:
            title = heading.group(2).lower()
            current = title if len(heading.group(1)) == 2 and title in wanted else None
            if current is not None:
                has_text.setdefault(current, False)
            continue
        if current is not None and line.strip():
            has_text[current] = True
    return [name for name in REQUIRED_SECTIONS if not has_text.get(name.lower())]


def check_name_for(repository: str) -> str:
    """The per-repository check name, at most ``MAX_CHECK_NAME_LENGTH`` characters."""
    name = f"{CHECK_PREFIX}:{repository}"
    if len(name) <= MAX_CHECK_NAME_LENGTH:
        return name
    digest = hashlib.sha256(repository.encode("utf-8")).hexdigest()[:8]
    keep = MAX_CHECK_NAME_LENGTH - len(CHECK_PREFIX) - len(digest) - 2
    return f"{CHECK_PREFIX}:{repository[:keep]}~{digest}"


def _list_repository_names(cc: Any) -> list[str]:
    names: list[str] = []
    for page in cc.get_paginator("list_repositories").paginate():
        for repository in page.get("repositories", []):
            names.append(repository["repositoryName"])
    return sorted(names)


def repositories_in_scope(
    names: list[str],
    repositories: list[str] | None,
    exclude_repositories: list[str] | None,
) -> tuple[list[str], list[str]]:
    """Return ``(in_scope, excluded)`` from the account's repository names."""
    include = set(repositories or [])
    exclude = set(exclude_repositories or [])
    candidates = [name for name in names if not include or name in include]
    excluded = [name for name in candidates if name in exclude]
    return [name for name in candidates if name not in exclude], excluded


def check_repository_inventory(
    session: Any,
    repositories: list[str] | None = None,
    exclude_repositories: list[str] | None = None,
) -> list[CheckResult]:
    """Verify the account has at least one CodeCommit repository and record
    which repositories the change-management check covers."""
    try:
        cc = session.client("codecommit")
        names = _list_repository_names(cc)

        if not names:
            return [
                CheckResult(
                    check_name="codecommit_inventory",
                    status="fail",
                    target_test_name=CHANGE_MANAGEMENT_TEST,
                    message="No CodeCommit repositories found",
                    evidence_description="No CodeCommit repositories in the account",
                )
            ]
        in_scope, excluded = repositories_in_scope(names, repositories, exclude_repositories)
        return [
            CheckResult(
                check_name="codecommit_inventory",
                status="pass",
                target_test_name=CHANGE_MANAGEMENT_TEST,
                message=(
                    f"{len(names)} CodeCommit repositories found, "
                    f"{len(in_scope)} in change-management scope"
                ),
                detail={
                    "count": len(names),
                    "names": names[:50],
                    "in_scope": in_scope[:50],
                    "in_scope_count": len(in_scope),
                    "excluded": excluded,
                },
                evidence_description=(
                    f"{len(names)} CodeCommit repositories in account; "
                    f"{len(in_scope)} in change-management scope"
                    + (f", excluded: {', '.join(excluded)}" if excluded else "")
                ),
            )
        ]
    except Exception as exc:  # noqa: BLE001
        logger.exception("codecommit_inventory check failed")
        return [
            CheckResult(
                check_name="codecommit_inventory",
                status="error",
                target_test_name=CHANGE_MANAGEMENT_TEST,
                message=str(exc),
            )
        ]


class _Reader:
    """Reads a repository's commits once each (``GetCommit``)."""

    def __init__(self, cc: Any, repository: str, now: datetime):
        self.cc = cc
        self.repository = repository
        self.now = now
        self.cache: dict[str, dict] = {}

    def get(self, commit_id: str) -> dict:
        if commit_id not in self.cache:
            self.cache[commit_id] = _fetch_commit(self.cc, self.repository, commit_id, self.now)
        return self.cache[commit_id]


def _fetch_commit(cc: Any, repository: str, commit_id: str, now: datetime) -> dict:
    commit = cc.get_commit(repositoryName=repository, commitId=commit_id).get("commit") or {}
    committer = commit.get("committer") or {}
    author = commit.get("author") or {}
    moment = (_parse_codecommit_date(committer.get("date"))
              or _parse_codecommit_date(author.get("date"))
              or now)
    return {
        "commit_id": commit_id,
        "parents": list(commit.get("parents") or []),
        "message": commit.get("message") or "",
        "dated": moment,
    }


_NEW = 1  # reachable from the head
_OLD = 2  # reachable from the marker


def _read_since(reader: _Reader, head: str, marker: str) -> tuple[dict, bool] | None:
    """The commits reachable from ``head`` and not from ``marker``, read newest
    first by date as ``git rev-list head ^marker`` does.

    The marker may be an ancestor of the head (commits pushed on top of it),
    a descendant of it (commits undone) or on a branch of history the head
    left (commits undone and made again); in each case the commits are those
    the head has and the marker has not.

    Returns ``(commits by id, incomplete)``, ``incomplete`` meaning the walk
    stopped at ``MAX_COMMITS_PER_REPO`` commits with new commits unread; or
    None when ``marker`` no longer exists or shares no history with the head
    (the whole history of the head was read without meeting the marker's).
    Raises when a commit cannot be read for any other reason.
    """
    flags: dict[str, int] = {}
    popped: set[str] = set()
    heap: list[tuple[float, str]] = []

    def push(commit_id: str, flag: int) -> None:
        flags[commit_id] = flag
        heapq.heappush(heap, (-reader.get(commit_id)["dated"].timestamp(), commit_id))

    def inherit(commit_id: str, flag: int) -> None:
        """Give ``commit_id``'s parents ``flag``, reaching down through commits already read."""
        stack = [commit_id]
        while stack:
            current = stack.pop()
            for parent in reader.cache[current]["parents"]:
                if parent not in flags:
                    push(parent, flag)
                elif flag & ~flags[parent]:
                    flags[parent] |= flag
                    if parent in popped:
                        stack.append(parent)

    try:
        push(marker, _OLD)
    except Exception as exc:  # noqa: BLE001
        if getattr(exc, "response", {}).get("Error", {}).get("Code", "").startswith("CommitDoesNotExist"):
            return None
        raise
    if head in flags:
        flags[head] |= _NEW
    else:
        push(head, _NEW)
    while heap and len(reader.cache) < MAX_COMMITS_PER_REPO + 1:  # the marker is read but not walked back
        if all(flags[commit_id] & _OLD for _, commit_id in heap):
            break
        _, commit_id = heapq.heappop(heap)
        popped.add(commit_id)
        inherit(commit_id, flags[commit_id])
    unread_new = any(not flags[commit_id] & _OLD for _, commit_id in heap)
    shared = any(flag == _NEW | _OLD for flag in flags.values())
    if not shared and not unread_new:
        return None  # the whole history of the head was read without meeting the marker's
    commits = {commit_id: reader.cache[commit_id] for commit_id in popped
               if flags[commit_id] & _NEW and not flags[commit_id] & _OLD}
    return commits, unread_new


def _short(commit_id: str) -> str:
    return commit_id[:SHORT_ID_LENGTH]


def _check_repository(cc: Any, repository: str, now: datetime, marker: str | None = None) -> CheckResult:
    check_name = check_name_for(repository)
    reader = _Reader(cc, repository, now)
    since = None
    marker_lost = False
    try:
        metadata = cc.get_repository(repositoryName=repository).get("repositoryMetadata") or {}
        branch = metadata.get("defaultBranch")
        head = None
        if branch:
            head = (cc.get_branch(repositoryName=repository, branchName=branch)
                    .get("branch") or {}).get("commitId")
        commits, incomplete = {}, False
        if head and marker:
            since = _read_since(reader, head, marker)
            marker_lost = since is None
        if since is not None:
            commits, incomplete = since
        elif head:
            commits = {head: reader.get(head)}
    except Exception as exc:  # noqa: BLE001
        logger.warning("codecommit_change_management failed on %s: %s", repository, exc)
        return CheckResult(
            check_name=check_name,
            status="error",
            target_test_name=CHANGE_MANAGEMENT_TEST,
            message=f"Error on {repository}: {exc}",
            detail={"repository": repository},
        )

    changes = [commit for commit in commits.values() if len(commit["parents"]) < 2]
    failing = [commit for commit in changes if missing_sections(commit["message"])]
    failing_ids = [_short(commit["commit_id"]) for commit in failing]
    sections = ", ".join(f"## {name}" for name in REQUIRED_SECTIONS)
    detail = {
        "repository": repository,
        "branch": branch,
        "head_commit": head,
        "checked": "new_commits" if since is not None else "head_commit",
        "since_commit": marker if since is not None else None,
        "marker_lost": marker_lost,
        "commits": len(changes),
        "compliant": len(changes) - len(failing),
        "noncompliant": len(failing),
        "merge_commits": len(commits) - len(changes),
        "failing_commits": failing_ids,
        "commits_read": len(reader.cache),
        "incomplete": incomplete,
        "max_commits": MAX_COMMITS_PER_REPO,
    }
    label = f"Repo {repository} ({branch})" if branch else f"Repo {repository}"

    def result(status: str, message: str, evidence: str) -> CheckResult:
        return CheckResult(
            check_name=check_name,
            status=status,
            target_test_name=CHANGE_MANAGEMENT_TEST,
            message=f"{label}: {message}",
            detail=detail,
            evidence_description=f"CodeCommit repo {repository}: {evidence}",
        )

    if since is None:
        note = (f"; the previous check's commit {_short(marker)} shares no history with the head, "
                "so the head commit alone is checked") if marker_lost else ""
        if not head:
            return result("pass", f"no commits{note}", "no commits")
        short = _short(head)
        if not changes:
            merge = f"the head commit {short} is a merge commit, which records no change of its own"
            return result("pass", f"{merge}{note}", merge)
        if failing:
            return result("fail", f"the head commit {short} lacks {sections} with text{note}",
                          f"the head commit {short} lacks a structured {sections} message")
        return result("pass", f"the head commit {short} carries {sections}{note}",
                      f"the head commit {short} carries a structured {sections} message")

    window = f"since {_short(marker)}"
    beyond = (
        f"; the new commits reach beyond the {detail['commits_read']} commits read, "
        "so the oldest of them are unchecked"
    ) if incomplete else ""
    if failing:
        listed = ", ".join(failing_ids[:MESSAGE_ID_LIMIT])
        more = f" and {len(failing_ids) - MESSAGE_ID_LIMIT} more" if len(failing_ids) > MESSAGE_ID_LIMIT else ""
        return result(
            "fail",
            f"{len(failing)} of {len(changes)} commits {window} lack {sections} with text: {listed}{more}{beyond}",
            f"{len(failing)} of {len(changes)} commits {window} lack a structured {sections} message",
        )
    if incomplete:
        return result(
            "fail",
            f"the {len(changes)} commits {window} among those read carry {sections}{beyond}",
            f"the commits {window} reach beyond the {detail['commits_read']} commits read; "
            "the change record is verified only for those",
        )
    if not changes:
        return result("pass", f"no new commits {window}", f"no new commits {window}")
    return result(
        "pass",
        f"all {len(changes)} commits {window} carry {sections}",
        f"all {len(changes)} commits {window} carry a structured {sections} message",
    )


def _marker_of(markers: Callable[[str], str | None] | None, repository: str) -> str | None:
    """The repository's marker; None when there is none or it cannot be read."""
    if markers is None:
        return None
    try:
        return markers(repository)
    except Exception:  # noqa: BLE001 - without a marker the head commit is checked
        logger.exception("Could not read the marker of %s", repository)
        return None


def check_change_management(
    session: Any,
    repositories: list[str] | None = None,
    exclude_repositories: list[str] | None = None,
    now: datetime | None = None,
    markers: Callable[[str], str | None] | None = None,
) -> list[CheckResult]:
    """Check each commit at the head of each in-scope repository's default
    branch once for the structured change record (one result per repository).

    ``markers(repository)`` returns the head commit the repository's latest
    completed check recorded, or None: the commits the head has and it has
    not are checked, else the head commit alone."""
    try:
        cc = session.client("codecommit")
        names = _list_repository_names(cc)
        in_scope, excluded = repositories_in_scope(names, repositories, exclude_repositories)
        now = now or datetime.now(timezone.utc)

        results: list[CheckResult] = []
        known = set(names)
        for name in sorted(set(repositories or []) - known - set(exclude_repositories or [])):
            results.append(
                CheckResult(
                    check_name=check_name_for(name),
                    status="error",
                    target_test_name=CHANGE_MANAGEMENT_TEST,
                    message=f"Repository {name} is not among the account's CodeCommit repositories",
                    detail={"repository": name},
                )
            )

        if not in_scope:
            results.append(
                CheckResult(
                    check_name=CHECK_PREFIX,
                    status="fail",
                    target_test_name=CHANGE_MANAGEMENT_TEST,
                    message="No repositories in change-management scope",
                    detail={"repository_count": len(names), "excluded": excluded},
                    evidence_description="No CodeCommit repository is in change-management scope",
                )
            )
            return results

        if len(in_scope) > MAX_REPOSITORIES:
            results.append(
                CheckResult(
                    check_name=CHECK_PREFIX,
                    status="error",
                    target_test_name=CHANGE_MANAGEMENT_TEST,
                    message=(
                        f"{len(in_scope)} repositories in scope; the first {MAX_REPOSITORIES} "
                        "are checked. Narrow the scope with repositories or exclude_repositories."
                    ),
                    detail={"in_scope_count": len(in_scope), "max_repositories": MAX_REPOSITORIES},
                )
            )
            in_scope = in_scope[:MAX_REPOSITORIES]

        for repository in in_scope:
            results.append(_check_repository(
                cc, repository, now, marker=_marker_of(markers, repository)))
        return results
    except Exception as exc:  # noqa: BLE001
        logger.exception("codecommit_change_management check failed")
        return [
            CheckResult(
                check_name=CHECK_PREFIX,
                status="error",
                target_test_name=CHANGE_MANAGEMENT_TEST,
                message=str(exc),
            )
        ]
