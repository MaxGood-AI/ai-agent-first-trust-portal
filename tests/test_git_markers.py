"""The git collector checks each commit once: markers, the walk since a marker and the stored marker."""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from app.models import CollectorCheckResult, CollectorConfig, CollectorRun, db
from collectors.git import GitCollector, codecommit_checks
from collectors.git.collector import stored_marker
from tests.conftest import reset_database
from tests.test_phase5_collectors import (
    STRUCTURED,
    UNSTRUCTURED,
    _fake_codecommit_session,
    _linear,
    _repo,
)

CHECK = "codecommit_change_management:repo"


@pytest.fixture
def app_ctx(shared_app):
    with shared_app.app_context():
        reset_database()
        yield shared_app
        db.session.remove()


def _check(commits, marker=None, **kwargs):
    session, cc = _fake_codecommit_session(repository_names=["repo"], repos={"repo": _repo(commits)})
    results = codecommit_checks.check_change_management(
        session, markers=lambda repository: marker, **kwargs)
    return {r.check_name: r for r in results}[CHECK], cc


def _fetched(cc):
    return [call.kwargs["commitId"] for call in cc.get_commit.call_args_list]


def test_a_repository_without_a_marker_checks_the_head_commit_alone():
    commits = _linear("a", [(1, STRUCTURED), (2, UNSTRUCTURED)])
    result, cc = _check(commits)
    assert result.status == "pass"
    assert result.detail["checked"] == "head_commit"
    assert result.detail["since_commit"] is None
    assert result.detail["head_commit"] == commits[0][0]
    assert result.detail["marker_lost"] is False
    assert _fetched(cc) == [commits[0][0]]


def test_only_the_commits_after_the_marker_are_checked():
    commits = _linear("a", [(1, STRUCTURED), (2, STRUCTURED), (3, UNSTRUCTURED), (4, UNSTRUCTURED)])
    result, cc = _check(commits, marker=commits[2][0])
    assert result.status == "pass"
    assert result.detail["checked"] == "new_commits"
    assert result.detail["commits"] == 2
    assert result.detail["since_commit"] == commits[2][0]
    assert result.detail["head_commit"] == commits[0][0]
    assert f"all 2 commits since {commits[2][0][:7]}" in result.message
    assert commits[3][0] not in _fetched(cc)


def test_a_commit_without_the_sections_fails_the_run_that_finds_it_and_the_next_run_passes():
    commits = _linear("a", [(1, STRUCTURED), (2, UNSTRUCTURED), (3, STRUCTURED)])
    first, _ = _check(commits, marker=commits[2][0])
    assert first.status == "fail"
    assert first.detail["failing_commits"] == [commits[1][0][:7]]
    assert first.detail["head_commit"] == commits[0][0]

    newer = [("n" * 40, [commits[0][0]], 0, STRUCTURED)] + commits
    second, _ = _check(newer, marker=first.detail["head_commit"])
    assert second.status == "pass"
    assert second.detail["commits"] == 1


def test_no_new_commits_passes():
    commits = _linear("a", [(1, UNSTRUCTURED), (2, UNSTRUCTURED)])
    result, cc = _check(commits, marker=commits[0][0])
    assert result.status == "pass"
    assert result.detail["commits"] == 0
    assert f"no new commits since {commits[0][0][:7]}" in result.message
    assert _fetched(cc) == [commits[0][0]]


def test_a_merge_brings_in_its_unchecked_side_and_not_what_the_marker_already_has():
    base, marker, side_old, merge_main, side_new, merge = ("b" * 40, "c" * 40, "d" * 40, "e" * 40, "f" * 40, "9" * 40)
    commits = [
        (merge, [merge_main, side_new], 1, "Merge feature"),
        (merge_main, [marker], 2, STRUCTURED),
        (side_new, [base], 3, UNSTRUCTURED),
        (marker, [base, side_old], 4, "Merge earlier feature"),
        (side_old, [base], 5, UNSTRUCTURED),
        (base, [], 6, STRUCTURED),
    ]
    result, _ = _check(commits, marker=marker)
    assert result.detail["commits"] == 2
    assert result.detail["merge_commits"] == 1
    assert result.detail["failing_commits"] == [side_new[:7]]
    assert result.detail["since_commit"] == marker


def test_a_new_side_branch_dated_before_the_marker_is_still_checked():
    base, marker, side, merge = "b" * 40, "c" * 40, "d" * 40, "e" * 40
    commits = [
        (merge, [marker, side], 1, "Merge old feature"),
        (marker, [base], 2, STRUCTURED),
        (side, [base], 40, UNSTRUCTURED),
        (base, [], 50, STRUCTURED),
    ]
    result, _ = _check(commits, marker=marker)
    assert result.status == "fail"
    assert result.detail["failing_commits"] == [side[:7]]
    assert result.detail["commits"] == 1


def test_a_commit_undone_and_made_again_is_checked_as_the_new_commit():
    remade, undone, base, old = "r" * 40, "u" * 40, "b" * 40, "o" * 40
    commits = [
        (remade, [base], 1, STRUCTURED),
        (undone, [base], 2, UNSTRUCTURED),
        (base, [old], 3, STRUCTURED),
        (old, [], 40, UNSTRUCTURED),
    ]
    result, cc = _check(commits, marker=undone)
    assert result.status == "pass"
    assert result.detail["checked"] == "new_commits"
    assert result.detail["marker_lost"] is False
    assert result.detail["since_commit"] == undone
    assert result.detail["commits"] == 1
    assert f"all 1 commits since {undone[:7]}" in result.message
    assert old not in _fetched(cc)


def test_a_commit_made_again_without_the_sections_fails():
    remade, undone, base = "r" * 40, "u" * 40, "b" * 40
    commits = [
        (remade, [base], 1, UNSTRUCTURED),
        (undone, [base], 2, STRUCTURED),
        (base, [], 3, STRUCTURED),
    ]
    result, _ = _check(commits, marker=undone)
    assert result.status == "fail"
    assert result.detail["failing_commits"] == [remade[:7]]


def test_an_undo_alone_brings_no_new_commit():
    base, undone, old = "b" * 40, "u" * 40, "o" * 40
    commits = [
        (base, [old], 3, STRUCTURED),
        (undone, [base], 2, UNSTRUCTURED),
        (old, [], 40, UNSTRUCTURED),
    ]
    result, cc = _check(commits, marker=undone)
    assert result.status == "pass"
    assert result.detail["commits"] == 0
    assert f"no new commits since {undone[:7]}" in result.message
    assert old not in _fetched(cc)


def test_a_marker_sharing_no_history_with_the_head_checks_the_head_commit_alone():
    commits = _linear("a", [(1, STRUCTURED), (2, UNSTRUCTURED)])
    elsewhere = ("z" * 40)
    session, cc = _fake_codecommit_session(
        repository_names=["repo"],
        repos={"repo": {**_repo(commits), "commits": commits + [(elsewhere, [], 3, STRUCTURED)]}})
    results = codecommit_checks.check_change_management(session, markers=lambda repository: elsewhere)
    result = {r.check_name: r for r in results}[CHECK]
    assert result.status == "pass"
    assert result.detail["checked"] == "head_commit"
    assert result.detail["marker_lost"] is True
    assert result.detail["since_commit"] is None
    assert result.detail["commits"] == 1
    assert "shares no history with the head, so the head commit alone is checked" in result.message


def test_a_marker_commit_that_no_longer_exists_checks_the_head_commit_alone():
    commits = _linear("a", [(1, STRUCTURED)])
    session, cc = _fake_codecommit_session(repository_names=["repo"], repos={"repo": _repo(commits)})
    served = cc.get_commit.side_effect

    class Gone(Exception):
        response = {"Error": {"Code": "CommitDoesNotExistException"}}

    def get_commit(repositoryName, commitId):
        if commitId == "9" * 40:
            raise Gone()
        return served(repositoryName=repositoryName, commitId=commitId)

    cc.get_commit.side_effect = get_commit
    results = codecommit_checks.check_change_management(session, markers=lambda repository: "9" * 40)
    result = {r.check_name: r for r in results}[CHECK]
    assert result.status == "pass"
    assert result.detail["marker_lost"] is True
    assert result.detail["checked"] == "head_commit"


def test_an_unreadable_marker_commit_is_an_error_and_records_no_head():
    commits = _linear("a", [(1, STRUCTURED)])
    session, cc = _fake_codecommit_session(repository_names=["repo"], repos={"repo": _repo(commits)})
    served = cc.get_commit.side_effect

    def get_commit(repositoryName, commitId):
        if commitId == "9" * 40:
            raise RuntimeError("throttled")
        return served(repositoryName=repositoryName, commitId=commitId)

    cc.get_commit.side_effect = get_commit
    results = codecommit_checks.check_change_management(session, markers=lambda repository: "9" * 40)
    result = {r.check_name: r for r in results}[CHECK]
    assert result.status == "error"
    assert "head_commit" not in result.detail


def test_more_new_commits_than_the_walk_reads_fail_as_incomplete(monkeypatch):
    monkeypatch.setattr(codecommit_checks, "MAX_COMMITS_PER_REPO", 3)
    commits = _linear("a", [(1, STRUCTURED)] * 8)
    result, _ = _check(commits, marker=commits[7][0])
    assert result.status == "fail"
    assert result.detail["incomplete"] is True
    assert "the new commits reach beyond" in result.message
    assert result.detail["head_commit"] == commits[0][0]


def test_a_failing_marker_function_checks_the_head_commit_alone():
    commits = _linear("a", [(1, STRUCTURED), (2, UNSTRUCTURED)])
    session, _ = _fake_codecommit_session(repository_names=["repo"], repos={"repo": _repo(commits)})

    def broken(repository):
        raise RuntimeError("database down")

    results = codecommit_checks.check_change_management(session, markers=broken)
    result = {r.check_name: r for r in results}[CHECK]
    assert result.status == "pass"
    assert result.detail["checked"] == "head_commit"


# ---------------------------------------------------------------------------
# The marker store: the run history
# ---------------------------------------------------------------------------

def _run(config, finished, status="success", error=None):
    run = CollectorRun(id=str(uuid.uuid4()), collector_config_id=config.id, trigger_type="trigger",
                       status=status, started_at=finished, finished_at=finished if status != "running" else None,
                       error_message=error)
    db.session.add(run)
    return run


def _result(run, repository, head, status="pass"):
    detail = {"repository": repository, "head_commit": head} if head is not None else {"repository": repository}
    db.session.add(CollectorCheckResult(
        id=str(uuid.uuid4()), collector_run_id=run.id,
        check_name=codecommit_checks.check_name_for(repository), status=status, detail=detail))


@pytest.fixture
def config(app_ctx):
    config = CollectorConfig(id=str(uuid.uuid4()), name="git", enabled=True, credential_mode="task_role",
                             config={"provider": "codecommit"})
    db.session.add(config)
    db.session.commit()
    return config


def _at(minutes):
    return datetime(2040, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=minutes)


def test_the_marker_is_the_head_of_the_latest_completed_result(config):
    for minutes, head in ((1, "a" * 40), (3, "c" * 40), (2, "b" * 40)):
        _result(_run(config, _at(minutes)), "repo", head)
    db.session.commit()
    assert stored_marker(config.id, "repo") == "c" * 40


def test_a_failing_result_records_the_marker_too(config):
    _result(_run(config, _at(1), status="failure"), "repo", "a" * 40, status="fail")
    db.session.commit()
    assert stored_marker(config.id, "repo") == "a" * 40


def test_an_error_result_leaves_the_marker_where_it_was(config):
    _result(_run(config, _at(1)), "repo", "a" * 40)
    _result(_run(config, _at(2), status="partial"), "repo", None, status="error")
    db.session.commit()
    assert stored_marker(config.id, "repo") == "a" * 40


def test_an_unfinished_or_interrupted_run_does_not_move_the_marker(config):
    _result(_run(config, _at(1)), "repo", "a" * 40)
    _result(_run(config, _at(2), status="running"), "repo", "b" * 40)
    _result(_run(config, _at(3), status="failure", error="Interrupted: the process stopped"), "repo", "c" * 40)
    db.session.commit()
    assert stored_marker(config.id, "repo") == "a" * 40


def test_markers_are_per_repository_and_per_collector(config):
    other = CollectorConfig(id=str(uuid.uuid4()), name="aws", enabled=True, credential_mode="none")
    db.session.add(other)
    run = _run(config, _at(1))
    _result(run, "alpha", "a" * 40)
    _result(run, "beta", "b" * 40)
    _result(_run(other, _at(2)), "alpha", "c" * 40)
    db.session.commit()
    assert stored_marker(config.id, "alpha") == "a" * 40
    assert stored_marker(config.id, "beta") == "b" * 40
    assert stored_marker(config.id, "gamma") is None
    assert stored_marker(None, "alpha") is None


def test_a_long_repository_name_keeps_its_own_marker(config):
    long_name = "r" * 200
    run = _run(config, _at(1))
    _result(run, long_name, "a" * 40)
    _result(run, "r" * 199, "b" * 40)
    db.session.commit()
    assert stored_marker(config.id, long_name) == "a" * 40
    assert stored_marker(config.id, "r" * 199) == "b" * 40


def test_the_collector_checks_each_commit_once_across_runs(config):
    """Two runs of the collector: the second checks only what the first has not."""
    first_commits = _linear("a", [(1, UNSTRUCTURED), (2, STRUCTURED)])
    session, _ = _fake_codecommit_session(repository_names=["repo"], repos={"repo": _repo(first_commits)})
    with patch("boto3.Session", return_value=session):
        results = GitCollector(config=config).run()
    first = {r.check_name: r for r in results}[CHECK]
    assert first.status == "fail"

    run = _run(config, _at(1), status="failure")
    _result(run, "repo", first.detail["head_commit"], status="fail")
    db.session.commit()

    newer = [("n" * 40, [first_commits[0][0]], 0, STRUCTURED)] + first_commits
    session, _ = _fake_codecommit_session(repository_names=["repo"], repos={"repo": _repo(newer)})
    with patch("boto3.Session", return_value=session):
        results = GitCollector(config=config).run()
    second = {r.check_name: r for r in results}[CHECK]
    assert second.status == "pass"
    assert second.detail["commits"] == 1
    assert second.detail["since_commit"] == first_commits[0][0]
