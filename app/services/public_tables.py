"""Public tables published by evidence collectors.

A collector target may carry a ``public_table`` block naming a public page and
a title. When a check run fetches that target successfully, every check result
of the target stores the rendered table in ``detail["public_table"]`` as
``{"page", "title", "columns", "rows", "generated_at"}``. This module selects
the latest such table per collector and title for one public page.

A table is shown only while its collector config is enabled and the config's
targets still publish a table with the same page and title. Malformed stored
detail is skipped, so the public page never fails because of it.
"""

from datetime import datetime, timezone

from app.models import CollectorCheckResult, CollectorConfig, CollectorRun

# Newest runs examined per collector config; bounds the scan.
RUN_SCAN_LIMIT = 20


def _as_utc(value):
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _published_targets(config, page):
    """Targets of ``config`` that publish a table on ``page``, keyed by title."""
    found = {}
    settings = config.config if isinstance(config.config, dict) else {}
    targets = settings.get("targets")
    if not isinstance(targets, list):
        return found
    for target in targets:
        if not isinstance(target, dict):
            continue
        spec = target.get("public_table")
        if not isinstance(spec, dict) or spec.get("page") != page:
            continue
        title = spec.get("title")
        if not isinstance(title, str) or not title:
            continue
        checks = target.get("checks")
        names = {c.get("check_name") for c in checks if isinstance(c, dict)} if isinstance(checks, list) else set()
        found[title] = names
    return found


def _clean_table(raw, page, title):
    """The table dict from stored detail, or None when it is malformed."""
    if not isinstance(raw, dict) or raw.get("page") != page or raw.get("title") != title:
        return None
    columns, rows = raw.get("columns"), raw.get("rows")
    if not isinstance(columns, list) or not isinstance(rows, list):
        return None
    if not all(isinstance(c, str) for c in columns):
        return None
    clean_rows = []
    for row in rows:
        if not isinstance(row, list) or len(row) > len(columns):
            return None
        if not all(isinstance(cell, (str, int, float)) and not isinstance(cell, bool) for cell in row):
            return None
        clean_rows.append([str(cell) for cell in row] + [""] * (len(columns) - len(row)))
    generated_at = raw.get("generated_at")
    return {"title": title, "columns": list(columns), "rows": clean_rows,
            "generated_at": generated_at if isinstance(generated_at, str) else None}


def _tables_for_config(config, page, titles):
    runs = (CollectorRun.query.filter_by(collector_config_id=config.id)
            .order_by(CollectorRun.started_at.desc()).limit(RUN_SCAN_LIMIT).all())
    if not runs:
        return []
    run_ids = [run.id for run in runs]
    by_run = {run_id: [] for run_id in run_ids}
    for result in CollectorCheckResult.query.filter(CollectorCheckResult.collector_run_id.in_(run_ids)).all():
        by_run[result.collector_run_id].append(result)

    tables = []
    for title, check_names in titles.items():
        shown = None
        failed_after_shown = False
        for run in runs:  # newest first
            results = by_run[run.id]
            table = None
            for result in results:
                detail = result.detail if isinstance(result.detail, dict) else {}
                table = _clean_table(detail.get("public_table"), page, title)
                if table:
                    break
            if table:
                shown = (table, _as_utc(run.finished_at) or _as_utc(run.started_at))
                break
            attempted = any(r.check_name in check_names for r in results) if check_names else bool(results)
            if attempted:
                failed_after_shown = True
        if shown:
            table, checked_at = shown
            tables.append({**table, "checked_at": checked_at, "latest_check_failed": failed_after_shown})
    return tables


def latest_public_tables(page):
    """Latest published table per (collector config, title) for ``page``."""
    tables = []
    try:
        configs = CollectorConfig.query.filter_by(enabled=True).order_by(CollectorConfig.name).all()
        for config in configs:
            titles = _published_targets(config, page)
            if titles:
                tables.extend(_tables_for_config(config, page, titles))
    except Exception:  # the public page must render even when the table data cannot be read
        from flask import current_app
        current_app.logger.exception("Public tables could not be loaded for page %s", page)
        return []
    return tables
