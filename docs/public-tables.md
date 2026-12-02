# Public tables

An evidence collector can publish a table of what it observed on a public trust page. The AI transparency page (`/ai-transparency`) renders every published table below its statement text.

## How a collector publishes a table

A target of the `http_json` collector carries a `public_table` block in the collector's configuration:

```json
"public_table": {
  "page": "ai_transparency",
  "title": "Services in production",
  "items_path": ["items"],
  "columns": [
    {"title": "Feature", "field": "feature_label"},
    {"title": "Provider", "field": "provider", "value_labels": {"acme": "Acme Inc."}}
  ]
}
```

When the target's fetch succeeds, every check result of the target stores the table in `detail["public_table"]` as `page`, `title`, `columns`, `rows` and `generated_at`. Cells are plain strings after `value_labels`; a missing value is an empty cell.

## What the page shows

- One section per table: the title as a heading, the table with column headers, and `Checked YYYY-MM-DD HH:MM UTC`.
- The latest stored table for each collector and title. When the collector's most recent check of the target did not complete, the table remains and a note states that it shows the last completed check.
- A table appears only while its collector is enabled and the collector's configuration still has a target publishing that page and title. Disabling the collector, or removing or retitling the target, removes the table from the page at once.
- The page is part of the `ai_transparency` public section; when that section is unpublished the page answers 404.

## What is never shown

- Check outcomes, messages, evidence and every detail key other than `public_table`.
- Targets, URLs, credentials and collector configuration.
- Stored tables that are malformed; the page skips them and renders the rest.

Every cell is HTML-escaped when rendered.
