# AWS exercise checks

The `aws` collector judges three exercises from the records they leave and from AWS's own records of the same events:

| Test | Check function | Module | Settings key | Freshness window |
|---|---|---|---|---|
| Restore testing | `check_restore_exercise` | `collectors/aws/restore_checks.py` | `restore_exercise` | 90 days |
| Disaster recovery testing | `check_dr_exercise` | `collectors/aws/dr_checks.py` | `dr_exercise` | 365 days |
| Security incident testing | `check_incident_exercise` | `collectors/aws/incident_exercise_checks.py` | `incident_exercise` | 70 days |

An exercise runs on a schedule and on demand, in the organisation's own AWS account, and writes one record once to the write-once evidence store (`docs/evidence-repo-spec.md` -> "Evidence store"). The portal reads the store object and the AWS service records of the same event, so a record that was altered, replaced by a hand-written file or contradicted by AWS fails. The portal documents the fields it reads; the producer of the records documents the rest.

## How a check behaves

- **Not configured.** A check whose settings key is absent from the collector's `config` returns one `skipped` result and leaves its test untouched.
- **Fail closed.** A configured check never returns `error` for its own sources. An unreadable source, a malformed record, a second object version, a missing retention date, a checksum that differs or a missing required setting is a `fail` result.
- **Results.** All criteria passing returns one `pass` result (`restore_exercise`, `dr_exercise` or `incident_exercise`) whose `detail` lists the values compared and whose evidence description names the exercise id and record key. Each failed criterion returns one `fail` result named `<function>:<criterion id>` with the finding text of its row, and no `pass` result.
- **Pending.** A record younger than `corroboration_delay_seconds` (default 1800) is judged on the criteria that read the store and live resources. The criteria that read CloudTrail (which lags by up to about 15 minutes) wait, and the check returns `skipped` with `<exercise id> recorded <n> minutes ago; AWS corroboration pending`, unless a criterion already failed. The next collector run completes the judgement.
- **Corroboration window.** The criteria that read AWS job, execution and event records run while the record is at most `corroboration_max_age_days` old (default 85), because CloudTrail `LookupEvents` and Step Functions keep 90 days. A pass for an older record carries `detail.corroborated` false and a `warning`; no criterion is skipped silently.
- **Retries.** An AWS call is retried up to 3 times on throttling after 1, 2 and 4 seconds; CloudTrail `LookupEvents` runs at most 1.5 times per second.
- **Standing approvals (optional).** With `require_approval_records` true, every `approval_records` entry (`repository`, `branch`, `path`) must resolve with `codecommit:GetFile`, else the check fails with `<Exercise>: standing approval record <path> not found.`, and every id in the record's `approval_record_ids` must equal the file name of one entry's path. The default is false.
- **Store reads.** A record is judged only when its key has exactly one version and no delete marker, its stored `ChecksumSHA256` equals the SHA-256 of its body, and its Object Lock retention (GOVERNANCE or COMPLIANCE) runs into the future (`collectors/aws/exercise_evidence.py`).

The collector can also be run by an event: `POST /api/collectors/aws/trigger` with the collector's trigger credential queues a run (see README -> "Event-triggered collector runs"), so the portal judges an exercise within minutes of its record.

## Settings

All settings live in the `aws` collector's `config` under the key of the check. A setting marked required has no default; a missing one is a `fail` (`<key> setting <name> is required`). Every check also accepts `corroboration_max_age_days` (85), `corroboration_delay_seconds` (1800), `require_approval_records` (false) and `approval_records` (`[]`).

### `restore_exercise`

| Key | Default | Meaning |
|---|---|---|
| `evidence_bucket` | required | the evidence store bucket |
| `evidence_prefix` | `evidence/artifacts/restore-tests/` | |
| `max_age_days` | 90 | freshness window |
| `source_db_identifier` | required | the database the exercise restores |
| `backup_vault` | required | the locked backup vault name |
| `scratch_prefix` | required | name prefix of the scratch database instances |
| `restore_runner_role_name` | required | role whose `DeleteDBInstance` events are accepted |
| `recorder_role_name` | required | role that writes the record |
| `rto_seconds` | 86400 | longest accepted restore |
| `rpo_seconds` | 300 | longest accepted point-in-time lag |
| `max_recovery_point_age_seconds` | 93600 | oldest accepted backup |
| `recovery_point_slack_seconds` | 3600 | a recovery point this close to the newest counts as newest |
| `required_legs` | `["backup_copy","pitr","s3"]` | legs that must pass |
| `min_storage_ratio` | 0.5 | restored used bytes over production used bytes |
| `production_buckets` | `[]` | buckets whose versioning and lifecycle rules are checked |
| `min_noncurrent_retention_days` | 30 | shortest accepted noncurrent-version expiry |
| `min_backup_retention_days` | 7 | shortest accepted automated backup retention |
| `require_vault_lock` | true | the backup vault must be locked |

### `dr_exercise`

| Key | Default | Meaning |
|---|---|---|
| `evidence_bucket` | required | |
| `evidence_prefix` | `evidence/artifacts/dr-exercises/` | |
| `window_days` | 365 | |
| `warn_age_days` | 120 | a pass older than this carries `detail.warning` |
| `state_machine_name` | required | the state machine that runs the exercise |
| `required_states` | `Prepare`, `Audit`, `CreateStack`, `PathPitr`, `PathSnapshot`, `PathLockedCopy`, `Application`, `Measure`, `DeleteStack`, `VerifyAbsence`, `RecordEvidence` | top-level states the execution history must show, matched by state name from any `<Type>StateEntered` / `<Type>StateExited` event (Task, Parallel, Choice, Wait, Pass) |
| `stack_prefix` | required | name prefix of the scratch stacks |
| `scratch_db_prefix` | required | name prefix of the scratch database instances |
| `tag_key`, `tag_value` | `exercise:purpose`, `dr-exercise` | tag that marks scratch resources; the expiry tag is `<namespace>:expires` of `tag_key` |
| `leftover_max_age_hours` | 6 | how long a scratch resource may outlive its expiry tag |
| `required_paths` | `["pitr","snapshot","locked_copy"]` | |
| `required_scenarios` | `["database_corruption","instance_failure","database_and_backups_deleted","availability_zone_loss","complete_service_failure"]` | |
| `accepted_unexercised` | `[]` | scenarios allowed to be `not_run` |
| `rto_seconds` | 86400 | |
| `rpo_seconds_by_path` | `{"pitr":300,"snapshot":93600,"locked_copy":93600}` | |
| `app_path` | `pitr` | the path the application run uses |
| `app_required_process_role` | `media-worker` | |
| `allowed_scratch_secret_names` | `["POSTGRES_PASSWORD"]` | secrets the scratch application may hold |
| `audit_services` | required | list of `{"cluster","service"}` re-audited live |
| `authorised_start_principal_patterns` | `[]` | substrings of an accepted `StartExecution` identity ARN; empty skips that check |
| `recorder_role_name` | required | |

### `incident_exercise`

| Key | Default | Meaning |
|---|---|---|
| `evidence_bucket` | required | |
| `evidence_prefix` | `evidence/artifacts/incident-exercises/` | |
| `window_days` | 70 | bounded by CloudTrail's 90-day lookup |
| `drill_function`, `responder_function` | required | Lambda function names |
| `drill_role_name`, `responder_role_name`, `recorder_role_name` | required | |
| `canary_role_arn` | required | the role the drill assumes |
| `topic_arn` | required | the alert topic |
| `discord_function` | `""` | notifier function whose invocations and errors are read; empty skips the notifier part of the alert-path criterion |
| `finding_type` | required | the sample finding type |
| `min_finding_severity` | 7 | |
| `expected_severity` | `SEV-1` | |
| `target_seconds` | `{"detection_to_alert":900,"alert_to_triage":900,"triage_to_containment":900}` | |
| `required_rules` | required | list of `{"name","region"}`: the detection rules that must be enabled |
| `required_subscription_filter` | `{"detail-type": ["GuardDuty Finding"]}` | filter keys mapped to the values the responder subscription's filter policy must admit; a subscription with no filter policy, or a policy that does not name a key, admits every value of that key |
| `require_card` | true | the triage must name a card |
| `require_email` | true | the alert must name an email message |
| `allowed_code_sha256` | `[]` | extra accepted `CodeSha256` values after a deliberate redeploy |

## Criteria

The judged record is the newest one under the prefix. Finding texts begin with the exercise label (`Restore exercise`, `Disaster recovery exercise`) or with the incident code shown.

### Restore testing

| Id | Criterion |
|---|---|
| RS-1 | A record exists and no key has a second version or a delete marker |
| RS-2 | The record is at most `max_age_days` old |
| RS-3 | Checksum, retention and shape of the record are valid; `ended_at` is at most 24 hours before the store time |
| RS-4 | `result` is `pass`, the source database matches, every required leg passed, cleanup verified with nothing remaining |
| RS-5 | AWS Backup's restore job completed for the right database, vault and scratch instance, within the RTO and the recorded duration (corroborated) |
| RS-6 | The restored backup was at most `max_recovery_point_age_seconds` old and the newest within the slack (corroborated) |
| RS-7 | CloudTrail shows each scratch instance created and deleted by the runner role with no final snapshot (corroborated) |
| RS-8 | The point-in-time lag is within `rpo_seconds` (corroborated) |
| RS-9 | The restored data is at least `min_storage_ratio` of production by storage metrics (corroborated) |
| RS-10 | No scratch instance or snapshot exists now |
| RS-11 | The object-version leg is judged from the write-once record: every step (put_v1, put_v2, delete, restore_v1, remove_marker) `ok` with timestamps in order, four distinct version ids, the restored current content equal to version 1 and different from version 2, and `content_matches_original` true. The runner deletes the probe's versions at cleanup and S3 object operations are data events that CloudTrail does not record, so no AWS record corroborates this leg |
| RS-12 | Production buckets are versioned with no early expiry, backup retention and vault lock hold now |
| RS-13 | Standing approval records resolve |
| RS-14 | The validator's verdict (attested) is pass on every leg |

### Disaster recovery testing

| Id | Criterion |
|---|---|
| DR-1 | A record exists and the store has no anomaly |
| DR-2 | The record is at most `window_days` old (warning past `warn_age_days`) |
| DR-3 | Checksum, retention and shape of the record are valid |
| DR-4 | The run passed; every required path and scenario passed or is accepted as unexercised; cleanup verified |
| DR-5 | Recomputed recovery time and data-loss window are within targets; the availability-zone path left the source zone |
| DR-6 | The validator's data checks (attested) passed on every path |
| DR-7 | The application became healthy, every route answered, the checker exited 0, no static key, only allowed scratch secrets |
| DR-8 | The Step Functions execution succeeded, its history shows each required state exiting and no state whose last event is a failure (a failure the state machine retried and the state then passed is not one), and CloudTrail shows an authorised start and the recorder's write (corroborated) |
| DR-9 | CloudTrail shows each scratch instance created and deleted without a final snapshot (corroborated) |
| DR-10 | Every audited service still has its image in the registry, its secrets and its log groups |
| DR-11 | No scratch resource, stack, instance or snapshot is left past its expiry |
| DR-12 | Standing approval records resolve |

### Security incident testing

| Id | Criterion |
|---|---|
| IN-1 | An exercise exists with its `start.json` and `result.json` and the store has no anomaly (`NO EXERCISE`, `INCOMPLETE`) |
| IN-2 | The result is at most `window_days` old (`STALE`) |
| IN-3 | Every object verifies against its recorded SHA-256 and retention; the result passed with every phase passing (`ALTERED`, `PHASE FAILED`) |
| IN-4 | CloudTrail shows the sample finding request, the canary session, and the canary working before and refused after containment (corroborated) |
| IN-5 | GuardDuty holds the sample finding with the severity and type expected, archived |
| IN-6 | Rule, topic, notifier and responder metrics show the alert path ran (corroborated) |
| IN-7 | Evidence objects were stored before containment (corroborated) |
| IN-8 | Detection-to-alert, alert-to-triage and triage-to-containment times, recomputed from AWS timestamps, meet `target_seconds` (corroborated) |
| IN-9 | Severity equals `expected_severity`; a card and an email are named when required |
| IN-10 | The canary role holds no policy and trusts only the drill role |
| IN-11 | Each required rule is enabled and targets the topic; the responder subscription is confirmed and its filter policy admits every required value of every required key; the detector and trail are on |
| IN-12 | The drill and responder code hashes equal the recorded ones or an allowed one |
| IN-13 | Standing approval records resolve |

## What the checks catch

The exercise never ran or ran and failed; it was skipped for too long; a record is missing, altered, unlocked, replaced by a hand-written file with no matching AWS record or has a second version; AWS contradicts the record (a job that did not complete, a different database, a slower restore, a stale backup, an execution that did not succeed, an unauthorised starter); scratch resources were left behind; a rebuildability regression appeared after the run; a detection rule, subscription, detector or trail was disabled after the run; the drill's or responder's code changed after the run; the judge cannot read a source.

## What the checks cannot catch

The validator's content checks (row counts, schema revision, data-layer reads) are attested, because the scratch database is gone when the judge runs. A holder of the evidence writer role who also forges AWS Backup, CloudTrail, CloudWatch and Step Functions records is outside what a check can see. Recovery of a loss the account does not cover (a second region), and the decisions of a person in a real event, are not exercised. A record older than the corroboration window is judged on the store and live criteria, with the immutable record and the store's witnessed chain standing in for AWS's history. The portal never expires a recorded result, so a collector that stops running shows only in the collector's `last_run_at`.

## Permissions

The collector policy (`iam/trust-portal-collector-policy.json`, read only, every statement `Resource: "*"`) adds one statement, and `deploy/aws/trust-portal.yaml` carries the same text between its markers:

| Statement | Actions |
|---|---|
| `TrustPortalCollectorExerciseRead` | `backup:DescribeRestoreJob`, `backup:ListRecoveryPointsByBackupVault`, `backup:DescribeBackupVault`, `cloudtrail:LookupEvents`, `cloudwatch:GetMetricStatistics`, `rds:DescribeDBSnapshots`, `s3:ListBucketVersions`, `s3:GetLifecycleConfiguration`, `states:DescribeExecution`, `states:GetExecutionHistory`, `cloudformation:ListStacks`, `tag:GetResources`, `ecs:DescribeServices`, `ecs:DescribeTaskDefinition`, `ecr:DescribeImages`, `secretsmanager:ListSecrets`, `logs:DescribeLogGroups`, `events:DescribeRule`, `events:ListTargetsByRule`, `sns:ListSubscriptionsByTopic`, `sns:GetSubscriptionAttributes`, `guardduty:GetDetector`, `iam:ListRolePolicies`, `iam:ListAttachedRolePolicies`, `iam:GetRole`, `lambda:GetFunctionConfiguration` |

`codecommit:GetFile` joins the repository-scoped CodeCommit statement for the approval-record gate. Reading the evidence store's objects (`s3:GetObject`, `s3:GetObjectVersion`, `s3:GetObjectRetention`) is granted to the runtime role on the evidence bucket only; the generic collector policy never grants them on every bucket. `deploy/aws/tests/test_iam_actions.py` derives the required actions from the code and fails when a call has no grant. The runtime role stays read-only: its explicit denies of every write are unchanged. `AWS_REQUIRED_PERMISSIONS` in `collectors/aws/collector.py` lists the same actions.
