# keylineage

[![CI](https://github.com/SlateGitOrg/keylineage/actions/workflows/ci.yml/badge.svg)](https://github.com/SlateGitOrg/keylineage/actions/workflows/ci.yml)

![keylineage](assets/hero.png)

keylineage scopes a leaked AWS access key by following credential lineage through CloudTrail. Starting from the leaked key at the time of the leak, it finds every role session, access key, session token and console login that key went on to create, labels the activity of those credentials as attacker or owner-likely, summarises what data was read, catalogues the persistence left behind and checks each item against an end-state IAM snapshot to produce a ranked containment checklist. It uses only the Python standard library plus PyYAML, and the bundled data is synthetic.

## The problem

A CI deploy key is found in a public repository. Filtering CloudTrail on that access key id misses everything done with credentials it spawned: sessions from `AssumeRole`, a new access key minted for another user, a console password set on a dormant user. Filtering by IAM user instead sweeps in the CI pipeline's legitimate use of the same key. The questions that matter (what did the attacker do, what did they read, what persistence remains, which credentials still work) need the lineage. Scope here is defined over credentials, not principals.

## How it works

```mermaid
flowchart LR
    A["CloudTrail files<br/>AWSLogs/.../*.json.gz"] --> B["trail: dedupe by eventID,<br/>sort by time and id"]
    B --> C["lineage: edges from STS,<br/>IAM and console events"]
    S["Seed key + leak time"] --> D["Taint flows forward<br/>from the seed key"]
    C --> D
    D --> E["attribution: attacker vs<br/>owner-likely (YAML trusted sources)"]
    E --> F["impact: data access and<br/>persistence catalogue"]
    F --> G["containment vs IAM snapshot<br/>at --now"]
    G --> H["Ranked checklist and<br/>Markdown report"]
```

- `keylineage.trail` reads `AWSLogs/<account>/CloudTrail/<region>/YYYY/MM/DD/*.json.gz`, drops repeated `eventID`s and sorts by (`eventTime`, `eventID`).
- `keylineage.lineage` derives edges that only run forward in time: `AssumeRole`, `GetSessionToken` and `GetFederationToken` (including role chaining), `CreateAccessKey`, and `CreateLoginProfile`/`UpdateLoginProfile` followed by `ConsoleLogin`. Console actions are linked through `userIdentity.arn` and `sessionContext.attributes.creationDate`.
- `keylineage.attribution` splits events from tainted credentials using a YAML file of trusted CIDR ranges and user agents. `owner-likely` events stay in scope and are listed separately.
- `keylineage.impact` summarises S3, Secrets Manager and KMS reads and catalogues persistence events.
- `keylineage.containment` marks STS sessions `expired` or `valid` from their `Expiration`, persistence `present` or `removed` from the IAM snapshot, and ranks a checklist.
- `keylineage.baseline` implements the key-only and principal-only filters that `compare` measures against the generator's labels.
- `keylineage.synth` writes a seeded trail, IAM snapshot, trusted-sources file and per-event labels.

## Quick start

```bash
uv venv .venv
uv pip install --python .venv/bin/python -e ".[dev]"

# Generate the synthetic incident and analyse it
.venv/bin/keylineage demo

# Or run the steps yourself
.venv/bin/keylineage synth --out incident
.venv/bin/keylineage scope --seed AKIAXR7SH4SAJXQXWTRR --leak-time 2026-03-06T06:00:00Z \
    --trail incident/trail --trusted incident/trusted-sources.yaml \
    --iam-snapshot incident/iam-snapshot.json --now 2026-03-10T12:00:00Z
.venv/bin/keylineage tree --seed AKIAXR7SH4SAJXQXWTRR --leak-time 2026-03-06T06:00:00Z --trail incident/trail
.venv/bin/keylineage compare --seed AKIAXR7SH4SAJXQXWTRR --leak-time 2026-03-06T06:00:00Z \
    --trail incident/trail --trusted incident/trusted-sources.yaml --labels incident/labels.json
```

The seed key is deterministic for seed 135 (`keylineage synth` also prints it). Timestamps are UTC and the analysis never reads the wall clock: `--now` is an input.

## Example output

The output of `keylineage demo` (seed 135, 20,000 events over 10 days):

```text
Generated 20000 events (seed 135); leaked key AKIAXR7SH4SAJXQXWTRR at 2026-03-06T06:00:00Z, assessed at 2026-03-10T12:00:00Z.

### keylineage tree

AKIAXR7SH4SAJXQXWTRR  leaked key (ci-deploy)  leaked 2026-03-06T06:00:00Z  events=217
|-- ASIALZIPZYZT6APXI55E  role session ops-admin  via AssumeRole 2026-03-06T09:12:03Z  events=5
|   |-- ASIA2NRAFREAKKM5HURC  role session data-reader  via AssumeRole 2026-03-06T09:20:40Z  events=42
|   |-- AKIAJATL3W5Y5KGR4IGZ  access key for backup-svc  via CreateAccessKey 2026-03-06T09:30:12Z  events=3
|   |   `-- ASIAH5FFWOWYCWCGMO6V  session token for backup-svc  via GetSessionToken 2026-03-08T10:16:05Z  events=13
|   `-- console:arn:aws:iam::123456789012:user/user19@2026-03-07T14:10:02Z  console session user19  via ConsoleLogin 2026-03-07T14:10:02Z  events=6
`-- ASIAFBHGCN6CG775BT4Q  role session ops-admin  via AssumeRole 2026-03-07T14:02:11Z  events=5

### Containment checklist

1. [OPEN] Deactivate and rotate leaked access key AKIAXR7SH4SAJXQXWTRR (ci-deploy) [present: key is Active]
2. [OPEN] Restore the trust policy of role analytics-ro (it was changed to the attacker's) [present: trust policy still as the attacker set it]
3. [OPEN] Delete access key AKIAJATL3W5Y5KGR4IGZ of user backup-svc [present: key is Active]
4. [closed] Revoke role session ops-admin ASIALZIPZYZT6APXI55E (deny-before policy on the issuer) [expired: expires 2026-03-06T10:12:03Z]
5. [closed] Revoke role session data-reader ASIA2NRAFREAKKM5HURC (deny-before policy on the issuer) [expired: expires 2026-03-06T10:20:40Z]
6. [closed] Revoke role session ops-admin ASIAFBHGCN6CG775BT4Q (deny-before policy on the issuer) [expired: expires 2026-03-07T15:02:11Z]
7. [closed] End console session user19 console:arn:aws:iam::123456789012:user/user19@2026-03-07T14:10:02Z [expired: assumed to end 2026-03-08T02:10:02Z]
8. [closed] Revoke session token for backup-svc ASIAH5FFWOWYCWCGMO6V (deny-before policy on the issuer) [expired: expires 2026-03-08T22:16:05Z]
9. [closed] Delete the console login profile of user user19 [removed: no login profile]

### keylineage compare

| scope | events | TP | FP | FN | precision | recall | FN from derived | FP by label |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| key-only filter | 217 | 7 | 210 | 74 | 0.0323 | 0.0864 | 74 | ci: 210 |
| principal-only filter | 225 | 7 | 218 | 74 | 0.0311 | 0.0864 | 74 | ci: 218 |
| lineage scope, before attribution | 291 | 81 | 210 | 0 | 0.2784 | 1.0000 | 0 | ci: 210 |
| lineage scope + attribution | 81 | 81 | 0 | 0 | 1.0000 | 1.0000 | 0 | none |
```

The key-only filter finds the leaked key's own events and misses all 74 events of derived credentials. The principal-only filter finds the same 7 attacker events by that principal and sweeps in every CI deploy event. Lineage scope before attribution has full recall but includes the 210 owner-likely CI events; attribution removes them.

## Design decisions

- **Credentials, not principals.** Scope follows `accessKeyId` and session identity. A principal filter cannot separate the attacker from the owner when both use the same key; a key filter cannot see derived credentials. The trade-off is that lineage needs complete CloudTrail coverage of STS and IAM events.
- **Forward-only edges.** A credential is tainted only if it was created by a tainted credential after the leak. A role session created earlier, or by an untainted credential, for the same role is never tainted. This avoids sweeping in an on-call engineer's own `ops-admin` session at the cost of missing derivation from credentials that were never recorded.
- **Attribution after scoping.** Owner-likely events stay in scope and are listed separately, and their data access and persistence calls still feed the impact summary and containment checklist, so a trusted address cannot hide activity. A trusted event needs both a trusted CIDR and a trusted user agent when both lists are given.
- **Console sessions as credentials.** A console login has no access key, so it is identified by user ARN and session creation time. Console sessions are assumed to end after the console default, which is stated in the checklist detail.
- **Login profiles are not consumed.** After a tainted `CreateLoginProfile` or `UpdateLoginProfile`, every later successful `ConsoleLogin` by that user is tainted until a `DeleteLoginProfile`, including a genuine owner login. The tool errs towards scoping in.
- **Snapshot instead of live IAM.** Containment reads an end-state IAM snapshot JSON, so the tool works offline and reproducibly. The snapshot can be stale relative to the account.
- **Deterministic everything.** Sorts use a unique tie-break key, the clock is injected and the generator is seeded, so reports are byte-identical across runs.

## Testing

```bash
.venv/bin/python -m pytest
```

89 tests pass, including property tests (hypothesis) that no lineage edge points backwards in time and that input order does not change the result. Tests cover the planted incident (exactly 6 derived credentials at depth 3, precision and recall 1.0 after attribution, 40 and 12 objects read, containment at day 10 12:00Z), the decoys, trusted-source activity by a tainted credential, duplicate and shuffled files, and byte-identical reports.

## Project layout

```text
src/keylineage/
  trail.py        CloudTrail reader, dedupe and sort
  lineage.py      derivation edges and taint
  attribution.py  trusted-sources split
  impact.py       data access and persistence catalogue
  containment.py  credential and persistence status, checklist
  baseline.py     key-only and principal-only filters
  snapshot.py     IAM snapshot loader
  analysis.py     pipeline and scope comparison
  report.py       Markdown rendering
  synth.py        seeded generator
  cli.py          command line
tests/            pytest suite
```

## License

MIT
