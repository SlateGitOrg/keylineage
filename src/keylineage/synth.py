"""Seeded CloudTrail and IAM-snapshot generator with per-event labels.

One account, 25 IAM users, 8 roles, 3 buckets, two regions, ten days (the last one ends at noon,
the instant containment is assessed) and exactly ``TOTAL_EVENTS`` distinct events. The leaked CI
key is used legitimately from CI address ranges the whole time. From day 6 an attacker uses it,
assumes roles, mints credentials and leaves persistence behind; decoys that look similar but are
not derived from the leaked key are mixed in. Every planted event carries a label in
``labels.json`` (events without a label are background noise).

Everything is drawn from ``random.Random(seed)``; given the same seed the output files are
byte-identical. All addresses are from documentation ranges.
"""

from __future__ import annotations

import gzip
import json
import random
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from keylineage.timeutil import format_ts

DEFAULT_SEED = 135
ACCOUNT = "123456789012"
EXTERNAL_ACCOUNT = "999988887777"
TOTAL_EVENTS = 20_000
CHUNK = 400
REGIONS = ("us-east-1", "eu-west-1")

START = datetime(2026, 3, 1, tzinfo=UTC)
LEAK_TIME = datetime(2026, 3, 6, 6, 0, 0, tzinfo=UTC)
NOW = datetime(2026, 3, 10, 12, 0, 0, tzinfo=UTC)

CI_CIDRS = ("192.0.2.0/28", "192.0.2.64/28")
CI_AGENT = "aws-sdk-go-v2/1.25.2 os/linux lang/go#1.22.1 md/GOOS#linux ci-runner/4.2.0"
ATTACKER_IPS = ("198.51.100.23", "198.51.100.141", "198.51.100.208")
ATTACKER_AGENTS = (
    "python-requests/2.31.0",
    "aws-cli/2.13.7 Python/3.11.4 Linux/6.1.0-kali9 exe/x86_64.kali.2023 prompt/off",
    "Boto3/1.28.62 Python/3.11.4 Linux/6.1.0 Botocore/1.31.62",
)
BROWSER = "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0"
OFFICE_BROWSER = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1"

ROLES = (
    "ops-admin",
    "data-reader",
    "analytics-ro",
    "deploy-role",
    "backup-role",
    "billing-ro",
    "support-ro",
    "security-audit",
)
BUCKETS = {"finance-exports": "eu-west-1", "db-backups": "us-east-1", "app-assets": "us-east-1"}
DORMANT = "user19"
USERS = ("ci-deploy", "backup-svc", *(f"user{i:02d}" for i in range(1, 24)))
ADMINS = ("user01", "user02")
DEVS = tuple(f"user{i:02d}" for i in range(3, 13))
ANALYSTS = tuple(f"user{i:02d}" for i in range(13, 19))
SUPPORT = ("user20", "user21", "user22", "user23")
PERSONA_ROLES = {
    "admin": ("ops-admin", "security-audit"),
    "dev": ("deploy-role",),
    "analyst": ("data-reader", "analytics-ro", "billing-ro"),
    "support": ("support-ro",),
}
ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

ATTACKER = "attacker"


def _persona(user: str) -> str:
    if user in ADMINS:
        return "admin"
    if user in DEVS:
        return "dev"
    if user in ANALYSTS:
        return "analyst"
    return "support"


def _trust(*accounts: str) -> dict:
    principals = [f"arn:aws:iam::{a}:root" for a in accounts]
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": principals[0] if len(principals) == 1 else principals},
                "Action": "sts:AssumeRole",
            }
        ],
    }


@dataclass
class Session:
    key: str
    role: str
    name: str
    created: str

    def identity(self) -> dict:
        return {
            "type": "AssumedRole",
            "principalId": f"AROA{self.role.upper().replace('-', '')[:12]}:{self.name}",
            "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{self.role}/{self.name}",
            "accountId": ACCOUNT,
            "accessKeyId": self.key,
            "sessionContext": {
                "sessionIssuer": {
                    "type": "Role",
                    "arn": f"arn:aws:iam::{ACCOUNT}:role/{self.role}",
                    "accountId": ACCOUNT,
                    "userName": self.role,
                },
                "attributes": {"creationDate": self.created, "mfaAuthenticated": "false"},
            },
        }


@dataclass
class SynthResult:
    out_dir: Path
    trail_dir: Path
    snapshot_path: Path
    labels_path: Path
    trusted_path: Path
    seed_key: str
    leak_time: str
    now: str
    event_count: int
    facts: dict = field(default_factory=dict)


def user_identity(user: str, key: str | None, session_created: str | None = None) -> dict:
    identity = {
        "type": "IAMUser",
        "principalId": "AIDA" + format(abs(hash_str(user)), "X")[:16],
        "arn": f"arn:aws:iam::{ACCOUNT}:user/{user}",
        "accountId": ACCOUNT,
        "userName": user,
    }
    if key:
        identity["accessKeyId"] = key
    if session_created:
        identity["sessionContext"] = {
            "attributes": {"creationDate": session_created, "mfaAuthenticated": "false"}
        }
    return identity


def hash_str(text: str) -> int:
    """Small stable string hash (Python's ``hash`` is salted per process)."""
    value = 5381
    for ch in text:
        value = (value * 33 + ord(ch)) & 0xFFFFFFFFFFFF
    return value


class _Generator:
    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)
        self.rows: list[tuple[dict, str]] = []
        self.user_keys: dict[str, str] = {}
        self.user_ips: dict[str, str] = {}
        self.facts: dict = {}
        self.snapshot_users: dict[str, dict] = {}
        self.roles_trust = {role: _trust(ACCOUNT) for role in ROLES}
        self.seed_key = self.key("AKIA")

    # -- primitives -------------------------------------------------------------------------
    def uid(self) -> str:
        return str(uuid.UUID(int=self.rng.getrandbits(128), version=4))

    def key(self, prefix: str) -> str:
        return prefix + "".join(self.rng.choice(ALNUM) for _ in range(16))

    def emit(
        self,
        when: datetime,
        identity: dict,
        source: str,
        name: str,
        ip: str,
        agent: str,
        params: dict | None = None,
        resp: dict | None = None,
        region: str = "us-east-1",
        error: str | None = None,
        label: str = "background",
        read_only: bool = True,
    ) -> dict:
        event = {
            "eventVersion": "1.08",
            "userIdentity": identity,
            "eventTime": format_ts(when),
            "eventSource": source,
            "eventName": name,
            "awsRegion": region,
            "sourceIPAddress": ip,
            "userAgent": agent,
            "requestParameters": params,
            "responseElements": None if error else resp,
            "requestID": self.uid(),
            "eventID": self.uid(),
            "readOnly": read_only,
            "eventType": "AwsApiCall",
            "managementEvent": True,
            "recipientAccountId": ACCOUNT,
        }
        if error:
            event["errorCode"] = error
            event["errorMessage"] = "User is not authorized to perform this operation"
        self.rows.append((event, label))
        return event

    def assume(
        self,
        when: datetime,
        identity: dict,
        role: str,
        name: str,
        ip: str,
        agent: str,
        label: str = "background",
        minutes: int = 60,
    ) -> Session:
        key = self.key("ASIA")
        created = format_ts(when)
        self.emit(
            when,
            identity,
            "sts.amazonaws.com",
            "AssumeRole",
            ip,
            agent,
            params={
                "roleArn": f"arn:aws:iam::{ACCOUNT}:role/{role}",
                "roleSessionName": name,
                "durationSeconds": minutes * 60,
            },
            resp={
                "credentials": {
                    "accessKeyId": key,
                    "sessionToken": "HIDDEN_DUE_TO_SECURITY_REASONS",
                    "expiration": format_ts(when + timedelta(minutes=minutes)),
                },
                "assumedRoleUser": {
                    "assumedRoleId": f"AROA{role.upper().replace('-', '')[:12]}:{name}",
                    "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/{name}",
                },
            },
            label=label,
        )
        return Session(key=key, role=role, name=name, created=created)

    def s3(
        self, when, identity, name, bucket, key, ip, agent, label="background", error=None, **extra
    ):
        params = {"bucketName": bucket, "Host": f"{bucket}.s3.amazonaws.com"}
        if key is not None:
            params["key"] = key
        return self.emit(
            when,
            identity,
            "s3.amazonaws.com",
            name,
            ip,
            agent,
            params=params,
            region=BUCKETS[bucket],
            label=label,
            error=error,
            read_only=name != "PutObject",
            **extra,
        )

    # -- background noise -------------------------------------------------------------------
    def _background_op(self, persona: str, identity: dict, when: datetime, ip: str, agent: str):
        rng = self.rng
        region = rng.choice(("us-east-1", "us-east-1", "eu-west-1"))
        pools = {
            "dev": ("ec2", "lambda", "s3", "logs", "cfn"),
            "analyst": ("s3f", "s3f", "s3f", "athena", "s3"),
            "support": ("ec2", "iam", "logs"),
            "admin": ("iam", "iam", "ec2", "logs", "s3"),
        }
        kind = rng.choice(pools[persona])
        if kind == "ec2":
            name = rng.choice(("DescribeInstances", "DescribeSecurityGroups", "DescribeVolumes"))
            self.emit(when, identity, "ec2.amazonaws.com", name, ip, agent, region=region)
        elif kind == "lambda":
            self.emit(
                when,
                identity,
                "lambda.amazonaws.com",
                "ListFunctions20150331",
                ip,
                agent,
                region=region,
            )
        elif kind == "logs":
            self.emit(
                when,
                identity,
                "logs.amazonaws.com",
                "DescribeLogGroups",
                ip,
                agent,
                region=region,
            )
        elif kind == "cfn":
            self.emit(
                when,
                identity,
                "cloudformation.amazonaws.com",
                "DescribeStacks",
                ip,
                agent,
                params={"stackName": f"svc-{rng.randint(1, 9)}"},
                region=region,
            )
        elif kind == "athena":
            self.emit(
                when,
                identity,
                "athena.amazonaws.com",
                "StartQueryExecution",
                ip,
                agent,
                params={"workGroup": "analytics"},
                region=region,
            )
        elif kind == "iam":
            name = rng.choice(("ListUsers", "ListRoles", "GetUser", "ListAccessKeys"))
            params = (
                {"userName": rng.choice(USERS)} if name in ("GetUser", "ListAccessKeys") else None
            )
            self.emit(when, identity, "iam.amazonaws.com", name, ip, agent, params=params)
        elif kind == "s3f":
            name = rng.choice(("GetObject", "GetObject", "GetObject", "ListObjects"))
            obj = f"exports/finance-2026-{rng.randint(1, 400):03d}.csv.gz"
            self.s3(
                when,
                identity,
                name,
                "finance-exports",
                obj if name == "GetObject" else None,
                ip,
                agent,
            )
        else:
            name = rng.choice(("GetObject", "GetObject", "PutObject", "ListObjects"))
            obj = f"static/asset-{rng.randint(1, 900)}.js"
            self.s3(
                when,
                identity,
                name,
                "app-assets",
                obj if name != "ListObjects" else None,
                ip,
                agent,
            )

    def _random_time(self) -> datetime:
        rng = self.rng
        while True:
            day = rng.randrange(10)
            hour = rng.choices(
                range(24), weights=[1] * 6 + [3] * 2 + [10] * 10 + [3] * 2 + [1] * 4
            )[0]
            moment = START + timedelta(
                days=day, hours=hour, minutes=rng.randrange(60), seconds=rng.randrange(60)
            )
            if moment < NOW - timedelta(hours=1):
                return moment

    def background(self, budget: int) -> None:
        rng = self.rng
        active = [u for u in USERS if u not in ("ci-deploy", "backup-svc", DORMANT)]
        remaining = budget
        while remaining > 0:
            kind = rng.choices(("direct", "session", "console", "failed"), (50, 30, 18, 2))[0]
            if remaining < 12:
                kind = "direct"
            user = rng.choice(active)
            persona = _persona(user)
            ip = self.user_ips[user]
            cli = f"aws-cli/2.15.30 Python/3.11.8 Darwin/23.4.0 exe/x86_64 user/{user}"
            when = self._random_time()
            ident = user_identity(user, self.user_keys[user])
            if kind == "direct":
                self._background_op(persona, ident, when, ip, cli)
                remaining -= 1
            elif kind == "failed":
                self.emit(
                    when,
                    user_identity(user, None),
                    "signin.amazonaws.com",
                    "ConsoleLogin",
                    ip,
                    OFFICE_BROWSER,
                    resp={"ConsoleLogin": "Failure"},
                    error=None,
                    params=None,
                )
                remaining -= 1
            elif kind == "session":
                size = rng.randint(3, 8)
                role = rng.choice(PERSONA_ROLES[persona])
                session = self.assume(when, ident, role, f"{user}-{rng.randint(100, 999)}", ip, cli)
                moment = when
                for _ in range(size):
                    moment += timedelta(seconds=rng.randint(5, 400))
                    self._background_op(persona, session.identity(), moment, ip, cli)
                remaining -= size + 1
            else:
                size = rng.randint(3, 10)
                login = self.emit(
                    when,
                    user_identity(user, None),
                    "signin.amazonaws.com",
                    "ConsoleLogin",
                    ip,
                    OFFICE_BROWSER,
                    resp={"ConsoleLogin": "Success"},
                )
                created = login["eventTime"]
                moment = when
                for _ in range(size):
                    moment += timedelta(seconds=rng.randint(5, 300))
                    self._background_op(
                        persona, user_identity(user, None, created), moment, ip, OFFICE_BROWSER
                    )
                remaining -= size + 1

    # -- planted scenario -------------------------------------------------------------------
    def setup_entities(self) -> None:
        for i, user in enumerate(USERS):
            self.user_keys[user] = self.key("AKIA")
            self.user_ips[user] = f"203.0.113.{10 + i}"
        self.user_keys["ci-deploy"] = self.seed_key
        self.ci_night_key = self.key("AKIA")
        self.backup_key_old = self.user_keys["backup-svc"]
        self.backup_key_admin = self.key("AKIA")
        self.user_ips["backup-svc"] = "203.0.113.200"

    def ci_traffic(self) -> None:
        rng = self.rng
        ident = user_identity("ci-deploy", self.seed_key)
        night = user_identity("ci-deploy", self.ci_night_key)
        for day in range(10):
            midnight = START + timedelta(days=day)
            last_hour = 20 if day < 9 else 11
            for _ in range(rng.randint(38, 48)):
                moment = midnight + timedelta(
                    hours=rng.randint(6, last_hour),
                    minutes=rng.randrange(60),
                    seconds=rng.randrange(60),
                )
                host = rng.choice((rng.randint(1, 14), rng.randint(65, 78)))
                ip = f"192.0.2.{host}"
                kind = rng.choice(("s3", "lambda", "ecs", "ecr", "cfn"))
                label = "ci"
                if kind == "s3":
                    self.s3(
                        moment,
                        ident,
                        "PutObject",
                        "app-assets",
                        f"static/build-{rng.randint(1000, 9999)}/app.js",
                        ip,
                        CI_AGENT,
                        label=label,
                    )
                elif kind == "lambda":
                    self.emit(
                        moment,
                        ident,
                        "lambda.amazonaws.com",
                        "UpdateFunctionCode20150331v2",
                        ip,
                        CI_AGENT,
                        params={"functionName": f"svc-{rng.randint(1, 9)}"},
                        label=label,
                        read_only=False,
                    )
                elif kind == "ecs":
                    self.emit(
                        moment,
                        ident,
                        "ecs.amazonaws.com",
                        "UpdateService",
                        ip,
                        CI_AGENT,
                        params={"cluster": "prod", "service": f"web-{rng.randint(1, 4)}"},
                        region="eu-west-1",
                        label=label,
                        read_only=False,
                    )
                elif kind == "ecr":
                    self.emit(
                        moment,
                        ident,
                        "ecr.amazonaws.com",
                        "PutImage",
                        ip,
                        CI_AGENT,
                        params={"repositoryName": f"svc-{rng.randint(1, 9)}"},
                        label=label,
                        read_only=False,
                    )
                else:
                    self.emit(
                        moment,
                        ident,
                        "cloudformation.amazonaws.com",
                        "DescribeStacks",
                        ip,
                        CI_AGENT,
                        params={"stackName": f"svc-{rng.randint(1, 9)}"},
                        label=label,
                    )
            at = midnight + timedelta(hours=2)
            self.s3(
                at,
                night,
                "PutObject",
                "app-assets",
                "index/backup-index.json",
                "192.0.2.70",
                CI_AGENT,
                label="ci",
            )
            self.s3(
                at + timedelta(seconds=40),
                night,
                "ListObjects",
                "app-assets",
                None,
                "192.0.2.70",
                CI_AGENT,
                label="ci",
            )

    def backup_traffic(self) -> None:
        agent = "aws-cli/2.15.30 Python/3.11.8 Linux/5.15 exe/x86_64 backup-cron"
        ip = self.user_ips["backup-svc"]
        for day in range(10):
            key = self.backup_key_old if day < 2 else self.backup_key_admin
            ident = user_identity("backup-svc", key)
            for part in range(3):
                when = START + timedelta(days=day, hours=2, minutes=part * 7, seconds=15)
                stamp = (START + timedelta(days=day)).strftime("%Y-%m-%d")
                self.s3(
                    when,
                    ident,
                    "PutObject",
                    "db-backups",
                    f"db/prod-{stamp}-part{part}.dump",
                    ip,
                    agent,
                )

    def admin_traffic(self) -> None:
        admin = "user01"
        ident = user_identity(admin, self.user_keys[admin])
        ip, agent = self.user_ips[admin], "aws-cli/2.15.30 Python/3.11.8 Darwin/23.4.0 exe/x86_64"
        # Day 2: a legitimate rotation, a second backup-svc key minted by an administrator.
        when = START + timedelta(days=1, hours=11)
        self.emit(
            when,
            ident,
            "iam.amazonaws.com",
            "CreateAccessKey",
            ip,
            agent,
            params={"userName": "backup-svc"},
            resp={
                "accessKey": {
                    "accessKeyId": self.backup_key_admin,
                    "status": "Active",
                    "userName": "backup-svc",
                }
            },
            label="admin-decoy",
            read_only=False,
        )
        self.emit(
            START + timedelta(days=2, hours=12),
            ident,
            "iam.amazonaws.com",
            "DeleteAccessKey",
            ip,
            agent,
            params={"userName": "backup-svc", "accessKeyId": self.backup_key_old},
            read_only=False,
        )
        # A legitimate ops-admin session the day before the leak.
        early = self.assume(
            START + timedelta(days=4, hours=15), ident, "ops-admin", "user01-maint", ip, agent
        )
        for i in range(8):
            self._background_op(
                "admin",
                early.identity(),
                START + timedelta(days=4, hours=15, minutes=2 + i * 3),
                ip,
                agent,
            )
        # The on-call engineer assumes ops-admin in the same hour as the attacker.
        oncall = "user02"
        oc_ident = user_identity(oncall, self.user_keys[oncall])
        oc_ip, oc_agent = (
            self.user_ips[oncall],
            "aws-cli/2.15.30 Python/3.11.8 Linux/5.15 exe/x86_64",
        )
        t0 = datetime(2026, 3, 6, 9, 20, 5, tzinfo=UTC)
        session = self.assume(
            t0, oc_ident, "ops-admin", "oncall-user02", oc_ip, oc_agent, label="oncall"
        )
        self.facts["oncall_session"] = session.key
        ident2 = session.identity()
        self.emit(
            t0 + timedelta(minutes=1),
            ident2,
            "iam.amazonaws.com",
            "ListUsers",
            oc_ip,
            oc_agent,
            label="oncall",
        )
        self.emit(
            t0 + timedelta(minutes=2),
            ident2,
            "ec2.amazonaws.com",
            "DescribeInstances",
            oc_ip,
            oc_agent,
            region="eu-west-1",
            label="oncall",
        )
        for i in range(1, 6):
            self.s3(
                t0 + timedelta(minutes=5 + i),
                ident2,
                "GetObject",
                "finance-exports",
                f"exports/finance-2026-{i:03d}.csv.gz",
                oc_ip,
                oc_agent,
                label="oncall",
            )
        # A later, unrelated ops-admin session by the same engineer (benign, after the leak).
        later = self.assume(
            datetime(2026, 3, 8, 16, 0, 0, tzinfo=UTC),
            ident,
            "ops-admin",
            "user01-audit",
            ip,
            agent,
        )
        for i in range(6):
            self._background_op(
                "admin",
                later.identity(),
                datetime(2026, 3, 8, 16, 3 + i * 4, 0, tzinfo=UTC),
                ip,
                agent,
            )
        # Day 9: responders delete the dormant user's login profile.
        self.emit(
            datetime(2026, 3, 9, 10, 0, 0, tzinfo=UTC),
            ident,
            "iam.amazonaws.com",
            "DeleteLoginProfile",
            ip,
            agent,
            params={"userName": DORMANT},
            label="response",
            read_only=False,
        )
        self.facts["admin_decoy_key"] = self.backup_key_admin

    def attack(self) -> None:
        ips, agents = ATTACKER_IPS, ATTACKER_AGENTS
        seed = user_identity("ci-deploy", self.seed_key)

        def a(when, ident, source, name, **kw):
            return self.emit(
                when,
                ident,
                source,
                name,
                kw.pop("ip", ips[0]),
                kw.pop("agent", agents[0]),
                label=ATTACKER,
                **kw,
            )

        def day(d: int, h: int, m: int, s: int = 0) -> datetime:
            return datetime(2026, 3, d, h, m, s, tzinfo=UTC)

        # Day 6: reconnaissance with the leaked key, then the first ops-admin session.
        a(day(6, 9, 5, 10), seed, "sts.amazonaws.com", "GetCallerIdentity")
        a(day(6, 9, 5, 40), seed, "s3.amazonaws.com", "ListBuckets", read_only=True)
        a(day(6, 9, 6, 30), seed, "iam.amazonaws.com", "ListUsers")
        a(day(6, 9, 6, 55), seed, "iam.amazonaws.com", "ListRoles")
        sess_a = self.assume(
            day(6, 9, 12, 3), seed, "ops-admin", "deploy-check", ips[0], agents[0], label=ATTACKER
        )
        ident_a = sess_a.identity()
        a(day(6, 9, 13), ident_a, "iam.amazonaws.com", "GetAccountAuthorizationDetails")
        a(
            day(6, 9, 14, 20),
            ident_a,
            "iam.amazonaws.com",
            "ListAttachedRolePolicies",
            params={"roleName": "ops-admin"},
        )
        # Role chaining into data-reader, then bulk reads of finance-exports.
        sess_c = self.assume(
            day(6, 9, 20, 40), ident_a, "data-reader", "rd", ips[0], agents[0], label=ATTACKER
        )
        ident_c = sess_c.identity()
        a(
            day(6, 9, 22),
            ident_c,
            "s3.amazonaws.com",
            "ListObjects",
            params={"bucketName": "finance-exports", "prefix": "exports/"},
            region="eu-west-1",
        )
        for i in range(1, 41):
            self.s3(
                day(6, 9, 23) + timedelta(seconds=45 * (i - 1)),
                ident_c,
                "GetObject",
                "finance-exports",
                f"exports/finance-2026-{i:03d}.csv.gz",
                ips[0],
                agents[0],
                label=ATTACKER,
            )
        self.s3(
            day(6, 9, 55),
            ident_c,
            "GetObject",
            "db-backups",
            "db/prod-2026-03-05.dump",
            ips[0],
            agents[0],
            label=ATTACKER,
            error="AccessDenied",
        )
        # Persistence from the first ops-admin session.
        key3 = self.key("AKIA")
        a(
            day(6, 9, 30, 12),
            ident_a,
            "iam.amazonaws.com",
            "CreateAccessKey",
            params={"userName": "backup-svc"},
            resp={"accessKey": {"accessKeyId": key3, "status": "Active", "userName": "backup-svc"}},
            read_only=False,
        )
        a(
            day(6, 9, 32, 20),
            ident_a,
            "iam.amazonaws.com",
            "CreateLoginProfile",
            params={"userName": DORMANT, "passwordResetRequired": False},
            resp={"loginProfile": {"userName": DORMANT, "createDate": "Mar 6, 2026, 9:32:20 AM"}},
            read_only=False,
        )
        # Day 7: a second ops-admin session, secrets, the trust-policy change, a console login.
        sess_b = self.assume(
            day(7, 14, 2, 11), seed, "ops-admin", "maint", ips[1], agents[1], label=ATTACKER
        )
        ident_b = sess_b.identity()
        kw = {"ip": ips[1], "agent": agents[1]}
        a(day(7, 14, 3), ident_b, "iam.amazonaws.com", "ListRoles", **kw)
        for n, secret in enumerate(("prod/db-password", "prod/api-signing-key")):
            a(
                day(7, 14, 4, 30 + 20 * n),
                ident_b,
                "secretsmanager.amazonaws.com",
                "GetSecretValue",
                params={"secretId": secret},
                **kw,
            )
        a(
            day(7, 14, 5, 10),
            ident_b,
            "kms.amazonaws.com",
            "Decrypt",
            params={"keyId": "alias/app-data"},
            **kw,
        )
        poisoned = _trust(ACCOUNT, EXTERNAL_ACCOUNT)
        self.roles_trust["analytics-ro"] = poisoned
        a(
            day(7, 14, 8, 20),
            ident_b,
            "iam.amazonaws.com",
            "UpdateAssumeRolePolicy",
            params={"roleName": "analytics-ro", "policyDocument": json.dumps(poisoned)},
            read_only=False,
            **kw,
        )
        login_at = day(7, 14, 10, 2)
        login = self.emit(
            login_at,
            user_identity(DORMANT, None),
            "signin.amazonaws.com",
            "ConsoleLogin",
            ips[1],
            BROWSER,
            resp={"ConsoleLogin": "Success"},
            label=ATTACKER,
        )
        created = login["eventTime"]
        console_ident = user_identity(DORMANT, None, created)
        for n, (source, name) in enumerate(
            (
                ("iam.amazonaws.com", "ListUsers"),
                ("iam.amazonaws.com", "ListRoles"),
                ("s3.amazonaws.com", "ListBuckets"),
                ("ec2.amazonaws.com", "DescribeInstances"),
                ("iam.amazonaws.com", "GetAccountSummary"),
            )
        ):
            a(
                day(7, 14, 11, 10) + timedelta(seconds=75 * n),
                console_ident,
                source,
                name,
                ip=ips[1],
                agent=BROWSER,
            )
        # Day 8: the minted backup-svc key, a session token, and reads of db-backups.
        key3_ident = user_identity("backup-svc", key3)
        kw3 = {"ip": ips[2], "agent": agents[2]}
        a(day(8, 10, 14, 40), key3_ident, "sts.amazonaws.com", "GetCallerIdentity", **kw3)
        a(day(8, 10, 15, 30), key3_ident, "s3.amazonaws.com", "ListBuckets", **kw3)
        session_key = self.key("ASIA")
        when_s = day(8, 10, 16, 5)
        a(
            when_s,
            key3_ident,
            "sts.amazonaws.com",
            "GetSessionToken",
            params={"durationSeconds": 43200},
            resp={
                "credentials": {
                    "accessKeyId": session_key,
                    "sessionToken": "HIDDEN_DUE_TO_SECURITY_REASONS",
                    "expiration": format_ts(when_s + timedelta(hours=12)),
                }
            },
            **kw3,
        )
        sess_ident = user_identity("backup-svc", session_key, format_ts(when_s))
        a(
            day(8, 10, 18),
            sess_ident,
            "s3.amazonaws.com",
            "ListObjects",
            params={"bucketName": "db-backups", "prefix": "db/"},
            **kw3,
        )
        for i in range(12):
            self.s3(
                day(8, 10, 19) + timedelta(seconds=60 * i),
                sess_ident,
                "GetObject",
                "db-backups",
                f"db/prod-2026-02-{17 + i}.dump",
                ips[2],
                agents[2],
                label=ATTACKER,
            )
        a(day(8, 11, 30), seed, "sts.amazonaws.com", "GetCallerIdentity")
        self.facts.update(
            {
                "ops_admin_sessions": [sess_a.key, sess_b.key],
                "data_reader_session": sess_c.key,
                "backup_key": key3,
                "session_token": session_key,
                "console_session": f"console:arn:aws:iam::{ACCOUNT}:user/{DORMANT}@{created}",
                "attacker_ips": list(ips),
            }
        )

    # -- outputs ----------------------------------------------------------------------------
    def snapshot(self) -> dict:
        users = {}
        for user in USERS:
            entry = {
                "access_keys": {},
                "login_profile": user not in ("ci-deploy", "backup-svc", DORMANT),
                "attached_policies": [],
                "inline_policies": [],
            }
            users[user] = entry
        users["ci-deploy"]["access_keys"] = {self.seed_key: "Active", self.ci_night_key: "Active"}
        users["backup-svc"]["access_keys"] = {
            self.backup_key_admin: "Active",
            self.facts["backup_key"]: "Active",
        }
        for user in USERS:
            if user not in ("ci-deploy", "backup-svc", DORMANT):
                users[user]["access_keys"] = {self.user_keys[user]: "Active"}
        return {
            "users": users,
            "roles": {
                role: {"assume_role_policy": self.roles_trust[role], "attached_policies": []}
                for role in ROLES
            },
            "groups": {},
            "buckets": {b: {} for b in BUCKETS},
            "functions": [f"svc-{i}" for i in range(1, 10)],
        }


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def generate(out_dir: str | Path, seed: int = DEFAULT_SEED) -> SynthResult:
    """Write the trail, IAM snapshot, labels and trusted-sources file under ``out_dir``."""
    out = Path(out_dir)
    gen = _Generator(seed)
    gen.setup_entities()
    gen.admin_traffic()
    gen.ci_traffic()
    gen.backup_traffic()
    gen.attack()
    gen.background(TOTAL_EVENTS - len(gen.rows))

    by_file: dict[tuple[str, str], list[dict]] = {}
    for event, _label in gen.rows:
        by_file.setdefault((event["awsRegion"], event["eventTime"][:10]), []).append(event)
    first_attacker = next(e["eventID"] for e, label in gen.rows if label == ATTACKER)
    duplicate_done = False
    trail_dir = out / "trail"
    for (region, day), events in sorted(by_file.items()):
        events.sort(key=lambda e: (e["eventTime"], e["eventID"]))
        for start in range(0, len(events), CHUNK):
            chunk = events[start : start + CHUNK]
            stamp = chunk[-1]["eventTime"].replace("-", "").replace(":", "")[:13] + "Z"
            folder = trail_dir / "AWSLogs" / ACCOUNT / "CloudTrail" / region / day.replace("-", "/")
            body = gzip.compress(
                json.dumps({"Records": chunk}, sort_keys=True, separators=(",", ":")).encode(),
                mtime=0,
            )
            name = f"{ACCOUNT}_CloudTrail_{region}_{stamp}_{gen.rng.getrandbits(32):08x}.json.gz"
            _write(folder / name, body)
            if not duplicate_done and any(e["eventID"] == first_attacker for e in chunk):
                redelivery = (
                    f"{ACCOUNT}_CloudTrail_{region}_{stamp}_{gen.rng.getrandbits(32):08x}.json.gz"
                )
                _write(folder / redelivery, body)
                duplicate_done = True

    labels = {e["eventID"]: label for e, label in gen.rows if label != "background"}
    labels_path = out / "labels.json"
    snapshot_path = out / "iam-snapshot.json"
    trusted_path = out / "trusted-sources.yaml"
    _write(labels_path, (json.dumps(labels, sort_keys=True, indent=1) + "\n").encode())
    _write(
        snapshot_path,
        (json.dumps(gen.snapshot(), sort_keys=True, indent=1) + "\n").encode(),
    )
    trusted = "cidrs:\n" + "".join(f"  - {c}\n" for c in CI_CIDRS) + "user_agents:\n  - ci-runner\n"
    _write(trusted_path, trusted.encode())
    gen.facts["admin_decoy_key"] = gen.backup_key_admin
    gen.facts["ci_night_key"] = gen.ci_night_key
    return SynthResult(
        out_dir=out,
        trail_dir=trail_dir,
        snapshot_path=snapshot_path,
        labels_path=labels_path,
        trusted_path=trusted_path,
        seed_key=gen.seed_key,
        leak_time=format_ts(LEAK_TIME),
        now=format_ts(NOW),
        event_count=len(gen.rows),
        facts=gen.facts,
    )
