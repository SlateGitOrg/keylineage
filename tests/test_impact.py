from keylineage.impact import canonical_document, catalogue_persistence, summarize_data_access
from tests.helpers import ev, user_ident

U = user_ident("ci", "AKIA1")


def s3(name, bucket, key=None, **kw):
    params = {"bucketName": bucket}
    if key:
        params["key"] = key
    return ev("2026-03-06T09:00:00Z", name, U, params=params, **kw)


def test_object_reads_are_unique_per_bucket_and_key():
    events = [s3("GetObject", "b", "k1"), s3("GetObject", "b", "k1"), s3("GetObject", "b", "k2")]
    access = summarize_data_access(events)
    assert access.objects == {"b": ("k1", "k2")}
    assert access.object_count("b") == 2
    assert access.object_count("other") == 0


def test_denied_reads_are_kept_apart():
    events = [s3("GetObject", "b", "k1"), s3("GetObject", "b", "k2", errorCode="AccessDenied")]
    access = summarize_data_access(events)
    assert access.objects == {"b": ("k1",)}
    assert access.denied == {"b": ("k2",)}


def test_listings_secrets_and_kms():
    events = [
        s3("ListObjects", "b"),
        s3("ListObjectsV2", "b"),
        ev("2026-03-06T09:00:00Z", "GetSecretValue", U, params={"secretId": "s1"}),
        ev("2026-03-06T09:00:00Z", "GetSecretValue", U, params={"secretId": "s1"}),
        ev("2026-03-06T09:00:00Z", "Decrypt", U, source="kms.amazonaws.com", params={"keyId": "k"}),
        ev("2026-03-06T09:00:00Z", "Decrypt", U, source="other", params={"keyId": "k"}),
    ]
    access = summarize_data_access(events)
    assert access.listings == {"b": 2}
    assert access.secrets == ("s1",)
    assert access.kms_decrypts == {"k": 1}


def test_canonical_document_handles_dicts_strings_and_url_encoding():
    doc = {"b": 1, "a": [1, 2]}
    expected = '{"a":[1,2],"b":1}'
    assert canonical_document(doc) == expected
    assert canonical_document('{ "b": 1, "a": [1, 2] }') == expected
    assert canonical_document("%7B%22b%22%3A1%2C%22a%22%3A%5B1%2C2%5D%7D") == expected
    assert canonical_document("not json") == "not json"


def test_persistence_catalogue_covers_each_event_type_and_skips_failures():
    def mk(name, params=None, resp=None, **kw):
        return ev("2026-03-06T09:00:00Z", name, U, params=params, resp=resp, **kw)

    events = [
        mk("CreateUser", {"userName": "x"}),
        mk("CreateAccessKey", {"userName": "x"}, {"accessKey": {"accessKeyId": "AKIAX"}}),
        mk("CreateLoginProfile", {"userName": "x"}),
        mk("AttachRolePolicy", {"roleName": "r", "policyArn": "arn:p"}),
        mk("PutUserPolicy", {"userName": "x", "policyName": "pol"}),
        mk("UpdateAssumeRolePolicy", {"roleName": "r", "policyDocument": '{"a":1}'}),
        mk("PutBucketPolicy", {"bucketName": "b", "bucketPolicy": {"a": 1}}),
        mk("CreateFunction20150331", {"functionName": "fn"}),
        mk("CreateAccessKey", {"userName": "x"}, errorCode="LimitExceeded"),
        mk("DeleteUser", {"userName": "x"}),
        mk("ListUsers"),
    ]
    items = catalogue_persistence(events, {})
    assert [(i.event_name, i.resource_type, i.resource) for i in items] == [
        ("CreateUser", "user", "x"),
        ("CreateAccessKey", "access-key", "AKIAX"),
        ("CreateLoginProfile", "user", "x"),
        ("AttachRolePolicy", "role", "r"),
        ("PutUserPolicy", "user", "x"),
        ("UpdateAssumeRolePolicy", "role", "r"),
        ("PutBucketPolicy", "bucket", "b"),
        ("CreateFunction20150331", "function", "fn"),
    ]
    assert items[1].detail == {"user": "x"}
    assert "document" not in items[5].description
