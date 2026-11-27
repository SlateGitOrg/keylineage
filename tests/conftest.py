from __future__ import annotations

import pytest

from keylineage import synth
from keylineage.analysis import analyze
from keylineage.attribution import load_trusted_sources
from keylineage.baseline import load_labels
from keylineage.snapshot import load_snapshot
from keylineage.trail import load_trail


@pytest.fixture(scope="session")
def incident(tmp_path_factory):
    return synth.generate(tmp_path_factory.mktemp("incident"))


@pytest.fixture(scope="session")
def trail(incident):
    return load_trail(incident.trail_dir)


@pytest.fixture(scope="session")
def labels(incident):
    return load_labels(incident.labels_path)


@pytest.fixture(scope="session")
def snapshot(incident):
    return load_snapshot(incident.snapshot_path)


@pytest.fixture(scope="session")
def trusted(incident):
    return load_trusted_sources(incident.trusted_path)


@pytest.fixture(scope="session")
def analysis(incident, trail, trusted, snapshot):
    return analyze(trail, [incident.seed_key], incident.leak_time, trusted, snapshot, incident.now)
