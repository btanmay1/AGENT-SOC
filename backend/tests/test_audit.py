"""Acceptance test 9: tampering with an audit event causes integrity verification to fail."""

from concurrent.futures import ThreadPoolExecutor

import pytest


@pytest.fixture
def chained(org):
    for i in range(4):
        org.user.post("/v1/tools", {"name": f"tool-{i}", "action_class": "read"})
    return org


def verify(org):
    return org.user.get("/v1/audit/verify").json()


def test_untouched_chain_is_intact(chained):
    report = verify(chained)
    assert report["intact"] is True
    assert report["checked"] == report["head_seq"] == 7  # created, member, login, four tools


def test_chain_cannot_be_edited_normally(chained, admin):
    with pytest.raises(Exception, match="append-only"):
        admin.execute("UPDATE audit_events SET action = 'x'")
    with pytest.raises(Exception, match="append-only"):
        admin.execute("DELETE FROM audit_events")


@pytest.mark.parametrize(
    ("attack", "problem", "seq"),
    [
        (
            'UPDATE audit_events SET details = \'{"name": "x"}\' WHERE org_id = %s AND seq = 5',
            "modified_event",
            5,
        ),
        ("UPDATE audit_events SET actor_id = NULL WHERE org_id = %s AND seq = 5", "modified_event", 5),
        ("UPDATE audit_events SET occurred_at = now() WHERE org_id = %s AND seq = 5", "modified_event", 5),
        ("UPDATE audit_events SET hash = sha256('x') WHERE org_id = %s AND seq = 5", "modified_event", 5),
        ("UPDATE audit_events SET prev_hash = sha256('x') WHERE org_id = %s AND seq = 5", "broken_link", 5),
        ("DELETE FROM audit_events WHERE org_id = %s AND seq = 5", "missing_event", 5),
        ("DELETE FROM audit_events WHERE org_id = %s AND seq = 1", "missing_event", 1),
        ("DELETE FROM audit_events WHERE org_id = %s AND seq = 7", "missing_event", 7),
        ("DELETE FROM audit_events WHERE org_id = %s", "missing_event", 1),
        ("UPDATE audit_chain_heads SET hash = sha256('x') WHERE org_id = %s", "head_mismatch", 7),
        ("DELETE FROM audit_chain_heads WHERE org_id = %s", "missing_head", None),
    ],
)
def test_tampering_is_detected(chained, admin, attack, problem, seq):
    """An attacker with owner rights switches the guard off first."""
    admin.execute("ALTER TABLE audit_events DISABLE TRIGGER append_only")
    try:
        assert admin.execute(attack, (chained.id,)).rowcount >= 1
    finally:
        admin.execute("ALTER TABLE audit_events ENABLE TRIGGER append_only")
    report = verify(chained)
    assert (report["intact"], report["problem"]) == (False, problem)
    if seq:
        assert report["problem_seq"] == seq


def test_known_limit_consistent_rollback_is_not_detected(chained, admin):
    """Rewriting the head as well hides a deletion. Signed checkpoints (Phase 8) close this gap."""
    admin.execute("ALTER TABLE audit_events DISABLE TRIGGER append_only")
    try:
        admin.execute("DELETE FROM audit_events WHERE org_id = %s AND seq = 7", (chained.id,))
        admin.execute(
            "UPDATE audit_chain_heads h SET seq = 6, hash = e.hash FROM audit_events e"
            " WHERE h.org_id = %s AND e.org_id = h.org_id AND e.seq = 6",
            (chained.id,),
        )
    finally:
        admin.execute("ALTER TABLE audit_events ENABLE TRIGGER append_only")
    assert verify(chained)["intact"] is True


def test_concurrent_appends_keep_one_chain(chained):
    def create(i):
        return chained.user.post("/v1/tools", {"name": f"c-{i}", "action_class": "read"}).status_code

    with ThreadPoolExecutor(8) as pool:
        assert set(pool.map(create, range(24))) == {201}
    report = verify(chained)
    assert (report["intact"], report["checked"]) == (True, 31)


def test_failed_change_leaves_no_audit_event(chained):
    chained.user.post("/v1/agents", {"name": "a", "agent_type": "t", "framework": "f"})
    before = verify(chained)["head_seq"]
    assert chained.user.post("/v1/agents", {"name": "a", "agent_type": "t", "framework": "f"}).status_code == 409
    assert verify(chained)["head_seq"] == before
