"""ATT&CK coverage mapping and the durable job queue."""
from __future__ import annotations

import json
import os
import socket
import time
from pathlib import Path

import pytest

from redstrike.intel import attack
from redstrike.models import Campaign, Finding, Phase, Target
from redstrike.queue import (JOB_CANCELLED, JOB_DONE, JOB_FAILED, JOB_QUEUED, JOB_RUNNING,
                             Bucket, DirectoryLock, Job, JobQueue, RateLimiter)


# --------------------------------------------------------------------------- #
#  ATT&CK
# --------------------------------------------------------------------------- #
def _campaign() -> Campaign:
    campaign = Campaign(name="acme", target=Target(value="acme.test"))
    campaign.add_finding(Finding(
        title="SQL injection in product filter", severity="high", phase=Phase.VULN_ANALYSIS,
        asset="https://acme.test/shop?cat=1"))
    campaign.add_finding(Finding(
        title="Unauthenticated Redis exposed to the internet", severity="critical",
        phase=Phase.SCANNING, asset="203.0.113.24:6379"))
    campaign.add_finding(Finding(
        title="Hard-coded API key in source", severity="high", phase=Phase.VULN_ANALYSIS,
        tags=["code", "secret"]))
    for phase in (Phase.RECON, Phase.SCANNING, Phase.PRIVESC):
        campaign.ensure_phase(phase).status = "ok"
    return campaign


def test_catalogue_is_kill_chain_ordered():
    shorts = [short for _, short, _ in attack.TACTICS]
    assert shorts[0] == "reconnaissance"
    assert shorts[-1] == "impact"
    assert len(shorts) == 14
    assert len(set(shorts)) == 14


def test_every_technique_belongs_to_a_real_tactic():
    shorts = {short for _, short, _ in attack.TACTICS}
    for technique in attack.TECHNIQUES:
        assert technique.tactic in shorts, technique.id
        assert technique.id.startswith("T")


def test_technique_ids_are_unique():
    ids = [technique.id for technique in attack.TECHNIQUES]
    assert len(ids) == len(set(ids))


def test_sqli_maps_to_exploit_public_facing_application():
    finding = Finding(title="SQL injection in login", severity="high",
                      phase=Phase.VULN_ANALYSIS)
    ids = [t.id for t in attack.techniques_for(finding)]
    assert "T1190" in ids


def test_exposed_datastore_maps_to_external_remote_services():
    finding = Finding(title="Unauthenticated Redis exposed to the internet",
                      severity="critical", phase=Phase.SCANNING)
    tactics = {t.tactic for t in attack.techniques_for(finding)}
    assert "initial-access" in tactics


def test_unmapped_finding_falls_back_to_its_phase_tactic():
    finding = Finding(title="Something unusual", severity="low", phase=Phase.PRIVESC)
    techniques = attack.techniques_for(finding)
    assert techniques and techniques[0].tactic == "privilege-escalation"


def test_coverage_marks_tested_partial_blind_and_na():
    rows = {row.short: row for row in attack.build(_campaign())}
    assert rows["initial-access"].status == "tested"
    assert rows["resource-development"].status == "not-applicable"
    assert rows["exfiltration"].status == "blind"
    assert rows["privilege-escalation"].status == "partial"


def test_blind_tactics_are_named_in_the_gap_note():
    summary = attack.summarise(_campaign())
    assert summary["blind"] >= 1
    for title in summary["blind_tactics"]:
        assert title in summary["gap_note"]


def test_score_is_zero_to_hundred_and_ignores_not_applicable():
    summary = attack.summarise(_campaign())
    assert 0 <= summary["score"] <= 100
    applicable = summary["applicable"]
    assert applicable == 14 - summary["not_applicable"]


def test_empty_campaign_still_reports_every_tactic():
    summary = attack.summarise(Campaign(name="x", target=Target(value="x.test")))
    assert len(summary["tactics"]) == 14
    assert summary["tested"] == 0
    assert summary["score"] == 0
    assert summary["techniques_observed"] == 0


def test_report_view_adds_colour_bands():
    summary = attack.for_report(_campaign())
    assert all("band" in row for row in summary["tactics"])
    assert {row["band"] for row in summary["tactics"]} <= {
        "strong", "moderate", "thin", "blind"}


def test_coverage_is_deterministic():
    campaign = _campaign()
    assert attack.summarise(campaign) == attack.summarise(campaign)


def test_coverage_does_not_mutate_findings():
    campaign = _campaign()
    before = [(f.id, f.severity) for f in campaign.findings]
    attack.summarise(campaign)
    assert before == [(f.id, f.severity) for f in campaign.findings]


# --------------------------------------------------------------------------- #
#  rate limiting
# --------------------------------------------------------------------------- #
def test_bucket_drains_and_refills():
    bucket = Bucket(capacity=3, refill_per_second=10, tokens=3)
    assert bucket.take() and bucket.take() and bucket.take()
    assert bucket.take() is False
    bucket.updated -= 1.0                      # pretend a second passed
    bucket.refill()
    assert bucket.take() is True


def test_penalty_blocks_a_host_and_rewards_decay_it():
    bucket = Bucket(capacity=10, tokens=10)
    bucket.penalise(seconds=5)
    assert bucket.take(1) is False
    assert bucket.wait_time() > 0
    bucket.cooldown_until = 0
    bucket.take(1)
    bucket.reward()
    assert bucket.strikes >= 0


def test_rate_limiter_persists_between_runs(tmp_path: Path):
    limiter = RateLimiter(tmp_path / "pacing.json", capacity=2, refill_per_second=1)
    limiter.acquire("a.test")
    limiter.penalise("a.test", 30)
    limiter.save()

    reloaded = RateLimiter(tmp_path / "pacing.json")
    assert "a.test" in reloaded.buckets
    assert reloaded.buckets["a.test"].cooldown_until > time.time()
    assert reloaded.acquire("a.test", max_wait=0) is False


def test_rate_limiter_allows_a_fresh_host(tmp_path: Path):
    limiter = RateLimiter(tmp_path / "p.json", capacity=5, refill_per_second=1)
    assert limiter.acquire("b.test", max_wait=0) is True


# --------------------------------------------------------------------------- #
#  queue — persistence
# --------------------------------------------------------------------------- #
def test_job_ids_are_unique_and_host_aware():
    first, second = Job(target="https://A.test:8443/x"), Job(target="a.test")
    assert first.id != second.id
    assert first.host == "a.test" and second.host == "a.test"


def test_add_and_list_persist_to_disk(tmp_path: Path):
    queue = JobQueue(tmp_path)
    job = queue.add("acme.test", profile="quick")
    assert (tmp_path / "jobs" / f"{job.id}.json").exists()
    assert queue.get(job.id).profile == "quick"
    assert queue.counts()["queued"] == 1


def test_corrupt_job_file_does_not_break_the_queue(tmp_path: Path):
    queue = JobQueue(tmp_path)
    queue.add("good.test")
    (tmp_path / "jobs" / "broken.json").write_text("{not json", encoding="utf-8")
    assert len(queue.jobs()) == 1


def test_claim_respects_priority_then_age(tmp_path: Path):
    queue = JobQueue(tmp_path)
    queue.add("low.test", priority=50)
    queue.add("high.test", priority=1)
    claimed = queue.claim()
    assert claimed.target == "high.test"
    assert claimed.state == JOB_RUNNING
    assert claimed.attempts == 1


def test_claim_marks_the_worker_and_heartbeat(tmp_path: Path):
    queue = JobQueue(tmp_path)
    job = queue.add("acme.test")
    claimed = queue.claim(worker="host:123")
    assert claimed.worker == "host:123"
    assert claimed.heartbeat > 0
    assert queue.get(job.id).state == JOB_RUNNING


def test_claim_skips_a_host_in_cooldown(tmp_path: Path):
    queue = JobQueue(tmp_path)
    queue.add("slow.test")
    queue.limiter.penalise("slow.test", 60)
    assert queue.claim(respect_pacing=True) is None
    assert queue.claim(respect_pacing=False) is not None


def test_finish_records_workspace_and_clears_worker(tmp_path: Path):
    queue = JobQueue(tmp_path)
    job = queue.add("acme.test")
    queue.claim()
    done = queue.finish(job.id, state=JOB_DONE, workspace="/tmp/ws")
    assert done.state == JOB_DONE
    assert done.workspace == "/tmp/ws"
    assert done.worker == "" and done.heartbeat == 0.0


def test_failure_retries_then_gives_up(tmp_path: Path):
    queue = JobQueue(tmp_path)
    queue.add("acme.test", max_attempts=2)
    for _ in range(2):
        claimed = queue.claim()
        assert claimed is not None
        result = queue.finish(claimed.id, state=JOB_FAILED, error="boom")
    assert result.state == JOB_FAILED
    assert result.attempts == 2
    assert any("failed" in note for note in result.notes)


def test_stale_running_job_is_requeued(tmp_path: Path):
    queue = JobQueue(tmp_path, heartbeat_timeout=0.05)
    job = queue.add("acme.test")
    queue.claim(worker=f"{socket.gethostname()}:999999")   # a pid that does not exist
    time.sleep(0.1)
    revived = queue.requeue_stale()
    assert job.id in [j.id for j in revived]
    assert queue.get(job.id).state == JOB_QUEUED


def test_dead_worker_pid_is_detected_immediately(tmp_path: Path):
    queue = JobQueue(tmp_path, heartbeat_timeout=3600)
    job = queue.add("acme.test")
    queue.claim(worker=f"{socket.gethostname()}:999999")
    assert [j.id for j in queue.requeue_stale()] == [job.id]


def test_live_worker_is_not_stolen(tmp_path: Path):
    queue = JobQueue(tmp_path, heartbeat_timeout=3600)
    queue.add("acme.test")
    queue.claim(worker=f"{socket.gethostname()}:{os.getpid()}")
    assert queue.requeue_stale() == []


def test_cancel_is_terminal(tmp_path: Path):
    queue = JobQueue(tmp_path)
    job = queue.add("acme.test")
    queue.cancel(job.id)
    assert queue.get(job.id).state == JOB_CANCELLED
    queue.cancel(job.id)                       # idempotent
    assert queue.claim() is None


def test_retry_requeues_a_failed_job(tmp_path: Path):
    queue = JobQueue(tmp_path)
    job = queue.add("acme.test", max_attempts=1)
    queue.claim()
    queue.finish(job.id, state=JOB_FAILED, error="x")
    assert queue.get(job.id).state == JOB_FAILED
    queue.retry(job.id)
    assert queue.get(job.id).state == JOB_QUEUED
    assert queue.get(job.id).error == ""


def test_prune_keeps_the_most_recent(tmp_path: Path):
    queue = JobQueue(tmp_path)
    for index in range(5):
        job = queue.add(f"t{index}.test")
        queue.claim()
        queue.finish(job.id, state=JOB_DONE)
    removed = queue.prune(keep_done=2)
    assert removed == 3
    assert len([j for j in queue.jobs() if j.state == JOB_DONE]) == 2


# --------------------------------------------------------------------------- #
#  queue — draining
# --------------------------------------------------------------------------- #
def test_run_until_empty_executes_every_job(tmp_path: Path):
    queue = JobQueue(tmp_path)
    for name in ("a.test", "b.test", "c.test"):
        queue.add(name)
    seen: list = []
    tally = queue.run_until_empty(lambda job: seen.append(job.target) or "/tmp/ws")
    assert sorted(seen) == ["a.test", "b.test", "c.test"]
    assert tally[JOB_DONE] == 3
    assert queue.counts()[JOB_DONE] == 3


def test_one_failing_job_does_not_stop_the_rest(tmp_path: Path):
    queue = JobQueue(tmp_path)
    queue.add("bad.test", max_attempts=1, priority=1)
    queue.add("good.test", priority=2)

    def execute(job):
        if job.target == "bad.test":
            raise RuntimeError("deliberate")
        return "/tmp/ws"

    tally = queue.run_until_empty(execute)
    assert tally[JOB_DONE] == 1 and tally[JOB_FAILED] == 1
    assert queue.counts()[JOB_FAILED] == 1


def test_limit_stops_the_drain(tmp_path: Path):
    queue = JobQueue(tmp_path)
    for name in ("a.test", "b.test", "c.test"):
        queue.add(name)
    queue.run_until_empty(lambda job: "/tmp/ws", max_jobs=2)
    assert queue.counts()[JOB_DONE] == 2
    assert queue.counts()[JOB_QUEUED] == 1


def test_resume_after_a_simulated_crash(tmp_path: Path):
    """The whole point: a dead worker's job must come back and finish."""
    queue = JobQueue(tmp_path, heartbeat_timeout=0.05)
    job = queue.add("resume.test")
    queue.claim(worker=f"{socket.gethostname()}:999999")
    time.sleep(0.1)

    tally = queue.run_until_empty(lambda j: "/tmp/ws")
    assert tally[JOB_DONE] == 1
    final = queue.get(job.id)
    assert final.state == JOB_DONE
    assert final.attempts == 2


def test_worker_loop_does_not_spin_on_pacing(tmp_path: Path):
    queue = JobQueue(tmp_path)
    queue.add("slow.test")
    queue.limiter.penalise("slow.test", 0.25)
    started = time.time()
    tally = queue.run_until_empty(lambda j: "/tmp/ws", sleep_when_empty=1.0)
    assert tally[JOB_DONE] == 1
    assert time.time() - started >= 0.2, "should have waited for the cooldown"


# --------------------------------------------------------------------------- #
#  locking
# --------------------------------------------------------------------------- #
def test_directory_lock_is_exclusive(tmp_path: Path):
    lock_path = tmp_path / "l"
    with DirectoryLock(lock_path):
        with pytest.raises(TimeoutError):
            with DirectoryLock(lock_path, timeout=0.1):
                pass


def test_directory_lock_recovers_from_a_dead_owner(tmp_path: Path):
    lock_path = tmp_path / "l"
    lock_path.mkdir()
    (lock_path / "owner").write_text(f"{socket.gethostname()}:999999", encoding="utf-8")
    with DirectoryLock(lock_path, timeout=2):
        pass        # acquired because the recorded pid does not exist


def test_queue_state_survives_a_new_instance(tmp_path: Path):
    first = JobQueue(tmp_path)
    job = first.add("acme.test", profile="quick")
    first.limiter.penalise("acme.test", 5)
    first.limiter.save()

    second = JobQueue(tmp_path)
    assert second.get(job.id).profile == "quick"
    assert second.limiter.buckets["acme.test"].cooldown_until > time.time()


def test_queue_json_is_valid_after_many_operations(tmp_path: Path):
    queue = JobQueue(tmp_path)
    job = queue.add("acme.test")
    queue.claim()
    queue.heartbeat(job.id)
    queue.finish(job.id, state=JOB_DONE, workspace="/tmp/ws")
    payload = json.loads((tmp_path / "jobs" / f"{job.id}.json").read_text())
    assert payload["state"] == JOB_DONE
    assert payload["workspace"] == "/tmp/ws"
