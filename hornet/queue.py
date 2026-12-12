"""Durable job queue with per-host rate limiting.

The swarm runs phases in memory. That is fine for one engagement on a stable network and
wrong for everything else: a Ctrl-C, a dropped SSH session or an OOM kill loses the plan and
you start over. This module is the durable version — the plan lives on disk, every state
change is a file write, and any process can pick up where the last one stopped.

    queued → running → done
                     ↘ failed → (retry) → queued
                     ↘ cancelled

Two things make it safe to run at scale:

* **Atomic state.** Each job is a small JSON file replaced with ``os.replace`` (atomic on
  POSIX), guarded by a directory lock. A crash mid-write cannot corrupt a job, and a stale
  ``running`` job is detected by heartbeat age rather than trusted forever.
* **Per-host pacing.** A token bucket per host, persisted between runs, so resuming does not
  immediately re-hammer a host that just rate-limited you. The bucket refills over time, and
  a host that returns errors is cooled down exponentially.

This is deliberately not a distributed system: one queue, one directory, any number of
workers *on the same filesystem*. That covers resume, batch runs and multi-target campaigns
without introducing a broker.
"""
from __future__ import annotations

import errno
import json
import os
import re
import socket
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

JOB_QUEUED = "queued"
JOB_RUNNING = "running"
JOB_DONE = "done"
JOB_FAILED = "failed"
JOB_CANCELLED = "cancelled"

TERMINAL = {JOB_DONE, JOB_CANCELLED}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", value or "job").strip("-")[:80] or "job"


# --------------------------------------------------------------------------- #
#  Jobs
# --------------------------------------------------------------------------- #
@dataclass
class Job:
    """One unit of work: an engagement, or a single phase of one."""

    target: str
    profile: str = "standard"
    phases: List[str] = field(default_factory=list)
    options: Dict[str, Any] = field(default_factory=dict)
    id: str = ""
    state: str = JOB_QUEUED
    priority: int = 100                 # lower runs first
    attempts: int = 0
    max_attempts: int = 3
    created: str = field(default_factory=utcnow)
    started: str = ""
    finished: str = ""
    heartbeat: float = 0.0              # epoch seconds, refreshed while running
    worker: str = ""                    # host:pid of whoever holds it
    workspace: str = ""
    error: str = ""
    notes: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.id:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f")
            self.id = f"{_slug(self.target)}-{stamp}"

    @property
    def host(self) -> str:
        """The host the job talks to, used for rate limiting."""
        from .utils import bare_host

        return bare_host(self.target)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Job":
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known})


# --------------------------------------------------------------------------- #
#  Directory lock — small, dependency-free, crash-tolerant
# --------------------------------------------------------------------------- #
class DirectoryLock:
    """A lock implemented with ``mkdir``, which is atomic on every POSIX filesystem."""

    def __init__(self, path: Path, timeout: float = 10.0) -> None:
        self.path = Path(path)
        self.timeout = timeout

    def __enter__(self) -> "DirectoryLock":
        deadline = time.time() + self.timeout
        while True:
            try:
                self.path.mkdir(parents=True, exist_ok=False)
                (self.path / "owner").write_text(
                    f"{socket.gethostname()}:{os.getpid()}", encoding="utf-8")
                return self
            except FileExistsError:
                if self._stale():
                    self._break()
                    continue
                if time.time() > deadline:
                    raise TimeoutError(f"could not acquire {self.path} in {self.timeout}s")
                time.sleep(0.02)
            except OSError as exc:
                if exc.errno == errno.EEXIST:
                    continue
                raise

    def __exit__(self, *exc_info: Any) -> None:
        self._break()

    def _stale(self, max_age: float = 120.0) -> bool:
        """A lock left behind by a dead process must not block the queue forever."""
        try:
            age = time.time() - self.path.stat().st_mtime
        except OSError:
            return False
        if age > max_age:
            return True
        try:
            owner = (self.path / "owner").read_text(encoding="utf-8")
            host, _, pid = owner.partition(":")
            if host == socket.gethostname() and pid.isdigit():
                try:
                    os.kill(int(pid), 0)
                except OSError:
                    return True
        except OSError:
            return False
        return False

    def _break(self) -> None:
        for name in ("owner", ""):
            try:
                (self.path / name).unlink() if name else self.path.rmdir()
            except OSError:
                pass


# --------------------------------------------------------------------------- #
#  Rate limiting
# --------------------------------------------------------------------------- #
@dataclass
class Bucket:
    """Token bucket for one host, persisted so pacing survives a restart."""

    capacity: float = 60.0              # burst allowance
    refill_per_second: float = 1.0      # sustained request rate
    tokens: float = 60.0
    updated: float = field(default_factory=time.time)
    cooldown_until: float = 0.0         # set after a rate-limit response
    strikes: int = 0

    def refill(self, now: Optional[float] = None) -> None:
        now = now or time.time()
        elapsed = max(0.0, now - self.updated)
        self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_per_second)
        self.updated = now

    def take(self, amount: float = 1.0) -> bool:
        self.refill()
        if time.time() < self.cooldown_until:
            return False
        if self.tokens >= amount:
            self.tokens -= amount
            return True
        return False

    def wait_time(self) -> float:
        """Seconds until at least one token is available."""
        self.refill()
        if time.time() < self.cooldown_until:
            return self.cooldown_until - time.time()
        if self.tokens >= 1:
            return 0.0
        return max(0.0, (1 - self.tokens) / max(0.01, self.refill_per_second))

    def penalise(self, seconds: Optional[float] = None) -> None:
        """Back off after a 429/503: exponential, capped at five minutes."""
        self.strikes += 1
        delay = seconds if seconds is not None else min(300.0, 5.0 * (2 ** (self.strikes - 1)))
        self.cooldown_until = time.time() + delay
        self.tokens = 0.0
        self.updated = time.time()

    def reward(self) -> None:
        """A clean response decays the strike count so recovery is possible."""
        if self.strikes:
            self.strikes = max(0, self.strikes - 1)
        self.cooldown_until = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class RateLimiter:
    """One bucket per host, stored in ``.pacing.json`` next to the queue."""

    def __init__(self, path: Optional[Path] = None, capacity: float = 60.0,
                 refill_per_second: float = 1.0) -> None:
        self.path = Path(path) if path else None
        self.capacity = capacity
        self.refill_per_second = refill_per_second
        self.buckets: Dict[str, Bucket] = {}
        self._load()

    def _load(self) -> None:
        if not self.path or not self.path.exists():
            return
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        for host, data in (payload.get("buckets") or {}).items():
            known = {f for f in Bucket.__dataclass_fields__}
            self.buckets[host] = Bucket(**{k: v for k, v in data.items() if k in known})

    def save(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(
            {"updated": utcnow(), "buckets": {h: b.to_dict() for h, b in self.buckets.items()}},
            indent=2), encoding="utf-8")
        os.replace(temporary, self.path)

    def bucket(self, host: str) -> Bucket:
        if host not in self.buckets:
            self.buckets[host] = Bucket(capacity=self.capacity,
                                        tokens=self.capacity,
                                        refill_per_second=self.refill_per_second)
        return self.buckets[host]

    def acquire(self, host: str, amount: float = 1.0, max_wait: float = 300.0) -> bool:
        """Block until the host has budget. Returns False if it would wait too long."""
        bucket = self.bucket(host)
        deadline = time.time() + max_wait
        while True:
            if bucket.take(amount):
                return True
            wait = bucket.wait_time()
            if wait == 0:
                continue
            if time.time() + wait > deadline:
                return False
            time.sleep(min(wait, 2.0))

    def penalise(self, host: str, seconds: Optional[float] = None) -> None:
        self.bucket(host).penalise(seconds)
        self.save()

    def reward(self, host: str) -> None:
        self.bucket(host).reward()

    def snapshot(self) -> Dict[str, Dict[str, Any]]:
        return {
            host: {
                "tokens": round(bucket.tokens, 1),
                "cooldown_seconds": round(max(0.0, bucket.cooldown_until - time.time()), 1),
                "strikes": bucket.strikes,
            }
            for host, bucket in sorted(self.buckets.items())
        }


# --------------------------------------------------------------------------- #
#  The queue
# --------------------------------------------------------------------------- #
class JobQueue:
    """A directory of job files. Safe against concurrent workers on the same filesystem."""

    def __init__(self, root: Path, *, capacity: float = 60.0,
                 refill_per_second: float = 1.0, heartbeat_timeout: float = 300.0) -> None:
        self.root = Path(root)
        self.jobs_dir = self.root / "jobs"
        self.lock_dir = self.root / ".lock"
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self.limiter = RateLimiter(self.root / ".pacing.json", capacity, refill_per_second)
        self.heartbeat_timeout = heartbeat_timeout

    # ---- persistence ---------------------------------------------------- #
    def _path(self, job_id: str) -> Path:
        return self.jobs_dir / f"{job_id}.json"

    def _write(self, job: Job) -> None:
        path = self._path(job.id)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(job.to_dict(), indent=2), encoding="utf-8")
        os.replace(temporary, path)

    def _read(self, path: Path) -> Optional[Job]:
        try:
            return Job.from_dict(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError, TypeError):
            return None      # a corrupt job file must not stop the queue

    def reload(self, job_id: str) -> Optional[Job]:
        return self._read(self._path(job_id))

    # ---- public API ------------------------------------------------------ #
    def add(self, target: str, *, profile: str = "standard", phases: Optional[Sequence[str]] = None,
            options: Optional[Dict[str, Any]] = None, priority: int = 100,
            max_attempts: int = 3) -> Job:
        job = Job(target=target, profile=profile, phases=list(phases or []),
                  options=dict(options or {}), priority=priority, max_attempts=max_attempts)
        with DirectoryLock(self.lock_dir):
            self._write(job)
        return job

    def jobs(self) -> List[Job]:
        found: List[Job] = []
        for path in sorted(self.jobs_dir.glob("*.json")):
            job = self._read(path)
            if job is not None:
                found.append(job)
        return found

    def get(self, job_id: str) -> Optional[Job]:
        return self.reload(job_id)

    def counts(self) -> Dict[str, int]:
        counts = {JOB_QUEUED: 0, JOB_RUNNING: 0, JOB_DONE: 0, JOB_FAILED: 0, JOB_CANCELLED: 0}
        for job in self.jobs():
            counts[job.state] = counts.get(job.state, 0) + 1
        return counts

    def _stale(self, job: Job) -> bool:
        """A running job whose worker died must go back in the queue."""
        if job.state != JOB_RUNNING:
            return False
        age = time.time() - (job.heartbeat or 0)
        if age > self.heartbeat_timeout:
            return True
        host, _, pid = (job.worker or "").partition(":")
        if host == socket.gethostname() and pid.isdigit():
            try:
                os.kill(int(pid), 0)
            except OSError:
                return True
        return False

    def requeue_stale(self) -> List[Job]:
        """Return abandoned jobs to the queue. Called before every claim."""
        revived: List[Job] = []
        with DirectoryLock(self.lock_dir):
            for job in self.jobs():
                if not self._stale(job):
                    continue
                job.state = JOB_QUEUED if job.attempts < job.max_attempts else JOB_FAILED
                job.notes.append(f"requeued at {utcnow()}: worker heartbeat expired")
                job.heartbeat = 0.0
                job.worker = ""
                self._write(job)
                revived.append(job)
        return revived

    def claim(self, *, worker: Optional[str] = None,
              respect_pacing: bool = True) -> Optional[Job]:
        """Take the highest-priority queued job whose host has rate-limit budget."""
        worker = worker or f"{socket.gethostname()}:{os.getpid()}"
        self.requeue_stale()
        with DirectoryLock(self.lock_dir):
            candidates = [job for job in self.jobs() if job.state == JOB_QUEUED]
            if not candidates:
                return None
            candidates.sort(key=lambda j: (j.priority, j.created))
            for job in candidates:
                if respect_pacing and self.limiter.bucket(job.host).wait_time() > 0:
                    continue
                job.state = JOB_RUNNING
                job.attempts += 1
                job.started = job.started or utcnow()
                job.heartbeat = time.time()
                job.worker = worker
                self._write(job)
                if respect_pacing:
                    self.limiter.bucket(job.host).take(1.0)
                return job
        return None

    def heartbeat(self, job_id: str) -> None:
        job = self.reload(job_id)
        if job and job.state == JOB_RUNNING:
            job.heartbeat = time.time()
            with DirectoryLock(self.lock_dir):
                self._write(job)

    def finish(self, job_id: str, *, state: str = JOB_DONE, workspace: str = "",
               error: str = "", note: str = "") -> Optional[Job]:
        job = self.reload(job_id)
        if job is None:
            return None
        with DirectoryLock(self.lock_dir):
            job.state = state
            job.finished = utcnow()
            job.heartbeat = 0.0
            job.worker = ""
            if workspace:
                job.workspace = workspace
            if error:
                job.error = error
            if note:
                job.notes.append(note)
            # A failed job with attempts left goes back to the queue rather than dying.
            if state == JOB_FAILED and job.attempts < job.max_attempts:
                job.state = JOB_QUEUED
                job.notes.append(
                    f"attempt {job.attempts}/{job.max_attempts} failed: {error[:160]}")
            self._write(job)
        # Penalise only when the job is finished for good. A job that will be retried must
        # not be locked out by its own backoff, or the retry never runs.
        if job.state == JOB_FAILED:
            self.limiter.penalise(job.host)
        else:
            self.limiter.reward(job.host)
        self.limiter.save()
        return job

    def cancel(self, job_id: str) -> Optional[Job]:
        job = self.reload(job_id)
        if job is None:
            return None
        if job.state in TERMINAL:
            return job
        with DirectoryLock(self.lock_dir):
            job.state = JOB_CANCELLED
            job.finished = utcnow()
            job.notes.append(f"cancelled at {utcnow()}")
            self._write(job)
        return job

    def retry(self, job_id: str) -> Optional[Job]:
        job = self.reload(job_id)
        if job is None:
            return None
        with DirectoryLock(self.lock_dir):
            job.state = JOB_QUEUED
            job.error = ""
            job.heartbeat = 0.0
            job.worker = ""
            job.notes.append(f"manually retried at {utcnow()}")
            self._write(job)
        return job

    def prune(self, *, keep_done: int = 200) -> int:
        """Delete the oldest finished jobs beyond *keep_done*. Returns how many went."""
        finished = [job for job in self.jobs() if job.state in (JOB_DONE, JOB_CANCELLED)]
        finished.sort(key=lambda j: j.finished or j.created)
        removed = 0
        for job in finished[:-keep_done] if len(finished) > keep_done else []:
            try:
                self._path(job.id).unlink()
                removed += 1
            except OSError:
                pass
        return removed

    # ---- worker loop ----------------------------------------------------- #
    def run_until_empty(
        self,
        execute: Callable[[Job], Optional[str]],
        *,
        max_jobs: Optional[int] = None,
        sleep_when_empty: float = 0.0,
        on_event: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, int]:
        """Drain the queue. ``execute`` returns the workspace path, or raises to fail.

        Returns a tally so a caller can decide the exit code. Any job that exhausts its
        attempts is left in ``failed`` and reported, never silently dropped.
        """
        tally = {JOB_DONE: 0, JOB_FAILED: 0}
        processed = 0
        emit = on_event or (lambda _msg: None)

        while True:
            if max_jobs is not None and processed >= max_jobs:
                break
            job = self.claim()
            if job is None:
                counts = self.counts()
                if counts.get(JOB_QUEUED, 0) == 0:
                    break
                # Everything queued is pacing-limited: wait for the first bucket.
                waiting = min(
                    (self.limiter.bucket(j.host).wait_time()
                     for j in self.jobs() if j.state == JOB_QUEUED),
                    default=0.0,
                )
                if waiting and sleep_when_empty:
                    emit(f"pacing: waiting {waiting:.0f}s for {job_hosts(self)}")
                    time.sleep(min(waiting, sleep_when_empty))
                    continue
                if not sleep_when_empty:
                    break

            processed += 1
            emit(f"▶ {job.id} → {job.target}")
            try:
                workspace = execute(job) or ""
            except KeyboardInterrupt:
                self.finish(job.id, state=JOB_FAILED, error="interrupted")
                raise
            except Exception as exc:                     # noqa: BLE001 - one job must not kill the run
                job_after = self.finish(job.id, state=JOB_FAILED,
                                        error=f"{type(exc).__name__}: {exc}")
                if job_after and job_after.state == JOB_FAILED:
                    tally[JOB_FAILED] += 1
                emit(f"✘ {job.id}: {exc}")
                continue
            self.finish(job.id, state=JOB_DONE, workspace=workspace)
            tally[JOB_DONE] += 1
            emit(f"✔ {job.id} done")
        return tally


def job_hosts(queue: JobQueue) -> str:
    """Human hint for pacing messages: which hosts are currently cooling down."""
    hosts = [job.host for job in queue.jobs() if job.state == JOB_QUEUED]
    return ", ".join(sorted(set(hosts))[:3]) or "queue"
