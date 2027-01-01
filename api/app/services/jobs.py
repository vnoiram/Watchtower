from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from api.app.models import Job, JobStatus, JobType


def enqueue_job(
    db: Session,
    job_type: JobType,
    repository_id: UUID | None = None,
    application_id: UUID | None = None,
    payload: dict | None = None,
    max_attempts: int = 3,
) -> Job:
    job = Job(
        job_type=job_type,
        repository_id=repository_id,
        application_id=application_id,
        payload=payload or {},
        max_attempts=max_attempts,
    )
    db.add(job)
    db.flush()
    return job


def lock_next_job(db: Session, worker_id: str) -> Job | None:
    now = datetime.now(timezone.utc)
    stmt = (
        select(Job)
        .where(Job.status == JobStatus.queued, Job.run_after <= now)
        .order_by(Job.created_at.asc())
        .with_for_update(skip_locked=True)
        .limit(1)
    )
    job = db.execute(stmt).scalar_one_or_none()
    if not job:
        return None
    job.status = JobStatus.running
    job.locked_by = worker_id
    job.locked_at = now
    job.started_at = now
    job.attempts += 1
    db.flush()
    return job


def reclaim_stale_jobs(db: Session, lease_seconds: int) -> int:
    """Requeue (or fail) running jobs whose worker stopped renewing the lease."""
    if lease_seconds <= 0:
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=lease_seconds)
    stmt = (
        select(Job)
        .where(Job.status == JobStatus.running, Job.locked_at < cutoff)
        .with_for_update(skip_locked=True)
    )
    jobs = list(db.scalars(stmt))
    for job in jobs:
        mark_job_failed(
            job, f"job lease expired after {lease_seconds}s; the worker stopped responding"
        )
    db.flush()
    return len(jobs)


def renew_job_lease(db: Session, job: Job) -> bool:
    """Extend the lease; False means another actor has taken the job over."""
    result = db.execute(
        update(Job)
        .where(
            Job.id == job.id,
            Job.status == JobStatus.running,
            Job.locked_by == job.locked_by,
        )
        .values(locked_at=datetime.now(timezone.utc))
    )
    return result.rowcount == 1


def mark_job_succeeded(job: Job) -> None:
    job.status = JobStatus.succeeded
    job.completed_at = datetime.now(timezone.utc)
    job.last_error = None


def _retry_backoff_seconds(attempts: int) -> int:
    return min(60 * 2**attempts, 3600)


def mark_job_failed(job: Job, error: str) -> None:
    job.last_error = error
    if job.attempts >= job.max_attempts:
        job.status = JobStatus.failed
        job.completed_at = datetime.now(timezone.utc)
    else:
        job.status = JobStatus.queued
        job.locked_by = None
        job.locked_at = None
        job.run_after = datetime.now(timezone.utc) + timedelta(
            seconds=_retry_backoff_seconds(job.attempts)
        )


def mark_job_timed_out(job: Job, error: str) -> None:
    job.status = JobStatus.timed_out
    job.last_error = error
    job.completed_at = datetime.now(timezone.utc)
