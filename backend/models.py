"""Persistent application records; submitted message contents are not stored."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from sqlalchemy import Boolean, CheckConstraint, DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.db import Base


def _id() -> str:
    return str(uuid4())


def _now() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_id)
    clerk_user_id: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    role: Mapped[str] = mapped_column(String(16), default="User", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now, nullable=False)
    submissions: Mapped[list[AnalysisSubmission]] = relationship(back_populates="user")
    __table_args__ = (CheckConstraint("role IN ('User','Analyst','Admin')", name="ck_users_role"),)


class Campaign(Base):
    __tablename__ = "campaigns"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_id)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)
    shared_indicators: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    submissions: Mapped[list[AnalysisSubmission]] = relationship(back_populates="campaign")


class AnalysisSubmission(Base):
    __tablename__ = "analysis_submissions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    campaign_id: Mapped[str | None] = mapped_column(ForeignKey("campaigns.id", ondelete="SET NULL"), index=True)
    submission_type: Mapped[str] = mapped_column(String(8), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True, nullable=False)
    user: Mapped[User] = relationship(back_populates="submissions")
    campaign: Mapped[Campaign | None] = relationship(back_populates="submissions")
    result: Mapped[AnalysisResult | None] = relationship(back_populates="submission", cascade="all, delete-orphan", uselist=False)
    uploaded_file: Mapped[UploadedFile | None] = relationship(back_populates="submission", cascade="all, delete-orphan", uselist=False)
    __table_args__ = (
        CheckConstraint("submission_type IN ('URL','SMS','EMAIL','QR')", name="ck_submissions_type"),
        Index("ix_submissions_user_created", "user_id", "created_at"),
    )


class AnalysisResult(Base):
    __tablename__ = "analysis_results"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_id)
    submission_id: Mapped[str] = mapped_column(ForeignKey("analysis_submissions.id", ondelete="CASCADE"), unique=True, nullable=False)
    verdict: Mapped[str] = mapped_column(String(24), nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    explanation: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    reliability: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    abstained: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    confidence: Mapped[float | None] = mapped_column(Float)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)
    submission: Mapped[AnalysisSubmission] = relationship(back_populates="result")
    __table_args__ = (CheckConstraint("verdict IN ('Phishing','Suspicious','Safe','Cannot Determine')", name="ck_results_verdict"),)


class UploadedFile(Base):
    __tablename__ = "uploaded_files"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_id)
    submission_id: Mapped[str] = mapped_column(ForeignKey("analysis_submissions.id", ondelete="CASCADE"), unique=True, nullable=False)
    original_name: Mapped[str] = mapped_column(String(255), nullable=False)
    generated_name: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    media_type: Mapped[str] = mapped_column(String(100), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)
    submission: Mapped[AnalysisSubmission] = relationship(back_populates="uploaded_file")


class Feedback(Base):
    __tablename__ = "feedback"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    submission_id: Mapped[str | None] = mapped_column(ForeignKey("analysis_submissions.id", ondelete="SET NULL"), index=True)
    rating: Mapped[int | None] = mapped_column(Integer)
    report_type: Mapped[str] = mapped_column(String(24), default="feedback", nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)
    __table_args__ = (CheckConstraint("rating IS NULL OR rating BETWEEN 1 AND 5", name="ck_feedback_rating"),)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_id)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    target_type: Mapped[str] = mapped_column(String(100), nullable=False)
    target_id: Mapped[str | None] = mapped_column(String(36))
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True, nullable=False)
