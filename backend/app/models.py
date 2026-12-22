"""SQLAlchemy ORM models for the core tables and derived intelligence tables."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    start_url: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    config_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    warnings_json: Mapped[list[Any]] = mapped_column(JSON, nullable=False, default=list)
    environment_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    pages: Mapped[list["Page"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    requests: Mapped[list["RequestRecord"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    domains: Mapped[list["Domain"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    nodes: Mapped[list["Node"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    edges: Mapped[list["Edge"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    technology_detections: Mapped[list["TechnologyDetectionRecord"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class Page(Base):
    __tablename__ = "pages"
    __table_args__ = (
        Index("uq_pages_scan_norm_key", "scan_id", "norm_key", unique=True),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    norm_key: Mapped[str] = mapped_column(Text, nullable=False)
    title: Mapped[str | None] = mapped_column(Text, nullable=True)
    depth: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued")
    visited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    links_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    dom_markers_json: Mapped[dict[str, str]] = mapped_column(
        JSON, nullable=False, default=dict, server_default=text("'{}'")
    )

    scan: Mapped["Scan"] = relationship(back_populates="pages")
    requests: Mapped[list["RequestRecord"]] = relationship(back_populates="page", cascade="all, delete-orphan")


class RequestRecord(Base):
    __tablename__ = "requests"
    __table_args__ = (
        Index("ix_requests_scan_page", "scan_id", "page_id"),
        Index("ix_requests_scan_resource_type", "scan_id", "resource_type"),
        Index("ix_requests_scan_status_code", "scan_id", "status_code"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    page_id: Mapped[int] = mapped_column(Integer, ForeignKey("pages.id", ondelete="CASCADE"), nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    started_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    duration_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    failed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    failure_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    blocked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    redirected_from_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("requests.id", ondelete="SET NULL"), nullable=True
    )
    safe_headers_json: Mapped[dict[str, list[str]]] = mapped_column(
        JSON, nullable=False, default=dict, server_default=text("'{}'")
    )

    scan: Mapped["Scan"] = relationship(back_populates="requests")
    page: Mapped["Page"] = relationship(back_populates="requests")


class Domain(Base):
    __tablename__ = "domains"
    __table_args__ = (
        Index("uq_domains_scan_hostname", "scan_id", "hostname", unique=True),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    hostname: Mapped[str] = mapped_column(Text, nullable=False)
    registrable_domain: Mapped[str] = mapped_column(Text, nullable=False)
    is_first_party: Mapped[bool] = mapped_column(Boolean, nullable=False)

    scan: Mapped["Scan"] = relationship(back_populates="domains")


class Node(Base):
    __tablename__ = "nodes"
    __table_args__ = (
        Index("uq_nodes_scan_stable_key", "scan_id", "stable_key", unique=True),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    node_type: Mapped[str] = mapped_column(String(32), nullable=False)
    stable_key: Mapped[str] = mapped_column(Text, nullable=False)
    label: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    scan: Mapped["Scan"] = relationship(back_populates="nodes")


class Edge(Base):
    __tablename__ = "edges"
    __table_args__ = (
        CheckConstraint(
            "(request_id IS NOT NULL AND evidence_page_id IS NULL) "
            "OR (request_id IS NULL AND evidence_page_id IS NOT NULL)",
            name="ck_edges_exactly_one_evidence",
        ),
        Index("uq_edges_scan_src_tgt_rel", "scan_id", "source_id", "target_id", "relation", unique=True),
        Index("ix_edges_scan_source", "scan_id", "source_id"),
        Index("ix_edges_scan_target", "scan_id", "target_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    source_id: Mapped[int] = mapped_column(Integer, ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False)
    target_id: Mapped[int] = mapped_column(Integer, ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False)
    relation: Mapped[str] = mapped_column(String(64), nullable=False)
    request_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("requests.id", ondelete="CASCADE"), nullable=True
    )
    evidence_page_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("pages.id", ondelete="CASCADE"), nullable=True
    )
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    scan: Mapped["Scan"] = relationship(back_populates="edges")


class TechnologyDetectionRecord(Base):
    __tablename__ = "technology_detections"
    __table_args__ = (
        Index("uq_technology_detections_scan_rule", "scan_id", "rule_id", unique=True),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    rule_id: Mapped[str] = mapped_column(Text, nullable=False)
    rule_version: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)
    interpretation: Mapped[str] = mapped_column(String(16), nullable=False)
    evidence_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    evidence_total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    scan: Mapped["Scan"] = relationship(back_populates="technology_detections")
