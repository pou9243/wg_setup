"""WireGuard VPN server setup and peer management package."""

from __future__ import annotations

from .models import (
    ClientConfig,
    ConflictError,
    ExecutionError,
    ExecutionPlan,
    ExitCode,
    FirewallBackend,
    PeerConfig,
    PlanStep,
    PreflightResult,
    QrFormat,
    SSHDetectionResult,
    ServerConfig,
    ServerMetadata,
    TunnelMode,
    UndoAction,
    UndoStatus,
    ValidationError,
    WgEnvironmentError,
    WgSetupError,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ExitCode",
    "WgSetupError",
    "ValidationError",
    "WgEnvironmentError",
    "ConflictError",
    "ExecutionError",
    "TunnelMode",
    "QrFormat",
    "FirewallBackend",
    "UndoStatus",
    "ServerMetadata",
    "PeerConfig",
    "ServerConfig",
    "ClientConfig",
    "PlanStep",
    "ExecutionPlan",
    "UndoAction",
    "SSHDetectionResult",
    "PreflightResult",
]
