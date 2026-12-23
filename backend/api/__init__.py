"""FastAPI HTTP API package for Attack Paths (E5-1/E5-2)."""

from backend.api.app import app, create_app
from backend.api.errors import ForbiddenRoleError
from backend.api.ops_runner import OperationsRunnerProtocol, WorkingOperationsRunner
from backend.api.report_builder import build_report, compare_reports
from backend.api.routes import build_api_router
from backend.api.settings import ApiSettings
from backend.api.state import AppState

__all__ = [
    "ApiSettings",
    "AppState",
    "ForbiddenRoleError",
    "OperationsRunnerProtocol",
    "WorkingOperationsRunner",
    "app",
    "build_api_router",
    "build_report",
    "compare_reports",
    "create_app",
]
