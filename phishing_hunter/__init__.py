"""Phishing Hunter: offline, explainable phishing detection for URLs and emails."""

from .email_analyzer import analyze_email
from .models import Finding, Report, Severity, Verdict
from .url_analyzer import analyze_url

__version__ = "0.1.0"
__all__ = ["Finding", "Report", "Severity", "Verdict", "analyze_email", "analyze_url"]
