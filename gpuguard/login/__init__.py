"""Login / signup anomaly detection over auth logs (JSON lines or CSV)."""

from .detectors import (AuthEvent, analyze, credential_stuffing, impossible_travel,
                        load_events, signup_bursts)

__all__ = ["AuthEvent", "analyze", "credential_stuffing", "impossible_travel",
           "load_events", "signup_bursts"]
