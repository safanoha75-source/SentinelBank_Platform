"""Backward-compatible re-export shim pointing to standalone `simulator/` package."""
from simulator.sensor_stream import LiveTrafficStreamEngine

__all__ = ["LiveTrafficStreamEngine"]
