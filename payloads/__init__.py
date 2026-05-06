"""
payloads package
~~~~~~~~~~~~~~~~
Attack payload libraries and detectors for each vulnerability type.
"""

from .sqli import SQLiDetector
from .xss  import XSSDetector

__all__ = ["SQLiDetector", "XSSDetector"]
