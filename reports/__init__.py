"""
reports package
~~~~~~~~~~~~~~~
Output formatters: HTML and JSON vulnerability reports.
"""

from .html_report import HTMLReporter
from .json_report import JSONReporter

__all__ = ["HTMLReporter", "JSONReporter"]
