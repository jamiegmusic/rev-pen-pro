"""
Core Analysis Modules for ProPentestKit Deep Scanner
Advanced project cloning, analysis, and security assessment tools
"""

from .deep_scanner import DeepScanner, DeepScanResult, ScanOptions, create_scan_options
from .dynamic_analyzer import DynamicAnalyzer
from .ai_code_analyzer import AICodeAnalyzer
from .security_analyzer import SecurityAnalyzer
from .performance_profiler import PerformanceProfiler, PluginManager, AdvancedTemplateEngine

__version__ = "1.0.0"
__author__ = "ProPentestKit Team"

__all__ = [
    "DeepScanner",
    "DeepScanResult", 
    "ScanOptions",
    "create_scan_options",
    "DynamicAnalyzer",
    "AICodeAnalyzer", 
    "SecurityAnalyzer",
    "PerformanceProfiler",
    "PluginManager",
    "AdvancedTemplateEngine"
]