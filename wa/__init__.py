"""writable-authority: structure-integrity analysis for Windows trust decisions.

The package is deliberately split into a pure-Python analyzer (this package)
and a separate Windows-side collector (collector/wa_collect.ps1). Nothing in
this package imports Windows APIs, so the detection logic is testable on any
operating system.
"""
__version__ = "0.1.0"
SCHEMA = "wa.snapshot/1"
