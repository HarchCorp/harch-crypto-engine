#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Harch CryptoMap engine — package root.

Defensive cryptographic asset discovery and post-quantum risk prioritization
for the Harch Cryptographic Intelligence branch. See README.md for the
separation charter (research vs commerce).
"""
from .discovery import (  # noqa: F401
    collect_certfiles, collect_tls, collect_ssh, collect_jose, collect_source,
    scan, to_cbom, ENGINE_NAME, ENGINE_VERSION,
)
from .risk import KB, NIST_DATES, classify, score, prioritize, summarize  # noqa: F401
from .report import export_markdown, export_json  # noqa: F401
from .dependency import (  # noqa: F401
    build_graph, analyze_chains, validate_graph, file_spki_fingerprint,
)

__version__ = ENGINE_VERSION
