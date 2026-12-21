"""Shared resource limits for portable evidence creation and verification.

These limits are part of the implementation's operational envelope. They do
not change the cryptographic or canonicalisation rules of format v0.1.
"""

MAX_EVIDENCE_FILE_BYTES = 64 * 1024 * 1024
MAX_EVIDENCE_EVENTS = 55_000

# Bounds source material before conversion into the larger evidence event
# envelope. Each selected task/session is limited independently.
MAX_SOURCE_EXPORT_BYTES = 24 * 1024 * 1024
MAX_SOURCE_EXPORT_ROWS = 25_000
MAX_SOURCE_EVENT_PAGES = 32

# Host journals are individually bounded and have a smaller aggregate budget
# when several collectors are combined into one signed package.
MAX_CAPTURE_JOURNAL_BYTES = 16 * 1024 * 1024
MAX_CAPTURE_TOTAL_BYTES = 24 * 1024 * 1024
MAX_CAPTURE_RECORDS = 25_000
MAX_CAPTURE_JOURNALS = 32
