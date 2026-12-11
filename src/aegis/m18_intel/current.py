"""Candidate-indexed SQL for current intel revisions."""


def current_intel_join(candidate: str, alias: str, source: str, column: str) -> str:
    """Build a join from trusted SQL constants, discarding withdrawals after LIMIT."""
    return f"""
      LEFT JOIN LATERAL (
          SELECT {column}, withdrawn FROM vulnerability_revision
           WHERE vulnerability_id = {candidate}.vulnerability_id AND source = '{source}'
           ORDER BY created_at DESC LIMIT 1
      ) {alias} ON NOT {alias}.withdrawn
    """
