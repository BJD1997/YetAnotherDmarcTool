"""Kinds of notification made by the protection job. Their title and detail
are written when they are made and kept in the payload."""

PROTECTION_PROPOSAL = "protection_proposal"
POLICY_CHANGED = "policy_changed"
POLICY_STEPPED_BACK = "policy_stepped_back"
PROTECTION_ATTENTION = "protection_attention"
PROTECTION_KINDS = frozenset({PROTECTION_PROPOSAL, POLICY_CHANGED, POLICY_STEPPED_BACK, PROTECTION_ATTENTION})
