"""Errors the domain code raises. The web layer turns them into pages:

  ValidationError  -> the form is shown again with the message (400)
  NotFound         -> 404
  PermissionDenied -> 403, and the attempt is written to the audit log
"""


class ValidationError(Exception):
    """Submitted data broke a rule. The message is safe to show the user."""


class NotFound(Exception):
    pass


class PermissionDenied(Exception):
    pass
