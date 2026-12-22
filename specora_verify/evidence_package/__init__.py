"""Check a Specora evidence package, format version 1, offline.

The format is published in ``docs/evidence-package-v1.md``. The command is
``specora-verify package verify``; ``verify_evidence_package`` is the same
check for library users.
"""

from .archive import PACKAGE_SCHEMA
from .errors import STEPS, PackageCheckError
from .verify import (
    EvidencePackageResult,
    VerifiedPackage,
    verify_evidence_package,
)

__all__ = [
    "PACKAGE_SCHEMA",
    "STEPS",
    "EvidencePackageResult",
    "PackageCheckError",
    "VerifiedPackage",
    "verify_evidence_package",
]
