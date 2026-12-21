"""How a package check stops: the step that failed, a code and one sentence."""

from __future__ import annotations

# The steps of docs/evidence-package-v1.md section 9, used in every report.
STEPS = 13
STEP_NAMES: dict[int, str] = {
    1: "files",
    2: "signature document",
    3: "key id",
    4: "signature",
    5: "manifest binding",
    6: "manifest document",
    7: "file hashes",
    8: "record lines",
    9: "proxy attempt records",
    10: "self-reported records",
    11: "counts",
    12: "sequence",
    13: "limitations",
}


class PackageCheckError(Exception):
    """The package failed a step of the procedure.

    ``code`` is a short machine-readable reason and ``message`` one plain
    sentence. Text that comes from the package is escaped in both (see
    ``text.safe_text``).
    """

    def __init__(self, step: int, code: str, message: str) -> None:
        self.step = step
        self.step_name = STEP_NAMES[step]
        self.code = code
        self.message = message
        super().__init__(f"step {step} ({self.step_name}): {code}: {message}")
