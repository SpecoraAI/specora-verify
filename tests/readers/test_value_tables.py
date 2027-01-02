"""The tables in the reader guides say what the readers do with a value that is not there.

The tables are read from ``docs/readers/``. Every field of sample records is taken
out and set to ``null``, and what comes of it is compared with the table.
"""

from __future__ import annotations

import pytest

from specora_verify.readers import available_readers
from tests.readers.value_tables import FORMS, in_guide, rows, table, text_above


@pytest.mark.parametrize("name", sorted(FORMS))
def test_the_guide_says_what_the_reader_does(name: str) -> None:
    assert in_guide(name) == table(name), (
        "the table in the guide and the reader differ; read the difference, then run "
        "python -m tests.readers.value_tables"
    )


@pytest.mark.parametrize("name", sorted(FORMS))
def test_a_cell_with_two_effects_is_explained_above_the_table(name: str) -> None:
    above = text_above(name)
    for field, absent, null, _ in rows(name):
        if " or " in f"{absent} {null}".replace("name, or empty", ""):
            assert field in above, f"the text above the table does not say when: {field}"


def test_every_reader_has_a_table() -> None:
    assert {form.provider for form in FORMS.values()} == set(available_readers())


@pytest.mark.parametrize("name", sorted(FORMS))
def test_a_decision_and_a_hash_are_never_filled_in(name: str) -> None:
    """Without its decision or its hash a record is refused or counted."""
    required = {
        "anthropic": ("decision", "context_hash"),
        "cloudtrail": ("responseElements.automatedReasoningResult.verdict",),
        "azure-cl, documented form": ("contents.decision", "contents.context_hash"),
        "azure-cl, older form": ("contents.record.decision", "contents.record.context_hash"),
        "openai": ("decision.outcome", "content_hash"),
        "langsmith": ("evaluation.outcome", "content_hash"),
    }
    found = {row[0].strip("`"): row[1:3] for row in rows(name)}
    for field in required[name]:
        assert all(cell == "refused" or cell.startswith("counted") for cell in found[field])
