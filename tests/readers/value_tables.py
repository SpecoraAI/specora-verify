"""What a bundle record states when a field of the upstream record is absent or null.

The tables are in the guides under ``docs/readers/``. ``test_value_tables.py`` reads
them from there and compares them with what the readers do. To write them again after
a change of a reader::

    python -m tests.readers.value_tables
"""

from __future__ import annotations

import copy
import json
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from specora_verify.errors import ReaderSchemaError
from specora_verify.readers import ReadResult, get_reader

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures"
GUIDES = ROOT / "docs" / "readers"
HEAD = ("Field", "Absent", "`null`", "Warning")
END = "<!-- end of values -->"
GONE = object()
HASH_ONLY = "only `context.hash` changes"
Path_ = tuple[str | int, ...]


@dataclass(frozen=True)
class Form:
    """One form of record that a reader maps, and the records it is tried with."""

    provider: str
    guide: str
    files: tuple[str, ...]
    key: str | None = None
    # The documented ledger form holds the decision record as text.
    text_contents: bool = False
    # Records with fields that the files do not hold: the first record of the files
    # with these values set, or taken out where the value is GONE.
    more: tuple[dict[Path_, Any], ...] = ()


FORMS = {
    "anthropic": Form(
        "anthropic",
        "anthropic.md",
        (
            "anthropic/minimal-valid.jsonl",
            "anthropic/with-identity-direct.jsonl",
            "anthropic/with-identity-header.jsonl",
            "anthropic/realistic-complex.jsonl",
        ),
        more=({("tool_invocations",): [{"name": "synthetic-tool"}]},),
    ),
    "cloudtrail": Form(
        "cloudtrail",
        "cloudtrail.md",
        ("cloudtrail/minimal-valid.json", "cloudtrail/realistic-complex.json"),
        "Records",
        more=(
            {("responseElements", "requestId"): GONE, ("requestID",): "req-synthetic"},
            # A verdict that the outcome table of the guide does not name.
            {
                ("responseElements", "automatedReasoningResult", "verdict"): "partial",
                ("responseElements", "automatedReasoningResult", "escalationRequired"): False,
                ("responseElements", "modelInvocationResult"): "blocked",
            },
            {
                ("responseElements", "automatedReasoningResult", "verdict"): "invalid",
                ("responseElements", "automatedReasoningResult", "escalationRequired"): True,
            },
            {
                ("responseElements", "automatedReasoningResult", "verdict"): "unknown",
                ("responseElements", "automatedReasoningResult", "escalationRequired"): True,
            },
            {
                ("responseElements", "automatedReasoningResult", "verdict"): "partial",
                ("responseElements", "automatedReasoningResult", "escalationRequired"): True,
                ("responseElements", "modelInvocationResult"): GONE,
            },
        ),
    ),
    "azure-cl, documented form": Form(
        "azure-cl",
        "azure_cl.md",
        ("documented/azure-cl-entries.json",),
        "entries",
        text_contents=True,
        more=(
            {
                ("contents", "record", "request_id"): "req-synthetic",
                ("receipt", "receipt", "nodeCerts"): ["SYNTHETIC"],
                ("receipt", "receipt", "serviceId"): "service-synthetic",
                ("receipt", "receipt", "enclaveQuote"): "U1lOVEhFVElD",
                ("receipt", "receipt", "mrenclave"): "00",
                ("receipt", "receipt", "mrsigner"): "01",
                ("receipt", "receipt", "reportData"): "02",
            },
        ),
    ),
    "azure-cl, older form": Form(
        "azure-cl",
        "azure_cl.md",
        ("azure_cl/minimal-valid.json", "azure_cl/realistic-complex.json"),
        "entries",
    ),
    "openai": Form(
        "openai",
        "openai-compliance.md",
        ("openai_compliance/minimal-valid.json", "openai_compliance/realistic-complex.jsonl"),
        "data",
        more=({("decision", "policy_ids"): GONE, ("decision", "policy_refs"): ["pol-synthetic"]},),
    ),
    "langsmith": Form(
        "langsmith",
        "langsmith.md",
        ("langsmith/minimal-valid.json", "langsmith/realistic-complex.jsonl"),
        "runs",
        more=(
            {
                ("evaluation", "rule_ids"): GONE,
                ("evaluation", "policy_refs"): ["pol-synthetic"],
                ("model_version",): "2026-01",
            },
            {
                ("model_name",): GONE,
                ("serialized",): GONE,
                ("extra",): {"invocation_params": {"model": "example-text-model"}},
            },
            {
                ("feedback",): [
                    {"key": "synthetic", "score": 0.5},
                    {"key": "synthetic", "score": 1.0},
                ]
            },
        ),
    ),
}


def _records(form: Form) -> list[dict[str, Any]]:
    """The records of the files that the reader maps, the one with most fields first."""
    found: list[dict[str, Any]] = []
    for name in form.files:
        text = (FIXTURES / name).read_text(encoding="utf-8")
        if name.endswith(".jsonl"):
            found += [json.loads(line) for line in text.splitlines() if line.strip()]
        else:
            found += json.loads(text)[form.key]
    if form.text_contents:
        for record in found:
            try:
                record["contents"] = json.loads(record["contents"])
            except (TypeError, ValueError):
                continue
    mapped = [record for record in found if _mapped(form, record) is not None]
    mapped.sort(key=lambda record: -len(list(_fields(record))))
    for change in form.more:
        record = copy.deepcopy(mapped[0])
        for path, value in change.items():
            parent = _at(record, path[:-1])
            parent.pop(path[-1], None)
            if value is not GONE:
                parent[path[-1]] = value
        assert _mapped(form, record) is not None
        mapped.append(record)
    return mapped


def _read(form: Form, record: dict[str, Any], *, strict: bool = True) -> ReadResult:
    sent = dict(record)
    if form.text_contents and isinstance(sent.get("contents"), dict):
        sent["contents"] = json.dumps(sent["contents"])
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "input.json"
        path.write_text(json.dumps({form.key: [sent]} if form.key else sent), encoding="utf-8")
        return get_reader(form.provider).read(path, key_id="k", strict=strict)


def _mapped(form: Form, record: dict[str, Any]) -> dict[str, Any] | None:
    try:
        records = _read(form, record).bundle_payload["records"]
    except ReaderSchemaError:
        return None
    return records[0] if records else None


def _fields(value: Any, path: Path_ = ()) -> Iterator[Path_]:
    """Every field of ``value`` at every depth. Of a list, the fields of its first object."""
    if isinstance(value, dict):
        for name, child in value.items():
            yield (*path, name)
            yield from _fields(child, (*path, name))
    elif isinstance(value, list) and value and isinstance(value[0], dict):
        yield from _fields(value[0], (*path, 0))


def _name(path: Path_) -> str:
    return ".".join("[]" if isinstance(step, int) else step for step in path).replace(".[]", "[]")


def _at(value: Any, path: Path_) -> Any:
    for step in path:
        try:
            value = value[step]
        except (KeyError, IndexError, TypeError):
            return GONE
    return value


def _differences(before: Any, after: Any, path: Path_ = ()) -> Iterator[tuple[Path_, Any]]:
    """The places where ``after`` is another, outermost first, with the new value."""
    if isinstance(before, dict) and isinstance(after, dict):
        for name in [*before, *(name for name in after if name not in before)]:
            yield from _differences(before.get(name, GONE), after.get(name, GONE), (*path, name))
    elif isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
        # An entry that only moved to another place is no difference.
        old = [item for item in before if item not in after]
        new = [item for item in after if item not in before]
        for index, pair in enumerate(zip(old, new, strict=True)):
            yield from _differences(*pair, (*path, index))
    elif before is GONE or after is GONE or before != after:
        yield path, after


@dataclass(frozen=True)
class Effect:
    """What one change of the upstream record does."""

    text: str
    warning: bool = False
    # The bundle field, when the only effect is that it follows the upstream field.
    follows: Path_ | None = None


def _effect(form: Form, record: dict[str, Any], path: Path_, *, null: bool) -> Effect:
    changed = copy.deepcopy(record)
    parent = _at(changed, path[:-1])
    stated = parent.pop(path[-1])
    if null:
        parent[path[-1]] = None
    try:
        result = _read(form, changed)
    except ReaderSchemaError:
        (group,) = _read(form, changed, strict=False).not_mapped
        assert (group.reason, group.count) == ("malformed", 1)
        return Effect("refused")
    if not result.record_count:
        return Effect(f"counted: `{result.not_mapped[0].reason}`")
    read = _read(form, record)
    before, after = read.bundle_payload["records"][0], result.bundle_payload["records"][0]
    warns = bool(result.warnings) and not read.warnings
    found = list(_differences(before, after))
    if form.provider == "cloudtrail" and ("context", "hash") in dict(found):
        # Computed from the whole request and response, so each of their fields changes it.
        found = [(where, value) for where, value in found if where != ("context", "hash")]
        if not found:
            return Effect(HASH_ONLY, warns)
    if not found:
        # The bundle record states the same value although the field is gone.
        same = [p for p in _fields(after) if p[-1] == path[-1] and _at(after, p) == stated]
        if same and len(path) > 1:
            return Effect(f"`{_name(same[0])}`: `{json.dumps(stated)}`")
        return Effect("not used", warns)
    if form.provider == "langsmith" and ("model", "version") in dict(found):
        # Follows from the other fields; the text above the table says how.
        if len(found) == 1:
            return Effect("`model.version`: from the model name, or empty", warns)
        found = [(where, value) for where, value in found if where != ("model", "version")]
    text = ", ".join(
        f"`{_name(where)}` left out"
        if value is GONE
        else f"`{_name(where)}`: `{json.dumps(value)}`"
        for where, value in found
    )
    text = text.replace(f"langsmith-{record.get('run_type')}", "langsmith-<run_type>")
    (where, value), *more = found
    follows = where if not more and value is (None if null else GONE) else None
    return Effect(text, warns, follows)


def _joined(effects: list[Effect]) -> Effect:
    """One effect for a field, from what the change does to each record.

    A change that a record does not show (a list that is empty anyway) says nothing
    about the field, so "not used" stays only when no record shows more.
    """
    every = {effect.text: effect for effect in effects}
    shown = [text for text in every if text not in ("not used", HASH_ONLY)]
    if not shown or (shown == ["refused"] and len(every) > 1):
        shown = list(every)
    if len(shown) == 1:
        return every[shown[0]]
    return Effect(" or ".join(sorted(shown)), any(every[text].warning for text in shown))


def rows(name: str) -> list[tuple[str, str, str, str]]:
    """The table of a form, as the reader behaves now."""
    form = FORMS[name]
    seen: dict[Path_, tuple[list[Effect], list[Effect]]] = {}
    for record in _records(form):
        for path in _fields(record):
            absent, null = seen.setdefault(path, ([], []))
            absent.append(_effect(form, record, path, null=False))
            null.append(_effect(form, record, path, null=True))
    effects = {path: (_joined(absent), _joined(null)) for path, (absent, null) in seen.items()}
    found: list[tuple[str, str, str, str]] = []
    done: set[Path_] = set()
    for path, (absent, null) in effects.items():
        if path in done:
            continue
        found.append((f"`{_name(path)}`", absent.text, null.text, _warning(absent, null)))
        inside = {p: e for p, e in effects.items() if len(p) > len(path) and p[: len(path)] == path}
        together = _together(path, inside)
        if together is not None:
            found.append((f"every field inside `{_name(path)}`", *together, "No"))
            done |= set(inside)
    return found


def _warning(absent: Effect, null: Effect) -> str:
    return {
        (False, False): "No",
        (True, False): "When absent",
        (False, True): "When `null`",
        (True, True): "Yes",
    }[absent.warning, null.warning]


def _together(path: Path_, inside: dict[Path_, tuple[Effect, Effect]]) -> tuple[str, str] | None:
    """One row for all fields of an object that is copied whole, or not used at all."""
    if not inside or any(a.warning or n.warning for a, n in inside.values()):
        return None
    if all(a.text == n.text == "not used" for a, n in inside.values()):
        return "not used", "not used"
    for field, pair in inside.items():
        rest = field[len(path) :]
        if any(e.follows is None or e.follows[-len(rest) :] != rest for e in pair):
            return None
    return "the same field left out", "the same field: `null`"


def table(name: str) -> str:
    lines = [HEAD, ("---",) * len(HEAD), *rows(name)]
    return "\n".join("| " + " | ".join(line) + " |" for line in lines)


def in_guide(name: str) -> str:
    """The table as the guide has it."""
    text = (GUIDES / FORMS[name].guide).read_text(encoding="utf-8")
    return text.split(f"<!-- values: {name} -->\n", 1)[1].split(END, 1)[0].strip()


def text_above(name: str) -> str:
    """What the guide says between the heading or the table before and this table."""
    text = (GUIDES / FORMS[name].guide).read_text(encoding="utf-8")
    above = text.split(f"<!-- values: {name} -->\n", 1)[0]
    return above.rsplit("Values that are absent or null", 1)[1].rsplit(END, 1)[-1]


def main() -> None:
    for name, form in FORMS.items():
        guide = GUIDES / form.guide
        start, rest = guide.read_text(encoding="utf-8").split(f"<!-- values: {name} -->\n", 1)
        end = rest.split(END, 1)[1]
        guide.write_text(
            f"{start}<!-- values: {name} -->\n{table(name)}\n{END}{end}", encoding="utf-8"
        )


if __name__ == "__main__":
    main()
