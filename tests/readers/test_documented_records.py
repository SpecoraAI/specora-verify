"""Records in the forms the providers document are read and accounted for.

The fixtures are synthetic; ``tests/fixtures/documented/README.md`` names the
page each form was taken from and the date it was read.

Three rules hold for every reader:

* ``record_count`` plus the ``not_mapped`` counts is the number of records in
  the input, in both modes;
* a field the record does not hold is named, never filled in;
* an input the reader mapped before gives the same bundle, byte for byte.
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from specora_verify.canonical import canonical_json_bytes
from specora_verify.cli import main
from specora_verify.errors import (
    EXIT_FAIL,
    EXIT_PASS,
    ReaderError,
    ReaderIOError,
    ReaderSchemaError,
)
from specora_verify.readers import NotMapped, ReadResult, get_reader
from specora_verify.readers.not_mapped import NotMappedCounter, total

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
DOCUMENTED = FIXTURES / "documented"

INPUTS = {
    "anthropic": ("anthropic-activity-page.json", "data"),
    "cloudtrail": ("cloudtrail-bedrock.json", "Records"),
    "azure-cl": ("azure-cl-entries.json", "entries"),
    "openai": ("openai-audit-log-page.json", "data"),
    "langsmith": ("langsmith-runs.json", "runs"),
}

# SHA-256 of the canonical bundle of each older fixture, read with
# strict=False and key_id "k-base".
BUNDLES: dict[str, str] = json.loads((FIXTURES / "bundle-sha256.json").read_text(encoding="utf-8"))
PROVIDER_OF = {
    "anthropic": "anthropic",
    "azure_cl": "azure-cl",
    "cloudtrail": "cloudtrail",
    "langsmith": "langsmith",
    "openai_compliance": "openai",
}


def _load(provider: str) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(
        (DOCUMENTED / INPUTS[provider][0]).read_text(encoding="utf-8")
    )
    return loaded


def _read(provider: str, value: Any, tmp_path: Path, *, strict: bool = True) -> ReadResult:
    path = tmp_path / "input.json"
    # As given on every system: UTF-8, and line ends are not translated.
    text = value if isinstance(value, str) else json.dumps(value)
    path.write_text(text, encoding="utf-8", newline="")
    return get_reader(provider).read(path, key_id="k", strict=strict)


def _run(argv: list[str]) -> int:
    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    assert isinstance(excinfo.value.code, int)
    return excinfo.value.code


@pytest.mark.parametrize("name", sorted(BUNDLES))
def test_an_older_input_gives_the_same_bundle(name: str) -> None:
    result = get_reader(PROVIDER_OF[name.split("/")[0]]).read(
        FIXTURES / name, key_id="k-base", strict=False
    )
    digest = hashlib.sha256(canonical_json_bytes(result.bundle_payload)).hexdigest()
    assert digest == BUNDLES[name]


@pytest.mark.parametrize("strict", [True, False])
@pytest.mark.parametrize("provider", sorted(INPUTS))
def test_every_record_is_mapped_or_counted(provider: str, strict: bool) -> None:
    name, key = INPUTS[provider]
    result = get_reader(provider).read(DOCUMENTED / name, key_id="k", strict=strict)
    assert result.record_count + total(result.not_mapped) == len(_load(provider)[key])
    assert result.record_count == len(result.bundle_payload["records"])


@pytest.mark.parametrize("name", sorted(BUNDLES))
def test_every_record_of_an_older_input_is_mapped_or_counted(name: str) -> None:
    path = FIXTURES / name
    if name.endswith(".jsonl"):
        records = sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())
    else:
        document = json.loads(path.read_text(encoding="utf-8"))
        records = len(next(v for v in document.values() if isinstance(v, list)))
    result = get_reader(PROVIDER_OF[name.split("/")[0]]).read(path, key_id="k", strict=False)
    assert result.record_count + total(result.not_mapped) == records


def test_anthropic_activities_name_what_they_do_not_hold() -> None:
    result = get_reader("anthropic").read(DOCUMENTED / INPUTS["anthropic"][0], key_id="k")
    assert result.not_mapped == (
        NotMapped(
            reason="fields_not_in_record",
            count=3,
            missing=("model", "decision", "context.hash"),
            kinds=(("a_type_added_later", 1), ("claude_chat_created", 2)),
        ),
    )
    assert any("decision" in w for w in result.warnings)


@pytest.mark.parametrize("form", ["page on one line", "page", "lines", "one activity", "pages"])
def test_anthropic_activity_forms(form: str, tmp_path: Path) -> None:
    page = _load("anthropic")
    activities = page["data"]
    text, expected = {
        "page on one line": (json.dumps(page), 3),
        "page": (json.dumps(page, indent=2), 3),
        "lines": ("\n".join(json.dumps(a) for a in activities), 3),
        "one activity": (json.dumps(activities[0], indent=2), 1),
        "pages": (
            json.dumps({**page, "data": activities[:2]})
            + "\n"
            + json.dumps({**page, "data": activities[2:]}),
            3,
        ),
    }[form]
    result = _read("anthropic", text, tmp_path)
    assert (result.record_count, total(result.not_mapped)) == (0, expected)


def test_anthropic_decision_records_and_activities_in_one_file(tmp_path: Path) -> None:
    signed = (FIXTURES / "anthropic" / "minimal-valid.jsonl").read_text(encoding="utf-8").strip()
    record_id = json.loads(signed.splitlines()[0])["record_id"]
    activity = {**_load("anthropic")["data"][0], "id": record_id}
    result = _read("anthropic", json.dumps(activity) + "\n" + signed, tmp_path)
    assert (result.record_count, total(result.not_mapped)) == (2, 1)


@pytest.mark.parametrize(
    ("field", "value"),
    [("id", ""), ("type", 7), ("created_at", "yesterday"), ("actor", "someone")],
)
def test_anthropic_malformed_activity(field: str, value: Any, tmp_path: Path) -> None:
    page = _load("anthropic")
    page["data"][1][field] = value
    with pytest.raises(ReaderSchemaError, match=field):
        _read("anthropic", page, tmp_path)
    result = _read("anthropic", page, tmp_path, strict=False)
    assert [(g.reason, g.count) for g in result.not_mapped] == [
        ("fields_not_in_record", 2),
        ("malformed", 1),
    ]


@pytest.mark.parametrize("provider", ["anthropic", "openai"])
def test_a_page_with_more_behind_it_says_so(provider: str, tmp_path: Path) -> None:
    page = _load(provider)
    for more in (True, False):
        page["has_more"] = more
        result = _read(provider, page, tmp_path)
        assert any("has_more" in w for w in result.warnings) is more


def test_langsmith_next_page_is_named(tmp_path: Path) -> None:
    page = _load("langsmith")
    for cursor in ("synthetic", None):
        page["cursors"] = {"next": cursor}
        result = _read("langsmith", page, tmp_path)
        assert any("next page" in w for w in result.warnings) is (cursor is not None)


def test_cloudtrail_counts_each_kind_of_event() -> None:
    result = get_reader("cloudtrail").read(DOCUMENTED / INPUTS["cloudtrail"][0], key_id="k")
    groups = {(g.reason, g.missing): dict(g.kinds) for g in result.not_mapped}
    assert groups == {
        ("fields_not_in_record", ("decision",)): {
            "Converse": 1,
            "ConverseStream": 1,
            "CreateInference": 1,
            "InvokeModel": 1,
        },
        ("fields_not_in_record", ("model", "decision")): {"ApplyGuardrail": 1},
        ("follow_up_event", ()): {"ConverseStream": 1},
        ("other_source", ()): {"sts.amazonaws.com": 1},
    }


@pytest.mark.parametrize("version", ["1.08", "1.09", "1.10", "1.11"])
def test_cloudtrail_reads_later_minor_versions(version: str, tmp_path: Path) -> None:
    export = json.loads(
        (FIXTURES / "cloudtrail" / "minimal-valid.json").read_text(encoding="utf-8")
    )
    for event in export["Records"]:
        event["eventVersion"] = version
    result = _read("cloudtrail", export, tmp_path)
    assert (result.record_count, result.schema_version) == (2, version)


def test_cloudtrail_events_without_an_id_or_request_id_are_named(tmp_path: Path) -> None:
    export = json.loads(
        (FIXTURES / "cloudtrail" / "minimal-valid.json").read_text(encoding="utf-8")
    )
    event = export["Records"][0]
    event["eventID"] = None
    event["responseElements"].pop("requestId", None)
    event.pop("requestID", None)
    result = _read("cloudtrail", export, tmp_path)
    assert result.record_count == 2
    assert "not in the record: eventID, requestId" in result.warnings[0]


# One record the reader counts and, from the older fixture, one it maps.
OLDER = {
    "anthropic": ("anthropic/minimal-valid.jsonl", "", "id", "record_id"),
    "cloudtrail": ("cloudtrail/minimal-valid.json", "Records", "eventID", "eventID"),
    "openai": ("openai_compliance/minimal-valid.json", "data", "id", "id"),
    "langsmith": ("langsmith/minimal-valid.json", "runs", "id", "id"),
}


@pytest.mark.parametrize("prefix", ["", "counted:", "activity:", "tx:"])
@pytest.mark.parametrize("provider", sorted(OLDER))
def test_a_counted_record_does_not_displace_a_mapped_one(
    provider: str, prefix: str, tmp_path: Path
) -> None:
    name, key, counted_id, mapped_id = OLDER[provider]
    text = (FIXTURES / name).read_text(encoding="utf-8")
    counted = _load(provider)[INPUTS[provider][1]][0]
    if key:
        export = json.loads(text)
        older = export[key]
        before = len(older)
    else:
        older = [json.loads(line) for line in text.splitlines()]
        export = older
        before = len(older)
    older[0][mapped_id] = prefix + str(counted[counted_id])
    older.insert(0, counted)
    value = export if key else "\n".join(json.dumps(item) for item in older)
    result = _read(provider, value, tmp_path)
    assert (result.record_count, total(result.not_mapped)) == (before, 1)


def _places(value: Any, path: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    """The path of every value inside ``value``."""
    items = (
        value.items()
        if isinstance(value, dict)
        else enumerate(value)
        if isinstance(value, list)
        else ()
    )
    for key, child in items:
        yield (*path, key)
        yield from _places(child, (*path, key))


ODD_VALUES: tuple[Any, ...] = (None, [], ["x"], {}, {"a": 1}, 10**20, -1.5, True, "", "\u2028")


@pytest.mark.parametrize("form", ["older", "documented"])
@pytest.mark.parametrize("provider", sorted(INPUTS))
def test_an_odd_value_costs_one_record_and_not_the_read(
    provider: str, form: str, tmp_path: Path
) -> None:
    """Any value of another type in a record: a named error, or a read that goes on."""
    if form == "documented":
        export, key = _load(provider), INPUTS[provider][1]
    elif provider == "azure-cl":
        export, key = (
            json.loads((FIXTURES / "azure_cl/minimal-valid.json").read_text(encoding="utf-8")),
            "entries",
        )
    else:
        name, key, _, _ = OLDER[provider]
        text = (FIXTURES / name).read_text(encoding="utf-8")
        export = (
            json.loads(text) if key else {"r": [json.loads(line) for line in text.splitlines()]}
        )
    records = export[key or "r"]
    for place in list(_places(records[0])):
        for odd in ODD_VALUES:
            changed = copy.deepcopy(export)
            target = changed[key or "r"][0]
            for step in place[:-1]:
                target = target[step]
            target[place[-1]] = odd
            value = changed if key else "\n".join(json.dumps(r) for r in changed["r"])
            result = _read(provider, value, tmp_path, strict=False)
            assert result.record_count + total(result.not_mapped) == len(records), (place, odd)
            try:
                _read(provider, value, tmp_path)
            except ReaderError:
                pass


@pytest.mark.parametrize("provider", sorted(INPUTS))
def test_a_file_that_is_not_utf8_is_an_io_error(provider: str, tmp_path: Path) -> None:
    path = tmp_path / "input.json"
    path.write_bytes(b"\xff\xfe{}")
    with pytest.raises(ReaderIOError):
        get_reader(provider).read(path, key_id="k", strict=False)


@pytest.mark.parametrize("provider", ["openai", "langsmith"])
def test_a_broken_array_over_several_lines_is_a_schema_error(provider: str, tmp_path: Path) -> None:
    with pytest.raises(ReaderSchemaError):
        _read(provider, '[\n{"id": \n', tmp_path)


@pytest.mark.parametrize(
    "extra",
    [
        {"nodeId": "ab"},
        {"serviceEndorsements": []},
        {"cert": "PEM"},
        {"cert": None},
        {"state": "Ready"},
        {"receipt": {}},
        {"leaf": "aa"},
    ],
    ids=lambda extra: next(iter(extra)),
)
def test_azure_older_form_gives_the_same_bundle_with_other_fields(
    extra: dict[str, Any], tmp_path: Path
) -> None:
    export = json.loads((FIXTURES / "azure_cl" / "minimal-valid.json").read_text(encoding="utf-8"))
    before = _read("azure-cl", export, tmp_path)
    for entry in export["entries"]:
        entry["receipt"].update(extra)
    after = _read("azure-cl", export, tmp_path)
    assert after.bundle_payload == before.bundle_payload
    assert after.not_mapped == ()


def test_azure_receipt_with_a_leaf_hash_is_counted(tmp_path: Path) -> None:
    export = _load("azure-cl")
    receipt = export["entries"][0]["receipt"]["receipt"]
    del receipt["leafComponents"], receipt["cert"]
    receipt.update(leaf="00", root="01")
    export["entries"] = export["entries"][:1]
    result = _read("azure-cl", export, tmp_path)
    assert [(g.reason, g.count, g.missing) for g in result.not_mapped] == [
        ("fields_not_in_record", 1, ("receipt.leafComponents", "receipt.cert"))
    ]


@pytest.mark.parametrize("form", ["answer", "entry"])
def test_azure_one_entry_without_a_receipt_is_counted(form: str, tmp_path: Path) -> None:
    entry = {k: v for k, v in _load("azure-cl")["entries"][0].items() if k != "receipt"}
    value = {"state": "Ready", "entry": entry} if form == "answer" else entry
    result = _read("azure-cl", value, tmp_path)
    assert [(g.reason, g.count) for g in result.not_mapped] == [("no_receipt", 1)]


def test_azure_next_link_is_named(tmp_path: Path) -> None:
    result = _read("azure-cl", {**_load("azure-cl"), "nextLink": "/app/synthetic"}, tmp_path)
    assert any("nextLink" in warning for warning in result.warnings)


@pytest.mark.parametrize("form", ["page", "line", "document", "array"])
def test_anthropic_decision_about_something_else(form: str, tmp_path: Path) -> None:
    entry = {**_load("anthropic")["data"][0], "type": "admin_request_resolved"}
    entry["decision"] = "approved"
    value = {
        "page": {"data": [entry], "has_more": False},
        "line": json.dumps(entry),
        "document": json.dumps(entry, indent=1),
        "array": [entry],
    }[form]
    result = _read("anthropic", value, tmp_path)
    assert result.not_mapped == (
        NotMapped(reason="other_subject", count=1, kinds=(("admin_request_resolved", 1),)),
    )


def test_anthropic_refused_request_has_a_decision(tmp_path: Path) -> None:
    entry = {**_load("anthropic")["data"][0], "type": "inference_hooks_request_denied"}
    entry.pop("model", None)
    result = _read("anthropic", {"data": [entry]}, tmp_path)
    assert result.not_mapped[0].missing == ("model", "context.hash")


@pytest.mark.parametrize("form", ["array", "array-lines", "first-pretty"])
def test_anthropic_json_documents_of_decision_records(form: str, tmp_path: Path) -> None:
    path = FIXTURES / "anthropic" / "minimal-valid.jsonl"
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    value = {
        "array": json.dumps(records),
        "array-lines": json.dumps(records, indent=1),
        "first-pretty": json.dumps(records[0], indent=1),
    }[form]
    result = _read("anthropic", value, tmp_path)
    expected = get_reader("anthropic").read(path, key_id="k").bundle_payload["records"]
    assert result.bundle_payload["records"] == expected[: result.record_count]
    assert result.record_count == (1 if form == "first-pretty" else 2)


@pytest.mark.parametrize("provider", ["anthropic", "openai", "langsmith"])
def test_a_line_separator_inside_a_string_does_not_cut_a_record(
    provider: str, tmp_path: Path
) -> None:
    records = copy.deepcopy(_load(provider)[INPUTS[provider][1]])
    for record in records:
        record["note"] = "a\u2028b\u0085c"
    value = "\n".join(json.dumps(record, ensure_ascii=False) for record in records)
    assert total(_read(provider, value, tmp_path).not_mapped) == len(records)


# Separators that ``str.splitlines`` knows and a JSON Lines text does not.
SEPARATORS = ("\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")


@pytest.mark.parametrize("separator", SEPARATORS, ids=ascii)
@pytest.mark.parametrize(
    ("provider", "form"),
    [(p, f) for p in ("anthropic", "openai", "langsmith") for f in ("before", "after")]
    + [("anthropic", "between")],
)
def test_a_separator_next_to_a_record_does_no_harm(
    provider: str, separator: str, form: str, tmp_path: Path
) -> None:
    """A JSON text sequence (RFC 7464) has U+001E before each record."""
    name, key, _, _ = OLDER[provider]
    text = (FIXTURES / name).read_text(encoding="utf-8")
    lines = [json.dumps(r) for r in json.loads(text)[key]] if key else text.splitlines()
    expected = _read(provider, "\n".join(lines), tmp_path)
    value = {
        "before": "".join(f"{separator}{line}\n" for line in lines),
        "after": "".join(f"{line}{separator}\n" for line in lines),
        "between": separator.join(lines),
    }[form]
    result = _read(provider, value, tmp_path)
    assert result.bundle_payload == expected.bundle_payload
    assert result.not_mapped == expected.not_mapped


@pytest.mark.parametrize("provider", sorted(OLDER))
def test_an_input_with_windows_line_ends_gives_the_same_bundle(
    provider: str, tmp_path: Path
) -> None:
    name, key, _, _ = OLDER[provider]
    text = (FIXTURES / name).read_text(encoding="utf-8")
    forms = [text if not key else json.dumps(json.loads(text), indent=2)]
    if key and provider in ("openai", "langsmith"):
        forms.append("".join(f"{json.dumps(record)}\n" for record in json.loads(text)[key]))
    for form in forms:
        expected = _read(provider, form, tmp_path)
        result = _read(provider, form.replace("\n", "\r\n"), tmp_path)
        assert (tmp_path / "input.json").read_bytes().count(b"\r\n") == form.count("\n") > 1
        assert result.bundle_payload == expected.bundle_payload
        assert result.not_mapped == expected.not_mapped


def test_a_broken_line_with_a_separator_in_a_string_is_one_record(tmp_path: Path) -> None:
    good = (FIXTURES / "anthropic" / "minimal-valid.jsonl").read_text(encoding="utf-8")
    result = _read("anthropic", good + '{"note": "a\u2028b", \n', tmp_path, strict=False)
    assert (result.record_count, total(result.not_mapped)) == (2, 1)


@pytest.mark.parametrize("name", ["records", "data"])
def test_anthropic_records_inside_an_object_are_read(name: str, tmp_path: Path) -> None:
    one, two = (
        (FIXTURES / "anthropic" / "minimal-valid.jsonl").read_text(encoding="utf-8").splitlines()
    )
    value = f'{{"{name}":[\n{one}\n,\n{two}\n]}}\n'
    result = _read("anthropic", value, tmp_path, strict=False)
    assert result.record_count == 2
    if name == "data":
        assert result.not_mapped == ()
        assert _read("anthropic", value, tmp_path).record_count == 2


@pytest.mark.parametrize("stated", [None, ""])
@pytest.mark.parametrize("provider", ["anthropic", "azure-cl"])
def test_a_record_that_names_no_model_is_mapped_with_a_warning(
    provider: str, stated: str | None, tmp_path: Path
) -> None:
    if provider == "anthropic":
        text = (FIXTURES / "anthropic" / "minimal-valid.jsonl").read_text(encoding="utf-8")
        value: Any = json.dumps({**json.loads(text.splitlines()[0]), "model": stated})
    else:
        value = json.loads(
            (FIXTURES / "azure_cl" / "minimal-valid.json").read_text(encoding="utf-8")
        )
        value["entries"][0]["contents"]["record"]["model"] = stated
    result = _read(provider, value, tmp_path)
    assert result.bundle_payload["records"][0]["model"]["name"] == stated
    assert "not in the record: model" in result.warnings[0]


def test_langsmith_model_with_the_name_of_the_stand_in_is_not_named(tmp_path: Path) -> None:
    export = json.loads((FIXTURES / "langsmith" / "minimal-valid.json").read_text(encoding="utf-8"))
    for run in export["runs"]:
        run["model_name"] = f"langsmith-{run['run_type']}"
    assert _read("langsmith", export, tmp_path).warnings == ()


def test_langsmith_run_needs_no_start_time_and_a_stand_in_is_named(tmp_path: Path) -> None:
    page = _load("langsmith")
    del page["runs"][0]["start_time"]
    assert total(_read("langsmith", page, tmp_path).not_mapped) == len(page["runs"])
    export = json.loads((FIXTURES / "langsmith" / "minimal-valid.json").read_text(encoding="utf-8"))
    for name in ("model_name", "extra", "serialized"):
        export["runs"][0].pop(name, None)
    result = _read("langsmith", export, tmp_path)
    name = result.bundle_payload["records"][0]["model"]["name"]
    assert name == f"langsmith-{export['runs'][0]['run_type']}"
    assert repr(name) in result.warnings[0]


def test_azure_reads_the_documented_receipt() -> None:
    result = get_reader("azure-cl").read(DOCUMENTED / INPUTS["azure-cl"][0], key_id="k")
    source = _load("azure-cl")["entries"]
    records = result.bundle_payload["records"]
    assert [r["id"] for r in records] == ["azcl-synthetic-1", "azcl-synthetic-2"]
    for record, entry in zip(records, source, strict=False):
        proof = record["upstream_inclusion_proof"]
        assert proof == entry["receipt"]["receipt"]
        assert "nodeCerts" not in proof
        assert "tee_attestation" not in record
    assert {(g.reason, g.count) for g in result.not_mapped} == {
        ("fields_not_in_record", 1),
        ("no_receipt", 2),
    }


def test_azure_names_the_fields_the_written_record_lacks(tmp_path: Path) -> None:
    export = _load("azure-cl")
    written = json.loads(export["entries"][0]["contents"])
    del written["decision"], written["context_hash"]
    export["entries"] = [{**export["entries"][0], "contents": json.dumps(written)}]
    result = _read("azure-cl", export, tmp_path)
    assert result.record_count == 0
    assert result.not_mapped[0].missing == ("decision", "context_hash")


def test_azure_refuses_a_receipt_of_another_transaction(tmp_path: Path) -> None:
    export = _load("azure-cl")
    export["entries"][0]["receipt"]["transactionId"] = "9.999"
    with pytest.raises(ReaderSchemaError, match="9.999"):
        _read("azure-cl", export, tmp_path)


@pytest.mark.parametrize("cert", [None, "", 5])
def test_azure_receipt_needs_a_node_certificate(cert: Any, tmp_path: Path) -> None:
    export = _load("azure-cl")
    receipt = export["entries"][0]["receipt"]["receipt"]
    if cert is None:
        del receipt["cert"]
    else:
        receipt["cert"] = cert
    with pytest.raises(ReaderSchemaError, match="cert"):
        _read("azure-cl", export, tmp_path)


def test_openai_audit_log_names_what_it_does_not_hold() -> None:
    result = get_reader("openai").read(DOCUMENTED / INPUTS["openai"][0], key_id="k")
    assert result.not_mapped == (
        NotMapped(
            reason="fields_not_in_record",
            count=2,
            missing=("model", "decision", "context.hash"),
            kinds=(("api_key.created", 1), ("project.updated", 1)),
        ),
    )


def test_langsmith_feedback_is_not_read_as_a_decision() -> None:
    result = get_reader("langsmith").read(DOCUMENTED / INPUTS["langsmith"][0], key_id="k")
    assert {g.missing: dict(g.kinds) for g in result.not_mapped} == {
        ("decision", "context.hash"): {"llm": 1},
        ("model", "decision", "context.hash"): {"chain": 1, "tool": 1},
    }


@pytest.mark.parametrize(
    ("provider", "field", "value"),
    [
        ("openai", "effective_at", True),
        ("openai", "effective_at", "soon"),
        ("openai", "id", ""),
        ("langsmith", "start_time", "soon"),
        ("langsmith", "run_type", None),
    ],
)
def test_malformed_documented_record(provider: str, field: str, value: Any, tmp_path: Path) -> None:
    page = _load(provider)
    page[INPUTS[provider][1]][0][field] = value
    with pytest.raises(ReaderSchemaError, match=field):
        _read(provider, page, tmp_path)
    result = _read(provider, page, tmp_path, strict=False)
    assert ("malformed", 1) in {(g.reason, g.count) for g in result.not_mapped}


@pytest.mark.parametrize("provider", sorted(INPUTS))
def test_a_repeated_record_is_counted_as_a_duplicate(provider: str, tmp_path: Path) -> None:
    page = _load(provider)
    key = INPUTS[provider][1]
    page[key] = [page[key][0], copy.deepcopy(page[key][0])]
    result = _read(provider, page, tmp_path)
    assert result.record_count + total(result.not_mapped) == 2
    assert ("duplicate", 1) in {(g.reason, g.count) for g in result.not_mapped}


@pytest.mark.parametrize("provider", sorted(set(INPUTS) - {"azure-cl"}))
def test_cli_says_why_no_bundle_was_written(
    provider: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "bundle.json"
    source = str(DOCUMENTED / INPUTS[provider][0])
    code = _run(["read", provider, "--input", source, "--key-id", "k", "--out", str(out)])
    err = capsys.readouterr().err
    assert code == EXIT_FAIL
    assert not out.exists()
    assert "zero records" not in err
    assert "fields_not_in_record" in err
    assert "decision" in err


def test_cli_summary_and_run_metadata_carry_the_counts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = str(DOCUMENTED / INPUTS["azure-cl"][0])
    out = tmp_path / "bundle.json"
    argv = ["read", "azure-cl", "--input", source, "--key-id", "k", "--out", str(out)]
    assert _run(["--format", "json", *argv]) == EXIT_PASS
    summary = json.loads(capsys.readouterr().err.splitlines()[-1])
    assert summary["record_count"] == 2
    assert sum(group["count"] for group in summary["not_mapped"]) == 3

    assert _run(argv) == EXIT_PASS
    assert "2 records, 3 not mapped" in capsys.readouterr().err

    pytest.importorskip("cryptography")
    key = tmp_path / "key.hex"
    key.write_text("11" * 32, encoding="utf-8")
    bundle = tmp_path / "bundle"
    code = _run(
        ["run", "--provider", "azure-cl", "--input", source, "--key-id", "k"]
        + ["--private-key", str(key), "--out", str(bundle)]
    )
    assert code == EXIT_PASS
    metadata = json.loads((bundle / "metadata.json").read_text(encoding="utf-8"))
    assert metadata["not_mapped"] == summary["not_mapped"]


def test_upstream_names_are_escaped_in_text() -> None:
    counter = NotMappedCounter()
    counter.add("other_source", kind="\x1b[2Jcleared\n")
    for number in range(12):
        counter.add("other_source", kind=f"kind-{number:02d}")
    (group,) = counter.result()
    text = group.text()
    assert "\x1b" not in text
    assert "\n" not in text
    assert text.endswith("and 5 more")
    assert sum(group.to_dict()["kinds"].values()) == 13


@pytest.mark.parametrize("stated", [None, "None"])
def test_azure_warns_when_a_record_id_is_null(stated: str | None, tmp_path: Path) -> None:
    """A null id becomes the text "None" in the bundle; an id that is that text is stated."""
    export = json.loads((FIXTURES / "azure_cl" / "minimal-valid.json").read_text(encoding="utf-8"))
    export["entries"] = export["entries"][:1]
    export["entries"][0]["contents"]["record"]["record_id"] = stated
    result = _read("azure-cl", export, tmp_path)
    assert result.bundle_payload["records"][0]["id"] == "None"
    assert [w for w in result.warnings if "record_id" in w] == (
        []
        if stated
        else [
            "record[0]: not in the record: record_id; the bundle record states 'None' in its place"
        ]
    )
