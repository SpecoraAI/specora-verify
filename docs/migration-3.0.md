# Upgrading from 2.x to 3.0

If you run `read` or `run` in a script, or call the readers from Python, this
page tells you which results can differ after the upgrade. If you only verify
bundles, manifests, anchors or evidence packages, you have nothing to change:
those commands give the same verdicts and exit codes as in 2.3.0. One sentence
in the text report of `package verify` has new words, the one about requests
listed as `abandoned`.

The wire specification, the schemas, the canonical form and the signature
checks are the same. The full list of changes is in
[`CHANGELOG.md`](../CHANGELOG.md) under 3.0.0.

## Exit codes of `read` and `run`

The readers now know the record forms that the providers document. The meaning
of each exit code is the same, but some inputs get another one. These are the
cases you are most likely to meet. The table is for a call without `--non-strict`
and without `--allow-empty`:

| Input | 2.3.0 | 3.0.0 |
|---|---|---|
| A page of the Anthropic Activity Feed, a page of the OpenAI organization audit log, LangSmith runs, or Azure ledger entries without a receipt, when no record states what a bundle record needs | Exit 3, `READER_SCHEMA_ERROR` | Exit 2, `EMPTY_INPUT`, with the number of records, the reasons and, where fields are missing, their names |
| A file for `openai`, `anthropic`, `langsmith` or `azure-cl` that holds such records and also records that can be mapped | Exit 3 | Exit 0, with a bundle of the records that can be mapped and a count of the others |
| Azure ledger entries with the receipt of the service, when the entry holds a decision record | Exit 3 | Exit 0, with a bundle |
| CloudTrail events with `eventVersion` 1.10 or 1.11 | Exit 3 | Read like 1.09 |

No bundle is written on exit 2 or 3, as before. If your script treats exit 3 as
"the file is broken" and exit 2 as "there is no evidence in it", such a page now
takes the second path. The message on stderr says which records were counted and
why.

With these options the result is another one:

- **`--allow-empty`.** An input of the first row now gives exit 0 and a bundle
  with no records, which `run` also signs. 2.3.0 gave exit 3 and wrote nothing.
  If your script always passes this option, check the number of records.
- **`--non-strict`.** 2.3.0 gave exit 2 for the first row, as 3.0.0 does. Where
  3.0.0 reads records that 2.3.0 left out, exit 2 can become exit 0.

## Bundles made with `--non-strict`

With `--non-strict`, a record that the reader cannot read is left out. 3.0.0
reads records that 2.3.0 left out, for example CloudTrail events with
`eventVersion` 1.10. The bundle then holds more records, and its hash is
another one. If you compare the hash of a new bundle with one you made earlier
from the same file, first compare the number of records.

Without `--non-strict`, a file that gave a bundle in 2.3.0 gives the same
bundle, byte for byte.

## Output of `read` and `run`

- Every reader is marked `[preview]`. `read` prints a warning about it on
  stderr, and `run` does not. The readers have been tested with synthetic
  records, not with an export taken from a provider.
- The summary line also says how many records were not mapped, for example
  `read anthropic: 2 records, 0 not mapped, schema 1.0, 0 warnings`.
- With JSON output, the summary has one more key, `not_mapped`. The
  `metadata.json` that `run` writes has it too. A program that refuses unknown
  keys has to accept it. [What a reader does not
  map](readers/README.md#what-a-reader-does-not-map) explains the list.
- `cloudtrail` lists the events it leaves out under `warnings` in strict mode
  too. The list can hold entries for a file that gave none in 2.3.0. Other
  readers can warn too, for example when a page says that more records follow.

## If you call the readers from Python

`read()` no longer raises `ReaderSchemaError` for the inputs in the first two
rows of the table. It returns a result. Check `record_count`, which can be 0,
and `not_mapped`, which lists the records that are not in the bundle.

## Checking a downloaded release file

`python -m specora_verify.release` now needs `--artifact FILE` and checks that
file against its published Sigstore bundle:

- The JSON output has `artifact`, `sha256` and `bundle_source`. It no longer has
  `checksum_valid` and `signature_valid`.
- Exit code 2 means that the check could not run, for example without a network
  connection or without the `sigstore` package. It prints the reason on stderr
  and no JSON.
- A file that does not exist gives exit 3.
- The functions `fetch_release_checksums`, `verify_file_checksum` and
  `verify_current_installation` are removed.
- The `sigstore` and `all` extras need `sigstore` 4.0 or newer.

[The installation guide](installation.md#check-a-downloaded-release-file) shows
the command.

## Version numbers after 3.0

A change to an exit code or to the output of a command is still a major
version. From 3.1.0 on there is one exception: a minor version may accept an
input that an earlier release refused as a whole only because it did not know
the input's format version. The exact rule is in [the API
reference](api.md#versioning).
