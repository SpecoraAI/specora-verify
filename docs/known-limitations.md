# Known limitations

You run `specora-verify` in a script, a CI job or a terminal, and you act on
its exit code. This page lists the cases where it behaves in a way you might
not expect. None of them can turn a failed check into a pass: in each case
the verdict and exit code still come from the checks, or the run ends by a
signal and reports no verdict at all. The signal, output and platform cases
were first listed for 2.0.0 and still apply in 2.2.0; we plan to address them
in later 2.x releases. The regulatory export and evidence package cases
describe what those checks cover by design.

## Signals

**Two identical signals sent within about a millisecond count as one.** The
operating system merges a signal with an identical one that has not been
delivered yet. The run then behaves as after one signal: it stops with the
`INTERRUPTED` result, or, once the result is decided, finishes writing it.
Send the signal again to end the run at once. Two different signals (for
example SIGTERM and then SIGINT) are never merged.

**A second signal waits for a short protected step.** A few steps are never
cut in half: one file operation during an extraction, and the removal of
everything an interrupted extraction created. A signal that lands during such
a step ends the run as soon as the step finishes. On a very slow or stalled
file system that can take a while; SIGKILL ends the run at once but can leave
the target folder behind, still private (mode 0700).

**A signal at almost the same moment as a failed extraction can leave the
folder behind.** If an extraction fails for another reason (for example a
full disk) and a signal arrives within microseconds, before the run has
started removing what it created, the run can stop without removing it. The
target folder stays behind, private (mode 0700) and incomplete, as after
SIGKILL. The run still reports no verdict and exits 3.

**Right after the result is written, a second signal may be ignored.**
Once the whole result has been written, the run exits, and within a fraction
of a millisecond it starts to ignore the three signals. A second signal sent
in that time either still ends the run by that signal or is ignored, in which
case the run exits with the result's own exit code. Either way the result is
complete.

**Which of two signals sent at almost the same moment counts as the first is
not defined.** Both are counted, but when two different signals are sent
microseconds apart, the run may take either one as the first. The run always
ends by one of the signals sent.

**Rarely, a second signal arrives while `INTERRUPTED` is being written.** If
the second of two signals sent microseconds apart is handled only while the
run writes its `INTERRUPTED` result, the run prints that result and then ends
by the second signal. No verdict is reported either way.

**Signals in the first milliseconds are Python's, not ours.** While the
Python interpreter starts, before any code of this package runs, SIGTERM and
SIGHUP end the process with no output. SIGINT does the same in the first
moments; a little later it prints a Python traceback ending in
`KeyboardInterrupt` and exits with status 1, or ends the process by the
signal. In both cases there is no verdict, so a script should treat the run as
failed.

## Output

**Output that cannot be written is dropped without a message.** If stdout is
a closed pipe, a closed terminal or a full disk, the rest of the output is
discarded and the run exits with the result's own exit code. Nothing is
printed about the lost output. When you redirect output to a file, check the
exit code and, under `--format json`, that the file holds one whole JSON
document before you use it.

**`python -u` does not make the output unbuffered.** Run through the
`specora-verify` command or `python -m specora_verify`, the tool writes stdout
and stderr in blocks of up to 8 KiB even when Python is started with `-u`.
The result and exit code are the same; only the timing of partial output
differs.

## Platforms and library use

**Windows is not covered by the signal and output tests.** Those tests run on
POSIX systems only. On a Windows console, text with non-ASCII characters (for
example in the preview-reader warning) may display incorrectly.

**On Windows, only Ctrl-C is handled.** Windows has no SIGHUP, and what
other programs use to stop a process there (`taskkill /F`, or `os.kill` with
SIGTERM) ends it at once without running any handler. Ctrl-C (SIGINT)
follows the rules above, except that Windows cannot end a process by a
signal: a second Ctrl-C ends the run with exit code 130 (128 plus the signal
number 2). Ctrl-Break and closing the console window end the run at once with
no result, as SIGKILL does elsewhere.

**`--extract-to` is not available on Windows.** Windows cannot open folders
by descriptor, which the extraction needs to write only inside the folder it
created. There `--extract-to` is a usage error (exit 3), reported before any
work, and nothing is created; in a program, `verify_bundle` reports the
same reason in `extraction_error` and `extract_scanned` raises
`ExtractionError`. Use macOS or Linux to extract a verified bundle.

**Calling `cli.main` from your own program is not the command line.** Your
program's own `sys.stdout` and `sys.stderr` are used as they are, so a closed
stdout raises `BrokenPipeError` when your program next flushes it. The signal
rule still applies while `main` runs: a second signal ends your whole process
by that signal. See [the API reference](api.md) for the supported library
interface.

**A signal as an extraction starts can leave library settings changed.** For
a program that calls the extraction itself: a signal that arrives in the few
steps between the start of an extraction and the point where it begins to
track what it creates can leave the process umask at 077 and a directory
descriptor open. The command line exits right after, so it is not affected.

## Regulatory export checks

These apply to `regulatory-export verify`, added in 2.1.0. Each one is a
limit on what a `VERIFIED` result tells you, not a way for an edited export
to pass.

**`VERIFIED` is not a finding that any control is met.** The export records,
for each mapped control, which evidence fields occur in the team's decision
records. The check proves this record is the one the key holder signed.
Whether a control works as intended is for you to judge from the records.

**Fields outside the seal are not checked.** `created_at`, `created_by`,
`storage_path`, `anchor_id`, `anchor_method` and any other top-level field
outside the seal may be changed or added without changing the verdict. The
only exceptions are `compliance_score`, `controls_satisfied`,
`controls_partial` and `controls_gaps`, which fail the export whenever they
appear.

**The source evidence bundles are not checked.** Only their ids are sealed.
Verify each bundle on its own with `bundle verify`.

**The shape of `control_mapping` is not checked.** It is sealed as one
object, so any change to it fails the export, but the command does not check
that it has the documented fields.

**With `--public-key-file`, the key's status is unknown.** A key file carries
no status, so a key that Specora has since retired or revoked still verifies.
Use `--public-keys-json` with a current copy of the public-keys response to
have the status and the `not_before` and `not_after` bounds applied. Those
bounds are checked only when the document gives them.

**The key status comes from a document that is not signed.** The
public-keys response says which key is active, retired or revoked, and
whoever can change your copy of it can mark a revoked key active.
`--expect-fingerprint` ties the signature to the key you expect; it does not
vouch for the status the document gives. Fetch the document yourself, close
to the time you run the check.

## Evidence package checks

These apply to `package verify`, added in 2.2.0. The report itself prints
the first four whenever a package passes.

**A pass does not show that every request was captured.** The package is
Specora's own statement about the requests its proxy recorded. It is not
reconciled against the provider's logs. A request that left no record, or
that never went through the proxy, cannot be seen from the package.

**Attempt numbers missing from a package cannot be checked.** Specora
numbers attempts across the whole organization, and a package lists only one
agent's. The check confirms that the numbers in the package increase, stay
inside the stated window, and add up with the stated count of the others.
That the others belong to other agents or providers is Specora's statement.

**Ledger entries are checked one at a time.** Each copied entry must be
consistent with its own hashes. The entries before it are not in the
package, so the links between entries cannot be followed. Sealed payloads
are not in the package either, so their hashes cannot be recomputed.

**The package cannot say that it has been replaced.** A correction names
the package it replaces. The replaced package still passes. Ask Specora
whether a newer one exists.

**The key's status is unknown.** A key file carries no status, so a key
Specora has since retired or revoked still verifies.
`--revocation-list` does not apply to this command. Ask Specora for the
current key when you ask for its fingerprint.

**Only format version 1 is checked.** A package in any other version is
`FAILED` with `unsupported_version`. That alone does not mean anyone changed
it.

**Some unusual ZIP files are refused.** The command uses the same strict ZIP
reader as `bundle verify`. A package that was unpacked and zipped again by
another program may be refused as an archive (`archive_refused`) although its
files are unchanged. Use the original file.

**Text from the package is shown in ASCII.** Letters outside ASCII and
control characters appear as `\u` escapes, so that text in a package cannot
imitate the report or a different name. JSON output holds the same values,
escaped by the usual JSON rules.
