"""Command-line entry point: signal handling first, then the rest of the tool.

The ``specora-verify`` script and ``python -m specora_verify`` start here, so
SIGTERM and SIGHUP are handled from the first moment Python runs this
package's code instead of only once the command-line module has loaded. A
signal that arrives while it loads, or while the command line is parsed,
still ends the run with one result: under ``--format json`` one document
with verdict ERROR and code INTERRUPTED, in text ``Verdict: ERROR``, exit 3.

Before this module runs, the interpreter itself starts (a few to a few dozen
milliseconds). No code of this package runs then. SIGTERM and SIGHUP end the
process at once with no output (status killed by the signal). SIGINT does
too in the first moments; a little later Python's own handler is already
installed, and SIGINT then prints a Python traceback ending in
``KeyboardInterrupt`` and exits with status 1, or ends the process by the
signal.
"""

from __future__ import annotations

import sys

from specora_verify import _signals

INTERRUPTED_MESSAGE = "Interrupted before a verdict was reached; nothing was verified."


def asks_for_json(words: list[str]) -> bool:
    """True when the command line asks for --format json, in any spelling.

    Abbreviated options are refused, but the refusal itself is then printed
    as JSON when the abbreviation was of --format.
    """

    def is_format(word: str) -> bool:
        return len(word) > 3 and "--format".startswith(word)

    for i, word in enumerate(words):
        name, eq, value = word.partition("=")
        if eq and is_format(name) and value == "json":
            return True
        if not eq and is_format(word) and i + 1 < len(words) and words[i + 1] == "json":
            return True
    return False


def _interrupted_while_loading(words: list[str]) -> None:
    _signals.hold()
    if asks_for_json(words):
        import json

        document = {
            "valid": False,
            "verdict": "ERROR",
            "limitations": [],
            "exit_code": 3,
            "error": {"status": "error", "code": "INTERRUPTED", "message": INTERRUPTED_MESSAGE},
        }
        print(json.dumps(document, indent=2))
    else:
        print(f"Error [INTERRUPTED]: {INTERRUPTED_MESSAGE}", file=sys.stderr)
        print("Verdict: ERROR")
    sys.stdout.flush()
    _signals.release()
    sys.exit(3)


def run() -> None:
    """Install the signal handling, load the command line and run it."""
    try:
        _run()
    except SystemExit as done:
        # Everything is written; a signal from now on must not replace the
        # exit code (see _signals.finish).
        _signals.finish(done.code)
        raise


def _run() -> None:
    try:
        _signals.install(ends_process=True)
        _signals.install_output()
        from specora_verify.cli import main
    except KeyboardInterrupt:
        _interrupted_while_loading(sys.argv[1:])
    try:
        main()
    except KeyboardInterrupt:
        # Raised only while the command line is parsed: from the first
        # printed text on (a usage error or a result) signals are held,
        # never raised, so this never prints a second result. cli.main has
        # already run release(); in this mode that keeps holding until
        # finish(), so a second signal still ends the run while this result
        # is written.
        _interrupted_while_loading(sys.argv[1:])
