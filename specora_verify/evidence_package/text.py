"""Make text from a package safe to show in a terminal."""

from __future__ import annotations


def safe_text(value: str, limit: int = 300) -> str:
    """Printable ASCII as it is, every other character escaped, long text cut.

    Package text is the issuer's data, not ours. Control characters, terminal
    escape sequences and text-direction overrides are shown as ``\\uXXXX`` so
    they cannot change how the rest of the output looks. Letters outside
    ASCII are escaped too, as the package itself stores them: a look-alike
    letter then stands out, and the report prints on any console encoding.
    """
    out: list[str] = []
    for char in value[:limit]:
        cp = ord(char)
        if 0x20 <= cp <= 0x7E:
            out.append(char)
        else:
            out.append(f"\\u{cp:04x}" if cp <= 0xFFFF else f"\\U{cp:08x}")
    if len(value) > limit:
        out.append(f"... ({len(value) - limit} more characters)")
    return "".join(out)


def quoted(value: object, limit: int = 120) -> str:
    """``"text"`` for strings, the JSON word for simple values, a type name otherwise."""
    if isinstance(value, str):
        return '"' + safe_text(value, limit) + '"'
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    return f"a {type(value).__name__}"
