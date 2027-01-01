#!/usr/bin/env python3
"""Refuse to ship files that say who built them.

Usage: python3 scripts/check_private.py <file or directory>...

Takes the home directory, checkout, user name, computer name and git e-mail of the machine it runs on
and looks for them as text, UTF-16, Base64 and as MD5, SHA or BLAKE2 digests. Nothing is stored and a
finding names only the kind, so the log of a failed build gives nothing away either.

It cannot recognise a path that a compiler mixed into a longer hash. That is why releases are built
only by the GitHub workflow, on a machine that belongs to nobody, and never on a private computer.
"""
import base64
import getpass
import hashlib
import os
import pathlib
import socket
import subprocess
import sys

DIGESTS = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "blake2b", "blake2s", "sha3_256")


def git_email():
    try:
        return subprocess.run(["git", "config", "user.email"], capture_output=True, text=True,
                              check=False).stdout.strip()
    except OSError:
        return ""


def facts():
    """(kind, value, also look for it as plain text)"""
    root = str(pathlib.Path(__file__).resolve().parent.parent)
    for kind, path in (("home directory", os.path.expanduser("~")), ("checkout", root),
                       ("cargo directory", os.environ.get("CARGO_HOME", ""))):
        if len(path) > 3:
            yield kind, path, True
    # A bare user name such as `user` or `runner` is an ordinary word: as text, only the paths count.
    yield "user name", getpass.getuser(), False
    yield "computer name", socket.gethostname(), len(socket.gethostname()) > 7
    yield "git e-mail", git_email(), True


def needles():
    found = {}
    for kind, value, plain in facts():
        if not value:
            continue
        spellings = {value, value.replace("\\", "/"), value.replace("\\", "\\\\")}
        is_path = "/" in value or "\\" in value
        if plain:
            for text in spellings:
                # The separator keeps `/home/me` from matching `/home/means`.
                ends = ("/", "\\") if is_path else ("",)
                for end in ends:
                    for encoding in ("utf-8", "utf-16-le"):
                        found[(text + end).encode(encoding)] = f"{kind} as text"
        for text in spellings | {value.lower(), value.upper()}:
            for end in ("", "/", "\\", "\n") if is_path else ("", "\n"):
                for encoding in ("utf-8", "utf-16-le"):
                    raw = (text + end).encode(encoding)
                    if len(raw) >= 9:
                        found[base64.b64encode(raw)[:len(raw) * 4 // 3]] = f"{kind} as Base64"
                    for name in DIGESTS:
                        digest = hashlib.new(name, raw)
                        for form in (digest.digest()[:16], digest.hexdigest()[:16].encode(),
                                     digest.hexdigest()[:16].upper().encode(),
                                     base64.b64encode(digest.digest())[:16]):
                            found[form] = f"{kind} as {name}"
    return found


def files(arguments):
    for argument in map(pathlib.Path, arguments):
        if argument.is_dir():
            yield from (path for path in argument.rglob("*") if path.is_file())
        else:
            yield argument


def main(arguments):
    if not arguments:
        sys.exit(__doc__)
    wanted, bad, count = needles(), False, 0
    for path in files(arguments):
        count += 1
        data = path.read_bytes()
        for kind in sorted({kind for needle, kind in wanted.items() if needle in data}):
            print(f"error: {path.name} contains the {kind}", file=sys.stderr)
            bad = True
    if not count:
        sys.exit("error: no files to check")
    if bad:
        sys.exit(1)
    print(f"{count} files checked: nothing names the machine or person that built them")


if __name__ == "__main__":
    main(sys.argv[1:])
