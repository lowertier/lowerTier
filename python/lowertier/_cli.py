"""Console entry points. The native programs own the terminal."""

import os
import subprocess
import sys

from . import binary_path


def _run(name):
    exe = str(binary_path(name))
    args = [exe, *sys.argv[1:]]
    if os.name != "nt":
        os.execv(exe, args)
    # Windows delivers Ctrl+C to both processes in the same console group.
    # Let the child finish its own shutdown and report its actual status.
    with subprocess.Popen(args) as child:
        while True:
            try:
                return child.wait()
            except KeyboardInterrupt:
                continue


def main():
    return _run("lowertier")


def tracker():
    return _run("lowertier-tracker")
