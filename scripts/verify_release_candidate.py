"""Read the verified whole-wheel identity from the qualified Auth job."""
import argparse
import re
import sys


def qualified_wheel(lines, version):
    versions = set()
    for line in lines:
        parts = line.split()
        if len(parts) < 2 or parts[1] != "qualified-auth-wheel":
            continue
        if len(parts) != 4 or not re.fullmatch(r"[a-f0-9]{64}", parts[3]):
            raise ValueError("Invalid qualified Auth wheel record")
        versions.add((parts[2], parts[3]))
    if len(versions) != 1:
        raise ValueError("Expected one qualified Auth wheel")
    actual, digest = versions.pop()
    if actual != version:
        raise ValueError("Qualified Auth wheel differs from the tagged package version")
    return digest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    args = parser.parse_args()
    print(qualified_wheel(sys.stdin, args.version))
