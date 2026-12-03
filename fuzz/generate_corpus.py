#!/usr/bin/env python3
"""Generate selector and value seeds for the structured product import fuzzer."""

import argparse
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    args = parser.parse_args()
    args.corpus.mkdir(parents=True, exist_ok=True)

    seeds = {
        "complete-zero": bytes((1, 0, 0, 0)),
        "complete-stock": bytes((3, 0, 100, 5)),
        "complete-maximum": bytes((255, 255, 255, 255)),
        "missing-stock": bytes((2, 0, 100, 5)),
    }
    for name, data in seeds.items():
        (args.corpus / name).write_bytes(data)


if __name__ == "__main__":
    main()
