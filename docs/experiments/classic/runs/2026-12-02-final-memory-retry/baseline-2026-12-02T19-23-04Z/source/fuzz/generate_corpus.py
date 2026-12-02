#!/usr/bin/env python3
"""Generate deterministic product-parser seeds for isolated libFuzzer runs."""

import hashlib
from pathlib import Path
import sys


def main(directory):
    seeds = [
        b'', b'A,Keyboard,1000,5\n', b'not,a,product\n',
        b'lower,Name,0,0', b'   ,Name,1,1', b'SKU,Name,-1,1',
        b'SKU,Name,1,-1', b'SKU,Name,9223372036854775807,2147483647',
        b'SKU,Name,9223372036854775808,2147483648',
        b'X' * 95, b'X' * 96, b'A,Name,1,2\x00trailing',
        b'A,Name,1,2,extra', b'A,\"quoted,name\",1,2',
    ]
    destination = Path(directory)
    destination.mkdir(parents=True, exist_ok=True)
    for seed in seeds:
        (destination / hashlib.sha1(seed).hexdigest()).write_bytes(seed)
    print(f'Generated {len(seeds)} deterministic seeds')


if __name__ == '__main__':
    main(sys.argv[1])
