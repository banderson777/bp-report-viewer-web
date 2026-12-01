"""Measure first indexing, unchanged refresh and cached queries on valid BSRs."""
import argparse
import gzip
import json
import statistics
import struct
import tempfile
import time
from contextlib import closing
from pathlib import Path

from viewer import ArchiveIndex


def crc16(block):
    """Append a BPv7 CRC-16 field calculated with its checksum bytes zeroed."""
    value = 65535
    for byte in block + b'\x42\0\0':
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ (0x8408 if value & 1 else 0)
    return block + b'\x42' + struct.pack('>H', value ^ 65535)


def report(sequence):
    """Encode one distinct checksummed deletion report with a timestamped subject."""
    stamp = b'\x1a' + struct.pack('>I', 1000000 + sequence)
    primary = bytes.fromhex('8907020182028218320082028218280082028218280082') + stamp + bytes.fromhex('011a000927c0')
    body = bytes.fromhex('8201848481f481f481f482f5') + stamp + bytes.fromhex('018202820a0182') + stamp + b'\x01'
    payload = bytes.fromhex('860101000158') + bytes([len(body)]) + body
    return b'\x9f' + crc16(primary) + crc16(payload) + b'\xff'


def measure(count, repeats):
    """Time the production query path and verify it indexed every generated event."""
    with tempfile.TemporaryDirectory() as scratch:
        directory = Path(scratch)
        for number in range(count):
            (directory / f'{number}.bsr.cbor.gz').write_bytes(gzip.compress(report(number)))
        index = ArchiveIndex(directory, {})
        with closing(index.db):
            result = {'reports': count}
            for label, refresh, runs in [('first_index', '1', 1), ('unchanged', '1', repeats),
                                         ('cached', '0', repeats)]:
                samples = []
                for _ in range(runs):
                    start = time.perf_counter()
                    page = index.page({'refresh': [refresh]})
                    samples.append(1000 * (time.perf_counter() - start))
                    if (page['total'], page['reports'], page['error_count']) != (count, count, 0):
                        raise RuntimeError('index lost or rejected a generated report')
                result[label + '_ms'] = round(statistics.median(samples), 2)
            return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reports', type=int, nargs='+', default=[1000, 10000])
    parser.add_argument('--repeats', type=int, default=7)
    args = parser.parse_args()
    if min(args.reports) < 1 or args.repeats < 1:
        parser.error('counts must be positive')
    for count in args.reports:
        print(json.dumps(measure(count, args.repeats)), flush=True)
