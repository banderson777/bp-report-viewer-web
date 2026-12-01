"""Regression tests for trust, archive damage and incremental pagination."""
import base64
import gzip
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from viewer import ArchiveIndex, report_rows

# Signed by Rust's full-scope report test using a dedicated test key.
WIRE = base64.b64decode(
    'n4kHAgGCAoIYMgCCAoIYHgCCAoIYHgCCGQEtCRnqYEKY04ULAgAAWFeBAQEB'
    'ggKCGB4AgoIBB4IDB4GBggFYQFQH5CwsipfGgZg4fHY4SmvK2DL+Q34KdzfYo6aGgz0Y'
    'qDm5jC39iuvpdekS0u+ZgiO2QyHgfZLj5Y6PsW06/0KGAQEAAVgZggGEhIH0gfSB9IL1'
    'GQEsAYICggoBghgqB0J/cP8=')


class ViewerTests(unittest.TestCase):
    def test_reporter_binding(self):
        """Only the pinned key for the primary source can authenticate an event."""
        self.assertEqual(next(report_rows(WIRE))['verification'], 'Unverified')
        keys = {'ipn:30.0': bytes([11]) * 64}
        self.assertEqual(next(report_rows(WIRE, keys))['verification'], 'Verified')
        with self.assertRaises(ValueError):
            list(report_rows(WIRE, {'ipn:30.0': bytes(64)}))

    def test_invalid_assertion_timestamp(self):
        """Reject a timestamp attached to an unasserted event in an imported archive."""
        old = bytes.fromhex('82f519012c')
        self.assertEqual(WIRE.count(old), 1)
        invalid = WIRE.replace(old, bytes.fromhex('82f419012c'))
        with self.assertRaisesRegex(ValueError, 'Invalid status assertion'):
            list(report_rows(invalid))

    def test_incremental_changes_and_damage(self):
        """Page cached events and isolate a damaged deflate stream across refreshes."""
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            path = directory / 'good.bsr.cbor.gz'
            path.write_bytes(gzip.compress(WIRE))
            damaged = gzip.compress(WIRE)
            (directory / 'bad.bsr.cbor.gz').write_bytes(damaged[:10] + b'\xff' * 8 + damaged[18:])
            index = ArchiveIndex(directory, {})
            self.addCleanup(index.db.close)
            snapshot = index.page({})
            self.assertEqual((snapshot['total'], snapshot['error_count']), (1, 1))
            with patch('viewer.gzip.open', side_effect=AssertionError('unchanged file re-opened')):
                self.assertEqual(index.page({'offset': ['1']})['rows'], [])
                self.assertEqual(index.page({'verification': ['Verified']})['total'], 0)
            path.unlink()
            self.assertEqual(index.page({})['total'], 0)
