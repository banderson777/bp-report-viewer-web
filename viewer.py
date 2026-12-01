"""Serve an operator-selected BP report archive on localhost."""

import argparse
import os
import gzip
import hashlib
import json
import hmac
import sqlite3
import threading
import zlib
from urllib.parse import parse_qs, urlsplit
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MAX_WIRE = 17_000
EVENTS = ('Reception', 'Forwarding', 'Delivery', 'Deletion', 'Custody accepted', 'Custody rejected')


class Cbor:
    """Read bounded BPv7 CBOR arrays, maps, integers, strings, and booleans."""

    def __init__(self, wire):
        self.wire = memoryview(wire)
        self.pos = 0

    def take(self, length):
        """Consume bytes or reject truncated input."""
        end = self.pos + length
        if end > len(self.wire):
            raise ValueError('Truncated CBOR')
        value = self.wire[self.pos:end]
        self.pos = end
        return value

    def value(self, depth=0):
        """Decode one item. Only the outer bundle can be indefinite."""
        if depth > 16:
            raise ValueError('CBOR nesting exceeds limit')
        head = self.take(1)[0]
        if head in (0xf4, 0xf5):
            return head == 0xf5
        major, length = head >> 5, head & 31
        if length == 31 and major == 4 and depth == 0:
            items = []
            while self.wire[self.pos:self.pos + 1] != b'\xff':
                items.append(self.value(1))
            self.take(1)
            return items
        if 24 <= length <= 27:
            length = int.from_bytes(self.take(1 << (length - 24)), 'big')
        elif length > 23:
            raise ValueError('Unsupported CBOR item')
        if major == 0:
            return length
        if major == 1:
            return -1 - length
        if major == 2:
            return bytes(self.take(length))
        if major == 3:
            return bytes(self.take(length)).decode()
        if major in (4, 5) and length <= len(self.wire) - self.pos:
            if major == 4:
                return [self.value(depth + 1) for _ in range(length)]
            items = {}
            for _ in range(length):
                key = self.value(depth + 1)
                if type(key) is not int or key in items:
                    raise ValueError('Invalid or duplicate CBOR map key')
                items[key] = self.value(depth + 1)
            return items
        raise ValueError('Unsupported CBOR item')

    def finish(self):
        """Read exactly one complete CBOR value."""
        item = self.value()
        if self.pos != len(self.wire):
            raise ValueError('Trailing CBOR data')
        return item


def eid(value):
    """Render a BPv7 IPN or DTN endpoint identifier."""
    scheme, parts = value
    if scheme == 1:
        return 'dtn:none' if parts == 0 else f'dtn:{parts}'
    if scheme == 2 and isinstance(parts, list) and len(parts) in (2, 3):
        return 'ipn:' + '.'.join(str(uint(part)) for part in parts)
    raise ValueError('Unsupported endpoint identifier')


def uint(value):
    """Require a nonnegative CBOR integer."""
    if type(value) is not int or value < 0:
        raise ValueError('Expected an unsigned integer')
    return value


def dtn_time(value):
    """Format known DTN milliseconds as UTC, preserving out-of-range values."""
    millis = uint(value)
    if millis == 0:
        return None
    try:
        return datetime.fromtimestamp(946684800 + millis / 1000, timezone.utc).isoformat(timespec='milliseconds')
    except (OverflowError, OSError, ValueError):
        return f'DTN {millis} ms'


def reporter_status(wire, blocks, keys):
    """Independently verify a lab full-scope payload BIB against a pinned reporter key."""
    bibs = [block for block in blocks[1:] if block[0] == 11]
    if not bibs:
        return 'Unverified'
    primary = blocks[0]
    identity = eid(primary[4])
    key = keys.get(identity)
    if key is None:
        return 'Unverified'
    if (len(blocks) != 3 or bibs != [blocks[1]] or blocks[1][:4] != [11, 2, 0, 0]
            or len(blocks[1]) != 5 or blocks[2][:3] != [1, 1, 0]):
        raise ValueError('Unsupported report integrity layout')
    asb = Cbor(blocks[1][4])
    if ([asb.value() for _ in range(4)] != [[1], 1, 1, primary[4]]
            or asb.value() != [[1, 7], [3, 7]]):
        raise ValueError('Report BIB source, parameters or target mismatch')
    result = asb.value()
    if (asb.pos != len(asb.wire) or len(result) != 1 or len(result[0]) != 1
            or len(result[0][0]) != 2 or result[0][0][0] != 1):
        raise ValueError('Invalid report BIB result')
    raw = Cbor(wire)
    if raw.take(1) != b'\x9f':
        raise ValueError('Unsupported signed bundle framing')
    raw.value()
    payload = blocks[2][4]
    n = len(payload)
    header = (bytes([64+n]) if n < 24 else bytes([0x58,n]) if n < 256
              else b'\x59' + n.to_bytes(2, 'big'))
    ippt = b'\x07' + wire[1:raw.pos] + bytes([1,1,0,11,2,0]) + header + payload
    if not hmac.compare_digest(hmac.digest(key, ippt, 'sha512'), result[0][0][1]):
        raise ValueError('Reporter authentication failed')
    return 'Verified'


def load_keys(directory):
    """Load the operator-pinned raw 64-byte HMAC keys for this viewer session."""
    keys = {}
    if directory is not None:
        for path in directory.iterdir():
            if path.suffix == '.key':
                node, service = map(int, path.stem.split('-'))
                key = path.read_bytes()
                if len(key) != 64:
                    raise ValueError(f'Invalid report key size in {path.name}')
                keys[f'ipn:{node}.{service}'] = key
    return keys


def report_rows(wire, keys=None):
    """Extract status assertions or compact sequence ranges from one report bundle."""
    blocks = Cbor(wire).finish()
    primary = blocks[0]
    if primary[0] != 7 or not uint(primary[1]) & 2:
        raise ValueError('Expected a BPv7 administrative bundle')
    payloads = [block[4] for block in blocks[1:] if block[0] == 1]
    if len(payloads) != 1 or not isinstance(payloads[0], bytes):
        raise ValueError('Expected a single payload block')
    kind, body = Cbor(payloads[0]).finish()
    common = {'verification': reporter_status(wire, blocks, keys or {}), 'reporter': eid(primary[4]), 'destination': eid(primary[3]),
              'report_time': dtn_time(primary[6][0])}
    if kind == 1:
        assertions, reason, subject, stamp, *fragment = body
        if not isinstance(assertions, list) or len(assertions) < 4 or len(fragment) not in (0, 2):
            raise ValueError('Invalid status report structure')
        reason = uint(reason)
        source = eid(subject)
        created, sequence = map(uint, stamp)
        bundle_id = f'{source} / {created}:{sequence}'
        if fragment:
            bundle_id += ' / ' + ':'.join(str(uint(n)) for n in fragment)
        for index, assertion in enumerate(assertions):
            if (not isinstance(assertion, list) or len(assertion) not in (1, 2)
                    or type(assertion[0]) is not bool or (len(assertion) == 2 and not assertion[0])):
                raise ValueError('Invalid status assertion')
            event_time = dtn_time(assertion[1]) if len(assertion) == 2 else None
            if index < 4 and assertion[0]:
                yield dict(common, format='BSR', event=EVENTS[index], subject=bundle_id,
                           event_time=event_time, detail=f'Reason {reason}')
    elif kind == 14:
        for code, collection in body.items():
            if uint(code) >= len(EVENTS):
                continue
            if not isinstance(collection, list):
                raise ValueError('Invalid CRS event collection')
            for sequence in collection:
                if not isinstance(sequence, list):
                    raise ValueError('Invalid CRS sequence')
                reference, first, span, *source = sequence
                if len(source) > 1:
                    raise ValueError('Invalid sequence context')
                owner = eid(source[0]) if source else common['destination']
                if type(reference) is int and reference == 0:
                    raise ValueError('Expected a positive sequence ID')
                identity = f'BSID {uint(reference)}' if type(reference) is int else eid(reference)
                runs = span if isinstance(span, list) else [span]
                if len(runs) % 2 != 1 or any(uint(size) == 0 for size in runs):
                    raise ValueError('Invalid sequence range')
                current = uint(first)
                included = []
                for index, size in enumerate(runs):
                    last = current + size - 1
                    if last > 2**64 - 1:
                        raise ValueError('Sequence range overflow')
                    if index % 2 == 0:
                        included.append(str(current) if current == last else f'{current}–{last}')
                    current = last + 1
                yield dict(common, format='CRS', event=EVENTS[code], subject=f'{owner} / {identity}',
                           event_time=None, detail='BSN ' + ', '.join(included))
    elif kind == 3:
        yield dict(common, format='Legacy CRS', event='Legacy report', subject='—',
                   event_time=None, detail='Type 3 body retained in the archive')
    else:
        raise ValueError('Unsupported report type')


class ArchiveIndex:
    """Index changed archive files once and page matching events using SQLite."""

    def __init__(self, directory, keys):
        self.directory = directory
        self.keys = keys
        self.lock = threading.Lock()
        # A private temporary database bounds resident memory and is removed on close.
        self.db = sqlite3.connect('', check_same_thread=False)
        self.db.executescript("""
            CREATE TABLE files(name TEXT PRIMARY KEY, signature TEXT, digest TEXT, error TEXT);
            CREATE INDEX by_digest ON files(digest);
            CREATE TABLE events(digest TEXT, stamp TEXT, body TEXT);
            CREATE INDEX by_time ON events(stamp DESC);
            CREATE INDEX event_digest ON events(digest);
        """)

    def refresh(self):
        """Process new or replaced files and prune entries removed from the archive."""
        previous = dict(self.db.execute('SELECT name,signature FROM files'))
        with os.scandir(self.directory) as entries:
            for entry in entries:
                if not entry.name.endswith(('.bsr.cbor.gz', '.crs.cbor')) or not entry.is_file(follow_symlinks=False):
                    continue
                try:
                    stat = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                sig = f'{stat.st_ino}-{stat.st_size}-{stat.st_ctime_ns}'
                if previous.pop(entry.name, None) == sig:
                    continue
                path = Path(entry.path)
                digest, error = None, None
                try:
                    opener = gzip.open if path.suffix == '.gz' else open
                    with opener(path, 'rb') as stream:
                        wire = stream.read(MAX_WIRE + 1)
                    if len(wire) > MAX_WIRE:
                        raise ValueError('Report exceeds wire size limit')
                    digest = hashlib.sha256(wire).hexdigest()
                    if not self.db.execute('SELECT 1 FROM files WHERE digest=?', (digest,)).fetchone():
                        rows = list(report_rows(wire, self.keys))
                        archived = datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(timespec='seconds')
                        self.db.execute('DELETE FROM events WHERE digest=?', (digest,))
                        for row in rows:
                            row['archived'] = archived
                            stamp = row['event_time'] or row['report_time'] or archived
                            self.db.execute('INSERT INTO events VALUES (?,?,?)', (digest, stamp, json.dumps(row)))
                except (OSError, EOFError, zlib.error, ValueError, TypeError, IndexError, AttributeError, KeyError) as exc:
                    digest, error = None, str(exc)
                self.db.execute('INSERT OR REPLACE INTO files VALUES (?,?,?,?)', (path.name, sig, digest, error))
        self.db.executemany('DELETE FROM files WHERE name=?', ((name,) for name in previous))
        self.db.execute('DELETE FROM events WHERE NOT EXISTS (SELECT 1 FROM files WHERE files.digest=events.digest)')

    def page(self, params):
        """Refresh on request and return bounded rows and global filter counts."""
        limit = min(200, max(1, int(params.get('limit', ['100'])[0])))
        offset = min(2**63-1, max(0, int(params.get('offset', ['0'])[0])))
        with self.lock, self.db:
            if params.get('refresh', ['1'])[0] != '0':
                self.refresh()
            where, args = [], []
            for field in ('format', 'event', 'verification'):
                if params.get(field):
                    where.append(f"json_extract(body,'$.{field}')=?")
                    args.append(params[field][0])
            if params.get('q'):
                where.append('instr(lower(body),lower(?))>0')
                args.append(params['q'][0])
            condition = ' WHERE ' + ' AND '.join(where) if where else ''
            total, = self.db.execute('SELECT count(*) FROM events' + condition, args).fetchone()
            query = ('SELECT body,(SELECT min(name) FROM files WHERE files.digest=events.digest)'
                     ' FROM events' + condition + ' ORDER BY stamp DESC,events.rowid LIMIT ? OFFSET ?')
            rows = [dict(json.loads(body), file=name) for body,name in self.db.execute(query, [*args,limit,offset])]
            reports, errors = self.db.execute('SELECT count(distinct digest),count(error) FROM files').fetchone()
            issues = [dict(file=f,message=m) for f,m in self.db.execute(
                'SELECT name,error FROM files WHERE error IS NOT NULL ORDER BY name LIMIT 100')]
            return dict(rows=rows, errors=issues, error_count=errors, reports=reports, total=total, offset=offset)


def archive_snapshot(directory):
    """Read the first page for a one-shot caller and close the temporary index."""
    index = ArchiveIndex(directory, {})
    try:
        return index.page({})
    finally:
        index.db.close()


def main():
    """Serve the static UI and a read-only JSON snapshot of one local folder."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--port', type=int, default=8080)
    parser.add_argument('--report-keys', type=Path, help='directory of trusted NODE-SERVICE.key files')
    args = parser.parse_args()
    if not args.archive.is_dir():
        parser.error('archive must be an existing directory')
    directory = args.archive.resolve()
    index = ArchiveIndex(directory, load_keys(args.report_keys))
    assets = Path(__file__).resolve().parent

    class Handler(BaseHTTPRequestHandler):
        """Expose only the fixed application routes."""

        def do_GET(self):
            """Return a UI resource or the current archive snapshot."""
            if self.headers.get('Host') not in (f'127.0.0.1:{self.server.server_port}', '127.0.0.1'):
                self.send_error(403)
                return
            route = self.path.partition('?')[0]
            if route == '/api/reports':
                try:
                    params = parse_qs(urlsplit(self.path).query)
                    data = json.dumps(index.page(params)).encode()
                except ValueError:
                    self.send_error(400, 'Invalid archive query')
                    return
                except OSError:
                    self.send_error(503, 'Archive directory unavailable')
                    return
                mime = 'application/json'
            elif route in ('/', '/app.js', '/style.css'):
                name, mime = {
                    '/': ('index.html', 'text/html'),
                    '/app.js': ('app.js', 'text/javascript'),
                    '/style.css': ('style.css', 'text/css'),
                }[route]
                data = (assets / name).read_bytes()
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Content-Type', f'{mime}; charset=utf-8')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(('127.0.0.1', args.port), Handler) as server:
        print(f'BP Report Viewer at http://127.0.0.1:{server.server_port}', flush=True)
        server.serve_forever()


if __name__ == '__main__':
    main()
