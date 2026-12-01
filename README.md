# BP Report Viewer (Web)

A read-only local browser application for Rust or legacy BPNode archives.
Python 3.10+ and a browser are sufficient.

```sh
python3 viewer.py /path/to/bundle-reports --port 8080
```

Open http://127.0.0.1:8080. Use the bundle or node search to follow observed
events, filter by record type or event, and refresh when new files arrive.
The API at `/api/reports` exposes the same snapshot for other local tools.
Exact retransmissions are grouped by wire bytes. Files remain in the archive.

- `.bsr.cbor.gz` displays individual BPv7 status assertions and their event
  times when supplied. The subject column includes the source and timestamp
  tuple.
- `.crs.cbor` displays CCSDS CRS type 14 events and their compact sequence
  ranges. CRS ranges use their sequence context and have no event timestamp.
- Legacy type 3 is displayed as an envelope. Its body is left opaque.

Results represent the observations supplied by participating nodes. A missing
report leaves a gap in the history. Sequence-based CRS rows and BPv7 subject
IDs require a separate mapping from CREB-bearing data bundles to correlate.
The reporter column shows the claimed source EID. The verification column
shows **Verified** when a full-scope BIB validates against the operator's
key for that EID. An unsigned report or an unknown reporter is **Unverified**.
A signature that fails against a configured key appears under unreadable
archive files and contributes no events.

```sh
python3 viewer.py /path/to/bundle-reports --port 8080 --report-keys "$HOME/report-verification-keys"
```

Name each 64-byte binary HMAC key `NODE-SERVICE.key`, for example `30-0.key`
for `ipn:30.0`. Keep this directory outside the archive and restrict read
access. A holder of the shared key can sign reports as that reporter. Restart
the viewer after changing keys to rebuild its temporary SQLite index.

Refresh checks the directory for additions, replacements and removals. Search
and pagination use the existing index. The API supports `offset`, `limit`
(default 100, maximum 200), `q`, `format`, `event` and `verification`.
Use `refresh=0` on subsequent pages to reuse the index. The response includes
the total number of matching events and up to 100 file errors.

### Measuring archive performance

Run `python3 benchmark_archive.py --reports 1000 10000 --repeats 7` to
measure initial indexing, unchanged refresh and cached first-page queries.
Fixture generation is outside the timed region. Each fixture is a distinct
gzip-compressed deletion report. Initial indexing is timed once. Refresh
and query timings are medians in milliseconds. Every query checks the
report count, event count and error count.
