# Changelog

## v0.0.1 — first public beta (2026-11-29)

First public release of usnproc, the offline USN journal processor.

- Reads the full USN journal from a read-only mounted NTFS image
  (`FSCTL_QUERY_USN_JOURNAL` / `FSCTL_READ_USN_JOURNAL`), single pass to `NextUsn`.
- Native `.evtx` writer that Event Viewer, `Get-WinEvent`, EvtxECmd and
  python-evtx can open; usnmon's event contract (IDs 100–105, provider
  `USNJournalMonitor`, schema 2.1).
- `.csv` and `.jsonl` copies of the same records by default (`--no-csv`,
  `--no-jsonl` to skip).
- JSON chain-of-custody manifest; optional image hashing.
- Source identity read offline from the image's registry hives (MachineGuid,
  hostname, domain, machine SID, OS build, last shutdown).
- Full-path resolution from the live volume, finished from the journal's own
  rename and create chains when parents are gone.
- Status records for empty, disabled, missing or corrupt journals (919) and
  for reads that stop partway (916).
- `usnproc_verify.py`: 13-check mount compatibility test.
- Arsenal Image Mounter (read-only) is the supported mounter; FTK Imager's
  mount is not compatible.
