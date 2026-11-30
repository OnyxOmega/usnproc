"""
usnproc_outputs.py -- write every event to the .evtx and, by default, to a
flat CSV and a JSON Lines file (DESIGN_LOCK Q13, v1.4).

All three files carry the SAME records in the SAME order with the SAME
values. Each record is built only from USN journal and source-image data
(Q11); nothing here adds a processing or "current" time.

  .evtx   usnmon-compatible event log (EvtxECmd / Timeline Explorer / ELE)
  .csv    one row per record, every field in its own column (analysts)
  .jsonl  one JSON object per line, self-describing (AI / scripts / jq)
"""

import csv
import json
from datetime import datetime, timedelta, timezone

import usn_common as common
import usnproc_evtx as evtx

# Columns in CSV order (and key order in each JSON line).
SYSTEM_COLUMNS = ["EventID", "EventRecordID", "TimeCreated", "Level",
                  "Provider", "Channel", "Computer"]
MESSAGE_COLUMN = "Message"           # text of 919/916 status/truncation records
COLUMNS = SYSTEM_COLUMNS + list(common.EVENT_FIELD_NAMES) + [MESSAGE_COLUMN]

_EPOCH_1601 = datetime(1601, 1, 1, tzinfo=timezone.utc)


def filetime_to_iso7(ft):
    """FILETIME -> 'YYYY-MM-DDTHH:MM:SS.fffffffZ' (full 100 ns precision,
    the same instant stored as TimeCreated in the .evtx)."""
    ft = max(int(ft or 0), 0)
    dt = _EPOCH_1601 + timedelta(microseconds=ft // 10)
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + ".%07dZ" % (ft % 10_000_000)


class OutputSet:
    """Fan one record out to the enabled outputs. paths: dict with key
    'evtx' (required) and optional 'csv' / 'jsonl'. Every file is opened
    with exclusive create -- an existing file is never overwritten."""

    def __init__(self, paths, computer, provider="USNJournalMonitor", channel="FileSystem"):
        self.paths = dict(paths)
        self.computer = computer or ""
        self.provider = provider
        self.channel = channel
        self._evtx = evtx.EvtxWriter(paths["evtx"], computer=self.computer,
                                     provider=provider, channel=channel)
        self._csv_f = self._csv = self._jsonl_f = None
        try:
            if paths.get("csv"):
                self._csv_f = open(paths["csv"], "x", encoding="utf-8", newline="")
                self._csv = csv.DictWriter(self._csv_f, fieldnames=COLUMNS,
                                           extrasaction="ignore")
                self._csv.writeheader()
            if paths.get("jsonl"):
                self._jsonl_f = open(paths["jsonl"], "x", encoding="utf-8", newline="\n")
        except Exception:
            self.close()
            raise
        self.count = 0

    def write(self, event_id, filetime, strings, values, level=evtx.LEVEL_INFO,
              message=""):
        """strings: the EventData <Data> list for the .evtx; values: the
        usnmon field dict (may be partial for status records)."""
        record_id = self._evtx.next_record_id
        self._evtx.write(event_id, filetime, strings, level=level)
        row = {
            "EventID": event_id,
            "EventRecordID": record_id,
            "TimeCreated": filetime_to_iso7(filetime),
            "Level": level,
            "Provider": self.provider,
            "Channel": self.channel,
            "Computer": self.computer,
        }
        for name in common.EVENT_FIELD_NAMES:
            row[name] = str(values.get(name, ""))
        row[MESSAGE_COLUMN] = message
        if self._csv is not None:
            self._csv.writerow(row)
        if self._jsonl_f is not None:
            self._jsonl_f.write(json.dumps(row, ensure_ascii=False) + "\n")
        self.count += 1

    def close(self):
        if self._evtx is not None:
            self._evtx.close()
            self._evtx = None
        for attr in ("_csv_f", "_jsonl_f"):
            f = getattr(self, attr)
            if f is not None:
                f.close()
                setattr(self, attr, None)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
