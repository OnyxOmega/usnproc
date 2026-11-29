"""End-to-end: run usnproc.main() against a simulated mounted volume (fake
IOCTLs + fake hives) and check exit codes, file names, manifest and the
Q11 rule that events carry ONLY journal data (no processing time)."""

import glob
import json
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fakes  # noqa: E402
from fakes import ref, v2_record, ROOT_REF  # noqa: E402

import usnproc  # noqa: E402
import usnproc_journal as journal  # noqa: E402
import usnproc_registry as reg  # noqa: E402

try:
    from Evtx.Evtx import Evtx as PyEvtx
except Exception:                        # noqa: BLE001
    PyEvtx = None

FT0 = 133_500_000_000_000_000           # 2024-01-21 -- long before "now"


def sample_journal():
    """Users\\bob\\doc.txt created+modified, a file in a deleted dir, and a
    root-level file. Folder 'Old' (ref 60) was deleted before imaging."""
    specs = [
        (ref(30), ROOT_REF, "Users", 0x100),
        (ref(31), ref(30), "bob", 0x100),
        (ref(40), ref(31), "doc.txt", 0x100),
        (ref(40), ref(31), "doc.txt", 0x2),
        (ref(60), ROOT_REF, "Old", 0x100),
        (ref(61), ref(60), "gone.tmp", 0x200),
        (ref(60), ROOT_REF, "Old", 0x200),
        (ref(70), ROOT_REF, "root.log", 0x80000000 | 0x2),
    ]
    recs, usn = [], 8192
    for i, (fr, pr, name, reason) in enumerate(specs):
        r = v2_record(usn, fr, pr, name, reason, FT0 + i * 10_000_000)
        recs.append(r)
        usn += len(r)
    return recs


class E2E(unittest.TestCase):
    def run_usnproc(self, fj, extra=(), hives=None, answers=None, live=None):
        self.td = tempfile.mkdtemp()
        hives = hives if hives is not None else {
            "SOFTWARE": fakes.SOFTWARE, "SYSTEM": fakes.SYSTEM, "SAM": fakes.SAM}

        def open_hive(path, name, backends=None):
            if name not in hives:
                raise reg.HiveError(name, [{"method": "python-registry", "result": "failed",
                                            "error": "missing"}])
            return fakes.FakeHive(hives[name]), "python-registry", [
                {"method": "python-registry", "result": "ok", "error": ""}]

        fw = fakes.FakeWin32File(fj, live_paths=live or {ref(31): "\\Users\\bob"})
        ans = list(answers or [])
        with mock.patch.object(journal, "_WINDOWS", True), \
                mock.patch.object(journal, "win32file", fw), \
                mock.patch.object(journal, "volume_info", return_value=("D66FD839", "NTFS")), \
                mock.patch.object(journal, "usnjrnl_present", return_value=True), \
                mock.patch.object(usnproc, "check_admin", return_value=True), \
                mock.patch.object(reg, "open_hive", side_effect=open_hive), \
                mock.patch("sys.stdout", open(os.devnull, "w")):
            code = usnproc.main(["F", "--output", self.td] + list(extra),
                                ask=lambda p: ans.pop(0) if ans else "")
        mans = glob.glob(os.path.join(self.td, "*.manifest.json"))
        man = json.load(open(mans[0])) if mans else None
        evs = glob.glob(os.path.join(self.td, "*.evtx"))
        return code, man, (evs[0] if evs else None)

    def test_normal_run(self):
        code, man, ev = self.run_usnproc(fakes.FakeJournal(sample_journal()),
                                         ["--case", "2026-0712-Ev003"])
        self.assertEqual(code, 0)
        self.assertEqual(man["processing_status"], "complete")
        ts = re.sub(r"[-:]", "", man["processing_timestamp_utc"])
        stem = "%s_2026-0712-Ev003_%s" % (fakes.GUID, ts)
        self.assertEqual(os.path.basename(ev), stem + ".evtx")
        self.assertTrue(os.path.exists(os.path.join(self.td, stem + ".manifest.json")))
        uj = man["usn_journal"]
        self.assertEqual((uj["records_extracted"], uj["records_failed_parse"]), (8, 0))
        self.assertEqual(uj["journal_id"], "0x01d5a1b2c3d40001")
        self.assertEqual(man["source_machine_identity"]["machine_sid"],
                         "S-1-5-21-1111111111-2222222222-3333333333")
        self.assertEqual(man["output"]["evtx_filename"], stem + ".evtx")
        self.assertEqual(man["output"]["evtx_size_bytes"], os.path.getsize(ev))
        self.assertIn(usnproc.NOTE_NO_IMAGE_PATH, man["notes"])
        self.assertEqual(man["volume"]["drive_letter_on_source_system"], "C:\\")
        self.assertEqual(man["volume"]["drive_letter_at_processing"], "F:\\")
        self.assertEqual(man["source_machine_identity"]["last_shutdown_utc"],
                         journal.filetime_to_iso(fakes.SHUTDOWN_FT))
        self.assertEqual(man["processing_environment"]["registry_read_method"]["SOFTWARE"],
                         "python-registry")

    @unittest.skipIf(PyEvtx is None, "python-evtx not installed")
    def test_events_contain_only_journal_data(self):
        code, man, ev = self.run_usnproc(fakes.FakeJournal(sample_journal()))
        self.assertEqual(code, 0)
        with PyEvtx(ev) as log:
            recs = [(r.timestamp(), r.xml()) for r in log.records()]
        self.assertEqual(len(recs), 8)
        processed_day = man["processing_timestamp_utc"][:10]
        for i, (ts, x) in enumerate(recs):
            want = journal.filetime_to_datetime(FT0 + i * 10_000_000)
            self.assertEqual(ts, want)                                      # TimeCreated
            self.assertIn("UtcTime: " + journal.filetime_to_utc_str(FT0 + i * 10_000_000), x)
            self.assertNotIn(processed_day, x)                              # no "now"
            self.assertIn("<Computer>SRCHOST</Computer>", x)
            self.assertNotIn("F:", x)                                       # no mount letter
            self.assertIn("HiResUtc: \n", x)
            self.assertIn("Qpc: </Data>", x)
        texts = [x for _, x in recs]
        self.assertIn("<Data>C:\\Users\\bob\\doc.txt</Data>", texts[2])     # live path
        self.assertIn("<Data>C:\\Old\\gone.tmp</Data>", texts[5])          # rebuilt (D3)
        self.assertIn("<Data>C:\\root.log</Data>", texts[7])
        self.assertIn(">102</EventID>", texts[5])                           # Delete
        # "Users" (ref 30) is not live in the fake mount and "Old" is deleted:
        # both are rebuilt from the journal.
        self.assertEqual(man["usn_journal"]["paths_resolved_from_journal"], 2)

    def status_record(self, ev, want_eid):
        """The .evtx must hold exactly ONE status record, timed at the image's
        ShutdownTime -- never the processing time (Q11)."""
        data = open(ev, "rb").read()
        self.assertGreater(len(data), 4096)
        if PyEvtx is None:
            return None
        with PyEvtx(ev) as log:
            recs = [(r.timestamp(), r.xml()) for r in log.records()]
        self.assertEqual(len(recs), 1)
        ts, x = recs[0]
        self.assertEqual(ts, journal.filetime_to_datetime(fakes.SHUTDOWN_FT))
        self.assertIn(">%d</EventID>" % want_eid, x)
        self.assertIn("<Level>3</Level>", x)
        self.assertIn("USN Journal logging not enabled, missing or corrupt.", x)
        self.assertIn("Volume C:\\", x)
        self.assertNotIn("F:", x)
        self.assertEqual(x.count("<Data>"), 1)
        return x

    def test_empty_journal_exit_1(self):
        code, man, ev = self.run_usnproc(fakes.FakeJournal([]))
        self.assertEqual((code, man["processing_status"]), (1, "empty"))
        x = self.status_record(ev, 919)
        if x:
            self.assertIn("State: empty", x)

    def test_disabled_exit_2(self):
        e = OSError("x")
        e.winerror = 1179
        code, man, ev = self.run_usnproc(fakes.FakeJournal([], query_error=e))
        self.assertEqual((code, man["processing_status"]), (2, "partial"))
        x = self.status_record(ev, 919)
        if x:
            self.assertIn("State: disabled", x)

    def test_missing_exit_3_status_record(self):
        fj = fakes.FakeJournal([])
        with mock.patch.object(journal, "detect_journal_state",
                               return_value=(journal.STATE_MISSING, None, "no USN journal")):
            code, man, ev = self.run_usnproc(fj)
        self.assertEqual((code, man["processing_status"]), (3, "aborted"))
        x = self.status_record(ev, 919)
        if x:
            self.assertIn("State: missing", x)
        self.assertEqual(man["output"]["evtx_filename"], os.path.basename(ev))

    def test_unsupported_mount_exit_4_status_record(self):
        e = OSError("x")
        e.winerror = 1
        code, man, ev = self.run_usnproc(fakes.FakeJournal([], query_error=e))
        self.assertEqual((code, man["processing_status"]), (4, "aborted"))
        x = self.status_record(ev, 916)
        if x:
            self.assertIn("State: corrupt", x)

    def test_no_shutdown_time_uses_1601(self):
        system = dict(fakes.SYSTEM)
        del system[(r"ControlSet001\Control\Windows", "ShutdownTime")]
        code, man, ev = self.run_usnproc(fakes.FakeJournal([]), hives={
            "SOFTWARE": fakes.SOFTWARE, "SYSTEM": system, "SAM": fakes.SAM})
        self.assertEqual(code, 1)
        data = open(ev, "rb").read()
        self.assertEqual(int.from_bytes(data[4096 + 512 + 16:4096 + 512 + 24], "little"), 0)

    def test_unknown_source_drive_letter(self):
        sw = dict(fakes.SOFTWARE)
        del sw[(r"Microsoft\Windows NT\CurrentVersion", "SystemRoot")]
        code, man, ev = self.run_usnproc(fakes.FakeJournal(sample_journal()),
                                         ["--continue-on-error"],
                                         hives={"SOFTWARE": sw, "SYSTEM": fakes.SYSTEM,
                                                "SAM": fakes.SAM})
        self.assertEqual(code, 0)
        self.assertIsNone(man["volume"]["drive_letter_on_source_system"])
        self.assertEqual(man["errors_and_warnings"][0]["code"], "SOURCE_DRIVE_LETTER_UNKNOWN")
        if PyEvtx:
            with PyEvtx(ev) as log:
                x = [r.xml() for r in log.records()][7]
            self.assertIn("<Data>D66FD839:\\root.log</Data>", x)

    def test_read_failure_midway_exit_4_partial(self):
        recs = sample_journal()
        fj = fakes.FakeJournal(recs, per_read=3)
        fj.read_error_at = fj.usns[6]       # 3rd read (records 6-7) fails
        code, man, ev = self.run_usnproc(fj, ["--continue-on-error"])
        self.assertEqual((code, man["processing_status"]), (4, "partial"))
        self.assertEqual(man["usn_journal"]["records_extracted"], 6)
        if PyEvtx:
            with PyEvtx(ev) as log:
                recs = [(r.timestamp(), r.xml()) for r in log.records()]
            self.assertEqual(len(recs), 7)                       # 6 events + 916
            ts, x = recs[-1]
            self.assertIn(">916</EventID>", x)
            self.assertIn("USN Journal read failed before the end of the journal.", x)
            self.assertIn("6 records were written; the last was USN %d." % fj.usns[5], x)
            self.assertEqual(ts, recs[5][0])                     # last record's time

    def test_parse_abort_midway_adds_916(self):
        fj = fakes.FakeJournal(sample_journal(), per_read=8)
        bad = bytearray(fj.records[3])
        bad[4] = 9                                               # unsupported major
        fj.records[3] = bytes(bad)
        code, man, ev = self.run_usnproc(fj, answers=["n"])
        self.assertEqual((code, man["processing_status"]), (4, "aborted"))
        if PyEvtx:
            with PyEvtx(ev) as log:
                xs = [r.xml() for r in log.records()]
            self.assertEqual(len(xs), 4)
            self.assertIn(">916</EventID>", xs[-1])
            self.assertIn("aborted by analyst after USN_PARSE_FAIL", xs[-1])

    def test_software_hive_exit_5_unknown_name(self):
        code, man, ev = self.run_usnproc(fakes.FakeJournal(sample_journal()),
                                         hives={"SYSTEM": fakes.SYSTEM})
        self.assertEqual(code, 5)
        self.assertIsNone(ev)
        self.assertTrue(glob.glob(os.path.join(self.td, "UNKNOWN_*.manifest.json")))

    def test_system_hive_exit_6(self):
        code, man, ev = self.run_usnproc(fakes.FakeJournal(sample_journal()),
                                         hives={"SOFTWARE": fakes.SOFTWARE})
        self.assertEqual(code, 6)

    def test_sam_missing_is_warning_with_coe(self):
        code, man, ev = self.run_usnproc(fakes.FakeJournal(sample_journal()),
                                         ["--continue-on-error"],
                                         hives={"SOFTWARE": fakes.SOFTWARE,
                                                "SYSTEM": fakes.SYSTEM})
        self.assertEqual(code, 0)
        self.assertEqual(man["errors_and_warnings"][0]["code"], "SAM_UNREADABLE")

    def test_not_ntfs_exit_7(self):
        td = tempfile.mkdtemp()
        with mock.patch.object(journal, "_WINDOWS", True), \
                mock.patch.object(journal, "volume_info", return_value=("1", "FAT32")), \
                mock.patch.object(usnproc, "check_admin", return_value=True), \
                mock.patch("sys.stdout", open(os.devnull, "w")):
            self.assertEqual(usnproc.main(["F", "--output", td]), 7)

    def test_output_dir_missing_exit_8(self):
        with mock.patch("sys.stdout", open(os.devnull, "w")):
            self.assertEqual(usnproc.main(["F", "--output", "/no/such/dir/x"]), 8)

    def test_not_admin_exit_9(self):
        td = tempfile.mkdtemp()
        with mock.patch.object(journal, "_WINDOWS", True), \
                mock.patch.object(usnproc, "check_admin", return_value=False), \
                mock.patch("sys.stdout", open(os.devnull, "w")):
            self.assertEqual(usnproc.main(["F", "--output", td]), 9)

    def test_image_hash_match_and_mismatch(self):
        img = os.path.join(tempfile.mkdtemp(), "disk.dd")
        open(img, "wb").write(b"abc")
        good = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        code, man, _ = self.run_usnproc(fakes.FakeJournal(sample_journal()),
                                        ["--image-path", img, "--image-hash", good.upper()])
        self.assertEqual(code, 0)
        self.assertTrue(man["source_image"]["image_hash_match"])
        # mismatch, analyst declines -> no .evtx produced
        code, man, ev = self.run_usnproc(fakes.FakeJournal(sample_journal()),
                                         ["--image-path", img, "--image-hash", "0" * 64],
                                         answers=["n"])
        self.assertEqual(code, 10)
        self.assertIsNone(ev)
        self.assertFalse(man["source_image"]["image_hash_match"])
        self.assertEqual(man["errors_and_warnings"][0]["code"], "IMAGE_HASH_MISMATCH")

    def test_image_hash_background_and_no_image_path(self):
        img = os.path.join(tempfile.mkdtemp(), "disk.E01")
        open(img, "wb").write(b"abc")
        code, man, _ = self.run_usnproc(fakes.FakeJournal(sample_journal()),
                                        ["--image-path", img, "--no-image-path"])
        self.assertEqual(code, 0)
        si = man["source_image"]
        self.assertTrue(si["image_hash_sha256_computed"].startswith("ba7816bf"))
        self.assertIsNone(si["image_path_at_processing"])
        self.assertIn(usnproc.NOTE_E01, man["notes"])



class E2EOutputs(unittest.TestCase):
    """Q13: .csv and .jsonl copies -- same records, same order, same values
    as the .evtx; on by default; --no-csv / --no-jsonl skip them."""

    run_usnproc = E2E.run_usnproc

    def files(self, ext):
        return glob.glob(os.path.join(self.td, "*." + ext))

    def read_csv(self):
        import csv
        with open(self.files("csv")[0], encoding="utf-8", newline="") as f:
            return list(csv.DictReader(f))

    def read_jsonl(self):
        with open(self.files("jsonl")[0], encoding="utf-8") as f:
            return [json.loads(line) for line in f]

    def test_default_writes_all_three_same_stem(self):
        code, man, ev = self.run_usnproc(fakes.FakeJournal(sample_journal()),
                                         ["--case", "C1"])
        self.assertEqual(code, 0)
        stem = os.path.basename(ev)[:-len(".evtx")]
        self.assertEqual(os.path.basename(self.files("csv")[0]), stem + ".csv")
        self.assertEqual(os.path.basename(self.files("jsonl")[0]), stem + ".jsonl")
        out = man["output"]
        for kind in ("evtx", "csv", "jsonl"):
            p = os.path.join(self.td, out["%s_filename" % kind])
            self.assertEqual(out["%s_size_bytes" % kind], os.path.getsize(p))
            self.assertEqual(out["%s_record_count" % kind], 8)
            import hashlib
            self.assertEqual(out["%s_hash_sha256" % kind],
                             hashlib.sha256(open(p, "rb").read()).hexdigest())

    def test_csv_and_jsonl_match_each_other_and_journal(self):
        code, man, ev = self.run_usnproc(fakes.FakeJournal(sample_journal()))
        rows, objs = self.read_csv(), self.read_jsonl()
        self.assertEqual(len(rows), 8)
        self.assertEqual(len(objs), 8)
        import usnproc_outputs as outputs
        self.assertEqual(list(rows[0].keys()), outputs.COLUMNS)
        self.assertEqual(list(objs[0].keys()), outputs.COLUMNS)
        day = man["processing_timestamp_utc"][:10]
        for i, (row, obj) in enumerate(zip(rows, objs)):
            ft = FT0 + i * 10_000_000
            for k in outputs.COLUMNS:
                self.assertEqual(str(obj[k]), row[k], k)
            self.assertEqual(obj["EventRecordID"], i + 1)
            self.assertEqual(obj["TimeCreated"], outputs.filetime_to_iso7(ft))
            self.assertEqual(obj["UtcTime"], journal.filetime_to_utc_str(ft))
            self.assertEqual(obj["Computer"], "SRCHOST")
            self.assertEqual((obj["Qpc"], obj["HiResUtc"], obj["Message"]), ("", "", ""))
            self.assertNotIn(day, json.dumps(obj))                     # Q11
        self.assertEqual(objs[2]["TargetFilename"], "C:\\Users\\bob\\doc.txt")
        self.assertEqual(objs[5]["EventID"], 102)
        self.assertEqual(objs[5]["Category"], "Delete")

    @unittest.skipIf(PyEvtx is None, "python-evtx not installed")
    def test_same_records_as_evtx(self):
        code, man, ev = self.run_usnproc(fakes.FakeJournal(sample_journal()))
        with PyEvtx(ev) as log:
            ex = [(r.timestamp(), r.xml()) for r in log.records()]
        for (ts, x), obj in zip(ex, self.read_jsonl()):
            self.assertIn(">%d</EventID>" % obj["EventID"], x)
            self.assertIn("<EventRecordID>%d</EventRecordID>" % obj["EventRecordID"], x)
            self.assertIn("<Data>%s</Data>" % obj["TargetFilename"], x)
            self.assertTrue(obj["TimeCreated"].startswith(ts.strftime("%Y-%m-%dT%H:%M:%S")))

    def test_skip_flags(self):
        code, man, ev = self.run_usnproc(fakes.FakeJournal(sample_journal()), ["--no-csv"])
        self.assertEqual((code, self.files("csv"), len(self.files("jsonl"))), (0, [], 1))
        self.assertIsNone(man["output"]["csv_filename"])
        self.assertIn(".csv output skipped (--no-csv)", man["notes"])
        code, man, ev = self.run_usnproc(fakes.FakeJournal(sample_journal()),
                                         ["--no-csv", "--no-jsonl"])
        self.assertEqual((self.files("csv"), self.files("jsonl")), ([], []))
        self.assertIsNotNone(ev)

    def test_status_record_in_all_outputs(self):
        e = OSError("x")
        e.winerror = 1179
        code, man, ev = self.run_usnproc(fakes.FakeJournal([], query_error=e))
        self.assertEqual(code, 2)
        rows, objs = self.read_csv(), self.read_jsonl()
        self.assertEqual((len(rows), len(objs)), (1, 1))
        o = objs[0]
        self.assertEqual((o["EventID"], o["Level"]), (919, 3))
        self.assertTrue(o["Message"].startswith("USN Journal logging not enabled"))
        self.assertEqual(o["TimeCreated"], outputs_iso(fakes.SHUTDOWN_FT))
        self.assertEqual(o["MachineGuid"], fakes.GUID)
        self.assertEqual(o["TargetFilename"], "")
        self.assertEqual(man["output"]["csv_record_count"], 1)

    def test_truncation_record_in_all_outputs(self):
        fj = fakes.FakeJournal(sample_journal(), per_read=3)
        fj.read_error_at = fj.usns[6]
        code, man, ev = self.run_usnproc(fj, ["--continue-on-error"])
        objs = self.read_jsonl()
        self.assertEqual(len(objs), 7)
        last = objs[-1]
        self.assertEqual(last["EventID"], 916)
        self.assertEqual(last["Usn"], str(fj.usns[5]))
        self.assertEqual(last["TimeCreated"], objs[5]["TimeCreated"])
        self.assertIn("read failed before the end", last["Message"])
        self.assertEqual(len(self.read_csv()), 7)
        self.assertEqual(man["output"]["jsonl_record_count"], 7)

    def test_never_overwrites_csv(self):
        import usnproc_manifest as mfm
        fixed = mfm.utc_now()
        with mock.patch.object(mfm, "utc_now", return_value=fixed):
            self.run_usnproc(fakes.FakeJournal(sample_journal()))
            td = self.td
            stem = os.path.basename(self.files("evtx")[0])[:-5]
            for ext in ("evtx", "jsonl", "manifest.json"):
                os.remove(os.path.join(td, stem + "." + ext))
            # only the .csv is left behind; a second run at the same second must refuse
            fw = fakes.FakeWin32File(fakes.FakeJournal(sample_journal()))
            with mock.patch.object(journal, "_WINDOWS", True), \
                    mock.patch.object(journal, "win32file", fw), \
                    mock.patch.object(journal, "volume_info", return_value=("D66FD839", "NTFS")), \
                    mock.patch.object(usnproc, "check_admin", return_value=True), \
                    mock.patch.object(reg, "open_hive", side_effect=lambda p, n, b=None: (
                        fakes.FakeHive({"SOFTWARE": fakes.SOFTWARE, "SYSTEM": fakes.SYSTEM,
                                        "SAM": fakes.SAM}[n]), "python-registry", [])), \
                    mock.patch("sys.stdout", open(os.devnull, "w")):
                code = usnproc.main(["F", "--output", td])
        self.assertEqual(code, 8)


def outputs_iso(ft):
    import usnproc_outputs
    return usnproc_outputs.filetime_to_iso7(ft)


if __name__ == "__main__":
    unittest.main()
