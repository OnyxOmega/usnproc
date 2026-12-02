# usnproc — Offline USN Journal Processor

**Convert a mounted NTFS forensic image's USN journal into a standard Windows
Event Log (.evtx) file, plus CSV and JSON Lines copies, for analysis with the
DFIR tools you already use.**

Maintained by YASDC, Inc. · License: [PolyForm Noncommercial 1.0.0](LICENSE)
· **v0.0.1, first public beta**

> Companion to [usnmon](https://github.com/OnyxOmega/USNJournal2EventLog) (live
> recorder) and [logmon](https://github.com/OnyxOmega/logmon) (archive manager).
> usnproc is the **offline** tool in the suite: it processes already-acquired
> images, after the fact.

---

## Why

NTFS's USN change journal records file creates, modifies, deletes, renames
and security changes, all timestamped. The problem: on a typical Windows
workstation the journal ring is about 32 MB, which can hold less than a day
of history, and getting at it usually means custom parsers or digging
through `fsutil usn readjournal` output.

usnproc gives you a cleaner path. Point it at a read-only mounted image and
it walks the whole USN journal and writes a standard `.evtx` file using the
same event contract as usnmon. Open it in **EvtxECmd**, **Timeline
Explorer**, **Event Log Explorer**, **Velociraptor** or any SIEM, with no
custom parser required.

## Scope

- **Input:** a mounted NTFS forensic image (read-only), on a Windows analysis VM
- **Output:** `.evtx` + `.csv` + `.jsonl` copies of the journal, and a JSON
  chain-of-custody manifest
- **Not included:** image acquisition, analysis and reporting. Those stay in
  your existing workflow.

## Status

**v0.0.1 is the first public beta.** It has been field-tested on Windows
analysis VMs against real NTFS evidence images mounted with Arsenal Image
Mounter. The design is locked in [DESIGN_LOCK.md](DESIGN_LOCK.md) (v1.5)
and the build follows [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).
Please report problems through GitHub issues.

## What can the USN journal answer?

The journal alone answers 25 of 37 common investigation questions (staging,
what was taken, wipes, timestomping, log clearing, dropped tools) and cannot
answer 12 (logons, network, malware names, anything before its oldest
record). See [docs/DFIR_QUESTIONS.md](docs/DFIR_QUESTIONS.md) for the full
Y/N checklist with time estimates.

## Requirements

- Windows 10/11 or Windows Server 2016+ analysis machine (or VM)
- 64-bit Python 3.10–3.13
- `pywin32` and `python-registry` (`pip install -r requirements.txt`)
- An **elevated** (Run as administrator) Command Prompt or PowerShell
- **Arsenal Image Mounter** to mount the image (see below)

## Install

**With internet access:**

```
pip install -r requirements.txt
```

**Offline (air-gapped analysis VM):** download
`usnproc-0.0.1-offline.zip` from the release page, extract it (for example
to `C:\Tools\usnproc-0.0.1`), then from an elevated prompt:

```
cd C:\Tools\usnproc-0.0.1
install_offline.bat
```

The offline zip carries the `pywin32`, `python-registry` and `enum-compat`
wheels for 64-bit Python 3.10–3.13.

## Step 1: mount the image with Arsenal Image Mounter

**Arsenal Image Mounter (AIM), in read-only mode, is the preferred and
tested way to present the image to Windows.** It mounts E01, raw/dd, VHD(X)
and other formats as a real disk, so Windows sees the actual NTFS volume and
passes the USN journal requests through to it.

1. Start Arsenal Image Mounter **as Administrator**.
2. Click **Mount disk image** and pick the image (for a split E01, pick the
   `.E01` file).
3. In the mount options choose **Read only**. Leave **Create removable disk
   device** unticked, so Windows treats it as a fixed disk.
4. Click **OK**. AIM lists the new disk and its partitions.
5. Note the drive letter of the **Windows partition** (the one with
   `Windows\System32`). Images usually also carry small System Reserved,
   EFI and Recovery partitions; those are not what you want. If the Windows
   partition gets no letter, assign one in Disk Management.
6. If the volume is **BitLocker**-protected, unlock it in Windows
   (Explorer prompt or `manage-bde -unlock`) before going on.

> **FTK Imager's mount is not compatible.** Its "File System / Read Only"
> mode presents an NTFS image as a removable FAT32 drive with no USN
> journal, and "Block Device / Read Only" may fail with "add drive failed".
> Other mounters (OSFMount, ImDisk) are untested: run `usnproc_verify.py`
> before trusting one.

## Step 2: check the mount with usnproc_verify

Run this once per mounted image, from an elevated prompt, before
`usnproc.py`:

```
python usnproc_verify.py F
```

`F`, `F:` and `F:\` all work. It runs 13 checks and prints `[OK]`, `[FAIL]`,
`[SKIP]` or `[WARN]` for each, then a summary.

| Checks | What they confirm | If they fail |
|---|---|---|
| 1–2 | Drive mounted; filesystem is NTFS | Remount with AIM, read-only |
| 3–4 | USN journal can be queried and read through the mount | The mounter doesn't pass the journal through; use AIM |
| 5–7, 9 | SOFTWARE and SYSTEM hives readable; MachineGuid and hostname present | Wrong partition, or damaged image |
| 8 | Running elevated | Re-open the prompt as Administrator |
| 10–13 *(warnings)* | Machine SID, source drive letter, last shutdown time, `$UsnJrnl` visibility | usnproc still runs and uses the fallback named in the warning |

**Checks 1–9 must pass.** `[WARN]` lines are fine. Exit code 0 means
everything required passed, 1 means a check failed, 2 means a command-line
error. [VERIFY_README.md](VERIFY_README.md) explains each check and its
failure messages.

## Step 3: run usnproc

From an elevated prompt, writing to a folder **off the evidence drive**:

```
mkdir C:\Cases\out
python usnproc.py F --case 2026-0712-Ev003 --output C:\Cases\out
```

To record and hash the image file in the manifest:

```
python usnproc.py F --case 2026-0712-Ev003 --image-path E:\cases\img.E01 --output C:\Cases\out
```

| Option | Effect |
|---|---|
| `drive` | Drive letter of the mounted Windows partition (`F`, `F:` or `F:\`) |
| `--case ID` | Case identifier; goes in the file names and the manifest |
| `--case-notes TEXT` | Free-form notes, stored verbatim in the manifest |
| `--output DIR` | Output folder (default: current folder) |
| `--image-path PATH` | Image file to record and SHA-256 hash in the manifest |
| `--image-hash SHA256` | Your own hash of the image, checked against the computed one |
| `--skip-image-hash` | Record `--image-path` without hashing (hashing a large image is slow) |
| `--no-image-path` | Leave the image path out of the manifest |
| `--no-csv` / `--no-jsonl` | Skip the CSV or JSON Lines copy |
| `--continue-on-error` | Record errors and carry on without prompting |
| `--verbose` / `--quiet` | More or less console output |
| `--version` | Print the version (0.0.1) |

### Outputs

All four files share one name stem and are never overwritten:
`{MachineGuid}[_{CaseID}]_{YYYYMMDDTHHMMSSZ}`

- `.evtx`: one event per USN record (event IDs 100–105, provider
  `USNJournalMonitor`, usnmon's EventData layout). Use usnmon's EvtxECmd
  `maps/` to parse it.
- `.csv`: the same records, one row each, every field in its own column.
  Opens directly in Timeline Explorer, Excel or a SIEM.
- `.jsonl`: the same records as JSON Lines, one object per line, for
  scripts and AI tools.
- `.manifest.json`: chain-of-custody manifest (tool version, processing
  machine and command line, source system identity, journal ID and USN
  range, record counts and sizes of each output file, path-resolution
  counts, errors and warnings, optional image hash).

Events contain **only USN journal and source-image data**. `TimeCreated`
and `UtcTime` are the USN record's own timestamp, and `Computer` is the
source machine's hostname. Paths use the drive letter the source system used
(from SystemRoot, for example `C:\Users\...`, or the VolumeSerial such as
`D66FD839:\` if that is unknown), never the analysis machine's mount letter.
The processing time appears only in the file names and the manifest.

If the journal is empty, disabled, missing or unreadable, the `.evtx` holds
one status record (event ID 919 or 916), "USN Journal logging not enabled,
missing or corrupt", timed at the source system's last shutdown. If reading
stops partway, the events read so far are kept and a final 916 record says
where it stopped.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Complete |
| 1 | Journal empty (status record written) |
| 2 | Journal disabled (status record written) |
| 3 | Journal missing (status record written) |
| 4 | Journal corrupt or unreadable |
| 5 | SOFTWARE hive problem |
| 6 | SYSTEM hive problem |
| 7 | Drive invalid or not NTFS |
| 8 | Output folder problem |
| 9 | Not running elevated |
| 10 | Command-line argument error |

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Verify says the filesystem is FAT32, drive type REMOVABLE | Image mounted with FTK Imager | Unmount and remount read-only with Arsenal Image Mounter |
| Verify checks 3–4 fail with `winerror 1` (INVALID_FUNCTION) | The mounter doesn't pass USN journal requests through | Use Arsenal Image Mounter |
| `access denied (winerror 5)`, verify check 8 fails, or usnproc exit 9 | Prompt not elevated | Open Command Prompt / PowerShell with **Run as administrator** |
| `SOFTWARE hive not found`, or exit 5/6 | You pointed it at the wrong partition (System Reserved, EFI, Recovery) | Use the partition that holds `Windows\System32` |
| Drive letter missing after mounting | Windows didn't assign one | Assign a letter in Disk Management (the disk stays read-only) |
| Volume shows as locked / RAW | BitLocker | Unlock it in Windows first, then re-run verify |
| `winerror 1179` (JOURNAL_NOT_ACTIVE), or exit 1–3 | The source volume's journal is disabled, empty or missing | Nothing to extract; the `.evtx` holds one 919 status record that documents this |
| Exit 8 | Output folder missing, not writable, or on the read-only evidence drive | Create a folder on a local writable disk and pass it with `--output` |
| Many paths start with a volume serial instead of `C:\` | The image's SystemRoot value couldn't be read (verify check 11 warns) | Expected fallback; paths are still complete |
| Some paths can't be resolved | Parent folders deleted long ago, or the prompt isn't elevated | Run elevated; the manifest reports how many paths were resolved from the live volume, rebuilt from the journal, or left unresolved |
| Event Viewer is slow or stalls on the `.evtx` | Hundreds of thousands of events in one file | Open the `.csv` in Timeline Explorer, or parse the `.evtx` with EvtxECmd; `Get-WinEvent -Path file.evtx -MaxEvents 10` is a quick sanity check |
| Disk fills up | The three event copies are large: plan on roughly 3 KB per journal record in total | Use `--no-csv` and/or `--no-jsonl`, or write to a bigger disk |
| `pip install` fails offline | No internet on the VM | Use the offline zip and `install_offline.bat` |
| `pywin32` imports fail after install | 32-bit Python, or Python outside 3.10–3.13 for the offline wheels | Install 64-bit Python 3.10–3.13 |
| The journal covers only a day or two | Normal: the journal is a fixed-size ring and busy systems roll it over quickly | Collect as early as possible; usnproc extracts everything still in the ring |

## Development

```
python -m unittest discover -s tests     # usnproc tests (any OS)
python test_usnproc_verify.py            # verify-script tests
```

`pip install python-evtx` turns on the tests that read the `.evtx` back.
The tests use simulated volumes and hives, so they run on any OS.

## Related

- [usnmon](https://github.com/OnyxOmega/USNJournal2EventLog): live USN
  journal recorder (Windows service)
- [logmon](https://github.com/OnyxOmega/logmon): Windows Event Log archive
  manager

## License

PolyForm Noncommercial 1.0.0, YASDC, Inc. Free for non-commercial use. See
[LICENSE](LICENSE). Commercial use requires a paid license: see
[COMMERCIAL.md](COMMERCIAL.md).
