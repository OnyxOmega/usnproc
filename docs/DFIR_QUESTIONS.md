# DFIR questions: answered by the USN journal alone?

The questions an investigation asks from first look to final report, each marked Y or N for usnproc output on its own (CSV / JSONL / EVTX from one host), with how long the answer takes once the output exists.

> **All times are estimates, not measurements.** They are judgement for an analyst who knows what to look for. "With AI" means an assistant querying the CSV, with a person checking the result. N answers need other evidence, listed in the last column.

**25 of 37** questions are answered by the journal alone; **12** need other evidence. A full pass over one host is roughly **4–8 hours** for an operator, or **30–60 minutes** with AI plus human review (estimates).

Y means the journal gives a usable answer by itself, even if another source adds detail.


## Scoping

| Investigation question | USN alone | Operator | With AI | Limit, or what answers it instead |
|---|:-:|---|---|---|
| Is there evidence of compromise on this host? | **Y** | 15–30 min | 2–5 min | Loud signs only: staging folders, wipes, dropped tools |
| When was the attacker active? | **Y** | 30–60 min | 5 min | Only inside the journal's window |
| How far back does this host's evidence reach? | **Y** | 1 min | under 1 min | Oldest record and USN range are in the manifest |

## Initial access

| Investigation question | USN alone | Operator | With AI | Limit, or what answers it instead |
|---|:-:|---|---|---|
| How did the attacker get in? | **N** | – | – | Usually before the journal starts. Event logs, email and web artifacts |
| Which host or IP did they come from? | **N** | – | – | Security and RDP logs, firewall, VPN |
| Which accounts were used? | **Y** | 30–60 min | 5 min | Only accounts whose profile folders show activity |
| How were the credentials obtained? | **N** | – | – | Domain controller logs, memory |

## Execution

| Investigation question | USN alone | Operator | With AI | Limit, or what answers it instead |
|---|:-:|---|---|---|
| Which programs ran? (workstation) | **Y** | 30–60 min | 5 min | From prefetch and CLR log writes; times, not command lines |
| Which programs ran? (server) | **N** | – | – | Servers keep no prefetch. Amcache, Sysmon, event 4688 |
| Which tools were dropped or downloaded? | **Y** | 20–40 min | 3–5 min | Names, paths and times; no hashes |
| What exactly did the commands do? | **N** | – | – | PowerShell transcripts, history, Sysmon |

## Persistence

| Investigation question | USN alone | Operator | With AI | Limit, or what answers it instead |
|---|:-:|---|---|---|
| Were programs added or changed in system folders? | **Y** | 20–30 min | 3 min |  |
| Were scheduled-task or service files created or removed? | **Y** | 15 min | 2 min | Only if it happened inside the window; no trigger or account |
| Were registry run keys or services changed? | **N** | – | – | Registry hives |

## Credentials and privilege

| Investigation question | USN alone | Operator | With AI | Limit, or what answers it instead |
|---|:-:|---|---|---|
| Is credential tooling present? | **Y** | 30–60 min | 5 min | Shows as a dropped or impostor program; no tool name |
| Were memory or directory dumps written to disk? | **Y** | 10–15 min | 2 min | Only if a file was written |

## Discovery and lateral movement

| Investigation question | USN alone | Operator | With AI | Limit, or what answers it instead |
|---|:-:|---|---|---|
| Was reconnaissance done, and against which targets? | **Y** | 15–30 min | 3 min | From output file names |
| Which other hosts are involved? | **Y** | 15 min | 3 min | From folder and file names |
| Did the attacker log on to or from other hosts? | **N** | – | – | Security, RDP and WinRM logs |

## Collection and exfiltration

| Investigation question | USN alone | Operator | With AI | Limit, or what answers it instead |
|---|:-:|---|---|---|
| Was data staged, where and when? | **Y** | 15–30 min | 2–5 min |  |
| Which files were taken? | **Y** | 30–60 min | 5 min | File names only, no content or sizes |
| Were archives created? | **Y** | 10 min | 2 min |  |
| Which exfiltration tool was used, and when? | **Y** | 20–30 min | 3–5 min | A bounded window, not each transfer |
| Where did the data go, and how much? | **N** | – | – | Tool config, proxy and firewall logs |
| Were files only opened or read, not copied? | **N** | – | – | The journal does not record reads |

## Command and control

| Investigation question | USN alone | Operator | With AI | Limit, or what answers it instead |
|---|:-:|---|---|---|
| Is there an implant, and where does it beacon? | **N** | – | – | Sysmon, network logs, memory. A quiet implant leaves no records |

## Defence evasion

| Investigation question | USN alone | Operator | With AI | Limit, or what answers it instead |
|---|:-:|---|---|---|
| Were files deleted or securely wiped? | **Y** | 15–30 min | 2–5 min |  |
| Were timestamps forged? | **Y** | 20–30 min | 3 min | Which files and when; the MFT shows the forged values |
| Were event logs cleared, and which? | **Y** | 5–10 min | 1–2 min |  |
| Did antivirus detect or quarantine anything, and when? | **Y** | 10–15 min | 2 min | Times only |
| What malware family is it? | **N** | – | – | Defender log, the sample itself |

## Impact and recovery

| Investigation question | USN alone | Operator | With AI | Limit, or what answers it instead |
|---|:-:|---|---|---|
| Was there mass encryption or renaming (ransomware)? | **Y** | 5–10 min | 1–2 min |  |
| Which attacker files are still on disk to collect? | **Y** | 10–15 min | 2 min |  |
| Can responder activity be separated from attacker activity? | **Y** | 15–30 min | 3 min | By tool names and profile folders |

## Reporting

| Investigation question | USN alone | Operator | With AI | Limit, or what answers it instead |
|---|:-:|---|---|---|
| File-system timeline of the incident | **Y** | 1–2 h | 10–15 min |  |
| File and path indicators for hunting other hosts | **Y** | 20–30 min | 3–5 min |  |
| Network indicators | **N** | – | – | Not in the journal |

## Time to collect (estimates)

| Scenario | From forensic images (v0.0.1) | Live run (not in v0.0.1) |
|---|---|---|
| 1 machine | 10–20 min | about 5 min |
| 10 machines, same room | 2–3 h one after another; 30–45 min on several analysis VMs | 30–60 min, one person with a USB drive |
| 10 machines, remote | same as above, after the images arrive | 15–30 min, pushed in parallel |

- Image times cover mounting with Arsenal Image Mounter, `usnproc_verify` and the usnproc run. They leave out acquiring the image, which is usually hours per disk.
- The run itself is mostly reading a journal of a few dozen MB and resolving paths: minutes, not hours.
- Remote live collection assumes a way to push and run a tool already exists (EDR, Velociraptor, PowerShell remoting). Plan on roughly 130 MB of CSV per 300,000 records before compression.

## Can usnproc run against a live system?

**Not in v0.0.1.** Reading the journal works on a running system, but v0.0.1 reads the machine's identity from the registry hive files, which Windows keeps locked while it runs, so it stops with exit 5 or 6. A live mode is planned.

Available today on a live system: `fsutil usn readjournal C: csv` dumps the journal with no install, but without full paths or the usnproc event format.
