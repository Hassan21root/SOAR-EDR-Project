# SOAR-EDR Home Lab: Automated Credential-Dumping Detection & Response

A self-built home-lab SOC project combining **LimaCharlie** (EDR), a **Tines 3B** AI-built
SOAR workflow, and **Slack** to detect a credential-dumping technique on a real
**Windows 7 virtual machine**, and respond to it with an analyst-in-the-loop isolation
action — end to end, with no cloud-hosted lab VM.

Along the way, I made three deliberate build decisions that shaped the final project
(explained below): using my own real Windows 7 VM instead of a disposable cloud VM, a
native Windows technique instead of a third-party credential-dumping tool, and an
AI-chat-built SOAR workflow (Tines 3B) instead of a classic drag-and-drop canvas.

---

## 1. Why this project

As a SOC analyst candidate, I wanted hands-on proof — not just theory — that I can:

- Stand up and configure an EDR sensor on a real endpoint
- Write a custom detection rule for a known attacker technique (MITRE ATT&CK)
- Wire that detection into an automated SOAR workflow (alerting + response)
- Review an alert like a real analyst, make a judgment call, and trigger a response action
- Document the whole thing clearly enough for someone else to review

## 2. Architecture

This is the actual implemented architecture, diagrammed directly from the final
working build:

![Actual SOAR-EDR workflow architecture](screenshots/01-architecture-actual-workflow-diagram.png)

- **Windows 7 VM** — attacker activity simulated with `reg save HKLM\SAM` / `HKLM\SYSTEM`
- **LimaCharlie EDR** — a custom D&R rule fires on that command line (MITRE ATT&CK T1003.002)
- **Tines 3B** — receives the detection via a LimaCharlie Webhook Output
- **Send Slack Alert** — posts the alert (host, process, parent process, IPs) to `#alerts`
- **Response Console** — a 3B web page where the analyst reviews the alert
- **Analyst decision** — Isolate host, or Dismiss
- **Isolate host** — if isolating, 3B calls the LimaCharlie isolation API directly
- **Slack confirmation** — the decision, analyst identity, and note are posted back to `#alerts`

The real, published workflow builder view (same logic, as it actually looks in Tines
3B) is shown later in this document (see "The SOAR workflow (Tines 3B)").

### Key build decisions

| Decision point | What I went with | Why |
|---|---|---|
| Lab target | My own **Windows 7** VM (Home Basic, SP1, 32-bit) instead of a disposable cloud VM | Wanted to prove the lab works on hardware/VMs I actually own, and to deal with real legacy-OS constraints a working analyst might meet |
| Attack simulation | Native Windows LOLBin: `reg save HKLM\SAM` / `reg save HKLM\SYSTEM` instead of a third-party credential-dumping tool | The tool I tried first wasn't compatible with this 32-bit Windows 7 VM, and setting up a modern-enough environment on this legacy OS just to run it wasn't practical; instead I used a built-in Windows binary already covered by MITRE ATT&CK **T1003.002** (OS Credential Dumping: Security Account Manager) |
| SOAR platform | **Tines 3B** (Tines's AI-chat-driven workflow builder) instead of a classic drag-and-drop canvas | My Tines account only had 3B provisioned, not a classic Stories-style canvas; built the entire workflow conversationally instead |

## 3. Environment prep: getting a legacy Windows 7 VM talking TLS 1.2

Windows 7 out of the box can't speak TLS 1.2, which the LimaCharlie installer/agent
needs. Before the EDR sensor would even install, the VM needed:

1. **Service Pack 1** and the **32-bit** OS confirmed:

   ![Windows 7 system info](screenshots/02-windows7-vm-system-info.png)

2. **KB3140245** (adds TLS 1.1/1.2 support to WinHTTP) installed — transferred into the
   VM over plain HTTP from a local Python `http.server` on the host, since the VM
   couldn't yet reach HTTPS sites that require TLS 1.2 (chicken-and-egg problem).
3. The registry fix in [`setup/enable-tls12-win7.reg`](setup/enable-tls12-win7.reg)
   applied, which:
   - Enables the TLS 1.2 client/server protocol in Schannel
   - Sets WinHTTP's `DefaultSecureProtocols` to offer TLS 1.1/1.2
   - Forces .NET Framework 4 to use the OS-default (strong) TLS versions

Once that was in place, the LimaCharlie agent installed and the sensor came online:

![LimaCharlie agent installed](screenshots/03-limacharlie-sensor-installed.png)
![LimaCharlie service running](screenshots/04-limacharlie-sensor-service.png)
![Sensor online in LimaCharlie](screenshots/05-limacharlie-sensors-online.png)
![Sensor detail confirming TLS fix worked](screenshots/06-limacharlie-sensor-overview-tls-fix-confirmed.png)

## 4. Picking (and pivoting) the detection scenario

First attempt: run a dedicated third-party credential-dumping tool on the VM to
simulate the attack. That didn't pan out — the build I had wasn't compatible with this
32-bit Windows 7 VM, and getting a modern-enough environment running on such an old OS
just to use it wasn't a practical path.

Rather than sink time into forcing an old environment to run tooling it wasn't really
built for, I pivoted to a native technique that needs nothing extra installed, and
maps to a real, named ATT&CK technique:

> **MITRE ATT&CK T1003.002 — OS Credential Dumping: Security Account Manager**
> `reg save HKLM\SAM <file>` and `reg save HKLM\SYSTEM <file>` dump the registry
> hives that hold local password hashes, so they can be cracked offline.

### What these commands actually do, and how a real attacker uses them

```
reg save HKLM\SAM    C:\Users\user\Desktop\sam.hive
reg save HKLM\SYSTEM C:\Users\user\Desktop\system.hive
```

**What's in each hive:**
- **`HKLM\SAM`** (Security Account Manager) stores every local Windows account's
  password, but never in plaintext — it holds **NTLM password hashes**, encrypted with
  a key derived from the machine's "boot key."
- **`HKLM\SYSTEM`** stores that **boot key**. On its own, the SAM hive is useless; you
  need the SYSTEM hive alongside it to decrypt the hashes inside SAM.

**Why `reg save` specifically, and not just copying the files:** while Windows is
running, the actual hive files on disk (`C:\Windows\System32\config\SAM` and `...\SYSTEM`)
are locked by the OS and can't simply be copied. `reg.exe` is a legitimate,
built-in Windows tool, and its `save` option asks the Registry API itself to write out
a point-in-time snapshot of a live hive to a standalone file — no file-copy lock to
fight, and no extra tool to download. This is exactly what's meant by a **"Living off
the Land Binary" (LOLBin)**: attackers prefer tools that already exist on the target
machine, because dropping a new executable is one more thing for antivirus or EDR to
flag, while running a built-in Windows binary looks, at a glance, like normal
administration.

**Why an attacker would want this at all:** this command requires local
Administrator/SYSTEM rights, so an attacker only reaches for it *after* they've
already gained elevated access to a machine. From there, the real goal is lateral
movement and further compromise:
1. The attacker runs `reg save` to get `sam.hive` and `system.hive` onto disk.
2. They exfiltrate both files off the machine (copy them out, upload them, etc.).
3. On their own system, offline tools (e.g. Impacket's `secretsdump.py`, or Mimikatz's
   `lsadump::sam`) use the boot key in `system.hive` to decrypt the hashes in
   `sam.hive`, recovering the NTLM hash for every local account on that machine.
4. Those hashes can be cracked offline (e.g. with Hashcat) to recover plaintext
   passwords, or used directly in a **Pass-the-Hash** attack — authenticating as that
   user on other machines without ever needing the plaintext password at all, which is
   how a single compromised workstation can turn into compromise of many machines
   across a network.

**Why this is a good thing to detect:** there is essentially no routine, everyday
reason for `reg.exe` to be saving the SAM or SYSTEM hive out to a user's Desktop on an
ordinary workstation. Legitimate hive backups happen through very different,
infrequent, planned administrative procedures — not as an ad hoc interactive command.
That makes this specific command-line pattern a narrow, high-confidence signal with
very few false positives, which is exactly why it's a good first detection rule to
build: it's realistic, it maps to a named ATT&CK technique real attackers actually use,
and it's unambiguous enough that an analyst reviewing the alert can be confident it's
worth investigating.

## 5. The detection rule

Full rule: [`detections/sam-system-hive-dump.yaml`](detections/sam-system-hive-dump.yaml)

It fires on a `reg.exe` process whose command line contains `save` and either
`HKLM\SAM` or `HKLM\SYSTEM`, and reports a detection named
**"HackTool - Registry Credential Hive Dump (SOAR-EDR)"**.

The LimaCharlie API key used by the automation downstream was scoped to the
**minimum permission needed** (`sensor` read/write only, to support isolation) rather
than granted broad access — basic least-privilege hygiene:

![LimaCharlie API key scoped to least privilege](screenshots/07-limacharlie-api-key-least-privilege.png)

## 6. The SOAR workflow (Tines 3B)

Built conversationally in **Tines 3B**, Tines's newer AI-chat-driven workflow builder,
rather than the classic drag-and-drop "Stories" canvas. The published workflow:

![3B SOAR workflow diagram](screenshots/08-3b-soar-workflow-diagram.png)

- **Receive detection** — LimaCharlie Webhook Output posts every new detection to 3B
- **Send Slack alert** — posts a SOC-style alert to `#alerts`, including host, user,
  internal/external IP, sensor ID, process + parent process (name, PID, file path,
  command line), and a link back into LimaCharlie
- **Response console** — a page only space members can open, showing the same detail
  plus **Isolate host** / **Dismiss** buttons and a free-text analyst note
- **Isolate host** — on "Isolate", calls the LimaCharlie isolation API for that sensor
- A confirmation is posted back to Slack recording who decided what, and when

Confirmation that this was published to the live (non-draft) version:

![3B workflow published to live](screenshots/09-3b-workflow-published-live.png)

## 7. End-to-end test: simulated attack → alert → analyst decision → isolation

**Simulated attacker activity** on the Windows 7 VM — dumping both hives while a
continuous ping confirms the host has normal network connectivity beforehand:

![Attack simulation: reg save + ping test](screenshots/11-attack-simulation-regsave-and-ping-test.png)

**Real Slack alert**, posted automatically the moment the detection fired, with the
full process/parent-process/host detail the workflow was built to carry:

![Slack EDR alert with full fields](screenshots/10-slack-edr-alert-full-fields.png)

**Analyst review** in the 3B Response Console — same detail, plus the decision
controls:

![EDR Response Console](screenshots/12-edr-response-console-review.png)

**Decision made** — isolate the host — and the outcome posted back to Slack with the
analyst's identity and note:

![Slack isolation decision confirmation](screenshots/13-slack-isolation-decision-confirmation.png)

**LimaCharlie reflecting the isolation request** against the sensor:

![Sensor awaiting isolate](screenshots/14-limacharlie-sensor-awaiting-isolate.png)

**Detection marked Isolated**, with the full audit trail (who decided, what note they
left, when the isolation was queued) preserved on the detection record:

![Detection marked isolated](screenshots/15-detection-marked-isolated.png)
![Full detection audit trail](screenshots/16-full-detection-audit-trail.png)

## 8. Known limitation (documented honestly)

On this particular Windows 7 VM, the sensor's **Network Access** status stayed at
**"Awaiting Isolate"** rather than progressing to **"Isolated"**, and outbound traffic
(e.g. `ping`) continued to succeed even after a Force Sync and a full VM reboot. The
isolation *request* is confirmed working end-to-end (LimaCharlie accepts and queues
it, and the whole chain above — detection, alerting, analyst decision, and the API
call — is proven correct); what's not yet confirmed is host-level enforcement on this
specific legacy VM.

Leading hypothesis: Windows 7 by default lacks SHA-2 code-signing support
(`KB4490628` servicing-stack update + `KB4474419`), which some kernel-level security
drivers require in order to load. This is the next thing to verify (Event Viewer /
Device Manager driver-load errors) if the lab is revisited.

I'm documenting this rather than hiding it — in a real SOC, confirming that a
containment action actually took effect (not just that it was "sent") is exactly the
kind of verification step an analyst is expected to perform.

## 9. Tooling / stack

- **EDR:** [LimaCharlie](https://limacharlie.io) — free tier, 2 sensors
- **SOAR:** [Tines 3B](https://www.tines.com) — free "Explore" tier
- **Alerting:** Slack (custom bot app, `chat:write` scope only)
- **Target host:** Windows 7 Home Basic SP1, 32-bit (VM)
- **Technique simulated:** MITRE ATT&CK T1003.002 — OS Credential Dumping: SAM

## 10. Repo contents

```
SOAR-EDR-Project/
├── README.md                                    <- this file
├── detections/
│   └── sam-system-hive-dump.yaml                <- LimaCharlie D&R rule
├── setup/
│   └── enable-tls12-win7.reg                     <- Windows 7 TLS 1.2 registry fix
├── docs/
│   └── SOAR-EDR-Project-Report.pdf               <- full written report w/ screenshots
└── screenshots/                                   <- all screenshots referenced above
```

## 11. Author

**Hassan Adel** — built as a hands-on SOC analyst portfolio project.
