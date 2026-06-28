# How to Run & Test the DPI Engine — Step by Step

This is a beginner-friendly guide to running and testing the app on **Windows
(PowerShell)**. Every step says **what to type** and **what it does**, so you can
follow along even if you've never used the command line.

---

## First, understand what this app does (important!)

This app is **not** a firewall and does **not** block websites in your real
browser. It is an **offline analyzer**:

1. It reads a **recording** of network traffic — a `.pcap` file (the kind the
   Wireshark tool saves).
2. It figures out **which websites/apps** the traffic belongs to — even HTTPS,
   because the website name leaks in plaintext during the TLS handshake (the
   "SNI").
3. It can **filter out** the apps/sites you choose and write a **cleaned copy**
   of the recording.
4. It prints a **report** of what it found and what it removed.

So "blocking YouTube" means *removing YouTube's packets from the output file* —
not stopping YouTube in Chrome. The sample recording `test_dpi.pcap` is provided
for you to test with.

---

## Prerequisites

- **Java 17 or newer** must be installed (the app is written in Java).
- You are using **Windows PowerShell**.
- The files `test_dpi.pcap` and `java\target\dpi-engine.jar` already exist in
  this folder (they ship with the project — nothing to build).

---

## Step 0 — Open PowerShell in this folder

Your PowerShell prompt must end with `\Packet_analyzer>`. If it doesn't, run:

```powershell
cd C:\Users\deboj\OneDrive\Desktop\Resume_Projetcs\packet-analyzer\Packet_analyzer
```

**What it does:** moves PowerShell into the project folder so the short file
names used below (`test_dpi.pcap`, `java\target\dpi-engine.jar`) are found.

> If you put the project somewhere else, use *your* path instead.

---

## Step 1 — Check Java is installed

```powershell
java -version
```

**What it does:** confirms Java is present and on your PATH.
**Expected:** a line like `java version "26..."` (any 17+ is fine).
**If you see** `'java' is not recognized` → Java isn't installed or not on PATH.
See `WINDOWS_SETUP.md` for how to install it.

---

## Step 2 — Make the report display correctly (one-time per window)

The report is drawn with box characters (`╔═══╗`). On a fresh PowerShell window
these can show up as garbage like `ΓòÉΓòÉ`. Run **both** of these once:

```powershell
chcp 65001
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
```

**What they do:**
- `chcp 65001` switches the window to the UTF-8 code page.
- `[Console]::OutputEncoding = ...` tells PowerShell to **read** the app's
  output as UTF-8 (this is the part that actually fixes the boxes).

> This is purely cosmetic. If the borders still look odd (e.g. your terminal
> font lacks box characters), **ignore them** — all the numbers, app names, and
> domains in the report are still correct.

---

## Step 3 — Run the app normally (no blocking)

```powershell
java '-Dstdout.encoding=UTF-8' -jar java\target\dpi-engine.jar test_dpi.pcap result.pcap
```

**What it does:** reads the sample recording `test_dpi.pcap`, analyzes every
packet, and writes a filtered copy named `result.pcap`. Because you blocked
nothing, nothing is removed.

**The three arguments explained:**

| Part | Meaning |
|------|---------|
| `'-Dstdout.encoding=UTF-8'` | Makes the app print UTF-8 (keep the quotes in PowerShell). |
| `-jar java\target\dpi-engine.jar` | The program to run (the prebuilt app). |
| `test_dpi.pcap` | **Input** file to analyze. |
| `result.pcap` | **Output** file to create (the filtered copy). |

**Expected in the report:**
- `Total Packets: 77`
- `Forwarded:     77`
- `Dropped:        0`  ← nothing blocked
- A **Detected Domains** list mapping each site to its app, e.g.
  `www.youtube.com -> YouTube`, `www.netflix.com -> Netflix`.

**Why this matters:** it proves the app can read the file and correctly
identify which websites the traffic belongs to — even the encrypted HTTPS ones.

---

## Step 4 — Run again, this time blocking YouTube

```powershell
java '-Dstdout.encoding=UTF-8' -jar java\target\dpi-engine.jar test_dpi.pcap result.pcap --block-app YouTube
```

**What it does:** same as Step 3, but `--block-app YouTube` tells it to remove
YouTube traffic from the output file.

**Expected:**
- Near the top: `[Rules] Blocked app: YouTube`
- `Forwarded: 76`
- `Dropped:    1`  ← the YouTube packet was removed ✅

**Why this matters:** the dropped count went from 0 to 1. That one packet was
YouTube, and it is now missing from `result.pcap`. That is the blocking working.

> Note: YouTube may still appear in the "Application Breakdown" list — that
> section counts what was **found in the input**. The proof of blocking is the
> `Dropped: 1` and its absence from the output (see Step 5).

---

## Step 5 — Prove the YouTube traffic is really gone

```powershell
java '-Dstdout.encoding=UTF-8' -jar java\target\dpi-engine.jar result.pcap check.pcap
```

**What it does:** runs the app on the **output** file from Step 4
(`result.pcap`) instead of the original, so you can see what survived filtering.

**Expected:**
- `Total Packets: 76`  ← one fewer than the original 77
- In the **Detected Domains** list, `www.youtube.com` is **no longer there**.

**Why this matters:** it confirms the block actually removed YouTube from the
file — not just claimed it would.

---

## Step 6 — (Optional) Other ways to block

Block a website by name (matches anywhere in the domain):

```powershell
java '-Dstdout.encoding=UTF-8' -jar java\target\dpi-engine.jar test_dpi.pcap result.pcap --block-domain facebook
```

Block a source IP address:

```powershell
java '-Dstdout.encoding=UTF-8' -jar java\target\dpi-engine.jar test_dpi.pcap result.pcap --block-ip 192.168.1.50
```

Stack several rules at once:

```powershell
java '-Dstdout.encoding=UTF-8' -jar java\target\dpi-engine.jar test_dpi.pcap result.pcap --block-app YouTube --block-app TikTok --block-domain facebook
```

**What it does:** you can combine as many `--block-app`, `--block-domain`, and
`--block-ip` rules as you like. Each one removes more traffic, and `Dropped`
goes up accordingly.

**All blocking options:**

| Option | Meaning |
|--------|---------|
| `--block-app <name>` | Block an app (YouTube, Facebook, TikTok, Netflix, …). |
| `--block-domain <text>` | Block any site whose name contains this text. |
| `--block-ip <ip>` | Block all traffic from this source IP. |
| `--lbs <n>` | Number of load-balancer threads (default 2). |
| `--fps <n>` | Fast-path threads per load balancer (default 2). |

---

## Step 7 — Clean up the files you created

```powershell
Remove-Item result.pcap, check.pcap -ErrorAction SilentlyContinue
```

**What it does:** deletes the output files made during testing. They are
disposable — you can regenerate them anytime by re-running the app. Only
`test_dpi.pcap` (the input) needs to stay.

---

## Quick summary

| Step | Command does | What you learn |
|------|--------------|----------------|
| 0 | `cd` into the folder | Commands find the files |
| 1 | `java -version` | The app can run |
| 2 | `chcp` + `OutputEncoding` | Report displays cleanly |
| 3 | Run, no block | App reads & identifies traffic |
| 4 | Run with `--block-app YouTube` | Blocking removes packets |
| 5 | Run on the output file | The block really worked |
| 6 | Other block options | How to filter more |
| 7 | Delete outputs | Keep the folder tidy |

**The heart of the test is Steps 3 → 4 → 5: identify → block → confirm it's
gone.**

---

## Other programs in this project (optional)

The default jar runs the multi-threaded engine. You can also run other entry
points by class name, pointing at the compiled classes in `java\target\classes`:

```powershell
# Single-threaded version of the same engine
java '-Dstdout.encoding=UTF-8' -cp java\target\classes com.dpi.app.SimpleDpiMain test_dpi.pcap result.pcap --block-app YouTube

# Print a summary of the first 10 packets
java '-Dstdout.encoding=UTF-8' -cp java\target\classes com.dpi.app.PacketAnalyzerMain test_dpi.pcap 10

# Minimal test that just prints the domains (SNIs) it finds
java '-Dstdout.encoding=UTF-8' -cp java\target\classes com.dpi.app.SimpleSniMain test_dpi.pcap
```

---

## Troubleshooting

**`'java' is not recognized`**
Java isn't installed or not on PATH. See `WINDOWS_SETUP.md`, then open a **new**
PowerShell window.

**`Unable to access jarfile ...`**
You're in the wrong folder, or the path is wrong. Make sure your prompt ends
with `\Packet_analyzer>` and the path is `java\target\dpi-engine.jar` (no extra
`Packet_analyzer\` in front).

**`Could not find or load main class .encoding=UTF-8`**
You forgot the quotes around the `-D` flag. In PowerShell it **must** be written
as `'-Dstdout.encoding=UTF-8'` (with single quotes).

**The report borders look like `ΓòÉΓòÉ`**
Run the two commands in Step 2. If it persists, it's just your terminal font —
the report content is still correct; ignore the border symbols.

**`Invalid PCAP magic number`**
The input file isn't a real `.pcap`. Use `test_dpi.pcap`, or a capture saved
from Wireshark as `pcap` format.

**I can't open a `.pcap` file by double-clicking it**
That's normal — `.pcap` files are binary network recordings, not documents. To
view them visually, install **Wireshark** (https://www.wireshark.org). Otherwise
just let this app read them and print the report.

---

## See also

- `README.md` — full explanation of how the engine works (packet parsing, SNI
  extraction, blocking, multi-threading).
- `WINDOWS_SETUP.md` — installing Java/Maven on Windows.
- `java\README.md` — developer notes and the list of entry points.
