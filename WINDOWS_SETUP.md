# Windows Setup Guide (Java)

This guide will help you build and run the **Java** DPI Engine on Windows. Follow
these steps in order. You only need a JDK; Maven is optional.

---

## Step 1: Install a JDK (Java 17 or newer)

Pick **one** of these:

### Option A: Eclipse Temurin (recommended, free)

1. Go to: https://adoptium.net/temurin/releases/
2. Choose **Version 17** (or newer), **Windows**, **x64**, **JDK**, `.msi`
3. Run the installer. On the "Custom Setup" screen, enable:
   - ✅ **Add to PATH**
   - ✅ **Set JAVA_HOME variable**
4. Finish the install.

### Option B: Oracle JDK

1. Go to: https://www.oracle.com/java/technologies/downloads/
2. Download the Windows x64 Installer for JDK 17+ and run it.
3. (Oracle's installer may not add it to PATH — see Step 2 if `java -version` fails.)

### Verify

Open a **new** Command Prompt or PowerShell and run:

```cmd
java -version
javac -version
```

You should see version `17` (or higher) for both. If you get
`'java' is not recognized`, do Step 2.

---

## Step 2: Add Java to PATH (only if `java -version` failed)

1. Press `Win + R`, type `sysdm.cpl`, press Enter
2. Click **"Advanced"** tab → **"Environment Variables"**
3. Under **System variables**, click **New** and add:
   - Variable name: `JAVA_HOME`
   - Variable value: your JDK folder, e.g. `C:\Program Files\Java\jdk-17`
     (or wherever it installed — for example `C:\Program Files\Eclipse Adoptium\jdk-17...`)
4. Find **Path**, click **Edit** → **New**, and add:
   ```
   %JAVA_HOME%\bin
   ```
5. Click OK on all windows.
6. **Open a new terminal** (PATH changes don't apply to already-open windows) and
   run `java -version` again.

---

## Step 3: Get the project

Open a terminal and change into the project folder, e.g.:

```cmd
cd C:\path\to\Packet_analyzer
```

You should see `README.md`, `WINDOWS_SETUP.md`, `test_dpi.pcap`, and the `java`
folder.

---

## Step 4: Build

### Option A: Plain JDK (no Maven needed)

```cmd
cd java
dir /s /b src\*.java > sources.txt
javac -d out @sources.txt
```

If it succeeds, the compiled classes are in `java\out`.

### Option B: Maven (produces a runnable jar)

1. Install Maven: https://maven.apache.org/install.html
   (download the binary zip, extract it, and add its `bin` folder to PATH like in Step 2).
2. Verify: `mvn -version`
3. Build:
   ```cmd
   cd java
   mvn package
   ```
   This creates `java\target\dpi-engine.jar`.

---

## Step 5: Run

> **Box characters look garbled?** The reports use Unicode box-drawing characters.
> In Windows `cmd`/PowerShell, add `-Dstdout.encoding=UTF-8` to the `java` command
> (shown below). On JDK 18+ this makes the output render correctly.

### If you built with plain JDK (Option A):

```cmd
cd java
java -Dstdout.encoding=UTF-8 -cp out com.dpi.app.MultiThreadedDpiMain ..\test_dpi.pcap output.pcap
```

### If you built with Maven (Option B):

```cmd
cd java
java -Dstdout.encoding=UTF-8 -jar target\dpi-engine.jar ..\test_dpi.pcap output.pcap
```

### Choosing a program

There are five entry points. Replace the class name after `-cp out`:

| Class | What it does |
|-------|--------------|
| `com.dpi.app.MultiThreadedDpiMain` | Multi-threaded DPI engine (default jar main) |
| `com.dpi.app.SimpleDpiMain` | Single-threaded DPI engine |
| `com.dpi.app.EngineDpiMain` | "Enterprise" engine (wildcard domains, rules files) |
| `com.dpi.app.PacketAnalyzerMain` | Prints a summary of each packet |
| `com.dpi.app.SimpleSniMain` | Minimal SNI extraction test |

### With blocking rules

```cmd
java -Dstdout.encoding=UTF-8 -cp out com.dpi.app.MultiThreadedDpiMain ..\test_dpi.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50
```

### Custom thread count

```cmd
java -cp out com.dpi.app.MultiThreadedDpiMain ..\test_dpi.pcap output.pcap --lbs 4 --fps 4
```

---

## Option: Using Visual Studio Code

1. Install VS Code: https://code.visualstudio.com/
2. Install the **Extension Pack for Java** (by Microsoft) from the Extensions panel (`Ctrl+Shift+X`).
3. **File → Open Folder** → select the `java` folder.
4. VS Code detects the Maven project automatically. Open any class in
   `src\main\java\com\dpi\app\`, and use the **Run** ▷ button above `main(...)`.
5. To pass arguments, open **Run → Open Configurations** and add an `args` entry,
   or run from the integrated terminal (`` Ctrl+` ``) using the `java` commands above.

---

## Option: Using WSL (Windows Subsystem for Linux)

If you prefer Linux:

```bash
sudo apt update
sudo apt install -y openjdk-17-jdk maven   # maven optional

# Windows files are under /mnt/c/
cd /mnt/c/path/to/Packet_analyzer/java
find src -name '*.java' > sources.txt
javac -d out @sources.txt
java -cp out com.dpi.app.MultiThreadedDpiMain ../test_dpi.pcap output.pcap
```

---

## Troubleshooting

### Error: `'java' is not recognized` / `'javac' is not recognized`

**Cause:** JDK not installed or not on PATH.
**Fix:** Do Step 1, then Step 2, then open a **new** terminal.

### `java -version` shows a different version than `javac -version`

**Cause:** A separate JRE is on PATH ahead of your JDK.
**Fix:** Make sure `%JAVA_HOME%\bin` is listed **before** any other Java entry in
the Path variable, then open a new terminal.

### Error: `release version 17 not supported`

**Cause:** Your `javac` is older than 17.
**Fix:** Install JDK 17+ (Step 1). Confirm with `javac -version`.

### The report's box characters show as `?` or mojibake

**Cause:** The console isn't using UTF-8.
**Fix:** Add `-Dstdout.encoding=UTF-8` to the `java` command (Step 5). You can also
run `chcp 65001` in `cmd` first to switch the code page to UTF-8.

### Error: Could not open file / Invalid PCAP magic number

**Cause:** Wrong path to the input file, or the file isn't a valid `.pcap`.
**Fix:** Check the path (use `..\test_dpi.pcap` when running from inside `java`).
If `test_dpi.pcap` is missing, regenerate it: `python generate_test_pcap.py`
(requires Python).

### Error: Cannot open output file

**Cause:** The output file is open in another program (e.g. Wireshark), or you
lack write permission in the folder.
**Fix:** Close the other program, or pick a different output name:
```cmd
java -cp out com.dpi.app.MultiThreadedDpiMain ..\test_dpi.pcap result.pcap
```

---

## Quick Reference

### Build

| Method | Command (from `java\`) |
|--------|------------------------|
| **Plain JDK** | `dir /s /b src\*.java > sources.txt` then `javac -d out @sources.txt` |
| **Maven** | `mvn package` |

### Run

```cmd
:: Basic run (plain-JDK build)
java -Dstdout.encoding=UTF-8 -cp out com.dpi.app.MultiThreadedDpiMain ..\test_dpi.pcap output.pcap

:: Basic run (Maven jar)
java -Dstdout.encoding=UTF-8 -jar target\dpi-engine.jar ..\test_dpi.pcap output.pcap

:: With blocking
java -cp out com.dpi.app.MultiThreadedDpiMain ..\test_dpi.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50

:: Custom thread count
java -cp out com.dpi.app.MultiThreadedDpiMain ..\test_dpi.pcap output.pcap --lbs 4 --fps 4
```

---

## Getting Wireshark Captures

To test with real traffic:

1. Download Wireshark: https://www.wireshark.org/download.html
2. Install and open Wireshark.
3. Select your network interface (usually "Wi-Fi" or "Ethernet").
4. Browse some websites for 30 seconds.
5. Press the red square to stop capture.
6. **File → Save As** → choose "Wireshark/tcpdump/... - pcap".
7. Save as `my_capture.pcap`.
8. Run the DPI engine on it:
   ```cmd
   java -cp out com.dpi.app.MultiThreadedDpiMain my_capture.pcap filtered.pcap
   ```

---

## Need Help?

1. Make sure you followed EVERY step (don't skip any!).
2. Confirm `java -version` and `javac -version` both report 17+.
3. Check the Troubleshooting section above.
4. Try WSL — it's often the most reliable for Linux-style workflows.

Good luck! 🚀
