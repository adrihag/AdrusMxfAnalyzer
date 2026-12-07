# AdrusMxfAnalyzer

Command-line tool that checks the integrity of an **MXF** file and produces an **HTML report** that a customer can read (plain-language verdict, errors located by timecode and file offset), plus a **JSON** report for machines.

## Dependencies

| Dependency | Version | Role | Installation |
|---|---|---|---|
| **Python** | >= 3.8 | runs the script (standard library only, no `pip install`) | https://www.python.org/downloads/ |
| **ffmpeg** + **ffprobe** | >= 5 (tested with 9.0) | stream reading, packet continuity, full decode | Windows: `winget install Gyan.FFmpeg` / macOS: `brew install ffmpeg` / Linux: `apt install ffmpeg` |

`ffmpeg` and `ffprobe` must be in the `PATH`, otherwise use `--tools-dir "C:\path\to\ffmpeg\bin"`.
The MXF structure (partitions, index, essence) is read directly by the script, MXFInspect is not required.

## Automatic installation (Windows, no administrator rights)

Double-click `install.cmd` (or run `powershell -ExecutionPolicy Bypass -File install.ps1`). The script:

1. looks for Python 3.8+; if missing, installs it with `winget install Python.Python.3.12 --scope user`;
2. looks for `ffmpeg`/`ffprobe`; if missing, runs `winget install Gyan.FFmpeg`, and as a last resort downloads the gyan.dev "essentials" build;
3. copies the tool to `%LOCALAPPDATA%\AdrusMxfAnalyzer` and generates an `analyze.cmd` launcher (paths frozen at install time);
4. adds a **right-click menu on `.mxf` files** (`HKCU` key, no admin rights): "Analyze with AdrusMxfAnalyzer" and "quick analysis (no decoding)".

On Windows 11 the entry is under "Show more options" (or Shift + right-click). The HTML report is written next to the MXF and opens automatically.
Clean machine requirement: Windows 10/11 with `winget` (App Installer). Without winget, the script says so and gives the Python download link.
Options: `-NoContextMenu` (no right-click entry) / `-Uninstall` (removes the menu and the folder; Python and ffmpeg are kept).

## Command-line usage

```
python AdrusMxfAnalyzer.py file.mxf [-o output_folder] [--no-decode] [--no-hash] [--open] [--tools-dir DIR]
```

- `-o`: report folder (default: next to the MXF) -> `<name>_report.html` and `<name>_report.json`
- `--no-decode`: skip the full decode (much faster, less thorough)
- `--open`: open the report when done
- `--no-hash`: skip the SHA-256 (otherwise included in the report to identify the file)

Exit code: `0` intact / `1` intact with reservations / `2` anomalies (usable in scripts/CI).

## What is checked

| Area | Checks |
|---|---|
| **Structure** | complete KLV walk, truncation, unreadable bytes, partitions (header/body/footer, closed/complete state, `ThisPartition`/`PreviousPartition` chaining, `FooterPartition`), Random Index Pack |
| **Essence** | frames missing vs the index/declared duration, located by body partition; number of picture/sound elements per track, location of the content package where a track is missing, zero-length elements |
| **Index** | segments present, continuity, total edit units = number of pictures |
| **Video** | missing frames (PTS gaps, with timecode; skipped when the index is inconsistent), duplicates, DTS, frame count vs duration, abnormally small frames, corrupt packets |
| **Audio** | continuity of each track (gaps/overlaps), duration aligned with the video |
| **Decoding** | full decode of all tracks, ffmpeg errors, decoded frames = frames present |

The report classifies each check as `OK` / `INFO` / `WARN` / `FAIL` with an explanation, then lists the located issues (time, timecode, offset in the file).

## Limitations

- Offsets are in bytes from the start of the header partition.
- Report timecodes are derived from the start timecode read by ffprobe (00:00:00:00 otherwise); continuity of the timecode track itself is not checked.
- "Abnormally small frame" is a hint (very compressible black frames), not an error.
- ffmpeg messages do not always include a position: they are listed without timecode.
