# PatchWatch

A desktop vulnerability and patch advisor for **Linux** and **Windows**. PatchWatch checks your computer against published vulnerability data and tells you which patches to install, starting with the most urgent.

It's one Python file that needs only the standard library (Python 3.8+ with Tkinter). It **never installs anything**: it only reads information and recommends commands.

![Findings](docs/screenshot-findings.png)

## Features

- **Linux**
  - Debian, Ubuntu, Mint and Alpine: every installed package is checked against [OSV.dev](https://osv.dev), which collects the Debian, Ubuntu and Alpine security trackers.
  - RHEL, Fedora, Rocky and Alma: security advisories from `dnf`/`yum updateinfo`.
  - openSUSE and SLES: security patches from `zypper`.
  - Arch: `arch-audit`.
  - Checks whether a reboot or a newer kernel is pending.
- **Windows**
  - Missing updates from Windows Update, with their CVEs.
  - Microsoft's Patch Tuesday data ([MSRC](https://msrc.microsoft.com/update-guide)) compared against your exact build to find unpatched CVEs.
  - Warns if your Windows version no longer gets security updates.
  - Outdated third-party apps via `winget`.
- **Prioritisation:** each finding you can fix is ranked P1 (urgent) to P4 (low). The ranking uses:
  - your distribution's own rating (Debian urgency, Ubuntu priority), falling back to generic CVSS scores
  - the [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog
  - [FIRST EPSS](https://www.first.org/epss/) exploit-likelihood scores
- **Watch list:** issues with no fix released yet are kept separate from the to-do list. Issues your distribution rates "unimportant" are hidden unless you ask for them.
- **Recommended actions:** the exact commands to run (`apt`, `dnf`, `zypper`, `pacman`, `winget`, Windows Update), with a button to copy them all.
- **Background checks:** scheduled scans using Task Scheduler, a systemd user timer or cron, with desktop notifications when a new issue appears.
- **Reports:** export to HTML, CSV or JSON.

## Getting started

### Windows
1. Install Python from [python.org](https://www.python.org/downloads/); it includes Tkinter.
2. Run:
   ```
   python patchwatch.py
   ```

### Linux
1. Install Tkinter if it's missing:
   - Ubuntu/Debian: `sudo apt install python3-tk`
   - Fedora: `sudo dnf install python3-tkinter`
   - Arch: `sudo pacman -S tk`
2. Run:
   ```
   python3 patchwatch.py
   ```

Then click **Scan now**.

> Tip: refresh your package lists first (e.g. `sudo apt update`), so PatchWatch knows about the newest fixes.

## Reading the results

| Card / label | Meaning | What to do |
|---|---|---|
| **Updates to install (fixes N issues)** | Package updates waiting on this machine, and how many known vulnerabilities they fix | Run the command on the **Recommended actions** tab, usually one `apt upgrade` |
| **P1 Urgent** | Actively exploited, or critical and likely to be exploited soon | Install the fix today |
| **P2 High / P3 Medium / P4 Low** | Fixable issues by severity | Covered by the same update |
| **Exploited in the wild** | On CISA's list of vulnerabilities confirmed to be used in attacks (or flagged by Microsoft) | Fix first; if there's no fix, consider removing or disabling the software |
| **Watch** | No fix released for your system yet | Nothing to install. Keep updating; it gets fixed when a patch arrives |
| **Minor** (hidden by default) | Your distribution rates it unimportant, often because it doesn't affect how the package is built | No action needed |

A typical Linux machine has thousands of known CVEs on record, which is normal. What matters is installing available updates promptly and paying attention to anything marked urgent or exploited.

**Copying:** select rows in a table and press **Ctrl+C**, or right-click for more options (copy ID, copy fix command, copy all rows). Text panes can be selected and copied the same way.

## Command line

```
python3 patchwatch.py --cli                 # text report, no window
python3 patchwatch.py --html report.html    # also --csv / --json
python3 patchwatch.py --cli --all           # include the watch list and minor items
```

The `--cli` exit code is `1` when an urgent issue with a fix is found, which is handy in scripts.

## Background checks

Move `patchwatch.py` to a permanent folder first, because the schedule remembers its location. Then use the **Background checks…** button, or:

```
python3 patchwatch.py --install-schedule 6   # every 6 hours, plus shortly after start-up
python3 patchwatch.py --schedule-status
python3 patchwatch.py --notify-level 1       # notify about urgent issues only (default: urgent and high)
python3 patchwatch.py --test-notification
python3 patchwatch.py --uninstall-schedule
```

- **Notifications:** the first background check records what's already there. After that, you're notified only about issues that are new.
- **Reports and log:** each check saves the latest report and a log in the data folder (shown in the app's **System** tab).
- **Linux:** notifications need `notify-send` (`libnotify-bin`), and checks run while you're logged in.

![Background checks](docs/screenshot-background.png)

## How it works

| Platform | Package data | Vulnerability source |
|---|---|---|
| Debian, Ubuntu, Mint | `dpkg-query` (source packages) | OSV.dev |
| Alpine | `apk list` | OSV.dev |
| RHEL family, Fedora | `rpm` | `dnf updateinfo` |
| openSUSE, SLES | `rpm` | `zypper list-patches` |
| Arch | `pacman -Q` | `arch-audit` |
| Windows | Registry, `Get-HotFix`, Windows Update API | MSRC CVRF API, Windows Update |

All findings are then enriched with CISA KEV and EPSS data. Downloads are cached for a few hours; delete the `cache` folder inside the data folder to force fresh data.

## Limitations

- Results are only as current as the sources: your distribution's trackers, Microsoft's data and your local package lists.
- On Windows, only the operating system is matched against Patch Tuesday data. Office and other Microsoft products are covered only through Windows Update.
- The `winget` app check expects English output.
- PatchWatch is an advisory tool, not a replacement for a full vulnerability management product.

## License

MIT. See [LICENSE](LICENSE).
