# Numap (`nmap-ui`)

A lightweight, stateless local web GUI for **Nmap** built with Python Flask. Run Nmap scans without memorizing flags, manage custom JSON command presets, view raw full-screen terminal output, and export results as `.txt` files.

## Features
- **Cross-Platform:** Works on Linux (Kali, Debian/Ubuntu, Arch, Fedora) and Windows.
- **One-Click Nmap Auto-Installer:** Automatically detects your OS/package manager (`apt`, `pacman`, `dnf`, `winget`, `choco`, or `nmap.org` installer) if Nmap is missing.
- **Custom Command Presets:** Stored locally in `data.json` with UI support to add, delete, or bulk-import `.json` command lists.
- **Clean Output & Export:** Dark/light themes, full-screen raw output modal, and one-click `.txt` export.

---

## Installation & Usage

### Linux (Kali / Ubuntu / Debian)

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/yape2077/Numap.git](https://github.com/yape2077/Numap.git)
   cd Numap
   ```

2. **Install Python dependencies:**
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```

3. **Run the app:**
   *(Use `sudo` if you want to run raw-packet scans like `-sS` SYN scan or `-O` OS detection)*
   ```bash
   sudo venv/bin/python app.py
   ```
   Open **http://127.0.0.1:5050** in your browser.

---

### Windows

1. **Download or clone the repository:**
   * **Option A — Download ZIP (Recommended if Git is not installed):**
     1. Go to **[https://github.com/yape2077/Numap](https://github.com/yape2077/Numap)**.
     2. Click the green **`<> Code`** button and select **Download ZIP**.
     3. Right-click the downloaded `Numap-main.zip` file and click **Extract All...**.
     4. Open PowerShell or Command Prompt inside the extracted `Numap-main` folder.
   * **Option B — Clone with Git:**
     ```powershell
     git clone [https://github.com/yape2077/Numap.git](https://github.com/yape2077/Numap.git)
     cd Numap
     ```

2. **Install Python dependencies:**
   ```powershell
   python -m venv venv
   .\venv\Scripts\activate
   pip install -r requirements.txt
   ```

3. **Run the app:**
   *(Run PowerShell or Command Prompt **as Administrator** for SYN scans `-sS` and OS detection `-O`)*
   ```powershell
   python app.py
   ```
   Open **http://127.0.0.1:5050** in your browser. If Nmap is not installed, click **Install Nmap** in the top-right corner of the UI.

---

## Custom Commands (`data.json`)

You can add commands directly in the sidebar (`+ Add`) or upload a `.json` file (`+ JSON`) formatted like this:

```json
{
  "commands": [
    {
      "name": "Quick Service Scan",
      "flags": "-sV -T4 --open",
      "description": "Detect versions on open ports."
    }
  ]
}
```

## Legal Disclaimer
This tool is intended for authorized network auditing, educational labs, and security testing only. Always obtain explicit permission before scanning targets you do not own.

## License
Distributed under the MIT License. See `LICENSE` for more information.
