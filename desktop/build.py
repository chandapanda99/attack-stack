"""Build the desktop app. Run `uv run desktop/build.py` on Windows to get the installer.

It needs Node.js and Rust. The steps are: pack the Python program into one file, hand it to
Tauri, and let Tauri build the window and the installer around it.
"""

import json
import shutil
import subprocess
import sys
from pathlib import Path

DESKTOP = Path(__file__).resolve().parent
ROOT = DESKTOP.parent
TAURI = DESKTOP / "src-tauri"
WORK = DESKTOP / "build"
SERVER = "attack-stack-server"
WINDOWS = sys.platform == "win32"
EXE = ".exe" if WINDOWS else ""

sys.path.insert(0, str(ROOT))
from attackstack import __version__  # noqa: E402


def run(*command: str, cwd: Path = ROOT) -> None:
    print(">", *command, flush=True)
    subprocess.run(command, cwd=cwd, check=True)


def tool(name: str, needed_for: str) -> str:
    found = shutil.which(name)
    if not found:
        sys.exit(f"{name} is missing. Install {needed_for}, open a new terminal and try again.")
    return found


def pack_server(triple: str) -> None:
    separator = ";" if WINDOWS else ":"
    run(
        sys.executable,
        *("-m", "PyInstaller", "--noconfirm", "--onefile", "--name", SERVER),
        *("--add-data", f"{ROOT / 'attackstack' / 'web'}{separator}attackstack/web"),
        *(
            "--recursive-copy-metadata",
            "pydantic-ai-slim",
            "--collect-submodules",
            "keyring.backends",
        ),
        *("--distpath", str(WORK / "dist"), "--workpath", str(WORK / "work")),
        *("--specpath", str(WORK)),
        str(ROOT / "main.py"),
    )
    run(str(WORK / "dist" / f"{SERVER}{EXE}"), "--self-check")
    # Tauri looks for the program under a name that ends in the platform.
    binaries = TAURI / "binaries"
    binaries.mkdir(exist_ok=True)
    shutil.copy2(WORK / "dist" / f"{SERVER}{EXE}", binaries / f"{SERVER}-{triple}{EXE}")


def main() -> None:
    npm = tool("npm", "Node.js from https://nodejs.org")
    rustc = tool("rustc", "Rust from https://rustup.rs")
    triple = subprocess.check_output([rustc, "--print", "host-tuple"], text=True).strip()

    pack_server(triple)
    run(npm, "ci", cwd=DESKTOP)
    config = DESKTOP / "build" / "version.json"
    config.write_text(json.dumps({"version": __version__}))
    # Only Windows gets an installer. Elsewhere this builds the bare app, to try it out.
    target = ["--bundles", "nsis"] if WINDOWS else ["--no-bundle"]
    run(npm, "run", "tauri", "--", "build", "--config", str(config), *target, cwd=DESKTOP)

    release = TAURI / "target" / "release"
    made = sorted((release / "bundle" / "nsis").glob(f"*{__version__}*.exe")) if WINDOWS else []
    print("Done:", *(made or [release / f"attack-stack{EXE}"]))


if __name__ == "__main__":
    main()
