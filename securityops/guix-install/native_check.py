# CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=6b00dfb83c885a1eac7bfd5b4c36e78c owner="Cristian Cezar Mois\u00e9s"
"""Exercise the installed CLI and real Tk interface without disk operations."""

# Copyright © 2026 Cristian Cezar Moisés
# SPDX-License-Identifier: AGPL-3.0-or-later

import importlib
import json
import os
import subprocess
import sys
import tkinter
from pathlib import Path


def main() -> None:
    output = Path(sys.argv[1])
    app = output / "share/guix-install"
    sys.path.insert(0, str(app))
    core = importlib.import_module("guix_installer.core")
    InstallerWindow = importlib.import_module("guix_installer.gui").InstallerWindow
    activate = importlib.import_module("guix_installer.securityops_os").activate

    activate(core, app)
    version = subprocess.run(
        [str(output / "bin/guix-install"), "--version"],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    assert version.stdout.strip() == "0.5.4"
    plan = subprocess.run(
        [
            str(output / "bin/securityops-guix-install"),
            "plan",
            "--disk",
            "/dev/read-only-fixture",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    data = json.loads(plan.stdout)
    assert data["executed"] is False
    assert data["options"]["kernel"] == "securityops"
    assert data["options"]["kernel_version"] == "7.3.5"
    assert data["options"]["desktop"] == "sway"
    assert len(data["options"]["channels"]) == 7
    config = core.render_config(
        core.Options(
            mode="system",
            disk="/dev/read-only-fixture",
            kernel="securityops",
            kernel_version="7.3.5",
            desktop="sway",
            channels=core.channels_catalog.OPTIONAL_NAMES,
        ),
        "11111111-1111-1111-1111-111111111111",
        "ABCD-1234",
    )
    assert "(kernel linux-securityops)" in config and "customize-linux" not in config
    assert "(packages %installed-packages)" in config
    assert "https://substitutes.securityops.com.br" in config
    clean_environment = {
        name: os.environ[name]
        for name in ("DISPLAY", "XAUTHORITY", "PATH")
        if name in os.environ
    }
    # sudo re-enters run.py directly: Tk and timezone must not rely on the wrapper.
    smoke_script = """import runpy, sys
sys.path.insert(0, sys.argv[1])
import guix_installer.__main__ as cli
def smoke():
    import tkinter
    root = tkinter.Tk()
    root.after(25, root.quit)
    root.mainloop()
    root.destroy()
    return 0
cli.main = smoke
runpy.run_path(sys.argv[1] + '/run.py')
"""
    subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            "-c",
            smoke_script,
            str(app),
        ],
        env=clean_environment,
        check=True,
        timeout=30,
    )
    root = tkinter.Tk()
    try:
        root.withdraw()
        window = InstallerWindow(root, core.Options())
        window.error = lambda message: (_ for _ in ()).throw(RuntimeError(message))
        root.update_idletasks()
        assert window.logo.width() > 0
        root.after(25, root.quit)
        root.mainloop()
    finally:
        root.destroy()
    print("GUIX_INSTALL_INSTALLED_INTERFACES_OK")


if __name__ == "__main__":
    main()
