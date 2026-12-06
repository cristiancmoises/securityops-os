# CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=7269e778a7de53c2b539e68de77753fd owner="Cristian Cezar Mois\u00e9s"
"""Use the release kernel, channels and substitutes in packaged Guix Install."""

# Copyright © 2026 Cristian Cezar Moisés
# SPDX-License-Identifier: AGPL-3.0-or-later

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

SUBSTITUTE_URLS = (
    "https://substitutes.securityops.com.br",
    "https://ci.guix.gnu.org",
)
PROVIDER_FILES = (
    "securityops/kernel.scm",
    "securityops/kernel-config.scm",
    "securityops/hardening.scm",
    "securityops/settings.scm",
    "securityops/settings.json",
    "securityops/installer/gen-config.sh",
    "channels.guix",
    "substitutes.securityops.com.br.pub",
    "ci.guix.gnu.org.pub",
)
KERNEL_MARKER = ";; Security Ops OS release configuration\n"
SUBSTITUTE_OPTION = "--substitute-urls=" + " ".join(SUBSTITUTE_URLS)


def _farm_services(text: str, source: Path) -> str:
    keys = []
    for name in PROVIDER_FILES[-2:]:
        content = (source / name).read_text()
        if not content.startswith("(public-key"):
            raise ValueError("Invalid packaged substitute public key")
        keys.append(f"(plain-file {json.dumps(name)} {json.dumps(content)})")
    symbols = ("%base-services", "%desktop-services")
    if sum(text.count(symbol) for symbol in symbols) != 1:
        raise ValueError("Expected one generated base service list")
    for symbol in symbols:
        if symbol not in text:
            continue
        expression = (
            f"(modify-services {symbol}\n"
            "    (guix-service-type config =>\n"
            "      (guix-configuration\n"
            "        (inherit config)\n"
            "        (substitute-urls '("
            + " ".join(json.dumps(url) for url in SUBSTITUTE_URLS)
            + "))\n        (authorized-keys\n"
            "          (append (list "
            + " ".join(keys)
            + ") %default-authorized-guix-keys)))))"
        )
        return "(use-modules (guix gexp) (gnu services base))\n" + text.replace(
            symbol, expression, 1
        )
    raise ValueError("Missing generated service list")


def _stage_provider(source: Path, target: Path) -> Path:
    files = sorted(source.rglob("*"))
    if len(files) > 3000:
        raise ValueError("Packaged release source exceeds its file limit")
    total = 0
    for path in files:
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError("Packaged release source contains an unsafe entry")
        if path.is_file():
            size = path.stat().st_size
            if size > 4 * 1024**2:
                raise ValueError("Packaged release source file exceeds its size limit")
            total += size
    if total > 64 * 1024**2:
        raise ValueError("Packaged release source exceeds its size limit")
    for relative in PROVIDER_FILES:
        if not (source / relative).is_file():
            raise ValueError("Packaged release source is incomplete")
    for parent in (target, target / "etc"):
        if parent.is_symlink() or not parent.is_dir():
            raise ValueError("Refusing unsafe target configuration directory")
    parent = target / "etc/securityops"
    if parent.is_symlink() or (parent.exists() and not parent.is_dir()):
        raise ValueError("Refusing unsafe Security Ops configuration directory")
    parent.mkdir(mode=0o755, exist_ok=True)
    destination = parent / "src"
    if destination.exists() or destination.is_symlink():
        raise ValueError("Existing kernel provider must not be overwritten")
    destination.mkdir(mode=0o755)
    for original in files:
        if original.is_dir():
            continue
        relative = original.relative_to(source)
        content = original.read_bytes()
        copied = destination / relative
        copied.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        with copied.open("xb") as output:
            output.write(content)
        # NAR identity includes executability. Never copy setuid/group-write bits.
        os.chmod(copied, 0o755 if original.stat().st_mode & 0o111 else 0o644)
    return destination


def _release_config(
    source: Path, options: Any, root_uuid: str, esp_uuid: str, defconfig_path: str = ""
) -> str:
    """Reuse the guided installer's complete, settings-driven OS generator."""
    if not re.fullmatch(
        r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", root_uuid
    ):
        raise ValueError("Invalid root filesystem UUID")
    if not re.fullmatch(r"[0-9a-fA-F]{4}-[0-9a-fA-F]{4}", esp_uuid):
        raise ValueError("Invalid EFI filesystem UUID")
    fields = {
        "fs": "ext4",
        "encrypt": "no",
        "root-uuid": root_uuid,
        "efi-uuid": esp_uuid,
        "host": options.hostname,
        "user": options.username,
        "fullname": options.username,
        "locale": options.locale,
        "tz": options.timezone,
        "keymap": options.keyboard,
        "xkbvariant": "",
        "desktop": options.desktop,
    }
    with tempfile.TemporaryDirectory(prefix="securityops-guix-config-") as temporary:
        output = Path(temporary) / "config.scm"
        command = [
            "bash",
            "-p",
            str(source / "securityops/installer/gen-config.sh"),
            "--out",
            str(output),
        ]
        for key, value in fields.items():
            command.extend(["--" + key, value])
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=30, check=False
        )
        if result.returncode:
            raise ValueError(
                "Security Ops configuration generation failed: " + result.stderr
            )
        return output.read_text()


def activate(core: Any, root: Path | None = None) -> None:
    """Adapt the installed application while retaining its disk/consent guards."""
    if getattr(core, "_securityops_adapter_ready", False):
        return
    source = (root or Path(__file__).resolve().parents[1]) / "securityops-source"
    kernel = json.loads((source / "securityops/settings.json").read_text())["kernel"]
    version = kernel["version"]
    if not isinstance(version, str) or not re.fullmatch(
        r"[1-9]\d*\.\d+(?:\.\d+)?", version
    ):
        raise ValueError("Invalid packaged release kernel version")
    digest = kernel.get("sha256")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("Invalid packaged release kernel hash")
    # Plan offline with the release's own kernel.org pin; a different bundled
    # hash for the same version means the inputs disagree, so refuse.
    if core.kernels.BUNDLED_SHA256.setdefault(version, digest) != digest:
        raise ValueError("Packaged release kernel hash conflicts with Guix Install")
    original_validate = core.validate_options
    original_render = core.render_config
    original_defconfig = core.check_kernel_defconfig
    original_run = core.run

    def fixed_kernel(options: Any) -> bool:
        return options.kernel == "securityops" and not options.kernel_config

    def validate(options: Any) -> None:
        if fixed_kernel(options):
            if options.kernel_version not in ("", version):
                raise core.InstallError(
                    f"This release provides Security Ops kernel {version}. "
                    "Choose another kernel or supply an explicit custom defconfig."
                )
            options.kernel_version = version
        original_validate(options)
        if fixed_kernel(options):
            if options.desktop not in {"sway", "xmonad-xlibre", "kde"}:
                raise core.InstallError(
                    "The release preset supports Sway, XMonad/XLibre or KDE. "
                    "Other desktops require another kernel or an explicit custom configuration."
                )
            missing = set(core.channels_catalog.OPTIONAL_NAMES) - set(options.channels)
            if missing:
                raise core.InstallError(
                    "The complete Security Ops OS requires all release channels: "
                    + ", ".join(sorted(missing))
                )

    def render(options: Any, *args: Any, **kwargs: Any) -> str:
        validate(options)
        try:
            if fixed_kernel(options):
                text = _release_config(source, options, *args, **kwargs)
                extras = tuple(options.terminals) + tuple(
                    "ungoogled-chromium-bin"
                    if name == "chromium"
                    else core.BROWSER_CHOICES[name][0]
                    for name in options.browsers
                )
                marker = (
                    "     (securityops-specifications->packages %package-additions)"
                )
                if text.count(marker) != 1:
                    raise ValueError("Expected one release package selection")
                text = text.replace(
                    marker,
                    marker
                    + "\n     (securityops-specifications->packages '("
                    + " ".join(json.dumps(item) for item in extras)
                    + "))",
                    1,
                )
                if options.desktop == "sway":
                    text = text.replace(
                        "set $term wezterm\\n",
                        "set $term " + options.default_terminal + "\\n",
                        1,
                    )
                    browser = core.BROWSER_BINARIES.get(
                        options.default_browser, "librewolf"
                    )
                    text = text.replace(
                        "bindsym $mod+e exec librewolf\\n",
                        "bindsym $mod+e exec " + browser + "\\n",
                        1,
                    )
                return KERNEL_MARKER + text
            return _farm_services(original_render(options, *args, **kwargs), source)
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            raise core.InstallError(str(error)) from error

    def defconfig(options: Any, *args: Any, **kwargs: Any) -> Any:
        if fixed_kernel(options):
            validate(options)
            return None
        return original_defconfig(options, *args, **kwargs)

    def run(args: list[str], **kwargs: Any) -> Any:
        command = list(args)
        if command[:2] != ["guix", "time-machine"]:
            return original_run(command, **kwargs)
        try:
            separator = command.index("--")
            if command[separator + 1 : separator + 2] == ["system"]:
                action = command[separator + 2]
                if action in ("init", "build"):
                    config = Path(
                        command[separator + 3] if action == "init" else command[-1]
                    )
                    if config.is_symlink() or config.stat().st_size > 1024**2:
                        raise ValueError("Unsafe generated configuration")
                    provider = None
                    if config.read_text().startswith(KERNEL_MARKER):
                        provider = (
                            _stage_provider(source, Path(command[separator + 4]))
                            if action == "init"
                            else source
                        )
                    flags = [SUBSTITUTE_OPTION]
                    if provider is not None:
                        flags.extend(["-L", str(provider)])
                    command[separator + 3 : separator + 3] = flags
            command.insert(separator, SUBSTITUTE_OPTION)
        except (IndexError, OSError, ValueError) as error:
            raise core.InstallError(str(error)) from error
        return original_run(command, **kwargs)

    core.validate_options = validate
    core.render_config = render
    core.check_kernel_defconfig = defconfig
    core.run = run
    core._securityops_adapter_ready = True
