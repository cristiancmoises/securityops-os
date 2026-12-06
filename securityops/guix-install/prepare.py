# CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=fbf83319262f5d8380575c8bf41f3ae0 owner="Cristian Cezar Mois\u00e9s"
"""Align the upstream channel catalogue with the distribution's pinned graph."""

# Copyright © 2026 Cristian Cezar Moisés
# SPDX-License-Identifier: AGPL-3.0-or-later

import ast
import json
import shutil
import sys
from pathlib import Path


def main() -> None:
    metadata = json.loads(sys.argv[1])
    changes = {
        "505ade83fc62b438c558653dd57f7fb3b197cc8f": metadata["guix"],
        "017b9e3aa09bbafca341dfba7c91ca96211e8020": metadata["securityops"],
        "fb3223f3afdc14bab294c78d88e545eda2b146d9": metadata["introduction"],
    }
    for name in (
        "guix_installer/channels.py",
        "channel.scm",
        "channels.scm",
        "tests/test_channels.py",
    ):
        path = Path(name)
        text = path.read_text()
        for old, new in changes.items():
            if old not in text and (
                name != "tests/test_channels.py"
                or old != "fb3223f3afdc14bab294c78d88e545eda2b146d9"
            ):
                raise ValueError(f"Expected pinned channel field is absent: {name}")
            text = text.replace(old, new)
        path.write_text(text)
    path = Path("guix_installer/channels.py")
    text = path.read_text()
    bindings = [
        node
        for node in ast.parse(text).body
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "OPTIONAL_NAMES"
            for target in node.targets
        )
    ]
    if len(bindings) != 1 or bindings[0].end_lineno is None:
        raise ValueError("Expected one optional channel ordering")
    binding = bindings[0]
    lines = text.splitlines(keepends=True)
    lines[binding.lineno - 1 : binding.end_lineno] = [
        "OPTIONAL_NAMES = " + repr(tuple(metadata["optional"])) + "\n"
    ]
    path.write_text("".join(lines))
    path = Path("tests/test_channels.py")
    text = path.read_text()
    previous = '("small-guix", "sops-guix", "gocix")'
    if text.count(previous) != 1:
        raise ValueError("Expected one dependency-order regression assertion")
    expected = tuple(
        name
        for name in metadata["optional"]
        if name in {"small-guix", "sops-guix", "gocix"}
    )
    path.write_text(text.replace(previous, repr(expected), 1))
    path = Path("guix_installer/__main__.py")
    text = path.read_text()
    replacements = {
        '    choice = input("[1/2] (1): ").strip() or "1"': '    default_mode = "2" if options.mode == "system" else "1"\n'
        '    choice = input(f"[1/2] ({default_mode}): ").strip() or default_mode',
        '            + " [torbrowser, librewolf, chromium, zen-browser] (none): "': '            + " [torbrowser, librewolf, chromium, zen-browser] ("\n'
        '            + (",".join(options.browsers) or "none") + "; - clears): "',
        "        if browser_answer:\n            browsers = tuple(": '        if browser_answer == "-":\n'
        '            options.browsers = ()\n            options.default_browser = ""\n'
        "        elif browser_answer:\n            browsers = tuple(",
        "        else:\n            options.browsers = ()\n"
        '            options.default_browser = ""\n        print("\\n" + tr("kernel", language) + ":")': '        print("\\n" + tr("kernel", language) + ":")',
        '        kernel = input("[1/2/3/4] (1): ").strip() or "1"': "        default_kernel = str(core.KERNEL_CHOICES.index(options.kernel) + 1)\n"
        '        kernel = input(f"[1/2/3/4] ({default_kernel}): ").strip() or default_kernel',
        '            tr("kernel_version", language) + " [" + tr("latest", language) + "]: "\n'
        '        ).strip()\n        options.kernel_config = input(tr("kernel_config", language) + ": ").strip()': '            tr("kernel_version", language) + " ["\n'
        '            + (options.kernel_version or tr("latest", language)) + "]: "\n'
        "        ).strip() or options.kernel_version\n"
        '        config = input(tr("kernel_config", language) + f" ({options.kernel_config}; - clears): ").strip()\n'
        '        options.kernel_config = "" if config == "-" else config or options.kernel_config',
        "            answer = (\n"
        "                input(f\"[{name}] {channel.description[language == 'pt-BR']} [y/N]: \")": '            default_channel = "Y/n" if name in options.channels else "y/N"\n'
        "            answer = (\n"
        "                input(f\"[{name}] {channel.description[language == 'pt-BR']} [{default_channel}]: \")",
        "                .lower()\n            )\n            if answer in": '                .lower()\n            ) or ("y" if name in options.channels else "n")\n            if answer in',
    }
    for old, new in replacements.items():
        if text.count(old) != 1:
            raise ValueError("Expected one upstream wizard default binding")
        text = text.replace(old, new, 1)
    path.write_text(text)
    path = Path("tests/test_manager.py")
    text = path.read_text()
    binding = '["bash", "--noprofile", "--norc", "-c", harness]'
    bash = shutil.which("bash")
    if text.count(binding) != 1 or bash is None:
        raise ValueError("Expected one release-verification Bash fixture")
    # Retain its deliberately empty search path and every signature assertion.
    path.write_text(
        text.replace(
            binding,
            "[" + json.dumps(bash) + ', "--noprofile", "--norc", "-c", harness]',
            1,
        )
    )


if __name__ == "__main__":
    main()
