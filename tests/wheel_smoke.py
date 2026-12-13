"""Install a built wheel outside the checkout and exercise bundled assets."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

EXPECTED_RULES = {
    "cve-2024-4577.conf",
    "cve-2024-4577-snort.rules",
    "cve-2024-4577-suricata.rules",
    "cve-2024-4577.yar",
    "cve-2024-4577.yml",
    "cve-2026-129538.conf",
    "cve-2026-129538-snort.rules",
    "cve-2026-129538-suricata.rules",
    "cve-2026-129538.yar",
    "cve-2026-129538.yml",
}


def run(command: list[str], working_directory: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=working_directory,
        check=True,
        capture_output=True,
        text=True,
    )


def main() -> None:
    wheel_directory = Path(sys.argv[1]).resolve()
    wheels = list(wheel_directory.glob("php2shell-*.whl"))
    if len(wheels) != 1:
        raise SystemExit(f"Expected one wheel in {wheel_directory}, found {len(wheels)}")

    with tempfile.TemporaryDirectory(prefix="php2shell-wheel-") as temporary_directory:
        temporary_path = Path(temporary_directory)
        environment_path = temporary_path / "venv"
        venv.EnvBuilder(with_pip=True).create(environment_path)

        if os.name == "nt":
            scripts = environment_path / "Scripts"
            python = scripts / "python.exe"
            cli = scripts / "php2shell.exe"
        else:
            scripts = environment_path / "bin"
            python = scripts / "python"
            cli = scripts / "php2shell"

        run([str(python), "-m", "pip", "install", str(wheels[0])], temporary_path)

        output_directory = temporary_path / "rules"
        run([str(cli), "defend", "--type", "all", "-o", str(output_directory)], temporary_path)
        generated_rules = {path.name for path in output_directory.iterdir()}
        if generated_rules != EXPECTED_RULES:
            raise SystemExit(
                f"Wheel generated {sorted(generated_rules)}, "
                f"expected {sorted(EXPECTED_RULES)}"
            )

        demo = run(
            [str(cli), "analyze-log", "--demo", "--format", "jsonl"],
            temporary_path,
        )
        demo_findings = [json.loads(line) for line in demo.stdout.splitlines()]
        if len(demo_findings) != 3:
            raise SystemExit(f"Expected 3 demo findings, received {len(demo_findings)}")

        evaluation = run([str(cli), "evaluate", "--format", "json"], temporary_path)
        metrics = json.loads(evaluation.stdout)
        if set(metrics) != {"cve-2024-4577", "cve-2026-129538", "config-file-probe"}:
            raise SystemExit("Evaluation output is missing a bundled detection case")

    print("Wheel install and CLI smoke checks passed")


if __name__ == "__main__":
    main()
