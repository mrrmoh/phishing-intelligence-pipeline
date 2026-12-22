"""Run release checks in the active Python environment without touching live output."""
from pathlib import Path
import shutil
import subprocess  # nosec B404
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def run(*args):
    print("Running", *args, flush=True)
    subprocess.run(args, cwd=ROOT, check=True)  # nosec B603


def main():
    git = shutil.which("git")
    if not git:
        raise SystemExit("Git is required")
    run(git, "diff", "--check")
    run(git, "diff", "--cached", "--check")
    python = sys.executable
    run(python, "-m", "pytest", "-q")
    modules = sorted(path.name for path in ROOT.glob("*.py"))
    run(python, "-m", "bandit", "-q", "-r", *modules, "scripts/validate_release.py")
    run(python, "review.py", "verify", "--registry", "reviewers.json", "--log", "review_events.jsonl")
    with TemporaryDirectory(prefix="pipeline-check-") as folder:
        run(python, "main.py", "--mode", "sample", "--output-dir", folder)
        run(python, "publication.py", "--mode", "sample", "--output-dir", folder,
            "--max-age-seconds", "300")
    run(python, "-m", "pip_audit", "-r", "requirements.txt")
    print("Release checks passed.")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        raise SystemExit(exc.returncode) from exc
