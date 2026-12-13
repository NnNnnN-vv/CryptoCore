"""Запуск всех тестов и, по запросу, измерение покрытия CLI-процессов."""

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def run_suite():
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"))
    return unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful()


def run_with_coverage():
    import coverage

    with tempfile.TemporaryDirectory() as directory:
        temp = Path(directory)
        (temp / "sitecustomize.py").write_text(
            "import atexit\n"
            "import os\n"
            "from pathlib import Path\n"
            "from coverage import Coverage\n"
            "config = Path(os.environ['CRYPTOCORE_COVERAGE_CONFIG'])\n"
            "report = Coverage(config_file=str(config), source=[str(config.parent / 'src')])\n"
            "def save_coverage():\n"
            "    report.stop()\n"
            "    report.save()\n"
            "atexit.register(save_coverage)\n"
            "report.start()\n",
            encoding="utf-8",
        )
        python_path = os.pathsep.join(filter(None, (directory, os.environ.get("PYTHONPATH"))))
        with patch.dict(os.environ, {
            "CRYPTOCORE_COVERAGE_CONFIG": str(ROOT / "pyproject.toml"),
            "COVERAGE_FILE": str(temp / ".coverage"),
            "PYTHONPATH": python_path,
        }):
            report = coverage.Coverage(config_file=str(ROOT / "pyproject.toml"))
            with report.collect():
                passed = run_suite()
            report.save()
            report.combine()
            total = report.report()
            json_path = temp / "coverage.json"
            report.json_report(outfile=str(json_path))
            counts = json.loads(json_path.read_text(encoding="utf-8"))["totals"]
            branch_percent = 100 * counts["covered_branches"] / counts["num_branches"]
            print(f"Branch coverage: {branch_percent:.2f}% (required: > 90%)")
            return passed and total >= report.get_option("report:fail_under") and branch_percent > 90


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", action="store_true", help="измерить покрытие строк и ветвей")
    args = parser.parse_args()
    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT))
    return 0 if (run_with_coverage() if args.coverage else run_suite()) else 1


if __name__ == "__main__":
    sys.exit(main())
