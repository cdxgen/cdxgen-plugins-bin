"""Tests of edk2_guid_db.py on a small fake tree.

    python3 -I -B tools/test_edk2_guid_db.py
"""

import importlib.util
import pathlib
import subprocess
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    "edk2_guid_db", pathlib.Path(__file__).with_name("edk2_guid_db.py"))
db = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(db)

PXE = """\
## @file
[Defines]
  INF_VERSION    = 0x00010005
  BASE_NAME      = UefiPxeBcDxe
  FILE_GUID      = b95e9fda-26de-48d2-8807-1f9107ac5e3a  # comment
  MODULE_TYPE    = UEFI_DRIVER
[Sources]
  FILE_GUID = 00000000-0000-0000-0000-000000000000
"""
LIBRARY = """\
[Defines]
  BASE_NAME      = SomeLib
  FILE_GUID      = 11111111-2222-3333-4444-555555555555
  MODULE_TYPE    = BASE
  LIBRARY_CLASS  = SomeLib
"""


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t",
                    "-c", "user.email=t@example.invalid",
                    "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false",
                    "-c", "core.hooksPath=/dev/null", *args],
                   check=True, capture_output=True)


class Database(unittest.TestCase):
    def test_modules_and_the_tags_that_have_them(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = pathlib.Path(directory)
            git(repo, "init", "-q")
            driver = repo / "NetworkPkg/UefiPxeBcDxe/UefiPxeBcDxe.inf"
            driver.parent.mkdir(parents=True)
            driver.write_text(PXE)
            (repo / "SomeLib.inf").write_text(LIBRARY)
            for tag in ("edk2-stable201811", "edk2-stable201905",
                        "edk2-stable201908", "edk2-stable202002"):
                if tag == "edk2-stable201908":
                    driver.rename(driver.with_suffix(".txt"))
                elif tag == "edk2-stable202002":
                    driver.with_suffix(".txt").rename(driver)
                git(repo, "add", "-A")
                git(repo, "commit", "-q", "--allow-empty", "-m", tag)
                git(repo, "tag", tag)
            out = repo / "out.tsv"
            db.main([str(repo), "--output", str(out)])
            rows = [line for line in out.read_text().splitlines()
                    if not line.startswith("#")]
        self.assertEqual(rows, [
            "version\tedk2-stable201905..edk2-stable202002, 1 entries",
            "tags\tedk2-stable201905 edk2-stable201908 edk2-stable202002",
            "B95E9FDA-26DE-48D2-8807-1F9107AC5E3A\tUefiPxeBcDxe\tUEFI_DRIVER"
            "\tNetworkPkg/UefiPxeBcDxe/UefiPxeBcDxe.inf\t0,2",
        ])


if __name__ == "__main__":
    unittest.main()
