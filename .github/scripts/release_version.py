"""
Validate the documented FortiWeb release against the builder.
"""
from pathlib import Path
import re
import runpy


def release_version():
    """
    Read the release version from the project README.

    Input:
        None.

    Output:
        Documented version string. Raises ValueError for inconsistent metadata.

    """
    root = Path(__file__).resolve().parents[2]
    match = re.search(r'Version: \*\*(\d+\.\d+\.\d+)\*\*', (root / "README.md").read_text())
    if not match or match[1] != runpy.run_path(str(root / "build_mkp.py"))["VERSION"]:
        raise ValueError("README and builder versions must agree")
    return match[1]


if __name__ == "__main__":
    print(release_version())
