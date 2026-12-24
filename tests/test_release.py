"""
Offline tests for release selection and reproducible MKP builds.

Compare release versions with package filenames and manifest metadata.
"""
import argparse
import ast
from contextlib import redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]



def load_module(name, path):
    """
    Load a build or release script without running its command-line entry point.

    Input:
        name: Module name used for the test import.
        path: Local Python source path.

    Output:
        Loaded module.
    """
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = load_module('release_builder', ROOT / 'build_mkp.py')
release = load_module('release_version', ROOT / '.github/scripts/release_version.py')


class ReleaseTests(unittest.TestCase):
    """
    Verify release version selection and reproducible MKP contents.

    Input:
        The test method selected by the unittest runner.

    Output:
        A ReleaseTests instance for the selected test.
    """

    def test_version_selection(self):
        """
        Compare the release script with the builder.

        Input:
            None.

        Output:
            None. Verifies that release metadata agrees.

        """
        self.assertEqual(release.release_version(), builder.VERSION)

    def test_release_version_matches_filename_and_metadata(self):
        """
        Build twice with an explicit release version and compare both manifests.

        Input:
            None.

        Output:
            None. Compares the file name, both manifests and repeated builds.
        """
        expected = json.loads(Path(__file__).with_name('expected_package.json').read_text())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ('cmk_addons_plugins', 'plugins', 'LICENSE'):
                source = ROOT / name
                if source.exists():
                    (root / name).symlink_to(source, target_is_directory=source.is_dir())
            with patch.object(builder, 'ROOT', root), redirect_stdout(io.StringIO()):
                path = builder.build('1.2.3')
                self.assertEqual(path.name, f"{expected['name']}-1.2.3.mkp")
                with tarfile.open(path) as archive:
                    metadata = json.load(archive.extractfile('info.json'))
                    self.assertEqual(ast.literal_eval(archive.extractfile('info').read().decode()), metadata)
                self.assertEqual(metadata['version'], '1.2.3')
                self.assertEqual(metadata['name'], expected['name'])
                self.assertEqual(metadata['author'], 'Mayuran Asairatnam')
                first = path.read_bytes()
                self.assertEqual(builder.build('1.2.3').read_bytes(), first)

    def test_invalid_versions_are_rejected(self):
        """
        Reject malformed versions, prereleases and relative paths.

        Input:
            None.

        Output:
            None. Verifies rejection of malformed versions.
        """
        for version in ('v1.0.0', '01.0.0', '1.0', '../other', '1.0.0-rc1'):
            with self.subTest(version=version):
                with self.assertRaises(argparse.ArgumentTypeError):
                    builder.build(version)


if __name__ == '__main__':
    unittest.main()
