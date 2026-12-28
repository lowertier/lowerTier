import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import publish


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        self.tag = "v1.2.3"
        self.ipa = "lowertier-ios-arm64-v1.2.3.ipa"
        self.assets = {f"target-{i}.{ext}": bytes([i]) for i in range(6) for ext in ("zip", "whl")}
        self.assets["SHA256SUMS"] = "".join(
            f"{publish.digest(data)}  ./{name}\n" for name, data in self.assets.items()
        ).encode()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        (self.folder / self.ipa).write_bytes(b"first")

    def run_upload(self, fail=False):
        def gh(*args):
            if args[1] == "delete-asset":
                self.assets.pop(args[3])
                return
            path = Path(args[3])
            self.assets.pop(path.name, None)
            if fail and path.name == "SHA256SUMS" and self.ipa.encode() in path.read_bytes():
                raise RuntimeError("upload failed")
            self.assets[path.name] = path.read_bytes()

        with patch.object(publish, "snapshot", side_effect=lambda tag: self.assets.copy()), \
                patch.object(publish, "gh", side_effect=gh) as cli:
            publish.publish(self.tag, self.folder)
            return cli.call_count

    def test_add_repeat_replace(self):
        previous = self.assets["SHA256SUMS"]
        self.assertEqual(self.run_upload(), 2)
        self.assertEqual(self.run_upload(), 0)
        (self.folder / self.ipa).write_bytes(b"second")
        self.assertEqual(self.run_upload(), 2)
        self.assertEqual(self.assets["SHA256SUMS"], previous +
                         f"{publish.digest(b'second')}  ./{self.ipa}\n".encode())

    def test_corrupt_release_rejected(self):
        self.assets["target-0.zip"] = b"changed"
        with self.assertRaises(ValueError):
            self.run_upload()
        self.assertNotIn(self.ipa, self.assets)

    def test_duplicate_checksum_rejected(self):
        self.assets["SHA256SUMS"] *= 2
        with self.assertRaises(ValueError):
            self.run_upload()

    def test_restore_after_clobber(self):
        original = self.assets.copy()
        with self.assertRaises(RuntimeError):
            self.run_upload(fail=True)
        self.assertEqual(self.assets, original)


if __name__ == "__main__":
    unittest.main()
