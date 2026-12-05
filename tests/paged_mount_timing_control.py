"""Pure regression control for overlapping reported startup intervals."""
import unittest
from paged_mount_receipt_replay import startup_duration


class StartupTiming(unittest.TestCase):
    def test_copied_interval_exceeds_combined_limit(self):
        ready = dict(elapsed_ns=10, metadata_open_ns=5, mount_preflight_ns=3, fuse_ready_ns=2)
        self.assertEqual(startup_duration(ready), 10)
        copied = dict(ready, fuse_ready_ns=ready['metadata_open_ns'])
        with self.assertRaisesRegex(ValueError, 'combined startup'):
            startup_duration(copied)


if __name__ == '__main__':
    unittest.main()
