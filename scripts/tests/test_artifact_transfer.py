"""Infrastructure checks; not counted toward UniShop unit-test requirements."""

import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import artifact_transfer as transfer


class ArtifactTransferTests(unittest.TestCase):
    # Requirement: preserve fuzz evidence. Category: normal.
    # Input: binary seed and crash; expected: identical bytes after scratch removal.
    def test_round_trip_survives_temporary_source_removal(self):
        with tempfile.TemporaryDirectory() as output:
            with tempfile.TemporaryDirectory() as scratch:
                root = Path(scratch)
                (root / 'corpus').mkdir()
                (root / 'artifacts').mkdir()
                (root / 'corpus/valid').write_bytes(b'A,Name,10,2\n')
                (root / 'artifacts' / ('crash-' + 'a' * 40)).write_bytes(b'\x00\xffbad')
                records, rejected = transfer.collect_inputs(root)
            self.assertEqual(rejected, [])
            self.assertEqual(len(records), 2)
            for record in records:
                result = transfer.save_input(Path(output), record)
                self.assertEqual((Path(output) / result['path']).read_bytes(),
                                 b'A,Name,10,2\n' if record['category'] == 'corpus' else b'\x00\xffbad')

    # Requirement: export bounded regular files only. Category: malformed/boundary.
    # Inputs: symlink, FIFO, hard link and oversized file. Expected: none exported.
    def test_rejects_special_linked_and_oversized_inputs(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            corpus = root / 'corpus'
            corpus.mkdir()
            original = root / 'other'
            original.write_bytes(b'private')
            (corpus / 'valid').symlink_to(original)
            os.mkfifo(corpus / 'malformed')
            os.link(original, corpus / ('a' * 40))
            (corpus / ('b' * 40)).write_bytes(b'x' * (transfer.MAX_FILE_BYTES + 1))
            records, rejected = transfer.collect_inputs(root)
            self.assertEqual(records, [])
            self.assertEqual(len(rejected), 4)

    # Requirement: reject corrupted payloads without writing. Category: malformed.
    # Input: modified digest or ../ destination. Expected: ValueError, empty output.
    def test_rejects_corruption_and_destination_traversal(self):
        with tempfile.TemporaryDirectory() as scratch, tempfile.TemporaryDirectory() as output:
            root = Path(scratch)
            (root / 'corpus').mkdir()
            (root / 'corpus/valid').write_bytes(b'123')
            records, _ = transfer.collect_inputs(root)
            for change in ({'sha256': '0' * 64}, {'filename': '../outside'}):
                with self.subTest(change=change):
                    with self.assertRaises(ValueError):
                        transfer.save_input(Path(output), dict(records[0], **change))
                    self.assertEqual(list(Path(output).iterdir()), [])


if __name__ == '__main__':
    unittest.main()
