"""Pinned, bounded local selection primitives; no parser/provider/network."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from geometry_gate.selection import SelectionError,_read,_strict_json,_pinned,digest,contract_bytes

class SelectionTests(unittest.TestCase):
    def test_exact_sha_and_contract_json(self):
        raw=contract_bytes({"x":0.25,"y":1,"z":"fixture"})
        self.assertEqual(_strict_json(raw),{"x":0.25,"y":1,"z":"fixture"})
        self.assertEqual(_pinned(digest(raw)),digest(raw))
        for h in ("0"*63,"A"*64,None,True,"not a hash"):
            with self.assertRaises(SelectionError):_pinned(h)

    def test_duplicate_nonfinite_and_oversized_numbers(self):
        for raw in (b'{"x":1,"x":2}',b'{"x":NaN}',b'{"x":1e999}',b'{"x":'+b"9"*33+b'}',b'[]',b'null'):
            with self.subTest(raw=raw),self.assertRaises(SelectionError):_strict_json(raw)
        with self.assertRaises(SelectionError):contract_bytes({"x":float("nan")})

    def test_bounded_explicit_regular_files_only(self):
        with TemporaryDirectory() as t:
            path=Path(t)/"input.json";path.write_bytes(b"123")
            self.assertEqual(_read(path,3),b"123")
            with self.assertRaises(SelectionError):_read(path,2)
            linked=Path(t)/"linked.json";linked.symlink_to(path)
            with self.assertRaises(SelectionError):_read(linked,3)
            with self.assertRaises(SelectionError):_read(Path(t),1024)
            with self.assertRaises(SelectionError):_read(Path(t)/"absent",1024)

if __name__=="__main__":unittest.main()
