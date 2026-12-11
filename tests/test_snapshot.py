"""Daily snapshots, offline: the function with fake tables, and sc.py list and restore with AWS faked."""
import io
import json
import sys
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import test_saved as saved  # ours: load() and the sc module

sc = saved.sc


class Function(unittest.TestCase):
    def test_copies_every_app_across_pages_with_a_30_day_expiry(self):
        pages = [{"Items": [{"app": "a", "saved": "{}", "ver": 1}], "LastEvaluatedKey": {"app": "a"}},
                 {"Items": [{"app": "b", "saved": '{"n": 1}', "ver": 4}]}]
        put, asked = [], []

        class Table:
            def scan(self, **kw):
                asked.append(kw)
                return pages[len(asked) - 1]

            def put_item(self, Item):
                put.append(Item)

        fake = types.SimpleNamespace(resource=lambda _: types.SimpleNamespace(Table=lambda name: Table()))
        with mock.patch.dict(sys.modules, {"boto3": fake}), redirect_stdout(io.StringIO()):
            out = saved.load("snapshot/handler.py", "snapshot").lambda_handler({}, None)
        self.assertEqual(out["copied"], 2)
        self.assertEqual(asked[1]["ExclusiveStartKey"], {"app": "a"})
        self.assertEqual([(i["app"], i["saved"], i["ver"], i["date"]) for i in put],
                         [("a", "{}", 1, out["date"]), ("b", '{"n": 1}', 4, out["date"])])
        self.assertEqual(put[0]["expires"] - put[0]["taken"], 30 * 86400)


class Restore(unittest.TestCase):
    def setUp(self):
        self.put = []
        self.snapshots = {"2026-12-10": {"date": {"S": "2026-12-10"}, "saved": {"S": '{"names": ["Old"]}'},
                                         "ver": {"N": "2"}}}

        def aws(*args, **_):
            if "put-item" in args:
                self.put.append(json.loads(Path(args[-1].removeprefix("file://")).read_text()))
            elif "query" in args:
                return {"Items": list(self.snapshots.values())}
            elif sc.SNAPSHOT_TABLE in args:
                key = json.loads(args[args.index("--key") + 1])
                item = self.snapshots.get(key["date"]["S"])
                return {"Item": item} if item else {}
            elif sc.TABLE in args:
                return {"Item": {"saves": {"BOOL": True}}}
            else:
                return {"Item": {"saved": {"S": '{"names": ["Ana"]}'}, "ver": {"N": "3"}}}

        self.addCleanup(setattr, sc, "aws", sc.aws)
        sc.aws = aws

    def test_restore_from_a_date_writes_that_snapshot_as_the_next_version(self):
        with redirect_stdout(io.StringIO()):
            sc.restore("signup", "2026-12-10")
        self.assertEqual(self.put[0]["Item"]["saved"], {"S": '{"names": ["Old"]}'})
        self.assertEqual(self.put[0]["Item"]["ver"], {"N": "4"})

    def test_a_date_with_no_snapshot_changes_nothing(self):
        with self.assertRaises(SystemExit):
            sc.restore("signup", "2026-01-01")
        self.assertEqual(self.put, [])

    def test_list_shows_dates_but_not_what_was_saved(self):
        out = io.StringIO()
        with redirect_stdout(out):
            sc.snapshots("signup")
        self.assertIn("2026-12-10", out.getvalue())
        self.assertNotIn("Old", out.getvalue())


if __name__ == "__main__":
    unittest.main()
