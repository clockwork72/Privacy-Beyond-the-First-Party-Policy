"""Offline regression tests. Run after the data are extracted."""
import argparse
import contextlib
import io
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "code/scripts"))
import extract_data
import run_benchmark
import check_experiments
import evaluation
import verifier


class ReleaseTests(unittest.TestCase):
    def test_corrupt_manifest(self):
        with TemporaryDirectory() as tmp:
            temp = Path(tmp)
            (temp / "dataset.tar.gz").symlink_to(ROOT / "data/dataset.tar.gz")
            name = "MANIFEST.sha256.json"
            entries = json.loads((ROOT / "data" / name).read_text())
            entries[next(iter(entries))] = "0" * 64
            (temp / name).write_text(json.dumps(entries))
            with self.assertRaisesRegex(ValueError, "Hash mismatch"):
                extract_data.extract(temp)
            self.assertFalse((temp / "raw").exists())

    def test_verifier_with_stub(self):
        with contextlib.redirect_stdout(io.StringIO()):
            item = evaluation._evaluate_patterns()["cross_findings"][0]
        response = dict(verdict="unspecified", explanation="Fixed reply for testing the interface.",
                        confidence="low", false_alarm_category="none")
        with patch.object(verifier, "_load_cache", return_value=None), \
             patch.object(verifier, "_save_cache") as save, \
             patch.object(verifier, "_call_model", return_value=json.dumps(response)) as call:
            result = verifier.verify_candidate(item, client=None)
        self.assertEqual(result["verdict"], "unspecified")
        self.assertTrue(result["llm_verified"])
        call.assert_called_once()
        save.assert_called_once()
        self.assertFalse(verifier._validate_verdict_response({"verdict":"inconsistent"})[0])

    def test_direct_retry_and_resume(self):
        with TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            temp = Path(tmp)
            source = ROOT / "data/raw/synthetic"
            fp = next(source.glob("*__fp.txt"))
            pair = dict(site="site.example", vendor_name="vendor.example", pair_id="demo",
                        fp={"file":str(fp)},tp={"file":str(fp.with_name(fp.name.replace("__fp.", "__tp.")))})
            manifest = temp / "pairs.json"
            manifest.write_text(json.dumps({"pairs":[pair]}))
            opts = argparse.Namespace(manifest=manifest,out=temp,model="stub",max_tokens=64,runs=1,
                                      base_url="http://127.0.0.1:8080/v1")
            def reply(reason):
                return io.BytesIO(json.dumps({"choices":[{"finish_reason":reason,
                    "message":{"content":"[]"}}]}).encode())
            with patch("urllib.request.urlopen", side_effect=[reply("length"),reply("stop")]) as mock:
                self.assertEqual(run_benchmark.cmd_long(opts),1)
                self.assertEqual(run_benchmark.cmd_long(opts),0)
                self.assertEqual(run_benchmark.cmd_long(opts),0)
                self.assertEqual(mock.call_count,2)
            self.assertEqual(run_benchmark.cmd_score(argparse.Namespace(run=next(temp.rglob("outputs.jsonl")).parent)),0)

    def test_missing_pair_sensitivity(self):
        rows = check_experiments.load("stage11/qwen3-vl-32b/scores.json")
        q = [r for r in rows if r["bin"] == 4]
        self.assertEqual(round(check_experiments.score(q),3),.545)
        self.assertEqual(round(check_experiments.score(q,True),3),.486)


if __name__ == "__main__":
    unittest.main()
