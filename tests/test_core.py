import tempfile,unittest
from pathlib import Path
from phishing_triage.core import analyze
FIX=Path(__file__).parents[1]/"examples"/"suspicious.eml"
class TriageTests(unittest.TestCase):
 def test_detects_indicators_redacts(self):
  r=analyze(FIX);codes={x["code"] for x in r["findings"]};self.assertTrue({"reply_to_domain_mismatch","display_name_domain_mismatch","external_url","risky_attachment","authentication_failure"}<=codes);self.assertEqual(r["from"],"[redacted-address]");self.assertNotIn("alerts@unrelated.test",str(r))
 def test_opt_in_addresses(self):self.assertEqual(analyze(FIX,False)["from"],"alerts@unrelated.test")
 def test_never_fetches(self):self.assertIn("not fetched",analyze(FIX)["safety"])
 def test_empty_message(self):
  with tempfile.NamedTemporaryFile() as f:
   f.write(b"Subject: hello\n\nplain text");f.flush();self.assertEqual(analyze(f.name)["findings"],[])
if __name__=="__main__":unittest.main()
