import tempfile
import unittest
from pathlib import Path

from sentinelx_ml import (FEATURE_NAMES, InvalidURLError, ThreatClassifier, extract_features,
                          predict_batch, predict_url)
from sentinelx_ml.train import load_csv, train

ROOT = Path(__file__).resolve().parents[1]
LABELS = {"SAFE", "SUSPICIOUS", "PHISHING", "MALICIOUS", "UNKNOWN"}


class FeatureTests(unittest.TestCase):
    def test_feature_names_and_count(self):
        f = extract_features("https://www.example.com/a/b?x=1")
        self.assertEqual(list(f), FEATURE_NAMES)
        self.assertEqual(f["is_https"], 1.0)
        self.assertEqual(f["path_depth"], 2.0)
        self.assertEqual(f["num_query_params"], 1.0)

    def test_ip_host_and_at_symbol(self):
        self.assertEqual(extract_features("http://192.168.1.5/login")["has_ip_host"], 1.0)
        self.assertEqual(extract_features("https://paypal.com@evil.xyz/")["has_at_symbol"], 1.0)

    def test_brand_in_subdomain_vs_real_domain(self):
        self.assertEqual(extract_features("https://paypal.com.verify.xyz/")["brand_in_subdomain"], 1.0)
        self.assertEqual(extract_features("https://www.paypal.com/")["brand_in_subdomain"], 0.0)

    def test_country_tld_subdomain_count(self):
        self.assertEqual(extract_features("https://news.bbc.co.uk/")["subdomain_count"], 1.0)

    def test_scheme_less_input_accepted(self):
        self.assertEqual(extract_features("example.com/x")["is_https"], 0.0)

    def test_invalid_urls(self):
        for bad in ["", "   ", "has space.com", "http://", None, 123, "a" * 3000]:
            with self.assertRaises(InvalidURLError):
                extract_features(bad)


class PredictTests(unittest.TestCase):
    def test_result_shape(self):
        r = predict_url("https://github.com/python/cpython")
        for key in ("url", "label", "confidence", "risk_score", "is_threat",
                    "probabilities", "indicators", "model_version", "model_mode", "is_demo_model", "error"):
            self.assertIn(key, r)
        self.assertIn(r["label"], LABELS)
        self.assertTrue(0.0 <= r["confidence"] <= 1.0)
        self.assertTrue(0 <= r["risk_score"] <= 100)
        self.assertAlmostEqual(sum(r["probabilities"].values()), 1.0, places=2)

    def test_obvious_cases(self):
        self.assertEqual(predict_url("https://en.wikipedia.org/wiki/Python")["label"], "SAFE")
        self.assertIn(predict_url("http://paypal-secure-login.xyz/verify")["label"], {"PHISHING", "MALICIOUS"})
        self.assertEqual(predict_url("http://x8f3kq2m9z.top/download/setup.exe")["label"], "MALICIOUS")

    def test_bad_input_is_unknown_not_exception(self):
        r = predict_url("not a url")
        self.assertEqual(r["label"], "UNKNOWN")
        self.assertIsNotNone(r["error"])
        self.assertIsNone(r["risk_score"])
        self.assertEqual(predict_url(None)["label"], "UNKNOWN")

    def test_batch_matches_single_and_keeps_order(self):
        urls = ["https://github.com/", "bad url", "http://185.22.4.9:8080/a1b2c3.apk"]
        batch = predict_batch(urls)
        self.assertEqual(len(batch), 3)
        self.assertEqual(batch[1]["label"], "UNKNOWN")
        self.assertEqual(batch[0]["label"], predict_url(urls[0])["label"])
        self.assertEqual(batch[2]["label"], predict_url(urls[2])["label"])

    def test_demo_flag_is_exposed(self):
        self.assertEqual(predict_url("https://github.com/")["is_demo_model"],
                         predict_url("https://github.com/")["model_mode"] == "demo-synthetic")

    def test_threshold_validation(self):
        with self.assertRaises(ValueError):
            ThreatClassifier(threat_threshold=0.3, suspicious_threshold=0.5)


class TrainFromCsvTests(unittest.TestCase):
    def test_train_from_csv_produces_working_model(self):
        rows = load_csv(ROOT / "data" / "sample_urls.csv")
        self.assertGreater(len(rows), 400)
        with tempfile.TemporaryDirectory() as tmp:
            meta = train(rows, Path(tmp), mode="trained-dataset", n_estimators=30)
            self.assertEqual(meta["model_mode"], "trained-dataset")
            clf = ThreatClassifier(model_dir=tmp)
            self.assertFalse(clf.is_demo_model)
            self.assertIn(clf.predict("https://github.com/")["label"], LABELS)


if __name__ == "__main__":
    unittest.main()
