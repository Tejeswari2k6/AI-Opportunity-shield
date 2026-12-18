import unittest
from app import text_scan, detect_language, extract_urls, retrieve_knowledge

class CoreTests(unittest.TestCase):
    def test_payment_warning(self):
        findings, score = text_scan("Pay ₹999 registration fee to confirm this job.")
        self.assertTrue(any(f["id"] == "fee" for f in findings))
        self.assertGreater(score, 0)

    def test_telugu_language(self):
        self.assertEqual(detect_language("రిజిస్ట్రేషన్ ఫీజు చెల్లించండి"), "te")

    def test_url_extraction(self):
        self.assertEqual(extract_urls("Apply at https://example.com/job"), ["https://example.com/job"])

    def test_rag_retrieval(self):
        docs = retrieve_knowledge("registration fee online job fraud")
        self.assertTrue(len(docs) >= 1)

if __name__ == "__main__":
    unittest.main()
