import unittest

from websec_scanner import FormParser, validate_url, build_recommendations


class UrlScopeTests(unittest.TestCase):
    def test_accepts_local_targets(self):
        self.assertEqual(validate_url("http://localhost:8000"), "http://localhost:8000/")
        self.assertEqual(validate_url("http://127.0.0.1/a"), "http://127.0.0.1/a")

    def test_rejects_remote_targets(self):
        for url in ("https://example.com", "http://192.168.1.2", "file:///tmp/a"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_url(url)


class FormParserTests(unittest.TestCase):
    def test_finds_forms_and_fields(self):
        parser = FormParser()
        parser.feed('<form action="/login" method="post"><input name="user" type="text"><input type="password" name="pass"><textarea name="note"></textarea></form>')
        self.assertEqual(parser.forms[0]["action"], "/login")
        self.assertEqual(parser.forms[0]["method"], "post")
        self.assertEqual([item["name"] for item in parser.forms[0]["inputs"]], ["user", "pass", "note"])


class RecommendationTests(unittest.TestCase):
    def test_generates_recommendations(self):
        result = {
            "missing_security_headers": [
                {"name": "X-Frame-Options", "purpose": "Prevents unwanted framing."}
            ],
            "exposed_sensitive_files": [],
            "admin_paths_responding": [],
            "sensitive_error_indicators": []
        }
        recommendations = build_recommendations(result)
        self.assertTrue(any("X-Frame-Options" in item for item in recommendations))

    def test_no_issues_message(self):
        result = {
            "missing_security_headers": [],
            "exposed_sensitive_files": [],
            "admin_paths_responding": [],
            "sensitive_error_indicators": []
        }
        recommendations = build_recommendations(result)
        self.assertTrue(any("No issues were detected" in item for item in recommendations))


if __name__ == "__main__":
    unittest.main()


class PDFReportTests(unittest.TestCase):
    def test_creates_valid_pdf(self):
        import tempfile
        from pathlib import Path
        from websec_scanner import write_pdf_report

        result = {
            "target": "http://127.0.0.1:8000/",
            "scanned_at": "2026-12-28",
            "http_status": 200,
            "risk_level": "Low",
            "risk_points": 0,
            "missing_security_headers": [],
            "exposed_sensitive_files": [],
            "admin_paths_responding": [],
            "sensitive_error_indicators": [],
            "recommendations": ["Continue regular security reviews."],
            "scope": "localhost only"
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "test-report.pdf"
            write_pdf_report(result, str(output))

            self.assertTrue(output.exists())
            self.assertGreater(output.stat().st_size, 0)
            self.assertTrue(output.read_bytes().startswith(b"%PDF"))
