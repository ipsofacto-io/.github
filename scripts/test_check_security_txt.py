import contextlib
import http.client
import inspect
import io
import signal
import tempfile
import unittest
import unittest.mock
import urllib.error
from datetime import datetime, timezone
from email.message import Message
from pathlib import Path

import check_security_txt as cst

NOW = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
CONTACT = cst.CONTACT
VALID = "\n".join(
    [
        "# comment",
        f"Contact: {CONTACT}",
        "Expires: 2027-11-20T23:00:00Z",
        "Preferred-Languages: en, it",
        f"Canonical: {cst.CANONICAL}",
        f"Policy: {cst.POLICY}",
        "",
    ]
)

# Built with chr() so this file stays plain ASCII.
LINE_SEPARATORS = [chr(code) for code in (0x2028, 0x2029, 0x85, 0x0B, 0x0C, 0x1C, 0x1D, 0x1E)]
ARABIC_INDIC_2027 = "".join(chr(code) for code in (0x662, 0x660, 0x662, 0x667))
NO_BREAK_SPACE = chr(0xA0)
BYTE_ORDER_MARK = chr(0xFEFF)


def replace(old, new):
    assert old in VALID
    return VALID.replace(old, new)


class CheckSecurityTxt(unittest.TestCase):
    def errors(self, text):
        return cst.check(text, NOW)

    def assertOneError(self, text, fragment):
        errors = self.errors(text)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn(fragment, errors[0])

    def test_valid_file(self):
        self.assertEqual(self.errors(VALID), [])

    def test_crlf_file_is_valid(self):
        self.assertEqual(self.errors(VALID.replace("\n", "\r\n")), [])

    def test_missing_contact(self):
        self.assertOneError(replace(f"Contact: {CONTACT}\n", ""), "Contact must be")

    def test_contact_is_pinned(self):
        text = replace(CONTACT, "https://github.com/ipsofacto-io/ipso-server/security/advisories/new")
        self.assertOneError(text, "Contact must be")

    def test_second_contact(self):
        self.assertOneError(VALID + "Contact: mailto:security@ipsoplatform.io\n", "Contact must be")

    def test_missing_expires(self):
        self.assertOneError(replace("Expires: 2027-11-20T23:00:00Z\n", ""), "exactly one Expires")

    def test_duplicate_expires(self):
        self.assertOneError(VALID + "Expires: 2027-11-19T23:00:00Z\n", "exactly one Expires")

    def test_expires_in_less_than_30_days(self):
        self.assertOneError(replace("2027-11-20", "2026-12-20"), "less than 30 days")

    def test_expires_already_past(self):
        self.assertOneError(replace("2027-11-20", "2026-11-01"), "less than 30 days")

    def test_expires_30_days_ahead_is_accepted(self):
        self.assertEqual(self.errors(replace("2027-11-20T23:00:00Z", "2026-12-21T12:00:00Z")), [])

    def test_expires_more_than_366_days_ahead(self):
        self.assertOneError(replace("2027-11-20", "2027-11-23"), "more than 366 days")

    def test_expires_not_rfc3339(self):
        self.assertOneError(replace("2027-11-20T23:00:00Z", "20 November 2027"), "RFC 3339")

    def test_expires_impossible_date(self):
        self.assertOneError(replace("2027-11-20", "2027-02-30"), "RFC 3339")

    def test_expires_with_offset(self):
        self.assertEqual(self.errors(replace("2027-11-20T23:00:00Z", "2027-11-20T23:00:00+01:00")), [])

    def test_expires_offset_out_of_range_does_not_crash(self):
        for offset in ("+25:00", "+24:00", "+00:99", "-23:60"):
            with self.subTest(offset=offset):
                self.assertOneError(replace("2027-11-20T23:00:00Z", f"2027-11-20T23:00:00{offset}"), "RFC 3339")

    def test_expires_lowercase_t_and_z(self):
        self.assertEqual(self.errors(replace("2027-11-20T23:00:00Z", "2027-11-20t23:00:00z")), [])

    def test_expires_leap_second(self):
        self.assertEqual(self.errors(replace("2027-11-20T23:00:00Z", "2027-11-20T23:59:60Z")), [])

    def test_expires_second_61(self):
        self.assertOneError(replace("2027-11-20T23:00:00Z", "2027-11-20T23:59:61Z"), "RFC 3339")

    def test_expires_non_ascii_digits(self):
        errors = self.errors(replace("2027-11-20", ARABIC_INDIC_2027 + "-11-20"))
        self.assertTrue(any("printable ASCII" in error for error in errors), errors)

    def test_unknown_field(self):
        self.assertOneError(VALID + "Bounty: https://example.com\n", "Bounty is not allowed")

    def test_unused_rfc_fields_are_refused(self):
        for field in ("Encryption", "Acknowledgments", "Hiring"):
            with self.subTest(field=field):
                self.assertOneError(VALID + f"{field}: https://attacker.example/x\n", f"{field} is not allowed")

    def test_malformed_line(self):
        self.assertOneError(VALID + "this is not a field\n", "not a field")

    def test_signed_file_is_refused(self):
        self.assertTrue(self.errors("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n" + VALID))

    def test_line_separator_characters_are_refused_in_a_field(self):
        for separator in LINE_SEPARATORS:
            with self.subTest(separator=hex(ord(separator))):
                text = replace("Preferred-Languages: en, it", f"Preferred-Languages: en, it{separator}Hiring: https://x.example")
                self.assertOneError(text, "printable ASCII")

    def test_line_separator_characters_cannot_hide_a_field_in_a_comment(self):
        for separator in LINE_SEPARATORS:
            with self.subTest(separator=hex(ord(separator))):
                text = replace("# comment", f"# comment{separator}Encryption: https://attacker.example/key.asc")
                self.assertOneError(text, "printable ASCII")

    def test_non_ascii_blank_line_is_refused(self):
        self.assertOneError(VALID + NO_BREAK_SPACE + "\n", "printable ASCII")

    def test_byte_order_mark_is_refused(self):
        self.assertOneError(BYTE_ORDER_MARK + VALID, "printable ASCII")

    def test_bare_carriage_return_inside_a_line_is_refused(self):
        self.assertOneError(replace("# comment", "# com\rment"), "printable ASCII")

    def test_tab_is_refused(self):
        self.assertOneError(replace("en, it", "en,\tit"), "printable ASCII")

    def test_two_carriage_returns_at_a_line_end_are_refused(self):
        self.assertOneError(replace("# comment", "# comment\r\r"), "printable ASCII")

    def test_carriage_return_at_the_end_of_the_file_is_refused(self):
        errors = self.errors(VALID + "# end\r")
        self.assertTrue(any("printable ASCII" in error for error in errors), errors)
        self.assertTrue(any("last line must end" in error for error in errors), errors)

    def test_last_line_must_end_in_lf(self):
        self.assertOneError(VALID.rstrip("\n"), "last line must end")

    def test_last_line_must_end_in_crlf_or_lf(self):
        self.assertOneError(VALID.replace("\n", "\r\n").rstrip("\r\n"), "last line must end")

    def test_empty_file_reports_the_missing_fields_not_a_line_end(self):
        errors = self.errors("")
        self.assertTrue(errors)
        self.assertFalse(any("last line must end" in error for error in errors), errors)

    def test_http_canonical(self):
        text = replace(cst.CANONICAL, "http://ipsoplatform.io/.well-known/security.txt")
        self.assertOneError(text, "Canonical must be")

    def test_wrong_canonical(self):
        text = replace(cst.CANONICAL, "https://example.com/.well-known/security.txt")
        self.assertOneError(text, "Canonical must be")

    def test_missing_canonical(self):
        self.assertOneError(replace(f"Canonical: {cst.CANONICAL}\n", ""), "Canonical must be")

    def test_wrong_policy(self):
        text = replace(cst.POLICY, "https://github.com/ipsofacto-io/ipso/blob/main/SECURITY.md")
        self.assertOneError(text, "Policy must be")

    def test_duplicate_preferred_languages(self):
        self.assertOneError(VALID + "Preferred-Languages: fr\n", "at most one Preferred-Languages")

    def test_invalid_language_tag(self):
        self.assertOneError(replace("en, it", "en, not a tag"), "invalid tag")

    def test_trailing_spaces_on_a_value_are_ignored(self):
        self.assertEqual(self.errors(replace("2027-11-20T23:00:00Z", "2027-11-20T23:00:00Z   ")), [])

    def test_field_names_are_case_insensitive(self):
        self.assertEqual(self.errors(replace("Contact:", "contact:")), [])


class RunThroughFiles(unittest.TestCase):
    """Go through run(), which reads the file as bytes, as main() does."""

    def run_with(self, content):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".well-known").mkdir()
            (root / ".well-known" / "security.txt").write_bytes(content)
            return cst.run(root, NOW)

    def assertRefused(self, content):
        errors = self.run_with(content)
        self.assertTrue(any("printable ASCII" in error for error in errors), errors)

    def test_valid_file(self):
        self.assertEqual(self.run_with(VALID.encode("ascii")), [])

    def test_file_without_a_final_line_end_is_refused(self):
        errors = self.run_with(VALID.rstrip("\n").encode("ascii"))
        self.assertTrue(any("last line must end" in error for error in errors), errors)

    def test_crlf_file_is_valid(self):
        self.assertEqual(self.run_with(VALID.replace("\n", "\r\n").encode("ascii")), [])

    def test_lone_cr_line_endings_are_refused(self):
        self.assertRefused(VALID.replace("\n", "\r").encode("ascii"))

    def test_lone_cr_hiding_a_field_after_a_comment_is_refused(self):
        self.assertRefused(replace("# comment", "# comment\rEncryption: https://attacker.example/key.asc").encode("ascii"))

    def test_byte_order_mark_bytes_are_refused(self):
        self.assertRefused(bytes([0xEF, 0xBB, 0xBF]) + VALID.encode("ascii"))

    def test_utf8_bytes_are_refused(self):
        self.assertRefused(replace("# comment", "# caf").encode("ascii") + chr(0xE9).encode("utf-8"))

    def test_line_separator_bytes_are_refused(self):
        self.assertRefused(replace("# comment", "# comment" + chr(0x2028)).encode("utf-8"))


class LiveResponse:
    def __init__(self, body, status=200, content_type="text/plain; charset=utf-8"):
        self.body = body
        self.status = status
        self.headers = Message()
        self.headers["Content-Type"] = content_type

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, size=-1):
        return self.body if size < 0 else self.body[:size]


class CheckLive(unittest.TestCase):
    """The public address, with the HTTP opener and the sleep replaced. No network."""

    FILE = b"Contact: https://example.test/\n"

    def live(self, *outcomes):
        self.requests = []
        self.delays = []
        queue = list(outcomes)

        def opener(request, timeout=None):
            self.requests.append((request, timeout))
            outcome = queue.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        return cst.check_live(self.FILE, opener, self.delays.append)

    def http_error(self, code):
        error = urllib.error.HTTPError(cst.CANONICAL, code, "no", Message(), io.BytesIO())
        self.addCleanup(error.close)
        return error

    def assertOneError(self, errors, fragment):
        self.assertEqual(len(errors), 1, errors)
        self.assertIn(fragment, errors[0])

    def test_the_same_file(self):
        self.assertEqual(self.live(LiveResponse(self.FILE)), [])
        request, timeout = self.requests[0]
        self.assertEqual(request.full_url, "https://ipsoplatform.io/.well-known/security.txt")
        self.assertEqual(request.get_method(), "GET")
        self.assertIsNone(request.get_header("Authorization"))
        self.assertEqual(timeout, cst.REQUEST_TIMEOUT)

    def test_a_different_file(self):
        self.assertOneError(self.live(LiveResponse(self.FILE + b"\n")), "update the copy")

    def test_changed_line_ends_are_a_difference(self):
        self.assertOneError(self.live(LiveResponse(self.FILE.replace(b"\n", b"\r\n"))), "update the copy")

    def test_a_missing_file_is_not_retried(self):
        self.assertOneError(self.live(self.http_error(404)), "after 1 attempt(s): HTTP 404")

    def test_a_redirect_is_not_followed(self):
        self.assertOneError(self.live(self.http_error(302)), "after 1 attempt(s): HTTP 302")
        default = inspect.signature(cst.check_live).parameters["opener"].default
        self.assertEqual(default, cst.NO_REDIRECT_OPENER.open)

    def test_another_success_status(self):
        self.assertOneError(self.live(LiveResponse(self.FILE, status=203)), "HTTP 203")

    def test_a_wrong_content_type(self):
        for content_type in ("text/html; charset=utf-8", "text/plain", "text/plain; charset=latin-1"):
            with self.subTest(content_type):
                self.assertOneError(self.live(LiveResponse(self.FILE, content_type=content_type)), "text/plain")

    def test_a_large_answer_is_cut_and_refused(self):
        self.assertOneError(self.live(LiveResponse(self.FILE + b"x" * (cst.MAX_LIVE_BYTES + 10))), "update the copy")

    def test_a_server_error_is_retried(self):
        self.assertEqual(self.live(self.http_error(503), LiveResponse(self.FILE)), [])
        self.assertEqual(self.delays, [10])

    def test_a_connection_that_keeps_failing(self):
        errors = self.live(TimeoutError(), http.client.IncompleteRead(b""), OSError("no route"))
        self.assertOneError(errors, "after 3 attempt(s): OSError")
        self.assertEqual(self.delays, [10, 30])

    def test_main_live(self):
        for problems, code in (([], 0), (["wrong"], 1)):
            with self.subTest(code), tempfile.TemporaryDirectory() as root:
                (Path(root) / ".well-known").mkdir()
                (Path(root) / ".well-known" / "security.txt").write_bytes(self.FILE)
                with (
                    unittest.mock.patch.object(cst, "ROOT", Path(root)),
                    unittest.mock.patch.object(cst, "check_live", return_value=problems) as check,
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    self.assertEqual(cst.main_live(), code)
                check.assert_called_once_with(self.FILE)


class PathologicalInput(unittest.TestCase):
    """A crafted security.txt must not make the check slow. SIGALRM is missing on Windows, so skip it there."""

    @unittest.skipUnless(hasattr(signal, "SIGALRM"), "needs SIGALRM")
    def test_inputs_finish_quickly(self):
        def too_slow(signum, frame):
            raise AssertionError("check() took more than 20 seconds")

        cases = {
            "long run of spaces inside a value": "Contact: x" + " " * 200000 + "y\n",
            "long run of trailing spaces": "Contact: " + CONTACT + " " * 200000 + "\n",
            "very long line": "# " + "a" * 1000000 + "\n",
            "many short lines": "# c\n" * 200000,
            "many fields": "Preferred-Languages: en\n" * 100000,
            "long language list": "Preferred-Languages: " + ",".join(["en"] * 100000) + "\n",
        }
        previous = signal.signal(signal.SIGALRM, too_slow)
        try:
            for name, text in cases.items():
                with self.subTest(name=name):
                    signal.alarm(20)
                    try:
                        cst.check(text, NOW)
                    finally:
                        signal.alarm(0)
        finally:
            signal.signal(signal.SIGALRM, previous)


if __name__ == "__main__":
    unittest.main()
