"""Regression tests for security_check.py.

Run from the repo root:   python3 -m unittest discover -s .github/scripts -v

Each test builds a throwaway git repo with one planted problem and asserts the
matching check catches it, plus a clean repo that must pass every check.
"""
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import security_check as sc  # noqa: E402

NOREPLY = "1+tester@users.noreply.github.com"
BEACON = "<script defer src='https://static.cloudflareinsights.com/beacon.min.js'></script>"
CLEAN_PAGE = (
    "<!DOCTYPE html><html><head>"
    '<link href="https://fonts.googleapis.com/css2?family=Inter" rel="stylesheet">'
    "</head><body>"
    '<a href="https://example.com/" target="_blank" rel="noopener noreferrer">src</a>'
    '<form action="https://buttondown.com/api/emails/embed-subscribe/x" method="post" target="_blank"></form>'
    f"{BEACON}</body></html>"
)


class RepoCase(unittest.TestCase):
    def setUp(self):
        self._cwd = os.getcwd()
        self._tmp = tempfile.TemporaryDirectory()
        # Isolate from the developer's own git config and global gitignore
        # (which, e.g., ignores .claude/settings.local.json).
        env = mock.patch.dict(os.environ, {
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "XDG_CONFIG_HOME": self._tmp.name,
            "HOME": self._tmp.name,
        })
        env.start()
        self.addCleanup(env.stop)
        self.repo = os.path.join(self._tmp.name, "repo")
        os.mkdir(self.repo)
        os.chdir(self.repo)
        self._git("init", "-q", "-b", "main")
        self._set_email(NOREPLY)
        self.write("index.html", CLEAN_PAGE)
        self.commit("baseline")
        self.baseline = sc.git("rev-parse", "HEAD").strip()

    def tearDown(self):
        os.chdir(self._cwd)
        self._tmp.cleanup()

    def _git(self, *args):
        subprocess.run(["git", *args], check=True, capture_output=True)

    def _set_email(self, email):
        self._git("config", "user.email", email)
        self._git("config", "user.name", "tester")

    def write(self, path, content):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)

    def commit(self, msg="change"):
        self._git("add", "-A")
        self._git("commit", "-q", "--allow-empty", "-m", msg)

    def run_check(self, denylist=None):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = sc.run(denylist_path=denylist, baseline=self.baseline)
        return code, buf.getvalue()

    def assert_fails(self, check_name, denylist=None):
        code, out = self.run_check(denylist)
        self.assertEqual(code, 1, out)
        self.assertIn(f"[FAIL] {check_name}", out)
        return out


class CleanRepo(RepoCase):
    def test_clean_repo_passes(self):
        self.write("blog/post/index.html", CLEAN_PAGE)
        self.commit()
        code, out = self.run_check()
        self.assertEqual(code, 0, out)


class Secrets(RepoCase):
    def test_aws_key_detected_and_value_masked(self):
        key = "AKIA" + "ABCDEFGHIJKLMNOP"
        self.write("notes.txt", f"key = {key}\n")
        self.commit()
        out = self.assert_fails("secrets")
        self.assertIn("notes.txt:1: possible AWS access key", out)
        self.assertNotIn(key, out)

    def test_private_key_block_detected(self):
        self.write("x.txt", "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n")
        self.commit()
        self.assert_fails("secrets")

    def test_cloudflare_beacon_token_is_not_a_secret(self):
        self.write("index.html", CLEAN_PAGE.replace(
            BEACON, "<script src='https://static.cloudflareinsights.com/beacon.min.js' "
                    "data-cf-beacon='{\"token\": \"12acd0f360f14e9c95101748b0fb8edc\"}'></script>"))
        self.commit()
        code, out = self.run_check()
        self.assertEqual(code, 0, out)


class Sensitive(RepoCase):
    def test_tracked_claude_md_fails(self):
        self.write("CLAUDE.md", "internal notes")
        self.commit()
        self.assert_fails("sensitive")

    def test_tracked_claude_settings_fails(self):
        self.write(".claude/settings.local.json", "{}")
        self.commit()
        self.assert_fails("sensitive")

    def test_tracked_env_file_fails(self):
        self.write(".env", "X=1")
        self.commit()
        self.assert_fails("sensitive")


class InsecureLoad(RepoCase):
    def test_http_script_fails(self):
        self.write("index.html", CLEAN_PAGE.replace("</body>", '<script src="http://cdn.example/x.js"></script></body>'))
        self.commit()
        self.assert_fails("insecure-load")

    def test_http_form_action_fails(self):
        self.write("index.html", CLEAN_PAGE.replace("https://buttondown", "http://buttondown"))
        self.commit()
        self.assert_fails("insecure-load")

    def test_plain_http_hyperlink_is_allowed(self):
        self.write("index.html", CLEAN_PAGE.replace("</body>", '<a href="http://old.example/">old source</a></body>'))
        self.commit()
        code, out = self.run_check()
        self.assertEqual(code, 0, out)


class TabNabbing(RepoCase):
    def test_blank_link_without_noopener_fails(self):
        self.write("index.html", CLEAN_PAGE.replace(' rel="noopener noreferrer"', ""))
        self.commit()
        self.assert_fails("tab-nabbing")


class Analytics(RepoCase):
    def test_page_without_beacon_fails(self):
        self.write("about/index.html", CLEAN_PAGE.replace(BEACON, ""))
        self.commit()
        out = self.assert_fails("analytics")
        self.assertIn("about/index.html", out)


class CommitEmail(RepoCase):
    def test_personal_author_email_after_baseline_fails(self):
        self._set_email("someone@example.com")
        self.write("a.txt", "x")
        self.commit()
        out = self.assert_fails("commit-email")
        self.assertNotIn("someone@example.com", out)

    def test_commits_before_baseline_are_ignored(self):
        # Rebuild history: personal-email commit first, then a noreply baseline.
        self._set_email("someone@example.com")
        self.write("old.txt", "x")
        self.commit("old")
        self._set_email(NOREPLY)
        self.write("new.txt", "y")
        self.commit("new")
        self.baseline = sc.git("rev-parse", "HEAD~1").strip()
        code, out = self.run_check()
        # Only HEAD is in range, and it uses a noreply address.
        self.assertEqual(code, 0, out)


class Denylist(RepoCase):
    def test_denylisted_term_fails_without_printing_it(self):
        deny = os.path.join(self._tmp.name, "deny.txt")  # outside the repo
        with open(deny, "w") as f:
            f.write("# personal strings\nSecretSurname\n")
        self.write("about/index.html", CLEAN_PAGE.replace("</body>", "<p>by secretsurname</p></body>"))
        self.commit()
        out = self.assert_fails("denylist", denylist=deny)
        self.assertNotIn("secretsurname", out.lower())
        self.assertIn("denylist entry #1", out)

    def test_missing_denylist_is_skipped(self):
        code, out = self.run_check(denylist="/nonexistent/deny.txt")
        self.assertEqual(code, 0, out)
        self.assertIn("skipped", out)


if __name__ == "__main__":
    unittest.main()
