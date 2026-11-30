"""Run: python -m unittest test_app -v   (uses a temp DB; needs real pqcrypto installed)"""
import unittest, os, re, tempfile, json, sqlite3
import app as A
class T(unittest.TestCase):
    @classmethod
    def setUpClass(c):
        os.environ["ADMIN_PASSWORD"] = "Adm1nPass99"; A.DB = os.path.join(tempfile.mkdtemp(), "t.db"); A.init_db()
    def user(self, n):
        c = A.app.test_client(); h = c.get("/login").get_data(as_text=True); t = re.search(r'name="?csrf"? value="?(\w+)', h).group(1)
        c.post("/register", data=dict(csrf=t, username=n, email=n + "@x.com", password="Passw0rd99")); c.post("/login", data=dict(csrf=t, username=n, password="Passw0rd99"))
        t = re.search(r'name="?csrf"? value="?(\w+)', c.get("/dashboard").get_data(as_text=True)).group(1); return c, t
    def test_flow(self):
        c, t = self.user("alice"); b, tb = self.user("bob")
        self.assertEqual(c.post("/qr", data=dict(kind="custom", data="x")).status_code, 400)       # CSRF enforced
        c.post("/qr", data=dict(csrf=t, kind="custom", data="hello"))
        d = sqlite3.connect(A.DB); qid, h = d.execute("select qr_id,sha256 from qr_codes").fetchone()
        v = lambda cl, tk, s: cl.post("/api/verify", json=dict(text=s), headers={"X-CSRF": tk}).get_json()["color"]
        self.assertEqual(v(c, t, "PQCQR1|%s|%s" % (qid, h)), "green")
        self.assertEqual(v(c, t, "PQCQR1|%s|%s" % (qid, "0" * 64)), "red")                         # tamper
        self.assertEqual(v(c, t, "PQCQR1|nope|abc"), "yellow")
        self.assertEqual(v(c, t, "http://paypa1-login.xyz"), "yellow")
        self.assertEqual(b.get("/qr/%s.png" % qid).status_code, 404)                                # isolation
        self.assertEqual(c.get("/admin").status_code, 403)                                          # RBAC

    AI = "Moreover, it is important to note that AI plays a crucial role in today's world. Furthermore, organizations utilize comprehensive and robust tools in order to streamline their multifaceted operations. Consequently, the landscape continues to evolve."
    def test_ai_and_humanizer(self):
        c, t = self.user("carol"); d, td = self.user("dave")
        r = c.post("/ai-text", data=dict(csrf=t, text=self.AI)); self.assertIn("AI-like probability", r.get_data(as_text=True))
        r = c.post("/humanizer", data=dict(csrf=t, text=self.AI, strength="strong")); self.assertEqual(r.status_code, 302)
        rid = int(r.headers["Location"].rsplit("/", 1)[1]); page = c.get("/humanizer/%d" % rid).get_data(as_text=True)
        self.assertIn("Humanizer result", page)
        txt = c.get("/humanizer/%d.txt" % rid); self.assertNotIn("Moreover", txt.get_data(as_text=True))
        self.assertEqual(c.get("/humanizer/%d.pdf" % rid).mimetype, "application/pdf")
        self.assertEqual(d.get("/humanizer/%d" % rid).status_code, 404)                              # isolation
        c.post("/humanizer/%d/qr" % rid, data=dict(csrf=t))
        db = sqlite3.connect(A.DB); qid, = db.execute("select qr_id from humanizer_runs where id=?", (rid,)).fetchone(); h, = db.execute("select sha256 from qr_codes where qr_id=?", (qid,)).fetchone()
        j = c.post("/api/verify", json=dict(text="PQCQR1|%s|%s" % (qid, h)), headers={"X-CSRF": t}).get_json()
        self.assertEqual(j["color"], "green"); self.assertIn("ai", j["text"])                         # signed + AI analysis of the QR text
        db.execute("update humanizer_runs set rewritten='tampered text' where id=?", (rid,)); db.commit()
        self.assertEqual(c.get("/humanizer/%d" % rid).status_code, 409)                              # HMAC integrity check
    def test_voting(self):
        c, t = self.user("erin"); vote = lambda cl, tk, o: cl.post("/community", data=dict(csrf=tk, form="vote", poll_id=1, option_id=o), follow_redirects=True).get_data(as_text=True)
        self.assertIn("Vote recorded", vote(c, t, 1)); self.assertIn("already voted", vote(c, t, 2))   # one vote per poll
        self.assertEqual(sqlite3.connect(A.DB).execute("select count(*) from votes where user_id=(select id from users where username='erin')").fetchone()[0], 1)
        self.assertIn("Total votes", c.get("/community").get_data(as_text=True))
        c.post("/community", data=dict(csrf=t, form="feedback", rating=5, comment="great", context="humanizer"))
        self.assertEqual(sqlite3.connect(A.DB).execute("select count(*) from feedback").fetchone()[0] >= 1, True)
        self.assertEqual(c.post("/admin", data=dict(csrf=t, form="poll_new", question="x", options="a\nb")).status_code, 403)   # only admin
        a = A.app.test_client(); tk = re.search(r'name="?csrf"? value="?(\w+)', a.get("/login").get_data(as_text=True)).group(1)
        a.post("/login", data=dict(csrf=tk, username="admin", password="Adm1nPass99")); tk = re.search(r'name="?csrf"? value="?(\w+)', a.get("/admin").get_data(as_text=True)).group(1)
        a.post("/admin", data=dict(csrf=tk, form="poll_new", question="Best feature?", options="QR\nAI\nHumanizer"))
        self.assertEqual(sqlite3.connect(A.DB).execute("select count(*) from poll_options where poll_id=2").fetchone()[0], 3)
        a.post("/admin", data=dict(csrf=tk, form="poll_toggle", id=2)); self.assertIn("closed", vote(c, t, 5))
        for p in ("/dashboard", "/community", "/ai-text", "/humanizer", "/documents", "/history", "/qr", "/scan"): self.assertEqual(c.get(p).status_code, 200, p)
        self.assertEqual(a.get("/admin").status_code, 200)
    def test_documents(self):
        import io
        c, t = self.user("frank"); f = lambda b, n="a.txt": (io.BytesIO(b), n)
        c.post("/documents", data=dict(csrf=t, form="sign", file=f(b"original contract")), content_type="multipart/form-data")
        ok = c.post("/documents", data=dict(csrf=t, form="verify", file=f(b"original contract")), content_type="multipart/form-data").get_data(as_text=True)
        self.assertIn("VERIFIED", ok)
        qid = sqlite3.connect(A.DB).execute("select qr_id from qr_codes where kind='document'").fetchone()[0]
        bad = c.post("/documents", data=dict(csrf=t, form="verify", qr_id=qid, file=f(b"original contract!")), content_type="multipart/form-data").get_data(as_text=True)
        self.assertIn("MODIFIED", bad)
        unk = c.post("/documents", data=dict(csrf=t, form="verify", file=f(b"never signed")), content_type="multipart/form-data").get_data(as_text=True)
        self.assertIn("UNKNOWN", unk)
if __name__ == "__main__": unittest.main()
