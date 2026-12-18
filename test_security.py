import unittest

import app as application


class SecurityTests(unittest.TestCase):
    def setUp(self):
        application.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.client = application.app.test_client()

    def test_unauthenticated_admin_redirect(self):
        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_student_cannot_access_admin_url(self):
        with self.client.session_transaction() as session:
            session["user_id"] = 999
            session["role"] = "student"
            session["user_name"] = "Test Student"
            session["last_activity"] = 4102444800
        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/student/dashboard", response.headers["Location"])

    def test_student_cannot_post_admin_delete(self):
        with self.client.session_transaction() as session:
            session["user_id"] = 999
            session["role"] = "student"
            session["user_name"] = "Test Student"
            session["last_activity"] = 4102444800
        response = self.client.post("/books", data={"action": "delete", "id": "1"})
        self.assertEqual(response.status_code, 302)
        self.assertIn("/student/dashboard", response.headers["Location"])

    def test_security_headers(self):
        response = self.client.get("/login")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors", response.headers["Content-Security-Policy"])

    def test_csrf_rejects_missing_token(self):
        application.app.config["WTF_CSRF_ENABLED"] = True
        response = application.app.test_client().post("/login", data={"email": "x", "password": "x"})
        self.assertEqual(response.status_code, 400)
        application.app.config["WTF_CSRF_ENABLED"] = False


if __name__ == "__main__":
    unittest.main()
