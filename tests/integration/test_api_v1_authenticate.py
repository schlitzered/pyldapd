from tests.integration.base import IntegrationTestBase

class TestApiV1Authenticate(IntegrationTestBase):
    def test_authenticate_lifecycle(self):
        # Test Login
        payload = {"user": "admin", "password": "adminpass"}
        res = self.client.post("/api/v1/authenticate", json=payload)
        self.assertEqual(res.status_code, 201)
        self.assertEqual(res.json()["user"], "admin")

        # Test Get Session
        res = self.client.get("/api/v1/authenticate")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["user"], "admin")

        # Test Logout
        res = self.client.delete("/api/v1/authenticate")
        self.assertEqual(res.status_code, 200)

        # Test Get Session after Logout
        res = self.client.get("/api/v1/authenticate")
        self.assertEqual(res.status_code, 401)
