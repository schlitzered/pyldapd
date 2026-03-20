from tests.integration.base import IntegrationTestBase

class TestApiV1UsersCredentials(IntegrationTestBase):
    def test_credentials_lifecycle(self):
        # Create Credential for admin
        payload = {"description": "admin key"}
        res = self.client.post("/api/v1/users/admin/credentials", json=payload, headers=self.headers)
        self.assertEqual(res.status_code, 201)
        cred_id = res.json()["id"]
        cred_secret = res.json()["secret"]

        # Use new credential
        new_headers = {"x-secret-id": cred_id, "x-secret": cred_secret}
        res = self.client.get("/api/v1/authenticate", headers=new_headers)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["user"], "admin")

        # Delete Credential
        res = self.client.delete(f"/api/v1/users/admin/credentials/{cred_id}", headers=self.headers)
        self.assertEqual(res.status_code, 200)
