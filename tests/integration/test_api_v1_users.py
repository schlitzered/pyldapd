from tests.integration.base import IntegrationTestBase

class TestApiV1Users(IntegrationTestBase):
    def test_users_crud(self):
        # Create User
        payload = {
            "admin": False,
            "email": "user1@example.com",
            "name": "User One",
            "password": "user1pass"
        }
        res = self.client.post("/api/v1/users/user1", json=payload, headers=self.headers)
        self.assertEqual(res.status_code, 201)
        self.assertEqual(res.json()["id"], "user1")

        # Get User
        res = self.client.get("/api/v1/users/user1", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["name"], "User One")

        # Search Users
        res = self.client.get("/api/v1/users", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        self.assertGreaterEqual(len(res.json()["result"]), 2) # admin + user1

        # Update User
        payload = {"name": "User One Updated"}
        res = self.client.put("/api/v1/users/user1", json=payload, headers=self.headers)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["name"], "User One Updated")

        # Delete User
        res = self.client.delete("/api/v1/users/user1", headers=self.headers)
        self.assertEqual(res.status_code, 200)
