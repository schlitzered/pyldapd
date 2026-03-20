from tests.integration.base import IntegrationTestBase

class TestApiV1Teams(IntegrationTestBase):
    def test_teams_crud(self):
        # Create Team
        payload = {"ldap_group": "cn=admins,ou=groups,dc=example,dc=com", "users": ["admin"]}
        res = self.client.post("/api/v1/teams/admins", json=payload, headers=self.headers)
        self.assertEqual(res.status_code, 201)
        self.assertEqual(res.json()["id"], "admins")

        # Get Team
        res = self.client.get("/api/v1/teams/admins", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["ldap_group"], "cn=admins,ou=groups,dc=example,dc=com")

        # Delete Team
        res = self.client.delete("/api/v1/teams/admins", headers=self.headers)
        self.assertEqual(res.status_code, 200)
