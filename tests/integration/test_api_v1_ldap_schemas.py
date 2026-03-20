from tests.integration.base import IntegrationTestBase

class TestApiV1LdapSchemas(IntegrationTestBase):
    def test_ldap_schemas(self):
        # List Schemas
        res = self.client.get("/api/v1/ldap/schemas", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        self.assertIn("posixaccount", res.json()["schemas"])

        # Get specific schema
        res = self.client.get("/api/v1/ldap/schemas/posixaccount", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["name"], "posixaccount")
        self.assertIn("properties", res.json()["json_schema"])
