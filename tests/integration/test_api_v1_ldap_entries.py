from tests.integration.base import IntegrationTestBase

class TestApiV1LdapEntries(IntegrationTestBase):
    def test_ldap_entries_lifecycle(self):
        # 1. Create Domain
        payload = {
            "dn": "dc=test,dc=com",
            "structuralObjectClass": "domain",
            "objectClasses": ["top", "domain"],
            "attributes": {"dc": ["test"]}
        }
        res = self.client.post("/api/v1/ldap/entries", json=payload, headers=self.headers)
        self.assertEqual(res.status_code, 201)

        # 2. Get entry
        res = self.client.get("/api/v1/ldap/entries/dc=test,dc=com", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["attributes"]["dc"], ["test"])

        # 3. Validation failure (missing MUST attributes for posixAccount)
        invalid_payload = {
            "dn": "uid=invalid,dc=test,dc=com",
            "structuralObjectClass": "inetOrgPerson",
            "objectClasses": ["top", "person", "inetOrgPerson", "posixAccount"],
            "attributes": {
                "cn": ["Invalid"], "sn": ["User"], "uid": ["invalid"], "homeDirectory": ["/home/invalid"]
            } # Missing uidNumber and gidNumber
        }
        res = self.client.post("/api/v1/ldap/entries", json=invalid_payload, headers=self.headers)
        self.assertEqual(res.status_code, 400)

        # 4. Search with LDAP filter
        res = self.client.get("/api/v1/ldap/entries?filter=(dc=test)", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(len(res.json()["result"]), 1)

        # 5. Cleanup
        self.client.delete("/api/v1/ldap/entries/dc=test,dc=com", headers=self.headers)

    def test_ldap_referential_integrity(self):
        user_dn = "uid=integrity-user,dc=example,dc=com"
        group_dn = "cn=integrity-group,dc=example,dc=com"

        # Create User
        self.client.post("/api/v1/ldap/entries", json={
            "dn": user_dn, "structuralObjectClass": "inetOrgPerson",
            "objectClasses": ["top", "person", "inetOrgPerson", "posixAccount"],
            "attributes": {
                "cn": ["Integrity"], "sn": ["User"], "uid": ["integrity-user"],
                "uidNumber": [7000], "gidNumber": [7000], "homeDirectory": ["/home/int"]
            }
        }, headers=self.headers)

        # Create Group with User
        self.client.post("/api/v1/ldap/entries", json={
            "dn": group_dn, "structuralObjectClass": "posixGroup",
            "objectClasses": ["top", "posixGroup"],
            "attributes": { "cn": ["integrity-group"], "gidNumber": [7000], "memberUid": ["integrity-user"] }
        }, headers=self.headers)

        # Verify memberOf on user
        res = self.client.get(f"/api/v1/ldap/entries/{user_dn}", headers=self.headers)
        self.assertIn(group_dn, res.json()["attributes"].get("memberOf", []))

        # Delete User -> Check Group cleanup (memberUid should be empty)
        self.client.delete(f"/api/v1/ldap/entries/{user_dn}", headers=self.headers)
        res = self.client.get(f"/api/v1/ldap/entries/{group_dn}", headers=self.headers)
        self.assertNotIn("integrity-user", res.json()["attributes"].get("memberUid", []))

        # Cleanup
        self.client.delete(f"/api/v1/ldap/entries/{group_dn}", headers=self.headers)

    def test_ldap_transitive_membership(self):
        u_dn = "uid=t-user,dc=example,dc=com"
        ga_dn = "cn=group-parent,dc=example,dc=com"
        gb_dn = "cn=group-child,dc=example,dc=com"

        # 1. Create User
        self.client.post("/api/v1/ldap/entries", json={
            "dn": u_dn, "structuralObjectClass": "inetOrgPerson",
            "objectClasses": ["top", "person", "inetOrgPerson", "posixAccount"],
            "attributes": {
                "cn": ["T"], "sn": ["U"], "uid": ["t-user"],
                "uidNumber": [8000], "gidNumber": [8000], "homeDirectory": ["/t"]
            }
        }, headers=self.headers)

        # 2. Create Group Child with User
        self.client.post("/api/v1/ldap/entries", json={
            "dn": gb_dn, "structuralObjectClass": "posixGroup",
            "objectClasses": ["top", "posixGroup"],
            "attributes": { "cn": ["child"], "gidNumber": [8001], "memberUid": ["t-user"] }
        }, headers=self.headers)

        # 3. Create Group Parent with Group Child
        self.client.post("/api/v1/ldap/entries", json={
            "dn": ga_dn, "structuralObjectClass": "posixGroup",
            "objectClasses": ["top", "posixGroup"],
            "attributes": { "cn": ["parent"], "gidNumber": [8002], "member": [gb_dn] }
        }, headers=self.headers)

        # 4. Verify Transitive memberOf
        res = self.client.get(f"/api/v1/ldap/entries/{u_dn}", headers=self.headers)
        member_of = res.json()["attributes"].get("memberOf", [])
        self.assertIn(ga_dn, member_of)
        self.assertIn(gb_dn, member_of)

        # Cleanup
        for dn in [u_dn, ga_dn, gb_dn]:
            self.client.delete(f"/api/v1/ldap/entries/{dn}", headers=self.headers)

    def test_ldap_other_object_types(self):
        # Test ipHost
        host_dn = "cn=testhost,dc=example,dc=com"
        res = self.client.post("/api/v1/ldap/entries", json={
            "dn": host_dn, "structuralObjectClass": "ipHost",
            "objectClasses": ["top", "ipHost", "device"],
            "attributes": { "cn": ["testhost"], "ipHostNumber": ["10.0.0.1"] }
        }, headers=self.headers)
        self.assertEqual(res.status_code, 201)

        # Test ipService
        svc_dn = "cn=testservice,dc=example,dc=com"
        res = self.client.post("/api/v1/ldap/entries", json={
            "dn": svc_dn, "structuralObjectClass": "ipService",
            "objectClasses": ["top", "ipService"],
            "attributes": { "cn": ["testservice"], "ipServicePort": [123], "ipServiceProtocol": ["udp"] }
        }, headers=self.headers)
        self.assertEqual(res.status_code, 201)

        # Cleanup
        self.client.delete(f"/api/v1/ldap/entries/{host_dn}", headers=self.headers)
        self.client.delete(f"/api/v1/ldap/entries/{svc_dn}", headers=self.headers)
