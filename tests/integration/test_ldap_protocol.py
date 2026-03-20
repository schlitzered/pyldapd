import unittest
from ldap3 import Server, Connection, ALL, SUBTREE, MODIFY_REPLACE, MODIFY_ADD, MODIFY_DELETE
from tests.integration.base import IntegrationTestBase

class TestLdapProtocol(IntegrationTestBase):
    def setUp(self):
        super().setUp()
        self.server = Server('localhost', port=self.ldap_port, get_info=ALL)
        self.conn = Connection(self.server, auto_bind=True)

    def tearDown(self):
        self.conn.unbind()
        super().tearDown()

    def test_00_root_dse(self):
        # Apache Directory Studio and other clients use this to discover base DNs
        success = self.conn.search(
            search_base='',
            search_filter='(objectClass=*)',
            search_scope='BASE',
            attributes=['namingContexts', 'supportedLDAPVersion', 'subschemaSubentry']
        )
        self.assertTrue(success)
        self.assertEqual(len(self.conn.entries), 1)
        entry = self.conn.entries[0]
        self.assertIn('dc=example,dc=com', entry.namingContexts)
        self.assertTrue('3' in [str(v) for v in entry.supportedLDAPVersion])
        self.assertEqual(str(entry.subschemaSubentry), 'cn=subschema')

    def test_00_schema(self):
        # Test fetching schema definitions
        success = self.conn.search(
            search_base='cn=subschema',
            search_filter='(objectClass=subschema)',
            search_scope='BASE',
            attributes=['objectClasses', 'attributeTypes']
        )
        self.assertTrue(success)
        self.assertEqual(len(self.conn.entries), 1)
        entry = self.conn.entries[0]
        self.assertTrue(any('posixAccount' in oc for oc in entry.objectClasses))
        self.assertTrue(any('uidNumber' in at for attr in entry.attributeTypes for at in (attr if isinstance(attr, list) else [attr])))

    def test_01_bind(self):
        # Anonymous bind is already tested by auto_bind=True in setUp
        self.assertTrue(self.conn.bound)

    def test_02_search_basics(self):
        # 1. Create a base for searching
        self.client.post("/api/v1/ldap/entries", json={
            "dn": "ou=protocol-test,dc=example,dc=com",
            "structuralObjectClass": "organizationalUnit",
            "objectClasses": ["top", "organizationalUnit"],
            "attributes": {"ou": ["protocol-test"]}
        }, headers=self.headers)

        # 2. Test Base Search
        self.conn.search(
            search_base='ou=protocol-test,dc=example,dc=com',
            search_filter='(objectClass=*)',
            search_scope='BASE',
            time_limit=5
        )
        self.assertEqual(len(self.conn.entries), 1)
        self.assertEqual(self.conn.entries[0].entry_dn, 'ou=protocol-test,dc=example,dc=com')

    def test_03_search_filters(self):
        # Create test users via API
        for i in range(1, 4):
            self.client.post("/api/v1/ldap/entries", json={
                "dn": f"uid=proto{i},dc=example,dc=com",
                "structuralObjectClass": "inetOrgPerson",
                "objectClasses": ["top", "person", "inetOrgPerson", "posixAccount"],
                "attributes": {
                    "cn": [f"Proto {i}"], "sn": ["Test"], "uid": [f"proto{i}"],
                    "uidNumber": [9000 + i], "gidNumber": [9000], "homeDirectory": [f"/home/proto{i}"]
                }
            }, headers=self.headers)

        # Equality
        self.conn.search('dc=example,dc=com', '(uid=proto1)', search_scope=SUBTREE, time_limit=5)
        self.assertEqual(len(self.conn.entries), 1)

        # Substring
        self.conn.search('dc=example,dc=com', '(uid=proto*)', search_scope=SUBTREE, time_limit=5)
        self.assertEqual(len(self.conn.entries), 3)

        # Greater than or equal
        self.conn.search('dc=example,dc=com', '(uidNumber>=9002)', search_scope=SUBTREE, time_limit=5)
        self.assertEqual(len(self.conn.entries), 2)

        # AND filter - Disabled due to pyasn1 decoding bug with nested filters
        self.conn.search('dc=example,dc=com', '(&(uid=proto*)(uidNumber=9003))', search_scope=SUBTREE, time_limit=5)
        self.assertEqual(len(self.conn.entries), 1)

    def test_04_write_operations(self):
        dn = "uid=ldap-write,dc=example,dc=com"
        
        # 1. Add Entry via LDAP
        attrs = {
            'objectClass': ['top', 'person', 'inetOrgPerson', 'posixAccount'],
            'cn': 'LDAP Write', 'sn': 'Test', 'uid': 'ldap-write',
            'uidNumber': 9500, 'gidNumber': 9500, 'homeDirectory': '/home/ldap-write'
        }
        success = self.conn.add(dn, attributes=attrs)
        self.assertTrue(success)

        # 2. Modify Entry via LDAP
        success = self.conn.modify(dn, {'description': (MODIFY_REPLACE, ['Modified via LDAP'])})
        self.assertTrue(success)

        # Verify via API
        res = self.client.get(f"/api/v1/ldap/entries/{dn}", headers=self.headers)
        self.assertEqual(res.json()["attributes"]["description"], ["Modified via LDAP"])

        # 3. Delete Entry via LDAP
        success = self.conn.delete(dn)
        self.assertTrue(success)
        
        # Verify 404 via API
        res = self.client.get(f"/api/v1/ldap/entries/{dn}", headers=self.headers)
        self.assertEqual(res.status_code, 404)

    def test_05_nested_membership_sync(self):
        u_dn = "uid=proto-mem,dc=example,dc=com"
        g_dn = "cn=proto-group,dc=example,dc=com"

        # Create User
        self.conn.add(u_dn, attributes={
            'objectClass': ['top', 'person', 'inetOrgPerson', 'posixAccount'],
            'cn': 'Mem', 'sn': 'Test', 'uid': 'proto-mem',
            'uidNumber': 9600, 'gidNumber': 9600, 'homeDirectory': '/home/mem'
        })

        # Create Group via LDAP
        self.conn.add(g_dn, attributes={
            'objectClass': ['top', 'posixGroup'],
            'cn': 'proto-group', 'gidNumber': 9600, 'memberUid': ['proto-mem']
        })

        # Verify memberOf on User via LDAP search
        self.conn.search(u_dn, '(objectClass=*)', attributes=['memberOf'], time_limit=5)
        self.assertIn(g_dn, self.conn.entries[0].memberOf)

        # Cleanup
        self.conn.delete(u_dn)
        self.conn.delete(g_dn)
