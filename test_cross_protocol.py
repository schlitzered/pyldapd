import asyncio
import httpx
from ldap3 import Server, Connection, ALL, MODIFY_REPLACE

# Configuration
LDAP_SERVER = 'localhost'
LDAP_PORT = 3890
API_BASE_URL = 'http://127.0.0.1:8000/api/v1/ldap/entries'
API_HEADERS = {
    "x-secret-id": "b3ffa6a0-3380-401e-8ed4-119736ec10cd",
    "x-secret": "HUAhDKK3Uv.E.BCPRTMhTvD2vDcHHS.ZzHMEO62QISYxLvAXZgXxWc8ApNqTj4MxsI.m8ylt4UAmCCUZoZ1q-PQAEE_ebaszJraA_8mzE8fYeE45aDLsx0OvW.xMT3Rl"
}

TEST_DN = 'uid=cross-test,ou=users,dc=example,dc=com'

async def main():
    server = Server(LDAP_SERVER, port=LDAP_PORT, get_info=ALL)
    conn = Connection(server, auto_bind=True)
    
    async with httpx.AsyncClient() as client:
        print(f"--- Starting Cross-Protocol Test for {TEST_DN} ---")

        # 1. Add user via LDAP
        print("\n1. Adding user via LDAP...")
        attrs = {
            'objectClass': ['top', 'person', 'organizationalPerson', 'inetOrgPerson', 'posixAccount'],
            'cn': 'Cross Test User',
            'sn': 'Test',
            'uid': 'cross-test',
            'uidNumber': 9999,
            'gidNumber': 9999,
            'homeDirectory': '/home/cross-test',
            'description': 'Initial description'
        }
        if conn.add(TEST_DN, attributes=attrs):
            print("   LDAP Add: Success")
        else:
            print(f"   LDAP Add: Failed - {conn.result}")

        # 2. Read user via FastAPI
        print("\n2. Reading user via FastAPI...")
        res = await client.get(f"{API_BASE_URL}/{TEST_DN}", headers=API_HEADERS)
        if res.status_code == 200:
            data = res.json()
            description = data['attributes'].get('description', [None])[0]
            print(f"   FastAPI Read: Success, Description: {description}")
        else:
            print(f"   FastAPI Read: Failed - {res.status_code}")

        # 3. Modify description via LDAP
        print("\n3. Modifying description via LDAP...")
        if conn.modify(TEST_DN, {'description': (MODIFY_REPLACE, ['Modified via LDAP'])}):
            print("   LDAP Modify: Success")
        else:
            print(f"   LDAP Modify: Failed - {conn.result}")

        # 4. Read user via FastAPI to verify
        print("\n4. Verifying LDAP modification via FastAPI...")
        res = await client.get(f"{API_BASE_URL}/{TEST_DN}", headers=API_HEADERS)
        if res.status_code == 200:
            data = res.json()
            description = data['attributes'].get('description', [None])[0]
            print(f"   FastAPI Read: Success, New Description: {description}")
        else:
            print(f"   FastAPI Read: Failed")

        # 5. Modify gecos via FastAPI
        print("\n5. Modifying gecos via FastAPI...")
        payload = {
            "dn": TEST_DN,
            "structuralObjectClass": "inetOrgPerson",
            "objectClasses": ['top', 'person', 'organizationalPerson', 'inetOrgPerson', 'posixAccount'],
            "attributes": {
                **data['attributes'],
                "gecos": ["Set via FastAPI"]
            }
        }
        res = await client.put(f"{API_BASE_URL}/{TEST_DN}", json=payload, headers=API_HEADERS)
        if res.status_code == 200:
            print("   FastAPI Put: Success")
        else:
            print(f"   FastAPI Put: Failed - {res.status_code} {res.text}")

        # 6. Read user via LDAP to verify
        print("\n6. Verifying FastAPI modification via LDAP...")
        conn.search(TEST_DN, '(objectClass=*)', attributes=['gecos'])
        if conn.entries:
            print(f"   LDAP Search: Success, Gecos: {conn.entries[0].gecos}")
        else:
            print("   LDAP Search: Failed")

        # 7. Delete user via LDAP
        print("\n7. Deleting user via LDAP...")
        if conn.delete(TEST_DN):
            print("   LDAP Delete: Success")
        else:
            print("   LDAP Delete: Failed")

        # 8. Verify deletion via FastAPI
        print("\n8. Verifying deletion via FastAPI...")
        res = await client.get(f"{API_BASE_URL}/{TEST_DN}", headers=API_HEADERS)
        if res.status_code == 404:
            print("   FastAPI Read: Success (404 Not Found)")
        else:
            print(f"   FastAPI Read: Unexpected status {res.status_code}")

    conn.unbind()

if __name__ == "__main__":
    asyncio.run(main())
