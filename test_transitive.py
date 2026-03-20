import asyncio
import httpx
from ldap3 import Server, Connection, ALL, MODIFY_REPLACE, MODIFY_ADD, MODIFY_DELETE

# Configuration
LDAP_SERVER = 'localhost'
LDAP_PORT = 3890
API_BASE_URL = 'http://127.0.0.1:8000/api/v1/ldap/entries'
API_HEADERS = {
    "x-secret-id": "b3ffa6a0-3380-401e-8ed4-119736ec10cd",
    "x-secret": "HUAhDKK3Uv.E.BCPRTMhTvD2vDcHHS.ZzHMEO62QISYxLvAXZgXxWc8ApNqTj4MxsI.m8ylt4UAmCCUZoZ1q-PQAEE_ebaszJraA_8mzE8fYeE45aDLsx0OvW.xMT3Rl"
}

U1_DN = 'uid=user-trans,ou=users,dc=example,dc=com'
GA_DN = 'cn=group-a,ou=groups,dc=example,dc=com'
GB_DN = 'cn=group-b,ou=groups,dc=example,dc=com'

async def main():
    server = Server(LDAP_SERVER, port=LDAP_PORT, get_info=ALL)
    conn = Connection(server, auto_bind=True)
    
    async with httpx.AsyncClient() as client:
        print(f"--- Starting Transitive Membership Test ---")

        # 1. Create User
        print("\n1. Creating user-trans...")
        user_attrs = {
            'objectClass': ['top', 'person', 'inetOrgPerson', 'posixAccount'],
            'cn': 'Transitive User', 'sn': 'Test', 'uid': 'user-trans',
            'uidNumber': 7777, 'gidNumber': 7777, 'homeDirectory': '/home/user-trans'
        }
        conn.add(U1_DN, attributes=user_attrs)

        # 2. Create Group B (Child)
        print("2. Creating group-b with user-trans as member...")
        conn.add(GB_DN, attributes={
            'objectClass': ['top', 'posixGroup'],
            'cn': 'group-b', 'gidNumber': 7778, 'memberUid': ['user-trans']
        })

        # 3. Create Group A (Parent)
        print("3. Creating group-a with group-b as member...")
        conn.add(GA_DN, attributes={
            'objectClass': ['top', 'posixGroup'],
            'cn': 'group-a', 'gidNumber': 7779, 'member': [GB_DN]
        })

        # 4. Verify user has both in memberOf
        print("\n4. Verifying transitive memberOf via FastAPI...")
        res = await client.get(f"{API_BASE_URL}/{U1_DN}", headers=API_HEADERS)
        member_of = res.json()['attributes'].get('memberOf', [])
        print(f"   memberOf: {member_of}")
        if GA_DN in member_of and GB_DN in member_of:
            print("   SUCCESS: Transitive membership worked!")
        else:
            print("   FAILURE: Transitive membership missing some groups")

        # 5. Remove Group B from Group A (Transitive removal test)
        print("\n5. Removing group-b from group-a...")
        conn.modify(GA_DN, {'member': (MODIFY_DELETE, [GB_DN])})
        res = await client.get(f"{API_BASE_URL}/{U1_DN}", headers=API_HEADERS)
        member_of = res.json()['attributes'].get('memberOf', [])
        print(f"   memberOf: {member_of}")
        if GA_DN not in member_of and GB_DN in member_of:
            print("   SUCCESS: Transitive removal worked (user left GA but stayed in GB)")
        else:
            print("   FAILURE: Transitive removal failed")

        # 6. Add a direct membership to Group A
        print("\n6. Adding user-trans directly to group-a...")
        conn.modify(GA_DN, {'member': (MODIFY_ADD, [U1_DN])})
        res = await client.get(f"{API_BASE_URL}/{U1_DN}", headers=API_HEADERS)
        member_of = res.json()['attributes'].get('memberOf', [])
        print(f"   memberOf after direct add: {member_of}")
        if GA_DN in member_of:
            print("   SUCCESS: Direct membership add worked")
        
        # Cleanup
        conn.delete(U1_DN)
        conn.delete(GA_DN)
        conn.delete(GB_DN)

    conn.unbind()

if __name__ == "__main__":
    asyncio.run(main())
