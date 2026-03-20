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

USER_DN = 'uid=member-test,ou=users,dc=example,dc=com'
GROUP_DN = 'cn=membership-group,ou=groups,dc=example,dc=com'

async def main():
    server = Server(LDAP_SERVER, port=LDAP_PORT, get_info=ALL)
    conn = Connection(server, auto_bind=True)
    
    async with httpx.AsyncClient() as client:
        print(f"--- Starting Membership Referential Integrity Test ---")

        # 1. Create User
        print("\n1. Creating user...")
        user_attrs = {
            'objectClass': ['top', 'person', 'inetOrgPerson', 'posixAccount'],
            'cn': 'Member Test', 'sn': 'Test', 'uid': 'member-test',
            'uidNumber': 8888, 'gidNumber': 8888, 'homeDirectory': '/home/member-test'
        }
        conn.add(USER_DN, attributes=user_attrs)

        # 2. Create Group with User as member
        print("2. Creating group with user as member...")
        group_attrs = {
            'objectClass': ['top', 'posixGroup'],
            'cn': 'membership-group', 'gidNumber': 8888, 'memberUid': ['member-test']
        }
        conn.add(GROUP_DN, attributes=group_attrs)

        # 3. Verify user has memberOf
        print("3. Verifying user's memberOf via FastAPI...")
        res = await client.get(f"{API_BASE_URL}/{USER_DN}", headers=API_HEADERS)
        data = res.json()
        member_of = data['attributes'].get('memberOf', [])
        print(f"   memberOf: {member_of}")
        if GROUP_DN in member_of:
            print("   SUCCESS: memberOf synchronization worked")
        else:
            print("   FAILURE: memberOf missing")

        # 4. Remove user from group via LDAP
        print("\n4. Removing user from group via LDAP...")
        conn.modify(GROUP_DN, {'memberUid': (MODIFY_REPLACE, [])})
        
        # 5. Verify memberOf is gone
        print("5. Verifying user's memberOf is removed via FastAPI...")
        res = await client.get(f"{API_BASE_URL}/{USER_DN}", headers=API_HEADERS)
        data = res.json()
        member_of = data['attributes'].get('memberOf', [])
        print(f"   memberOf: {member_of}")
        if GROUP_DN not in member_of:
            print("   SUCCESS: memberOf cleanup worked")
        else:
            print("   FAILURE: memberOf still present")

        # 6. Add user back and Delete User
        print("\n6. Adding user back and then deleting User...")
        conn.modify(GROUP_DN, {'memberUid': (MODIFY_REPLACE, ['member-test'])})
        conn.delete(USER_DN)

        # 7. Verify Group memberUid is cleaned up via FastAPI...
        print("7. Verifying group memberUid is cleaned up via FastAPI...")
        res = await client.get(f"{API_BASE_URL}/{GROUP_DN}", headers=API_HEADERS)
        data = res.json()
        member_uid = data['attributes'].get('memberUid', [])
        print(f"   memberUid: {member_uid}")
        if 'member-test' not in member_uid:
            print("   SUCCESS: Referential integrity cleanup (User -> Group) worked")
        else:
            print("   FAILURE: memberUid still present in group")

        # Cleanup Group
        # conn.delete(GROUP_DN)
        # conn.delete(USER_DN)

if __name__ == "__main__":
    asyncio.run(main())
