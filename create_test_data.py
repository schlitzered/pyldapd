import asyncio
import httpx
import sys

API_URL = "http://127.0.0.1:8000/api/v1/ldap/entries"
HEADERS = {
    "x-secret-id": "b3ffa6a0-3380-401e-8ed4-119736ec10cd",
    "x-secret": "HUAhDKK3Uv.E.BCPRTMhTvD2vDcHHS.ZzHMEO62QISYxLvAXZgXxWc8ApNqTj4MxsI.m8ylt4UAmCCUZoZ1q-PQAEE_ebaszJraA_8mzE8fYeE45aDLsx0OvW.xMT3Rl"
}

async def create_entry(client, dn, structural_class, object_classes, attributes):
    payload = {
        "dn": dn,
        "structuralObjectClass": structural_class,
        "objectClasses": object_classes,
        "attributes": attributes
    }
    print(f"Creating {dn}...", end=" ")
    res = await client.post(API_URL, json=payload, headers=HEADERS)
    if res.status_code == 201:
        print("Success")
    elif res.status_code == 400:
        print("Skipped (Already exists)")
    else:
        print(f"Failed: {res.status_code} {res.text}")

async def main():
    async with httpx.AsyncClient() as client:
        # 1. Base Structure
        await create_entry(client, "dc=example,dc=com", "domain", ["top", "domain"], {"dc": ["example"]})
        await create_entry(client, "ou=users,dc=example,dc=com", "organizationalUnit", ["top", "organizationalUnit"], {"ou": ["users"]})
        await create_entry(client, "ou=groups,dc=example,dc=com", "organizationalUnit", ["top", "organizationalUnit"], {"ou": ["groups"]})
        await create_entry(client, "ou=hosts,dc=example,dc=com", "organizationalUnit", ["top", "organizationalUnit"], {"ou": ["hosts"]})
        await create_entry(client, "ou=services,dc=example,dc=com", "organizationalUnit", ["top", "organizationalUnit"], {"ou": ["services"]})

        # 2. Users (10)
        for i in range(1, 11):
            uid = f"user{i}"
            name = f"User {i}"
            await create_entry(
                client,
                f"uid={uid},ou=users,dc=example,dc=com",
                "inetOrgPerson",
                ["top", "person", "organizationalPerson", "inetOrgPerson", "posixAccount", "shadowAccount"],
                {
                    "uid": [uid],
                    "cn": [name],
                    "sn": [f"Surname{i}"],
                    "givenName": [f"Given{i}"],
                    "mail": [f"{uid}@example.com"],
                    "uidNumber": [1000 + i],
                    "gidNumber": [1000],
                    "homeDirectory": [f"/home/{uid}"],
                    "loginShell": ["/bin/bash"]
                }
            )

        # 3. Groups (5)
        for i in range(1, 6):
            group_name = f"group{i}"
            await create_entry(
                client,
                f"cn={group_name},ou=groups,dc=example,dc=com",
                "posixGroup",
                ["top", "posixGroup"],
                {
                    "cn": [group_name],
                    "gidNumber": [2000 + i],
                    "memberUid": [f"user{j}" for j in range(1, 4)]
                }
            )

        # 4. Hosts (5)
        for i in range(1, 6):
            host_name = f"host{i}"
            await create_entry(
                client,
                f"cn={host_name},ou=hosts,dc=example,dc=com",
                "ipHost",
                ["top", "ipHost", "device"],
                {
                    "cn": [host_name],
                    "ipHostNumber": [f"192.168.1.{100 + i}"]
                }
            )

        # 5. Services (5)
        for i in range(1, 6):
            service_name = f"service{i}"
            await create_entry(
                client,
                f"cn={service_name},ou=services,dc=example,dc=com",
                "ipService",
                ["top", "ipService"],
                {
                    "cn": [service_name],
                    "ipServicePort": [80 + i],
                    "ipServiceProtocol": ["tcp"]
                }
            )

if __name__ == "__main__":
    asyncio.run(main())
