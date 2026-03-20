from ldap3 import Server, Connection, ALL, SUBTREE

def test_ldap():
    server = Server('localhost', port=3890, get_info=ALL)
    
    # Test Anonymous Bind
    print("Testing Anonymous Bind...")
    conn = Connection(server, auto_bind=True)
    print(f"Bind successful: {conn.bound}")
    
    # Test Search with Filter
    print("\nTesting Search (uid=user1)...")
    conn.search(
        search_base='ou=users,dc=example,dc=com',
        search_filter='(uid=user1)',
        search_scope=SUBTREE,
        attributes=['*']
    )
    print(f"Found {len(conn.entries)} entries (expected 1)")
    for entry in conn.entries:
        print(f"  DN: {entry.entry_dn}")

    print("\nTesting Search (objectClass=posixGroup)...")
    conn.search(
        search_base='ou=groups,dc=example,dc=com',
        search_filter='(objectClass=posixGroup)',
        search_scope=SUBTREE,
        attributes=['cn', 'gidNumber']
    )
    print(f"Found {len(conn.entries)} entries (expected 5)")
    for entry in conn.entries:
        print(f"  DN: {entry.entry_dn}, cn: {entry.cn}")

    print("\nTesting Search (uidNumber>=1005)...")
    conn.search(
        search_base='ou=users,dc=example,dc=com',
        search_filter='(uidNumber>=1005)',
        search_scope=SUBTREE,
        attributes=['uid', 'uidNumber']
    )
    print(f"Found {len(conn.entries)} entries (expected 6)")
    for entry in conn.entries:
        print(f"  DN: {entry.entry_dn}, uidNumber: {entry.uidNumber}")

    print("\nTesting Search (cn=user*)...")
    conn.search(
        search_base='ou=users,dc=example,dc=com',
        search_filter='(cn=user*)',
        search_scope=SUBTREE,
        attributes=['cn']
    )
    print(f"Found {len(conn.entries)} entries (expected 10)")
    for entry in conn.entries:
        print(f"  DN: {entry.entry_dn}, cn: {entry.cn}")

    conn.unbind()

if __name__ == "__main__":
    try:
        test_ldap()
    except Exception as e:
        print(f"Error: {e}")
