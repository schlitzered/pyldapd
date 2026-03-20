import asyncio
import logging
from pyldapd.ldap.protocol import LdapProtocolHandler
from pyldapd.ldap.schema_service import LdapSchemaService
from pyldapd.crud.ldap_generic import CrudLdapGeneric

async def test_handler():
    log = logging.getLogger("test")
    # Mock dependencies
    class MockSchemaService:
        async def search_entries(self, **kwargs):
            from pyldapd.model.ldap import LdapEntryMulti
            return LdapEntryMulti(result=[], meta={"result_size": 0})
    
    handler = LdapProtocolHandler(log=log, schema_service=MockSchemaService())
    
    # 14 bytes of a typical LDAP BindRequest (anonymous)
    # 30 0c 02 01 01 60 07 02 01 03 04 00 80 00
    data = bytes.fromhex("300c020101600702010304008000")
    
    print("Calling handle...")
    responses = await handler.handle(data)
    print(f"Got {len(responses)} responses")

if __name__ == "__main__":
    asyncio.run(test_handler())
