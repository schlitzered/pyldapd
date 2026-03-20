import asyncio
import logging
from pyldapd.ldap.protocol import LdapProtocolHandler
from pyldapd.ldap.schema_generator import LdapSchemaGenerator

async def handle_ldap_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, env: dict, schema_generator: LdapSchemaGenerator):
    log: logging.Logger = env["log"]
    schema_service = env["ldap_schema_service"]
    addr = writer.get_extra_info('peername')
    log.info(f"LDAP client connected from {addr}")

    handler = LdapProtocolHandler(
        log=log, 
        schema_service=schema_service,
        object_classes=schema_generator.object_classes,
        attribute_types=schema_generator.attribute_types,
        naming_contexts=schema_generator.naming_contexts
    )

    try:
        while True:
            try:
                data = await asyncio.wait_for(reader.read(8192), timeout=10.0)
            except asyncio.TimeoutError:
                log.warning(f"LDAP client {addr} read timed out, closing connection")
                break
                
            if not data:
                break
            
            responses = await handler.handle(data)
            
            for response in responses:
                writer.write(response)
            
            await writer.drain()
            
    except asyncio.CancelledError:
        pass
    except Exception as e:
        log.error(f"Error handling LDAP client {addr}: {e}", exc_info=True)
    finally:
        log.info(f"LDAP client disconnected from {addr}")
        writer.close()
        await writer.wait_closed()

async def start_ldap_server(host: str, port: int, env: dict):
    log: logging.Logger = env["log"]
    
    # Generate schema on startup from model annotations
    schema_generator = LdapSchemaGenerator(log=log)
    
    server = await asyncio.start_server(
        lambda r, w: handle_ldap_client(r, w, env, schema_generator),
        host, port
    )
    
    addr = server.sockets[0].getsockname()
    log.info(f"Serving LDAP on {addr}")
    env["ldap_port"] = addr[1]

    async with server:
        await server.serve_forever()
