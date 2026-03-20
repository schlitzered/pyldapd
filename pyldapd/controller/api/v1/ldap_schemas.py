import logging
from typing import Dict, Any, List, Optional

from fastapi import APIRouter, HTTPException
from pyldapd.ldap.schemas import SCHEMA_REGISTRY

class ControllerApiV1LdapSchemas:
    def __init__(self, log: logging.Logger):
        self._log = log
        self._router = APIRouter(prefix="/ldap/schemas", tags=["ldap_schemas"])

        self.router.add_api_route("", self.list_schemas, methods=["GET"])
        self.router.add_api_route("/{schema_name}", self.get_schema, methods=["GET"])

    @property
    def log(self):
        return self._log

    @property
    def router(self):
        return self._router

    async def list_schemas(self) -> Dict[str, List[str]]:
        """Returns a list of all available LDAP object class schemas."""
        return {"schemas": list(SCHEMA_REGISTRY.keys())}

    async def get_schema(self, schema_name: str) -> Dict[str, Any]:
        """Returns the JSON schema for a specific LDAP object class."""
        name_lower = schema_name.lower()
        if name_lower not in SCHEMA_REGISTRY:
            raise HTTPException(status_code=404, detail=f"Schema {schema_name} not found")
        
        model = SCHEMA_REGISTRY[name_lower]
        return {
            "name": name_lower,
            "json_schema": model.model_json_schema()
        }
