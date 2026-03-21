import logging
from typing import List
from typing import Dict
from typing import Type
from fastapi import APIRouter
from fastapi import HTTPException
from fastapi import Request
from pydantic import BaseModel

from pyldapd.authorize import AuthorizePyldapd


class LdapSchemaList(BaseModel):
    schemas: List[str]


class LdapSchemaDetail(BaseModel):
    name: str
    json_schema: dict


class ControllerApiV1LdapSchemas:
    def __init__(
        self,
        *,
        log: logging.Logger,
        authorize: AuthorizePyldapd,
        schemas: Dict[str, Type[BaseModel]],
    ):
        self._authorize = authorize
        self._log = log
        self._router = APIRouter(
            prefix="/ldap/schemas",
            tags=["ldap_schemas"],
        )
        self._schemas = schemas

        self.router.add_api_route(
            path="",
            endpoint=self.list_schemas,
            response_model=LdapSchemaList,
            methods=["GET"],
        )
        self.router.add_api_route(
            path="/{name}",
            endpoint=self.get_schema,
            response_model=LdapSchemaDetail,
            methods=["GET"],
        )

    @property
    def authorize(self):
        return self._authorize

    @property
    def log(self):
        return self._log

    @property
    def router(self):
        return self._router

    @property
    def schemas(self):
        return self._schemas

    async def list_schemas(
        self,
        *,
        request: Request,
    ):
        await self.authorize.require_admin(
            request=request,
        )
        return {"schemas": list(self.schemas.keys())}

    async def get_schema(
        self,
        *,
        name: str,
        request: Request,
    ):
        await self.authorize.require_admin(
            request=request,
        )
        name_lower = name.lower()
        if name_lower not in self.schemas:
            raise HTTPException(
                status_code=404,
                detail=f"Schema '{name}' not found",
            )

        model = self.schemas[name_lower]
        return {
            "name": name_lower,
            "json_schema": model.model_json_schema(),
        }
