import logging
from typing import Optional
from typing import Dict
from typing import Any

from fastapi import APIRouter
from fastapi import Query
from fastapi import Request

from pyldapd.authorize import AuthorizePyldapd
from pyldapd.ldap.schema_service import LdapSchemaService
from pyldapd.model.common import DataDelete
from pyldapd.model.common import sort_order_literal
from pyldapd.model.common import filter_complex_search
from pyldapd.model.ldap import LdapEntry
from pyldapd.model.ldap import LdapEntryMulti

class ControllerApiV1LdapEntries:
    def __init__(
        self,
        *,
        log: logging.Logger,
        authorize: AuthorizePyldapd,
        ldap_schema_service: LdapSchemaService,
    ):
        self._authorize = authorize
        self._ldap_schema_service = ldap_schema_service
        self._log = log
        self._router = APIRouter(
            prefix="/ldap/entries",
            tags=["ldap_entries"],
        )

        self.router.add_api_route(
            path="",
            endpoint=self.search,
            response_model=LdapEntryMulti,
            response_model_exclude_unset=True,
            methods=["GET"],
        )
        self.router.add_api_route(
            path="",
            endpoint=self.create,
            response_model=LdapEntry,
            response_model_exclude_unset=True,
            methods=["POST"],
            status_code=201,
        )
        self.router.add_api_route(
            path="/{dn:path}",
            endpoint=self.delete,
            response_model=DataDelete,
            response_model_exclude_unset=True,
            methods=["DELETE"],
        )
        self.router.add_api_route(
            path="/{dn:path}",
            endpoint=self.get,
            response_model=LdapEntry,
            response_model_exclude_unset=True,
            methods=["GET"],
        )
        self.router.add_api_route(
            path="/{dn:path}",
            endpoint=self.update,
            response_model=LdapEntry,
            response_model_exclude_unset=True,
            methods=["PUT"],
        )

    @property
    def authorize(self):
        return self._authorize

    @property
    def ldap_schema_service(self):
        return self._ldap_schema_service

    @property
    def log(self):
        return self._log

    @property
    def router(self):
        return self._router

    async def create(
        self,
        *,
        request: Request,
        entry: LdapEntry,
    ):
        await self.authorize.require_admin(
            request=request,
        )
        return await self.ldap_schema_service.create_entry(
            entry=entry,
        )

    async def delete(
        self,
        *,
        request: Request,
        dn: str,
    ):
        await self.authorize.require_admin(
            request=request,
        )
        return await self.ldap_schema_service.delete_entry(
            dn=dn,
        )

    async def get(
        self,
        *,
        dn: str,
        request: Request,
    ):
        await self.authorize.require_user(
            request=request,
        )
        return await self.ldap_schema_service.get_entry(
            dn=dn,
        )

    async def search(
        self,
        *,
        request: Request,
        dn: Optional[str] = Query(
            default=None,
        ),
        structural_class: Optional[str] = Query(
            default=None,
        ),
        filter: Optional[str] = Query(
            default=None,
            description="LDAP filter string, e.g. (uid=user*)",
        ),
        complex_search: filter_complex_search = Query(
            default=None,
        ),
        sort: str = Query(
            default="dn",
        ),
        sort_order: sort_order_literal = Query(
            default="ascending",
        ),
        page: int = Query(
            default=0,
            ge=0,
        ),
        limit: int = Query(
            default=10,
            ge=10,
            le=1000,
        ),
    ):
        await self.authorize.require_user(
            request=request,
        )
        return await self.ldap_schema_service.search_entries(
            dn_pattern=dn,
            structural_class=structural_class,
            ldap_filter=filter,
            complex_search=complex_search,
            sort=sort,
            sort_order=sort_order,
            page=page,
            limit=limit
        )

    async def update(
        self,
        *,
        request: Request,
        dn: str,
        entry: LdapEntry,
    ):
        await self.authorize.require_admin(
            request=request,
        )
        return await self.ldap_schema_service.update_entry(
            dn=dn,
            entry=entry,
        )
