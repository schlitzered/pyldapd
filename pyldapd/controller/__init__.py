import logging
from typing import Dict
from typing import Type

from fastapi import APIRouter
import httpx
from pydantic import BaseModel

from pyldapd.authorize import AuthorizePyldapd
from pyldapd.config import Config

from pyldapd.crud.credentials import CrudCredentials
from pyldapd.crud.teams import CrudTeams
from pyldapd.crud.users import CrudUsers
from pyldapd.crud.ldap_generic import CrudLdapGeneric
from pyldapd.ldap.schema_service import LdapSchemaService

from pyldapd.controller.api.v1.authenticate import ControllerApiV1Authenticate
from pyldapd.controller.api.v1.ldap_entries import ControllerApiV1LdapEntries
from pyldapd.controller.api.v1.ldap_schemas import ControllerApiV1LdapSchemas
from pyldapd.controller.api.v1.teams import ControllerApiV1Teams
from pyldapd.controller.api.v1.users_credentials import ControllerApiV1UsersCredentials
from pyldapd.controller.api.v1.users import ControllerApiV1Users


class Controller:
    def __init__(
        self,
        *,
        log: logging.Logger,
        authorize: AuthorizePyldapd,
        crud_teams: CrudTeams,
        crud_users: CrudUsers,
        crud_users_credentials: CrudCredentials,
        crud_ldap_generic: CrudLdapGeneric,
        ldap_schema_service: LdapSchemaService,
        ldap_schemas: Dict[str, Type[BaseModel]],
        http: httpx.AsyncClient,
        config: Config,
    ):
        self._log = log
        self._config = config
        self._router_main = APIRouter(
            prefix="/api/v1",
        )

        self.authenticate = ControllerApiV1Authenticate(
            log=log,
            authorize=authorize,
            crud_users=crud_users,
            http=http,
        )
        self.router_main.include_router(
            router=self.authenticate.router,
        )

        self.teams = ControllerApiV1Teams(
            log=log,
            authorize=authorize,
            crud_teams=crud_teams,
        )
        self.router_main.include_router(
            router=self.teams.router,
        )

        self.users = ControllerApiV1Users(
            log=log,
            authorize=authorize,
            crud_teams=crud_teams,
            crud_users=crud_users,
            crud_users_credentials=crud_users_credentials,
        )
        self.router_main.include_router(
            router=self.users.router,
        )

        self.users_credentials = ControllerApiV1UsersCredentials(
            log=log,
            authorize=authorize,
            crud_users=crud_users,
            crud_users_credentials=crud_users_credentials,
        )
        self.router_main.include_router(
            router=self.users_credentials.router,
        )

        self.ldap_entries = ControllerApiV1LdapEntries(
            log=log,
            authorize=authorize,
            ldap_schema_service=ldap_schema_service,
        )
        self.router_main.include_router(
            router=self.ldap_entries.router,
        )

        self.ldap_schemas = ControllerApiV1LdapSchemas(
            log=log,
            authorize=authorize,
            schemas=ldap_schemas,
        )
        self.router_main.include_router(
            router=self.ldap_schemas.router,
        )

    @property
    def router_main(self):
        return self._router_main
