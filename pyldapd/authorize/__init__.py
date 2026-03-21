import logging
import typing

from fastapi import Request

from pyldapd.crud.users import CrudUsers
from pyldapd.crud.credentials import CrudCredentials
from pyldapd.crud.teams import CrudTeams

from pyldapd.errors import AdminError
from pyldapd.errors import ClientCertError
from pyldapd.errors import CredentialError
from pyldapd.errors import ResourceNotFound
from pyldapd.errors import SessionCredentialError

from pyldapd.model.users import UserGet


class AuthorizeClientCert:
    def __init__(
        self,
        *,
        log: logging.Logger,
        trusted_cns: list[str],
    ):
        self._log = log
        self._trusted_cns = trusted_cns

    @staticmethod
    def get_cn_from_request(
        *,
        request: Request,
    ) -> str | None:
        cert_dict = request.scope.get("client_cert_dict")
        if not cert_dict:
            return None
        subject = {
            key: value for rdn in cert_dict.get("subject", []) for key, value in rdn
        }
        cn = subject.get("commonName")
        if not cn:
            raise ClientCertError(
                detail="No client certificate provided",
            )
        return cn

    async def require_cn(
        self,
        *,
        request: Request,
    ):
        return self.get_cn_from_request(
            request=request,
        )

    async def require_cn_match(
        self,
        *,
        request: Request,
        match: str,
    ):
        cn = self.get_cn_from_request(
            request=request,
        )
        if cn != match:
            raise ClientCertError(
                detail=f"CN {cn} does not match {match}",
            )
        return cn

    async def require_cn_trusted(
        self,
        *,
        request: Request,
    ) -> str:
        cn = self.get_cn_from_request(
            request=request,
        )
        if cn not in self._trusted_cns:
            raise ClientCertError(
                detail=f"CN {cn} is not in trustedCns {self._trusted_cns}",
            )
        return cn


class AuthorizePyldapd:
    def __init__(
        self,
        *,
        log: logging.Logger,
        crud_teams: CrudTeams,
        crud_users: CrudUsers,
        crud_users_credentials: CrudCredentials,
    ):
        self._crud_teams = crud_teams
        self._crud_users = crud_users
        self._crud_users_credentials = crud_users_credentials
        self._log = log

    @property
    def crud_teams(self) -> CrudTeams:
        return self._crud_teams

    @property
    def crud_users(self) -> CrudUsers:
        return self._crud_users

    @property
    def crud_users_credentials(self):
        return self._crud_users_credentials

    @property
    def log(self):
        return self._log

    async def get_user(
        self,
        *,
        request: Request,
    ) -> UserGet:
        user = self.get_user_from_session(
            request=request,
        )
        if not user:
            user = await self.get_user_from_credentials(
                request=request,
            )
        if not user:
            raise SessionCredentialError
        user = await self.crud_users.get(
            _id=user,
            fields=[
                "id",
                "admin",
            ],
        )
        return user

    async def get_user_from_credentials(
        self,
        *,
        request: Request,
    ) -> str | None:
        try:
            user = await self.crud_users_credentials.check_credential(
                request=request,
            )
            return user
        except (CredentialError, ResourceNotFound):
            return None

    @staticmethod
    def get_user_from_session(
        *,
        request: Request,
    ) -> typing.Optional[str]:
        return request.session.get("username", None)

    async def require_admin(
        self,
        *,
        request,
        user=None,
    ) -> UserGet:
        if not user:
            user = await self.get_user(
                request=request,
            )
        if not user.admin:
            raise AdminError
        return user

    async def require_user(
        self,
        *,
        request,
    ) -> UserGet:
        user = await self.get_user(
            request=request,
        )
        return user
