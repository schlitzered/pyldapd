import logging

from fastapi import APIRouter
from fastapi import Request

import httpx

from pyldapd.authorize import AuthorizePyldapd
from pyldapd.crud.users import CrudUsers

from pyldapd.errors import AuthenticationError

from pyldapd.model.common import DataDelete
from pyldapd.model.authenticate import AuthenticateGetUser
from pyldapd.model.authenticate import AuthenticatePost


class ControllerApiV1Authenticate:
    def __init__(
        self,
        *,
        log: logging.Logger,
        authorize: AuthorizePyldapd,
        crud_users: CrudUsers,
        http: httpx.AsyncClient,
    ):
        self._authorize = authorize
        self._crud_users = crud_users
        self._http = http
        self._log = log
        self._router = APIRouter(
            prefix="/authenticate",
            tags=["authenticate"],
        )

        self.router.add_api_route(
            path="",
            endpoint=self.get,
            response_model=AuthenticateGetUser,
            methods=["GET"],
        )
        self.router.add_api_route(
            path="",
            endpoint=self.create,
            response_model=AuthenticateGetUser,
            methods=["POST"],
            status_code=201,
        )
        self.router.add_api_route(
            path="",
            endpoint=self.delete,
            response_model=DataDelete,
            methods=["DELETE"],
        )

    @property
    def authorize(self):
        return self._authorize

    @property
    def crud_users(self):
        return self._crud_users

    @property
    def http(self):
        return self._http

    @property
    def log(self):
        return self._log

    @property
    def router(self):
        return self._router

    async def get(
        self,
        *,
        request: Request,
    ):
        user = await self.authorize.get_user(
            request=request,
        )
        return {"user": user.id}

    async def create(
        self,
        *,
        data: AuthenticatePost,
        request: Request,
    ):
        user = await self.crud_users.check_credentials(
            credentials=data,
        )
        request.session["username"] = user
        return {"user": user}

    @staticmethod
    async def delete(
        *,
        request: Request,
    ):
        request.session.clear()
        return {}
