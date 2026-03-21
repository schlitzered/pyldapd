import logging
import typing

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from bson.objectid import ObjectId
from motor.motor_asyncio import AsyncIOMotorCollection
import pymongo
import pymongo.errors

from pyldapd.config import Config

from pyldapd.crud.common import CrudMongo

from pyldapd.errors import AuthenticationError
from pyldapd.errors import BackendError

from pyldapd.model.common import DataDelete
from pyldapd.model.common import sort_order_literal
from pyldapd.model.authenticate import AuthenticatePost
from pyldapd.model.users import UserGet
from pyldapd.model.users import UserGetMulti
from pyldapd.model.users import UserPost
from pyldapd.model.users import UserPut


class CrudUsers(CrudMongo):
    _ph = PasswordHasher()

    def __init__(
        self,
        *,
        config: Config,
        log: logging.Logger,
        coll: AsyncIOMotorCollection,
    ):
        super(CrudUsers, self).__init__(
            config=config,
            log=log,
            coll=coll,
        )

    async def index_create(self) -> None:
        self.log.info(f"creating {self.resource_type} indices")
        await self.coll.create_index(
            [
                ("id", pymongo.ASCENDING),
            ],
            unique=True,
        )
        self.log.info(f"creating {self.resource_type} indices, done")

    @classmethod
    def _password(
        cls,
        *,
        password,
    ) -> str:
        return cls._ph.hash(password)

    async def check_credentials(
        self,
        *,
        credentials: AuthenticatePost,
    ) -> str:
        user = credentials.user
        password = credentials.password
        try:
            result = await self._coll.find_one(
                filter={"id": user},
                projection={"password": 1, "backend": 1},
            )
            if not result:
                raise AuthenticationError
            elif result["backend"] == "internal":
                try:
                    self._ph.verify(result["password"], password)
                except VerifyMismatchError:
                    raise AuthenticationError
                except Exception as e:
                    self.log.error(f"Password verification error: {e}")
                    raise AuthenticationError
            else:
                self.log.error(
                    f"auth backend mismatch, expected internal, got: {result['backend']}"
                )
                raise AuthenticationError(
                    msg="backend mismatch, please contact the administrator"
                )
            return user
        except pymongo.errors.ConnectionFailure as err:
            self.log.error(f"backend error: {err}")
            raise BackendError()

    async def create(
        self,
        *,
        _id: str,
        payload: UserPost,
        fields: list,
    ) -> UserGet:
        data = payload.model_dump()
        data["id"] = _id
        data["password"] = self._password(
            password=payload.password,
        )
        data["backend"] = "internal"
        result = await self._create(
            payload=data,
            fields=fields,
        )
        return UserGet(**result)

    async def delete(
        self,
        *,
        _id: str,
    ) -> DataDelete:
        query = {"id": _id}
        await self._delete(
            query=query,
        )
        return DataDelete()

    async def get(
        self,
        *,
        _id: str,
        fields: list,
    ) -> UserGet:
        query = {"id": _id}
        result = await self._get(
            query=query,
            fields=fields,
        )
        return UserGet(**result)

    async def resource_exists(
        self,
        *,
        _id: str,
    ) -> ObjectId:
        query = {"id": _id}
        return await self._resource_exists(
            query=query,
        )

    async def search(
        self,
        *,
        _id: typing.Optional[str] = None,
        fields: typing.Optional[list] = None,
        sort: typing.Optional[str] = None,
        sort_order: typing.Optional[sort_order_literal] = None,
        page: typing.Optional[int] = None,
        limit: typing.Optional[int] = None,
    ) -> UserGetMulti:
        query = {}
        self._filter_re(
            query=query,
            field="id",
            selector=_id,
        )

        result = await self._search(
            query=query,
            fields=fields,
            sort=sort,
            sort_order=sort_order,
            page=page,
            limit=limit,
        )
        return UserGetMulti(**result)

    async def update(
        self,
        *,
        _id: str,
        payload: UserPut,
        fields: list,
    ) -> UserGet:
        query = {"id": _id}
        data = payload.model_dump()
        if data["password"] is not None:
            user_orig = await self.get(
                _id=_id,
                fields=["backend"],
            )
            if user_orig.backend == "internal":
                data["password"] = self._password(
                    password=data["password"],
                )
            else:
                data["password"] = None

        result = await self._update(
            query=query,
            fields=fields,
            payload=data,
        )
        return UserGet(**result)
