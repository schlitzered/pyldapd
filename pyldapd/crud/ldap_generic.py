import logging
import typing
from motor.motor_asyncio import AsyncIOMotorCollection
import pymongo

from pyldapd.config import Config
from pyldapd.crud.common import CrudMongo
from pyldapd.errors import DuplicateResource
from pyldapd.errors import ResourceNotFound
from pyldapd.errors import BackendError
from pyldapd.model.common import DataDelete
from pyldapd.model.common import sort_order_literal
from pyldapd.model.ldap import LdapEntry
from pyldapd.model.ldap import LdapEntryMulti

class CrudLdapGeneric(CrudMongo):
    def __init__(
        self,
        *,
        config: Config,
        log: logging.Logger,
        coll: AsyncIOMotorCollection,
    ):
        super().__init__(
            config=config,
            log=log,
            coll=coll,
        )

    async def index_create(self) -> None:
        self.log.info(f"creating {self.resource_type} indices")
        await self.coll.create_index(
            [
                ("dn", pymongo.ASCENDING),
            ],
            unique=True,
        )
        await self.coll.create_index(
            [
                ("attributes.k", pymongo.ASCENDING),
                ("attributes.v", pymongo.ASCENDING),
            ]
        )
        await self.coll.create_index(
            [
                ("structuralObjectClass", pymongo.ASCENDING),
            ]
        )
        await self.coll.create_index(
            [
                ("objectClasses", pymongo.ASCENDING),
            ]
        )
        self.log.info(f"creating {self.resource_type} indices, done")

    @staticmethod
    def _to_storage_attributes(
        *,
        attributes: dict,
    ) -> list:
        storage_attrs = []
        for k, v in attributes.items():
            if isinstance(v, list):
                for val in v:
                    storage_attrs.append({"k": k, "v": val})
            else:
                storage_attrs.append({"k": k, "v": v})
        return storage_attrs

    @staticmethod
    def _from_storage_attributes(
        *,
        storage_attrs: list,
    ) -> dict:
        attributes = {}
        for attr in storage_attrs:
            k, v = attr["k"], attr["v"]
            if k in attributes:
                attributes[k].append(v)
            else:
                attributes[k] = [v]
        return attributes

    def _from_storage_entry(
        self,
        *,
        doc: dict,
    ) -> dict:
        if not doc:
            return doc
        return {
            "dn": doc["dn"],
            "structuralObjectClass": doc["structuralObjectClass"],
            "objectClasses": doc["objectClasses"],
            "attributes": self._from_storage_attributes(
                storage_attrs=doc.get("attributes", []),
            )
        }

    async def create_entry(
        self,
        *,
        dn: str,
        structural_class: str,
        object_classes: list,
        attributes: dict,
        session=None
    ) -> LdapEntry:
        payload = {
            "dn": dn,
            "structuralObjectClass": structural_class,
            "objectClasses": object_classes,
            "attributes": self._to_storage_attributes(
                attributes=attributes,
            )
        }
        try:
            await self._coll.insert_one(
                payload,
                session=session,
            )
            return await self.get_entry(
                dn=dn,
                session=session,
            )
        except pymongo.errors.DuplicateKeyError:
            raise DuplicateResource
        except pymongo.errors.ConnectionFailure as err:
            self.log.error(f"backend error: {err}")
            raise BackendError()

    async def get_entry(
        self,
        *,
        dn: str,
        session=None
    ) -> LdapEntry:
        query = {"dn": dn}
        try:
            result = await self._coll.find_one(
                filter=query,
                session=session,
            )
        except pymongo.errors.ConnectionFailure as err:
            self.log.error(f"backend error: {err}")
            raise BackendError
        if result is None:
            raise ResourceNotFound(
                details=f"LDAP entry {dn} not found",
            )
        return LdapEntry(
            **self._from_storage_entry(
                doc=result,
            )
        )

    async def update_entry(
        self,
        *,
        dn: str,
        structural_class: str = None,
        object_classes: list = None,
        attributes: dict = None,
        session=None
    ) -> LdapEntry:
        query = {"dn": dn}
        update = {"$set": {}}
        if structural_class:
            update["$set"]["structuralObjectClass"] = structural_class
        if object_classes:
            update["$set"]["objectClasses"] = object_classes
        if attributes is not None:
            update["$set"]["attributes"] = self._to_storage_attributes(
                attributes=attributes,
            )

        try:
            result = await self._coll.find_one_and_update(
                filter=query,
                update=update,
                return_document=pymongo.ReturnDocument.AFTER,
                session=session
            )
        except pymongo.errors.ConnectionFailure as err:
            self.log.error(f"backend error: {err}")
            raise BackendError
        if result is None:
            raise ResourceNotFound
        return LdapEntry(
            **self._from_storage_entry(
                doc=result,
            )
        )

    async def delete_entry(
        self,
        *,
        dn: str,
        session=None
    ) -> DataDelete:
        query = {"dn": dn}
        try:
            result = await self._coll.delete_one(
                filter=query,
                session=session,
            )
        except pymongo.errors.ConnectionFailure as err:
            self.log.error(f"backend error: {err}")
            raise BackendError()
        if result.deleted_count == 0:
            raise ResourceNotFound
        return DataDelete()

    async def search_entries(
        self,
        *,
        dn_pattern: str = None,
        structural_class: str = None,
        object_classes: list = None,
        attribute_filters: dict = None,
        raw_query: dict = None,
        sort: str = "dn",
        sort_order: sort_order_literal = "ascending",
        page: int = 0,
        limit: int = 10,
        session=None
    ) -> LdapEntryMulti:
        query = {}
        if raw_query:
            query.update(raw_query)
        
        if dn_pattern:
            query["dn"] = {"$regex": dn_pattern}
        if structural_class:
            query["structuralObjectClass"] = structural_class
        if object_classes:
            query["objectClasses"] = {"$all": object_classes}
        
        if attribute_filters:
            elem_matches = []
            for k, v in attribute_filters.items():
                if isinstance(v, list):
                    for val in v:
                        elem_matches.append({"$elemMatch": {"k": k, "v": val}})
                else:
                    elem_matches.append({"$elemMatch": {"k": k, "v": v}})
            if elem_matches:
                query["attributes"] = {"$all": elem_matches}

        self.log.debug(f"Executing MongoDB query: {query}")
        try:
            count = await self._coll.count_documents(
                filter=query,
                session=session,
            )
            self.log.debug(f"Query returned {count} documents")
            cursor = self._coll.find(
                filter=query,
                session=session,
            )
            if sort:
                order = pymongo.ASCENDING if sort_order == "ascending" else pymongo.DESCENDING
                cursor.sort([(sort, order)])
            if page and limit:
                cursor.skip(page * limit)
            
            docs = await cursor.to_list(limit)
            result_list = [
                LdapEntry(
                    **self._from_storage_entry(
                        doc=doc,
                    )
                ) for doc in docs
            ]
            return LdapEntryMulti(
                result=result_list,
                meta={
                    "result_size": count,
                },
            )
        except pymongo.errors.ConnectionFailure as err:
            self.log.error(f"backend error: {err}")
            raise BackendError
