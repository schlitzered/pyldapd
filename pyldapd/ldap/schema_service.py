import logging
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from typing import Set
from typing import Tuple
from typing import get_origin
from typing import get_args
from typing import Type
from pydantic import ValidationError
from pydantic import BaseModel
from fastapi import HTTPException
from motor.motor_asyncio import AsyncIOMotorClient
import pymongo

from pyldapd.model.ldap import LdapEntry
from pyldapd.model.ldap import LdapEntryMulti
from pyldapd.model.ldap import LdapRelation
from pyldapd.model.ldap import LdapAttribute
from pyldapd.crud.ldap_generic import CrudLdapGeneric
from pyldapd.ldap.filter_translator import LdapFilterTranslator
from pyldapd.model.common import DataDelete
from pyldapd.errors import ResourceNotFound


class LdapSchemaService:
    def __init__(
        self,
        *,
        log: logging.Logger,
        crud: CrudLdapGeneric,
        mongo_client: AsyncIOMotorClient,
        schemas: Dict[str, Type[BaseModel]],
    ):
        self._log = log
        self._crud = crud
        self._mongo_client = mongo_client
        self._filter_translator = LdapFilterTranslator(
            log=log,
        )
        self._schemas = schemas

    @property
    def log(self):
        return self._log

    @property
    def schemas(self):
        return self._schemas

    def validate_attributes(
        self,
        *,
        attributes: Dict[str, Any],
        object_classes: List[str],
    ):
        val_attrs = attributes.copy()
        val_attrs["objectClass"] = object_classes

        for oc in object_classes:
            oc_lower = oc.lower()
            if oc_lower in self.schemas:
                self.log.debug(
                    f"Validating attributes against schema: {oc_lower}",
                )
                try:
                    self.schemas[oc_lower].model_validate(
                        obj=val_attrs,
                    )
                except ValidationError as e:
                    self.log.error(
                        f"Validation failed for {oc_lower}: {e}",
                    )
                    raise HTTPException(
                        status_code=400,
                        detail=f"Validation failed for objectClass {oc}: {e.errors()}",
                    )

    def _get_uid(
        self,
        *,
        entry: LdapEntry,
    ) -> str | None:
        uids = entry.attributes.get("uid", [])
        return uids[0] if uids else None

    def _get_relations(
        self,
        *,
        object_classes: List[str],
    ) -> Dict[str, LdapRelation]:
        relations = {}
        for oc in object_classes:
            oc_lower = oc.lower()
            if oc_lower in self.schemas:
                model = self.schemas[oc_lower]
                for field_name, field_info in model.model_fields.items():
                    for metadata in field_info.metadata:
                        if isinstance(metadata, LdapRelation):
                            relations[field_name] = metadata
        return relations

    def _get_non_writable_attributes(
        self,
        *,
        object_classes: List[str],
    ) -> Set[str]:
        non_writable = set()
        for oc in object_classes:
            oc_lower = oc.lower()
            if oc_lower in self.schemas:
                model = self.schemas[oc_lower]
                for field_name, field_info in model.model_fields.items():
                    for metadata in field_info.metadata:
                        if (
                            isinstance(metadata, LdapAttribute)
                            and not metadata.writable
                        ):
                            non_writable.add(field_name)
        return non_writable

    async def _update_backref(
        self,
        *,
        session,
        target_val: str,
        relation: LdapRelation,
        source_dn: str,
        operation: str,
    ):
        query = {}
        if relation.lookup == "dn":
            query["dn"] = target_val
        elif relation.lookup == "uid":
            query["attributes"] = {
                "$elemMatch": {
                    "k": "uid",
                    "v": target_val,
                }
            }

        if relation.target_class:
            query["structuralObjectClass"] = relation.target_class.lower()

        update_op = "$push" if operation == "add" else "$pull"

        if operation == "add":
            check_query = query.copy()
            check_query["attributes"] = {
                "$elemMatch": {
                    "k": relation.backref,
                    "v": source_dn,
                }
            }
            if await self._crud.coll.find_one(
                filter=check_query,
                session=session,
            ):
                return

        await self._crud.coll.update_one(
            filter=query,
            update={
                update_op: {
                    "attributes": {
                        "k": relation.backref,
                        "v": source_dn,
                    }
                }
            },
            session=session,
        )

    async def _get_transitive_parents(
        self,
        *,
        session,
        dn: str,
        visited: Set[str] = None,
    ) -> Set[str]:
        if visited is None:
            visited = set()
        if dn in visited:
            return set()
        visited.add(dn)

        parents = set()
        query = {
            "attributes": {
                "$elemMatch": {
                    "k": "member",
                    "v": dn,
                }
            }
        }
        cursor = self._crud.coll.find(
            filter=query,
            session=session,
        )
        async for doc in cursor:
            parent_dn = doc["dn"]
            parents.add(parent_dn)
            parents.update(
                await self._get_transitive_parents(
                    session=session,
                    dn=parent_dn,
                    visited=visited,
                )
            )
        return parents

    async def _refresh_transitive_member_of(
        self,
        *,
        session,
        entry_dn: str,
    ):
        try:
            try:
                entry = await self._crud.get_entry(
                    dn=entry_dn,
                    session=session,
                )
            except ResourceNotFound:
                return

            uid = self._get_uid(
                entry=entry,
            )
            direct_parents = set()
            async for doc in self._crud.coll.find(
                filter={
                    "attributes": {
                        "$elemMatch": {
                            "k": "member",
                            "v": entry_dn,
                        }
                    }
                },
                session=session,
            ):
                direct_parents.add(doc["dn"])
            if uid:
                async for doc in self._crud.coll.find(
                    filter={
                        "attributes": {
                            "$elemMatch": {
                                "k": "memberUid",
                                "v": uid,
                            }
                        }
                    },
                    session=session,
                ):
                    direct_parents.add(doc["dn"])

            all_parents = set()
            for p_dn in direct_parents:
                all_parents.add(p_dn)
                all_parents.update(
                    await self._get_transitive_parents(
                        session=session,
                        dn=p_dn,
                    )
                )

            await self._crud.coll.update_one(
                filter={"dn": entry_dn},
                update={
                    "$pull": {
                        "attributes": {
                            "k": "memberOf",
                        }
                    }
                },
                session=session,
            )
            if all_parents:
                attrs_to_add = [
                    {
                        "k": "memberOf",
                        "v": p_dn,
                    } for p_dn in all_parents
                ]
                await self._crud.coll.update_one(
                    filter={"dn": entry_dn},
                    update={
                        "$push": {
                            "attributes": {
                                "$each": attrs_to_add,
                            }
                        }
                    },
                    session=session,
                )
        except Exception as e:
            self.log.error(
                f"Failed to refresh membership for {entry_dn}: {e}",
            )

    async def _refresh_all_members_transitive(
        self,
        *,
        session,
        group_dn: str,
        visited: Set[str] = None,
    ):
        if visited is None:
            visited = set()
        if group_dn in visited:
            return
        visited.add(group_dn)

        try:
            group = await self._crud.get_entry(
                dn=group_dn,
                session=session,
            )
            for m_dn in group.attributes.get("member", []):
                try:
                    m_entry = await self._crud.get_entry(
                        dn=m_dn,
                        session=session,
                    )
                    if m_entry.structuralObjectClass.lower() == "inetorgperson":
                        await self._refresh_transitive_member_of(
                            session=session,
                            entry_dn=m_dn,
                        )
                    elif m_entry.structuralObjectClass.lower() == "posixgroup":
                        await self._refresh_all_members_transitive(
                            session=session,
                            group_dn=m_dn,
                            visited=visited,
                        )
                except:
                    pass
            for uid in group.attributes.get("memberUid", []):
                async for doc in self._crud.coll.find(
                    filter={
                        "attributes": {
                            "$elemMatch": {
                                "k": "uid",
                                "v": uid,
                            }
                        }
                    },
                    session=session,
                ):
                    await self._refresh_transitive_member_of(
                        session=session,
                        entry_dn=doc["dn"],
                    )
        except ResourceNotFound:
            pass

    async def _sync_relations(
        self,
        *,
        session,
        dn: str,
        object_classes: List[str],
        old_attrs: Dict[str, Any],
        new_attrs: Dict[str, Any],
    ):
        relations = self._get_relations(
            object_classes=object_classes,
        )
        affected_dns = set()

        for field_name, relation in relations.items():
            old_vals = set(old_attrs.get(field_name, []))
            new_vals = set(new_attrs.get(field_name, []))
            added = new_vals - old_vals
            removed = old_vals - new_vals

            for val in added:
                if relation.lookup == "dn":
                    affected_dns.add(val)
                else:
                    async for doc in self._crud.coll.find(
                        filter={
                            "attributes": {
                                "$elemMatch": {
                                    "k": "uid",
                                    "v": val,
                                }
                            }
                        },
                        session=session,
                    ):
                        affected_dns.add(doc["dn"])
                await self._update_backref(
                    session=session,
                    target_val=val,
                    relation=relation,
                    source_dn=dn,
                    operation="add",
                )

            for val in removed:
                if relation.lookup == "dn":
                    affected_dns.add(val)
                else:
                    async for doc in self._crud.coll.find(
                        filter={
                            "attributes": {
                                "$elemMatch": {
                                    "k": "uid",
                                    "v": val,
                                }
                            }
                        },
                        session=session,
                    ):
                        affected_dns.add(doc["dn"])
                await self._update_backref(
                    session=session,
                    target_val=val,
                    relation=relation,
                    source_dn=dn,
                    operation="remove",
                )

        for a_dn in affected_dns:
            await self._refresh_transitive_member_of(
                session=session,
                entry_dn=a_dn,
            )
            try:
                entry = await self._crud.get_entry(
                    dn=a_dn,
                    session=session,
                )
                if entry.structuralObjectClass.lower() == "posixgroup":
                    await self._refresh_all_members_transitive(
                        session=session,
                        group_dn=a_dn,
                    )
            except ResourceNotFound:
                pass

    async def create_entry(
        self,
        *,
        entry: LdapEntry,
    ) -> LdapEntry:
        self.validate_attributes(
            attributes=entry.attributes,
            object_classes=entry.objectClasses,
        )
        entry.structuralObjectClass = entry.structuralObjectClass.lower()
        async with await self._mongo_client.start_session() as session:
            async with session.start_transaction():
                result = await self._crud.create_entry(
                    dn=entry.dn,
                    structural_class=entry.structuralObjectClass,
                    object_classes=entry.objectClasses,
                    attributes=entry.attributes,
                    session=session,
                )
                await self._sync_relations(
                    session=session,
                    dn=entry.dn,
                    object_classes=entry.objectClasses,
                    old_attrs={},
                    new_attrs=entry.attributes,
                )
                if entry.structuralObjectClass == "inetorgperson":
                    await self._refresh_transitive_member_of(
                        session=session,
                        entry_dn=entry.dn,
                    )
                return result

    async def update_entry(
        self,
        *,
        dn: str,
        entry: LdapEntry,
    ) -> LdapEntry:
        self.validate_attributes(
            attributes=entry.attributes,
            object_classes=entry.objectClasses,
        )
        entry.structuralObjectClass = entry.structuralObjectClass.lower()
        async with await self._mongo_client.start_session() as session:
            async with session.start_transaction():
                current = await self._crud.get_entry(
                    dn=dn,
                    session=session,
                )
                non_writable = self._get_non_writable_attributes(
                    object_classes=entry.objectClasses,
                )
                for attr in non_writable:
                    if current.attributes.get(attr) != entry.attributes.get(attr):
                        raise HTTPException(
                            status_code=400,
                            detail=f"Attribute '{attr}' is read-only.",
                        )
                result = await self._crud.update_entry(
                    dn=dn,
                    structural_class=entry.structuralObjectClass,
                    object_classes=entry.objectClasses,
                    attributes=entry.attributes,
                    session=session,
                )
                await self._sync_relations(
                    session=session,
                    dn=dn,
                    object_classes=entry.objectClasses,
                    old_attrs=current.attributes,
                    new_attrs=entry.attributes,
                )
                return result

    async def delete_entry(
        self,
        *,
        dn: str,
    ) -> DataDelete:
        async with await self._mongo_client.start_session() as session:
            async with session.start_transaction():
                try:
                    entry = await self._crud.get_entry(
                        dn=dn,
                        session=session,
                    )
                except ResourceNotFound:
                    return DataDelete()
                await self._sync_relations(
                    session=session,
                    dn=dn,
                    object_classes=entry.objectClasses,
                    old_attrs=entry.attributes,
                    new_attrs={},
                )
                await self._crud.coll.update_many(
                    filter={
                        "attributes": {
                            "$elemMatch": {
                                "v": dn,
                            }
                        }
                    },
                    update={
                        "$pull": {
                            "attributes": {
                                "v": dn,
                            }
                        }
                    },
                    session=session,
                )
                uid = self._get_uid(
                    entry=entry,
                )
                if uid:
                    await self._crud.coll.update_many(
                        filter={
                            "attributes": {
                                "$elemMatch": {
                                    "k": "memberUid",
                                    "v": uid,
                                }
                            }
                        },
                        update={
                            "$pull": {
                                "attributes": {
                                    "k": "memberUid",
                                    "v": uid,
                                }
                            }
                        },
                        session=session,
                    )
                return await self._crud.delete_entry(
                    dn=dn,
                    session=session,
                )

    async def get_entry(
        self,
        *,
        dn: str,
    ) -> LdapEntry:
        return await self._crud.get_entry(
            dn=dn,
        )

    async def search_entries(
        self,
        **kwargs,
    ) -> LdapEntryMulti:
        combined_query = kwargs.pop("raw_query", {})
        ldap_filter = kwargs.pop("ldap_filter", None)
        complex_search = kwargs.pop("complex_search", None)
        if ldap_filter:
            if isinstance(ldap_filter, str):
                combined_query.update(
                    self._filter_translator.parse_and_translate(
                        filter_str=ldap_filter,
                    )
                )
            else:
                combined_query.update(
                    self._filter_translator.translate(
                        ldap_filter=ldap_filter,
                    )
                )
        if complex_search:
            combined_query.update(
                self._translate_complex_search(
                    complex_search=complex_search,
                )
            )
        kwargs["raw_query"] = combined_query
        return await self._crud.search_entries(
            **kwargs,
        )
