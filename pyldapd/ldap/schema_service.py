import logging
from typing import Any, Dict, List, Optional, Set, Tuple, get_origin, get_args
from pydantic import ValidationError
from fastapi import HTTPException
from motor.motor_asyncio import AsyncIOMotorClient
import pymongo

from pyldapd.model.ldap import LdapEntry, LdapEntryMulti, LdapRelation, LdapAttribute
from pyldapd.ldap.schemas import SCHEMA_REGISTRY
from pyldapd.crud.ldap_generic import CrudLdapGeneric
from pyldapd.ldap.filter_translator import LdapFilterTranslator
from pyldapd.model.common import DataDelete, sort_order_literal, filter_complex_search, filter_complex_search_pattern
from pyldapd.errors import ResourceNotFound

class LdapSchemaService:
    def __init__(self, log: logging.Logger, crud: CrudLdapGeneric, mongo_client: AsyncIOMotorClient):
        self._log = log
        self._crud = crud
        self._mongo_client = mongo_client
        self._filter_translator = LdapFilterTranslator(log=log)

    def validate_attributes(self, attributes: Dict[str, Any], object_classes: List[str]):
        """Validates attributes against Pydantic models for the given object classes."""
        val_attrs = attributes.copy()
        val_attrs["objectClass"] = object_classes
        
        for oc in object_classes:
            oc_lower = oc.lower()
            if oc_lower in SCHEMA_REGISTRY:
                self._log.debug(f"Validating attributes against schema: {oc_lower}")
                try:
                    SCHEMA_REGISTRY[oc_lower].model_validate(val_attrs)
                except ValidationError as e:
                    self._log.error(f"Validation failed for {oc_lower}: {e}")
                    raise HTTPException(status_code=400, detail=f"Validation failed for objectClass {oc}: {e.errors()}")

    def _get_uid(self, entry: LdapEntry) -> str | None:
        """Safely extracts UID from an entry."""
        uids = entry.attributes.get("uid", [])
        return uids[0] if uids else None

    def _get_relations(self, object_classes: List[str]) -> Dict[str, LdapRelation]:
        """Introspects models to find fields with LdapRelation metadata."""
        relations = {}
        for oc in object_classes:
            oc_lower = oc.lower()
            if oc_lower in SCHEMA_REGISTRY:
                model = SCHEMA_REGISTRY[oc_lower]
                for field_name, field_info in model.model_fields.items():
                    for metadata in field_info.metadata:
                        if isinstance(metadata, LdapRelation):
                            relations[field_name] = metadata
        return relations

    def _get_non_writable_attributes(self, object_classes: List[str]) -> Set[str]:
        """Introspects models to find fields marked as non-writable."""
        non_writable = set()
        for oc in object_classes:
            oc_lower = oc.lower()
            if oc_lower in SCHEMA_REGISTRY:
                model = SCHEMA_REGISTRY[oc_lower]
                for field_name, field_info in model.model_fields.items():
                    for metadata in field_info.metadata:
                        if isinstance(metadata, LdapAttribute) and not metadata.writable:
                            non_writable.add(field_name)
        return non_writable

    async def _update_backref(self, session, target_val: str, relation: LdapRelation, source_dn: str, operation: str):
        """Updates a single back-reference on a target document."""
        query = {}
        if relation.lookup == "dn":
            query["dn"] = target_val
        elif relation.lookup == "uid":
            query["attributes"] = {"$elemMatch": {"k": "uid", "v": target_val}}
        
        if relation.target_class:
            query["structuralObjectClass"] = relation.target_class.lower()

        update_op = "$push" if operation == "add" else "$pull"
        
        if operation == "add":
            check_query = query.copy()
            check_query["attributes"] = {"$elemMatch": {"k": relation.backref, "v": source_dn}}
            if await self._crud.coll.find_one(check_query, session=session):
                return

        await self._crud.coll.update_one(
            query,
            {update_op: {"attributes": {"k": relation.backref, "v": source_dn}}},
            session=session
        )

    async def _get_transitive_parents(self, session, dn: str, visited: Set[str] = None) -> Set[str]:
        """Recursively finds all parent groups of a DN."""
        if visited is None: visited = set()
        if dn in visited: return set()
        visited.add(dn)

        parents = set()
        query = {"attributes": {"$elemMatch": {"k": "member", "v": dn}}}
        cursor = self._crud.coll.find(query, session=session)
        async for doc in cursor:
            parent_dn = doc["dn"]
            parents.add(parent_dn)
            parents.update(await self._get_transitive_parents(session, parent_dn, visited))
        return parents

    async def _refresh_transitive_member_of(self, session, entry_dn: str):
        """Recalculates and flattens all transitive memberships for an entry."""
        try:
            try:
                entry = await self._crud.get_entry(entry_dn, session=session)
            except ResourceNotFound:
                return

            uid = self._get_uid(entry)
            direct_parents = set()
            async for doc in self._crud.coll.find({"attributes": {"$elemMatch": {"k": "member", "v": entry_dn}}}, session=session):
                direct_parents.add(doc["dn"])
            if uid:
                async for doc in self._crud.coll.find({"attributes": {"$elemMatch": {"k": "memberUid", "v": uid}}}, session=session):
                    direct_parents.add(doc["dn"])

            all_parents = set()
            for p_dn in direct_parents:
                all_parents.add(p_dn)
                all_parents.update(await self._get_transitive_parents(session, p_dn))

            await self._crud.coll.update_one({"dn": entry_dn}, {"$pull": {"attributes": {"k": "memberOf"}}}, session=session)
            if all_parents:
                attrs_to_add = [{"k": "memberOf", "v": p_dn} for p_dn in all_parents]
                await self._crud.coll.update_one({"dn": entry_dn}, {"$push": {"attributes": {"$each": attrs_to_add}}}, session=session)
        except Exception as e:
            self._log.error(f"Failed to refresh membership for {entry_dn}: {e}")

    async def _refresh_all_members_transitive(self, session, group_dn: str, visited: Set[str] = None):
        """Recursively refreshes memberOf for all users under a group hierarchy."""
        if visited is None: visited = set()
        if group_dn in visited: return
        visited.add(group_dn)

        try:
            group = await self._crud.get_entry(group_dn, session=session)
            for m_dn in group.attributes.get("member", []):
                try:
                    m_entry = await self._crud.get_entry(m_dn, session=session)
                    if m_entry.structuralObjectClass.lower() == "inetorgperson":
                        await self._refresh_transitive_member_of(session, m_dn)
                    elif m_entry.structuralObjectClass.lower() == "posixgroup":
                        await self._refresh_all_members_transitive(session, m_dn, visited)
                except: pass
            for uid in group.attributes.get("memberUid", []):
                async for doc in self._crud.coll.find({"attributes": {"$elemMatch": {"k": "uid", "v": uid}}}, session=session):
                    await self._refresh_transitive_member_of(session, doc["dn"])
        except ResourceNotFound:
            pass

    async def _sync_relations(self, session, dn: str, object_classes: List[str], old_attrs: Dict[str, Any], new_attrs: Dict[str, Any]):
        relations = self._get_relations(object_classes)
        affected_dns = set()

        for field_name, relation in relations.items():
            old_vals = set(old_attrs.get(field_name, []))
            new_vals = set(new_attrs.get(field_name, []))
            added = new_vals - old_vals
            removed = old_vals - new_vals

            for val in added:
                if relation.lookup == "dn": affected_dns.add(val)
                else:
                    async for doc in self._crud.coll.find({"attributes": {"$elemMatch": {"k": "uid", "v": val}}}, session=session):
                        affected_dns.add(doc["dn"])
                await self._update_backref(session, val, relation, dn, "add")

            for val in removed:
                if relation.lookup == "dn": affected_dns.add(val)
                else:
                    async for doc in self._crud.coll.find({"attributes": {"$elemMatch": {"k": "uid", "v": val}}}, session=session):
                        affected_dns.add(doc["dn"])
                await self._update_backref(session, val, relation, dn, "remove")

        for a_dn in affected_dns:
            await self._refresh_transitive_member_of(session, a_dn)
            try:
                entry = await self._crud.get_entry(a_dn, session=session)
                if entry.structuralObjectClass.lower() == "posixgroup":
                    await self._refresh_all_members_transitive(session, a_dn)
            except ResourceNotFound:
                pass

    async def create_entry(self, entry: LdapEntry) -> LdapEntry:
        self.validate_attributes(entry.attributes, entry.objectClasses)
        entry.structuralObjectClass = entry.structuralObjectClass.lower()
        async with await self._mongo_client.start_session() as session:
            async with session.start_transaction():
                result = await self._crud.create_entry(dn=entry.dn, structural_class=entry.structuralObjectClass, object_classes=entry.objectClasses, attributes=entry.attributes, session=session)
                await self._sync_relations(session, entry.dn, entry.objectClasses, {}, entry.attributes)
                if entry.structuralObjectClass == "inetorgperson":
                    await self._refresh_transitive_member_of(session, entry.dn)
                return result

    async def update_entry(self, dn: str, entry: LdapEntry) -> LdapEntry:
        self.validate_attributes(entry.attributes, entry.objectClasses)
        entry.structuralObjectClass = entry.structuralObjectClass.lower()
        async with await self._mongo_client.start_session() as session:
            async with session.start_transaction():
                current = await self._crud.get_entry(dn, session=session)
                non_writable = self._get_non_writable_attributes(entry.objectClasses)
                for attr in non_writable:
                    if current.attributes.get(attr) != entry.attributes.get(attr):
                        raise HTTPException(status_code=400, detail=f"Attribute '{attr}' is read-only.")
                result = await self._crud.update_entry(dn=dn, structural_class=entry.structuralObjectClass, object_classes=entry.objectClasses, attributes=entry.attributes, session=session)
                await self._sync_relations(session, dn, entry.objectClasses, current.attributes, entry.attributes)
                return result

    async def delete_entry(self, dn: str) -> DataDelete:
        async with await self._mongo_client.start_session() as session:
            async with session.start_transaction():
                try:
                    entry = await self._crud.get_entry(dn, session=session)
                except ResourceNotFound:
                    return DataDelete()
                # 1. Clear outgoing relations (backref cleanup)
                await self._sync_relations(session, dn, entry.objectClasses, entry.attributes, {})
                # 2. Clear incoming relations (DN-based)
                await self._crud.coll.update_many({"attributes": {"$elemMatch": {"v": dn}}}, {"$pull": {"attributes": {"v": dn}}}, session=session)
                # 3. Clear incoming relations (UID-based)
                uid = self._get_uid(entry)
                if uid:
                    await self._crud.coll.update_many({"attributes": {"$elemMatch": {"k": "memberUid", "v": uid}}}, {"$pull": {"attributes": {"k": "memberUid", "v": uid}}}, session=session)
                return await self._crud.delete_entry(dn=dn, session=session)

    async def get_entry(self, dn: str) -> LdapEntry:
        return await self._crud.get_entry(dn=dn)

    async def search_entries(self, **kwargs) -> LdapEntryMulti:
        combined_query = kwargs.pop('raw_query', {})
        ldap_filter = kwargs.pop('ldap_filter', None)
        complex_search = kwargs.pop('complex_search', None)
        if ldap_filter:
            if isinstance(ldap_filter, str):
                combined_query.update(self._filter_translator.parse_and_translate(ldap_filter))
            else:
                combined_query.update(self._filter_translator.translate(ldap_filter))
        if complex_search: combined_query.update(self._translate_complex_search(complex_search))
        kwargs['raw_query'] = combined_query
        return await self._crud.search_entries(**kwargs)
