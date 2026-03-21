import logging
from typing import Dict
from typing import List
from typing import Set
from typing import Any
from typing import get_args
from typing import get_origin
from typing import Union
from typing import Annotated
from typing import Type
from pydantic import BaseModel
from pyldapd.model.ldap import LdapObjectClass
from pyldapd.model.ldap import LdapAttribute


class LdapSchemaGenerator:
    def __init__(
        self,
        *,
        log: logging.Logger,
        schemas: Dict[str, Type[BaseModel]],
    ):
        self._log = log
        self._schemas = schemas
        self._object_classes: List[str] = []
        self._attribute_types: List[str] = []
        self._seen_attribute_oids: Set[str] = set()
        self._oid_to_name: Dict[str, str] = {}
        self._naming_contexts: List[str] = ["dc=example,dc=com"]
        self._generate()

    @property
    def log(self):
        return self._log

    @property
    def object_classes(self) -> List[str]:
        return self._object_classes

    @property
    def attribute_types(self) -> List[str]:
        return self._attribute_types

    @property
    def naming_contexts(self) -> List[str]:
        return self._naming_contexts

    @property
    def schemas(self):
        return self._schemas

    def _generate(self):
        self.log.info("Generating LDAP subschema from model annotations")

        for name, model in self.schemas.items():
            if not hasattr(model, "ldap_oc"):
                continue

            oc: LdapObjectClass = model.ldap_oc
            oc_name = oc.name or model.__name__

            must = []
            may = []

            for field_name, field_info in model.model_fields.items():
                attr_meta = self._get_ldap_attribute(
                    annotation=field_info.annotation,
                )
                if attr_meta:
                    attr_name = field_name

                    if attr_meta.oid:
                        if attr_meta.oid not in self._seen_attribute_oids:
                            formatted = self._format_attribute(
                                name=attr_name,
                                meta=attr_meta,
                            )
                            self._attribute_types.append(formatted)
                            self._seen_attribute_oids.add(attr_meta.oid)
                            self._oid_to_name[attr_meta.oid] = attr_name

                        resolved_name = self._oid_to_name[attr_meta.oid]
                        if field_info.is_required():
                            must.append(resolved_name)
                        else:
                            may.append(resolved_name)

            self._object_classes.append(
                self._format_object_class(
                    name=oc_name,
                    oc=oc,
                    must=must,
                    may=may,
                )
            )

    def _get_ldap_attribute(
        self,
        *,
        annotation: Any,
    ) -> LdapAttribute | None:
        if annotation is None:
            return None

        metadata = getattr(annotation, "__metadata__", None)
        if metadata:
            for m in metadata:
                if isinstance(m, LdapAttribute):
                    return m

        origin = get_origin(annotation)
        args = get_args(annotation)

        if metadata is not None or origin in (Annotated, Union, list):
            for arg in args:
                res = self._get_ldap_attribute(
                    annotation=arg,
                )
                if res:
                    return res

        return None

    def _format_attribute(
        self,
        *,
        name: str,
        meta: LdapAttribute,
    ) -> str:
        names = [name]
        if meta.desc and meta.desc != name:
            names.append(meta.desc)

        name_str = (
            f"'{names[0]}'"
            if len(names) == 1
            else f"( {' '.join(f'\'{n}\'' for n in names)} )"
        )

        parts = ["(", meta.oid, "NAME", name_str]
        if meta.equality:
            parts.extend(["EQUALITY", meta.equality])
        if meta.substr:
            parts.extend(["SUBSTR", meta.substr])
        if meta.syntax:
            parts.extend(["SYNTAX", meta.syntax])
        if meta.single_value:
            parts.append("SINGLE-VALUE")
        parts.append(")")
        return " ".join(parts)

    def _format_object_class(
        self,
        *,
        name: str,
        oc: LdapObjectClass,
        must: List[str],
        may: List[str],
    ) -> str:
        parts = ["(", oc.oid, "NAME", f"'{name}'", oc.kind]
        if oc.sup:
            sups = oc.sup if isinstance(oc.sup, list) else [oc.sup]
            parts.extend(["SUP", " ".join(sups)])
        if must:
            parts.extend(["MUST", "(", " $ ".join(must), ")"])
        if may:
            parts.extend(["MAY", "(", " $ ".join(may), ")"])
        parts.append(")")
        return " ".join(parts)
