import logging
from typing import Dict, List, Set, Any, get_args, get_origin, Union, Annotated
from pydantic import BaseModel
from pyldapd.model.ldap import LdapObjectClass, LdapAttribute, LdapRelation
from pyldapd.ldap.schemas import SCHEMA_REGISTRY

class LdapSchemaGenerator:
    def __init__(self, log: logging.Logger):
        self._log = log
        self._object_classes: List[str] = []
        self._attribute_types: List[str] = []
        self._seen_attribute_oids: Set[str] = set()
        self._oid_to_name: Dict[str, str] = {}
        self._naming_contexts: List[str] = ["dc=example,dc=com"] # Default
        self._generate()

    @property
    def object_classes(self) -> List[str]:
        return self._object_classes

    @property
    def attribute_types(self) -> List[str]:
        return self._attribute_types
    
    @property
    def naming_contexts(self) -> List[str]:
        return self._naming_contexts

    def _generate(self):
        self._log.info("Generating LDAP subschema from model annotations")
        
        # 1. Collect all ObjectClasses and Attributes from registry
        for name, model in SCHEMA_REGISTRY.items():
            if not hasattr(model, 'ldap_oc'):
                continue
            
            oc: LdapObjectClass = model.ldap_oc
            oc_name = oc.name or model.__name__
            
            # Build MUST and MAY from Pydantic fields
            must = []
            may = []
            
            for field_name, field_info in model.model_fields.items():
                attr_meta = self._get_ldap_attribute(field_info.annotation)
                if attr_meta:
                    # For schema generation, we use the field_name as the primary name
                    # and attr_meta.desc as an alias if they differ.
                    attr_name = field_name
                    
                    if attr_meta.oid:
                        if attr_meta.oid not in self._seen_attribute_oids:
                            formatted = self._format_attribute(attr_name, attr_meta)
                            self._attribute_types.append(formatted)
                            self._seen_attribute_oids.add(attr_meta.oid)
                            self._oid_to_name[attr_meta.oid] = attr_name
                        
                        resolved_name = self._oid_to_name[attr_meta.oid]
                        if field_info.is_required():
                            must.append(resolved_name)
                        else:
                            may.append(resolved_name)

            self._object_classes.append(self._format_object_class(oc_name, oc, must, may))

        # 2. Add standard infrastructure if missing
        self._add_if_missing_oc("2.5.20.1", "subschema", "STRUCTURAL", must=["cn"], may=["objectClasses", "attributeTypes", "matchingRules", "matchingRuleUse", "ldapSyntaxes"])
        self._add_if_missing_oc("1.3.6.1.4.1.1466.101.120.111", "extensibleObject", "AUXILIARY")

        self._add_if_missing_attr("2.5.21.6", "objectClasses", equality="objectIdentifierFirstComponentMatch", syntax="1.3.6.1.4.1.1466.115.121.1.37")
        self._add_if_missing_attr("2.5.21.5", "attributeTypes", equality="objectIdentifierFirstComponentMatch", syntax="1.3.6.1.4.1.1466.115.121.1.3")
        self._add_if_missing_attr("2.5.21.4", "matchingRules", equality="objectIdentifierFirstComponentMatch", syntax="1.3.6.1.4.1.1466.115.121.1.30")
        self._add_if_missing_attr("2.5.21.8", "matchingRuleUse", equality="objectIdentifierFirstComponentMatch", syntax="1.3.6.1.4.1.1466.115.121.1.31")
        self._add_if_missing_attr("1.3.6.1.4.1.1466.115.121.1.54", "ldapSyntaxes", equality="objectIdentifierFirstComponentMatch", syntax="1.3.6.1.4.1.1466.115.121.1.16")
        self._add_if_missing_attr("1.3.6.1.4.1.1466.101.120.5", "namingContexts", equality="distinguishedNameMatch", syntax="1.3.6.1.4.1.1466.115.121.1.12")
        self._add_if_missing_attr("1.3.6.1.4.1.1466.101.120.15", "supportedLDAPVersion", equality="integerMatch", syntax="1.3.6.1.4.1.1466.115.121.1.27")
        self._add_if_missing_attr("1.3.6.1.4.1.1466.101.120.16", "subschemaSubentry", equality="distinguishedNameMatch", syntax="1.3.6.1.4.1.1466.115.121.1.12")

    def _add_if_missing_oc(self, oid, name, kind, sup=None, must=None, may=None):
        if oid not in [oc.split()[1] for oc in self._object_classes if '(' in oc]:
            self._object_classes.append(self._format_object_class(name, LdapObjectClass(oid=oid, kind=kind, sup=sup), must or [], may or []))

    def _add_if_missing_attr(self, oid, name, **kwargs):
        if oid not in self._seen_attribute_oids:
            self._attribute_types.append(self._format_attribute(name, LdapAttribute(oid=oid, **kwargs)))
            self._seen_attribute_oids.add(oid)
            self._oid_to_name[oid] = name

    def _get_ldap_attribute(self, annotation: Any) -> LdapAttribute | None:
        if annotation is None:
            return None
            
        # 1. Check if it's an Annotated type by looking at __metadata__
        metadata = getattr(annotation, '__metadata__', None)
        if metadata:
            for m in metadata:
                if isinstance(m, LdapAttribute):
                    return m
        
        origin = get_origin(annotation)
        args = get_args(annotation)

        # 2. Recurse into complex types: Annotated, Union (Optional), or list
        if metadata is not None or origin in (Annotated, Union, list):
            for arg in args:
                res = self._get_ldap_attribute(arg)
                if res: return res
            
        return None

    def _format_attribute(self, name: str, meta: LdapAttribute) -> str:
        # Use BOTH name and desc if they differ as aliases
        names = [name]
        if meta.desc and meta.desc != name:
            names.append(meta.desc)
        
        name_str = f"'{names[0]}'" if len(names) == 1 else f"( {' '.join(f'\'{n}\'' for n in names)} )"
        
        parts = ["(", meta.oid, "NAME", name_str]
        if meta.equality: parts.extend(["EQUALITY", meta.equality])
        if meta.substr: parts.extend(["SUBSTR", meta.substr])
        if meta.syntax: parts.extend(["SYNTAX", meta.syntax])
        if meta.single_value: parts.append("SINGLE-VALUE")
        parts.append(")")
        return " ".join(parts)

    def _format_object_class(self, name: str, oc: LdapObjectClass, must: List[str], may: List[str]) -> str:
        parts = ["(", oc.oid, "NAME", f"'{name}'", oc.kind]
        if oc.sup:
            sups = oc.sup if isinstance(oc.sup, list) else [oc.sup]
            parts.extend(["SUP", " ".join(sups)])
        if must: parts.extend(["MUST", "(", " $ ".join(must), ")"])
        if may: parts.extend(["MAY", "(", " $ ".join(may), ")"])
        parts.append(")")
        return " ".join(parts)
