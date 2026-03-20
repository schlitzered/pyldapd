from typing import Any, Dict, List, Literal, Optional, Union
from pydantic import BaseModel, ConfigDict, Field

from pyldapd.model.common import MetaMulti

# Metadata for general LDAP attribute properties
class LdapAttribute:
    def __init__(
        self, 
        oid: Optional[str] = None,
        desc: Optional[str] = None,
        equality: Optional[str] = None,
        substr: Optional[str] = None,
        syntax: Optional[str] = None,
        single_value: bool = False,
        writable: bool = True
    ):
        self.oid = oid
        self.desc = desc
        self.equality = equality
        self.substr = substr
        self.syntax = syntax
        self.single_value = single_value
        self.writable = writable

# Metadata for LDAP object classes
class LdapObjectClass:
    def __init__(
        self,
        oid: str,
        name: Optional[str] = None,
        kind: Literal["STRUCTURAL", "AUXILIARY", "ABSTRACT"] = "STRUCTURAL",
        sup: Optional[Union[str, List[str]]] = None,
        must: Optional[List[str]] = None,
        may: Optional[List[str]] = None
    ):
        self.oid = oid
        self.name = name
        self.kind = kind
        self.sup = sup
        self.must = must
        self.may = may

# Metadata for dynamic relationships
class LdapRelation:
    def __init__(
        self, 
        backref: Optional[str] = None, 
        lookup: Literal["dn", "uid"] = "dn", 
        target_class: Optional[str] = None
    ):
        self.backref = backref      # Name of the back-reference attribute (e.g., 'memberOf')
        self.lookup = lookup        # Field to use for target lookup ('dn' or 'uid')
        self.target_class = target_class # Optional structuralObjectClass filter for the target

# Generic Entry Models (The "LDAP View" exposed to clients)

class LdapEntry(BaseModel):
    dn: str
    structuralObjectClass: str
    objectClasses: List[str]
    attributes: Dict[str, Any]

class LdapEntryMulti(BaseModel):
    result: List[LdapEntry]
    meta: MetaMulti

# Storage Layer Models (Internal MongoDB Format)

class LdapAttributeStorage(BaseModel):
    k: str
    v: Union[str, int, bytes, bool]

class LdapEntryStorage(BaseModel):
    id: Optional[Any] = Field(None, alias="_id")
    dn: str
    structuralObjectClass: str
    objectClasses: List[str]
    attributes: List[LdapAttributeStorage]
    model_config = ConfigDict(populate_by_name=True)

# Literals and Filters

sort_order_literal = Literal["ascending", "descending"]
ldap_sort_literal = Literal["dn", "structuralObjectClass"]
