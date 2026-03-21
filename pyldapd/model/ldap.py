from typing import Any
from typing import Dict
from typing import List
from typing import Literal
from typing import Optional
from typing import Union
from typing import Type
from pydantic import BaseModel
from pydantic import ConfigDict
from pydantic import Field

from pyldapd.model.common import MetaMulti

class LdapAttribute:
    def __init__(
        self, 
        *,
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

class LdapObjectClass:
    def __init__(
        self,
        *,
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

class LdapRelation:
    def __init__(
        self, 
        *,
        backref: Optional[str] = None, 
        lookup: Literal["dn", "uid"] = "dn", 
        target_class: Optional[str] = None
    ):
        self.backref = backref
        self.lookup = lookup
        self.target_class = target_class

class LdapSchemaPlugin:
    @property
    def schema(self) -> Dict[str, Type[BaseModel]]:
        raise NotImplementedError("Plugins must implement the 'schema' property")

class LdapEntry(BaseModel):
    dn: str
    structuralObjectClass: str
    objectClasses: List[str]
    attributes: Dict[str, Any]

class LdapEntryMulti(BaseModel):
    result: List[LdapEntry]
    meta: MetaMulti

class LdapAttributeStorage(BaseModel):
    k: str
    v: Union[str, int, bytes, bool]

class LdapEntryStorage(BaseModel):
    id: Optional[Any] = Field(
        default=None,
        alias="_id",
    )
    dn: str
    structuralObjectClass: str
    objectClasses: List[str]
    attributes: List[LdapAttributeStorage]
    model_config = ConfigDict(
        populate_by_name=True,
    )

class LdapSchemaList(BaseModel):
    schemas: List[str]

class LdapSchemaDetail(BaseModel):
    name: str
    json_schema: dict

sort_order_literal = Literal["ascending", "descending"]
ldap_sort_literal = Literal["dn", "structuralObjectClass"]
