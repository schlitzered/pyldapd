from typing import List
from typing import Optional
from typing import Union
from typing import Annotated
from typing import ClassVar
from typing import Dict
from typing import Type
from pydantic import BaseModel
from pydantic import ConfigDict
from pyldapd.model.ldap import LdapRelation
from pyldapd.model.ldap import LdapAttribute
from pyldapd.model.ldap import LdapObjectClass
from pyldapd.model.ldap import LdapSchemaPlugin
from pyldapd_plugin_core.schema import CN
from pyldapd_plugin_core.schema import UID
from pyldapd_plugin_core.schema import UserPassword
from pyldapd_plugin_core.schema import Description
from pyldapd_plugin_core.schema import OU
from pyldapd_plugin_core.schema import MemberOf
from pyldapd_plugin_core.schema import Member

UidNumber = Annotated[int, LdapAttribute(
    oid="1.3.6.1.1.1.1.0", 
    desc="An integer uniquely identifying a user in an administrative domain", 
    equality="integerMatch", 
    syntax="1.3.6.1.4.1.1466.115.121.1.27", 
    single_value=True,
    writable=False,
)]

GidNumber = Annotated[int, LdapAttribute(
    oid="1.3.6.1.1.1.1.1", 
    desc="An integer uniquely identifying a group in an administrative domain", 
    equality="integerMatch", 
    syntax="1.3.6.1.4.1.1466.115.121.1.27", 
    single_value=True,
    writable=False,
)]

HomeDirectory = Annotated[str, LdapAttribute(
    oid="1.3.6.1.1.1.1.2", 
    desc="The absolute path to the home directory", 
    equality="caseExactIA5Match", 
    syntax="1.3.6.1.4.1.1466.115.121.1.26", 
    single_value=True,
)]

LoginShell = Annotated[str, LdapAttribute(
    oid="1.3.6.1.1.1.1.3", 
    desc="The path to the login shell", 
    equality="caseExactIA5Match", 
    syntax="1.3.6.1.4.1.1466.115.121.1.26", 
    single_value=True,
)]

Gecos = Annotated[str, LdapAttribute(
    oid="1.3.6.1.1.1.1.4", 
    desc="The GECOS field; the real name of a user", 
    equality="caseIgnoreIA5Match", 
    syntax="1.3.6.1.4.1.1466.115.121.1.26", 
    single_value=True,
)]

MemberUid = Annotated[str, LdapAttribute(
    oid="1.3.6.1.1.1.1.12", 
    desc="memberUid",
    equality="caseIgnoreIA5Match", 
    syntax="1.3.6.1.4.1.1466.115.121.1.26",
)]

IpServicePort = Annotated[int, LdapAttribute(
    oid="1.3.6.1.1.1.1.6", 
    equality="integerMatch", 
    syntax="1.3.6.1.4.1.1466.115.121.1.27",
    single_value=True,
)]

IpServiceProtocol = Annotated[str, LdapAttribute(
    oid="1.3.6.1.1.1.1.7", 
    equality="caseIgnoreIA5Match", 
    syntax="1.3.6.1.4.1.1466.115.121.1.26",
)]

IpProtocolNumber = Annotated[int, LdapAttribute(
    oid="1.3.6.1.1.1.1.8", 
    equality="integerMatch", 
    syntax="1.3.6.1.4.1.1466.115.121.1.27",
    single_value=True,
)]

IpHostNumber = Annotated[str, LdapAttribute(
    oid="1.3.6.1.1.1.1.9", 
    desc="IP address",
    equality="caseIgnoreIA5Match", 
    syntax="1.3.6.1.4.1.1466.115.121.1.26",
)]

IpNetmaskNumber = Annotated[str, LdapAttribute(
    oid="1.3.6.1.1.1.1.10", 
    desc="IP netmask",
    equality="caseIgnoreIA5Match", 
    syntax="1.3.6.1.4.1.1466.115.121.1.26",
    single_value=True,
)]

NisNetgroupTriple = Annotated[str, LdapAttribute(
    oid="1.3.6.1.1.1.1.14", 
    desc="Netgroup triple",
    syntax="1.3.6.1.4.1.1466.115.121.1.15",
)]

MemberNisNetgroup = Annotated[str, LdapAttribute(
    oid="1.3.6.1.1.1.1.15", 
    equality="caseIgnoreIA5Match", 
    syntax="1.3.6.1.4.1.1466.115.121.1.26",
)]

NisMapName = Annotated[str, LdapAttribute(
    oid="1.3.6.1.1.1.1.16", 
    equality="caseIgnoreIA5Match", 
    syntax="1.3.6.1.4.1.1466.115.121.1.26",
)]

NisMapEntry = Annotated[str, LdapAttribute(
    oid="1.3.6.1.1.1.1.17", 
    equality="caseIgnoreIA5Match", 
    syntax="1.3.6.1.4.1.1466.115.121.1.26",
)]

AutomountMapName = Annotated[str, LdapAttribute(
    oid="1.3.6.1.1.1.1.31", 
    equality="caseIgnoreIA5Match", 
    syntax="1.3.6.1.4.1.1466.115.121.1.26",
    single_value=True,
)]

AutomountKey = Annotated[str, LdapAttribute(
    oid="1.3.6.1.1.1.1.32", 
    equality="caseExactIA5Match", 
    syntax="1.3.6.1.4.1.1466.115.121.1.26",
    single_value=True,
)]

AutomountInformation = Annotated[str, LdapAttribute(
    oid="1.3.6.1.1.1.1.33", 
    equality="caseExactIA5Match", 
    syntax="1.3.6.1.4.1.1466.115.121.1.26",
    single_value=True,
)]

class PosixAccount(BaseModel):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(
        oid="1.3.6.1.1.1.2.0",
        name="posixAccount",
        kind="AUXILIARY",
        sup="top",
    )
    cn: List[CN]
    uid: List[UID]
    uidNumber: List[UidNumber]
    gidNumber: List[GidNumber]
    homeDirectory: List[HomeDirectory]
    userPassword: Optional[List[UserPassword]] = None
    loginShell: Optional[List[LoginShell]] = None
    gecos: Optional[List[Gecos]] = None
    description: Optional[List[Description]] = None
    memberOf: Optional[List[MemberOf]] = None
    model_config = ConfigDict(
        extra='ignore',
    )

class ShadowAccount(BaseModel):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(
        oid="1.3.6.1.1.1.2.1",
        name="shadowAccount",
        kind="AUXILIARY",
        sup="top",
    )
    uid: List[UID]
    userPassword: Optional[List[UserPassword]] = None
    description: Optional[List[Description]] = None
    model_config = ConfigDict(
        extra='ignore',
    )

class PosixGroup(BaseModel):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(
        oid="1.3.6.1.1.1.2.2",
        name="posixGroup",
        kind="AUXILIARY",
        sup="top",
    )
    gidNumber: List[GidNumber]
    cn: Optional[List[CN]] = None
    userPassword: Optional[List[UserPassword]] = None
    memberUid: Annotated[Optional[List[MemberUid]], LdapRelation(
        backref="memberOf",
        lookup="uid",
        target_class="inetorgperson",
    )] = None
    member: Annotated[Optional[List[Member]], LdapRelation(
        backref="memberOf",
        lookup="dn",
    )] = None
    description: Optional[List[Description]] = None
    memberOf: Optional[List[MemberOf]] = None
    model_config = ConfigDict(
        extra='ignore',
    )

class IpService(BaseModel):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(
        oid="1.3.6.1.1.1.2.3",
        name="ipService",
        sup="top",
    )
    cn: List[CN]
    ipServicePort: List[IpServicePort]
    ipServiceProtocol: List[IpServiceProtocol]
    description: Optional[List[Description]] = None
    model_config = ConfigDict(
        extra='ignore',
    )

class IpProtocol(BaseModel):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(
        oid="1.3.6.1.1.1.2.4",
        name="ipProtocol",
        sup="top",
    )
    cn: List[CN]
    ipProtocolNumber: List[IpProtocolNumber]
    description: Optional[List[Description]] = None
    model_config = ConfigDict(
        extra='ignore',
    )

class IpHost(BaseModel):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(
        oid="1.3.6.1.1.1.2.6",
        name="ipHost",
        kind="AUXILIARY",
        sup="top",
    )
    cn: List[CN]
    ipHostNumber: List[IpHostNumber]
    userPassword: Optional[List[UserPassword]] = None
    description: Optional[List[Description]] = None
    model_config = ConfigDict(
        extra='ignore',
    )

class IpNetwork(BaseModel):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(
        oid="1.3.6.1.1.1.2.7",
        name="ipNetwork",
        sup="top",
    )
    cn: List[CN]
    ipNetworkNumber: List[IpHostNumber]
    ipNetmaskNumber: Optional[List[IpNetmaskNumber]] = None
    description: Optional[List[Description]] = None
    model_config = ConfigDict(
        extra='ignore',
    )

class NisNetgroup(BaseModel):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(
        oid="1.3.6.1.1.1.2.8",
        name="nisNetgroup",
        sup="top",
    )
    cn: List[CN]
    nisNetgroupTriple: Optional[List[NisNetgroupTriple]] = None
    memberNisNetgroup: Optional[List[MemberNisNetgroup]] = None
    description: Optional[List[Description]] = None
    model_config = ConfigDict(
        extra='ignore',
    )

class NisMap(BaseModel):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(
        oid="1.3.6.1.1.1.2.9",
        name="nisMap",
        sup="top",
    )
    nisMapName: List[NisMapName]
    description: Optional[List[Description]] = None
    model_config = ConfigDict(
        extra='ignore',
    )

class NisObject(BaseModel):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(
        oid="1.3.6.1.1.1.2.10",
        name="nisObject",
        sup="top",
    )
    cn: List[CN]
    nisMapEntry: List[NisMapEntry]
    nisMapName: List[NisMapName]
    description: Optional[List[Description]] = None
    model_config = ConfigDict(
        extra='ignore',
    )

class AutomountMap(BaseModel):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(
        oid="1.3.6.1.1.1.2.16",
        name="automountMap",
        sup="top",
    )
    automountMapName: List[AutomountMapName]
    description: Optional[List[Description]] = None
    model_config = ConfigDict(
        extra='ignore',
    )

class Automount(BaseModel):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(
        oid="1.3.6.1.1.1.2.17",
        name="automount",
        sup="top",
    )
    automountKey: List[AutomountKey]
    automountInformation: List[AutomountInformation]
    description: Optional[List[Description]] = None
    model_config = ConfigDict(
        extra='ignore',
    )

class Rfc2307BisPlugin(LdapSchemaPlugin):
    @property
    def schema(self) -> Dict[str, Type[BaseModel]]:
        return {
            "posixaccount": PosixAccount,
            "shadowaccount": ShadowAccount,
            "posixgroup": PosixGroup,
            "ipservice": IpService,
            "ipprotocol": IpProtocol,
            "iphost": IpHost,
            "ipnetwork": IpNetwork,
            "nisnetgroup": NisNetgroup,
            "nismap": NisMap,
            "nisobject": NisObject,
            "automountmap": AutomountMap,
            "automount": Automount,
        }
