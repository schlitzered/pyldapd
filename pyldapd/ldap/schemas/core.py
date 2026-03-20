from typing import List, Optional, Union, ClassVar, Annotated
from pydantic import BaseModel, ConfigDict
from pyldapd.model.ldap import LdapObjectClass, LdapAttribute

# Standard LDAP Attribute Type Definitions (RFC 4512, RFC 4519)

ObjectClass = Annotated[str, LdapAttribute(
    oid="2.5.4.0", 
    equality="objectIdentifierMatch", 
    syntax="1.3.6.1.4.1.1466.115.121.1.38"
)]

CN = Annotated[str, LdapAttribute(
    oid="2.5.4.3", 
    desc="commonName", 
    equality="caseIgnoreMatch", 
    substr="caseIgnoreSubstringsMatch", 
    syntax="1.3.6.1.4.1.1466.115.121.1.15"
)]

SN = Annotated[str, LdapAttribute(
    oid="2.5.4.4", 
    desc="surname", 
    equality="caseIgnoreMatch", 
    substr="caseIgnoreSubstringsMatch", 
    syntax="1.3.6.1.4.1.1466.115.121.1.15"
)]

UID = Annotated[str, LdapAttribute(
    oid="0.9.2342.19200300.100.1.1", 
    desc="userid", 
    equality="caseIgnoreMatch", 
    substr="caseIgnoreSubstringsMatch", 
    syntax="1.3.6.1.4.1.1466.115.121.1.15"
)]

UserPassword = Annotated[str, LdapAttribute(
    oid="2.5.4.35", 
    desc="userPassword", 
    equality="octetStringMatch", 
    syntax="1.3.6.1.4.1.1466.115.121.1.40"
)]

TelephoneNumber = Annotated[str, LdapAttribute(
    oid="2.5.4.20", 
    desc="telephoneNumber", 
    equality="telephoneNumberMatch", 
    substr="telephoneNumberSubstringsMatch", 
    syntax="1.3.6.1.4.1.1466.115.121.1.50"
)]

Description = Annotated[str, LdapAttribute(
    oid="2.5.4.13", 
    desc="description", 
    equality="caseIgnoreMatch", 
    substr="caseIgnoreSubstringsMatch", 
    syntax="1.3.6.1.4.1.1466.115.121.1.15"
)]

OU = Annotated[str, LdapAttribute(
    oid="2.5.4.11", 
    desc="organizationalUnitName", 
    equality="caseIgnoreMatch", 
    substr="caseIgnoreSubstringsMatch", 
    syntax="1.3.6.1.4.1.1466.115.121.1.15"
)]

DC = Annotated[str, LdapAttribute(
    oid="0.9.2342.19200300.100.1.25", 
    desc="domainComponent", 
    equality="caseIgnoreIA5Match", 
    substr="caseIgnoreIA5SubstringsMatch", 
    syntax="1.3.6.1.4.1.1466.115.121.1.26"
)]

Member = Annotated[str, LdapAttribute(
    oid="2.5.4.31", 
    desc="member",
    equality="distinguishedNameMatch", 
    syntax="1.3.6.1.4.1.1466.115.121.1.12"
)]

MemberOf = Annotated[str, LdapAttribute(
    oid="1.2.840.113556.1.4.221", 
    desc="memberOf",
    equality="distinguishedNameMatch", 
    syntax="1.3.6.1.4.1.1466.115.121.1.12",
    writable=False
)]

SubschemaSubentry = Annotated[str, LdapAttribute(
    oid="1.3.6.1.4.1.1466.101.120.16", 
    equality="distinguishedNameMatch", 
    syntax="1.3.6.1.4.1.1466.115.121.1.12"
)]

# Core Object Classes

class Top(BaseModel):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(oid="2.5.6.0", name="top", kind="ABSTRACT")
    objectClass: List[ObjectClass]
    model_config = ConfigDict(extra='ignore')

class OrganizationalUnit(Top):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(oid="2.5.6.5", name="organizationalUnit", sup="top")
    ou: List[OU]
    description: Optional[List[Description]] = None

class Domain(Top):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(oid="0.9.2342.19200300.100.4.13", name="domain", sup="top")
    dc: List[DC]
    description: Optional[List[Description]] = None

class Person(Top):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(oid="2.5.6.6", name="person", sup="top")
    cn: List[CN]
    sn: List[SN]
    userPassword: Optional[List[UserPassword]] = None
    telephoneNumber: Optional[List[TelephoneNumber]] = None
    description: Optional[List[Description]] = None

class OrganizationalPerson(Person):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(oid="2.5.6.7", name="organizationalPerson", sup="person")
    ou: Optional[List[OU]] = None
    title: Optional[List[Annotated[str, LdapAttribute(oid="2.5.4.12")]]] = None

class InetOrgPerson(OrganizationalPerson):
    ldap_oc: ClassVar[LdapObjectClass] = LdapObjectClass(oid="0.9.2342.19200300.100.4.19", name="inetOrgPerson", sup="organizationalPerson")
    uid: Optional[List[UID]] = None
    mail: Optional[List[Annotated[str, LdapAttribute(oid="0.9.2342.19200300.100.1.3")]]] = None
