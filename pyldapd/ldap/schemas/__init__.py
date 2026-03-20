from pyldapd.ldap.schemas.core import Top, Person, OrganizationalPerson, InetOrgPerson, OrganizationalUnit, Domain
from pyldapd.ldap.schemas.rfc2307bis import (
    PosixAccount, ShadowAccount, PosixGroup, IpService, IpProtocol,
    IpHost, IpNetwork, NisNetgroup, NisMap, NisObject, AutomountMap, Automount
)

# Mapping of objectClass name to its Pydantic validation model
SCHEMA_REGISTRY = {
    "top": Top,
    "person": Person,
    "organizationalperson": OrganizationalPerson,
    "inetorgperson": InetOrgPerson,
    "organizationalunit": OrganizationalUnit,
    "domain": Domain,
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
