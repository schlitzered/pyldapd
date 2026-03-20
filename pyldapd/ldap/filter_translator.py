import logging
import re
from typing import Any, Dict, List, Union

from ldap3.protocol import rfc4511

class LdapFilterTranslator:
    def __init__(self, log: logging.Logger):
        self._log = log

    def translate(self, ldap_filter: rfc4511.Filter) -> Dict[str, Any]:
        """Translates an rfc4511.Filter into a MongoDB query dictionary."""
        choice = ldap_filter.getName()
        val = ldap_filter.getComponent()
        self._log.debug(f"Translating filter: {choice}")

        if choice == 'and':
            res = {"$and": [self.translate(f) for f in val]}
        elif choice == 'or':
            res = {"$or": [self.translate(f) for f in val]}
        elif choice == 'notFilter':
            res = {"$nor": [self.translate(val)]}
        elif choice == 'equalityMatch':
            res = self._handle_equality(val)
        elif choice == 'present':
            res = self._handle_present(str(val))
        elif choice == 'substringFilter':
            res = self._handle_substrings(val)
        elif choice == 'greaterOrEqual':
            res = self._handle_comparison(val, "$gte")
        elif choice == 'lessOrEqual':
            res = self._handle_comparison(val, "$lte")
        else:
            self._log.warning(f"LDAP filter type '{choice}' not fully implemented, returning empty match")
            res = {}
        
        self._log.debug(f"Translated '{choice}' to: {res}")
        return res

    def parse_and_translate(self, filter_str: str) -> Dict[str, Any]:
        """Parses an LDAP filter string and translates it to a MongoDB query."""
        from ldap3.core.exceptions import LDAPInvalidFilterError
        from ldap3.operation.search import parse_filter, compile_filter
        try:
            # Parse the string into a filter tree
            tree = parse_filter(filter_str, None, True, False, None, False)
            # Compile the first element into the ASN.1 Filter object we expect
            parsed = compile_filter(tree.elements[0])
            return self.translate(parsed)
        except (LDAPInvalidFilterError, IndexError) as e:
            self._log.error(f"Invalid LDAP filter string: {filter_str} - {e}")
            raise ValueError(f"Invalid LDAP filter: {e}")

    def _handle_equality(self, ava: rfc4511.AttributeValueAssertion) -> Dict[str, Any]:
        attr = str(ava['attributeDesc'])
        val = str(ava['assertionValue'])
        
        # Special case for objectClass
        if attr.lower() == 'objectclass':
            return {"objectClasses": val}
        
        return {"attributes": {"$elemMatch": {"k": attr, "v": self._try_parse_val(val)}}}

    def _handle_present(self, attr: str) -> Dict[str, Any]:
        if attr.lower() == 'objectclass':
            return {"objectClasses": {"$exists": True, "$ne": []}}
        return {"attributes.k": attr}

    def _handle_comparison(self, ava: rfc4511.AttributeValueAssertion, op: str) -> Dict[str, Any]:
        attr = str(ava['attributeDesc'])
        val = str(ava['assertionValue'])
        return {"attributes": {"$elemMatch": {"k": attr, "v": {op: self._try_parse_val(val)}}}}

    def _handle_substrings(self, ss: rfc4511.SubstringFilter) -> Dict[str, Any]:
        attr = str(ss['type'])
        regex_parts = []
        
        for component in ss['substrings']:
            c_name = component.getName()
            c_val = re.escape(str(component.getComponent()))
            if c_name == 'initial':
                regex_parts.append(f"^{c_val}")
            elif c_name == 'any':
                regex_parts.append(c_val)
            elif c_name == 'final':
                regex_parts.append(f"{c_val}$")
        
        regex = ".*".join(regex_parts)
        if not regex.startswith('^'): regex = ".*" + regex
        if not regex.endswith('$'): regex = regex + ".*"

        if attr.lower() == 'objectclass':
            return {"objectClasses": {"$regex": regex, "$options": "i"}}
        
        return {"attributes": {"$elemMatch": {"k": attr, "v": {"$regex": regex, "$options": "i"}}}}

    def _try_parse_val(self, val: str) -> Union[str, int]:
        """Tries to parse value as int if possible, otherwise returns str."""
        try:
            return int(val)
        except ValueError:
            return val
