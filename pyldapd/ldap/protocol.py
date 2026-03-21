import logging
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from typing import Tuple

import pyasn1.error
from pyasn1.codec.ber import decoder
from pyasn1.codec.ber import encoder
from ldap3.protocol import rfc4511
from pyasn1.type import univ

from pyldapd.ldap.schema_service import LdapSchemaService
from pyldapd.ldap.filter_translator import LdapFilterTranslator
from pyldapd.model.ldap import LdapEntry

class LdapProtocolHandler:
    def __init__(
        self, 
        *,
        log: logging.Logger, 
        schema_service: LdapSchemaService,
        object_classes: Optional[List[str]] = None,
        attribute_types: Optional[List[str]] = None,
        naming_contexts: Optional[List[str]] = None
    ):
        self._log = log
        self._schema_service = schema_service
        self._filter_translator = LdapFilterTranslator(
            log=log,
        )
        self._buffer = b''
        self._object_classes = object_classes or []
        self._attribute_types = attribute_types or []
        self._naming_contexts = naming_contexts or ["dc=example,dc=com"]

    async def handle(
        self,
        *,
        data: bytes,
    ) -> List[bytes]:
        responses = []
        self._buffer += data
        try:
            while self._buffer:
                if len(self._buffer) < 2: break
                if self._buffer[0] != 0x30:
                    pos = self._buffer.find(b'\x30')
                    if pos == -1: self._buffer = b''; break
                    self._buffer = self._buffer[pos:]
                    if len(self._buffer) < 2: break

                length_byte = self._buffer[1]
                if length_byte & 0x80:
                    num_length_bytes = length_byte & 0x7f
                    if len(self._buffer) < 2 + num_length_bytes: break
                    msg_length = int.from_bytes(self._buffer[2:2+num_length_bytes], 'big')
                    header_length = 2 + num_length_bytes
                else:
                    msg_length = length_byte
                    header_length = 2
                
                total_msg_length = header_length + msg_length
                if len(self._buffer) < total_msg_length: break
                
                current_msg_data = self._buffer[:total_msg_length]
                self._buffer = self._buffer[total_msg_length:]
                
                msg = None
                try:
                    msg, _ = decoder.decode(
                        current_msg_data,
                        asn1Spec=rfc4511.LDAPMessage(),
                    )
                except pyasn1.error.PyAsn1Error as e:
                    self._log.debug(
                        f"Standard decode failed: {e}. Recovering via specialized specs.",
                    )
                    try:
                        mid, mid_rest = decoder.decode(
                            current_msg_data[header_length:],
                            asn1Spec=rfc4511.MessageID(),
                        )
                        tag_byte = mid_rest[0]
                        tag_id = tag_byte & 0x1f
                        
                        msg = rfc4511.LDAPMessage()
                        msg['messageID'] = mid
                        
                        if tag_id == 3: # SearchRequest
                            sr = rfc4511.SearchRequest()
                            raw_op, _ = decoder.decode(mid_rest)
                            sr['baseObject'] = sr['baseObject'].clone(str(raw_op[0]))
                            sr['scope'] = sr['scope'].clone(int(raw_op[1]))
                            sr['derefAliases'] = sr['derefAliases'].clone(int(raw_op[2]))
                            sr['sizeLimit'] = sr['sizeLimit'].clone(int(raw_op[3]))
                            sr['timeLimit'] = sr['timeLimit'].clone(int(raw_op[4]))
                            sr['typesOnly'] = sr['typesOnly'].clone(bool(raw_op[5]))
                            sr['filter'] = self._manual_decode_filter(
                                data=encoder.encode(raw_op[6]),
                            )
                            sr['attributes'] = sr['attributes'].clone(raw_op[7])
                            msg['protocolOp']['searchRequest'] = sr
                        elif tag_id == 0: # BindRequest
                            br, _ = decoder.decode(
                                mid_rest,
                                asn1Spec=rfc4511.BindRequest(),
                            )
                            msg['protocolOp']['bindRequest'] = br
                        else:
                            self._log.error(
                                f"Manual recovery for tag {tag_id} not implemented",
                            )
                            continue
                    except Exception as recovery_e:
                        self._log.error(
                            f"Manual recovery failed: {recovery_e}",
                        )
                        continue

                if not msg:
                    continue

                msg_id = int(msg['messageID'])
                protocol_op = msg['protocolOp']
                op_name = protocol_op.getName()

                if op_name == 'bindRequest':
                    responses.append(
                        await self._handle_bind(
                            msg_id=msg_id,
                            request=protocol_op['bindRequest'],
                        )
                    )
                elif op_name == 'unbindRequest':
                    self._log.info(
                        f"UnbindRequest received for ID {msg_id}",
                    )
                    break
                elif op_name == 'searchRequest':
                    responses.extend(
                        await self._handle_search(
                            msg_id=msg_id,
                            request=protocol_op['searchRequest'],
                        )
                    )
                elif op_name == 'addRequest':
                    responses.append(
                        await self._handle_add(
                            msg_id=msg_id,
                            request=protocol_op['addRequest'],
                        )
                    )
                elif op_name == 'delRequest':
                    responses.append(
                        await self._handle_delete(
                            msg_id=msg_id,
                            request=protocol_op['delRequest'],
                        )
                    )
                elif op_name == 'modifyRequest':
                    responses.append(
                        await self._handle_modify(
                            msg_id=msg_id,
                            request=protocol_op['modifyRequest'],
                        )
                    )
                else:
                    self._log.warning(
                        f"Unsupported LDAP operation: {op_name}",
                    )

        except Exception as e:
            self._log.error(
                f"Error handling LDAP data: {e}",
                exc_info=True,
            )

        return responses

    def _manual_decode_filter(
        self,
        *,
        data: bytes,
    ) -> rfc4511.Filter:
        tag_byte = data[0]
        tag_id = tag_byte & 0x1f
        f_obj = rfc4511.Filter()
        
        if tag_byte == 0xa0: # And
            container = rfc4511.And().clone()
            curr = 2
            while curr < len(data):
                c_tag = data[curr]
                c_len = data[curr+1]
                c_total_len = 2 + c_len
                comp_bytes = data[curr:curr+c_total_len]
                container.append(
                    self._manual_decode_filter(
                        data=comp_bytes,
                    )
                )
                curr += c_total_len
            f_obj['and'] = container
        elif tag_byte == 0xa1: # Or
            container = rfc4511.Or().clone()
            curr = 2
            while curr < len(data):
                c_tag = data[curr]
                c_len = data[curr+1]
                c_total_len = 2 + c_len
                comp_bytes = data[curr:curr+c_total_len]
                container.append(
                    self._manual_decode_filter(
                        data=comp_bytes,
                    )
                )
                curr += c_total_len
            f_obj['or'] = container
        elif tag_byte == 0xa2: # Not
            f_obj['notFilter'] = self._manual_decode_filter(
                data=data[2:],
            )
        else:
            try:
                if tag_id == 3: # EqualityMatch
                    v, _ = decoder.decode(
                        data,
                        asn1Spec=rfc4511.EqualityMatch(),
                    )
                    f_obj['equalityMatch'] = v
                elif tag_id == 4: # SubstringFilter
                    v, _ = decoder.decode(
                        data,
                        asn1Spec=rfc4511.SubstringFilter(),
                    )
                    f_obj['substringFilter'] = v
                elif tag_id == 5: # GreaterOrEqual
                    v, _ = decoder.decode(
                        data,
                        asn1Spec=rfc4511.GreaterOrEqual(),
                    )
                    f_obj['greaterOrEqual'] = v
                elif tag_id == 6: # LessOrEqual
                    v, _ = decoder.decode(
                        data,
                        asn1Spec=rfc4511.LessOrEqual(),
                    )
                    f_obj['lessOrEqual'] = v
                elif tag_id == 7: # Present
                    v, _ = decoder.decode(
                        data,
                        asn1Spec=rfc4511.AttributeDescription(),
                    )
                    f_obj['present'] = v
                elif tag_id == 8: # ApproxMatch
                    v, _ = decoder.decode(
                        data,
                        asn1Spec=rfc4511.ApproxMatch(),
                    )
                    f_obj['approxMatch'] = v
                elif tag_id == 9: # ExtensibleMatch
                    v, _ = decoder.decode(
                        data,
                        asn1Spec=rfc4511.ExtensibleMatch(),
                    )
                    f_obj['extensibleMatch'] = v
                else:
                    v, _ = decoder.decode(
                        data,
                    )
                    f_obj = v
            except Exception as e:
                self._log.error(
                    f"Manual simple filter decode failed for tag {tag_id}: {e}",
                )
                v, _ = decoder.decode(
                    data,
                )
                self._log.warning(
                    f"Using raw decoded simple filter for tag {tag_id}",
                )
        return f_obj

    async def _handle_bind(
        self,
        *,
        msg_id: int,
        request: rfc4511.BindRequest,
    ) -> bytes:
        response = rfc4511.LDAPMessage()
        response['messageID'] = msg_id
        bind_res = rfc4511.BindResponse()
        bind_res['resultCode'] = rfc4511.ResultCode('success')
        bind_res['matchedDN'] = rfc4511.LDAPDN('')
        bind_res['diagnosticMessage'] = rfc4511.LDAPString('')
        response['protocolOp']['bindResponse'] = bind_res
        return encoder.encode(
            response,
        )

    async def _handle_add(
        self,
        *,
        msg_id: int,
        request: rfc4511.AddRequest,
    ) -> bytes:
        dn = str(request['entry'])
        attrs, object_classes, structural_class = {}, [], 'top'
        for attr in request['attributes']:
            attr_type, vals = str(attr['type']), [str(v) for v in attr['vals']]
            if attr_type.lower() == 'objectclass':
                object_classes = vals
                if 'inetOrgPerson' in vals: structural_class = 'inetOrgPerson'
                elif 'posixGroup' in vals: structural_class = 'posixGroup'
                elif 'organizationalUnit' in vals: structural_class = 'organizationalUnit'
                elif 'domain' in vals: structural_class = 'domain'
            else: attrs[attr_type] = vals
        self._log.info(
            f"AddRequest: dn='{dn}', objectClasses={object_classes}",
        )
        try:
            entry = LdapEntry(
                dn=dn,
                structuralObjectClass=structural_class,
                objectClasses=object_classes,
                attributes=attrs,
            )
            await self._schema_service.create_entry(
                entry=entry,
            )
            result_code, diag_msg = 'success', ''
        except Exception as e:
            self._log.error(
                f"Failed to add entry {dn}: {e}",
            )
            result_code, diag_msg = 'operationsError', str(e)
        response = rfc4511.LDAPMessage()
        response['messageID'] = msg_id
        add_res = rfc4511.AddResponse()
        add_res['resultCode'] = rfc4511.ResultCode(result_code)
        add_res['matchedDN'] = rfc4511.LDAPDN('')
        add_res['diagnosticMessage'] = rfc4511.LDAPString(diag_msg)
        response['protocolOp']['addResponse'] = add_res
        return encoder.encode(
            response,
        )

    async def _handle_delete(
        self,
        *,
        msg_id: int,
        request: rfc4511.DelRequest,
    ) -> bytes:
        dn = str(request)
        self._log.info(
            f"DelRequest: dn='{dn}'",
        )
        try:
            await self._schema_service.delete_entry(
                dn=dn,
            )
            result_code, diag_msg = 'success', ''
        except Exception as e:
            self._log.error(
                f"Failed to delete entry {dn}: {e}",
            )
            result_code, diag_msg = 'noSuchObject', str(e)
        response = rfc4511.LDAPMessage()
        response['messageID'] = msg_id
        del_res = rfc4511.DelResponse()
        del_res['resultCode'] = rfc4511.ResultCode(result_code)
        del_res['matchedDN'] = rfc4511.LDAPDN('')
        del_res['diagnosticMessage'] = rfc4511.LDAPString(diag_msg)
        response['protocolOp']['delResponse'] = del_res
        return encoder.encode(
            response,
        )

    async def _handle_modify(
        self,
        *,
        msg_id: int,
        request: rfc4511.ModifyRequest,
    ) -> bytes:
        dn = str(request['object'])
        self._log.info(
            f"ModifyRequest: dn='{dn}'",
        )
        try:
            current = await self._schema_service.get_entry(
                dn=dn,
            )
            attrs = current.attributes.copy()
            for change in request['changes']:
                op, mod = change['operation'], change['modification']
                attr_type, mod_vals = str(mod['type']), [str(v) for v in mod['vals']]
                if op == 0: # add
                    if attr_type not in attrs: attrs[attr_type] = []
                    if not isinstance(attrs[attr_type], list): attrs[attr_type] = [attrs[attr_type]]
                    attrs[attr_type].extend(mod_vals)
                elif op == 1: # delete
                    if attr_type in attrs:
                        if not mod_vals: del attrs[attr_type]
                        else:
                            if isinstance(attrs[attr_type], list): attrs[attr_type] = [v for v in attrs[attr_type] if v not in mod_vals]
                            elif attrs[attr_type] in mod_vals: del attrs[attr_type]
                elif op == 2: # replace
                    attrs[attr_type] = mod_vals
            new_entry = LdapEntry(
                dn=dn,
                structuralObjectClass=current.structuralObjectClass,
                objectClasses=current.objectClasses,
                attributes=attrs,
            )
            await self._schema_service.update_entry(
                dn=dn,
                entry=new_entry,
            )
            result_code, diag_msg = 'success', ''
        except Exception as e:
            self._log.error(
                f"Failed to modify entry {dn}: {e}",
            )
            result_code, diag_msg = 'operationsError', str(e)
        response = rfc4511.LDAPMessage()
        response['messageID'] = msg_id
        mod_res = rfc4511.ModifyResponse()
        mod_res['resultCode'] = rfc4511.ResultCode(result_code)
        mod_res['matchedDN'] = rfc4511.LDAPDN('')
        mod_res['diagnosticMessage'] = rfc4511.LDAPString(diag_msg)
        response['protocolOp']['modifyResponse'] = mod_res
        return encoder.encode(
            response,
        )

    async def _handle_search(
        self,
        *,
        msg_id: int,
        request: rfc4511.SearchRequest,
    ) -> List[bytes]:
        base_dn, scope, size_limit, filter_obj = str(request['baseObject']), int(request['scope']), int(request['sizeLimit']), request['filter']
        self._log.info(
            f"SearchRequest: base='{base_dn}', scope={scope}, filter={filter_obj.getName() if hasattr(filter_obj, 'getName') else 'unknown'}",
        )
        
        responses = []
        if base_dn == "":
            root_dse = LdapEntry(
                dn="",
                structuralObjectClass="top",
                objectClasses=["top"],
                attributes={
                    "namingContexts": self._naming_contexts,
                    "supportedLDAPVersion": ["3"],
                    "supportedControl": [],
                    "supportedExtension": [],
                    "supportedFeatures": [],
                    "subschemaSubentry": ["cn=subschema"]
                }
            )
            responses.append(
                self._encode_search_entry(
                    msg_id=msg_id,
                    entry=root_dse,
                )
            )
        elif base_dn.lower() == "cn=subschema":
            subschema = LdapEntry(
                dn="cn=subschema",
                structuralObjectClass="subschema",
                objectClasses=["top", "subschema"],
                attributes={
                    "objectClasses": self._object_classes,
                    "attributeTypes": self._attribute_types
                }
            )
            responses.append(
                self._encode_search_entry(
                    msg_id=msg_id,
                    entry=subschema,
                )
            )
        else:
            dn_pattern = None
            if scope == 0: dn_pattern = f"^{base_dn}$"
            elif scope == 1: dn_pattern = f"^[^=]+=[^,]+,{base_dn}$"
            else: dn_pattern = f".*{base_dn}$" if base_dn else ".*"
            search_results = await self._schema_service.search_entries(
                dn_pattern=dn_pattern,
                ldap_filter=filter_obj,
                limit=size_limit if size_limit > 0 else 100,
            )
            responses.extend(
                [
                    self._encode_search_entry(
                        msg_id=msg_id,
                        entry=entry,
                    ) for entry in search_results.result
                ]
            )
        
        done_msg = rfc4511.LDAPMessage()
        done_msg['messageID'] = msg_id
        done_res = rfc4511.SearchResultDone()
        done_res['resultCode'] = rfc4511.ResultCode('success')
        done_res['matchedDN'] = rfc4511.LDAPDN('')
        done_res['diagnosticMessage'] = rfc4511.LDAPString('')
        done_msg['protocolOp']['searchResDone'] = done_res
        responses.append(
            encoder.encode(
                done_msg,
            )
        )
        return responses

    def _encode_search_entry(
        self,
        *,
        msg_id: int,
        entry: LdapEntry,
    ) -> bytes:
        msg = rfc4511.LDAPMessage()
        msg['messageID'] = msg_id
        res_entry = rfc4511.SearchResultEntry()
        res_entry['object'] = rfc4511.LDAPDN(entry.dn)
        partial_attrs = rfc4511.PartialAttributeList()
        oc_attr = rfc4511.PartialAttribute()
        oc_attr['type'] = rfc4511.AttributeDescription('objectClass')
        vals = rfc4511.Vals()
        for oc in entry.objectClasses: vals.append(rfc4511.AttributeValue(oc))
        oc_attr['vals'] = vals
        partial_attrs.append(oc_attr)
        for k, v in entry.attributes.items():
            attr = rfc4511.PartialAttribute()
            attr['type'] = rfc4511.AttributeDescription(k)
            vals = rfc4511.Vals()
            if isinstance(v, list):
                for val in v: vals.append(rfc4511.AttributeValue(str(val)))
            else: vals.append(rfc4511.AttributeValue(str(v)))
            attr['vals'] = vals
            partial_attrs.append(attr)
        res_entry['attributes'] = partial_attrs
        msg['protocolOp']['searchResEntry'] = res_entry
        return encoder.encode(
            msg,
        )
