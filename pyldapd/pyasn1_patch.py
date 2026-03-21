import pyasn1.type.base
import logging
import sys
import importlib

def apply_patch():
    logger = logging.getLogger(
        name="pyasn1_patch",
    )
    logger.info(
        msg="Applying pyasn1 monkey patch",
    )
    
    def patched_init(
        self, 
        **kwargs,
    ):
        readOnly = {}
        if 'componentType' in kwargs:
            readOnly['componentType'] = kwargs.pop('componentType')
        if 'sizeSpec' in kwargs:
            readOnly['sizeSpec'] = kwargs.pop('sizeSpec')
        kwargs = self._moveSizeSpec(
            **kwargs,
        )
        readOnly.update(
            kwargs,
        )
        pyasn1.type.base.Asn1Type.__init__(
            self, 
            **readOnly,
        )

    pyasn1.type.base.ConstructedAsn1Type.__init__ = patched_init
    
    modules_to_reload = [
        'ldap3.protocol.rfc4511',
        'ldap3.protocol.ldap3',
        'ldap3.protocol.rfc4511',
        'pyldapd.ldap.filter_translator',
        'pyldapd.ldap.protocol'
    ]
    
    for mod_name in modules_to_reload:
        if mod_name in sys.modules:
            logger.info(
                msg=f"Reloading {mod_name}",
            )
            try:
                importlib.reload(
                    module=sys.modules[mod_name],
                )
            except Exception as e:
                logger.error(
                    msg=f"Failed to reload {mod_name}: {e}",
                )

apply_patch()
