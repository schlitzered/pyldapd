
import pyasn1.type.base
import logging
import sys
import importlib

def apply_patch():
    logger = logging.getLogger("pyasn1_patch")
    logger.info("Applying pyasn1 monkey patch")
    
    def patched_init(self, **kwargs):
        readOnly = {}
        if 'componentType' in kwargs:
            readOnly['componentType'] = kwargs.pop('componentType')
        if 'sizeSpec' in kwargs:
            readOnly['sizeSpec'] = kwargs.pop('sizeSpec')
        kwargs = self._moveSizeSpec(**kwargs)
        readOnly.update(kwargs)
        pyasn1.type.base.Asn1Type.__init__(self, **readOnly)

    # 1. Patch the class
    pyasn1.type.base.ConstructedAsn1Type.__init__ = patched_init
    
    # 2. Force RELOAD ldap3.protocol.rfc4511 if it's already loaded
    # This ensures that recursive definitions are re-evaluated using the patched __init__
    modules_to_reload = [
        'ldap3.protocol.rfc4511',
        'ldap3.protocol.ldap3',
        'ldap3.protocol.rfc4511',
        'pyldapd.ldap.filter_translator',
        'pyldapd.ldap.protocol'
    ]
    
    for mod_name in modules_to_reload:
        if mod_name in sys.modules:
            logger.info(f"Reloading {mod_name}")
            try:
                importlib.reload(sys.modules[mod_name])
            except Exception as e:
                logger.error(f"Failed to reload {mod_name}: {e}")

apply_patch()
