import importlib
import pkgutil
import logging
import sys
from typing import Dict
from typing import Type
from pydantic import BaseModel

from pyldapd.model.ldap import LdapSchemaPlugin


def load_plugins(
    log: logging.Logger,
):
    log.info("Initializing schema plugin discovery...")
    schemas: Dict[str, Type[BaseModel]] = {}
    found_any = False

    importlib.invalidate_caches()

    for finder, name, ispkg in pkgutil.iter_modules():
        if name.startswith("pyldapd_plugin_"):
            found_any = True
            schema_name = name[15:]
            try:
                module = importlib.import_module(name)
                plugin_instance = None

                if hasattr(module, "schema"):
                    obj = getattr(module, "schema")
                    if isinstance(obj, LdapSchemaPlugin):
                        plugin_instance = obj
                    elif isinstance(obj, dict):
                        schemas.update(obj)
                        log.info(
                            f"Loaded plugin '{name}' providing schema '{schema_name}' with object classes: {list(obj.keys())}"
                        )
                        continue

                if not plugin_instance:
                    for attr_name in dir(module):
                        attr = getattr(module, attr_name)
                        if (
                            isinstance(attr, type)
                            and issubclass(attr, LdapSchemaPlugin)
                            and attr is not LdapSchemaPlugin
                        ):
                            plugin_instance = attr()
                            break

                if plugin_instance:
                    plugin_schema = plugin_instance.schema
                    schemas.update(plugin_schema)
                    log.info(
                        f"Loaded plugin '{name}' providing schema '{schema_name}' with object classes: {list(plugin_schema.keys())}"
                    )
                else:
                    try:
                        submodule = importlib.import_module(f"{name}.schema")
                        for attr_name in dir(submodule):
                            attr = getattr(submodule, attr_name)
                            if (
                                isinstance(attr, type)
                                and issubclass(attr, LdapSchemaPlugin)
                                and attr is not LdapSchemaPlugin
                            ):
                                plugin_instance = attr()
                                break

                        if plugin_instance:
                            plugin_schema = plugin_instance.schema
                            schemas.update(plugin_schema)
                            log.info(
                                f"Loaded plugin '{name}.schema' providing schema '{schema_name}' with object classes: {list(plugin_schema.keys())}"
                            )
                        else:
                            log.warning(
                                f"Plugin '{name}' found but no LdapSchemaPlugin implementation discovered"
                            )
                    except ImportError:
                        log.warning(
                            f"Plugin '{name}' found but no LdapSchemaPlugin implementation discovered"
                        )

            except Exception as e:
                log.error(f"Failed to load schema plugin {name}: {e}")

    if not found_any:
        log.error("No schema plugins discovered. Check your PYTHONPATH.")
        sys.exit(1)
    else:
        log.info(
            f"Schema discovery complete. Total object classes registered: {len(schemas)}"
        )

    return schemas
