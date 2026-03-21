import argparse
import asyncio
from contextlib import asynccontextmanager
import logging
import secrets
import string
import sys

import pyldapd.pyasn1_patch  # noqa: F401

from fastapi import FastAPI
from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.sessions import SessionMiddleware
import uvicorn
import httpx
from motor.motor_asyncio import AsyncIOMotorClient

from pyldapd.config import Config
from pyldapd.crud.users import CrudUsers
from pyldapd.crud.credentials import CrudCredentials
from pyldapd.crud.teams import CrudTeams
from pyldapd.crud.ldap_generic import CrudLdapGeneric
from pyldapd.ldap.schema_service import LdapSchemaService
from pyldapd.authorize import AuthorizePyldapd
from pyldapd.controller import Controller
from pyldapd.ldap.server import start_ldap_server
from pyldapd.ldap.schema_generator import LdapSchemaGenerator
from pyldapd.ldap.schemas import load_plugins
from pyldapd.model.users import UserPost
from pyldapd.model.credentials import CredentialPost

settings = Config()


def setup_logging(
    *,
    log_level,
):
    log = logging.getLogger("uvicorn")
    if not log.handlers and not logging.getLogger().handlers:
        logging.basicConfig(
            level=log_level,
            format="%(levelname)s:     %(message)s",
        )
    log.setLevel(log_level)

    logging.getLogger("pyldapd").setLevel(log_level)

    return log


async def prepare_env(
    *,
    log,
):
    env = dict()
    env["log"] = log

    pool = AsyncIOMotorClient(settings.mongodb.url)
    mongo_db = pool.get_database(settings.mongodb.database)
    env["mongo_pool"] = pool

    http = httpx.AsyncClient()
    env["http"] = http

    crud_teams = CrudTeams(
        config=settings,
        log=log,
        coll=mongo_db["teams"],
    )
    await crud_teams.index_create()
    env["crud_teams"] = crud_teams

    crud_users = CrudUsers(
        config=settings,
        log=log,
        coll=mongo_db["users"],
    )
    await crud_users.index_create()
    env["crud_users"] = crud_users

    crud_users_credentials = CrudCredentials(
        config=settings,
        log=log,
        coll=mongo_db["users_credentials"],
    )
    await crud_users_credentials.index_create()
    env["crud_users_credentials"] = crud_users_credentials

    crud_ldap_generic = CrudLdapGeneric(
        config=settings,
        log=log,
        coll=mongo_db["ldap_entries"],
    )
    await crud_ldap_generic.index_create()
    env["crud_ldap_generic"] = crud_ldap_generic

    ldap_schemas = load_plugins(
        log=log,
    )
    env["ldap_schemas"] = ldap_schemas

    ldap_schema_service = LdapSchemaService(
        log=log,
        crud=crud_ldap_generic,
        mongo_client=pool,
        schemas=ldap_schemas,
    )
    env["ldap_schema_service"] = ldap_schema_service

    authorize_pyldapd = AuthorizePyldapd(
        log=log,
        crud_teams=crud_teams,
        crud_users=crud_users,
        crud_users_credentials=crud_users_credentials,
    )
    env["authorize_pyldapd"] = authorize_pyldapd

    return env


@asynccontextmanager
async def lifespan(app: FastAPI):
    log = setup_logging(
        log_level=settings.app.loglevel,
    )

    env = await prepare_env(
        log=log,
    )
    app.state.env = env

    controller = Controller(
        log=log,
        authorize=env["authorize_pyldapd"],
        crud_teams=env["crud_teams"],
        crud_users=env["crud_users"],
        crud_users_credentials=env["crud_users_credentials"],
        crud_ldap_generic=env["crud_ldap_generic"],
        ldap_schema_service=env["ldap_schema_service"],
        ldap_schemas=env["ldap_schemas"],
        http=env["http"],
        config=settings,
    )
    app.include_router(controller.router_main)

    ldap_task = None
    if settings.ldap.enable:
        ldap_task = asyncio.create_task(
            start_ldap_server(
                host=settings.ldap.host,
                port=settings.ldap.port,
                env=env,
            )
        )

    yield

    if ldap_task:
        ldap_task.cancel()

    if "mongo_pool" in env:
        env["mongo_pool"].close()

    if "http" in env:
        await env["http"].aclose()


app = FastAPI(
    title="pyldapd",
    lifespan=lifespan,
    default_response_class=JSONResponse,
)
app.add_middleware(
    middleware_class=SessionMiddleware,
    secret_key=settings.app.secretkey,
    max_age=3600,
)


def _generate_password(
    *,
    length: int = 20,
) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def main():
    parser = argparse.ArgumentParser(
        description="pyldapd",
    )
    parser.add_argument(
        "--create-admin",
        action="store_true",
        help="Create an admin user",
    )
    args = parser.parse_args()

    if args.create_admin:

        async def create_admin():
            log = setup_logging(
                log_level="INFO",
            )
            env = await prepare_env(
                log=log,
            )
            username = "admin"
            password = _generate_password()
            try:
                await env["crud_users"].create(
                    _id=username,
                    payload=UserPost(
                        password=password,
                        admin=True,
                    ),
                    fields=[],
                )
                await env["crud_users_credentials"].create(
                    owner=username,
                    payload=CredentialPost(
                        description="Initial admin credential",
                    ),
                )
                print(f"Admin user created: username={username}, password={password}")
            except Exception as e:
                print(f"Failed to create admin user: {e}")
            finally:
                env["mongo_pool"].close()
                await env["http"].aclose()

        asyncio.run(create_admin())
        return

    uvicorn.run(
        app="pyldapd.main:app",
        host=settings.app.host,
        port=settings.app.port,
        log_level=settings.app.loglevel.lower(),
        reload=True,
    )


if __name__ == "__main__":
    main()
