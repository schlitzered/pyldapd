import argparse
import asyncio
from contextlib import asynccontextmanager
import logging
import secrets
import string
import sys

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
from pyldapd.model.users import UserPost
from pyldapd.errors import ResourceNotFound, DuplicateResource

settings = Config()

def setup_logging(log_level):
    log = logging.getLogger("uvicorn")
    if not log.handlers and not logging.getLogger().handlers:
        logging.basicConfig(level=log_level, format="%(levelname)s:     %(message)s")
    log.setLevel(log_level)
    return log

async def prepare_env():
    env = dict()
    log = setup_logging(settings.app.loglevel)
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

    ldap_schema_service = LdapSchemaService(
        log=log,
        crud=crud_ldap_generic,
        mongo_client=pool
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
    env = await prepare_env()
    app.state.env = env
    log = env["log"]

    controller = Controller(
        log=log,
        authorize=env["authorize_pyldapd"],
        crud_teams=env["crud_teams"],
        crud_users=env["crud_users"],
        crud_users_credentials=env["crud_users_credentials"],
        crud_ldap_generic=env["crud_ldap_generic"],
        ldap_schema_service=env["ldap_schema_service"],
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
                env=env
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
    SessionMiddleware, secret_key=settings.app.secretkey, max_age=3600
)

def _generate_password(length: int = 20) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))

async def cli_create_admin(
    user_id: str,
    email: str,
    name: str,
    password: str | None,
) -> None:
    log = setup_logging(settings.app.loglevel)
    pool = AsyncIOMotorClient(settings.mongodb.url)
    mongo_db = pool.get_database(settings.mongodb.database)
    
    crud_users = CrudUsers(
        config=settings,
        log=log,
        coll=mongo_db["users"],
    )

    try:
        await crud_users.get(_id=user_id, fields=["id"])
        log.error(f"user {user_id} already exists")
        sys.exit(1)
    except ResourceNotFound:
        pass

    if not password:
        password = _generate_password()
        print(f"generated password for {user_id}: {password}")

    try:
        await crud_users.create(
            _id=user_id,
            payload=UserPost(
                admin=True,
                email=email,
                name=name,
                password=password,
            ),
            fields=["id"],
        )
    except DuplicateResource:
        log.error(f"user {user_id} already exists")
        sys.exit(1)

    log.info(f"created admin user {user_id}")
    pool.close()

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pyldapd")
    subparsers = parser.add_subparsers(dest="command")

    create_admin = subparsers.add_parser("create-admin", help="create an admin user")
    create_admin.add_argument("--user-id", default="admin")
    create_admin.add_argument("--email", default="admin@example.com")
    create_admin.add_argument("--name", default="admin")
    create_admin.add_argument("--password")

    return parser

def main():
    parser = _build_parser()
    args = parser.parse_args()
    
    if args.command == "create-admin":
        asyncio.run(
            cli_create_admin(
                user_id=args.user_id,
                email=args.email,
                name=args.name,
                password=args.password,
            )
        )
        return

    uvicorn.run(
        "pyldapd.main:app",
        host=settings.app.host,
        port=settings.app.port,
        log_level=settings.app.loglevel.lower(),
        reload=True
    )

if __name__ == "__main__":
    main()