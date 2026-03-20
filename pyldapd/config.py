import typing
from pydantic import BaseModel
from pydantic_settings import BaseSettings, SettingsConfigDict

log_levels = typing.Literal[
    "CRITICAL", "FATAL", "ERROR", "WARN", "WARNING", "INFO", "DEBUG"
]

class ConfigApp(BaseModel):
    enable: bool = True
    host: str = "0.0.0.0"
    port: int = 8000
    loglevel: log_levels = "INFO"
    secretkey: str = "secret"

class ConfigLdap(BaseModel):
    enable: bool = True
    host: str = "0.0.0.0"
    port: int = 3890

class ConfigMongodb(BaseModel):
    url: str = "mongodb://localhost:27017"
    database: str = "pyldapd"

class Config(BaseSettings):
    app: ConfigApp = ConfigApp()
    ldap: ConfigLdap = ConfigLdap()
    mongodb: ConfigMongodb = ConfigMongodb()
    model_config = SettingsConfigDict(env_file=".env", env_nested_delimiter="_")