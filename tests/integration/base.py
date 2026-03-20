import atexit
import unittest
from datetime import datetime, timezone
import time
import signal

from fastapi.testclient import TestClient
from argon2 import PasswordHasher
from pymongo import MongoClient

# Singletons for the test suite to avoid event loop issues
_test_client = None
_mongo_client = None

class IntegrationTestBase(unittest.TestCase):
    _ph = PasswordHasher()
    
    @classmethod
    def setUpClass(cls):
        global _test_client, _mongo_client
        
        if _test_client is None:
            cls._mongo_client = MongoClient("mongodb://localhost:27017")
            _mongo_client = cls._mongo_client
            cls._db_name = "pyldapd_test"
            cls._db = cls._mongo_client[cls._db_name]

            # Wipe database
            cls._mongo_client.drop_database(cls._db_name)

            # Create Admin User
            admin_password = "adminpass"
            admin_hash = cls._ph.hash(admin_password)
            cls._db["users"].insert_one(
                {
                    "id": "admin",
                    "name": "admin",
                    "email": "admin@example.com",
                    "admin": True,
                    "password": admin_hash,
                    "backend": "internal",
                }
            )

            # Create API Credential
            cls.api_secret_id = "test-cred"
            cls.api_secret = "test-secret"
            api_secret_hash = cls._ph.hash(cls.api_secret)
            cls._db["users_credentials"].insert_one(
                {
                    "id": cls.api_secret_id,
                    "secret": api_secret_hash,
                    "created": datetime.now(timezone.utc),
                    "owner": "admin",
                    "description": "test credential",
                }
            )

            from pyldapd.main import app, settings
            settings.mongodb.database = cls._db_name
            settings.app.secretkey = "test-secret-key"
            settings.ldap.port = 0 # Random port

            # Start the client once
            cls._client_ctx = TestClient(app)
            cls.client = cls._client_ctx.__enter__()
            _test_client = cls.client
            
            # Wait for LDAP
            for _ in range(20):
                if hasattr(app, "state") and hasattr(app.state, "env") and "ldap_port" in app.state.env:
                    cls.ldap_port = app.state.env["ldap_port"]
                    break
                time.sleep(0.1)
            else:
                cls.ldap_port = 0
            
            atexit.register(cls._cleanup_all)
        else:
            cls.client = _test_client
            cls._mongo_client = _mongo_client
            cls._db = cls._mongo_client["pyldapd_test"]
            cls.ldap_port = getattr(cls.client.app.state, "env", {}).get("ldap_port", 0)

        cls.api_secret_id = "test-cred"
        cls.api_secret = "test-secret"
        cls.headers = {
            "x-secret-id": cls.api_secret_id,
            "x-secret": cls.api_secret
        }

    @classmethod
    def _cleanup_all(cls):
        client = MongoClient("mongodb://localhost:27017")
        client.drop_database("pyldapd_test")
        client.close()

    def setUp(self):
        self.client.cookies.clear()
        signal.signal(signal.SIGALRM, self._handle_timeout)
        signal.alarm(5)

    def tearDown(self):
        signal.alarm(0)

    def _handle_timeout(self, signum, frame):
        raise TimeoutError("Test timed out after 5 seconds")
