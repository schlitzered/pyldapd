from fastapi import HTTPException

class AuthenticationError(HTTPException):
    def __init__(self, msg="Invalid Username and Password"):
        super(AuthenticationError, self).__init__(status_code=401, detail=msg)

class DuplicateResource(HTTPException):
    def __init__(self):
        super(DuplicateResource, self).__init__(status_code=400, detail="Duplicate Resource")

class ResourceNotFound(HTTPException):
    def __init__(self, details=None):
        if not details:
            details = "Resource not found"
        super(ResourceNotFound, self).__init__(status_code=404, detail=details)

class BackendError(HTTPException):
    def __init__(self):
        super(BackendError, self).__init__(status_code=500, detail="Internal Server Error: please contact administrator")

class QueryParamValidationError(HTTPException):
    def __init__(self, msg):
        super(QueryParamValidationError, self).__init__(status_code=422, detail=msg)

class AdminError(HTTPException):
    def __init__(self):
        super(AdminError, self).__init__(status_code=403, detail="Admin Permissions required")

class CredentialError(HTTPException):
    def __init__(self):
        super(CredentialError, self).__init__(status_code=403, detail="Invalid or no credentials")

class SessionCredentialError(HTTPException):
    def __init__(self):
        super(SessionCredentialError, self).__init__(status_code=401, detail="No Session or API Credentials present")

class ClientCertError(HTTPException):
    def __init__(self, detail: str = "Client certificate required"):
        super(ClientCertError, self).__init__(status_code=403, detail=detail)