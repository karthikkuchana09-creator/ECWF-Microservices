from pydantic import BaseModel


class GoogleLinkInitiateResponse(BaseModel):
    authorization_url: str


class GoogleUnlinkResponse(BaseModel):
    message: str
