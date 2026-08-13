from pydantic import BaseModel
from typing import Optional


class ServiceHealthResponse(BaseModel):
    service: str
    status: str


class PaginationParams(BaseModel):
    page: int = 1
    page_size: int = 10


class PaginatedResponse(BaseModel):
    items: list
    total: int
    page: int
    page_size: int
    total_pages: int
