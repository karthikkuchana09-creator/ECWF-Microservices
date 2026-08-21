from app.core.config import settings
from shared.dependencies.internal_auth import create_internal_auth

verify_internal_api_key = create_internal_auth(settings.INTERNAL_API_KEY)
