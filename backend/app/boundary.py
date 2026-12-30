"""Reject requests before FastAPI parses or spools their bodies."""
import json
import secrets

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.formparsers import MultiPartException


def unique_keys(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


class RequestBoundary:
    def __init__(self, app, *, token, upload_limit):
        self.app = app
        self.token = token
        self.upload_limit = upload_limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def reject(status, code):
            response = JSONResponse({"error": {"code": code}}, status_code=status,
                                    headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})
            await response(scope, receive, send)

        req = Request(scope)
        headers = req.headers
        origins = headers.getlist("origin")
        if origins and origins != [str(req.base_url).rstrip("/")]:
            return await reject(403, "INVALID_ORIGIN")
        auth = headers.getlist("authorization")
        if not self.token or len(auth) != 1 or not secrets.compare_digest(
                auth[0].encode(), f"Bearer {self.token}".encode()):
            return await reject(401, "BEARER_REQUIRED")
        if len(headers.getlist("host")) != 1 or len(headers.getlist("content-type")) > 1:
            return await reject(400, "INVALID_HEADERS")

        if len(req.query_params.multi_items()) != len(req.query_params):
            return await reject(422, "DUPLICATE_FILTER")

        if req.method == "POST":
            upload = req.url.path.rstrip("/") == "/ingest"
            limit = self.upload_limit if upload else 1024 * 1024
            lengths = headers.getlist("content-length")
            if lengths:
                if (len(lengths) != 1 or "transfer-encoding" in headers or len(lengths[0]) > 18
                        or not lengths[0].isascii() or not lengths[0].isdigit()):
                    return await reject(400, "INVALID_LENGTH")
                if int(lengths[0]) > limit:
                    return await reject(413, "UPLOAD_LIMIT" if upload else "REQUEST_LIMIT")
            if upload:
                # Check actual bytes for streamed uploads. MultiPartException
                # lets Starlette close any spooled files on an interrupted batch.
                remaining = int(lengths[0]) if lengths else limit

                async def bounded():
                    nonlocal remaining
                    message = await receive()
                    if message["type"] == "http.request":
                        remaining -= len(message.get("body", b""))
                        if remaining < 0 or (lengths and not message.get("more_body") and remaining):
                            raise MultiPartException("Invalid body size")
                    return message
                return await self.app(scope, bounded, send)

            body = bytearray()
            async for chunk in Request(scope, receive).stream():
                if len(body) + len(chunk) > limit:
                    return await reject(413, "REQUEST_LIMIT")
                body.extend(chunk)
            if lengths and len(body) != int(lengths[0]):
                return await reject(400, "INVALID_LENGTH")
            if body:
                try:
                    json.loads(body, object_pairs_hook=unique_keys)
                except (ValueError, RecursionError, OverflowError):
                    return await reject(422, "INVALID_JSON")

            delivered = False

            async def replay():
                nonlocal delivered
                if delivered:
                    return await receive()
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}

            return await self.app(scope, replay, send)
        return await self.app(scope, receive, send)
