"""Run the built frontend against an isolated, disposable synthetic case."""
import os
import secrets
from pathlib import Path
from tempfile import TemporaryDirectory

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.testclient import TestClient
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .generate_case import generate


def create_preview(app, dist):
    preview = FastAPI(openapi_url=None)
    preview.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @preview.middleware("http")
    async def read_only(request: Request, next_handler):
        if request.method != "GET" and not (
            request.method == "POST" and request.url.path == "/api/cases/default/explore"
        ):
            return JSONResponse({"error": {"code": "SYNTHETIC_DEMO_READ_ONLY"}}, status_code=403)
        return await next_handler(request)

    preview.mount("/api", app)
    preview.mount("/", StaticFiles(directory=dist, html=True))
    return preview


def main():
    dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    if not (dist / "index.html").is_file():
        raise SystemExit("Build the frontend first with npm --prefix frontend run build")

    with TemporaryDirectory(prefix="cybertrace-demo-") as directory:
        root = Path(directory)
        token = secrets.token_hex(16)
        # Set the demo directory before importing the module-level FastAPI app.
        os.environ["CYBERTRACE_HOME"] = str(root / "case")
        os.environ["CYBERTRACE_TOKEN"] = token
        os.environ.pop("CYBERTRACE_CHECKPOINT", None)
        from backend.app.main import app

        with TestClient(app, base_url="http://localhost",
                        headers={"Authorization": "Bearer " + token}) as client:
            response = client.post(
                "/ingest", data={"origin": "synthetic demo", "transfer_method": "local"},
                files=[("files[]", (p.name, p.read_bytes())) for p in generate(root / "inputs")],
            )
            response.raise_for_status()

        preview = create_preview(app, dist)
        print("Synthetic demo only. Open http://127.0.0.1:18129/#explorer")
        print("Temporary demo token", token, flush=True)
        uvicorn.run(preview, host="127.0.0.1", port=18129, access_log=False)


if __name__ == "__main__":
    main()
