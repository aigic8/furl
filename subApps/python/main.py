#!/usr/bin/env python3

import argparse
import base64
import binascii
from urllib.parse import urlsplit

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse


app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)


def encode(value: str | None) -> str:
    return base64.b64encode((value or "").encode()).decode("ascii")


def parse_url(raw_url: str) -> dict[str, dict[str, str]]:
    parsed = urlsplit(raw_url)
    return {
        "url": {
            "scheme": encode(parsed.scheme),
            "username": encode(parsed.username),
            "password": encode(parsed.password),
            "host": encode(parsed.hostname),
            "port": encode(str(parsed.port) if parsed.port is not None else ""),
            "path": encode(parsed.path),
            "query": encode(parsed.query),
            "fragment": encode(parsed.fragment),
        }
    }


@app.post("/fuzz", response_class=JSONResponse)
async def fuzz(request: Request) -> JSONResponse:
    encoded_url = (await request.body()).strip()
    if not encoded_url:
        return JSONResponse({"error": "empty url in request body"}, status_code=400)

    try:
        raw_url = base64.b64decode(encoded_url, validate=True).decode()
    except (binascii.Error, UnicodeDecodeError) as error:
        return JSONResponse(
            {"error": f"could not decode url string from base64: {error}"},
            status_code=400,
        )

    try:
        return JSONResponse(parse_url(raw_url))
    except ValueError as error:
        return JSONResponse({"error": f"parsing url: {error}"}, status_code=500)


def address(value: str) -> tuple[str, int]:
    host, separator, port = value.rpartition(":")
    if not separator or not host or not port:
        raise argparse.ArgumentTypeError("address must use the form HOST:PORT")
    try:
        return host.removeprefix("[").removesuffix("]"), int(port)
    except ValueError as error:
        raise argparse.ArgumentTypeError("port must be an integer") from error


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "address", type=address, help="server address, such as localhost:8081"
    )
    args = parser.parse_args()
    host, port = args.address
    uvicorn.run(app, host=host, port=port, access_log=False)


if __name__ == "__main__":
    main()
