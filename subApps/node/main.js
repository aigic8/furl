#!/usr/bin/env node

"use strict";

const http = require("node:http");
const { URL } = require("node:url");

function encode(value) {
  return Buffer.from(value ?? "", "utf8").toString("base64");
}

function parse(rawUrl) {
  const parsed = new URL(rawUrl);

  return {
    url: {
      scheme: encode(parsed.protocol?.replace(/:$/, "")),
      username: encode(parsed.username),
      password: encode(parsed.password),
      host: encode(parsed.hostname),
      port: encode(parsed.port),
      path: encode(parsed.pathname),
      query: encode(parsed.search.replace(/^\?/, "")),
      fragment: encode(parsed.hash?.replace(/^#/, "")),
    },
  };
}

function decodeBase64(value) {
  const compact = value.replace(/[\r\n]/g, "");
  if (
    compact.length % 4 !== 0 ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
      compact,
    )
  ) {
    throw new Error("illegal base64 data");
  }
  return Buffer.from(compact, "base64").toString("utf8");
}

function respond(response, status, body) {
  response.writeHead(status);
  response.end(JSON.stringify(body));
}

function handler(request, response) {
  const chunks = [];

  request.on("data", (chunk) => chunks.push(chunk));
  request.on("error", (error) => {
    respond(response, 400, { error: `could not read the body: ${error.message}` });
  });
  request.on("end", () => {
    const encodedUrl = Buffer.concat(chunks).toString("utf8").trim();
    if (!encodedUrl) {
      respond(response, 400, { error: "empty url in request body" });
      return;
    }

    let rawUrl;
    try {
      rawUrl = decodeBase64(encodedUrl);
    } catch (error) {
      respond(response, 400, {
        error: `could not decode url string from base64: ${error.message}`,
      });
      return;
    }

    try {
      respond(response, 200, parse(rawUrl));
    } catch (error) {
      respond(response, 500, { error: `parsing url: ${error.message}` });
    }
  });
}

function parseAddress(address) {
  const separator = address.lastIndexOf(":");
  const host = address.slice(0, separator).replace(/^\[|\]$/g, "");
  const port = Number(address.slice(separator + 1));

  if (separator === -1 || !Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error("run argument must use the form HOST:PORT");
  }

  return { host, port };
}

if (!process.argv[2]) {
  throw new Error("run url argument is required");
}

const { host, port } = parseAddress(process.argv[2]);
const server = http.createServer((request, response) => {
  if (request.url?.split("?", 1)[0] !== "/fuzz") {
    response.writeHead(404);
    response.end("404 page not found\n");
    return;
  }
  handler(request, response);
});

server.on("error", (error) => {
  throw new Error(`error running the server: ${error.message}`);
});
server.listen(port, host);
