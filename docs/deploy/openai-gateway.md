<!-- diataxis: how-to -->

# Publish a BUSTA endpoint through an OpenAI-compatible gateway

Use the [NGINX 1.28.3 image](https://nginx.org/en/CHANGES-1.28) `nginx:1.28.3@sha256:146adea4768b83c607d0bdfa4188464e3da6e0a3ad4475db1d1d8f64f27c29cc` and the keyed loopback backend from the [llama.cpp recipe](llama-cpp.md). That backend loads the [verified v2 GGUF](README.md#v2-q8_0-gguf). The gateway passes the same alias and key through to the backend and holds no model file.

## 1. Forward the OpenAI routes and the two helper routes

The Docker Desktop form passed on macOS with the [v2 F16 GGUF](README.md#v2-f16-gguf). The Linux Docker Engine form was reviewed without a run.

EBSim reads the server's context from `/props` and counts tokens with `/tokenize`, both at the server root. Forward them as well as the two OpenAI routes. Without them EBSim has no tokenizer and cuts every long input at 32765 bytes (about half the context: the backend saw 16805 tokens for a 32765-token function). The backend keeps its own key check on all four routes.

**Docker Desktop (verified).** The container reaches the host backend through `host.docker.internal`. [Docker Desktop networking](https://docs.docker.com/desktop/features/networking/)

```sh
BACKEND=http://host.docker.internal:18081
LISTEN=80
```

**Linux Docker Engine (reviewed, not run).** Keep llama-server on `127.0.0.1:18081`. NGINX shares the host network and listens on a separate loopback port. [Docker host networking](https://docs.docker.com/engine/network/drivers/host/)

```sh
BACKEND=http://127.0.0.1:18081
LISTEN=127.0.0.1:18087
```

After choosing the variables above, write the configuration and stage it in a named volume.

```sh
umask 077
PROXY=$(mktemp -d)
PROXY=$(cd "$PROXY" && pwd -P)
export MODEL=bsim-code-embed
export BASE=http://127.0.0.1:18087/v1
cat > "$PROXY/nginx.conf" <<NGINX
pid /tmp/nginx.pid;
error_log stderr warn;
events {}
http {
    access_log off;
    server {
        listen $LISTEN;
        client_max_body_size 2m;
        proxy_set_header Authorization \$http_authorization;
        proxy_read_timeout 600s;
        location = /v1/models { proxy_pass $BACKEND; }
        location = /v1/embeddings { proxy_pass $BACKEND; }
        location = /tokenize { proxy_pass $BACKEND; }
        location = /props { proxy_pass $BACKEND; }
        location / { return 404; }
    }
}
NGINX
NGINX_IMAGE=nginx:1.28.3@sha256:146adea4768b83c607d0bdfa4188464e3da6e0a3ad4475db1d1d8f64f27c29cc
ALPINE_IMAGE=alpine:3.22.2@sha256:4b7ce07002c69e8f3d704a9c5d6fd3053be500b7f1c69fc0d80990c2ad8dd412
docker volume create ebsim-gw-conf
tar -C "$PROXY" -cf - nginx.conf | docker run -i --rm --volume ebsim-gw-conf:/m "$ALPINE_IMAGE" tar -xf - -C /m
```

**Start on Docker Desktop**

```sh
docker run --rm --add-host host.docker.internal:host-gateway \
  --mount type=volume,src=ebsim-gw-conf,dst=/recipe,readonly \
  "$NGINX_IMAGE" nginx -c /recipe/nginx.conf -t || exit 1
docker run -d --rm --name ebsim-nginx --add-host host.docker.internal:host-gateway \
  --publish 127.0.0.1:18087:80 \
  --mount type=volume,src=ebsim-gw-conf,dst=/recipe,readonly \
  "$NGINX_IMAGE" nginx -c /recipe/nginx.conf -g 'daemon off;'
```

**Start on Linux Docker Engine**

```sh
docker run --rm --network host \
  --mount type=volume,src=ebsim-gw-conf,dst=/recipe,readonly \
  "$NGINX_IMAGE" nginx -c /recipe/nginx.conf -t || exit 1
docker run -d --rm --name ebsim-nginx --network host \
  --mount type=volume,src=ebsim-gw-conf,dst=/recipe,readonly \
  "$NGINX_IMAGE" nginx -c /recipe/nginx.conf -g 'daemon off;'
```

The named volume also works with managed Docker Desktop file sharing. A host NGINX binary can use the configuration from the Linux form.

Use the same `EBSIM_API_KEY` as the upstream. Check that both routes preserve the upstream response and the embeddings route forwards the request body unchanged. The shared check verifies that last-token pooling, normalization, 32768 context and the upstream's explicit over-limit rejection hold through the gateway. For remote access, terminate TLS on the externally reachable listener with a trusted certificate and use the resulting HTTPS URL ending in `/v1`. Stop the gateway with `docker stop ebsim-nginx` and remove `ebsim-gw-conf`. [NGINX proxy directives](https://nginx.org/en/docs/http/ngx_http_proxy_module.html)

## 2. Connect EBSim and verify

```sh
printf 'header = "Authorization: Bearer %s"\n' "$EBSIM_API_KEY" |
  curl --disable --config - --fail --silent --show-error "$BASE/models" |
  jq -e --arg model "$MODEL" 'any(.data[]; .id == $model)'
```

In **Configure Database**, select the external server, enter `$BASE` as the Server URL, and select the exact `$MODEL` ID. Use the client key from `EBSIM_API_KEY`. **Test server** should show `Identity: BUSTA-IFCE-Qwen3-0.6B`. Run the [shared acceptance procedure](README.md#verify-a-deployment) against this same URL and ID.

[Deployment recipes](README.md)

## Verification

Tested 2026-12-01 on Docker Desktop 29.9.3, macOS Apple Silicon (arm64). NGINX 1.28.3 container (`sha256:146adea4...29cc`) in front of the native llama.cpp b12651 macOS arm64 `llama-server` (archive SHA-256 `264fd872...b8d2`, the pinned v2 asset) on Metal, serving `BUSTA-IFCE-Qwen3-0.6B-F16.gguf` (SHA-256 `2aa1b528...06fe`) with `-c 32768 -b 2048 -ub 2048 -fa on -np 1`. Result: pass.

- Smoke: wrong and missing keys were rejected (HTTP 401), the alias was listed, vectors were normalized and batch order matched.
- Fingerprint: published (EBSim headless `configure-db` through the gateway).
- Long input through the gateway: direct requests of 32765 and 32760 tokens embedded in full, their vectors differ from each other and from a 14203-token prefix (squared distances 0.300, 0.329 and 0.365), and a 37625-token request was rejected with HTTP 400 `exceed_context_size_error`. With `/tokenize` and `/props` forwarded, EBSim ingest of the 32765-token function made 0 cuts and the backend processed 32765 tokens; the over-limit function made 1 cut and the backend processed 32767 tokens. With only the two OpenAI routes forwarded, both ingests made 1 cut and the backend processed 16805 tokens, which is why the page forwards the helper routes.
- Not run: the Q8_0 file through this gateway (the F16 file was used), and the same stanza on Linux. The first attempt on the CPU (`-ngl 0`) took longer than the check's 600 s request limit for a 32765-token input on this busy Mac, so the run used Metal.
