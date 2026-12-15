# Run Agentic-DFIR in Docker

Use a trusted checkout of the release. Build from the project root with
Docker Engine and Compose v2. Keep evidence, credentials, exports and output
directories outside the checkout. The build downloads software. The
default Compose service runs offline after the build.

## Inspect a collection

Use an absolute path to a prepared directory with no nested mounts or
symbolic links. The process runs as UID and GID 10001 by default. On
Linux, set `DFIR_UID` and `DFIR_GID` to an unprivileged account that can
already read the collection if needed. Preserve the original permissions.

```bash
export EVIDENCE_DIR=/absolute/path/to/collection
docker compose build dfir
docker compose run --rm -T dfir
```

Expect an inventory with `mode` set to `preflight`. The inventory can include
sensitive filenames. Store it outside the evidence tree if needed.

Compose disables networking, drops capabilities and uses a read-only root
filesystem and evidence bind mount. Scratch space in `/tmp` disappears when
the container exits. Inspect [Docker bind mount behavior](https://docs.docker.com/engine/storage/bind-mounts/)
for nested mounts. Use a separate read-only acquisition or snapshot. A
container does not prevent another host process from changing a file.

## Use the MCP server or inspect a transcript

```bash
docker compose run --rm -T dfir python -m dfir_mcp.server_stdio
```

Configure the client to invoke that command from the project root with
`EVIDENCE_DIR` set. The server reads MCP messages on standard input. No
listening port is required. An external client can still forward tool
results to its provider. Check its data handling policy first.

To inspect a prepared [agent trace](./agent-traces.md) offline, place the
authorized export in the mounted collection and run this command.

```bash
docker compose run --rm -T dfir python -m dfir_agent.trace /evidence/trace.jsonl
```

The image includes the Python packages, playbooks, public Sigma rules,
TShark, capinfos, The Sleuth Kit and YARA. The MCP catalog also lists
optional adapters for programs the image does not install. Check their
requirements in the [adapter guide](./sift-adapter-layer.md). The bundled
evaluation cases are outside the image.

## Run a live investigation

This separate command enables network access. Use it only if the collection
can be sent to the model provider. Set `ANTHROPIC_API_KEY` securely in the
calling shell and set `PRIMARY_MODEL` and `REVIEW_MODEL` to distinct model
IDs. Credentials passed through the environment may be visible to the
Docker daemon and its administrators. Keep the key out of the build, shell
history, configuration files and image layers.

Use an existing empty private output directory outside the collection.
Run as a non-root user with read access to the evidence and write access to
the output directory. Set `RESULTS_DIR` to its absolute path. This example
requires Docker support for disabling recursive bind mounts.

```bash
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  --user "$(id -u):$(id -g)" --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m,mode=1777 \
  --mount "type=bind,source=$EVIDENCE_DIR,target=/evidence,readonly,bind-recursive=disabled" \
  --mount "type=bind,source=$RESULTS_DIR,target=/results,bind-recursive=disabled" \
  --env ANTHROPIC_API_KEY agentic-dfir:3.3.0 \
  python analyze.py --evidence /evidence --out /results --live \
    --model "$PRIMARY_MODEL" --review-model "$REVIEW_MODEL"
```

The analyst, the reviewer and, with `--self-review`, the challenge can each incur model charges. See the
[investigation guide](./investigations.md) for limits and report semantics.
Save the printed manifest digest separately. To [verify the run](./run-verification.md)
offline, set `RUN_DIR` to the completed host directory and `EXPECTED` to the
saved digest.

```bash
EVIDENCE_DIR="$RUN_DIR" docker compose run --rm -T dfir \
  python -m dfir_agent.verify /evidence --expected-sha256 "$EXPECTED"
```

## Check the build

The [container workflow](../.github/workflows/docker.yml) exercises local
inventory, a real MCP subprocess, a synthetic event and packet capture,
and write rejection on both mounts. A manual workflow run on main also
exports a Linux AMD64 image archive and a checksum for release packaging.
When using a release archive, verify its checksum before loading it.
The Compose service uses the same image tag.

```bash
sha256sum -c SHA256SUMS
docker image load -i agentic-dfir-linux-amd64.tar.gz
```

Build locally for a different architecture. Rebuilds can resolve newer
system and Python packages within the supported ranges.
