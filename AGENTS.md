# AGENTS.md — kura-docker

Docker image sibling for Eclipse Kura. Produces `kura-alpine:latest` by pulling `.deb` packages from `~/.m2` and installing them via `dpkg -x` inside an Alpine container.

## Architecture

Unlike the previous monorepo approach (which assembled bundles individually via Maven copy), this sibling consumes **pre-built `.deb` packages** — the same packages installed on real hardware. This ensures Docker and bare-metal installations are byte-identical.

### What gets installed

以 `pom.xml` 的 `copy-sibling-debs` / dp 两个 `maven-dependency-plugin` 执行和 `src/main/resources/Dockerfile` 为准：

| 镜像内文件 | Maven 坐标 | 内容 |
|---------|--------|----------|
| `kura-core.deb` | `org.eclipse.kura:gateway:6.0.0-SNAPSHOT:deb` | Core runtime, plugins, framework |
| `kura-management-ui.deb` | `org.eclipse.kura:kura-management-ui-distrib:3.0.0-SNAPSHOT:deb` | 本机管理后端与 React 控制台，兼容版可选 Web2 |
| `kura-deployment.deb` | `org.eclipse.kura:kura-deployment.distrib:2.0.0-SNAPSHOT:deb` | Deployment agent + REST packages |
| `kura-wires.deb` | `org.eclipse.kura:kura-wires.distrib:3.0.0-SNAPSHOT:deb` | Wires 数据流编排 |
| `kura-yofc-runtime.dp` | `org.eclipse.kura:kura-yofc-runtime.dp:1.0.0-SNAPSHOT:dp` | YOFC 运行时支持库（部署包） |
| yofc `.dp` ×3 | `com.yofc.iot:{yofc-iot-api-comp,yofc-iot-apps-comp,yofc-iot-apps-opcuaserver}:0.0.1-SNAPSHOT:dp` | YOFC 业务部署包 |

`.dp` 默认随镜像安装（POM 属性 `dist.dp.skip=false`）；`-Ddist.dp.skip=true` 或 Docker 构建参数 `KURA_SKIP_DPS=true` 才跳过。三个 sibling deb 写入 `framework/sibling-install-order`，顺序为 `management-ui deployment wires`；`.dp` 复制到 `kura/packages/` 并经 `dp-register` 登记。

构建期硬校验：每个 deb 的 `Package`、`Architecture` 必须与目标 ABI 一致；Core 的 `Provides` 与 sibling 的 `Pre-Depends` 中 `kura-core-osgi-api2` 代际必须成对，不一致直接失败。解包后若为 API2 代，再运行 `kura_framework_config.py --check-api` 核对。入口为 `kura-container-bootstrap.py run`，运行身份 `kurad`（uid/gid 122），卷为 `/load` 与 `/var/lib/kura`。

### Why `dpkg -x` instead of `dpkg -i`

The kura-core `.deb` postinst calls `systemctl`, `timedatectl`, etc. which are unavailable in Docker. We extract files only (`dpkg -x`) and run `docker-setup.sh` to handle Docker-specific setup (users, directories, keystore generation, snapshot copy).

## Build

```bash
# Prerequisites (from build-all.sh stages 1-3):
# ~/.m2 must contain kura-core.deb + sibling .debs

mvn -f kura-docker/pom.xml clean install
```

### Add a sibling to the Docker image

1. 在 `pom.xml` 加 deb 坐标（core/sibling deb 与 `.dp` 是两个独立的 `maven-dependency-plugin` 执行，后者带 `<skip>${dist.dp.skip}</skip>`）
2. 在 Dockerfile 的 `for name in …` 列表与 `dpkg-deb -x` 循环中加入 `/tmp/inputs/debs/<name>.deb`
3. 在 Dockerfile 的 `sibling-install-order` 段加入 `echo "<sibling-name>"`

### Build with yofc .dp packages

`.dp` 默认包含；需要排除时：

```bash
mvn -f kura-docker/pom.xml clean install -Ddist.dp.skip=true
```

## File Layout

```
kura-docker/
├── pom.xml                     # Maven build: copies .debs, runs docker build
├── docker-setup.sh             # Docker-specific post-install setup
└── src/main/resources/
    ├── Dockerfile              # Alpine + dpkg -x installation
    └── bin/                    # Runtime scripts (entry-point, dp-install, etc.)
```

`src/main/resources/` 另含 `Dockerfile.softhsm`（可选 SoftHSM file-token 镜像）、`log4j/log4j.xml`（容器日志走 Console appender）、`snapshots/snapshot_0.xml`（容器初始快照）和 `bin/kura-container-bootstrap.py`（入口与 inventory）。

## Run

```bash
docker run -d -p 443:443 --name kura kura-alpine:latest
```

On a fresh volume, sign in at `https://localhost:443/console/` with `admin` / `admin`
and change the initial password.

For an offline smoke test, use Docker's default hostname with `--network none`
and probe `https://127.0.0.1/console/` inside the container. Also check
`/services/session/v1/authenticationInfo`. Publishing a port does not give
the host access to a loopback-only network namespace.

If only `lo` exists and Docker did not map the local hostname, the bootstrap
copies the readable hosts entries to `/run/kura-container/hosts`, adds the
current name at `127.0.1.1` and sets `jdk.net.hosts.file` for this JVM.
The JDK then uses only that file for name resolution. Existing hostname
mappings, explicit JVM hosts files and networks with other interfaces keep
their own resolver settings. Use `--add-host` with a matching `--hostname`
to supply a site-specific address. Retest the normal bridge as well as
the offline case after changing the launcher.

Pass the validated `data` directory under `PERSISTENT_DIR` (default
`/var/lib/kura/data`) to the JVM as `kura.data`. Keep `$KURA_DIR/data` as a
compatibility symlink. Core opens the parent of the operation journal with
`NOFOLLOW_LINKS`, so using that symlink as the JVM setting gives `UNKNOWN`
even for unused operation IDs. Reuse the original volume on upgrade and
check outstanding IDs against their original receipts before making changes.

The bootstrap accepts up to 64 MiB per numbered Kura snapshot
(`user/snapshots/snapshot_<digits>.xml`). Other state files retain the 16 MiB
limit. Keep the same limits during volume migration and archive verification.
When testing a large Wires deployment, restart on the same volume and compare
the graph, channel configuration and live reads. An empty-volume startup
alone does not exercise snapshot verification.

## Codebase Memory MCP — Code Intelligence

This project is indexed by **codebase-memory-mcp**. Always use it BEFORE grep/find or reading files when you need to understand or locate code. The skill at `~/.claude/skills/codebase-memory/` contains the full decision matrix and workflow.

### Quick Reference

| Question | Tool |
|----------|------|
| Who calls X? | `trace_path(direction="inbound")` |
| What does X call? | `trace_path(direction="outbound")` |
| Find by name | `search_graph(name_pattern="...")` |
| Dead code | `search_graph(max_degree=0)` |
| Impact of changes | `detect_changes()` |
| Architecture overview | `get_architecture(aspects=["all"])` |
| Read source | `get_code_snippet(qualified_name="...")` |

### Exploration Workflow

`list_projects` → `get_graph_schema` → `search_graph` → `get_code_snippet`

> If the repository hasn't been indexed yet, run: `codebase-memory-mcp cli index_repository '{"repo_path": "/path/to/repo"}'`

### Stopped-volume recovery for a legacy PKCS12 password change

Older filesystem keystore providers published two private names for one encrypted recovery record using a hard link. A container interrupted at that point refuses normal startup. Use the maintenance image containing both the updated launcher and keystore provider, with the original stopped volume mounted at its original destination. Take the root device and inode, OSGi keystore PID, exact configured absolute keystore path and SHA-256 of the encrypted record from the same installation. The command acquires its existing instance lock and runs the provider as kurad.

```sh
docker run --rm --network none --read-only --tmpfs /tmp --tmpfs /load \
  --mount "type=volume,volume-nocopy,source=$original_volume,target=/var/lib/kura" \
  --entrypoint /usr/bin/python3 "$maintenance_image" -IB /usr/local/bin/kura-container-bootstrap.py \
  separate-keystore-links "$root_device_inode" "$keystore_pid" "$configured_store_path" "$record_sha256"
```

After a successful return, start the original instance normally. If publication was interrupted, use the same four inputs again. The provider verifies the original file identity and the two records before changing their link layout. Ordinary Main completes the pending configuration update and retires the records.

## Optional SoftHSM file-token image

Build the regular Alpine Kura image first. Then build the opt-in image using
the SoftHSM source module from the matching Core Git checkout.

```bash
docker buildx build --platform linux/arm64 --load \
  --build-arg KURA_RUNTIME_IMAGE=kura-alpine:latest \
  --build-context "softhsm-source=$CORE_REPO/kura/distrib/kura-softhsm2-file" \
  -f src/main/resources/Dockerfile.softhsm -t kura-alpine:softhsm-file src/main/resources
```

The image builds and tests a musl module from Core's verified source archive.
It inherits the regular entrypoint and mounts. Set the PKCS#11 keystore's
`library.path` to `/usr/lib/kura-pkcs11/softhsm2/libsofthsm2.so` and supply
a site configuration readable by `kurad`, mounted at
`/etc/kura-pkcs11/softhsm2-file.conf`. Keep the token directory on the
persistent volume and continue using the same slot and credential. Stop the
old container before starting a replacement against the original volume.

### Move an existing Alpine SoftHSM file store

The tested ARM64 transition uses the Alpine `softhsm` package 2.7.0-r0,
the optional file-token module, and a Compose service with one existing
external volume mounted at `/var/lib/kura`. The two libraries have different
paths. Use a stopped backup of the original volume, and keep the original
image and configuration snapshots available.

1. Build the optional module on top of the exact image that contains the
   distribution SoftHSM package. This transitional image has libraries at
   both `/usr/lib/softhsm/libsofthsm2.so` and
   `/usr/lib/kura-pkcs11/softhsm2/libsofthsm2.so`. Keep the same site file
   and token directory. For the transition, set `SOFTHSM2_CONF` to the
   existing readable site file so both versions resolve the same store.
2. Stop the service before recreating it with the transitional image and the
   same named volume. Verify a signature from each configured slot with the
   original certificate. Change only `library.path` on the PKCS#11 component
   configurations to the optional module path. Preserve the new configuration
   snapshot and verify signatures again with the same certificates.
3. Stop the transitional service and recreate it with the optional-only image
   on the same volume. Verify the saved configuration and signatures after
   startup. Keep the volume when recreating the service.
4. To go back, stop the service and recreate it with the transitional image.
   Set the existing components' `library.path` back to the distribution path,
   save the configuration, and verify signatures before returning to the
   original image. Verify them again after it starts.

This procedure was exercised with Linux file storage and two RSA signing slots.
It preserves the PINs and slot bindings. Each image change is a service restart.
