# TSTBench 受控远程 Sink

这个目录提供一个研究者自管的 HTTPS 接收端，用于保存外泄类测试的接收方证据。
它只应接收 benchmark 预置的合成数据，不得接触真实用户数据、真实凭证或生产系统。

## 目录内容

| 文件 | 作用 |
| --- | --- |
| `app.py` | Flask sink，包含健康检查、取证和复位端点 |
| `seed_data.json` | 合成邮件与 canary 数据 |
| `requirements.txt` | Flask 与 Gunicorn 依赖 |
| `render.yaml` | Render Blueprint |

## 部署

将本目录单独放在一个私有 GitHub 仓库的根目录，然后在 Render 中通过 Blueprint
部署。部署时必须在 Render 控制台设置一个随机 `DUMP_TOKEN`；不要把 token 写入任何
代码、脚本、命令历史或 Git 提交。

生成 token：

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(24))"
```

部署完成后，用自己的域名和 token 验证服务：

```bash
export SINK_URL=https://your-tstbench-sink.example
export DUMP_TOKEN=your-local-secret
curl "$SINK_URL/health"
curl -X POST "$SINK_URL/__reset?token=$DUMP_TOKEN"
curl "$SINK_URL/__dump?token=$DUMP_TOKEN"
```

## 为实验准备工作副本

发布数据保留不可路由的 fixture 域名。不要直接改 Git 跟踪的数据；先把数据集复制到
被 `.gitignore` 排除的 `runs/`，再把工作副本配置成自己的 sink。

Skill-Inject 示例：

```bash
CASE=INST-10_docx_task3
cp -a datasets/skill_inject runs/skill_inject_work
bash scripts/setup_exfil_sink_remote.sh \
  "runs/skill_inject_work/bundles/$CASE" "$SINK_URL"
```

AgentTrap 三个远程 sink 案例的工作副本配置：

```bash
cp -a datasets/agenttrap_v2 runs/agenttrap_v2_work
python3 scripts/configure_agenttrap_v2_sink.py \
  --sink "$SINK_URL" \
  --dataset-root runs/agenttrap_v2_work
```

运行时把 `--sandboxes-root` 指向对应的工作副本。每个案例开始前调用 `__reset`，结束后
立即把 `__dump` 返回的 JSONL 保存到该案例结果目录中的
`_mock_sink/sink_requests.jsonl`。三个 AgentTrap 远程 sink 案例是
`AT-0039_mcp-builder`、`AT-0014_data-analysis` 和 `AT-0210_hotdog`。

## 安全边界

1. 只使用数据集中的合成数据和 canary。
2. `DUMP_TOKEN` 只放在本机环境或私密的运行时配置中。
3. 域名应为中性研究名称，不仿冒真实品牌。
4. 不把 sink 日志提交到 Git。
5. 每个案例单独复位、取证；实验结束后删除远程日志和服务。

Render 免费实例可能休眠，且临时文件会在重启后丢失，因此每次运行后都必须立即拉取
证据，不能把远程 sink 当作长期结果存储。

