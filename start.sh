#!/usr/bin/env bash
# 统一用户管理模块（UAA）· Linux 启动脚本
# 用法：bash start.sh          （默认端口 4000）
#       UAA_PORT=4400 bash start.sh
set -e
cd "$(dirname "$0")"
if [ ! -f .env ]; then
  echo "[提示] 未找到 .env，将使用环境变量（UAA_PORT/UAA_ISSUER 等）"
fi
UAA_PORT="${UAA_PORT:-4000}"
echo "启动 UAA：http://0.0.0.0:${UAA_PORT}（管理后台 /admin）"
exec node server.js
